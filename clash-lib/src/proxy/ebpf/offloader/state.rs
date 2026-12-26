use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::mem::replace;
use std::net::IpAddr;
use std::sync::Arc;

use lru::LruCache;
use tracing::warn;

use super::{DomainKey, RoutingAction, run_mode_str};
use crate::app::api::handlers::ebpf::{
    DirectIpOwnerDetail, DomainIpStatus, DomainOwnerDetail, IpActionCountsDetail,
    IpQueryResponse, OffloadStatusCounts,
};
use crate::config::def::RunMode;

mod eviction;
#[cfg(test)]
mod tests;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Policy {
    pub(super) action: RoutingAction,
    pub(super) outbound: Option<Arc<str>>,
    pub(super) rule_offloadable: bool,
}

impl Policy {
    pub(super) fn new(
        action: RoutingAction, outbound: Option<Arc<str>>, rule_offloadable: bool,
    ) -> Self {
        Self { action, outbound, rule_offloadable }
    }

    pub(super) fn proxy_veto() -> Self {
        Self { action: RoutingAction::Proxy, outbound: None, rule_offloadable: false }
    }

    pub(super) fn reconcile(&mut self, direct: &HashSet<Arc<str>>) {
        if !self.rule_offloadable { return; }
        if let Some(outbound) = &self.outbound {
            self.action = if direct.contains(outbound) {
                RoutingAction::Direct
            } else {
                RoutingAction::Proxy
            };
        }
    }

    fn apply_changes(&mut self, changes: &HashMap<Arc<str>, RoutingAction>) -> bool {
        if !self.rule_offloadable { return false; }
        let Some(&action) = self.outbound.as_ref().and_then(|k| changes.get(k)) else {
            return false;
        };
        if action == self.action { return false; }
        self.action = action;
        true
    }
}

#[derive(Clone)]
struct FamilyState {
    ips: Vec<IpAddr>,
    policy: Policy,
}

struct DomainOwner {
    // 0 = IPv4, 1 = IPv6
    families: [Option<FamilyState>; 2],
    last_seen: u64,
}

impl DomainOwner {
    fn ips(&self) -> impl Iterator<Item = &IpAddr> {
        self.families.iter().flatten().flat_map(|f| f.ips.iter())
    }

    fn family_ips(&self, family: usize) -> &[IpAddr] {
        self.families[family].as_ref().map_or(&[], |f| f.ips.as_slice())
    }

    fn ip_count(&self) -> usize {
        self.family_ips(0).len() + self.family_ips(1).len()
    }

    fn effective_action(&self) -> RoutingAction {
        if self.families.iter().flatten().any(|f| f.policy.action == RoutingAction::Proxy) {
            RoutingAction::Proxy
        } else {
            RoutingAction::Direct
        }
    }

    fn effective_rule_offloadable(&self) -> bool {
        self.families.iter().flatten().all(|f| f.policy.rule_offloadable)
    }

    fn effective_outbound(&self) -> Option<&str> {
        self.families.iter().flatten()
            .find(|f| f.policy.action == RoutingAction::Proxy)
            .and_then(|f| f.policy.outbound.as_deref())
            .or_else(|| self.families.iter().flatten().find_map(|f| f.policy.outbound.as_deref()))
    }
}

struct DirectIpOwner {
    policy: Policy,
    last_seen: u64,
}

#[derive(Clone, Copy, Default)]
struct IpActionCounts {
    // A count cannot exceed max_domain_owners + 1 (8193).
    direct: u16,
    proxy: u16,
}

impl IpActionCounts {
    fn unique(&self) -> bool { self.direct + self.proxy == 1 }

    fn dec(&mut self, action: RoutingAction) {
        let count = match action {
            RoutingAction::Direct => &mut self.direct,
            RoutingAction::Proxy => &mut self.proxy,
        };
        *count = count.saturating_sub(1);
    }

    fn switch_to(&mut self, action: RoutingAction) {
        let (inc, dec) = match action {
            RoutingAction::Direct => (&mut self.direct, &mut self.proxy),
            RoutingAction::Proxy => (&mut self.proxy, &mut self.direct),
        };
        *inc += 1;
        *dec -= 1;
    }
}

// Match DYNAMIC_BYPASS_DST_IPS and DYNAMIC_BYPASS_DST_IP6S map capacities.
const DEFAULT_MAX_V4_IPS: usize = 16384;
const DEFAULT_MAX_V6_IPS: usize = 16384;
const DEFAULT_MAX_DOMAIN_OWNERS: usize = 8192;
const DEFAULT_MAX_DIRECT_IP_OWNERS: usize = DEFAULT_MAX_DOMAIN_OWNERS / 2;
const MAX_ROUTE_IPS_PER_FAMILY: usize = 16;

/// Single-family DNS observations replace that family's addresses and policy.
/// The unobserved family keeps its last state. No DNS TTL drives kernel state.
pub(super) struct OffloadDesiredState {
    max_v4_ips: usize,
    max_v6_ips: usize,
    max_domain_owners: usize,
    max_direct_ip_owners: usize,
    sequence: u64,
    domain_owners: LruCache<DomainKey, DomainOwner>,
    direct_ip_owners: LruCache<IpAddr, DirectIpOwner>,
    ip_action_counts: HashMap<IpAddr, IpActionCounts>,
    tracked_v4: usize,
    tracked_v6: usize,
    // A rejected or evicted Proxy veto suppresses surviving shared addresses.
    vetoed: HashSet<IpAddr>,
    pub(super) dns_dropped: u64,
    pub(super) desired: HashSet<IpAddr>,
    pub(super) applied: HashSet<IpAddr>,
    pub(super) dirty_ips: HashSet<IpAddr>,
}

impl OffloadDesiredState {
    pub(super) fn new() -> Self {
        Self::with_limits(
            DEFAULT_MAX_V4_IPS, DEFAULT_MAX_V6_IPS,
            DEFAULT_MAX_DOMAIN_OWNERS, DEFAULT_MAX_DIRECT_IP_OWNERS,
        )
    }

    #[cfg(test)]
    pub(super) fn with_capacity(
        max_v4_ips: usize, max_v6_ips: usize, max_domain_owners: usize,
    ) -> Self {
        Self::with_limits(
            max_v4_ips, max_v6_ips, max_domain_owners,
            (max_domain_owners / 2).max(1).min(DEFAULT_MAX_DIRECT_IP_OWNERS),
        )
    }

    fn with_limits(
        max_v4_ips: usize, max_v6_ips: usize,
        max_domain_owners: usize, max_direct_ip_owners: usize,
    ) -> Self {
        Self {
            max_v4_ips, max_v6_ips, max_domain_owners, max_direct_ip_owners,
            sequence: 0,
            domain_owners: LruCache::unbounded(),
            direct_ip_owners: LruCache::unbounded(),
            ip_action_counts: HashMap::new(),
            tracked_v4: 0, tracked_v6: 0,
            vetoed: HashSet::new(), dns_dropped: 0,
            desired: HashSet::new(), applied: HashSet::new(), dirty_ips: HashSet::new(),
        }
    }

    #[cfg(test)]
    fn total_owners(&self) -> usize {
        self.domain_owners.len() + self.direct_ip_owners.len()
    }

    #[cfg(test)]
    pub(super) fn evict_domain_for_test(&mut self, domain: &str) {
        let mut affected = HashSet::new();
        let _ = self.remove_domain_owner(&DomainKey::from(domain), &mut affected);
        self.recompute_ips(affected);
    }

    pub(super) fn observe(&mut self, observation: Observation, affected: &mut HashSet<IpAddr>) {
        match observation {
            Observation::Dns(obs) => self.observe_dns_one(obs, affected),
            Observation::RouteDomain(obs) => self.observe_route_domain_one(obs, affected),
            Observation::RouteIp(obs) => self.observe_route_ip_one(obs, affected),
        }
    }

    fn veto_ip(&mut self, ip: IpAddr, affected: &mut HashSet<IpAddr>) {
        self.vetoed.insert(ip);
        affected.insert(ip);
    }

    fn observe_dns_one(&mut self, mut obs: DnsObservation, affected: &mut HashSet<IpAddr>) {
        if obs.ips.is_empty() { return; }
        obs.ips.sort_unstable();
        obs.ips.dedup();
        let family = obs.family;

        if let Some(owner) = self.domain_owners.get_mut(&obs.domain)
            && let Some(existing) = &mut owner.families[family]
            && existing.ips == obs.ips
            && existing.policy.action == obs.policy.action
        {
            self.sequence = self.sequence.wrapping_add(1);
            owner.last_seen = self.sequence;
            existing.policy = obs.policy;
            return;
        }

        self.update_domain_family(
            obs.domain, family, FamilyState { ips: obs.ips, policy: obs.policy }, None, affected,
        );
    }

    fn observe_route_domain_one(
        &mut self, obs: RouteDomainObservation, affected: &mut HashSet<IpAddr>,
    ) {
        let family = usize::from(obs.ip.is_ipv6());
        let mut dropped_proxy_ip = None;
        let ips = if let Some(owner) = self.domain_owners.get_mut(&obs.domain)
            && let Some(existing) = &mut owner.families[family]
        {
            match existing.ips.binary_search(&obs.ip) {
                Ok(_) if existing.policy.action == obs.policy.action => {
                    self.sequence = self.sequence.wrapping_add(1);
                    owner.last_seen = self.sequence;
                    existing.policy = obs.policy;
                    return;
                }
                Ok(_) => existing.ips.clone(),
                Err(mut pos) => {
                    let mut ips = existing.ips.clone();
                    if ips.len() >= MAX_ROUTE_IPS_PER_FAMILY {
                        let removed = ips.remove(0);
                        if obs.policy.action == RoutingAction::Proxy {
                            dropped_proxy_ip = Some(removed);
                        }
                        pos = pos.saturating_sub(1);
                    }
                    ips.insert(pos, obs.ip);
                    ips
                }
            }
        } else {
            vec![obs.ip]
        };

        self.update_domain_family(
            obs.domain, family, FamilyState { ips, policy: obs.policy }, dropped_proxy_ip, affected,
        );
    }

    fn update_domain_family(
        &mut self,
        domain: DomainKey,
        family: usize,
        incoming: FamilyState,
        dropped_proxy_ip: Option<IpAddr>,
        affected: &mut HashSet<IpAddr>,
    ) {
        let limit = if family == 0 { self.max_v4_ips } else { self.max_v6_ips };
        if incoming.ips.len() > limit {
            if incoming.policy.action == RoutingAction::Proxy {
                for ip in incoming.ips {
                    if self.ip_action_counts.contains_key(&ip) {
                        self.veto_ip(ip, affected);
                    }
                }
                if let Some(old) = self.domain_owners.peek(&domain)
                    && old.effective_action() != RoutingAction::Proxy
                {
                    for &ip in old.ips() {
                        self.vetoed.insert(ip);
                        affected.insert(ip);
                    }
                }
            }
            return;
        }

        self.sequence = self.sequence.wrapping_add(1);
        let Some(mut owner) = self.domain_owners.pop(&domain) else {
            let mut families = [None, None];
            families[family] = Some(incoming);
            let owner = DomainOwner { families, last_seen: self.sequence };
            self.change_domain_owner_counts(&owner, true, affected);
            self.domain_owners.put(domain.clone(), owner);
            if !self.make_room(affected)
                && let Some(rejected) = self.remove_domain_owner(&domain, affected)
                && rejected.effective_action() == RoutingAction::Proxy
            {
                self.vetoed.extend(rejected.ips().copied());
            }
            return;
        };

        let old_action = owner.effective_action();
        let old_last_seen = owner.last_seen;
        let old_family = replace(&mut owner.families[family], Some(incoming));
        owner.last_seen = self.sequence;
        let new_action = owner.effective_action();

        self.apply_family_transition(
            old_family.as_ref().map_or(&[], |f| f.ips.as_slice()),
            owner.family_ips(family),
            owner.family_ips(1 - family),
            old_action, new_action, affected,
        );
        self.domain_owners.put(domain.clone(), owner);

        if !self.make_room(affected) {
            self.rollback_domain_family(
                domain, family, old_family, old_last_seen, old_action, new_action, affected,
            );
        } else if let Some(ip) = dropped_proxy_ip && self.ip_action_counts.contains_key(&ip) {
            self.veto_ip(ip, affected);
        }
    }

    fn rollback_domain_family(
        &mut self,
        domain: DomainKey,
        family: usize,
        old_family: Option<FamilyState>,
        old_last_seen: u64,
        old_action: RoutingAction,
        new_action: RoutingAction,
        affected: &mut HashSet<IpAddr>,
    ) {
        let mut owner = self.domain_owners.pop(&domain).unwrap();
        let rejected = replace(&mut owner.families[family], old_family).unwrap();
        owner.last_seen = old_last_seen;
        self.apply_family_transition(
            &rejected.ips,
            owner.family_ips(family),
            owner.family_ips(1 - family),
            new_action, old_action, affected,
        );
        if new_action == RoutingAction::Proxy {
            for &ip in &rejected.ips {
                let kept_as_proxy = old_action == RoutingAction::Proxy
                    && owner.family_ips(family).binary_search(&ip).is_ok();
                if !kept_as_proxy && self.ip_action_counts.contains_key(&ip) {
                    self.veto_ip(ip, affected);
                }
            }
            if old_action != RoutingAction::Proxy {
                for &ip in owner.ips() {
                    self.vetoed.insert(ip);
                    affected.insert(ip);
                }
            }
        }
        self.domain_owners.put(domain, owner);
    }

    /// Symmetric count update for replacing one family (`old_ips` -> `new_ips`)
    /// while `other_ips` stays intact. Reversing the arguments rolls back.
    fn apply_family_transition(
        &mut self,
        old_ips: &[IpAddr],
        new_ips: &[IpAddr],
        other_ips: &[IpAddr],
        old_action: RoutingAction,
        new_action: RoutingAction,
        affected: &mut HashSet<IpAddr>,
    ) {
        if old_action == new_action {
            self.change_ip_list(old_ips, new_ips, new_action, affected);
            return;
        }
        for &ip in old_ips.iter().chain(other_ips) {
            self.change_count(ip, old_action, false);
            affected.insert(ip);
        }
        for &ip in new_ips.iter().chain(other_ips) {
            self.change_count(ip, new_action, true);
            affected.insert(ip);
        }
    }

    fn change_ip_list(
        &mut self,
        mut previous: &[IpAddr],
        mut incoming: &[IpAddr],
        action: RoutingAction,
        affected: &mut HashSet<IpAddr>,
    ) {
        while let (Some((&old, old_tail)), Some((&new, new_tail))) =
            (previous.split_first(), incoming.split_first())
        {
            match old.cmp(&new) {
                Ordering::Less => {
                    self.change_count(old, action, false);
                    affected.insert(old);
                    previous = old_tail;
                }
                Ordering::Greater => {
                    self.change_count(new, action, true);
                    affected.insert(new);
                    incoming = new_tail;
                }
                Ordering::Equal => {
                    previous = old_tail;
                    incoming = new_tail;
                }
            }
        }
        for (&ip, add) in previous.iter().map(|ip| (ip, false))
            .chain(incoming.iter().map(|ip| (ip, true)))
        {
            self.change_count(ip, action, add);
            affected.insert(ip);
        }
    }

    fn observe_route_ip_one(&mut self, obs: RouteIpObservation, affected: &mut HashSet<IpAddr>) {
        if let Some(existing) = self.direct_ip_owners.get_mut(&obs.ip)
            && existing.policy.action == obs.policy.action
        {
            self.sequence = self.sequence.wrapping_add(1);
            existing.last_seen = self.sequence;
            existing.policy = obs.policy;
            return;
        }

        let previous = self.remove_direct_ip_owner(obs.ip, affected);
        // A proxy observation only vetoes an IP another owner still tracks.
        if obs.policy.action == RoutingAction::Proxy
            && !self.ip_action_counts.contains_key(&obs.ip)
        {
            return;
        }
        self.sequence = self.sequence.wrapping_add(1);
        let veto = obs.policy.action == RoutingAction::Proxy;
        let owner = DirectIpOwner { policy: obs.policy, last_seen: self.sequence };
        self.insert_direct_ip_owner(obs.ip, owner, affected);
        if !self.make_room(affected) {
            if veto { self.vetoed.insert(obs.ip); }
            let _ = self.remove_direct_ip_owner(obs.ip, affected);
            if let Some(old) = previous {
                self.insert_direct_ip_owner(obs.ip, old, affected);
            }
        }
    }

    fn insert_direct_ip_owner(
        &mut self, ip: IpAddr, owner: DirectIpOwner, affected: &mut HashSet<IpAddr>,
    ) {
        self.change_count(ip, owner.policy.action, true);
        affected.insert(ip);
        self.direct_ip_owners.put(ip, owner);
    }

    fn change_domain_owner_counts(
        &mut self, owner: &DomainOwner, add: bool, affected: &mut HashSet<IpAddr>,
    ) {
        let action = owner.effective_action();
        for &ip in owner.ips() {
            self.change_count(ip, action, add);
            affected.insert(ip);
        }
    }

    fn remove_domain_owner(
        &mut self, domain: &DomainKey, affected: &mut HashSet<IpAddr>,
    ) -> Option<DomainOwner> {
        let owner = self.domain_owners.pop(domain)?;
        self.change_domain_owner_counts(&owner, false, affected);
        Some(owner)
    }

    fn evict_domain_owner(&mut self, domain: &DomainKey, affected: &mut HashSet<IpAddr>) {
        let Some(owner) = self.remove_domain_owner(domain, affected) else { return; };
        if owner.effective_action() == RoutingAction::Proxy {
            for &ip in owner.ips() {
                if self.ip_action_counts.contains_key(&ip) {
                    self.veto_ip(ip, affected);
                }
            }
        }
    }

    fn remove_direct_ip_owner(
        &mut self, ip: IpAddr, affected: &mut HashSet<IpAddr>,
    ) -> Option<DirectIpOwner> {
        let owner = self.direct_ip_owners.pop(&ip)?;
        self.change_count(ip, owner.policy.action, false);
        affected.insert(ip);
        Some(owner)
    }

    fn evict_direct_ip_owner(&mut self, ip: IpAddr, affected: &mut HashSet<IpAddr>) {
        let Some(owner) = self.remove_direct_ip_owner(ip, affected) else { return; };
        if owner.policy.action == RoutingAction::Proxy && self.ip_action_counts.contains_key(&ip) {
            self.veto_ip(ip, affected);
        }
    }

    pub(super) fn reconcile_outbounds(
        &mut self, outbound_actions: &HashMap<Arc<str>, RoutingAction>,
    ) {
        let mut affected = HashSet::new();
        let mut removed = Vec::new();
        // Iterating in place preserves recency. A policy change is not a hit.
        for (_, owner) in self.domain_owners.iter_mut() {
            let old_action = owner.effective_action();
            let mut changed = false;
            for family in owner.families.iter_mut().flatten() {
                changed |= family.policy.apply_changes(outbound_actions);
            }
            if !changed { continue; }
            let new_action = owner.effective_action();
            if new_action == old_action { continue; }
            for &ip in owner.ips() {
                self.ip_action_counts.get_mut(&ip).unwrap().switch_to(new_action);
                affected.insert(ip);
            }
        }
        for (&ip, owner) in self.direct_ip_owners.iter_mut() {
            if !owner.policy.apply_changes(outbound_actions) { continue; }
            let action = owner.policy.action;
            let counts = self.ip_action_counts.get_mut(&ip).unwrap();
            if action == RoutingAction::Proxy && counts.unique() {
                owner.policy.action = RoutingAction::Direct;
                removed.push(ip);
            } else {
                counts.switch_to(action);
                affected.insert(ip);
            }
        }
        for ip in removed { let _ = self.remove_direct_ip_owner(ip, &mut affected); }
        self.recompute_ips(affected);
    }

    fn change_count(&mut self, ip: IpAddr, action: RoutingAction, add: bool) {
        let tracked = if ip.is_ipv4() { &mut self.tracked_v4 } else { &mut self.tracked_v6 };
        match (add, self.ip_action_counts.entry(ip)) {
            (true, Entry::Vacant(entry)) => {
                let Some(next) = tracked.checked_add(1) else {
                    warn!("eBPF offloader tracked IP count overflow for {ip}");
                    return;
                };
                let counts = match action {
                    RoutingAction::Direct => IpActionCounts { direct: 1, proxy: 0 },
                    RoutingAction::Proxy => IpActionCounts { direct: 0, proxy: 1 },
                };
                entry.insert(counts);
                *tracked = next;
            }
            (true, Entry::Occupied(mut entry)) => {
                let counts = entry.get_mut();
                let count = match action {
                    RoutingAction::Direct => &mut counts.direct,
                    RoutingAction::Proxy => &mut counts.proxy,
                };
                match count.checked_add(1) {
                    Some(next) => *count = next,
                    None => warn!("eBPF offloader owner count overflow for {ip}"),
                }
            }
            (false, Entry::Vacant(_)) => {
                warn!("eBPF offloader tried to remove an unknown owner for {ip}");
            }
            (false, Entry::Occupied(mut entry)) => {
                let counts = entry.get_mut();
                let count = match action {
                    RoutingAction::Direct => &mut counts.direct,
                    RoutingAction::Proxy => &mut counts.proxy,
                };
                let Some(next) = count.checked_sub(1) else {
                    warn!("eBPF offloader owner count underflow for {ip}");
                    return;
                };
                *count = next;
                if counts.direct == 0 && counts.proxy == 0 {
                    entry.remove();
                    match tracked.checked_sub(1) {
                        Some(next) => *tracked = next,
                        None => warn!("eBPF offloader tracked IP count underflow for {ip}"),
                    }
                }
            }
        }
    }

    pub(super) fn recompute_ips(&mut self, ips: impl IntoIterator<Item = IpAddr>) {
        for ip in ips {
            if !self.ip_action_counts.contains_key(&ip) { self.vetoed.remove(&ip); }
            let direct = !self.vetoed.contains(&ip) && self.ip_action_counts
                .get(&ip)
                .is_some_and(|c| c.direct > 0 && c.proxy == 0);
            let changed = if direct { self.desired.insert(ip) } else { self.desired.remove(&ip) };
            if changed { self.dirty_ips.insert(ip); }
        }
    }

    pub(super) fn status_counts(&self) -> OffloadStatusCounts {
        OffloadStatusCounts {
            domain_owners: self.domain_owners.len(),
            direct_ip_owners: self.direct_ip_owners.len(),
            max_domain_owners: self.max_domain_owners,
            max_direct_ip_owners: self.max_direct_ip_owners,
            tracked_v4: self.tracked_v4,
            tracked_v6: self.tracked_v6,
            max_v4_ips: self.max_v4_ips,
            max_v6_ips: self.max_v6_ips,
            desired: self.desired.len(),
            applied: self.applied.len(),
            dirty: self.dirty_ips.len(),
            dns_dropped: self.dns_dropped,
        }
    }

    pub(super) fn query_domain(&self, domain: &str, active_mode: RunMode) -> Option<DomainOwnerDetail> {
        let owner = self.domain_owners.peek(domain)?;
        let mut ips = Vec::with_capacity(owner.ip_count());
        for &ip in owner.ips() {
            let (direct_count, proxy_count) =
                self.ip_action_counts.get(&ip).map_or((0, 0), |c| (c.direct, c.proxy));
            let (desired, applied, dirty) =
                (self.desired.contains(&ip), self.applied.contains(&ip), self.dirty_ips.contains(&ip));
            ips.push(DomainIpStatus {
                ip,
                family: if ip.is_ipv4() { "v4" } else { "v6" },
                direct_count, proxy_count, desired, applied, dirty,
                status: classify_dynamic_status(active_mode, desired, applied, direct_count, proxy_count),
            });
        }
        Some(DomainOwnerDetail {
            action: owner.effective_action().as_str(),
            outbound: owner.effective_outbound().map(str::to_owned),
            rule_offloadable: owner.effective_rule_offloadable(),
            last_seen: owner.last_seen,
            ips,
        })
    }

    pub(super) fn query_ip(
        &self, ip: IpAddr, active_mode: RunMode, static_match: &'static str,
    ) -> IpQueryResponse {
        let (direct, proxy) =
            self.ip_action_counts.get(&ip).map_or((0, 0), |c| (c.direct, c.proxy));
        let (desired, applied, dirty) =
            (self.desired.contains(&ip), self.applied.contains(&ip), self.dirty_ips.contains(&ip));
        let direct_ip_owner = self.direct_ip_owners.peek(&ip).map(|owner| DirectIpOwnerDetail {
            action: owner.policy.action.as_str(),
            outbound: owner.policy.outbound.as_deref().map(str::to_owned),
            rule_offloadable: owner.policy.rule_offloadable,
            last_seen: owner.last_seen,
        });
        let domain_owner_count = direct.saturating_add(proxy)
            .saturating_sub(u16::from(direct_ip_owner.is_some()));
        let effective_status = if static_match != "none" {
            static_match
        } else {
            classify_dynamic_status(active_mode, desired, applied, direct, proxy)
        };
        IpQueryResponse {
            ip,
            family: if ip.is_ipv4() { "v4" } else { "v6" },
            active_mode: run_mode_str(active_mode).to_owned(),
            static_match, effective_status, desired, applied, dirty,
            counts: IpActionCountsDetail { direct, proxy },
            domain_owner_count,
            direct_ip_owner,
        }
    }
}

fn classify_dynamic_status(
    active_mode: RunMode, desired: bool, applied: bool, direct_count: u16, proxy_count: u16,
) -> &'static str {
    if applied { "applied" }
    else if desired {
        if active_mode == RunMode::Global { "paused_global" } else { "pending_sync" }
    } else if direct_count > 0 { "vetoed" }
    else if proxy_count > 0 { "proxy" }
    else { "not_tracked" }
}

#[derive(Debug)]
pub(super) enum Observation {
    Dns(DnsObservation),
    RouteDomain(RouteDomainObservation),
    RouteIp(RouteIpObservation),
}

impl Observation {
    pub(super) fn reconcile(&mut self, direct: &HashSet<Arc<str>>) {
        match self {
            Self::Dns(obs) => obs.policy.reconcile(direct),
            Self::RouteDomain(obs) => obs.policy.reconcile(direct),
            Self::RouteIp(obs) => obs.policy.reconcile(direct),
        }
    }
}

#[derive(Debug)]
pub(super) struct DnsObservation {
    pub(super) domain: DomainKey,
    pub(super) family: usize,
    pub(super) ips: Vec<IpAddr>,
    pub(super) policy: Policy,
}

#[derive(Debug)]
pub(super) struct RouteDomainObservation {
    pub(super) domain: DomainKey,
    pub(super) ip: IpAddr,
    pub(super) policy: Policy,
}

#[derive(Debug)]
pub(super) struct RouteIpObservation {
    pub(super) ip: IpAddr,
    pub(super) policy: Policy,
}
