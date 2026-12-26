use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use super::{DirectIpOwner, DomainOwner, IpActionCounts, OffloadDesiredState};
use crate::proxy::ebpf::offloader::{DomainKey, RoutingAction};

#[derive(Clone, PartialEq, Eq)]
enum EvictTarget {
    Domain(DomainKey),
    DirectIp(IpAddr),
}

// Keep common 1-2 item evictions stack-allocated without extra crate deps.
enum TargetList {
    Inline([Option<EvictTarget>; 2], usize),
    Heap(Vec<EvictTarget>),
}

impl TargetList {
    fn new() -> Self { Self::Inline([None, None], 0) }

    fn push(&mut self, target: EvictTarget) {
        match self {
            Self::Inline(slots, len) if *len < 2 => {
                slots[*len] = Some(target);
                *len += 1;
            }
            Self::Inline(slots, _) => {
                let mut vec = Vec::with_capacity(4);
                vec.extend(slots.iter_mut().filter_map(Option::take));
                vec.push(target);
                *self = Self::Heap(vec);
            }
            Self::Heap(vec) => vec.push(target),
        }
    }

    fn contains(&self, target: &EvictTarget) -> bool {
        match self {
            Self::Inline(slots, len) => slots[..*len].iter().flatten().any(|t| t == target),
            Self::Heap(vec) => vec.contains(target),
        }
    }
}

enum Fit { Free, Deferred, Skip }

struct EvictionPlan {
    targets: TargetList,
    remaining: HashMap<IpAddr, IpActionCounts>,
    need_v4: usize,
    need_v6: usize,
    need_domains: usize,
    need_ips: usize,
}

impl EvictionPlan {
    fn needs_ips(&self) -> bool { self.need_v4 > 0 || self.need_v6 > 0 }

    fn needs_family(&self, ip: IpAddr) -> bool {
        (self.need_v4 > 0 && ip.is_ipv4()) || (self.need_v6 > 0 && ip.is_ipv6())
    }

    fn count_of(&self, state: &OffloadDesiredState, ip: &IpAddr) -> IpActionCounts {
        self.remaining.get(ip).copied().unwrap_or_else(|| state.ip_action_counts[ip])
    }

    // Never evict a Proxy owner sharing an IP with a Direct owner.
    fn can_evict_domain(&self, state: &OffloadDesiredState, owner: &DomainOwner) -> bool {
        owner.last_seen != state.sequence
            && (owner.effective_action() == RoutingAction::Direct
                || owner.ips().all(|ip| self.count_of(state, ip).direct == 0))
    }

    fn can_evict_direct_ip(&self, state: &OffloadDesiredState, ip: &IpAddr, owner: &DirectIpOwner) -> bool {
        owner.last_seen != state.sequence
            && (owner.policy.action == RoutingAction::Direct || self.count_of(state, ip).direct == 0)
    }

    fn fit_domain(&self, state: &OffloadDesiredState, owner: &DomainOwner) -> Fit {
        if !self.can_evict_domain(state, owner) { return Fit::Skip; }
        let mut shared = false;
        for &ip in owner.ips() {
            if !self.needs_family(ip) { continue; }
            if self.count_of(state, &ip).unique() { return Fit::Free; }
            shared = true;
        }
        if shared { Fit::Deferred } else { Fit::Skip }
    }

    fn fit_direct_ip(&self, state: &OffloadDesiredState, ip: &IpAddr, owner: &DirectIpOwner) -> Fit {
        if !self.can_evict_direct_ip(state, ip, owner) || !self.needs_family(*ip) {
            return Fit::Skip;
        }
        if self.count_of(state, ip).unique() { Fit::Free } else { Fit::Deferred }
    }

    fn can_free(&self, state: &OffloadDesiredState, target: &EvictTarget) -> bool {
        let fit = match target {
            EvictTarget::Domain(key) => self.fit_domain(state, state.domain_owners.peek(key).unwrap()),
            EvictTarget::DirectIp(ip) => self.fit_direct_ip(state, ip, state.direct_ip_owners.peek(ip).unwrap()),
        };
        matches!(fit, Fit::Free)
    }

    fn record_ips<'a>(
        &mut self,
        state: &OffloadDesiredState,
        ips: impl IntoIterator<Item = &'a IpAddr>,
        action: RoutingAction,
    ) {
        for &ip in ips {
            let cur = self.count_of(state, &ip);
            if cur.unique() {
                if ip.is_ipv4() { self.need_v4 = self.need_v4.saturating_sub(1); }
                else { self.need_v6 = self.need_v6.saturating_sub(1); }
                if let Some(entry) = self.remaining.get_mut(&ip) { entry.dec(action); }
            } else {
                self.remaining.entry(ip).or_insert(cur).dec(action);
            }
        }
    }

    fn accept(&mut self, state: &OffloadDesiredState, target: EvictTarget) {
        match &target {
            EvictTarget::Domain(key) => {
                let owner = state.domain_owners.peek(key).unwrap();
                self.need_domains = self.need_domains.saturating_sub(1);
                self.record_ips(state, owner.ips(), owner.effective_action());
            }
            EvictTarget::DirectIp(ip) => {
                let owner = state.direct_ip_owners.peek(ip).unwrap();
                self.need_ips = self.need_ips.saturating_sub(1);
                self.record_ips(state, [ip], owner.policy.action);
            }
        }
        self.targets.push(target);
    }
}

impl OffloadDesiredState {
    // Unified transactional eviction planner: common non-shared 1-2 item
    // evictions avoid extra heap allocations; skipped shared-IP owners are
    // linearly compacted in pass 2.
    pub(super) fn make_room(&mut self, affected: &mut HashSet<IpAddr>) -> bool {
        let need_v4 = self.tracked_v4.saturating_sub(self.max_v4_ips);
        let need_v6 = self.tracked_v6.saturating_sub(self.max_v6_ips);
        let need_domains = self.domain_owners.len().saturating_sub(self.max_domain_owners);
        let need_ips = self.direct_ip_owners.len().saturating_sub(self.max_direct_ip_owners);
        if need_v4 == 0 && need_v6 == 0 && need_domains == 0 && need_ips == 0 {
            return true;
        }
        let Some(targets) = self.plan_evictions(need_v4, need_v6, need_domains, need_ips) else {
            return false;
        };
        let commit = |target| match target {
            EvictTarget::Domain(key) => self.evict_domain_owner(&key, affected),
            EvictTarget::DirectIp(ip) => self.evict_direct_ip_owner(ip, affected),
        };
        match targets {
            TargetList::Inline(slots, len) => slots.into_iter().take(len).flatten().for_each(commit),
            TargetList::Heap(vec) => vec.into_iter().for_each(commit),
        }
        true
    }

    fn plan_evictions(
        &self, need_v4: usize, need_v6: usize, need_domains: usize, need_ips: usize,
    ) -> Option<TargetList> {
        let mut plan = EvictionPlan {
            targets: TargetList::new(),
            remaining: HashMap::new(),
            need_v4, need_v6, need_domains, need_ips,
        };
        let mut deferred = Vec::new();
        let mut dom_iter = self.domain_owners.iter().rev().peekable();
        let mut ip_iter = self.direct_ip_owners.iter().rev().peekable();

        // Pass 1: merge-scan both LRU tails ordered by `last_seen`.
        while plan.needs_ips() {
            let pick_domain = match (dom_iter.peek(), ip_iter.peek()) {
                (Some((_, a)), Some((_, b))) => {
                    plan.need_domains > 0 || (plan.need_ips == 0 && a.last_seen < b.last_seen)
                }
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            let (fit, target) = if pick_domain {
                let (key, owner) = dom_iter.next().unwrap();
                (plan.fit_domain(self, owner), EvictTarget::Domain(key.clone()))
            } else {
                let (&ip, owner) = ip_iter.next().unwrap();
                (plan.fit_direct_ip(self, &ip, owner), EvictTarget::DirectIp(ip))
            };
            match fit {
                Fit::Free => plan.accept(self, target),
                Fit::Deferred => deferred.push(target),
                Fit::Skip => {}
            }
        }

        // Pass 2: linearly compact deferred shared-IP candidates until no progress.
        while plan.needs_ips() && !deferred.is_empty() {
            let mut progressed = false;
            let mut write = 0;
            for read in 0..deferred.len() {
                if plan.needs_ips() && plan.can_free(self, &deferred[read]) {
                    let target = deferred[read].clone();
                    plan.accept(self, target);
                    progressed = true;
                } else {
                    if write != read { deferred.swap(write, read); }
                    write += 1;
                }
            }
            deferred.truncate(write);
            if !progressed { break; }
        }
        if plan.needs_ips() { return None; }

        // Pass 3: satisfy at most one remaining pure owner-quota slot.
        if plan.need_domains > 0 {
            let (key, _) = self.domain_owners.iter().rev().find(|(key, owner)| {
                plan.can_evict_domain(self, owner)
                    && !plan.targets.contains(&EvictTarget::Domain((*key).clone()))
            })?;
            plan.targets.push(EvictTarget::Domain(key.clone()));
        } else if plan.need_ips > 0 {
            let (&ip, _) = self.direct_ip_owners.iter().rev().find(|(ip, owner)| {
                plan.can_evict_direct_ip(self, ip, owner)
                    && !plan.targets.contains(&EvictTarget::DirectIp(**ip))
            })?;
            plan.targets.push(EvictTarget::DirectIp(ip));
        }

        Some(plan.targets)
    }
}
