use std::collections::{BTreeSet, HashMap, HashSet};
use std::mem::take;
use std::net::IpAddr;

use super::{Change, DomainKey, IpActionCounts, OffloadDesiredState, RoutingAction, Transition};

// Reuse ordinary batches without permanently retaining a full-cache scan.
const MAX_RETAINED_CAPACITY: usize = 1024;

#[derive(Clone)]
enum Target {
    Domain(DomainKey),
    DirectIp(IpAddr),
}

impl Target {
    fn visit(&self, state: &OffloadDesiredState, mut f: impl FnMut(IpAddr)) {
        match self {
            Self::Domain(key) => {
                for &ip in state.domain_owners.peek(key).unwrap().ips() { f(ip); }
            }
            Self::DirectIp(ip) => f(*ip),
        }
    }
}

// One observation can add at most one owner and grow only one address family.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Quota {
    #[default]
    None,
    Domain,
    DirectIp,
}

enum Fit { Free, Deferred, Skip }

#[derive(Default)]
pub(super) struct EvictionScratch {
    targets: Vec<Target>,
    deferred: Vec<Target>,
    remaining: HashMap<IpAddr, IpActionCounts>,
    pending: HashMap<IpAddr, usize>,
    family: usize,
    needed: usize,
    quota: Quota,
}

impl EvictionScratch {
    pub(super) fn plan(
        &mut self, state: &OffloadDesiredState, protected: Option<&DomainKey>,
        family: usize, quota: Quota, transition: &Transition<'_>,
    ) -> bool {
        debug_assert!(self.targets.is_empty());
        self.family = family;
        self.quota = quota;
        let (mut tracked, limit) = state.family_capacity(family);
        // Only addresses shared with another candidate need an overlay.
        // New addresses and removed sole references cannot occur in a victim.
        transition.visit(|ip, change| {
            let Some(mut counts) = state.addresses.counts.get(&ip).copied() else {
                debug_assert!(matches!(change, Change::Add(_)));
                tracked += 1;
                return;
            };
            match change {
                Change::Add(action) => counts.inc(action),
                Change::Remove(_) if counts.unique() => {
                    tracked -= 1;
                    return;
                }
                Change::Remove(action) => counts.dec(action),
                Change::Switch(_) if counts.unique() => return,
                Change::Switch(action) => counts.switch_to(action),
            }
            self.remaining.insert(ip, counts);
        });
        self.needed = tracked.saturating_sub(limit);
        let fits = self.select(state, protected);
        self.remaining.clear();
        self.pending.clear();
        self.deferred.clear();
        if !fits { self.targets.clear(); }
        if self.pending.capacity() > MAX_RETAINED_CAPACITY { self.pending = HashMap::new(); }
        if self.remaining.capacity() > MAX_RETAINED_CAPACITY { self.remaining = HashMap::new(); }
        if self.deferred.capacity() > MAX_RETAINED_CAPACITY { self.deferred = Vec::new(); }
        if !fits && self.targets.capacity() > MAX_RETAINED_CAPACITY { self.targets = Vec::new(); }
        fits
    }

    fn counts(&self, state: &OffloadDesiredState, ip: &IpAddr) -> IpActionCounts {
        self.remaining.get(ip).copied().unwrap_or_else(|| state.addresses.counts[ip])
    }

    fn needs(&self, ip: &IpAddr) -> bool {
        self.needed != 0 && usize::from(ip.is_ipv6()) == self.family
    }

    fn fit<'a>(
        &self, state: &OffloadDesiredState, action: RoutingAction,
        ips: impl Iterator<Item = &'a IpAddr>,
    ) -> Fit {
        let mut fit = Fit::Skip;
        for ip in ips {
            // A proxy sharing even one direct address must stay in the cache.
            let counts = self.counts(state, ip);
            if action == RoutingAction::Proxy && counts.direct != 0 {
                return Fit::Skip;
            }
            if self.needs(ip) {
                if counts.unique() {
                    fit = Fit::Free;
                    if action == RoutingAction::Direct { break; }
                } else if matches!(fit, Fit::Skip) {
                    fit = Fit::Deferred;
                }
            }
        }
        fit
    }

    // A deferred owner becomes eligible only when it owns the last reference
    // to an address. A previously eligible proxy cannot gain direct sharers
    // during eviction, since this phase only removes references.
    fn select_deferred(&mut self, state: &OffloadDesiredState) {
        let mut ready = BTreeSet::new();
        let mut pending = take(&mut self.pending);
        for (index, target) in self.deferred.iter().enumerate() {
            target.visit(state, |ip| {
                if !self.needs(&ip) { return; }
                if self.counts(state, &ip).unique() {
                    ready.insert((0usize, index));
                } else {
                    // XOR one-based indices to cancel each removed owner.
                    // Read the result only at count one: zero means the
                    // surviving owner isn't in the deferred list.
                    *pending.entry(ip).or_default() ^= index + 1;
                }
            });
        }
        while let Some((pass, index)) = ready.pop_first() {
            let target = self.deferred[index].clone();
            self.accept(state, target.clone());
            if self.needed == 0 { break; }
            target.visit(state, |ip| {
                let Some(slot) = pending.get_mut(&ip) else { return; };
                *slot ^= index + 1;
                let Some(next) = slot.checked_sub(1) else { return; };
                if self.counts(state, &ip).unique() {
                    // Preserve forward LRU scans. Earlier candidates get
                    // another chance on the next pass, later ones immediately.
                    ready.insert((pass + usize::from(next < index), next));
                }
            });
        }
        self.pending = pending;
    }

    fn remove(&mut self, state: &OffloadDesiredState, ip: IpAddr, action: RoutingAction) {
        let counts = self.counts(state, &ip);
        if counts.unique() {
            if self.needs(&ip) { self.needed -= 1; }
        } else {
            self.remaining.entry(ip).or_insert(counts).dec(action);
        }
    }

    fn accept(&mut self, state: &OffloadDesiredState, target: Target) {
        match &target {
            Target::Domain(key) => {
                if self.quota == Quota::Domain { self.quota = Quota::None; }
                let owner = state.domain_owners.peek(key).unwrap();
                let action = owner.effective_action();
                for &ip in owner.ips() { self.remove(state, ip, action); }
            }
            Target::DirectIp(ip) => {
                if self.quota == Quota::DirectIp { self.quota = Quota::None; }
                let owner = state.direct_ip_owners.peek(ip).unwrap();
                self.remove(state, *ip, owner.policy.action);
            }
        }
        self.targets.push(target);
    }

    fn select(&mut self, state: &OffloadDesiredState, protected: Option<&DomainKey>) -> bool {
        let domains = || state.domain_owners.iter().rev()
            .filter(|(key, _)| Some(*key) != protected);
        let mut dom_iter = domains().peekable();
        let mut ip_iter = state.direct_ip_owners.iter().rev().peekable();

        // Prefer victims that satisfy both quotas, otherwise merge the LRU tails.
        while self.needed != 0 {
            let pick_domain = match (dom_iter.peek(), ip_iter.peek()) {
                (Some((_, a)), Some((_, b))) => {
                    self.quota == Quota::Domain
                        || (self.quota == Quota::None && a.last_seen < b.last_seen)
                }
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            let (fit, target) = if pick_domain {
                let (key, owner) = dom_iter.next().unwrap();
                let fit = self.fit(state, owner.effective_action(), owner.ips());
                if matches!(fit, Fit::Skip) { continue; }
                (fit, Target::Domain(key.clone()))
            } else {
                let (ip, owner) = ip_iter.next().unwrap();
                (self.fit(state, owner.policy.action, [ip].into_iter()), Target::DirectIp(*ip))
            };
            match fit {
                Fit::Free => self.accept(state, target),
                Fit::Deferred => self.deferred.push(target),
                Fit::Skip => {}
            }
        }

        if self.needed != 0 && !self.deferred.is_empty() && !self.targets.is_empty() {
            self.select_deferred(state);
        }
        if self.needed != 0 { return false; }

        // An outstanding quota means no victim of that kind has been selected.
        let target = match self.quota {
            Quota::None => return true,
            Quota::Domain => domains().find(|(_, owner)| {
                owner.effective_action() == RoutingAction::Direct
                    || owner.ips().all(|ip| self.counts(state, ip).direct == 0)
            }).map(|(key, _)| Target::Domain(key.clone())),
            Quota::DirectIp => state.direct_ip_owners.iter().rev().find(|(ip, owner)| {
                owner.policy.action == RoutingAction::Direct || self.counts(state, ip).direct == 0
            }).map(|(&ip, _)| Target::DirectIp(ip)),
        };
        if let Some(target) = target {
            self.targets.push(target);
            true
        } else {
            false
        }
    }
}

impl OffloadDesiredState {
    pub(super) fn commit_evictions(&mut self, affected: &mut HashSet<IpAddr>) {
        if self.eviction.targets.is_empty() { return; }
        let mut targets = take(&mut self.eviction.targets);
        for target in targets.drain(..) {
            match target {
                Target::Domain(key) => self.evict_domain_owner(&key, affected),
                Target::DirectIp(ip) => self.evict_direct_ip_owner(ip, affected),
            }
        }
        if targets.capacity() <= MAX_RETAINED_CAPACITY { self.eviction.targets = targets; }
    }
}
