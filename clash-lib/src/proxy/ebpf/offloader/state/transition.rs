//! A single sorted address-family replacement, shared by planning and commit.
use std::{cmp::Ordering, net::IpAddr, slice};

use super::{DomainOwner, FamilyState, RoutingAction};

pub(super) enum Change {
    Add(RoutingAction),
    Remove(RoutingAction),
    Switch(RoutingAction),
}

pub(super) struct Transition<'a> {
    previous: &'a [IpAddr],
    incoming: &'a [IpAddr],
    other: &'a [IpAddr],
    before: RoutingAction,
    pub(super) action: RoutingAction,
}

impl<'a> Transition<'a> {
    pub(super) fn single(ip: &'a IpAddr, action: RoutingAction) -> Self {
        Self {
            previous: &[], incoming: slice::from_ref(ip), other: &[],
            before: action, action,
        }
    }

    pub(super) fn domain(
        owner: Option<&'a DomainOwner>, family: usize, incoming: &'a FamilyState,
    ) -> Self {
        let mut action = incoming.policy.action;
        if let Some(owner) = owner
            && let Some(other) = &owner.families[1 - family]
            && other.policy.action == RoutingAction::Proxy
        {
            action = RoutingAction::Proxy;
        }
        Self {
            previous: owner.map_or(&[], |o| o.family_ips(family)),
            incoming: &incoming.ips,
            other: owner.map_or(&[], |o| o.family_ips(1 - family)),
            before: owner.map_or(action, DomainOwner::effective_action),
            action,
        }
    }

    pub(super) fn may_grow_past(&self, free: usize) -> bool {
        if self.incoming.len() <= free { return false; }
        if self.incoming.len() >= self.previous.len() {
            return self.previous != self.incoming;
        }
        // A strict subset can only release addresses, even at capacity.
        let mut old = self.previous.iter();
        self.incoming.iter().any(|ip| !old.any(|previous| previous == ip))
    }

    pub(super) fn visit(&self, mut record: impl FnMut(IpAddr, Change)) {
        let switched = self.before != self.action;
        let (mut old, mut new) = (self.previous, self.incoming);
        while let (Some((&a, rest_a)), Some((&b, rest_b))) =
            (old.split_first(), new.split_first())
        {
            match a.cmp(&b) {
                Ordering::Less => {
                    record(a, Change::Remove(self.before));
                    old = rest_a;
                }
                Ordering::Greater => {
                    record(b, Change::Add(self.action));
                    new = rest_b;
                }
                Ordering::Equal => {
                    if switched { record(a, Change::Switch(self.action)); }
                    old = rest_a;
                    new = rest_b;
                }
            }
        }
        for &ip in old { record(ip, Change::Remove(self.before)); }
        for &ip in new { record(ip, Change::Add(self.action)); }
        if switched {
            for &ip in self.other { record(ip, Change::Switch(self.action)); }
        }
    }
}
