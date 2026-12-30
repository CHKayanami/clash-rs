use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use super::{
    DEFAULT_MAX_DOMAIN_OWNERS, DEFAULT_MAX_V4_IPS, DEFAULT_MAX_V6_IPS,
    Change, DnsObservation, MAX_ROUTE_IPS_PER_FAMILY, Observation, OffloadDesiredState,
    Policy, RouteDomainObservation, RouteIpObservation,
};
use crate::config::def::RunMode;
use crate::proxy::ebpf::offloader::{DomainKey, RoutingAction};

impl OffloadDesiredState {
    fn observe_batch(&mut self, observations: impl IntoIterator<Item = Observation>) {
        let mut affected = HashSet::new();
        for observation in observations {
            self.observe(observation, &mut affected);
        }
        self.recompute_ips(affected);
    }
}

fn domain_key(domain: &str) -> DomainKey {
    domain.into()
}

fn dns_observations(
    domain: &str,
    ips: &[IpAddr],
    action: RoutingAction,
    outbound: Option<&str>,
    rule_offloadable: bool,
) -> Vec<Observation> {
    let mut by_family: [Vec<IpAddr>; 2] = [Vec::new(), Vec::new()];
    for &ip in ips {
        by_family[usize::from(ip.is_ipv6())].push(ip);
    }
    let policy = Policy::new(action, outbound.map(Arc::from), rule_offloadable);
    let domain: DomainKey = domain.into();
    by_family
        .into_iter()
        .enumerate()
        .filter(|(_, list)| !list.is_empty())
        .map(|(family, list)| {
            Observation::Dns(DnsObservation {
                domain: domain.clone(),
                family,
                ips: list,
                policy: policy.clone(),
            })
        })
        .collect()
}

fn observe(
    state: &mut OffloadDesiredState,
    domain: &str,
    ips: &[IpAddr],
    action: RoutingAction,
) {
    state.observe_batch(dns_observations(domain, ips, action, None, true));
}

fn route_domain(
    domain: &str,
    ip: IpAddr,
    action: RoutingAction,
    outbound: &str,
    rule_offloadable: bool,
) -> Observation {
    Observation::RouteDomain(RouteDomainObservation {
        domain: domain.into(),
        ip,
        policy: Policy::new(action, Some(outbound.into()), rule_offloadable),
    })
}

fn route_ip(
    ip: IpAddr,
    action: RoutingAction,
    outbound: &str,
    rule_offloadable: bool,
) -> Observation {
    Observation::RouteIp(RouteIpObservation {
        ip,
        policy: Policy::new(action, Some(outbound.into()), rule_offloadable),
    })
}

#[test]
fn state_changes_only_when_direct_status_changes() {
    let mut state = OffloadDesiredState::new();
    let ip: IpAddr = "1.2.3.4".parse().unwrap();
    observe(&mut state, "a.com", &[ip], RoutingAction::Direct);
    assert!(state.desired.contains(&ip));
    assert!(state.dirty_ips.remove(&ip));
    observe(&mut state, "a.com", &[ip], RoutingAction::Direct);
    assert!(state.dirty_ips.is_empty());
    observe(&mut state, "b.com", &[ip], RoutingAction::Proxy);
    assert!(!state.desired.contains(&ip));
    assert!(state.dirty_ips.remove(&ip));
    observe(&mut state, "b.com", &[ip], RoutingAction::Proxy);
    assert!(state.dirty_ips.is_empty());
    observe(&mut state, "b.com", &[ip], RoutingAction::Direct);
    assert!(state.desired.contains(&ip));
    assert!(state.dirty_ips.contains(&ip));
}

#[test]
fn repeated_reordered_dns_answers_reuse_owner_state() {
    let mut state = OffloadDesiredState::new();
    let a: IpAddr = "1.1.1.1".parse().unwrap();
    let b: IpAddr = "2.2.2.2".parse().unwrap();
    observe(&mut state, "a.com", &[b, a, a], RoutingAction::Direct);
    assert_eq!(state.addresses.tracked[0], 2);
    assert_eq!(state.addresses.counts.get(&a).unwrap().direct, 1);
    state.dirty_ips.clear();
    let last_seen = state.domain_owners.peek(&domain_key("a.com")).unwrap().last_seen;

    observe(&mut state, "a.com", &[a, b], RoutingAction::Direct);
    assert!(state.dirty_ips.is_empty());
    assert_eq!(state.addresses.tracked[0], 2);
    assert_eq!(state.addresses.counts.get(&a).unwrap().direct, 1);
    assert!(state.domain_owners.peek(&domain_key("a.com")).unwrap().last_seen > last_seen);
}

#[test]
fn address_changes_and_families_are_independent() {
    let mut state = OffloadDesiredState::new();
    let v4a: IpAddr = "1.2.3.4".parse().unwrap();
    let v4b: IpAddr = "1.2.3.5".parse().unwrap();
    let v6: IpAddr = "2001:db8::1".parse().unwrap();
    observe(&mut state, "a.com", &[v4a], RoutingAction::Direct);
    state.dirty_ips.clear();
    observe(&mut state, "a.com", &[v6], RoutingAction::Direct);
    assert!(state.desired.contains(&v4a));
    assert!(state.desired.contains(&v6));
    assert_eq!(state.dirty_ips, HashSet::from([v6]));
    state.dirty_ips.clear();
    observe(&mut state, "a.com", &[v4b], RoutingAction::Direct);
    assert!(!state.desired.contains(&v4a));
    assert!(state.desired.contains(&v4b));
    assert!(state.desired.contains(&v6));
    assert_eq!(state.dirty_ips, HashSet::from([v4a, v4b]));
}

#[test]
fn capacity_evicts_oldest_observation_without_ttl() {
    let mut state = OffloadDesiredState::with_capacity(2, 2, 2);
    let a: IpAddr = "1.1.1.1".parse().unwrap();
    let b: IpAddr = "2.2.2.2".parse().unwrap();
    let c: IpAddr = "3.3.3.3".parse().unwrap();
    observe(&mut state, "a.com", &[a], RoutingAction::Direct);
    observe(&mut state, "b.com", &[b], RoutingAction::Direct);
    observe(&mut state, "a.com", &[a], RoutingAction::Direct);
    state.dirty_ips.clear();
    observe(&mut state, "c.com", &[c], RoutingAction::Direct);
    assert!(state.desired.contains(&a));
    assert!(!state.desired.contains(&b));
    assert!(state.desired.contains(&c));
    assert_eq!(state.dirty_ips, HashSet::from([b, c]));
}

#[test]
fn ipv6_capacity_is_independent_of_ipv4() {
    let mut state = OffloadDesiredState::with_capacity(2, 1, 3);
    let v4: IpAddr = "1.1.1.1".parse().unwrap();
    let v6a: IpAddr = "2001:db8::1".parse().unwrap();
    let v6b: IpAddr = "2001:db8::2".parse().unwrap();
    observe(&mut state, "a.com", &[v6a], RoutingAction::Direct);
    observe(&mut state, "b.com", &[v4], RoutingAction::Direct);
    observe(&mut state, "c.com", &[v6b], RoutingAction::Direct);
    assert!(!state.desired.contains(&v6a));
    assert!(state.desired.contains(&v4));
    assert!(state.desired.contains(&v6b));
}

#[test]
fn shared_ip_capacity_skips_oldest_owner_when_it_cannot_release_ip() {
    let mut state = OffloadDesiredState::with_capacity(2, 2, 3);
    let shared: IpAddr = "1.1.1.1".parse().unwrap();
    let old_unique: IpAddr = "2.2.2.2".parse().unwrap();
    let new_unique: IpAddr = "3.3.3.3".parse().unwrap();
    observe(&mut state, "a.com", &[shared], RoutingAction::Direct);
    observe(&mut state, "b.com", &[shared, old_unique], RoutingAction::Direct);
    state.dirty_ips.clear();

    observe(&mut state, "c.com", &[new_unique], RoutingAction::Direct);
    assert!(state.domain_owners.contains(&domain_key("a.com")));
    assert!(!state.domain_owners.contains(&domain_key("b.com")));
    assert!(state.domain_owners.contains(&domain_key("c.com")));
    assert!(state.desired.contains(&shared));
    assert!(!state.desired.contains(&old_unique));
    assert!(state.desired.contains(&new_unique));
    assert_eq!(state.dirty_ips, HashSet::from([old_unique, new_unique]));
    assert_eq!(state.addresses.tracked[0], 2);
}

#[test]
fn shared_ip_capacity_rejects_new_owner_without_cascading() {
    let mut state = OffloadDesiredState::with_capacity(1, 1, 3);
    let shared: IpAddr = "1.1.1.1".parse().unwrap();
    let new_ip: IpAddr = "2.2.2.2".parse().unwrap();
    observe(&mut state, "a.com", &[shared], RoutingAction::Direct);
    observe(&mut state, "b.com", &[shared], RoutingAction::Direct);
    state.dirty_ips.clear();

    observe(&mut state, "c.com", &[new_ip], RoutingAction::Direct);
    assert!(state.domain_owners.contains(&domain_key("a.com")));
    assert!(state.domain_owners.contains(&domain_key("b.com")));
    assert!(!state.domain_owners.contains(&domain_key("c.com")));
    assert_eq!(state.desired, HashSet::from([shared]));
    assert!(state.dirty_ips.is_empty());
    assert_eq!(state.addresses.tracked[0], 1);
}

#[test]
fn missing_or_zero_action_count_does_not_underflow() {
    let mut state = OffloadDesiredState::new();
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    state.addresses.apply(ip, Change::Remove(RoutingAction::Direct));
    assert!(state.addresses.counts.is_empty());
    assert_eq!(state.addresses.tracked[0], 0);

    state.addresses.apply(ip, Change::Add(RoutingAction::Direct));
    state.addresses.apply(ip, Change::Remove(RoutingAction::Proxy));
    assert_eq!(state.addresses.counts.get(&ip).unwrap().direct, 1);
    assert_eq!(state.addresses.counts.get(&ip).unwrap().proxy, 0);
    assert_eq!(state.addresses.tracked[0], 1);

    state.addresses.apply(ip, Change::Remove(RoutingAction::Direct));
    assert!(state.addresses.counts.is_empty());
    assert_eq!(state.addresses.tracked[0], 0);
}

#[test]
fn dns_update_only_touches_changed_addresses() {
    let mut state = OffloadDesiredState::new();
    let [shared, retained, added, v6]: [IpAddr; 4] =
        ["1.1.1.1", "1.1.1.2", "1.1.1.3", "2001:db8::1"]
            .map(|ip| ip.parse().unwrap());
    observe(&mut state, "a.com", &[shared, retained, v6], RoutingAction::Direct);
    observe(&mut state, "b.com", &[shared], RoutingAction::Direct);
    state.dirty_ips.clear();

    let mut affected = HashSet::new();
    state.observe(
        Observation::Dns(DnsObservation {
            domain: "a.com".into(),
            family: 0,
            ips: vec![added, retained],
            policy: Policy::new(RoutingAction::Direct, None, true),
        }),
        &mut affected,
    );

    assert_eq!(affected, HashSet::from([shared, added]));
    assert_eq!(state.addresses.counts[&shared].direct, 1);
    let owner = state.domain_owners.peek(&domain_key("a.com")).unwrap();
    assert_eq!(owner.family_ips(0), [retained, added]);
    assert_eq!(owner.family_ips(1), [v6]);
    state.recompute_ips(affected);
    assert_eq!(state.dirty_ips, HashSet::from([added]));
}

#[test]
fn rejected_update_restores_existing_domain() {
    let mut state = OffloadDesiredState::with_capacity(1, 1, 3);
    let shared: IpAddr = "1.1.1.1".parse().unwrap();
    let new_ip: IpAddr = "2.2.2.2".parse().unwrap();
    let v6: IpAddr = "2001:db8::1".parse().unwrap();
    observe(&mut state, "a.com", &[shared], RoutingAction::Direct);
    observe(&mut state, "b.com", &[shared, v6], RoutingAction::Direct);
    state.dirty_ips.clear();

    observe(&mut state, "b.com", &[shared, new_ip], RoutingAction::Direct);
    assert_eq!(state.desired, HashSet::from([shared, v6]));
    assert!(state.domain_owners.contains(&domain_key("a.com")));
    assert!(state.domain_owners.contains(&domain_key("b.com")));
    assert!(!state.domain_owners.peek(&domain_key("b.com")).unwrap().family_ips(0).contains(&new_ip));
    assert_eq!(state.domain_owners.peek(&domain_key("b.com")).unwrap().family_ips(1), [v6]);
    assert_eq!(state.addresses.counts[&shared].direct, 2);
    assert_eq!(state.addresses.counts[&v6].direct, 1);
    assert_eq!(state.addresses.tracked[0], 1);
    assert!(state.dirty_ips.is_empty());
}

#[test]
fn large_domain_can_replace_multiple_small_domains() {
    let mut state = OffloadDesiredState::with_capacity(3, 3, 4);
    let old: [IpAddr; 3] =
        ["1.1.1.1", "1.1.1.2", "1.1.1.3"].map(|ip| ip.parse().unwrap());
    let new: [IpAddr; 3] =
        ["2.2.2.1", "2.2.2.2", "2.2.2.3"].map(|ip| ip.parse().unwrap());
    for (domain, ip) in ["a.com", "b.com", "c.com"].into_iter().zip(old) {
        observe(&mut state, domain, &[ip], RoutingAction::Direct);
    }
    state.dirty_ips.clear();

    observe(&mut state, "large.com", &new, RoutingAction::Direct);
    assert_eq!(state.total_owners(), 1);
    assert!(state.domain_owners.contains(&domain_key("large.com")));
    assert_eq!(state.desired, HashSet::from(new));
    assert_eq!(state.addresses.tracked[0], 3);
    assert_eq!(state.dirty_ips.len(), 6);
}

#[test]
fn oversized_domain_is_rejected_without_evictions() {
    let mut state = OffloadDesiredState::with_capacity(2, 2, 3);
    let old: IpAddr = "1.1.1.1".parse().unwrap();
    let new: [IpAddr; 3] =
        ["2.2.2.1", "2.2.2.2", "2.2.2.3"].map(|ip| ip.parse().unwrap());
    observe(&mut state, "old.com", &[old], RoutingAction::Direct);
    state.dirty_ips.clear();

    observe(&mut state, "large.com", &new, RoutingAction::Direct);
    assert_eq!(state.total_owners(), 1);
    assert!(state.domain_owners.contains(&domain_key("old.com")));
    assert_eq!(state.desired, HashSet::from([old]));
    assert_eq!(state.addresses.tracked[0], 1);
    assert!(state.dirty_ips.is_empty());
}

#[test]
fn ip_capacity_evicts_oldest_before_newer_larger_owner() {
    let mut state = OffloadDesiredState::with_capacity(4, 4, 5);
    let old: IpAddr = "1.1.1.1".parse().unwrap();
    let newer: [IpAddr; 2] =
        ["2.2.2.1", "2.2.2.2"].map(|ip| ip.parse().unwrap());
    let filler: IpAddr = "3.3.3.3".parse().unwrap();
    let incoming: [IpAddr; 2] =
        ["4.4.4.1", "4.4.4.2"].map(|ip| ip.parse().unwrap());
    observe(&mut state, "old.com", &[old], RoutingAction::Direct);
    observe(&mut state, "newer.com", &newer, RoutingAction::Direct);
    observe(&mut state, "filler.com", &[filler], RoutingAction::Direct);

    observe(&mut state, "incoming.com", &incoming, RoutingAction::Direct);
    assert!(!state.domain_owners.contains(&domain_key("old.com")));
    assert!(!state.domain_owners.contains(&domain_key("newer.com")));
    assert!(state.domain_owners.contains(&domain_key("filler.com")));
    assert!(state.domain_owners.contains(&domain_key("incoming.com")));
}

#[test]
fn shared_proxy_veto_survives_owner_pressure_and_queries() {
    let mut state = OffloadDesiredState::with_capacity(3, 3, 2);
    let ip = IpAddr::from([1, 1, 1, 1]);
    observe(&mut state, "proxy.com", &[ip], RoutingAction::Proxy);
    observe(&mut state, "direct.com", &[ip], RoutingAction::Direct);
    state.query_domain("proxy.com", RunMode::Rule).unwrap();
    observe(&mut state, "new.com", &[ip], RoutingAction::Direct);
    assert!(state.domain_owners.contains("proxy.com"));
    assert!(!state.desired.contains(&ip));
    assert_eq!(state.addresses.tracked[0], 1);
}

#[test]
fn rejected_proxy_still_withdraws_shared_direct_address() {
    let mut state = OffloadDesiredState::with_capacity(1, 1, 3);
    let ip = IpAddr::from([1, 1, 1, 1]);
    let other = IpAddr::from([2, 2, 2, 2]);
    observe(&mut state, "direct.com", &[ip], RoutingAction::Direct);
    state.applied.insert(ip);
    state.dirty_ips.clear();
    observe(&mut state, "proxy.com", &[ip, other], RoutingAction::Proxy);
    assert!(!state.desired.contains(&ip));
    assert!(state.dirty_ips.contains(&ip));
    state.applied.clear();
    assert_eq!(state.query_ip(ip, RunMode::Rule, "none").effective_status, "vetoed");
    observe(&mut state, "direct.com", &[other], RoutingAction::Direct);
    assert!(state.vetoed.is_empty());
}

#[test]
fn full_dual_stack_cache_evicts_only_one_cold_owner_per_insert() {
    let mut state = OffloadDesiredState::new();
    for i in 0..DEFAULT_MAX_DOMAIN_OWNERS + 256 {
        let n = i as u32 * 2 + 1;
        let ips = [
            IpAddr::from(n.to_be_bytes()),
            IpAddr::from((n + 1).to_be_bytes()),
            IpAddr::from((n as u128).to_be_bytes()),
            IpAddr::from(((n + 1) as u128).to_be_bytes()),
        ];
        observe(&mut state, &format!("d{i}.com"), &ips, RoutingAction::Direct);
        if i >= DEFAULT_MAX_DOMAIN_OWNERS {
            assert_eq!(state.addresses.tracked[0], DEFAULT_MAX_V4_IPS);
            assert_eq!(state.addresses.tracked[1], DEFAULT_MAX_V6_IPS);
            assert_eq!(state.total_owners(), DEFAULT_MAX_DOMAIN_OWNERS);
        }
    }
    assert!(!state.domain_owners.contains("d255.com"));
    assert!(state.domain_owners.contains("d256.com"));
}

#[test]
fn large_domain_replaces_shared_and_unique_small_domains() {
    let mut state = OffloadDesiredState::with_capacity(3, 3, 4);
    let shared: IpAddr = "1.1.1.1".parse().unwrap();
    let second: IpAddr = "1.1.1.2".parse().unwrap();
    let third: IpAddr = "1.1.1.3".parse().unwrap();
    let new: [IpAddr; 3] =
        ["2.2.2.1", "2.2.2.2", "2.2.2.3"].map(|ip| ip.parse().unwrap());
    observe(&mut state, "a.com", &[shared], RoutingAction::Direct);
    observe(&mut state, "b.com", &[shared, second], RoutingAction::Direct);
    observe(&mut state, "c.com", &[third], RoutingAction::Direct);

    observe(&mut state, "large.com", &new, RoutingAction::Direct);
    assert_eq!(state.total_owners(), 1);
    assert!(state.domain_owners.contains(&domain_key("large.com")));
    assert_eq!(state.desired, HashSet::from(new));
    assert_eq!(state.addresses.tracked[0], 3);
}

#[test]
fn owner_only_limit_evicts_oldest_when_capacity_is_small() {
    let mut state = OffloadDesiredState::with_capacity(10, 10, 2);
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    observe(&mut state, "a.com", &[ip], RoutingAction::Direct);
    observe(&mut state, "b.com", &[ip], RoutingAction::Direct);
    state.dirty_ips.clear();

    observe(&mut state, "c.com", &[ip], RoutingAction::Direct);
    assert!(!state.domain_owners.contains(&domain_key("a.com")));
    assert!(state.domain_owners.contains(&domain_key("b.com")));
    assert!(state.domain_owners.contains(&domain_key("c.com")));
    assert_eq!(state.desired, HashSet::from([ip]));
    assert!(state.dirty_ips.is_empty());
}

#[test]
fn route_domain_incrementally_merges_and_caps_per_family() {
    let mut state = OffloadDesiredState::new();
    let dns_ip: IpAddr = "1.1.1.1".parse().unwrap();
    let route_ip_addr: IpAddr = "1.1.1.2".parse().unwrap();
    observe(&mut state, "cdn.example", &[dns_ip], RoutingAction::Direct);
    state.dirty_ips.clear();

    state.observe_batch([route_domain(
        "cdn.example",
        route_ip_addr,
        RoutingAction::Direct,
        "DIRECT",
        true,
    )]);

    assert!(state.desired.contains(&dns_ip));
    assert!(state.desired.contains(&route_ip_addr));
    assert_eq!(state.dirty_ips, HashSet::from([route_ip_addr]));
    state.dirty_ips.clear();

    for i in 0..(MAX_ROUTE_IPS_PER_FAMILY + 4) {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i as u32));
        state.observe_batch([route_domain(
            "cap.example",
            ip,
            RoutingAction::Direct,
            "DIRECT",
            true,
        )]);
    }
    let cap_owner = state.domain_owners.peek(&domain_key("cap.example")).unwrap();
    assert_eq!(cap_owner.family_ips(0).len(), MAX_ROUTE_IPS_PER_FAMILY);
    let previous_first_ip = cap_owner.family_ips(0)[0];
    let lower_ip = "9.255.255.255".parse().unwrap();
    state.observe_batch([route_domain(
        "cap.example",
        lower_ip,
        RoutingAction::Direct,
        "DIRECT",
        true,
    )]);
    let cap_owner = state.domain_owners.peek(&domain_key("cap.example")).unwrap();
    assert_eq!(cap_owner.family_ips(0).len(), MAX_ROUTE_IPS_PER_FAMILY);
    assert_eq!(cap_owner.family_ips(0)[0], lower_ip);
    assert!(!cap_owner.family_ips(0).contains(&previous_first_ip));
    assert!(cap_owner.family_ips(0).is_sorted());
}

#[test]
fn route_ip_direct_and_cross_path_proxy_veto() {
    let mut state = OffloadDesiredState::new();
    let ip: IpAddr = "203.0.113.10".parse().unwrap();
    let untracked_proxy_ip: IpAddr = "203.0.113.99".parse().unwrap();

    state.observe_batch([route_ip(untracked_proxy_ip, RoutingAction::Proxy, "PROXY", true)]);
    assert!(!state.direct_ip_owners.contains(&untracked_proxy_ip));

    state.observe_batch([route_ip(ip, RoutingAction::Direct, "DIRECT", true)]);
    assert!(state.desired.contains(&ip));
    assert!(state.dirty_ips.remove(&ip));

    observe(&mut state, "blocked.example", &[ip], RoutingAction::Proxy);
    assert!(!state.desired.contains(&ip));
    assert!(state.dirty_ips.contains(&ip));
}

#[test]
fn direct_ip_quota_evicts_only_direct_ips_without_touching_domains() {
    let mut state = OffloadDesiredState::with_limits(100, 100, 10, 2);
    let dom_ip: IpAddr = "1.1.1.1".parse().unwrap();
    observe(&mut state, "keep.example", &[dom_ip], RoutingAction::Direct);

    let ip1: IpAddr = "10.0.0.1".parse().unwrap();
    let ip2: IpAddr = "10.0.0.2".parse().unwrap();
    let ip3: IpAddr = "10.0.0.3".parse().unwrap();
    for ip in [ip1, ip2, ip3] {
        state.observe_batch([route_ip(ip, RoutingAction::Direct, "DIRECT", true)]);
    }

    assert!(state.domain_owners.contains(&domain_key("keep.example")));
    assert!(!state.direct_ip_owners.contains(&ip1));
    assert!(state.direct_ip_owners.contains(&ip2));
    assert!(state.direct_ip_owners.contains(&ip3));
}

#[test]
fn reconcile_outbounds_handles_group_switches_and_preserves_unoffloadable() {
    let mut state = OffloadDesiredState::new();
    let dom_ip: IpAddr = "198.51.100.1".parse().unwrap();
    let raw_ip: IpAddr = "198.51.100.2".parse().unwrap();
    let unsafe_ip: IpAddr = "198.51.100.3".parse().unwrap();

    let mut batch = dns_observations("group.example", &[dom_ip], RoutingAction::Direct, Some("AUTO"), true);
    batch.push(route_ip(raw_ip, RoutingAction::Direct, "AUTO", true));
    batch.extend(dns_observations("port-only.example", &[unsafe_ip], RoutingAction::Proxy, Some("AUTO"), false));
    state.observe_batch(batch);
    assert!(state.desired.contains(&dom_ip));
    assert!(state.desired.contains(&raw_ip));
    assert!(!state.desired.contains(&unsafe_ip));
    state.dirty_ips.clear();

    let mut to_proxy = HashMap::new();
    to_proxy.insert(Arc::from("AUTO"), RoutingAction::Proxy);
    state.reconcile_outbounds(&to_proxy);
    assert!(!state.desired.contains(&dom_ip));
    assert!(!state.desired.contains(&raw_ip));
    assert!(!state.direct_ip_owners.contains(&raw_ip));
    assert_eq!(state.dirty_ips, HashSet::from([dom_ip, raw_ip]));
    state.dirty_ips.clear();

    let mut to_direct = HashMap::new();
    to_direct.insert(Arc::from("AUTO"), RoutingAction::Direct);
    state.reconcile_outbounds(&to_direct);
    assert!(state.desired.contains(&dom_ip));
    assert!(!state.desired.contains(&unsafe_ip));
    assert_eq!(state.dirty_ips, HashSet::from([dom_ip]));
}

#[test]
fn shared_address_capacity_evicts_across_owner_types_by_last_seen() {
    let mut state = OffloadDesiredState::with_limits(2, 2, 2, 2);
    let shared: IpAddr = "1.1.1.1".parse().unwrap();
    let ip_a: IpAddr = "2.2.2.2".parse().unwrap();
    let ip_b: IpAddr = "3.3.3.3".parse().unwrap();

    state.observe_batch([route_ip(ip_a, RoutingAction::Direct, "DIRECT", true)]);
    observe(&mut state, "mid.example", &[shared], RoutingAction::Direct);
    state.observe_batch([route_ip(ip_b, RoutingAction::Direct, "DIRECT", true)]);

    assert!(!state.direct_ip_owners.contains(&ip_a));
    assert!(state.domain_owners.contains(&domain_key("mid.example")));
    assert!(state.direct_ip_owners.contains(&ip_b));
    assert_eq!(state.total_owners(), 2);
    assert_eq!(state.addresses.tracked[0], 2);
}

#[test]
fn domain_and_direct_ip_owner_quotas_are_independent() {
    let mut state = OffloadDesiredState::with_limits(10, 10, 2, 2);
    let dom_ip_a: IpAddr = "1.1.1.1".parse().unwrap();
    let dom_ip_b: IpAddr = "1.1.1.2".parse().unwrap();
    let dom_ip_c: IpAddr = "1.1.1.3".parse().unwrap();
    let raw_ip_a: IpAddr = "2.2.2.1".parse().unwrap();
    let raw_ip_b: IpAddr = "2.2.2.2".parse().unwrap();

    observe(&mut state, "d1.example", &[dom_ip_a], RoutingAction::Direct);
    observe(&mut state, "d2.example", &[dom_ip_b], RoutingAction::Direct);
    for ip in [raw_ip_a, raw_ip_b] {
        state.observe_batch([route_ip(ip, RoutingAction::Direct, "DIRECT", true)]);
    }
    assert_eq!(state.domain_owners.len(), 2);
    assert_eq!(state.direct_ip_owners.len(), 2);

    observe(&mut state, "d3.example", &[dom_ip_c], RoutingAction::Direct);
    assert!(!state.domain_owners.contains(&domain_key("d1.example")));
    assert!(state.domain_owners.contains(&domain_key("d2.example")));
    assert!(state.domain_owners.contains(&domain_key("d3.example")));
    assert!(state.direct_ip_owners.contains(&raw_ip_a));
    assert!(state.direct_ip_owners.contains(&raw_ip_b));
    assert_eq!(state.domain_owners.len(), 2);
    assert_eq!(state.direct_ip_owners.len(), 2);
}

#[test]
fn domain_quota_eviction_can_also_satisfy_the_shared_ip_limit() {
    let mut state = OffloadDesiredState::with_limits(2, 2, 1, 1);
    let raw_ip = "1.1.1.1".parse().unwrap();
    let old_ip = "2.2.2.2".parse().unwrap();
    let new_ip = "3.3.3.3".parse().unwrap();

    state.observe_batch([route_ip(raw_ip, RoutingAction::Direct, "DIRECT", true)]);
    observe(&mut state, "old.example", &[old_ip], RoutingAction::Direct);
    state.dirty_ips.clear();

    observe(&mut state, "new.example", &[new_ip], RoutingAction::Direct);

    assert!(!state.domain_owners.contains("old.example"));
    assert!(state.domain_owners.contains("new.example"));
    assert!(state.direct_ip_owners.contains(&raw_ip));
    assert_eq!(state.desired, HashSet::from([raw_ip, new_ip]));
    assert_eq!(state.dirty_ips, HashSet::from([old_ip, new_ip]));
}

#[test]
fn direct_ip_quota_eviction_counts_toward_the_address_eviction_batch() {
    let mut state = OffloadDesiredState::with_limits(20, 1, 20, 1);
    let old_ip = IpAddr::from([192, 0, 2, 1]);
    let new_ip = IpAddr::from([192, 0, 2, 2]);

    state.observe_batch([route_ip(old_ip, RoutingAction::Direct, "DIRECT", true)]);
    for i in 1..20 {
        let ip = IpAddr::from([198, 51, 100, i]);
        observe(&mut state, &format!("d{i}.example"), &[ip], RoutingAction::Direct);
    }
    state.dirty_ips.clear();

    state.observe_batch([route_ip(new_ip, RoutingAction::Direct, "DIRECT", true)]);

    assert_eq!(state.addresses.tracked[0], 20);
    assert!(!state.direct_ip_owners.contains(&old_ip));
    assert!(state.direct_ip_owners.contains(&new_ip));
    assert!(state.domain_owners.contains("d1.example"));
    assert_eq!(state.dirty_ips, HashSet::from([old_ip, new_ip]));
}

#[test]
fn rejected_direct_ip_preserves_owner_selected_for_quota_eviction() {
    let mut state = OffloadDesiredState::with_limits(1, 2, 2, 1);
    let shared_v4 = "1.1.1.1".parse().unwrap();
    let old_v6 = "2001:db8::1".parse().unwrap();
    let new_v4 = "2.2.2.2".parse().unwrap();

    observe(&mut state, "a.example", &[shared_v4], RoutingAction::Direct);
    observe(&mut state, "b.example", &[shared_v4], RoutingAction::Direct);
    state.observe_batch([route_ip(old_v6, RoutingAction::Direct, "DIRECT", true)]);
    state.dirty_ips.clear();

    state.observe_batch([route_ip(new_v4, RoutingAction::Direct, "DIRECT", true)]);

    assert!(state.direct_ip_owners.contains(&old_v6));
    assert!(!state.direct_ip_owners.contains(&new_v4));
    assert_eq!(state.domain_owners.len(), 2);
    assert_eq!(state.desired, HashSet::from([shared_v4, old_v6]));
    assert!(state.dirty_ips.is_empty());
}

#[test]
fn query_domain_and_ip_report_exact_offload_states() {
    let mut state = OffloadDesiredState::new();
    let applied_ip: IpAddr = "1.1.1.1".parse().unwrap();
    let pending_ip: IpAddr = "2001:db8::1".parse().unwrap();
    let vetoed_ip: IpAddr = "2.2.2.2".parse().unwrap();
    let raw_ip: IpAddr = "3.3.3.3".parse().unwrap();

    let mut batch = dns_observations(
        "direct.example",
        &[applied_ip, pending_ip, vetoed_ip],
        RoutingAction::Direct,
        Some("DIRECT"),
        true,
    );
    batch.extend(dns_observations(
        "proxy.example",
        &[vetoed_ip],
        RoutingAction::Proxy,
        Some("PROXY"),
        true,
    ));
    batch.push(route_ip(raw_ip, RoutingAction::Direct, "DIRECT", true));
    state.observe_batch(batch);
    state.applied.insert(applied_ip);
    state.dirty_ips.remove(&applied_ip);

    let detail = state
        .query_domain("direct.example", RunMode::Rule)
        .expect("domain should exist");
    assert_eq!(detail.action, "direct");
    assert_eq!(detail.outbound.as_deref(), Some("DIRECT"));
    assert!(detail.rule_offloadable);
    assert_eq!(detail.ips.len(), 3);
    let status_of = |ip: IpAddr| {
        detail.ips.iter().find(|item| item.ip == ip).unwrap().status
    };
    assert_eq!(status_of(applied_ip), "applied");
    assert_eq!(status_of(pending_ip), "pending_sync");
    assert_eq!(status_of(vetoed_ip), "vetoed");
    assert!(state.query_domain("missing.example", RunMode::Rule).is_none());

    let vetoed_resp = state.query_ip(vetoed_ip, RunMode::Rule, "none");
    assert_eq!(vetoed_resp.effective_status, "vetoed");
    assert_eq!(vetoed_resp.counts.direct, 1);
    assert_eq!(vetoed_resp.counts.proxy, 1);
    assert_eq!(vetoed_resp.domain_owner_count, 2);
    assert!(vetoed_resp.direct_ip_owner.is_none());

    let raw_resp = state.query_ip(raw_ip, RunMode::Rule, "none");
    assert_eq!(raw_resp.effective_status, "pending_sync");
    assert_eq!(raw_resp.domain_owner_count, 0);
    assert_eq!(raw_resp.direct_ip_owner.as_ref().map(|o| o.action), Some("direct"));

    let global_resp = state.query_ip(pending_ip, RunMode::Global, "none");
    assert_eq!(global_resp.effective_status, "paused_global");

    let static_resp = state.query_ip(raw_ip, RunMode::Rule, "static_bypass");
    assert_eq!(static_resp.effective_status, "static_bypass");
}

#[test]
fn cold_protected_tail_does_not_stall_eviction() {
    let mut state = OffloadDesiredState::with_capacity(200, 200, 80);
    let shared = IpAddr::from([198, 51, 100, 1]);
    observe(&mut state, "direct-shared.example", &[shared], RoutingAction::Direct);
    for i in 0..70 {
        observe(&mut state, &format!("proxy-{i}.example"), &[shared], RoutingAction::Proxy);
    }
    for i in 0..9 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0100 + i));
        observe(&mut state, &format!("evictable-{i}.example"), &[ip], RoutingAction::Direct);
    }
    observe(&mut state, "direct-shared.example", &[shared], RoutingAction::Direct);
    assert_eq!(state.domain_owners.len(), 80);
    let incoming = IpAddr::from([203, 0, 113, 99]);
    observe(&mut state, "new.example", &[incoming], RoutingAction::Direct);
    assert!(state.domain_owners.contains("new.example"));
    assert!(!state.domain_owners.contains("evictable-0.example"));
    assert!(state.domain_owners.contains("direct-shared.example"));
    assert!(state.domain_owners.contains("proxy-0.example"));
    assert!(!state.desired.contains(&shared));

    let mut proxy_only = OffloadDesiredState::with_capacity(10, 10, 2);
    let p_ip = IpAddr::from([198, 51, 100, 2]);
    observe(&mut proxy_only, "p1.example", &[p_ip], RoutingAction::Proxy);
    observe(&mut proxy_only, "p2.example", &[p_ip], RoutingAction::Proxy);
    observe(&mut proxy_only, "d1.example", &[IpAddr::from([203, 0, 113, 1])], RoutingAction::Direct);
    assert!(!proxy_only.domain_owners.contains("p1.example"));
    assert!(proxy_only.domain_owners.contains("p2.example"));
    assert!(proxy_only.domain_owners.contains("d1.example"));
    assert!(!proxy_only.desired.contains(&p_ip));

    let mut dual = OffloadDesiredState::with_capacity(1, 100, 100);
    for i in 0..70u128 {
        let v6 = IpAddr::V6(Ipv6Addr::from((0x2001_0db8u128 << 96) | (i + 1)));
        observe(&mut dual, &format!("v6-{i}.example"), &[v6], RoutingAction::Direct);
    }
    let old_v4 = IpAddr::from([203, 0, 113, 1]);
    let new_v4 = IpAddr::from([203, 0, 113, 2]);
    observe(&mut dual, "old-v4.example", &[old_v4], RoutingAction::Direct);
    observe(&mut dual, "new-v4.example", &[new_v4], RoutingAction::Direct);
    assert!(!dual.domain_owners.contains("old-v4.example"));
    assert!(dual.domain_owners.contains("new-v4.example"));
    assert!(dual.desired.contains(&new_v4));
}

#[test]
fn rejected_multi_eviction_preserves_existing_owners() {
    let mut state = OffloadDesiredState::with_capacity(2, 2, 5);
    let unique_ip = IpAddr::from([203, 0, 113, 1]);
    let shared_ip = IpAddr::from([203, 0, 113, 2]);
    observe(&mut state, "unique.example", &[unique_ip], RoutingAction::Direct);
    observe(&mut state, "shared-a.example", &[shared_ip], RoutingAction::Direct);
    observe(&mut state, "shared-b.example", &[shared_ip], RoutingAction::Direct);
    state.dirty_ips.clear();

    let big_ips = [IpAddr::from([203, 0, 113, 10]), IpAddr::from([203, 0, 113, 11])];
    observe(&mut state, "big.example", &big_ips, RoutingAction::Direct);
    assert!(!state.domain_owners.contains("big.example"));
    assert!(state.domain_owners.contains("unique.example"));
    assert!(state.desired.contains(&unique_ip));
    assert!(state.dirty_ips.is_empty());
}

#[test]
fn route_domain_cap_only_vetoes_on_committed_proxy_update() {
    let shared = IpAddr::V4(Ipv4Addr::from(0x0a00_0000));
    let mut state = OffloadDesiredState::new();
    observe(&mut state, "direct.example", &[shared], RoutingAction::Direct);

    for i in 0..MAX_ROUTE_IPS_PER_FAMILY {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i as u32));
        state.observe_batch([route_domain("cap.example", ip, RoutingAction::Proxy, "AUTO", true)]);
    }
    assert!(!state.desired.contains(&shared));

    let extra = IpAddr::V4(Ipv4Addr::from(0x0a00_0100));
    state.observe_batch([route_domain("cap.example", extra, RoutingAction::Direct, "DIRECT", true)]);
    assert!(state.desired.contains(&shared));
    assert!(!state.vetoed.contains(&shared));

    let mut tight = OffloadDesiredState::with_capacity(MAX_ROUTE_IPS_PER_FAMILY, 1, 4);
    let all_ips: Vec<IpAddr> = (0..MAX_ROUTE_IPS_PER_FAMILY)
        .map(|i| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i as u32)))
        .collect();
    observe(&mut tight, "direct.example", &all_ips, RoutingAction::Direct);
    observe(&mut tight, "direct2.example", &all_ips, RoutingAction::Direct);
    for &ip in &all_ips {
        tight.observe_batch([route_domain("cap.example", ip, RoutingAction::Proxy, "AUTO", true)]);
    }
    tight.observe_batch([route_domain("cap.example", extra, RoutingAction::Proxy, "AUTO", true)]);
    tight.reconcile_outbounds(&HashMap::from([(Arc::from("AUTO"), RoutingAction::Direct)]));
    assert!(!tight.vetoed.contains(&shared));
    assert!(tight.desired.contains(&shared));
    assert!(tight.desired.contains(&all_ips[1]));
}

#[test]
fn dual_stack_per_family_policy_is_conservative_and_replaceable() {
    let mut state = OffloadDesiredState::new();
    let v4 = IpAddr::from([203, 0, 113, 10]);
    let v6: IpAddr = "2001:db8::10".parse().unwrap();

    state.observe_batch(dns_observations("dual.example", &[v4], RoutingAction::Proxy, Some("GROUP_A"), true));
    state.observe_batch(dns_observations("dual.example", &[v6], RoutingAction::Direct, Some("DIRECT"), true));
    assert!(!state.desired.contains(&v4));
    assert!(!state.desired.contains(&v6));
    assert_eq!(state.query_domain("dual.example", RunMode::Rule).unwrap().action, "proxy");

    state.reconcile_outbounds(&HashMap::from([(Arc::from("GROUP_A"), RoutingAction::Direct)]));
    assert!(state.desired.contains(&v4));
    assert!(state.desired.contains(&v6));

    state.observe_batch(dns_observations("dual.example", &[v4], RoutingAction::Proxy, Some("PROXY"), true));
    assert!(!state.desired.contains(&v4));
    assert!(!state.desired.contains(&v6));

    let v4_new = IpAddr::from([203, 0, 113, 11]);
    state.observe_batch(dns_observations("dual.example", &[v4_new], RoutingAction::Direct, Some("DIRECT"), true));
    assert!(!state.desired.contains(&v4));
    assert!(state.desired.contains(&v4_new));
    assert!(state.desired.contains(&v6));
    assert_eq!(state.query_domain("dual.example", RunMode::Rule).unwrap().action, "direct");
}

#[test]
fn evicted_shared_proxy_preserves_veto_across_group_switch() {
    let mut state = OffloadDesiredState::with_capacity(10, 10, 2);
    let shared = IpAddr::from([198, 51, 100, 42]);
    let other = IpAddr::from([203, 0, 113, 1]);
    let replacement = IpAddr::from([203, 0, 113, 2]);

    let mut batch = dns_observations("a.example", &[shared], RoutingAction::Proxy, Some("GROUP_A"), true);
    batch.extend(dns_observations("b.example", &[shared], RoutingAction::Proxy, Some("GROUP_B"), true));
    state.observe_batch(batch);

    observe(&mut state, "c.example", &[other], RoutingAction::Direct);
    assert!(!state.domain_owners.contains("a.example"));
    assert!(state.domain_owners.contains("b.example"));
    assert!(state.vetoed.contains(&shared));

    state.reconcile_outbounds(&HashMap::from([(Arc::from("GROUP_B"), RoutingAction::Direct)]));
    assert!(!state.desired.contains(&shared));
    assert_eq!(state.query_ip(shared, RunMode::Rule, "none").effective_status, "vetoed");

    observe(&mut state, "b.example", &[replacement], RoutingAction::Direct);
    assert!(!state.vetoed.contains(&shared));
    assert!(state.desired.contains(&replacement));
}

#[test]
fn full_capacity_multi_ip_eviction_stress() {
    let mut state = OffloadDesiredState::new();
    let protected_ip = IpAddr::from([198, 51, 100, 1]);
    observe(&mut state, "protected-direct.example", &[protected_ip], RoutingAction::Direct);
    for i in 0..128 {
        observe(
            &mut state,
            &format!("protected-proxy-{i}.example"),
            &[protected_ip],
            RoutingAction::Proxy,
        );
    }
    // Fill all remaining 8063 domain slots and all 16384 IPv4 slots:
    // 1 protected + 257 * 3 + 7806 * 2 = 16384 IPv4 addresses.
    let fill = DEFAULT_MAX_DOMAIN_OWNERS - 129;
    let extra_ip_domains = DEFAULT_MAX_V4_IPS - 1 - fill * 2;
    let mut next_ip = 0x0a00_0000u32;
    for i in 0..fill {
        let count = if i < extra_ip_domains { 3 } else { 2 };
        let ips: Vec<IpAddr> = (0..count)
            .map(|_| {
                let ip = IpAddr::V4(Ipv4Addr::from(next_ip));
                next_ip += 1;
                ip
            })
            .collect();
        observe(&mut state, &format!("fill-{i}.example"), &ips, RoutingAction::Direct);
    }
    observe(&mut state, "protected-direct.example", &[protected_ip], RoutingAction::Direct);
    assert_eq!(state.domain_owners.len(), DEFAULT_MAX_DOMAIN_OWNERS);
    assert_eq!(state.addresses.tracked[0], DEFAULT_MAX_V4_IPS);

    for round in 0..64u32 {
        let base = 0x6400_0000u32 + round * 16;
        let batch: Vec<IpAddr> = (0..8)
            .map(|j| IpAddr::V4(Ipv4Addr::from(base + j)))
            .collect();
        let multi = format!("multi-{round}.example");
        let single = format!("single-{round}.example");
        let single_ip = IpAddr::V4(Ipv4Addr::from(base + 8));

        observe(&mut state, &multi, &batch, RoutingAction::Direct);
        assert!(state.domain_owners.contains(&domain_key(&multi)));
        assert!(batch.iter().all(|ip| state.desired.contains(ip)));

        observe(&mut state, &single, &[single_ip], RoutingAction::Direct);
        assert!(state.domain_owners.contains(&domain_key(&single)));
        assert!(state.desired.contains(&single_ip));

        assert!(state.domain_owners.len() <= DEFAULT_MAX_DOMAIN_OWNERS);
        assert!(state.addresses.tracked[0] <= DEFAULT_MAX_V4_IPS);
        assert!(!state.desired.contains(&protected_ip));
    }
    assert!(state.domain_owners.contains("protected-proxy-0.example"));
    assert!(state.domain_owners.contains("protected-direct.example"));
}

mod admission;
