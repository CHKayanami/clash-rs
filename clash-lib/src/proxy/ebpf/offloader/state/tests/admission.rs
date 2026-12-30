use super::*;

#[test]
fn rejected_update_preserves_recency_across_owner_types() {
    let mut state = OffloadDesiredState::with_limits(3, 2, 4, 2);
    let [x, y, z, raw] = [1, 2, 3, 4].map(|i| IpAddr::from([192, 0, 2, i]));
    observe(&mut state, "old", &[x], RoutingAction::Direct);
    state.observe_batch([route_ip(raw, RoutingAction::Direct, "DIRECT", true)]);
    observe(&mut state, "shared", &[x, y], RoutingAction::Direct);
    observe(&mut state, "other", &[y], RoutingAction::Direct);
    let sequence = state.sequence;

    // Only raw can be released. Two additional addresses cannot fit.
    let extra = IpAddr::from([192, 0, 2, 5]);
    observe(&mut state, "old", &[x, z, extra], RoutingAction::Direct);
    assert_eq!(state.domain_owners.peek_lru().unwrap().0.as_ref(), "old");
    assert_eq!(state.sequence, sequence);
    assert!(state.direct_ip_owners.contains(&raw));

    // Release the second reference to x, then force a merged LRU decision.
    observe(&mut state, "shared", &[y], RoutingAction::Direct);
    observe(&mut state, "new", &[z], RoutingAction::Direct);
    assert!(!state.domain_owners.contains("old"));
    assert!(state.direct_ip_owners.contains(&raw));
}

#[test]
fn oversized_dns_does_not_promote_existing_owner() {
    let mut state = OffloadDesiredState::with_limits(1, 1, 2, 1);
    let [a, b] = [1, 2].map(|i| IpAddr::from([192, 0, 2, i]));
    observe(&mut state, "old", &[a], RoutingAction::Direct);
    observe(&mut state, "recent", &[a], RoutingAction::Direct);
    observe(&mut state, "old", &[a, b], RoutingAction::Direct);
    observe(&mut state, "new", &[a], RoutingAction::Direct);
    assert!(!state.domain_owners.contains("old"));
    assert!(state.domain_owners.contains("recent"));
}

fn assert_consistent(state: &OffloadDesiredState) {
    let mut counts = HashMap::<IpAddr, (u16, u16)>::new();
    let mut count = |ip, action| {
        let pair = counts.entry(ip).or_default();
        match action {
            RoutingAction::Direct => pair.0 += 1,
            RoutingAction::Proxy => pair.1 += 1,
        }
    };
    let mut last = u64::MAX;
    for (_, owner) in state.domain_owners.iter() {
        assert!(owner.last_seen < last);
        last = owner.last_seen;
        for (family, item) in owner.families.iter().enumerate() {
            let Some(item) = item else { continue; };
            assert!(item.ips.windows(2).all(|w| w[0] < w[1]));
            for &ip in &item.ips {
                assert_eq!(usize::from(ip.is_ipv6()), family);
                count(ip, owner.effective_action());
            }
        }
    }
    last = u64::MAX;
    for (&ip, owner) in state.direct_ip_owners.iter() {
        assert!(owner.last_seen < last);
        last = owner.last_seen;
        count(ip, owner.policy.action);
    }
    assert!(state.domain_owners.len() <= state.max_domain_owners);
    assert!(state.direct_ip_owners.len() <= state.max_direct_ip_owners);
    assert!(state.addresses.tracked[0] <= state.max_v4_ips);
    assert!(state.addresses.tracked[1] <= state.max_v6_ips);
    let v4 = counts.keys().filter(|ip| ip.is_ipv4()).count();
    assert_eq!((state.addresses.tracked[0], state.addresses.tracked[1]), (v4, counts.len() - v4));
    assert_eq!(state.addresses.counts.len(), counts.len());
    assert!(state.vetoed.iter().all(|ip| counts.contains_key(ip)));
    let mut desired = HashSet::new();
    for (ip, pair) in counts {
        let actual = state.addresses.counts[&ip];
        assert_eq!((actual.direct, actual.proxy), pair, "{ip}");
        if pair.0 > 0 && pair.1 == 0 && !state.vetoed.contains(&ip) {
            desired.insert(ip);
        }
    }
    assert_eq!(state.desired, desired);
}

#[test]
fn mixed_observations_match_full_recount_after_every_update() {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    let mut rng = StdRng::seed_from_u64(42);
    let mut state = OffloadDesiredState::with_limits(9, 6, 8, 4);
    for _ in 0..10_000 {
        let old = state.desired.clone();
        state.dirty_ips.clear();
        let domain = format!("d{}", rng.random_range(0..12));
        let v6 = rng.random_bool(0.4);
        let ip = |i: u8| if v6 {
            IpAddr::V6(Ipv6Addr::from(0x2001_0db8u128 << 96 | u128::from(i)))
        } else {
            IpAddr::from([192, 0, 2, i])
        };
        let action = if rng.random_bool(0.65) {
            RoutingAction::Direct
        } else {
            RoutingAction::Proxy
        };
        let addr = ip(rng.random_range(1..16));
        match rng.random_range(0..10) {
            0 => state.reconcile_outbounds(&HashMap::from([(Arc::from("AUTO"), action)])),
            1..=3 => state.observe_batch([route_ip(addr, action, "AUTO", true)]),
            4..=6 => state.observe_batch([route_domain(&domain, addr, action, "AUTO", true)]),
            _ => {
                let ips: Vec<_> = (0..rng.random_range(1..12))
                    .map(|_| ip(rng.random_range(1..16))).collect();
                state.observe_batch(dns_observations(&domain, &ips, action, Some("AUTO"), true));
            }
        }
        assert_consistent(&state);
        assert_eq!(state.dirty_ips, old.symmetric_difference(&state.desired).copied().collect());
    }
}

#[test]
fn direct_ip_switch_at_capacity_preserves_unrelated_owners() {
    let mut state = OffloadDesiredState::with_limits(2, 1, 1, 2);
    let [shared, other] = [1, 2].map(|i| IpAddr::from([192, 0, 2, i]));
    observe(&mut state, "shared", &[shared], RoutingAction::Direct);
    state.observe_batch([route_ip(other, RoutingAction::Direct, "DIRECT", true)]);
    for action in [RoutingAction::Direct, RoutingAction::Proxy, RoutingAction::Direct] {
        state.observe_batch([route_ip(shared, action, "AUTO", true)]);
        assert_eq!(state.desired.contains(&shared), action == RoutingAction::Direct);
        assert!(state.desired.contains(&other));
        assert_consistent(&state);
    }
    state.observe_batch([route_ip(other, RoutingAction::Proxy, "AUTO", true)]);
    assert!(!state.direct_ip_owners.contains(&other));
    assert_consistent(&state);
}

#[test]
fn rejected_dual_stack_proxy_update_keeps_old_policy_and_vetoes_both_families() {
    let [x, y, z] = [1, 2, 3].map(|i| IpAddr::from([192, 0, 2, i]));
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    for incoming in [vec![x, z], vec![x, y, z]] {
        let mut state = OffloadDesiredState::with_limits(2, 1, 3, 1);
        state.observe_batch(dns_observations("dual", &[x, v6], RoutingAction::Direct,
            Some("AUTO"), true));
        observe(&mut state, "a", &[x, y], RoutingAction::Direct);
        observe(&mut state, "b", &[y], RoutingAction::Direct);
        observe(&mut state, "dual", &incoming, RoutingAction::Proxy);
        let owner = state.domain_owners.peek("dual").unwrap();
        assert_eq!(owner.family_ips(0), [x]);
        assert_eq!(owner.family_ips(1), [v6]);
        assert_eq!(owner.effective_outbound(), Some("AUTO"));
        for action in [RoutingAction::Proxy, RoutingAction::Direct] {
            state.reconcile_outbounds(&HashMap::from([(Arc::from("AUTO"), action)]));
            assert!(!state.desired.contains(&x));
            assert!(!state.desired.contains(&v6));
            assert_eq!(state.desired.contains(&y), !incoming.contains(&y));
            assert_consistent(&state);
        }
    }
}

#[test]
fn chained_shared_addresses_release_only_after_the_unique_tail() {
    const N: usize = 512;
    let mut state = OffloadDesiredState::with_limits(N + 1, 1, N + 1, 1);
    let ip = |i| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i as u32));
    for i in 0..N {
        observe(&mut state, &format!("d{i}"), &[ip(i), ip(i + 1)], RoutingAction::Direct);
    }
    observe(&mut state, "anchor", &[ip(0)], RoutingAction::Direct);
    let incoming: Vec<_> = (N + 1..=2 * N).map(ip).collect();
    observe(&mut state, "batch", &incoming, RoutingAction::Direct);
    assert!(state.domain_owners.contains("batch"));
    assert!(state.domain_owners.contains("anchor"));
    assert_eq!(state.domain_owners.len(), 2);
    assert_consistent(&state);
}

#[test]
fn deferred_candidates_keep_lru_pass_order() {
    let mut state = OffloadDesiredState::with_limits(4, 1, 4, 1);
    let [x, y, z, u, a, b, c] = [1, 2, 3, 4, 5, 6, 7]
        .map(|i| IpAddr::from([192, 0, 2, i]));
    observe(&mut state, "first", &[x], RoutingAction::Direct);
    observe(&mut state, "second", &[x, y], RoutingAction::Direct);
    observe(&mut state, "third", &[z], RoutingAction::Direct);
    observe(&mut state, "tail", &[y, z, u], RoutingAction::Direct);
    // Tail releases u. Second and third can now release y and z in this
    // pass. First becomes eligible only after its position has passed.
    observe(&mut state, "batch", &[a, b, c], RoutingAction::Direct);
    assert!(state.domain_owners.contains("first"));
    assert_eq!(state.desired, HashSet::from([x, a, b, c]));
    assert_consistent(&state);
}

#[test]
fn oversized_direct_answer_respects_proxy_in_other_family() {
    let mut state = OffloadDesiredState::with_limits(1, 1, 2, 1);
    let [x, y] = [1, 2].map(|i| IpAddr::from([192, 0, 2, i]));
    observe(&mut state, "shared", &[x], RoutingAction::Direct);
    observe(&mut state, "dual", &[IpAddr::V6(Ipv6Addr::LOCALHOST)], RoutingAction::Proxy);
    observe(&mut state, "dual", &[x, y], RoutingAction::Direct);
    assert!(!state.desired.contains(&x));
    assert_consistent(&state);
}

#[test]
fn oversized_proxy_answer_keeps_existing_proxy_ip_recoverable() {
    let mut state = OffloadDesiredState::with_limits(2, 1, 2, 1);
    let [x, y, z] = [1, 2, 3].map(|i| IpAddr::from([192, 0, 2, i]));
    observe(&mut state, "shared", &[x, y], RoutingAction::Direct);
    state.observe_batch(dns_observations("old", &[x], RoutingAction::Proxy,
        Some("AUTO"), true));
    observe(&mut state, "old", &[x, y, z], RoutingAction::Proxy);
    state.reconcile_outbounds(&HashMap::from([(Arc::from("AUTO"), RoutingAction::Direct)]));
    assert!(state.desired.contains(&x));
    assert!(!state.desired.contains(&y));
    assert_consistent(&state);
}

#[test]
fn route_limit_respects_proxy_in_other_family() {
    let mut state = OffloadDesiredState::with_limits(MAX_ROUTE_IPS_PER_FAMILY + 1, 1, 2, 1);
    let x = IpAddr::from([192, 0, 2, 1]);
    observe(&mut state, "shared", &[x], RoutingAction::Direct);
    observe(&mut state, "dual", &[IpAddr::V6(Ipv6Addr::LOCALHOST)], RoutingAction::Proxy);
    for i in 1..=MAX_ROUTE_IPS_PER_FAMILY + 1 {
        let ip = IpAddr::from([192, 0, 2, i as u8]);
        state.observe_batch([route_domain("dual", ip, RoutingAction::Direct, "DIRECT", true)]);
    }
    assert!(!state.domain_owners.peek("dual").unwrap().family_ips(0).contains(&x));
    assert!(!state.desired.contains(&x));
    assert_consistent(&state);
}
