use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use super::{
    *,
    inventory::{PortInventory, ms_to_us},
    snapshot::TOP_PORTS_SNAPSHOT_LIMIT,
};
use futures::FutureExt;
use crate::{
    app::ecmp::{
        EcmpManager,
        config::{EcmpOption, EcmpStrategy, GlobalEcmpConfig, QUIC_PLAN, TCP_PLAN},
        planner::MAINTENANCE_EXPLORE,
        quality::PORT_REFRESH_SECS,
    },
    proxy::utils::HandshakeMetrics,
};

fn test_target(cooldown_secs: u64, port_range: Option<&str>) -> Arc<EcmpTarget> {
    let mut global = GlobalEcmpConfig::default();
    global.cooldown_secs = cooldown_secs;
    let opt = EcmpOption {
        enabled: true,
        stock: Some(8),
        port_range: port_range.map(ToOwned::to_owned),
        ..Default::default()
    };
    let cfg = Arc::new(opt.resolve(&global).unwrap());
    EcmpTarget::new(
        "test-node".to_string(),
        "127.0.0.1".to_string(),
        443,
        cfg,
        Arc::new(LocalPortGuard::new()),
        Arc::new(LocalIpCache::new()),
        Arc::new(Notify::new()),
    )
}

fn start_test_probe(target: &EcmpTarget, port: u16, kind: ProbeKind) -> ScheduledProbe {
    let mut inner = target.inner.lock();
    assert!(target.guard.try_acquire(false, port));
    assert!(inner.ports.reserved.insert(port));
    inner.batch.open = true;
    inner.batch.inflight += 1;
    ScheduledProbe { port, kind, scope_gen: inner.scope_gen }
}

#[test]
fn ready_port_entry_ordering_is_strict_total_and_transitive() {
    let a = ReadyPortEntry {
        port: 61001,
        rtt_us: 1000,
        measured_rel: 10,
    };
    let b = ReadyPortEntry {
        port: 61002,
        rtt_us: 1080,
        measured_rel: 20,
    };
    let c = ReadyPortEntry {
        port: 61003,
        rtt_us: 1160,
        measured_rel: 30,
    };
    // B and A are in the same 100us bucket (10), B is newer => B < A.
    assert!(b < a);
    // C is in bucket 11 => A < C and B < C (no cycle!).
    assert!(a < c);
    assert!(b < c);
}

#[test]
fn bimodal_cold_start_qualifies_fast_band_and_leases_after_cooldown() {
    let target = test_target(0, None);
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let mut launched = Vec::new();
    while let Some((s, job)) = target.pop_next_probe(64) {
        assert_eq!(s, scope);
        launched.push(job);
    }
    assert_eq!(launched.len(), TCP_PLAN.initial);

    let mut fast_ports = HashSet::new();
    for (idx, job) in launched.into_iter().enumerate() {
        let is_fast = idx < 24;
        if is_fast {
            fast_ports.insert(job.port);
        }
        let rtt_ms = if is_fast { 128.0 } else { 142.0 };
        target.finish_probe(
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms,
                retransmitted: false,
            }),
        );
    }

    let snap = target.snapshot();
    assert_eq!(snap.method, "bands");
    assert!(snap.boundary_ms > 130.0 && snap.boundary_ms < 140.0);
    assert!(snap.available > 0);
    assert_eq!(snap.state, "active");

    let mut lease = match target.try_acquire_preferred_port(&scope) {
        Ok(l) => l,
        Err(r) => panic!("expected preferred port lease, got {r:?}"),
    };
    assert!(fast_ports.contains(&lease.port()));
    lease.feedback(PortFeedback::Connected(Some(HandshakeMetrics {
        rtt_ms: 127.5,
        retransmitted: false,
    })));
    target.commit_business_outcome(BusinessOutcome::PreferredConnected);
    drop(lease);

    let snap2 = target.snapshot();
    assert_eq!(snap2.issued, 1);
    assert_eq!(snap2.stats.business.connected, 1);
}

#[test]
fn cold_exploration_stops_at_transport_limit_with_partial_last_batch() {
    for (plan, stock, batches) in [
        (TCP_PLAN, 16, &[48, 32, 32, 16][..]),
        (QUIC_PLAN, 4, &[16, 8, 8, 8, 8, 8, 8][..]),
    ] {
        let cfg = EcmpOption::default()
            .resolve_with_plan(&GlobalEcmpConfig::default(), plan).unwrap();
        assert_eq!(cfg.stock, stock);
        let target = EcmpTarget::new(
            "local".into(), "127.0.0.1".into(), 443, Arc::new(cfg),
            Arc::new(LocalPortGuard::new()), Arc::new(LocalIpCache::new()),
            Arc::new(Notify::new()),
        );
        let scope = PoolScope {
            dst_addr: "127.0.0.1:443".parse().unwrap(),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());
        let mut now = now_mono();
        for &size in batches {
            assert!(target.is_warming());
            let mut jobs = Vec::new();
            while let Some((_, job)) = target.pop_next_probe_at(now, 64) {
                assert_eq!(job.kind, ProbeKind::Explore);
                jobs.push(job);
            }
            assert_eq!(jobs.len(), size);
            for job in jobs {
                target.finish_probe_at(now, &scope, job, ProbeOutcome::Connected(
                    HandshakeMetrics { rtt_ms: 50.0, retransmitted: plan.transport == QUIC_PLAN.transport },
                ));
            }
            now += COLD_START_BATCH_GAP_SECS;
        }
        assert!(!target.is_warming());
        assert!(target.pop_next_probe_at(now, 64).is_none());
    }
}

#[test]
fn small_port_range_with_real_cooldown_converges_and_retest_respects_cooldown() {
    let target = test_target(125, Some("61000-61063"));
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    // Round 1: initial 48 fresh probes with continuous RTTs (no bimodal split).
    let mut r1 = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(t0, 64) {
        r1.push(job);
    }
    assert_eq!(r1.len(), 48);
    for (idx, job) in r1.into_iter().enumerate() {
        target.finish_probe_at(
            t0,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 50.0 + (idx as f64) * 0.4,
                retransmitted: false,
            }),
        );
    }
    assert!(target.is_warming());

    // Round 2: after the short cold-start inter-batch gap (not full 125s cooldown),
    // the remaining 16 unprobed ports are explored immediately while already-probed
    // ports strictly stay in their 125s individual cooldown.
    let t1 = t0 + COLD_START_BATCH_GAP_SECS + 1;
    let mut r2 = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(t1, 64) {
        r2.push(job);
    }
    assert!(
        r2.iter().any(|j| j.kind == ProbeKind::Explore),
        "expected remaining unprobed fresh ports to be explored in round 2"
    );
    assert!(
        r2.iter().all(|j| j.kind != ProbeKind::Recheck),
        "cooling ports must not be rechecked before their 125s cooldown expires"
    );
    for (idx, job) in r2.into_iter().enumerate() {
        target.finish_probe_at(
            t1,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 50.1 + (idx as f64) * 0.4,
                retransmitted: false,
            }),
        );
    }

    // Round 3: all 64 usable ports are now measured within TTL -> cold start must exit.
    let t2 = t1 + 130;
    let mut r3 = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(t2, 64) {
        r3.push(job);
    }
    for job in r3 {
        target.finish_probe_at(
            t2,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 48.0,
                retransmitted: false,
            }),
        );
    }
    let _ = target.pop_next_probe_at(t2 + 130, 64);
    assert!(
        !target.is_warming(),
        "small port range must exit warming once all usable ports are measured"
    );

    // Manual retest resets measurement timestamps while preserving active cooldowns:
    // at t2+10 (ports still cooling from t2), cooling ports are NOT immediately re-bound.
    target.request_retest();
    let t_retest_early = t2 + 10;
    let mut early = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(t_retest_early, 64) {
        early.push(job);
    }
    // After full cooldown passes, all 64 ports are eligible again for fresh retest.
    let t_retest_ready = t2 + 135;
    for job in early {
        target.finish_probe_at(
            t_retest_early,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 55.0,
                retransmitted: false,
            }),
        );
    }
    let mut after_cooldown = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(t_retest_ready, 64) {
        after_cooldown.push(job);
    }
    assert!(
        !after_cooldown.is_empty(),
        "manual retest must schedule fresh probes once port cooldowns expire"
    );
}

#[test]
fn exploration_port_records_cooldown_and_stale_ordinary_is_ignored() {
    let target = test_target(125, Some("61000-61100"));
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());
    let gen1 = target.current_scope_gen();

    let now = now_mono();
    let sample_job = start_test_probe(&target, 61005, ProbeKind::Explore);
    target.finish_probe_at(
        now,
        &scope,
        sample_job,
        ProbeOutcome::Connected(HandshakeMetrics {
            rtt_ms: 42.0,
            retransmitted: false,
        }),
    );
    {
        let inner = target.inner.lock();
        let rec = inner
            .ports
            .measured
            .get(&61005)
            .expect("exploration port must record cooldown");
        assert!(rec.hold_until(inner.ports.epoch) >= now + 125);
    }

    // Switch scope and verify stale ordinary handshake from gen1 is discarded.
    let scope2 = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    assert!(target.ensure_scope(scope2.clone()));
    target.record_ordinary_handshake(gen1, &scope, 99.0, false, true);
    assert_eq!(target.snapshot().stats.ordinary.attempted, 0);

    // Even with the current scope_gen, a mismatched scope (e.g. IPv6 fallback
    // against an IPv4 pool) must not contaminate this scope's ordinary bucket.
    let gen2 = target.current_scope_gen();
    target.record_ordinary_handshake(gen2, &scope, 88.0, false, true);
    assert_eq!(target.snapshot().stats.ordinary.attempted, 0);

    target.record_ordinary_handshake(gen2, &scope2, 55.0, false, true);
    assert_eq!(target.snapshot().stats.ordinary.attempted, 1);
}

#[test]
fn scope_change_resets_quality_stats_and_old_lease_releases_guard_cleanly() {
    let guard = Arc::new(LocalPortGuard::new());
    let cfg = Arc::new(
        EcmpOption {
            enabled: true,
            stock: Some(8),
            ..Default::default()
        }
        .resolve(&GlobalEcmpConfig {
            cooldown_secs: 0,
            ..Default::default()
        })
        .unwrap(),
    );
    let target = EcmpTarget::new(
        "scope-test".to_string(),
        "127.0.0.1".to_string(),
        443,
        cfg,
        Arc::clone(&guard),
        Arc::new(LocalIpCache::new()),
        Arc::new(Notify::new()),
    );
    let scope1 = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
        local_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope1.clone());
    let gen1 = target.current_scope_gen();
    target.record_ordinary_handshake(gen1, &scope1, 120.0, false, true);

    let mut jobs = Vec::new();
    while let Some((_, j)) = target.pop_next_probe(64) {
        jobs.push(j);
    }
    for (idx, j) in jobs.into_iter().enumerate() {
        let rtt = if idx < 24 { 20.0 } else { 40.0 };
        target.finish_probe(
            &scope1,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: rtt,
                retransmitted: false,
            }),
        );
    }

    let lease = match target.try_acquire_preferred_port(&scope1) {
        Ok(l) => l,
        Err(r) => panic!("expected lease, got {r:?}"),
    };
    let leased_port = lease.port();
    assert!(guard.is_busy(false, leased_port));

    let scope2 = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 443),
        local_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        iface: None,
        so_mark: None,
    };
    assert!(target.ensure_scope(scope2));

    let snap = target.snapshot();
    assert_eq!(snap.stats.ordinary.valid, 0);
    assert_eq!(snap.stats.explore.valid, 0);

    drop(lease);
    assert!(!guard.is_busy(false, leased_port));
}

#[test]
fn percentile_candidate_count_rounds_up_exactly_once() {
    assert_eq!(5usize.div_ceil(5), 1);
    assert_eq!(16usize.div_ceil(5), 4);
    assert_eq!(32usize.div_ceil(5), 7);
    assert_eq!(48usize.div_ceil(5), 10);
}

#[test]
fn maintenance_with_full_stock_runs_exploration_and_advances_deadline_without_spinning() {
    let target = test_target(125, Some("61000-61127"));
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    // Cold start round with bimodal RTTs so 24 fast ports exceed target stock (8).
    let mut jobs = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(t0, 64) {
        jobs.push(job);
    }
    assert_eq!(jobs.len(), TCP_PLAN.initial);
    for (idx, job) in jobs.into_iter().enumerate() {
        let rtt_ms = if idx < 24 { 20.0 } else { 40.0 };
        target.finish_probe_at(
            t0,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms,
                retransmitted: false,
            }),
        );
    }

    let maint_at = {
        let inner = target.inner.lock();
        assert!(!inner.schedule.cold, "cold start should complete once stock >= target");
        assert!(inner.schedule.next_maintenance_at > t0);
        inner.schedule.next_maintenance_at
    };

    // At maintenance time (15m), ports are not yet old enough for 30m recheck.
    // Planner still schedules exploration baseline maintenance and advances deadline.
    let mut maint_jobs = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(maint_at, 64) {
        maint_jobs.push(job);
    }
    assert_eq!(maint_jobs.len(), MAINTENANCE_EXPLORE);
    assert!(maint_jobs.iter().all(|j| j.kind == ProbeKind::Explore));
    for job in maint_jobs {
        target.finish_probe_at(
            maint_at,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 35.0,
                retransmitted: false,
            }),
        );
    }

    let next_after_maint = {
        let inner = target.inner.lock();
        assert!(
            inner.schedule.next_maintenance_at > maint_at,
            "next_maintenance_at must advance after exploration maintenance batch"
        );
        let available = inner.available_ports(&target.guard, |_, _| {});
        planner::next_schedule_at(&inner, available, &target.config, maint_at)
    };
    assert!(
        next_after_maint.is_some_and(|ts| ts > maint_at),
        "scheduler deadline must be strictly in the future after maintenance"
    );

    // Edge case: even if every port is excluded/cooling so zero probes can be
    // enqueued when maintenance fires, deadline still advances (> now).
    let guard = Arc::new(LocalPortGuard::new());
    let cfg = Arc::new(
        EcmpOption {
            enabled: true,
            stock: Some(16),
            port_range: Some("61000-61063".to_string()),
            exclude_ports: vec!["1024-60999".to_string(), "61064-65535".to_string()],
            ..Default::default()
        }
        .resolve(&GlobalEcmpConfig {
            cooldown_secs: 125,
            ..Default::default()
        })
        .unwrap(),
    );
    let constrained = EcmpTarget::new(
        "constrained-maint".to_string(),
        "127.0.0.1".to_string(),
        443,
        cfg,
        guard,
        Arc::new(LocalIpCache::new()),
        Arc::new(Notify::new()),
    );
    constrained.ensure_scope(scope.clone());
    let t1 = t0 + 1000;
    {
        let mut inner = constrained.inner.lock();
        inner.schedule.cold = false;
        inner.baseline.cut = 30.0;
        inner.baseline.split = true;
        for port in 61000..=61063 {
            inner.ports.mark_cooldown(port, t1 + 125, t1);
            inner.ports.qualify_port(&constrained.config, port, 20.0, t1, t1);
        }
        inner.schedule.next_maintenance_at = t1;
        inner.schedule.next_batch_at = 0;
    }
    assert!(constrained.pop_next_probe_at(t1, 64).is_none());
    let next_constrained = {
        let inner = constrained.inner.lock();
        let available = inner.available_ports(&constrained.guard, |_, _| {});
        planner::next_schedule_at(&inner, available, &constrained.config, t1)
    };
    assert!(
        next_constrained.is_some_and(|ts| ts > t1),
        "no-op maintenance branch must advance deadline strictly past now"
    );
}

#[test]
fn low_stock_earliest_at_is_respected_and_exploration_maintenance_preserves_good_ports() {
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    let t0 = now_mono();

    // 1. Low stock with an expired-cooldown waiting_retest port must still obey
    //    `next_batch_at` so next_schedule_at and schedule_if_needed never diverge.
    let low = test_target(125, Some("61000-61127"));
    low.ensure_scope(scope.clone());
    {
        let mut inner = low.inner.lock();
        inner.schedule.cold = false;
        inner.ports.waiting_retest.push(61010);
        inner.schedule.next_batch_at = t0 + 30;
        let sched = planner::next_schedule_at(
            &inner, inner.available_ports(&low.guard, |_, _| {}), &low.config, t0,
        );
        assert_eq!(sched, Some(t0 + 30));
    }
    assert!(low.pop_next_probe_at(t0, 16).is_none());

    // 2. Custom low port range (8000-8100): exploration samples inside preferred range
    //    and never evicts qualified preferred ports.
    let guard = Arc::new(LocalPortGuard::new());
    let cfg = Arc::new(
        EcmpOption {
            enabled: true,
            stock: Some(16),
            port_range: Some("8000-8100".to_string()),
            ..Default::default()
        }
        .resolve(&GlobalEcmpConfig {
            cooldown_secs: 0,
            ..Default::default()
        })
        .unwrap(),
    );
    let target = EcmpTarget::new(
        "low-range-exploration".to_string(),
        "127.0.0.1".to_string(),
        443,
        cfg,
        guard,
        Arc::new(LocalIpCache::new()),
        Arc::new(Notify::new()),
    );
    target.ensure_scope(scope.clone());

    let mut cold_jobs = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
        cold_jobs.push(j);
    }
    for (idx, j) in cold_jobs.into_iter().enumerate() {
        let rtt = if idx < 24 { 20.0 } else { 40.0 };
        target.finish_probe_at(
            t0,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: rtt,
                retransmitted: false,
            }),
        );
    }
    let (maint_at, ready_before) = {
        let inner = target.inner.lock();
        assert!(!inner.schedule.cold);
        assert!(inner.ports.ready_ports.len() >= 16);
        (inner.schedule.next_maintenance_at, inner.ports.ready_ports.len())
    };

    let mut sample_jobs = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(maint_at, 64) {
        sample_jobs.push(j);
    }
    assert_eq!(sample_jobs.len(), MAINTENANCE_EXPLORE);
    assert!(sample_jobs.iter().all(|j| j.kind == ProbeKind::Explore));
    assert!(
        sample_jobs.iter().all(|j| (8000..=8100).contains(&j.port)),
        "exploration probes for low port range should sample inside preferred range"
    );
    for j in sample_jobs {
        target.finish_probe_at(
            maint_at,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 30.0,
                retransmitted: false,
            }),
        );
    }
    assert_eq!(target.inner.lock().ports.ready_ports.len(), ready_before);

    // 3. Wide port range (10000-61000) forcing in-range exploration sampling must
    //    skip already-qualified preferred ports.
    let wide_guard = Arc::new(LocalPortGuard::new());
    let wide_cfg = Arc::new(
        EcmpOption {
            enabled: true,
            stock: Some(16),
            port_range: Some("10000-61000".to_string()),
            ..Default::default()
        }
        .resolve(&GlobalEcmpConfig {
            cooldown_secs: 0,
            ..Default::default()
        })
        .unwrap(),
    );
    let wide = EcmpTarget::new(
        "wide-range-exploration".to_string(),
        "127.0.0.1".to_string(),
        443,
        wide_cfg,
        wide_guard,
        Arc::new(LocalIpCache::new()),
        Arc::new(Notify::new()),
    );
    wide.ensure_scope(scope.clone());
    let mut wide_cold = Vec::new();
    while let Some((_, j)) = wide.pop_next_probe_at(t0, 64) {
        wide_cold.push(j);
    }
    for (idx, j) in wide_cold.into_iter().enumerate() {
        let rtt = if idx < 24 { 20.0 } else { 40.0 };
        wide.finish_probe_at(
            t0,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: rtt,
                retransmitted: false,
            }),
        );
    }
    let (wide_maint_at, wide_good_ports) = {
        let inner = wide.inner.lock();
        let good: HashSet<u16> = inner.ports.ready_ports.iter().map(|e| e.port).collect();
        assert!(good.len() >= 16);
        (inner.schedule.next_maintenance_at, good)
    };
    let mut wide_sample = Vec::new();
    while let Some((_, j)) = wide.pop_next_probe_at(wide_maint_at, 64) {
        wide_sample.push(j);
    }
    assert_eq!(wide_sample.len(), MAINTENANCE_EXPLORE);
    for j in wide_sample {
        assert!(
            !wide_good_ports.contains(&j.port),
            "in-range exploration probe must skip already-qualified preferred port {}",
            j.port
        );
        wide.finish_probe_at(
            wide_maint_at,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 30.0,
                retransmitted: false,
            }),
        );
    }
    assert_eq!(wide.inner.lock().ports.ready_ports.len(), wide_good_ports.len());
}

#[test]
fn frequent_replenishment_does_not_starve_periodic_maintenance() {
    let target = test_target(0, Some("61000-61300"));
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    let mut cold = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
        cold.push(j);
    }
    for (idx, j) in cold.into_iter().enumerate() {
        let rtt = if idx < 12 { 20.0 } else { 40.0 };
        target.finish_probe_at(
            t0,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: rtt,
                retransmitted: false,
            }),
        );
    }
    let initial_maint_at = target.inner.lock().schedule.next_maintenance_at;
    assert_eq!(initial_maint_at, t0 + MAINTENANCE_INTERVAL_SECS);

    // Repeatedly drop stock and replenish every 3 minutes before initial_maint_at.
    for step in 1..=4 {
        let t = t0 + step * 180;
        {
            let mut inner = target.inner.lock();
            // Disqualify most ready ports so free < stock / 2 triggers replenishment.
            let to_drop: Vec<u16> = inner.ports.ready_ports.iter().skip(1).map(|e| e.port).collect();
            for p in to_drop {
                inner.ports.disqualify_port(p, t);
            }
        }
        let mut replenish = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t, 64) {
            replenish.push(j);
        }
        assert!(!replenish.is_empty());
        assert_eq!(replenish.len(), TCP_PLAN.explore);
        for (idx, j) in replenish.into_iter().enumerate() {
            let rtt = if idx < 12 { 20.0 } else { 40.0 };
            target.finish_probe_at(
                t,
                &scope,
                j,
                ProbeOutcome::Connected(HandshakeMetrics {
                    rtt_ms: rtt,
                    retransmitted: false,
                }),
            );
        }
        assert_eq!(
            target.inner.lock().schedule.next_maintenance_at,
            initial_maint_at,
            "replenishment at +{step}*3m must not postpone periodic maintenance"
        );
    }

    // Also verify a replenishment batch started BEFORE initial_maint_at (14:55)
    // that finishes AFTER initial_maint_at (15:12) still does not skip exploration.
    let t_straddle_start = initial_maint_at - 5;
    let t_straddle_end = initial_maint_at + 12;
    {
        let mut inner = target.inner.lock();
        let to_drop: Vec<u16> = inner.ports.ready_ports.iter().skip(1).map(|e| e.port).collect();
        for p in to_drop {
            inner.ports.disqualify_port(p, t_straddle_start);
        }
    }
    let mut straddle = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t_straddle_start, 64) {
        straddle.push(j);
    }
    assert!(!straddle.is_empty());
    assert_eq!(straddle.len(), TCP_PLAN.explore);
    for (idx, j) in straddle.into_iter().enumerate() {
        let rtt = if idx < 12 { 20.0 } else { 40.0 };
        target.finish_probe_at(
            t_straddle_end,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: rtt,
                retransmitted: false,
            }),
        );
    }
    assert_eq!(
        target.inner.lock().schedule.next_maintenance_at,
        initial_maint_at,
        "ordinary batch straddling maintenance deadline must not advance next_maintenance_at"
    );

    // Immediately after the straddling batch finishes, exploration maintenance fires
    // on the next scheduling opportunity and advances next_maintenance_at.
    let mut maint = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t_straddle_end, 64) {
        maint.push(j);
    }
    let explored = maint.iter().filter(|j| j.kind == ProbeKind::Explore).count();
    assert!(explored >= MAINTENANCE_EXPLORE);
    assert_eq!(
        target.inner.lock().schedule.next_maintenance_at,
        t_straddle_end + MAINTENANCE_INTERVAL_SECS,
        "planner must advance next_maintenance_at when maintenance batch is enqueued"
    );
    for j in maint {
        target.finish_probe_at(
            t_straddle_end + 2,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 30.0,
                retransmitted: false,
            }),
        );
    }
    assert_eq!(
        target.inner.lock().schedule.next_maintenance_at,
        t_straddle_end + MAINTENANCE_INTERVAL_SECS
    );
}

#[test]
fn maintenance_refreshes_before_candidates_and_respects_stock_gap() {
    // test_target has a stock goal of eight, including one cooling port.
    for (stock, due, candidates, waiting_count, expect_explore) in [
        (9, 0, 0, 10, false),
        (8, 2, 0, 10, false),
        (7, 2, 1, 10, false),
        (3, 2, 5, 10, false),
        (3, 2, 3, 3, true),
    ] {
        let target = test_target(125, Some("61000-61127"));
        target.ensure_scope(PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        });
        let now = now_mono() + PORT_REFRESH_SECS;
        let mut inner = target.inner.lock();
        inner.schedule.cold = false;
        for i in 0..stock {
            let age = if i < due { PORT_REFRESH_SECS } else { 300 };
            inner.ports.qualify_port(&target.config, 61000 + i, 20.0, now - age, now);
        }
        inner.ports.mark_cooldown(61000 + stock - 1, now + 60, now);
        let measured = inner.ports.to_rel(now - 300);
        for port in 61050..61050 + waiting_count {
            inner.ports.measured.entry(port).or_default().measured_rel = measured;
            inner.ports.waiting_retest.push(port);
        }

        planner::schedule_if_needed(&mut inner, &target.config, &target.guard, now);
        let queue = &inner.batch.queue;
        assert_eq!(
            queue.iter().filter(|j| j.kind == ProbeKind::Explore).count(),
            if expect_explore { TCP_PLAN.explore } else { MAINTENANCE_EXPLORE },
        );
        let rechecks: Vec<_> = queue.iter()
            .filter(|j| j.kind == ProbeKind::Recheck)
            .map(|j| j.port)
            .collect();
        let refresh = due.min((stock - 1) / 2);
        let expected: Vec<_> = (61000..61000 + refresh)
            .chain(61050..61050 + candidates)
            .collect();
        assert_eq!(rechecks, expected);
        assert_eq!(
            inner.ports.waiting_retest.len(),
            usize::from(waiting_count - candidates),
        );
    }
}

#[test]
fn recheck_guard_contention_restores_qualified_port_to_ready_pool() {
    let guard = Arc::new(LocalPortGuard::new());
    let cfg = Arc::new(
        EcmpOption {
            enabled: true,
            stock: Some(8),
            port_range: Some("61000-61127".to_string()),
            ..Default::default()
        }
        .resolve(&GlobalEcmpConfig {
            cooldown_secs: 0,
            ..Default::default()
        })
        .unwrap(),
    );
    let target = EcmpTarget::new(
        "recheck-contention".to_string(),
        "127.0.0.1".to_string(),
        443,
        cfg,
        Arc::clone(&guard),
        Arc::new(LocalIpCache::new()),
        Arc::new(Notify::new()),
    );
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    let mut cold = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
        cold.push(j);
    }
    for (idx, j) in cold.into_iter().enumerate() {
        let rtt = if idx < 16 { 20.0 } else { 40.0 };
        target.finish_probe_at(
            t0,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: rtt,
                retransmitted: false,
            }),
        );
    }

    // Advance exactly to the deterministic 30m refresh threshold so ready ports
    // are immediately eligible for Recheck without jitter delay.
    let t_refresh = t0 + PORT_REFRESH_SECS;
    let first_recheck_port = {
        let mut inner = target.inner.lock();
        planner::schedule_if_needed(&mut inner, &target.config, &guard, t_refresh);
        inner
            .batch
            .queue
            .iter()
            .find(|j| j.kind == ProbeKind::Recheck)
            .map(|j| j.port)
            .expect("expected at least one Recheck probe queued at refresh age")
    };

    // Simulate another ECMP node claiming the same port right before pop_next_probe.
    assert!(guard.try_acquire(false, first_recheck_port));
    let mut popped = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t_refresh, 64) {
        assert_ne!(j.port, first_recheck_port);
        popped.push(j);
    }
    guard.release(false, first_recheck_port);

    assert!(
        target
            .inner
            .lock()
            .ports
            .ready_ports
            .iter()
            .any(|e| e.port == first_recheck_port),
        "contended Recheck port must be restored to ready_ports instead of silently lost"
    );

    for j in popped {
        target.finish_probe_at(
            t_refresh,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 20.0,
                retransmitted: false,
            }),
        );
    }
}

#[test]
fn maintenance_exploration_stays_in_range_and_skips_qualified_ports() {
    let guard = Arc::new(LocalPortGuard::new());
    let cfg = Arc::new(
        EcmpOption {
            enabled: true,
            stock: Some(8),
            port_range: Some("61000-61127".to_string()),
            // Exclude the entire primary low-side out-of-range space (10000-60999).
            exclude_ports: vec!["10000-60999".to_string()],
            ..Default::default()
        }
        .resolve(&GlobalEcmpConfig {
            cooldown_secs: 0,
            ..Default::default()
        })
        .unwrap(),
    );
    let target = EcmpTarget::new(
        "sample-fallback".to_string(),
        "127.0.0.1".to_string(),
        443,
        cfg,
        guard,
        Arc::new(LocalIpCache::new()),
        Arc::new(Notify::new()),
    );
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    let mut cold = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
        cold.push(j);
    }
    for (idx, j) in cold.into_iter().enumerate() {
        let rtt = if idx < 16 { 20.0 } else { 40.0 };
        target.finish_probe_at(
            t0,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: rtt,
                retransmitted: false,
            }),
        );
    }
    let (maint_at, good_ports) = {
        let inner = target.inner.lock();
        let good: HashSet<u16> = inner.ports.ready_ports.iter().map(|e| e.port).collect();
        (inner.schedule.next_maintenance_at, good)
    };

    let mut sample = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(maint_at, 64) {
        sample.push(j);
    }
    assert_eq!(sample.len(), MAINTENANCE_EXPLORE);
    for j in sample {
        assert_eq!(j.kind, ProbeKind::Explore);
        assert!((61000..=61127).contains(&j.port));
        assert!(!good_ports.contains(&j.port));
        target.finish_probe_at(
            maint_at,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 30.0,
                retransmitted: false,
            }),
        );
    }
    assert_eq!(target.inner.lock().ports.ready_ports.len(), good_ports.len());
}

#[test]
fn retransmitted_probes_disqualify_port_without_pausing_target() {
    let target = test_target(0, Some("61000-61200"));
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    let mut cold = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
        cold.push(j);
    }
    for (idx, j) in cold.into_iter().enumerate() {
        let rtt = if idx < 16 { 20.0 } else { 40.0 };
        target.finish_probe_at(
            t0,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: rtt,
                retransmitted: false,
            }),
        );
    }
    let initial_ready_ports: HashSet<u16> = target
        .inner
        .lock()
        .ports
        .ready_ports
        .iter()
        .map(|e| e.port)
        .collect();
    assert_eq!(initial_ready_ports.len(), 8);

    // Pick 5 ports disjoint from existing ready ports so assertions are 100% deterministic.
    let probe_ports: Vec<u16> = (61000u16..=61200)
        .filter(|p| !initial_ready_ports.contains(p))
        .take(5)
        .collect();
    assert_eq!(probe_ports.len(), 5);

    // Five consecutive retransmitted probes on different ports must disqualify
    // only those probed ports without resetting preferred inventory or pausing.
    for &port in &probe_ports {
        let job = start_test_probe(&target, port, ProbeKind::Explore);
        target.finish_probe_at(
            t0 + 10,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 220.0,
                retransmitted: true,
            }),
        );
    }
    {
        let inner = target.inner.lock();
        assert!(
            inner.schedule.paused_until.is_none(),
            "retransmitted handshakes prove target is reachable and must not pause target"
        );
        assert_eq!(inner.schedule.consecutive_failures, 0);
        assert_eq!(inner.ports.ready_ports.len(), initial_ready_ports.len());
        for &p in &probe_ports {
            assert!(!inner.ports.ready_ports.iter().any(|e| e.port == p));
        }
    }

    // Three consecutive genuine Timeouts still pause the target and clear stock.
    for &port in probe_ports.iter().take(3) {
        let job = start_test_probe(&target, port, ProbeKind::Explore);
        target.finish_probe_at(t0 + 20, &scope, job, ProbeOutcome::Timeout);
    }
    {
        let inner = target.inner.lock();
        assert_eq!(
            inner.schedule.paused_until,
            Some(t0 + 20 + MAINTENANCE_INTERVAL_SECS)
        );
        assert!(inner.ports.ready_ports.is_empty());
    }
}

fn quality_target() -> (Arc<EcmpTarget>, PoolScope) {
    let target = test_target(0, None);
    let scope = PoolScope {
        dst_addr: "127.0.0.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());
    target.inner.lock().schedule.cold = false;
    (target, scope)
}

fn business_sample(target: &Arc<EcmpTarget>, scope: &PoolScope, rtt_ms: f64) {
    let Ok(mut lease) = target.try_acquire_preferred_port(scope)
    else {
        panic!("expected a qualified port");
    };
    lease.feedback(PortFeedback::Connected(Some(HandshakeMetrics {
        rtt_ms,
        retransmitted: false,
    })));
}

fn refresh_sample(target: &EcmpTarget, scope: &PoolScope, rtt_ms: f64) {
    target.inner.lock().ports.remove_ready(61000);
    let job = start_test_probe(target, 61000, ProbeKind::Recheck);
    target.finish_probe(scope, job, ProbeOutcome::Connected(HandshakeMetrics {
        rtt_ms,
        retransmitted: false,
    }));
}

#[test]
fn business_rtt_requires_two_consecutive_excesses() {
    for (cut, limit) in [(10.0, 12.0), (50.0, 55.0)] {
        let (target, scope) = quality_target();
        target.inner.lock().baseline.cut = cut;
        target.seed_ready_port(61000, cut);
        let high = limit + 0.01;
        for (rtt_ms, expected) in [(high, 1), (limit, 1), (high, 1), (high, 0)] {
            business_sample(&target, &scope, rtt_ms);
            assert_eq!(target.snapshot().available, expected);
        }
    }
}

#[test]
fn slow_band_is_rejected_after_two_refreshes_or_business_samples() {
    for (fast, slow) in [(100.0, 115.0), (160.0, 180.0), (5.0, 7.0)] {
        for refresh in [true, false] {
            let (target, scope) = quality_target();
            let now = now_mono();
            {
                let mut inner = target.inner.lock();
                inner.baseline.learn(&[fast, slow].repeat(16), EcmpStrategy::Auto);
                assert!(inner.baseline.split);
                inner.ports.qualify_port(&target.config, 61000, fast, now - 60, now);
            }
            for first in [true, false] {
                if refresh {
                    refresh_sample(&target, &scope, slow);
                } else {
                    business_sample(&target, &scope, slow);
                }
                let inner = target.inner.lock();
                let rec = inner.ports.measured[&61000];
                assert_eq!(rec.over_limit, first);
                assert_eq!(rec.rtt_us, if first { ms_to_us(fast) } else { 0 });
                if first {
                    assert_eq!(rec.measured_at(inner.ports.epoch), now - 60);
                }
            }
        }
    }
}

#[test]
fn refresh_clears_a_business_strike_and_vice_versa() {
    let (target, scope) = quality_target();
    target.inner.lock().baseline.cut = 50.0;
    target.seed_ready_port(61000, 40.0);
    business_sample(&target, &scope, 60.0);
    refresh_sample(&target, &scope, 50.0);
    business_sample(&target, &scope, 60.0);
    assert_eq!(target.snapshot().available, 1);
    refresh_sample(&target, &scope, 60.0);
    assert_eq!(target.snapshot().available, 0);

    target.seed_ready_port(61000, 40.0);
    refresh_sample(&target, &scope, 60.0);
    business_sample(&target, &scope, 50.0);
    refresh_sample(&target, &scope, 60.0);
    assert_eq!(target.snapshot().available, 1);
    business_sample(&target, &scope, 60.0);
    assert_eq!(target.snapshot().available, 0);
}

#[test]
fn maintenance_prioritizes_first_strike_outside_stock_prefix() {
    let (target, scope) = quality_target();
    target.inner.lock().baseline.cut = 50.0;
    target.seed_ready_port(61000, 40.0);
    business_sample(&target, &scope, 300.0);
    let now = now_mono();
    {
        let mut inner = target.inner.lock();
        for port in 61001..61009 {
            inner.ports.qualify_port(
                &target.config, port, 30.0, now - PORT_REFRESH_SECS, now,
            );
        }
    }
    let (_, job) = target.pop_next_probe_at(now, 64).unwrap();
    assert_eq!(job.kind, ProbeKind::Recheck);
    assert_eq!(job.port, 61000);
}

#[test]
fn maintenance_percentile_rechecks_use_the_stricter_median() {
    for (fresh, expected) in [(80.0, 2), (120.0, 3)] {
        let (target, scope) = quality_target();
        let now = now_mono();
        {
            let mut inner = target.inner.lock();
            inner.baseline.learn(&[100.0; 64], target.config.strategy);
            for port in 61000..61008 {
                inner.ports.qualify_port(
                    &target.config, port, 70.0, now - PORT_REFRESH_SECS, now,
                );
            }
        }
        let mut jobs = Vec::new();
        while let Some((_, job)) = target.pop_next_probe_at(now, 64) {
            jobs.push(job);
        }
        let mut rechecks = [70.0, 88.0, 90.0, 111.0].into_iter();
        for job in jobs {
            let rtt_ms = match job.kind {
                ProbeKind::Explore => fresh,
                ProbeKind::Recheck => rechecks.next().unwrap(),
                ProbeKind::Revisit => panic!("unexpected revisit"),
            };
            target.finish_probe_at(now, &scope, job, ProbeOutcome::Connected(
                HandshakeMetrics { rtt_ms, retransmitted: false },
            ));
        }
        let inner = target.inner.lock();
        assert!(!inner.baseline.split);
        assert_eq!(inner.baseline.cut, 100.0);
        assert_eq!(inner.stats.checked, 4);
        assert_eq!(inner.stats.kept, expected);
        assert_eq!(inner.ports.qualified_count(now), 8);
    }
}

#[test]
fn dynamic_limit_requires_four_fresh_maintenance_samples_in_percentile_mode() {
    let now = now_mono();
    // Only the last observation varies in kind and age. A revisit or expired
    // observation must not turn three valid samples into a quorum of four.
    for (count, maintenance, split, kind, age, kept) in [
        (1, true, false, ProbeKind::Explore, 0, 1),
        (2, true, false, ProbeKind::Explore, 0, 1),
        (3, true, false, ProbeKind::Explore, 0, 1),
        (4, true, false, ProbeKind::Explore, 0, 0),
        (4, true, false, ProbeKind::Revisit, 0, 1),
        (4, true, false, ProbeKind::Explore, PORT_TTL_SECS, 1),
        (4, false, false, ProbeKind::Explore, 0, 1),
        (4, true, true, ProbeKind::Explore, 0, 1),
    ] {
        let target = test_target(0, None);
        let mut inner = target.inner.lock();
        inner.baseline.learn(&[100.0; 32], target.config.strategy);
        if split {
            inner.baseline.learn(&[140.0; 32], target.config.strategy);
        }
        inner.batch.maintenance = maintenance;
        for i in 0..count {
            let last = i + 1 == count;
            inner.batch.seed_round.push(Observation {
                port: 61000 + i,
                ms: 80.0,
                measured_at: if last { now - age } else { now },
                kind: if last { kind } else { ProbeKind::Explore },
            });
        }
        inner.batch.retest_round.push((Observation {
            port: 61010, ms: 85.0, measured_at: now, kind: ProbeKind::Recheck,
        }, None));
        inner.complete_batch(&target.config, now);
        assert_eq!(inner.baseline.split, split);
        assert_eq!(inner.stats.kept, kept, "count={count}, kind={kind:?}, age={age}");
    }
}

#[test]
fn complete_batch_preserves_probe_measured_at_and_skips_expired_samples() {
    let target = test_target(0, Some("61000-61200"));
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    let mut jobs = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
        jobs.push(j);
    }
    assert_eq!(jobs.len(), TCP_PLAN.initial);

    let expired_port = jobs[0].port;
    let mid_time = t0 + 1200;
    let finish_time = t0 + PORT_TTL_SECS + 100;
    let mut mid_fast_ports = Vec::new();

    for (idx, job) in jobs.into_iter().enumerate() {
        let (ts, rtt_ms) = if idx == 0 {
            // Measured > PORT_TTL_SECS before batch completion -> already expired.
            (t0, 20.0)
        } else if idx < 24 {
            mid_fast_ports.push(job.port);
            (mid_time, 20.0)
        } else {
            (finish_time, 45.0)
        };
        target.finish_probe_at(
            ts,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms,
                retransmitted: false,
            }),
        );
    }

    let inner = target.inner.lock();
    assert!(
        !inner.ports.ready_ports.iter().any(|e| e.port == expired_port),
        "sample already older than PORT_TTL_SECS at batch completion must not be qualified"
    );
    assert_eq!(inner.ports.ready_ports.len(), target.config.stock);
    for entry in &inner.ports.ready_ports {
        assert!(mid_fast_ports.contains(&entry.port));
        let rec = inner.ports.measured.get(&entry.port).expect("fast port record");
        assert!(rec.is_good(inner.ports.epoch, finish_time));
        assert_eq!(
            rec.measured_at(inner.ports.epoch),
            mid_time,
            "qualified port must retain its actual probe completion timestamp, not batch completion time"
        );
    }
}

#[test]
fn expired_batch_samples_do_not_contaminate_baseline_learning() {
    let target = test_target(0, Some("61000-61200"));
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    let mut jobs = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
        jobs.push(j);
    }
    assert_eq!(jobs.len(), TCP_PLAN.initial);

    // First 24 samples are expired (> PORT_TTL_SECS old) with extreme RTTs (500ms);
    // remaining 24 samples are fresh and clearly bimodal around 20ms vs 40ms.
    let finish_time = t0 + PORT_TTL_SECS + 120;
    let fresh_time = finish_time - 30;
    for (idx, job) in jobs.into_iter().enumerate() {
        let (ts, rtt_ms) = if idx < 24 {
            (t0, 500.0)
        } else if idx < 36 {
            (fresh_time, 20.0)
        } else {
            (fresh_time, 40.0)
        };
        target.finish_probe_at(
            ts,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms,
                retransmitted: false,
            }),
        );
    }

    let inner = target.inner.lock();
    assert_eq!(
        inner.baseline.seen.len(),
        24,
        "expired batch observations must be excluded before baseline.learn()"
    );
    assert!(inner.baseline.split);
    assert!(
        inner.baseline.cut > 22.0 && inner.baseline.cut < 38.0,
        "baseline boundary must reflect only fresh 20ms/40ms samples, got {}",
        inner.baseline.cut
    );
}

#[test]
fn failure_pause_recovery_allows_small_port_range_to_reprobe_immediately() {
    let target = test_target(125, Some("61000-61063"));
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    // Measure all 64 ports in the small range.
    let mut r1 = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
        r1.push(j);
    }
    for (idx, j) in r1.into_iter().enumerate() {
        let rtt = if idx < 24 { 20.0 } else { 40.0 };
        target.finish_probe_at(
            t0,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: rtt,
                retransmitted: false,
            }),
        );
    }
    // Mark remaining ports measured too so all 64 are within 60m TTL.
    {
        let mut inner = target.inner.lock();
        let rel = inner.ports.to_rel(t0);
        for p in 61000..=61063 {
            let rec = inner.ports.measured.entry(p).or_default();
            if rec.measured_rel == 0 {
                rec.measured_rel = rel;
            }
        }
    }

    // Trigger 3 consecutive probe timeouts to pause target for 15 minutes.
    let fail_at = t0 + 10;
    let late_success = start_test_probe(&target, 61003, ProbeKind::Explore);
    let late_failure = start_test_probe(&target, 61004, ProbeKind::Explore);
    for p in 61000..61003 {
        let job = start_test_probe(&target, p, ProbeKind::Explore);
        target.finish_probe_at(fail_at, &scope, job, ProbeOutcome::Timeout);
    }
    target.finish_probe_at(
        fail_at + 1,
        &scope,
        late_success,
        ProbeOutcome::Connected(HandshakeMetrics {
            rtt_ms: 12.0,
            retransmitted: false,
        }),
    );
    target.finish_probe_at(fail_at + 2, &scope, late_failure, ProbeOutcome::Timeout);
    for port in [61003, 61004] {
        assert!(!target.guard.is_busy(false, port));
        let inner = target.inner.lock();
        assert_eq!(inner.batch.inflight, 0);
        assert!(inner.batch.seed_round.is_empty());
        assert_eq!(inner.schedule.consecutive_failures, 0);
        assert!(!inner.ports.reserved.contains(&port));
        let rec = inner.ports.measured[&port];
        assert_eq!(rec.measured_rel, 0);
        assert!(rec.hold_until(inner.ports.epoch) >= fail_at + 126);
    }
    {
        let inner = target.inner.lock();
        assert_eq!(
            inner.schedule.paused_until,
            Some(fail_at + MAINTENANCE_INTERVAL_SECS)
        );
        // Active cooldowns must still be preserved right after failure reset.
        assert!(
            inner
                .ports
                .measured
                .get(&61000)
                .is_some_and(|rec| rec.hold_until(inner.ports.epoch) > fail_at)
        );
    }

    // Once the 15-minute pause ends (still well inside the original 60m TTL),
    // the small port range must immediately start a fresh cold-start batch.
    let resume_at = fail_at + MAINTENANCE_INTERVAL_SECS;
    let mut resumed = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(resume_at, 64) {
        resumed.push(j);
    }
    assert_eq!(
        resumed.len(),
        TCP_PLAN.initial,
        "small port range must recover immediately after failure pause without waiting for 60m TTL"
    );
}

#[test]
fn pause_expires_before_the_next_planner_pass() {
    let (target, scope) = quality_target();
    let now = now_mono();
    target.seed_ready_port(61000, 20.0);
    target.inner.lock().schedule.paused_until = Some(now + 60);
    let paused = target.snapshot();
    assert_eq!(paused.state, "paused");
    assert_eq!(paused.pause_reason.as_deref(), Some("probe_failures"));
    assert!(matches!(
        target.try_acquire_preferred_port(&scope),
        Err(FallbackReason::Inactive)
    ));

    target.inner.lock().schedule.paused_until = Some(now);
    let resumed = target.snapshot();
    assert_eq!(resumed.state, "active");
    assert!(resumed.pause_reason.is_none());
    assert_eq!(target.proxy_summary().state, "active");
    assert!(target.try_acquire_preferred_port(&scope).is_ok());
}

#[test]
fn manual_retest_starts_a_new_failure_streak() {
    let target = test_target(125, Some("61000-61063"));
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());
    let now = now_mono();
    for port in [61000, 61001] {
        let job = start_test_probe(&target, port, ProbeKind::Explore);
        target.finish_probe_at(now, &scope, job, ProbeOutcome::Timeout);
    }
    target.request_retest();
    let (_, job) = target.pop_next_probe_at(now, 1).unwrap();
    target.finish_probe_at(now, &scope, job, ProbeOutcome::Timeout);
    let inner = target.inner.lock();
    assert_eq!(inner.schedule.consecutive_failures, 1);
    assert!(inner.schedule.paused_until.is_none());
}

#[test]
fn expired_waiting_retest_is_dropped_and_dequeue_enforces_cooldown() {
    let target = test_target(125, Some("61000-61063"));
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    // 1. Stale waiting_retest whose measured record was GC'd must be dropped
    //    instead of being scheduled as both Recheck and Explore.
    {
        let mut inner = target.inner.lock();
        inner.schedule.cold = false;
        inner.ports.waiting_retest.push(61010);
        // Simulate a port missing from `measured` (already GC'd).
        inner.ports.measured.remove(&61010);
        inner.schedule.next_batch_at = 0;
    }
    let mut batch = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
        batch.push(j);
    }
    let mut seen_ports = HashSet::new();
    for j in &batch {
        assert!(
            seen_ports.insert(j.port),
            "port {} must never appear twice in the same batch",
            j.port
        );
        if j.port == 61010 {
            assert_ne!(
                j.kind,
                ProbeKind::Recheck,
                "GC'd port without a valid measurement record must not be scheduled as Recheck"
            );
        }
    }
    for j in batch {
        target.finish_probe_at(
            t0,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 25.0,
                retransmitted: false,
            }),
        );
    }

    // 2. Final dequeue cooldown guard: if a queued job's port enters cooldown
    //    before dequeue, pop_next_probe_at skips it and restores qualified Recheck.
    let t_later = t0 + 300;
    let scope_gen = target.current_scope_gen();
    {
        let mut inner = target.inner.lock();
        inner.ports.qualify_port(&target.config, 61020, 18.0, t_later - 10, t_later);
        inner.ports.remove_ready(61020);
        inner.ports.reserved.insert(61020);
        inner.batch.open = true;
        inner.batch.queue.push_back(ScheduledProbe {
            port: 61020,
            kind: ProbeKind::Recheck,
            scope_gen,
        });
        // Force active cooldown on 61020 before dequeue.
        inner.ports.mark_cooldown(61020, t_later + 125, t_later);
    }
    assert!(
        target.pop_next_probe_at(t_later, 16).is_none(),
        "cooling port must not be dequeued for probing"
    );
    let inner = target.inner.lock();
    assert!(!inner.ports.reserved.contains(&61020));
    assert!(
        inner.ports.cooling_good.contains(&(
            inner.ports.to_rel(t_later + 125), 61020,
        )),
        "skipped cooling Recheck port must be restored to cooling_good"
    );
}

#[test]
fn reserved_recheck_ports_report_probing_status_in_snapshot() {
    let guard = Arc::new(LocalPortGuard::new());
    let cfg = Arc::new(
        EcmpOption {
            enabled: true,
            stock: Some(16),
            port_range: Some("61000-61127".to_string()),
            ..Default::default()
        }
        .resolve(&GlobalEcmpConfig {
            cooldown_secs: 0,
            ..Default::default()
        })
        .unwrap(),
    );
    let target = EcmpTarget::new(
        "probing-status".to_string(),
        "127.0.0.1".to_string(),
        443,
        cfg,
        Arc::clone(&guard),
        Arc::new(LocalIpCache::new()),
        Arc::new(Notify::new()),
    );
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    let mut cold = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
        cold.push(j);
    }
    for (idx, j) in cold.into_iter().enumerate() {
        let rtt = if idx < 16 { 20.0 } else { 40.0 };
        target.finish_probe_at(
            t0,
            &scope,
            j,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: rtt,
                retransmitted: false,
            }),
        );
    }

    // Trigger refresh at t0 + PORT_REFRESH_SECS so 8 ports are reserved for Recheck.
    let t_refresh = t0 + PORT_REFRESH_SECS;
    {
        let mut inner = target.inner.lock();
        planner::schedule_if_needed(&mut inner, &target.config, &guard, t_refresh);
        assert!(
            !inner.ports.reserved.is_empty(),
            "expected recheck ports to be reserved"
        );
    }

    // Snapshot runs at `now_mono()` (which is ~t0); reserved ports must be
    // reported as "probing" rather than "ready", keeping ready count == available.
    let snap = target.snapshot();
    let probing_count = snap
        .top_ports
        .iter()
        .filter(|p| p.status == "probing")
        .count();
    let ready_count = snap
        .top_ports
        .iter()
        .filter(|p| p.status == "ready")
        .count();
    assert_eq!(probing_count, 8);
    assert_eq!(ready_count, snap.available);
}

#[test]
fn percentile_low_stock_waits_for_valid_candidates_before_exploring() {
    let cfg = Arc::new(
        EcmpOption::default()
            .resolve_with_plan(&GlobalEcmpConfig::default(), TCP_PLAN)
            .unwrap(),
    );
    assert_eq!(cfg.stock, 16);
    let target = EcmpTarget::new(
        "tcp-percentile".into(),
        "127.0.0.1".into(),
        443,
        cfg,
        Arc::new(LocalPortGuard::new()),
        Arc::new(LocalIpCache::new()),
        Arc::new(Notify::new()),
    );
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    let mut now = t0;
    for expected in [48, 32, 32, 16] {
        let mut batch = Vec::new();
        while let Some((_, job)) = target.pop_next_probe_at(now, 64) {
            assert_eq!(job.kind, ProbeKind::Explore);
            batch.push(job);
        }
        assert_eq!(batch.len(), expected);
        for (idx, job) in batch.into_iter().enumerate() {
            target.finish_probe_at(
                now,
                &scope,
                job,
                ProbeOutcome::Connected(HandshakeMetrics {
                    rtt_ms: 150.0 + (idx as f64) * 1.5,
                    retransmitted: false,
                }),
            );
        }
        now += COLD_START_BATCH_GAP_SECS;
    }
    assert!(!target.is_warming());
    assert_eq!(target.inner.lock().ports.waiting_retest.len(), 28);

    // Before candidate cooldowns expire, planner must wait instead of exploring.
    assert!(target.pop_next_probe_at(t0 + 60, 64).is_none());

    // Once candidates cool down, rechecks fill all 16 stock slots with zero extra Explore.
    let mut recheck_at = t0 + 125;
    for _ in 0..4 {
        let mut batch = Vec::new();
        while let Some((_, job)) = target.pop_next_probe_at(recheck_at, 64) {
            assert_eq!(
                job.kind,
                ProbeKind::Recheck,
                "sufficient valid candidates must suppress extra Explore"
            );
            batch.push(job);
        }
        if batch.is_empty() {
            recheck_at += COLD_START_BATCH_GAP_SECS;
            continue;
        }
        for job in batch {
            target.finish_probe_at(
                recheck_at,
                &scope,
                job,
                ProbeOutcome::Connected(HandshakeMetrics {
                    rtt_ms: 145.0,
                    retransmitted: false,
                }),
            );
        }
        if target.inner.lock().ports.qualified_count(now_mono()) >= 16 {
            break;
        }
        recheck_at += COLD_START_BATCH_GAP_SECS;
    }
    let snap = target.snapshot();
    assert_eq!(snap.stats.explore.attempted, 128);
    assert_eq!(snap.stats.recheck.attempted, 16);
    assert_eq!(target.inner.lock().ports.qualified_count(now_mono()), 16);

    // If inventory and remaining candidates both drop below target stock
    // and free < stock/2, Explore resumes to replenish.
    let replenish_at = recheck_at + 200;
    {
        let mut inner = target.inner.lock();
        inner.ports.drain_expired_cooling(replenish_at);
        let drop_ports: Vec<u16> = inner.ports.ready_ports.iter().map(|e| e.port).collect();
        for p in drop_ports {
            inner.ports.disqualify_port(p, replenish_at);
        }
        inner.ports.waiting_retest.truncate(4);
        inner.schedule.next_batch_at = 0;
    }
    let mut replenish = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(replenish_at, 64) {
        replenish.push(job);
    }
    assert!(
        replenish.iter().any(|j| j.kind == ProbeKind::Explore),
        "insufficient candidates after disqualifications must resume Explore"
    );
}

#[test]
fn bimodal_admission_keeps_fastest_ports_up_to_stock_shortfall() {
    let cfg = Arc::new(
        EcmpOption::default()
            .resolve_with_plan(
                &GlobalEcmpConfig {
                    cooldown_secs: 0,
                    ..Default::default()
                },
                QUIC_PLAN,
            )
            .unwrap(),
    );
    assert_eq!(cfg.stock, 4);
    let target = EcmpTarget::new(
        "quic-bands".into(),
        "127.0.0.1".into(),
        443,
        cfg,
        Arc::new(LocalPortGuard::new()),
        Arc::new(LocalIpCache::new()),
        Arc::new(Notify::new()),
    );
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    let mut jobs = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(t0, 64) {
        jobs.push(job);
    }
    assert_eq!(jobs.len(), QUIC_PLAN.initial);

    // 12 ports in the fast band (150..161ms) and 4 in the slow band (250ms).
    let mut fastest_four = Vec::new();
    for (idx, job) in jobs.into_iter().enumerate() {
        let rtt_ms = if idx < 12 {
            let ms = 150.0 + idx as f64;
            if idx < 4 {
                fastest_four.push(job.port);
            }
            ms
        } else {
            250.0
        };
        target.finish_probe_at(
            t0,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms,
                retransmitted: false,
            }),
        );
    }
    {
        let inner = target.inner.lock();
        assert!(inner.baseline.split);
        assert_eq!(inner.ports.qualified_count(now_mono()), 4);
        let admitted: HashSet<u16> =
            inner.ports.ready_ports.iter().map(|e| e.port).collect();
        for p in &fastest_four {
            assert!(
                admitted.contains(p),
                "fastest port {p} must be retained in bimodal admission"
            );
        }
    }

    // Drop 3 ports so free (1) < stock/2 (2), triggering one replenishment batch
    // with 6 fast-band seeds; only the 3 fastest new seeds should be admitted.
    let t1 = t0 + 10;
    {
        let mut inner = target.inner.lock();
        for &p in fastest_four.iter().skip(1) {
            inner.ports.disqualify_port(p, t1);
        }
        inner.schedule.next_batch_at = 0;
    }
    let mut replenish = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(t1, 64) {
        replenish.push(job);
    }
    assert_eq!(replenish.len(), QUIC_PLAN.explore);
    let mut next_fastest_three = Vec::new();
    for (idx, job) in replenish.into_iter().enumerate() {
        let rtt_ms = if idx < 6 {
            let ms = 140.0 + idx as f64;
            if idx < 3 {
                next_fastest_three.push(job.port);
            }
            ms
        } else {
            260.0
        };
        target.finish_probe_at(
            t1,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms,
                retransmitted: false,
            }),
        );
    }
    let inner = target.inner.lock();
    assert_eq!(inner.ports.qualified_count(now_mono()), 4);
    let admitted: HashSet<u16> =
        inner.ports.ready_ports.iter().map(|e| e.port).collect();
    assert!(admitted.contains(&fastest_four[0]));
    for p in &next_fastest_three {
        assert!(admitted.contains(p));
    }
}

#[test]
fn maintenance_counts_qualified_leases_and_preserves_ready_ports() {
    let cfg = EcmpOption::default()
        .resolve_with_plan(&GlobalEcmpConfig::default(), QUIC_PLAN).unwrap();
    for leased in [0, 3] {
        let target = EcmpTarget::new(
            "local".into(), "127.0.0.1".into(), 443, Arc::new(cfg.clone()),
            Arc::new(LocalPortGuard::new()), Arc::new(LocalIpCache::new()),
            Arc::new(Notify::new()),
        );
        let scope = PoolScope {
            dst_addr: "127.0.0.1:443".parse().unwrap(),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());
        for port in 61000..61004 {
            target.seed_ready_port(port, 10.0);
        }
        let mut leases = Vec::new();
        for _ in 0..leased {
            let Ok(lease) = target.try_acquire_preferred_port(&scope)
            else { panic!("expected lease") };
            leases.push(lease);
        }
        let now = now_mono() + PORT_REFRESH_SECS + 2;
        {
            let mut inner = target.inner.lock();
            inner.schedule.cold = false;
            planner::schedule_if_needed(&mut inner, &cfg, &target.guard, now);
            assert_eq!(
                inner.batch.queue.iter().filter(|job| job.kind == ProbeKind::Explore).count(),
                MAINTENANCE_EXPLORE,
            );
            assert_eq!(inner.ports.ready_ports.len(), if leased == 0 { 2 } else { 1 });
        }
        if leased > 0 {
            drop(leases.pop());
            assert_eq!(target.inner.lock().ports.qualified_count(now), 4);
            leases[0].feedback(PortFeedback::PathError);
            assert_eq!(target.inner.lock().ports.qualified_count(now), 3);
            let mut inner = target.inner.lock();
            inner.ports.drain_expired_cooling(now + PORT_TTL_SECS);
            assert_eq!(inner.ports.qualified_count(now + PORT_TTL_SECS), 0);
        }
    }
}

#[test]
fn business_lease_release_restores_immediately_while_bind_conflict_cools() {
    let target = test_target(125, Some("61000-61127"));
    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());
    {
        let mut inner = target.inner.lock();
        inner.schedule.cold = false;
        inner.baseline.cut = 50.0;
    }
    target.seed_ready_port(61010, 20.0);

    let acquire = || match target.try_acquire_preferred_port(&scope) {
        Ok(lease) => lease,
        Err(reason) => panic!("expected lease, got {reason:?}"),
    };

    // 1. Normal connected release restores immediately despite cooldown_secs=125.
    let mut lease = acquire();
    assert_eq!(lease.port(), 61010);
    assert_eq!(target.snapshot().state, "active");
    let summary = target.proxy_summary();
    assert_eq!((summary.available, summary.state), (0, "active"));
    lease.feedback(PortFeedback::Connected(Some(HandshakeMetrics {
        rtt_ms: 19.5,
        retransmitted: false,
    })));
    drop(lease);
    let snap = target.snapshot();
    assert_eq!((snap.available, snap.cooling, snap.in_use), (1, 0, 0));

    // 2. Cancelled dial (drop without feedback) restores immediately.
    let lease = acquire();
    drop(lease);
    let snap = target.snapshot();
    assert_eq!((snap.available, snap.cooling, snap.in_use), (1, 0, 0));

    // 3. TargetRejected restores immediately without cooling or disqualifying.
    let mut lease = acquire();
    lease.feedback(PortFeedback::TargetRejected);
    drop(lease);
    let snap = target.snapshot();
    assert_eq!((snap.available, snap.cooling, snap.in_use), (1, 0, 0));

    // 4. BindConflict enters cooldown and stays in cooling inventory.
    let mut lease = acquire();
    lease.feedback(PortFeedback::BindConflict);
    drop(lease);
    let snap = target.snapshot();
    assert_eq!((snap.available, snap.cooling, snap.in_use), (0, 1, 0));
    assert!(matches!(
        target.try_acquire_preferred_port(&scope),
        Err(FallbackReason::Empty)
    ));
    {
        let inner = target.inner.lock();
        let rec = inner.ports.measured.get(&61010).expect("cooled port record");
        assert!(rec.hold_until(inner.ports.epoch) >= now_mono() + 120);
    }

    // 5. Timeout / PathError disqualifies instead of restoring or cooling.
    target.seed_ready_port(61011, 21.0);
    let mut lease = acquire();
    assert_eq!(lease.port(), 61011);
    lease.feedback(PortFeedback::Timeout);
    drop(lease);
    let snap = target.snapshot();
    assert_eq!((snap.available, snap.cooling, snap.in_use), (0, 1, 0));
}

#[test]
fn quic_waits_for_candidates_and_explores_when_blocked() {
    use crate::app::ecmp::EcmpManager;

    let manager = EcmpManager::new(GlobalEcmpConfig::default());
    let make = |plan| {
        let cfg = EcmpOption::default()
            .resolve_with_plan(&manager.global_cfg, plan).unwrap();
        manager.create_target_with_resolved("local".into(), "127.0.0.1".into(), 443, cfg)
    };
    let tcp = make(TCP_PLAN);
    let quic = make(QUIC_PLAN);
    let other = make(QUIC_PLAN);
    let scope = PoolScope {
        dst_addr: "127.0.0.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    quic.ensure_scope(scope.clone());
    let now = now_mono();
    for _ in 0..16 {
        let (_, job) = quic.pop_next_probe_at(now, 1).unwrap();
        assert_eq!(job.kind, ProbeKind::Explore);
        quic.finish_probe_at(now, &scope, job, ProbeOutcome::Connected(
            HandshakeMetrics { rtt_ms: 50.0, retransmitted: false },
        ));
    }
    let due = now + quic.config.cooldown_secs as i64;
    assert_eq!(quic.schedule_status(now).next_schedule_at, Some(due));
    assert!(quic.pop_next_probe_at(due - 1, 1).is_none());
    let candidates = quic.inner.lock().ports.waiting_retest.clone();
    assert_eq!(candidates.len(), 4);
    for &port in &candidates {
        assert!(other.guard.try_acquire(false, port));
        assert!(tcp.guard.try_acquire(false, port));
        tcp.guard.release(false, port);
    }
    assert_eq!(quic.snapshot().transport, "quic");
    // Two batches of eight produce four new candidates, then exploration stops.
    for at in [due, due + COLD_START_BATCH_GAP_SECS] {
        for _ in 0..QUIC_PLAN.explore {
            let (_, next) = quic.pop_next_probe_at(at, 1).unwrap();
            assert_eq!(next.kind, ProbeKind::Explore);
            quic.finish_probe_at(at, &scope, next, ProbeOutcome::Connected(
                HandshakeMetrics { rtt_ms: 50.0, retransmitted: false },
            ));
        }
    }
    let wake = due + quic.config.cooldown_secs as i64;
    assert_eq!(quic.schedule_status(due + 5).next_schedule_at, Some(wake));
    assert!(quic.pop_next_probe_at(wake - 1, 1).is_none());
    for port in candidates {
        other.guard.release(false, port);
    }
}

#[test]
fn snapshot_excludes_draining_socket_without_removing_qualification() {
    let target = test_target(125, None);
    target.seed_ready_port(61001, 12.0);
    assert!(target.guard.try_acquire(false, 61001));
    let driver = target.guard.pin_driver(false, 61001);
    target.guard.release(false, 61001);
    let snapshot = target.snapshot();
    assert_eq!(snapshot.available, 0);
    assert_eq!(snapshot.top_ports[0].status, "busy");
    assert_eq!(snapshot.state, "active");
    let summary = target.proxy_summary();
    assert_eq!((summary.available, summary.state), (0, snapshot.state));
    assert_eq!(target.inner.lock().ports.qualified_count(now_mono()), 1);
    drop(driver);
    assert_eq!(target.snapshot().available, 1);
}

#[test]
fn steady_busy_candidate_cannot_retrigger_exploration() {
    for cooling in [7, 8] {
        let target = test_target(125, None);
        let scope = PoolScope {
            dst_addr: "127.0.0.1:443".parse().unwrap(),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());
        let now = now_mono();
        {
            let mut inner = target.inner.lock();
            inner.schedule.cold = false;
            inner.schedule.next_maintenance_at = now + MAINTENANCE_INTERVAL_SECS;
            let measured = inner.ports.to_rel(now - 150);
            for port in 61000..=61000 + cooling {
                inner.ports.measured.entry(port).or_default().measured_rel = measured;
                inner.ports.waiting_retest.push(port);
                if port != 61000 {
                    inner.ports.mark_cooldown(port, now + 60, now);
                }
            }
        }
        assert!(target.guard.try_acquire(false, 61000));
        let expected = if cooling == 7 { TCP_PLAN.explore } else { 0 };
        for _ in 0..expected {
            let (_, job) = target.pop_next_probe_at(now, 1).unwrap();
            assert_eq!(job.kind, ProbeKind::Explore);
            target.finish_probe_at(now, &scope, job, ProbeOutcome::Connected(
                HandshakeMetrics { rtt_ms: 50.0, retransmitted: false },
            ));
        }
        assert!(target.pop_next_probe_at(now, 1).is_none());
        assert_eq!(target.schedule_status(now).next_schedule_at, Some(now + 60));
        assert!(target.pop_next_probe_at(now + 59, 1).is_none());
        let (_, job) = target.pop_next_probe_at(now + 60, 1).unwrap();
        assert_eq!(job.kind, ProbeKind::Recheck);
        let inner = target.inner.lock();
        assert!(!inner.ports.waiting_retest.contains(&61000));
        assert!(inner.ports.measured.contains_key(&61000));
        target.guard.release(false, 61000);
    }
}

#[test]
fn disqualification_removes_candidate_without_erasing_cooldown() {
    let mut ports = PortInventory::new();
    let now = now_mono();
    ports.mark_cooldown(61001, now + 125, now);
    ports.waiting_retest.extend([61001, 61002]);
    ports.disqualify_port(61001, now);
    assert_eq!(ports.waiting_retest, [61002]);
    assert_eq!(ports.measured[&61001].hold_until(ports.epoch), now + 125);
}

#[test]
fn disabling_mid_explore_batch_restores_ports_after_cooldown_in_small_range() {
    let target = test_target(125, Some("61000-61063"));
    let scope = PoolScope {
        dst_addr: "127.0.0.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());
    let t0 = now_mono();

    // Pop 20 probes from the 48-port cold-start batch: finish 16 into seed_round,
    // leave 4 inflight, and leave the remaining 28 queued.
    let mut popped = Vec::new();
    for _ in 0..20 {
        let (_, job) = target.pop_next_probe_at(t0, 64).unwrap();
        assert_eq!(job.kind, ProbeKind::Explore);
        popped.push(job);
    }
    let completed: Vec<_> = popped.drain(..16).collect();
    let inflight = popped;
    for job in &completed {
        target.finish_probe_at(
            t0,
            &scope,
            *job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 20.0,
                retransmitted: false,
            }),
        );
    }

    // Disable mid-batch: completed seed_round measurements must be cleared while
    // keeping cooldowns intact, and inflight probes must finish cleanly.
    assert!(target.set_enabled_at(false, t0));
    {
        let inner = target.inner.lock();
        assert!(!inner.batch.open);
        assert!(inner.batch.queue.is_empty());
        assert!(inner.batch.seed_round.is_empty());
        for job in &completed {
            let rec = inner.ports.measured[&job.port];
            assert_eq!(rec.measured_rel, 0);
            assert_eq!(rec.hold_until(inner.ports.epoch), t0 + 125);
        }
    }
    for job in &inflight {
        target.finish_probe_at(
            t0,
            &scope,
            *job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 20.0,
                retransmitted: false,
            }),
        );
    }
    {
        let inner = target.inner.lock();
        assert_eq!(inner.batch.inflight, 0);
        assert_eq!(inner.schedule.initial_explored, 0);
        for job in &inflight {
            let rec = inner.ports.measured[&job.port];
            assert_eq!(rec.measured_rel, 0);
            assert_eq!(rec.hold_until(inner.ports.epoch), t0 + 125);
        }
    }

    // Re-enable before cooldown expires: cooling ports must NOT be probed early.
    assert!(target.set_enabled_at(true, t0 + 10));
    let cooling_ports: HashSet<u16> = completed
        .iter()
        .chain(inflight.iter())
        .map(|j| j.port)
        .collect();
    let mut during_cooldown = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(t0 + 10, 64) {
        assert!(
            !cooling_ports.contains(&job.port),
            "port {} must respect cooldown after mid-batch disable",
            job.port
        );
        during_cooldown.push(job);
    }
    assert_eq!(during_cooldown.len(), 64 - cooling_ports.len());
    // Finish the 44 non-cooling ports with identical RTT so stock remains below
    // target and the 20 interrupted ports are the only remaining fresh ports.
    for job in during_cooldown {
        target.finish_probe_at(
            t0 + 10,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 45.0,
                retransmitted: false,
            }),
        );
    }

    // After cooldown expires (still well inside PORT_TTL_SECS), all 20
    // previously interrupted ports (both seed_round and inflight) must be
    // eligible for fresh exploration again across the remaining cold batches.
    let mut explored_after_cooldown = HashSet::new();
    for step in 0..2 {
        let ts = t0 + 130 + step * COLD_START_BATCH_GAP_SECS;
        while let Some((_, job)) = target.pop_next_probe_at(ts, 64) {
            if job.kind == ProbeKind::Explore {
                explored_after_cooldown.insert(job.port);
            }
            target.finish_probe_at(
                ts,
                &scope,
                job,
                ProbeOutcome::Connected(HandshakeMetrics {
                    rtt_ms: 20.0,
                    retransmitted: false,
                }),
            );
        }
    }
    assert_eq!(
        explored_after_cooldown, cooling_ports,
        "all interrupted seed_round/inflight ports must be re-explorable once cooled"
    );
}

#[test]
fn disabling_mid_recheck_batch_preserves_qualified_and_waiting_retest_candidates() {
    let target = test_target(125, Some("61000-61063"));
    let scope = PoolScope {
        dst_addr: "127.0.0.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());
    let t0 = now_mono();
    let scope_gen = target.current_scope_gen();

    // Seed 3 qualified ports (refresh) and 3 waiting_retest candidates.
    // Assign one of each to: completed retest_round, inflight, and queued.
    let qual_done = 61000;
    let qual_inflight = 61001;
    let qual_queued = 61002;
    let wait_done = 61010;
    let wait_inflight = 61011;
    let wait_queued = 61012;

    {
        let mut inner = target.inner.lock();
        inner.schedule.cold = false;
        inner.schedule.next_batch_at = 0;
        inner.schedule.next_maintenance_at = t0 + MAINTENANCE_INTERVAL_SECS;
        for port in [qual_done, qual_inflight, qual_queued] {
            inner.ports.qualify_port(&target.config, port, 18.0, t0 - 300, t0);
            inner.ports.remove_ready(port);
        }
        inner.ports.measured.get_mut(&qual_done).unwrap().over_limit = true;
        let measured_rel = inner.ports.to_rel(t0 - 300);
        for port in [wait_done, wait_inflight, wait_queued] {
            inner.ports.measured.entry(port).or_default().measured_rel = measured_rel;
        }
        inner.batch.open = true;
        for port in [
            qual_done,
            wait_done,
            qual_inflight,
            wait_inflight,
            qual_queued,
            wait_queued,
        ] {
            inner.ports.reserved.insert(port);
            inner.batch.queue.push_back(ScheduledProbe {
                port,
                kind: ProbeKind::Recheck,
                scope_gen,
            });
        }
    }

    let (_, j_qual_done) = target.pop_next_probe_at(t0, 64).unwrap();
    let (_, j_wait_done) = target.pop_next_probe_at(t0, 64).unwrap();
    let (_, j_qual_inflight) = target.pop_next_probe_at(t0, 64).unwrap();
    let (_, j_wait_inflight) = target.pop_next_probe_at(t0, 64).unwrap();
    assert_eq!(j_qual_done.port, qual_done);
    assert_eq!(j_wait_done.port, wait_done);
    assert_eq!(j_qual_inflight.port, qual_inflight);
    assert_eq!(j_wait_inflight.port, wait_inflight);

    for job in [j_qual_done, j_wait_done] {
        target.finish_probe_at(
            t0,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 17.5,
                retransmitted: false,
            }),
        );
    }

    // Disable mid-batch, then complete the two inflight probes.
    assert!(target.set_enabled_at(false, t0));
    for job in [j_qual_inflight, j_wait_inflight] {
        target.finish_probe_at(
            t0,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 18.0,
                retransmitted: false,
            }),
        );
    }

    {
        let inner = target.inner.lock();
        assert!(!inner.batch.open);
        assert!(inner.batch.queue.is_empty());
        assert!(inner.batch.retest_round.is_empty());
        assert_eq!(inner.batch.inflight, 0);
        assert!(!inner.ports.measured[&qual_done].over_limit);
        // Queued qualified port returns directly to ready_ports.
        assert!(inner.ports.ready_ports.iter().any(|e| e.port == qual_queued));
        // Inflight qualified port enters cooling_good with cooldown preserved.
        assert!(inner.ports.cooling_good.contains(&(
            inner.ports.to_rel(t0 + 125), qual_inflight,
        )));
        // Queued waiting_retest, inflight waiting_retest, and both completed
        // retest_round ports are preserved in waiting_retest (with cooldowns on
        // the probed ones).
        for port in [qual_done, wait_done, wait_inflight, wait_queued] {
            assert!(
                inner.ports.waiting_retest.contains(&port),
                "port {port} must be preserved in waiting_retest after disable"
            );
        }
        for port in [qual_done, wait_done, qual_inflight, wait_inflight] {
            assert_eq!(
                inner.ports.measured[&port].hold_until(inner.ports.epoch),
                t0 + 125
            );
        }
    }

    // Re-enable after cooldown: all preserved candidates are eligible for Recheck.
    let t_resume = t0 + 130;
    assert!(target.set_enabled_at(true, t_resume));
    let mut rechecked = HashSet::new();
    while let Some((_, job)) = target.pop_next_probe_at(t_resume, 64) {
        if job.kind == ProbeKind::Recheck {
            rechecked.insert(job.port);
        }
        target.finish_probe_at(
            t_resume,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 17.0,
                retransmitted: false,
            }),
        );
    }
    for port in [qual_done, wait_done, wait_inflight, wait_queued] {
        assert!(
            rechecked.contains(&port),
            "preserved candidate port {port} should be rechecked after re-enabling"
        );
    }
}

#[test]
fn tcp_reserve_expands_under_load_then_stops_and_respects_cap() {
    let target = test_target(0, None);
    let scope = PoolScope {
        dst_addr: "127.0.0.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());
    let now = now_mono();
    {
        let mut inner = target.inner.lock();
        inner.schedule.cold = false;
        inner.schedule.next_maintenance_at = now + MAINTENANCE_INTERVAL_SECS;
    }
    for p in 61000..61008 {
        target.seed_ready_port(p, 10.0);
    }
    let mut leases = Vec::new();
    for expected in [12, 16] {
        while let Ok(lease) = target.try_acquire_preferred_port(&scope) {
            leases.push(lease);
        }
        let mut jobs = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(now, 64) {
            jobs.push(j);
        }
        assert_eq!(jobs.len(), TCP_PLAN.explore);
        for (i, j) in jobs.into_iter().enumerate() {
            target.finish_probe_at(now, &scope, j, ProbeOutcome::Connected(
                HandshakeMetrics {
                    rtt_ms: if i % 2 == 0 { 10.0 } else { 50.0 },
                    retransmitted: false,
                },
            ));
        }
        assert_eq!(target.inner.lock().ports.qualified_count(now), expected);
        assert_eq!(target.snapshot().available, 4);
        assert!(target.pop_next_probe_at(now, 64).is_none());
    }
    while let Ok(lease) = target.try_acquire_preferred_port(&scope) {
        leases.push(lease);
    }
    assert_eq!(leases.len(), 16);
    assert!(target.pop_next_probe_at(now, 64).is_none());
    drop(leases);
    assert_eq!(target.snapshot().available, 16);
}

#[test]
fn maintenance_reuses_eligible_measurements_and_expires_excess_stock() {
    let target = test_target(0, Some("61000-61063"));
    let scope = PoolScope {
        dst_addr: "127.0.0.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());
    let now = now_mono() + PORT_REFRESH_SECS + 2;
    {
        let mut inner = target.inner.lock();
        inner.schedule.cold = false;
        inner.baseline.cut = 30.0;
        for port in 61000..61016 {
            let ms = if port < 61008 { 10.0 } else { 20.0 };
            inner.ports.qualify_port(&target.config, port, ms, now - PORT_REFRESH_SECS, now);
        }
        let measured = inner.ports.to_rel(now - 300);
        for port in 61016..61063 {
            inner.ports.measured.entry(port).or_default().measured_rel = measured;
        }
        inner.ports.waiting_retest.push(61016);
        inner.ports.mark_cooldown(61017, now + 60, now);
        // Leave exactly seven revisit candidates after shared reservations.
        for port in 61018..61056 {
            assert!(target.guard.try_acquire(false, port));
        }
    }
    let mut jobs = Vec::new();
    while let Some((_, j)) = target.pop_next_probe_at(now, 64) {
        match j.kind {
            ProbeKind::Recheck => assert!(j.port < 61008),
            ProbeKind::Explore => assert_eq!(j.port, 61063),
            ProbeKind::Revisit => assert!((61056..61063).contains(&j.port)),
        }
        jobs.push(j);
    }
    assert_eq!(jobs.len(), MAINTENANCE_EXPLORE + TCP_PLAN.recheck);
    assert_eq!(jobs.iter().filter(|j| j.kind == ProbeKind::Revisit).count(), 7);
    for job in jobs {
        target.finish_probe_at(now, &scope, job, ProbeOutcome::Connected(
            HandshakeMetrics { rtt_ms: 10.0, retransmitted: false },
        ));
    }
    let mut inner = target.inner.lock();
    assert_eq!(inner.stats.explore.report(0.0).valid, 1);
    assert_eq!(inner.baseline.seen.len(), 1);
    assert_eq!(inner.ports.qualified_count(now), 16);
    let later = now + PORT_REFRESH_SECS + 1;
    inner.ports.drain_expired_cooling(later);
    assert_eq!(inner.ports.qualified_count(later), 8);
}

#[test]
fn tcp_refresh_defers_to_refill_and_respects_shared_occupancy() {
    // With stock 16, enter refill below four and exit at eight.
    for (available, cooling, refilling, refresh, candidates) in [
        (3, 0, false, 0, 5),
        (4, 0, false, 2, 0),
        (5, 0, true, 0, 3),
        (8, 0, true, 4, 0),
        (3, 5, true, 1, 0),
        (1, 7, true, 0, 0),
    ] {
        let manager = EcmpManager::new(GlobalEcmpConfig::default());
        let target = manager.register_target(
            "refill".into(), "127.0.0.1".into(), 443,
            &EcmpOption { enabled: true, ..Default::default() },
        ).unwrap();
        target.ensure_scope(PoolScope {
            dst_addr: "127.0.0.1:443".parse().unwrap(),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        });
        let now = now_mono() + PORT_REFRESH_SECS + 2;
        let mut inner = target.inner.lock();
        inner.schedule.cold = false;
        inner.schedule.refilling = refilling;
        for port in 61000..61016 {
            inner.ports.qualify_port(
                &target.config, port, 10.0, now - PORT_REFRESH_SECS, now,
            );
            if port >= 61016 - cooling {
                inner.ports.mark_cooldown(port, now + 60, now);
            } else if port >= 61000 + available {
                assert!(target.guard.try_acquire(false, port));
            }
        }
        let measured = inner.ports.to_rel(now - 300);
        for port in 61100..61108 {
            inner.ports.measured.entry(port).or_default().measured_rel = measured;
            inner.ports.waiting_retest.push(port);
        }
        planner::schedule_if_needed(&mut inner, &target.config, &target.guard, now);
        let rechecks: Vec<_> = inner.batch.queue.iter()
            .filter(|job| job.kind == ProbeKind::Recheck)
            .map(|job| job.port)
            .collect();
        let expected: Vec<_> = (61000..61000 + refresh)
            .chain(61100..61100 + candidates)
            .collect();
        assert_eq!(rechecks, expected);
        assert_eq!(
            inner.available_ports(&target.guard, |_, _| {}),
            usize::from(available - refresh),
        );
    }
}

#[test]
fn tcp_refresh_preserves_ready_inventory_with_long_lived_leases() {
    for (stock, leased) in [(28, 12), (28, 16), (32, 26), (32, 30)] {
        let manager = EcmpManager::new(GlobalEcmpConfig::default());
        let target = manager.register_target(
            "refresh".into(), "127.0.0.1".into(), 443,
            &EcmpOption { enabled: true, ..Default::default() },
        ).unwrap();
        let scope = PoolScope {
            dst_addr: "127.0.0.1:443".parse().unwrap(),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());
        for port in 61000..61000 + stock {
            target.seed_ready_port(port, 20.0);
        }
        let mut leases = Vec::new();
        for _ in 0..leased {
            let Ok(lease) = target.try_acquire_preferred_port(&scope)
            else { panic!("expected lease") };
            leases.push(lease);
        }
        let at_cap = usize::from(stock) == target.config.stock * 2;
        {
            let mut inner = target.inner.lock();
            inner.schedule.cold = false;
            inner.schedule.refilling = at_cap;
        }
        let ready = usize::from(stock - leased);
        let start = now_mono() + 2;
        let mut refreshed = HashSet::new();
        for offset in [PORT_REFRESH_SECS, PORT_REFRESH_SECS + MAINTENANCE_INTERVAL_SECS] {
            let now = start + offset;
            let mut jobs = Vec::new();
            while let Some((_, job)) = target.pop_next_probe_at(now, 64) {
                if job.kind == ProbeKind::Recheck {
                    assert!(refreshed.insert(job.port));
                }
                jobs.push(job);
            }
            if at_cap {
                let inner = target.inner.lock();
                assert!(inner.schedule.refilling);
                assert_eq!(inner.batch.goal, usize::from(stock));
                assert_eq!(inner.ports.ready_ports.len(), ready / 2);
            }
            for job in jobs {
                target.finish_probe_at(now, &scope, job, ProbeOutcome::Connected(
                    HandshakeMetrics { rtt_ms: 20.0, retransmitted: false },
                ));
            }
        }
        assert_eq!(refreshed.len(), ready);
        let mut inner = target.inner.lock();
        inner.ports.drain_expired_cooling(start + PORT_TTL_SECS);
        assert_eq!(inner.ports.ready_ports.len(), ready);
    }
}

#[test]
fn percentile_refill_wakes_once_and_counts_pending_cooling_supply() {
    let manager = EcmpManager::new(GlobalEcmpConfig::default());
    let target = manager.register_target(
        "reserve".into(), "127.0.0.1".into(), 443,
        &EcmpOption {
            enabled: true, strategy: EcmpStrategy::Percentile, ..Default::default()
        },
    ).unwrap();
    assert_eq!(target.config.cooldown_secs, 125);
    assert!(manager.wake.notified().now_or_never().is_some());
    let scope = PoolScope {
        dst_addr: "127.0.0.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());
    let now = now_mono();
    for port in 61000..61016 {
        target.seed_ready_port(port, 10.0);
    }
    {
        let mut inner = target.inner.lock();
        inner.schedule.cold = false;
        inner.schedule.next_maintenance_at = now + MAINTENANCE_INTERVAL_SECS;
        inner.baseline.cut = 20.0;
        let measured = inner.ports.to_rel(now - 200);
        for p in 61100..61112 {
            inner.ports.measured.entry(p).or_default().measured_rel = measured;
            inner.ports.waiting_retest.push(p);
        }
    }
    let mut leases = Vec::new();
    for left in (0..16).rev() {
        let Ok(lease) = target.try_acquire_preferred_port(&scope)
        else { panic!("expected lease") };
        leases.push(lease);
        assert_eq!(manager.wake.notified().now_or_never().is_some(), left == 3);
    }
    // Only half pass the first round. The second must request exactly four
    // more, even though none of the first four has cooled down yet.
    for expected in [8, 4] {
        let mut jobs = Vec::new();
        while let Some((_, job)) = target.pop_next_probe_at(now, 64) {
            assert_eq!(job.kind, ProbeKind::Recheck);
            jobs.push(job);
        }
        assert_eq!(jobs.len(), expected);
        assert_eq!(target.inner.lock().batch.goal, 24);
        for (i, job) in jobs.into_iter().enumerate() {
            target.finish_probe_at(now, &scope, job, ProbeOutcome::Connected(
                HandshakeMetrics {
                    rtt_ms: if i < 4 { 10.0 } else { 40.0 },
                    retransmitted: false,
                },
            ));
        }
        assert_eq!(target.inner.lock().batch.goal, 0);
    }
    assert_eq!(target.inner.lock().ports.cooling_good.len(), 8);
    assert!(target.pop_next_probe_at(now + 130, 64).is_none());
    assert_eq!(target.inner.lock().ports.ready_ports.len(), 8);
}

#[test]
fn due_refill_rechecks_recovered_inventory_before_starting_a_batch() {
    let (target, _) = quality_target();
    let now = now_mono();
    let maintenance = now + MAINTENANCE_INTERVAL_SECS;
    {
        let mut inner = target.inner.lock();
        inner.schedule.refilling = true;
        inner.schedule.next_maintenance_at = maintenance;
        inner.schedule.next_batch_at = now;
        for port in 61000..61008 {
            inner.ports.qualify_port(&target.config, port, 10.0, now, now);
            assert!(target.guard.try_acquire(false, port));
        }
    }
    let cached = target.schedule_status(now);
    assert_eq!(cached.next_schedule_at, Some(now));
    assert!(cached.cold_or_refilling);

    // Shared reservations disappear without dirtying this target's cache.
    target.take_schedule_dirty();
    for port in 61000..61008 {
        target.guard.release(false, port);
    }
    assert!(!target.take_schedule_dirty());
    let pop = target.pop_next_probe_with_status(now + 1, 1, false);
    assert!(pop.job.is_none());
    assert!(!pop.status.cold_or_refilling);
    assert!(!pop.status.has_busy_ready);
    assert_eq!(pop.status.next_schedule_at, Some(maintenance));
    assert!(!target.is_batch_open());
}

#[test]
fn refill_wakes_again_after_cooling_supply_is_consumed() {
    let (target, scope) = quality_target();
    let now = now_mono();
    let before = now - 125;
    let maintenance = before + MAINTENANCE_INTERVAL_SECS;
    {
        let mut inner = target.inner.lock();
        for port in 61000..61008 {
            inner.ports.qualify_port(&target.config, port, 10.0, before, before);
        }
    }
    let mut leases = Vec::new();
    let mut acquire = || {
        let Ok(lease) = target.try_acquire_preferred_port(&scope)
        else { panic!("expected lease") };
        leases.push(lease);
    };
    for _ in 0..8 {
        acquire();
    }
    assert!(target.wake.notified().now_or_never().is_some());
    {
        let mut inner = target.inner.lock();
        assert!(!inner.schedule.refilling);
        inner.schedule.refilling = true;
        inner.schedule.next_maintenance_at = maintenance;
        for port in 61008..61012 {
            inner.ports.qualify_port(&target.config, port, 10.0, before, before);
            inner.ports.mark_cooldown(port, now, before);
        }
    }
    assert_eq!(target.schedule_status(before).next_schedule_at, Some(maintenance));
    assert!(target.inner.lock().schedule.refilling);

    // No scheduler pass between cooldown expiry and the new low watermark.
    acquire();
    acquire();
    assert!(target.wake.notified().now_or_never().is_none());
    acquire();
    assert!(target.wake.notified().now_or_never().is_some());
    acquire();
    assert!(target.wake.notified().now_or_never().is_none());
}

#[test]
fn low_watermark_does_not_repeat_a_wake_for_an_already_scheduled_batch() {
    let (target, scope) = quality_target();
    let now = now_mono();
    {
        let mut inner = target.inner.lock();
        inner.schedule.next_batch_at = now + 60;
        inner.schedule.next_maintenance_at = now + MAINTENANCE_INTERVAL_SECS;
    }
    let _ = target.try_acquire_preferred_port(&scope);
    assert!(target.wake.notified().now_or_never().is_some());
    assert_eq!(target.schedule_status(now).next_schedule_at, Some(now + 60));
    let _ = target.try_acquire_preferred_port(&scope);
    assert!(target.wake.notified().now_or_never().is_none());
}

#[test]
fn refill_wakes_after_a_lease_fails_at_the_inventory_cap() {
    let (target, scope) = quality_target();
    let now = now_mono();
    let maintenance = now + MAINTENANCE_INTERVAL_SECS;
    target.inner.lock().schedule.next_maintenance_at = maintenance;
    for port in 61000..61016 {
        target.seed_ready_port(port, 10.0);
    }
    let mut leases = Vec::new();
    for _ in 0..16 {
        let Ok(lease) = target.try_acquire_preferred_port(&scope)
        else { panic!("expected lease") };
        leases.push(lease);
    }
    assert!(target.wake.notified().now_or_never().is_none());
    assert!(target.pop_next_probe_at(now, 64).is_none());
    assert!(target.inner.lock().schedule.refilling);
    assert_eq!(target.schedule_status(now).next_schedule_at, Some(maintenance));

    leases[0].feedback(PortFeedback::Timeout);
    assert!(matches!(
        target.try_acquire_preferred_port(&scope),
        Err(FallbackReason::Empty)
    ));
    assert!(target.wake.notified().now_or_never().is_some());
    assert_eq!(target.schedule_status(now).next_schedule_at, Some(now));
}

#[test]
fn low_watermark_wakes_once_when_availability_skips_the_threshold() {
    for count in [0, 1, 4] {
        let (target, scope) = quality_target();
        assert_eq!(target.config.stock.div_ceil(4), 2);
        for port in 61000..61000 + count {
            target.seed_ready_port(port, 10.0);
            if port != 61000 {
                assert!(target.guard.try_acquire(false, port));
            }
        }
        let attempt = target.try_acquire_preferred_port(&scope);
        assert_eq!(attempt.is_ok(), count > 0);
        assert!(target.wake.notified().now_or_never().is_some());
        assert!(matches!(
            target.try_acquire_preferred_port(&scope),
            Err(FallbackReason::Empty)
        ));
        assert!(target.wake.notified().now_or_never().is_none());
        for port in 61001..61000 + count {
            target.guard.release(false, port);
        }
    }
}

#[test]
fn low_watermark_wake_excludes_shared_busy_ports() {
    let target = test_target(0, None);
    let scope = PoolScope {
        dst_addr: "127.0.0.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());
    target.inner.lock().schedule.cold = false;
    for port in 61000..61003 {
        target.seed_ready_port(port, 10.0);
    }
    assert!(target.guard.try_acquire(false, 61002));
    let Ok(_first) = target.try_acquire_preferred_port(&scope)
    else { panic!("expected lease") };
    assert!(target.wake.notified().now_or_never().is_some());
    let Ok(_second) = target.try_acquire_preferred_port(&scope)
    else { panic!("expected lease") };
    assert!(target.wake.notified().now_or_never().is_none());
    target.guard.release(false, 61002);
}

#[test]
fn estimated_gain_requires_fresh_baseline_and_four_ports_then_yields_to_business() {
    let target = test_target(125, None);
    let scope = PoolScope {
        dst_addr: "127.0.0.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());
    let now = now_mono();
    for (i, ms) in [10.0, 20.0, 30.0, 40.0].into_iter().enumerate() {
        target.seed_ready_port(61000 + i as u16, ms);
    }
    let Ok(_lease) = target.try_acquire_preferred_port(&scope)
    else { panic!("expected lease") };
    {
        let mut inner = target.inner.lock();
        inner.ports.mark_cooldown(61001, now + 125, now);
        for _ in 0..15 {
            inner.stats.explore.record_rtt(now, 100.0);
            inner.stats.business.record_rtt(now, 110.0);
        }
    }
    assert_eq!(target.snapshot().estimated_gain_ms, None);
    target.inner.lock().stats.explore.record_rtt(now, 100.0);
    assert!(target.guard.try_acquire(false, 61003));
    assert_eq!(target.snapshot().estimated_gain_ms, None);
    target.guard.release(false, 61003);
    let snap = target.snapshot();
    assert_eq!((snap.available, snap.cooling, snap.in_use), (2, 1, 1));
    assert_eq!(snap.estimated_gain_ms, Some(75.0));
    assert_eq!(snap.gain_ms, None);
    assert_eq!(snap.p95_gain_ms, None);

    target.inner.lock().stats.business.record_rtt(now, 110.0);
    let snap = target.snapshot();
    assert_eq!(snap.gain_ms, Some(-10.0));
    assert_eq!(snap.estimated_gain_ms, None);
    assert_eq!(snap.p95_gain_ms, None);
}

#[test]
fn observe_estimate_uses_all_ports_and_stays_out_of_global_gains() {
    let manager = EcmpManager::new(GlobalEcmpConfig::default());
    let target = manager.register_target(
        "observe".into(), "127.0.0.1".into(), 443,
        &EcmpOption {
            enabled: true, mode: EcmpMode::Observe, stock: Some(40), ..Default::default()
        },
    ).unwrap();
    target.ensure_scope(PoolScope {
        dst_addr: "127.0.0.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    });
    for p in 61000..61040 {
        target.seed_ready_port(p, if p < 61032 { 10.0 } else { 60.0 });
    }
    let now = now_mono();
    for _ in 0..64 {
        target.inner.lock().stats.explore.record_rtt(now, 100.0);
    }
    let status = manager.status_snapshot();
    let snap = &status.targets[0];
    assert_eq!(snap.top_ports.len(), TOP_PORTS_SNAPSHOT_LIMIT);
    assert_eq!(snap.estimated_gain_ms, Some(80.0));
    assert_eq!(snap.gain_ms, None);
    assert_eq!(snap.p95_gain_ms, None);
    assert_eq!(status.summary.avg_gain_ms, None);
    assert_eq!(status.summary.avg_p95_gain_ms, None);
    target.invalidate_for_network_change();
    assert_eq!(target.snapshot().estimated_gain_ms, None);
}

#[test]
fn atomic_scope_family_counters_and_best_port_order() {
    let target = test_target(0, Some("61000-61100"));
    assert!(!target.scope_is_ipv4());
    assert!(!target.scope_is_ipv6());

    let v4_scope = PoolScope {
        dst_addr: "198.51.100.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        iface: None,
        so_mark: None,
    };
    assert!(target.ensure_scope(v4_scope.clone()));
    assert!(target.scope_is_ipv4());
    assert!(!target.scope_is_ipv6());

    // Ready ports are stored worst-to-best internally, so acquisition must still
    // pop the lowest-RTT port first.
    target.seed_ready_port(61010, 40.0);
    target.seed_ready_port(61011, 15.0);
    target.seed_ready_port(61012, 25.0);

    let lease1 = match target.try_acquire_preferred_port(&v4_scope) {
        Ok(l) => l,
        Err(reason) => panic!("expected lease, got {reason:?}"),
    };
    assert_eq!(lease1.port(), 61011);
    let lease2 = match target.try_acquire_preferred_port(&v4_scope) {
        Ok(l) => l,
        Err(reason) => panic!("expected lease, got {reason:?}"),
    };
    assert_eq!(lease2.port(), 61012);
    drop(lease1);
    drop(lease2);

    target.commit_business_outcome(BusinessOutcome::PreferredConnected);
    target.commit_business_outcome(BusinessOutcome::PreferredFailed);
    target.commit_business_outcome(BusinessOutcome::Fallback(FallbackReason::Empty));
    target.commit_business_outcome(BusinessOutcome::Fallback(FallbackReason::BindError));
    target.commit_business_outcome(BusinessOutcome::ObserveOrdinary);

    let v6_scope = PoolScope {
        dst_addr: "[2001:db8::1]:443".parse().unwrap(),
        local_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };
    assert!(target.ensure_scope(v6_scope));
    assert!(!target.scope_is_ipv4());
    assert!(target.scope_is_ipv6());

    // Cumulative business counters persist across scope changes and invalidation.
    let snap = target.snapshot();
    assert_eq!(snap.issued, 1);
    assert_eq!(snap.preferred_failed, 1);
    assert_eq!(snap.fallback_empty, 1);
    assert_eq!(snap.fallback_bind_error, 1);
    let summary = target.proxy_summary();
    assert_eq!(summary.issued, 1);
    assert_eq!(summary.fallback, 2);

    target.invalidate_for_network_change();
    assert!(!target.scope_is_ipv4());
    assert!(!target.scope_is_ipv6());
    assert_eq!(target.snapshot().issued, 1);
}

#[test]
fn rechecks_share_a_cooldown_deadline_without_duplicate_entries() {
    let (target, _) = quality_target();
    let mut ports = PortInventory::new();
    let now = now_mono();
    for port in 61000..61008 {
        ports.qualify_port(&target.config, port, 15.0, now - 60, now);
        assert!(ports.reserve_probe(port, true));
        ports.release_reservation(port);
        ports.mark_cooldown(port, now + 125, now);
        let previous = ports.record_probe_measurement(port, now).unwrap();
        assert_eq!(ports.cooling_good.len(), usize::from(port - 61000));
        let obs = Observation {
            port,
            ms: 14.0,
            measured_at: now,
            kind: ProbeKind::Recheck,
        };
        assert!(ports.renew_port(&target.config, obs, previous, 20.0, now));
    }
    assert_eq!(ports.cooling_good.len(), 8);
    ports.promote_cooled(now + 124);
    assert!(ports.ready_ports.is_empty());
    ports.promote_cooled(now + 125);
    assert!(ports.cooling_good.is_empty());
    assert_eq!(ports.ready_ports.len(), 8);
    // A caller can sample the clock before waiting for the inventory lock.
    ports.drain_expired_cooling(now + 124);
    assert_eq!(ports.qualified_count(now + 125), 8);
}

#[test]
fn ready_and_cooling_ports_expire_at_the_measurement_ttl() {
    let (target, _) = quality_target();
    let mut ports = PortInventory::new();
    let now = now_mono();
    let measured = now - PORT_TTL_SECS + 1;
    for port in 61000..61003 {
        ports.qualify_port(&target.config, port, 12.0, measured, now);
    }
    ports.mark_cooldown(61001, now + 125, now);
    ports.qualify_port(&target.config, 61002, 14.0, now, now);
    ports.drain_expired_cooling(now);
    assert_eq!(ports.qualified_count(now), 3);
    ports.drain_expired_cooling(now + 1);
    assert!(ports.cooling_good.is_empty());
    assert!(ports.is_cooling(61001, now + 1));
    assert_eq!(ports.ready_ports.len(), 1);
    assert_eq!(ports.ready_ports[0].port, 61002);
    ports.drain_expired_cooling(now + 125);
    assert_eq!(ports.qualified_count(now + 125), 1);
}

#[test]
fn extending_port_cooldown_repromotes_after_extended_deadline_without_losing_port() {
    let target = test_target(125, None);
    let scope = PoolScope {
        dst_addr: "198.51.100.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope);

    let t0 = now_mono();
    {
        let mut inner = target.inner.lock();
        inner.ports.qualify_port(&target.config, 61100, 18.0, t0, t0);
        inner.ports.mark_cooldown(61100, t0 + 100, t0);
        let original = (inner.ports.to_rel(t0 + 100), 61100);
        let extended = (inner.ports.to_rel(t0 + 200), 61100);
        assert!(inner.ports.cooling_good.contains(&original));
        assert!(inner.ports.ready_ports.is_empty());

        // Replace the old deadline, preserving the longer hold on shorter updates.
        inner.ports.mark_cooldown(61100, t0 + 200, t0 + 50);
        inner.ports.mark_cooldown(61100, t0 + 150, t0 + 60);
        assert_eq!(inner.ports.cooling_good.len(), 1);
        assert!(inner.ports.cooling_good.contains(&extended));
        inner.ports.drain_expired_cooling(t0 + 100);
        assert!(inner.ports.ready_ports.is_empty());

        inner.ports.drain_expired_cooling(t0 + 200);
        assert!(inner.ports.cooling_good.is_empty());
        assert!(inner.ports.ready_ports.iter().any(|e| e.port == 61100));

        inner.ports.mark_cooldown(61100, t0 + 300, t0 + 200);
        inner.ports.mark_cooldown(61100, t0 + 400, t0 + 210);
        inner.ports.disqualify_port(61100, t0 + 220);
        assert!(inner.ports.cooling_good.is_empty());
        inner.ports.drain_expired_cooling(t0 + 450);
        assert!(inner.ports.ready_ports.is_empty());
    }
}

#[test]
fn pop_next_probe_with_status_returns_consistent_status() {
    let target = test_target(125, None);
    let scope = PoolScope {
        dst_addr: "198.51.100.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let t0 = now_mono();
    let pop = target.pop_next_probe_with_status(t0, 2, false);
    assert!(!pop.deferred_for_manual_refresh);
    let (_, job) = pop.job.expect("first cold-start probe must pop");
    assert!(pop.status.has_scope);
    assert_eq!(pop.status.inflight, 1);
    assert!(pop.status.has_queued_probes);
    assert!(pop.status.cold_or_refilling);

    target.finish_probe_at(t0, &scope, job, ProbeOutcome::Failed);
}

#[test]
fn business_scope_mismatch_triggers_same_family_refresh_only() {
    let target = test_target(125, None);
    let v4_a = PoolScope {
        dst_addr: "198.51.100.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        iface: None,
        so_mark: None,
    };
    let v4_b = PoolScope {
        dst_addr: "198.51.100.2:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        iface: None,
        so_mark: None,
    };
    let v6 = PoolScope {
        dst_addr: "[2001:db8::1]:443".parse().unwrap(),
        local_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
        iface: None,
        so_mark: None,
    };

    // No scope yet: business attempt requests on-demand refresh.
    assert!(matches!(
        target.try_acquire_preferred_port(&v4_a),
        Err(FallbackReason::Inactive)
    ));
    assert_eq!(
        target.take_all_scope_refresh_requests(),
        SCOPE_REFRESH_ON_DEMAND
    );

    target.ensure_scope(v4_a);
    assert!(!target.has_scope_refresh_requested());

    // Cross-family mismatch (e.g. Happy Eyeballs v6 branch) must NOT request refresh.
    assert!(matches!(
        target.try_acquire_preferred_port(&v6),
        Err(FallbackReason::Inactive)
    ));
    assert!(!target.has_scope_refresh_requested());

    // Same-family mismatch (e.g. rotated DNS IP or egress IP) requests refresh once.
    assert!(matches!(
        target.try_acquire_preferred_port(&v4_b),
        Err(FallbackReason::Inactive)
    ));
    assert_eq!(
        target.take_all_scope_refresh_requests(),
        SCOPE_REFRESH_ON_DEMAND
    );
    assert!(!target.has_scope_refresh_requested());
}

#[test]
fn snapshot_stock_tracks_qualified_inventory_across_states() {
    let target = test_target(125, None);
    let scope = PoolScope {
        dst_addr: "198.51.100.1:443".parse().unwrap(),
        local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        iface: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let now = now_mono();
    {
        let mut inner = target.inner.lock();
        // Seed 11 qualified ports (exceeding base stock_target=8) to mirror TCP expansion.
        for port in 61200..61211 {
            inner.ports.qualify_port(&target.config, port, 15.0, now, now);
        }
        // Move one qualified port into cooling.
        inner.ports.mark_cooldown(61210, now + 120, now);
    }

    // Lease two qualified ports, then disqualify one of them while still leased.
    let lease_good = match target.try_acquire_preferred_port(&scope) {
        Ok(l) => l,
        Err(reason) => panic!("expected lease, got {reason:?}"),
    };
    let lease_bad = match target.try_acquire_preferred_port(&scope) {
        Ok(l) => l,
        Err(reason) => panic!("expected lease, got {reason:?}"),
    };
    {
        let mut inner = target.inner.lock();
        inner.ports.disqualify_port(lease_bad.port(), now);
    }

    let snap = target.snapshot();
    assert_eq!(snap.stock_target, 8);
    assert_eq!(snap.available, 8);
    assert_eq!(snap.cooling, 1);
    assert_eq!(snap.in_use, 2);
    // 8 ready + 1 cooling + 1 still-qualified lease (disqualified lease excluded).
    assert_eq!(snap.stock, 10);
    assert!(snap.available <= snap.stock);

    drop(lease_good);
    drop(lease_bad);
    let after_release = target.snapshot();
    assert_eq!(after_release.available, 9);
    assert_eq!(after_release.cooling, 1);
    assert_eq!(after_release.in_use, 0);
    assert_eq!(after_release.stock, 10);
    assert!(after_release.available > after_release.stock_target);
    assert!(after_release.available <= after_release.stock);
}
