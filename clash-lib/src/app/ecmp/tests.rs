use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use axum::body::Body;
use http::{Request, StatusCode};
use tokio::{net::TcpListener, sync::broadcast};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use crate::{
    app::{
        api::{AppState, StreamSamplers, handlers},
        dispatcher::StatisticsManager,
        dns::{ClashResolver, MockClashResolver, ResolverKind, query::QueryContext},
        ecmp::{
            EcmpConnector, EcmpManager, EcmpOption, GlobalEcmpConfig,
            clock::now_mono,
            config::EcmpIpVersion,
            pool::AcquireAttempt,
            probe::ProbeOutcome,
            quality::{MAINTENANCE_INTERVAL_SECS, ProbeKind},
            scope::{
                LocalIpCache, PoolScope, effective_iface_name, effective_so_mark,
                resolve_business_scope,
            },
        },
        net::{OutboundInterface, get_default_outbound_interface},
        outbound::manager::OutboundManager,
        router::Router,
    },
    config::internal::proxy::OutboundProxyProtocol,
    proxy::utils::{RemoteConnector, HandshakeMetrics},
};

/// Async test resolver that genuinely stalls for `stalled_host` (simulating a
/// blackholed/hung DNS upstream) while resolving other hosts cleanly.
struct StallingTestResolver {
    stalled_host: &'static str,
    stall_duration: Duration,
    v4_map: HashMap<String, Ipv4Addr>,
    v6_map: HashMap<String, Ipv6Addr>,
}

#[async_trait]
impl ClashResolver for StallingTestResolver {
    async fn resolve(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<IpAddr>> {
        if let Some(v4) = self.resolve_v4(host, enhanced).await? {
            return Ok(Some(IpAddr::V4(v4)));
        }
        Ok(self.resolve_v6(host, enhanced).await?.map(IpAddr::V6))
    }

    async fn resolve_v4(
        &self,
        host: &str,
        _enhanced: bool,
    ) -> anyhow::Result<Option<Ipv4Addr>> {
        if host == self.stalled_host {
            tokio::time::sleep(self.stall_duration).await;
            return Ok(None);
        }
        Ok(self.v4_map.get(host).copied())
    }

    async fn resolve_v6(
        &self,
        host: &str,
        _enhanced: bool,
    ) -> anyhow::Result<Option<Ipv6Addr>> {
        if host == self.stalled_host {
            tokio::time::sleep(self.stall_duration).await;
            return Ok(None);
        }
        Ok(self.v6_map.get(host).copied())
    }

    fn cached_for(&self, _ip: IpAddr) -> Option<String> {
        None
    }

    async fn exchange(
        &self,
        _query: &QueryContext,
        _source_ip: Option<IpAddr>,
    ) -> anyhow::Result<Vec<u8>> {
        Ok(Vec::new())
    }

    fn reverse_lookup(&self, _ip: IpAddr) -> Option<String> {
        None
    }

    fn is_fake_ip(&self, _ip: IpAddr) -> bool {
        false
    }

    fn fake_ip_enabled(&self) -> bool {
        false
    }

    async fn after_router_inited(&self, _r: Arc<Router>) {}

    fn ipv6(&self) -> bool {
        true
    }

    fn set_ipv6(&self, _enable: bool) {}

    fn kind(&self) -> ResolverKind {
        ResolverKind::System
    }
}

#[test]
fn outbound_loading_validates_ecmp_conflicts_and_supported_protocols() {
    let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let manager = EcmpManager::new(GlobalEcmpConfig::default());

    // Valid TCP outbound with shorthand `ecmp: true`
    let ok_cfg: OutboundProxyProtocol = yaml_serde::from_str(
        "type: socks5\nname: ecmp-socks\nserver: 127.0.0.1\nport: 1080\necmp: true\n",
    )
    .unwrap();
    let loaded = OutboundManager::load_plain_outbounds_with_ecmp(
        vec![ok_cfg],
        &registry,
        Some(&manager),
    )
    .expect("socks5 with ecmp should load");
    assert_eq!(loaded.len(), 1);
    assert!(loaded[0].ecmp_summary().is_some());
    // Loading candidate outbounds creates targets without publishing them.
    assert!(!manager.has_targets());

    // Publishing static targets registers them into the manager.
    manager.replace_static_targets(&loaded);
    assert!(manager.has_targets());

    // Dropping loaded outbound automatically cleans up weak target in EcmpManager
    drop(loaded);
    assert!(!manager.has_targets());

    // Reject ecmp + dialer-proxy combination
    let conflict_cfg: OutboundProxyProtocol = yaml_serde::from_str(
        "type: socks5\nname: bad-chain\nserver: 127.0.0.1\nport: 1080\ndialer-proxy: entry\necmp: true\n",
    )
    .unwrap();
    let err = OutboundManager::load_plain_outbounds_with_ecmp(
        vec![conflict_cfg],
        &registry,
        Some(&manager),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("dialer-proxy"),
        "unexpected error: {err}"
    );

    // Reject ip-version conflict with literal server address
    let bad_ipver_cfg: OutboundProxyProtocol = yaml_serde::from_str(
        "type: socks5\nname: bad-ipver\nserver: 127.0.0.1\nport: 1080\necmp:\n  ip-version: ipv6\n",
    )
    .unwrap();
    let err = OutboundManager::load_plain_outbounds_with_ecmp(
        vec![bad_ipver_cfg],
        &registry,
        Some(&manager),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("ip-version"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn ecmp_tfo_request_verifies_preferred_but_preserves_fast_open_on_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let global = GlobalEcmpConfig {
        port_range: "61200-61400".to_string(),
        cooldown_secs: 0,
        ..Default::default()
    };
    let manager = EcmpManager::new(global);
    let target = manager
        .register_target(
            "local-ecmp".to_string(),
            "127.0.0.1".to_string(),
            server_addr.port(),
            &EcmpOption {
                enabled: true,
                stock: Some(8),
                ..Default::default()
            },
        )
        .unwrap();

    let scope = resolve_business_scope(
        target.local_ip_cache(),
        server_addr,
        None,
        #[cfg(target_os = "linux")]
        None,
    )
    .unwrap();
    target.ensure_scope(scope.clone());

    let mut jobs = Vec::new();
    while let Some((_, job)) = target.pop_next_probe(64) {
        jobs.push(job);
    }
    for job in jobs {
        let rtt_ms = if job.port % 2 == 0 { 20.0 } else { 40.0 };
        target.finish_probe(
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms,
                retransmitted: false,
            }),
        );
    }

    let snap_before = target.snapshot();
    assert_eq!(snap_before.state, "active");
    assert_eq!(snap_before.method, "bands");
    assert!(snap_before.available > 0);
    assert!(snap_before.disable_ipv6_autoflowlabel);

    // Request tfo=true: preferred ECMP dial must still perform a verified
    // standard TCP 3-way handshake and collect real business handshake metrics.
    let connector = RemoteConnector::Ecmp(EcmpConnector::new(Arc::clone(&target)));
    let resolver = Arc::new(MockClashResolver::new());
    let stream = connector
        .connect_stream(
            resolver,
            "127.0.0.1",
            server_addr.port(),
            true,
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .await
        .expect("connect via ECMP should succeed");

    let (_accepted, peer_addr) = listener.accept().await.unwrap();
    assert!(
        (61200..=61400).contains(&peer_addr.port()),
        "expected source port in preferred range, got {}",
        peer_addr.port()
    );
    assert_eq!(
        peer_addr.port() % 2,
        0,
        "expected source port from fast band, got {}",
        peer_addr.port()
    );

    let snap_active = target.snapshot();
    assert_eq!(snap_active.issued, 1);
    assert_eq!(snap_active.preferred_attempted, 1);
    assert_eq!(snap_active.in_use, 1);
    assert_eq!(
        snap_active.stats.business.valid, 1,
        "preferred dial must complete real TCP handshake and capture RTT even when tfo=true"
    );

    let summary = target.proxy_summary();
    assert_eq!(summary.issued, 1);
    assert_eq!(summary.in_use, 1);

    // Exhaust the remaining preferred ports while the first stream is live.
    let mut leases = Vec::new();
    while let AcquireAttempt::Leased(lease) = target.try_acquire_preferred_port(&scope) {
        leases.push(lease);
    }
    let _fallback = connector
        .connect_stream(
            Arc::new(MockClashResolver::new()),
            "127.0.0.1",
            server_addr.port(),
            true,
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .await
        .unwrap();
    let snap = target.snapshot();
    assert_eq!(snap.fallback_empty, 1);
    // TFO may defer the handshake until the first write. Do not fabricate RTT.
    assert_eq!(snap.stats.ordinary.valid, 0);
    assert!(snap.stats.recent_tfo_fallback);
    target.invalidate_for_network_change();
    assert!(!target.snapshot().stats.recent_tfo_fallback);
    assert_eq!(snap.stats.business.valid, 1);
    drop(leases);

    drop(stream);
    let snap_after = target.snapshot();
    assert_eq!(snap_after.in_use, 0);
}

#[tokio::test]
async fn ecmp_bind_conflict_retries_one_preferred_port_then_falls_back() {
    for blocked in [1, 2] {
        check_bind_conflict(blocked).await;
    }
}

async fn check_bind_conflict(blocked: usize) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let mut sockets = Vec::new();
    for port in 61000..=65535 {
        if let Ok(socket) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
            sockets.push(socket);
            if sockets.len() == 3 {
                break;
            }
        }
    }
    let ports: Vec<_> = sockets.iter().map(|s| s.local_addr().unwrap().port()).collect();
    assert_eq!(ports.len(), 3);
    let manager = EcmpManager::new(GlobalEcmpConfig::default());
    let target = manager.register_target(
        "fallback-node".into(), "127.0.0.1".into(), server_addr.port(),
        &EcmpOption { enabled: true, ..Default::default() },
    ).unwrap();
    let scope = resolve_business_scope(
        target.local_ip_cache(), server_addr, None,
        #[cfg(target_os = "linux")]
        None,
    ).unwrap();
    target.ensure_scope(scope);
    for (idx, port) in ports.iter().enumerate() {
        target.seed_ready_port(*port, 10.0 + idx as f64);
    }
    sockets.truncate(blocked);

    let connector = EcmpConnector::new(Arc::clone(&target));
    let resolver = Arc::new(MockClashResolver::new());
    let stream = connector
        .connect_stream(
            resolver,
            "127.0.0.1",
            server_addr.port(),
            false,
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .await
        .unwrap();
    let (_, peer) = listener.accept().await.unwrap();
    let snap = target.snapshot();
    assert_eq!(snap.preferred_attempted, 1);
    assert_eq!(snap.stats.business.bind_error, blocked as u64);
    assert_eq!(snap.cooling, blocked);
    if blocked == 1 {
        assert_eq!(peer.port(), ports[1]);
        assert_eq!((snap.issued, snap.fallback_bind_error), (1, 0));
    } else {
        assert_eq!((snap.issued, snap.fallback_bind_error), (0, 1));
    }
    drop(stream);
}

#[tokio::test]
async fn ecmp_real_preferred_timeout_eliminates_port_and_falls_back_to_ordinary() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let accept_task = tokio::spawn(async move {
        let (_stream, peer) = listener.accept().await.unwrap();
        peer
    });

    let global = GlobalEcmpConfig {
        port_range: "62000-62127".to_string(),
        cooldown_secs: 0,
        ..Default::default()
    };
    let manager = EcmpManager::new(global);
    let target = manager
        .register_target(
            "timeout-fallback-node".to_string(),
            "127.0.0.1".to_string(),
            server_addr.port(),
            &EcmpOption {
                enabled: true,
                stock: Some(8),
                ..Default::default()
            },
        )
        .unwrap();

    let scope = resolve_business_scope(
        target.local_ip_cache(),
        server_addr,
        None,
        #[cfg(target_os = "linux")]
        None,
    )
    .unwrap();
    target.ensure_scope(scope.clone());

    let mut jobs = Vec::new();
    while let Some((_, job)) = target.pop_next_probe(64) {
        jobs.push(job);
    }
    for (idx, job) in jobs.into_iter().enumerate() {
        let rtt_ms = if idx < 16 { 15.0 + idx as f64 * 0.2 } else { 55.0 };
        target.finish_probe(
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms,
                retransmitted: false,
            }),
        );
    }

    let avail_before = target.snapshot().available;
    assert!(avail_before >= 2);

    // 1. Verify cancelled lease (dropped unresolved) does not pollute stats or
    //    eliminate the port.
    let cancelled = match target.try_acquire_preferred_port(&scope) {
        AcquireAttempt::Leased(l) => l,
        AcquireAttempt::NoPort(r) => panic!("expected lease, got {r:?}"),
    };
    let top_port = cancelled.port();
    drop(cancelled);
    assert_eq!(target.snapshot().preferred_attempted, 0);
    assert_eq!(target.snapshot().available, avail_before);
    assert_eq!(target.snapshot().fallback_connect_error, 0);

    // 2. Trigger a REAL timeout on the preferred-port handshake (preferred_timeout=0)
    //    with a 3s total budget -> must eliminate `top_port` and fall back to an
    //    ordinary ephemeral connection that succeeds against `listener`.
    let connector = EcmpConnector::new(Arc::clone(&target));
    let stream = connector
        .dial_endpoint_for_test(
            server_addr,
            false,
            Duration::from_secs(3),
            Duration::ZERO,
        )
        .await
        .expect("ordinary fallback must succeed within shared timeout budget");

    let peer = accept_task.await.unwrap();
    assert_ne!(
        peer.port(),
        top_port,
        "fallback connection must use an ephemeral port rather than timed-out preferred port"
    );

    let snap = target.snapshot();
    assert_eq!(snap.available, avail_before - 1);
    assert_eq!(snap.issued, 0);
    assert_eq!(snap.fallback_connect_error, 1);
    assert_eq!(snap.stats.business.timeout, 1);
    assert_eq!(snap.stats.ordinary.connected, 1);

    // Confirm the eliminated port is never handed out again.
    let next = match target.try_acquire_preferred_port(&scope) {
        AcquireAttempt::Leased(l) => l,
        AcquireAttempt::NoPort(r) => panic!("expected another ready port, got {r:?}"),
    };
    assert_ne!(next.port(), top_port);

    drop(next);
    drop(stream);
}

#[tokio::test]
async fn ecmp_dual_stack_happy_eyeballs_commits_single_terminal_outcome() {
    // Bind an IPv4 listener (preferred ECMP scope active) and a closed/unmatched
    // secondary address so dual-stack racing exercises both endpoints without
    // double-counting business outcomes.
    let v4_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v4_addr = v4_listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let (_s, peer) = v4_listener.accept().await.unwrap();
        peer
    });

    let global = GlobalEcmpConfig {
        port_range: "62700-62827".to_string(),
        cooldown_secs: 0,
        ..Default::default()
    };
    let manager = EcmpManager::new(global);
    let target = manager
        .register_target(
            "dualstack-node".to_string(),
            "dualstack.example.test".to_string(),
            v4_addr.port(),
            &EcmpOption {
                enabled: true,
                stock: Some(8),
                ip_version: EcmpIpVersion::Auto,
                ..Default::default()
            },
        )
        .unwrap();

    // Active ECMP pool is warmed on IPv4; IPv6 has no matching pool.
    let scope_v4 = resolve_business_scope(
        target.local_ip_cache(),
        v4_addr,
        None,
        #[cfg(target_os = "linux")]
        None,
    )
    .unwrap();
    target.ensure_scope(scope_v4.clone());

    let mut jobs = Vec::new();
    while let Some((_, job)) = target.pop_next_probe(64) {
        jobs.push(job);
    }
    for job in jobs {
        let rtt = if job.port % 2 == 0 { 16.0 } else { 48.0 };
        target.finish_probe(
            &scope_v4,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: rtt,
                retransmitted: false,
            }),
        );
    }

    let mut v4_map = HashMap::new();
    v4_map.insert("dualstack.example.test".to_string(), Ipv4Addr::LOCALHOST);
    let mut v6_map = HashMap::new();
    v6_map.insert("dualstack.example.test".to_string(), Ipv6Addr::LOCALHOST);

    let resolver = Arc::new(StallingTestResolver {
        stalled_host: "none.invalid",
        stall_duration: Duration::from_secs(1),
        v4_map,
        v6_map,
    });

    let connector = EcmpConnector::new(Arc::clone(&target));
    let stream = connector
        .connect_stream(
            resolver,
            "dualstack.example.test",
            v4_addr.port(),
            false,
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .await
        .expect("dual-stack ECMP connect should succeed on preferred IPv4");

    let peer = accept_task.await.unwrap();
    assert!((62700..=62827).contains(&peer.port()));

    // Exactly ONE terminal business outcome must be recorded: issued=1, fallback=0.
    let status = manager.status_snapshot();
    assert_eq!(status.summary.total_issued, 1);
    assert_eq!(status.summary.total_fallback, 0);
    assert_eq!(status.summary.total_preferred_failed, 0);
    assert_eq!(status.summary.hit_rate, Some(1.0));

    drop(stream);
}

#[tokio::test]
async fn ecmp_remote_connection_refused_does_not_retry_ordinary_fallback() {
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let global = GlobalEcmpConfig {
        port_range: "62200-62327".to_string(),
        cooldown_secs: 0,
        ..Default::default()
    };
    let manager = EcmpManager::new(global);
    let target = manager
        .register_target(
            "refused-node".to_string(),
            "127.0.0.1".to_string(),
            closed_addr.port(),
            &EcmpOption {
                enabled: true,
                stock: Some(8),
                ..Default::default()
            },
        )
        .unwrap();

    let scope = resolve_business_scope(
        target.local_ip_cache(),
        closed_addr,
        None,
        #[cfg(target_os = "linux")]
        None,
    )
    .unwrap();
    target.ensure_scope(scope.clone());

    let mut jobs = Vec::new();
    while let Some((_, job)) = target.pop_next_probe(64) {
        jobs.push(job);
    }
    for (idx, job) in jobs.into_iter().enumerate() {
        let rtt_ms = if idx < 16 { 18.0 } else { 42.0 };
        target.finish_probe(
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms,
                retransmitted: false,
            }),
        );
    }

    let connector = EcmpConnector::new(Arc::clone(&target));
    let err = match connector
        .connect_stream(
            Arc::new(MockClashResolver::new()),
            "127.0.0.1",
            closed_addr.port(),
            false,
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .await
    {
        Ok(_) => panic!("expected connection refused error"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);

    let snap = target.snapshot();
    assert_eq!(snap.preferred_failed, 1);
    assert_eq!(snap.fallback_connect_error, 0);
    assert_eq!(snap.stats.ordinary.attempted, 0);
}

#[test]
fn maintenance_probes_strictly_respect_exclude_ports_everywhere() {
    let global = GlobalEcmpConfig {
        port_range: "1024-1200".to_string(),
        exclude_ports: vec!["1024-1100".to_string(), "10000-60999".to_string()],
        cooldown_secs: 0,
        ..Default::default()
    };
    let manager = EcmpManager::new(global);
    let target = manager
        .register_target(
            "excl-node".to_string(),
            "127.0.0.1".to_string(),
            443,
            &EcmpOption {
                enabled: true,
                stock: Some(8),
                ..Default::default()
            },
        )
        .unwrap();

    let scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        iface_name: None,
        so_mark: None,
    };
    target.ensure_scope(scope.clone());

    let mut saw_maintenance = false;
    let t0 = now_mono();
    let mut cold_jobs = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(t0, 64) {
        assert!(
            !(1024..=1100).contains(&job.port) && !(10000..=60999).contains(&job.port),
            "excluded port {} was scheduled for {:?}",
            job.port,
            job.kind
        );
        cold_jobs.push(job);
    }
    for (idx, job) in cold_jobs.into_iter().enumerate() {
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

    let maint_at = t0 + MAINTENANCE_INTERVAL_SECS + 1;
    let mut maint_jobs = Vec::new();
    while let Some((_, job)) = target.pop_next_probe_at(maint_at, 64) {
        assert!(
            !(1024..=1100).contains(&job.port) && !(10000..=60999).contains(&job.port),
            "excluded port {} was scheduled for {:?}",
            job.port,
            job.kind
        );
        if job.kind == ProbeKind::Explore {
            saw_maintenance = true;
        }
        maint_jobs.push(job);
    }
    for job in maint_jobs {
        target.finish_probe_at(
            maint_at,
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms: 25.0,
                retransmitted: false,
            }),
        );
    }
    assert!(saw_maintenance, "expected at least one maintenance probe to be scheduled");
}

#[test]
fn scope_normalization_covers_non_loopback_default_iface_and_explicit_override() {
    let cache = LocalIpCache::new();
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    let scope_lo = resolve_business_scope(
        &cache,
        loopback,
        None,
        #[cfg(target_os = "linux")]
        None,
    )
    .unwrap();
    assert_eq!(scope_lo.iface_name, None);

    // Non-loopback destination: None (HTTP/SOCKS session) must normalize to the
    // same effective interface name as the default outbound interface used by
    // background probes, while an explicit secondary interface stays isolated.
    let public_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 443);
    let default_iface = get_default_outbound_interface();
    assert_eq!(
        effective_iface_name(public_dst, None),
        effective_iface_name(public_dst, default_iface.as_ref()),
        "HTTP/SOCKS session (iface=None) and probe (default_iface) must agree on PoolScope.iface_name"
    );

    let custom_iface = Arc::new(OutboundInterface {
        name: "eth-secondary-test".to_string(),
        ..Default::default()
    });
    if !cfg!(target_os = "android") {
        assert_eq!(
            effective_iface_name(public_dst, Some(&custom_iface)),
            Some("eth-secondary-test".to_string())
        );
    }

    #[cfg(not(target_os = "linux"))]
    assert_eq!(effective_so_mark(Some(1234)), None);
    #[cfg(target_os = "linux")]
    assert_eq!(effective_so_mark(Some(1234)), Some(1234));
}

#[tokio::test]
async fn ip_version_enforces_business_address_family_consistently() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let manager = EcmpManager::new(GlobalEcmpConfig::default());
    let target = manager
        .register_target(
            "v4-only-node".to_string(),
            "example.test".to_string(),
            server_addr.port(),
            &EcmpOption {
                enabled: true,
                ip_version: EcmpIpVersion::Ipv4,
                ..Default::default()
            },
        )
        .unwrap();

    let mut resolver = MockClashResolver::new();
    resolver.expect_resolve_v4().returning(|_, _| Ok(None));
    resolver
        .expect_resolve_v6()
        .returning(|_, _| Ok(Some(Ipv6Addr::LOCALHOST)));

    let connector = EcmpConnector::new(target);
    let res = connector
        .connect_stream(
            Arc::new(resolver),
            "example.test",
            server_addr.port(),
            false,
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .await;
    assert!(res.is_err(), "ip-version: ipv4 must not fall back to IPv6");
}

#[tokio::test]
async fn genuinely_stalled_dns_target_does_not_block_healthy_target_in_scheduler() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let accept_cancel = CancellationToken::new();
    let accept_token = accept_cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = accept_token.cancelled() => break,
                res = listener.accept() => {
                    if let Ok((s, _)) = res {
                        drop(s);
                    } else {
                        break;
                    }
                }
            }
        }
    });

    let global = GlobalEcmpConfig {
        port_range: "62400-62600".to_string(),
        global_rate: 64,
        global_concurrency: 16,
        per_target_rate: 32,
        per_target_concurrency: 8,
        cooldown_secs: 0,
        ..Default::default()
    };
    let manager = EcmpManager::new(global);

    // Register a target whose DNS genuinely stalls for 30s BEFORE the healthy target.
    let _stalled = manager
        .register_target(
            "genuinely-stalled-dns".to_string(),
            "stalled.invalid".to_string(),
            443,
            &EcmpOption {
                enabled: true,
                stock: Some(8),
                ..Default::default()
            },
        )
        .unwrap();
    let _healthy = manager
        .register_target(
            "healthy-node".to_string(),
            "healthy.local.test".to_string(),
            server_addr.port(),
            &EcmpOption {
                enabled: true,
                stock: Some(8),
                ..Default::default()
            },
        )
        .unwrap();

    let mut v4_map = HashMap::new();
    v4_map.insert("healthy.local.test".to_string(), Ipv4Addr::LOCALHOST);
    let resolver = Arc::new(StallingTestResolver {
        stalled_host: "stalled.invalid",
        stall_duration: Duration::from_secs(30),
        v4_map,
        v6_map: HashMap::new(),
    });

    let sched_cancel = CancellationToken::new();
    let sched_handle = tokio::spawn(Arc::clone(&manager).run_scheduler(
        resolver,
        None,
        sched_cancel.clone(),
    ));

    // Must complete well under the 30s stall and even under the 3s DNS timeout.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let snap = manager.status_snapshot();
        if snap
            .targets
            .iter()
            .find(|t| t.name == "healthy-node")
            .is_some_and(|t| t.stats.explore.connected >= 8)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "healthy target stalled behind genuinely hanging DNS target: {:?}",
            snap
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    sched_cancel.cancel();
    accept_cancel.cancel();
    let _ = sched_handle.await;
}

#[tokio::test]
async fn ecmp_scheduler_eagerly_probes_registered_target_and_serves_api() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let accept_cancel = CancellationToken::new();
    let accept_token = accept_cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = accept_token.cancelled() => break,
                res = listener.accept() => {
                    if let Ok((s, _)) = res {
                        drop(s);
                    } else {
                        break;
                    }
                }
            }
        }
    });

    let global = GlobalEcmpConfig {
        port_range: "61500-61700".to_string(),
        global_rate: 64,
        global_concurrency: 16,
        per_target_rate: 32,
        per_target_concurrency: 8,
        cooldown_secs: 0,
        ..Default::default()
    };
    let manager = EcmpManager::new(global);
    let _target = manager
        .register_target(
            "api-ecmp-node".to_string(),
            "127.0.0.1".to_string(),
            server_addr.port(),
            &EcmpOption {
                enabled: true,
                stock: Some(8),
                disable_ipv6_autoflowlabel: false,
                ..Default::default()
            },
        )
        .unwrap();

    let sched_cancel = CancellationToken::new();
    let sched_handle = tokio::spawn(Arc::clone(&manager).run_scheduler(
        Arc::new(MockClashResolver::new()),
        None,
        sched_cancel.clone(),
    ));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let snap = manager.status_snapshot();
        if snap
            .targets
            .first()
            .is_some_and(|t| t.stats.explore.connected >= 8)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for eager ECMP probes: {:?}",
            snap
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let (log_tx, _) = broadcast::channel(8);
    let app_state = Arc::new(AppState {
        instance_id: "test".to_string(),
        log_source_tx: log_tx,
        statistics_manager: StatisticsManager::new(),
        samplers: Arc::new(StreamSamplers::default()),
    });
    let app = handlers::ecmp::routes(Arc::clone(&manager)).with_state(app_state);

    let res = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["enabled"], true);
    assert_eq!(json["targets"][0]["name"], "api-ecmp-node");
    assert_eq!(json["targets"][0]["disable_ipv6_autoflowlabel"], false);
    assert_eq!(
        json["targets"][0]["resolved_addr"],
        SocketAddr::from(server_addr).to_string()
    );

    let target_id = json["targets"][0]["id"]
        .as_str()
        .expect("target must expose opaque id");
    assert!(!target_id.is_empty());

    let retest_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/{target_id}/retest"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retest_ok.status(), StatusCode::ACCEPTED);

    let retest_by_name_404 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api-ecmp-node/retest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retest_by_name_404.status(), StatusCode::NOT_FOUND);

    let retest_404 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/missing-node/retest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retest_404.status(), StatusCode::NOT_FOUND);

    sched_cancel.cancel();
    accept_cancel.cancel();
    let _ = sched_handle.await;
}

#[tokio::test]
async fn selected_target_gets_priority_probe_budget_over_background_nodes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let accept_cancel = CancellationToken::new();
    let accept_token = accept_cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = accept_token.cancelled() => break,
                res = listener.accept() => {
                    if let Ok((s, _)) = res {
                        drop(s);
                    } else {
                        break;
                    }
                }
            }
        }
    });

    // Use exact production defaults: global 12/s (conc 8), selected 8/s (conc 4),
    // background 2/s (conc 2) so this test exercises the real scheduler loop,
    // `compute_next_wakeup()`, `try_launch_tier()`, concurrency caps, and Tokio timers.
    let global = GlobalEcmpConfig {
        port_range: "62900-63200".to_string(),
        ..Default::default()
    };
    let manager = EcmpManager::new(global);

    // Register 10 background targets first, then 1 selected target at the end.
    let mut bg_targets = Vec::new();
    for i in 0..10 {
        bg_targets.push(
            manager
                .register_target(
                    format!("bg-node-{i}"),
                    "127.0.0.1".to_string(),
                    server_addr.port(),
                    &EcmpOption {
                        enabled: true,
                        stock: Some(8),
                        ..Default::default()
                    },
                )
                .unwrap(),
        );
    }
    let selected = manager
        .register_target(
            "selected-node".to_string(),
            "127.0.0.1".to_string(),
            server_addr.port(),
            &EcmpOption {
                enabled: true,
                stock: Some(8),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(selected.set_selected(true));
    manager.notify_priority_changed();

    let sched_cancel = CancellationToken::new();
    let sched_handle = tokio::spawn(Arc::clone(&manager).run_scheduler(
        Arc::new(MockClashResolver::new()),
        None,
        sched_cancel.clone(),
    ));

    // Measure actual sustained probe rate once the selected target resolves its
    // scope and starts its initial 48-port cold-start batch.
    let scope_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while selected.snapshot().stats.explore.connected == 0 {
        assert!(
            tokio::time::Instant::now() < scope_deadline,
            "selected target did not begin probing in time: {:?}",
            selected.snapshot()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let start_count = selected.snapshot().stats.explore.connected;
    let start_at = tokio::time::Instant::now();

    // Wait for 18 additional probes on the selected target (~2.25s at 8/s).
    let target_delta = 18u64;
    let probe_deadline = start_at + Duration::from_secs(4);
    loop {
        if selected.snapshot().stats.explore.connected >= start_count + target_delta {
            break;
        }
        assert!(
            tokio::time::Instant::now() < probe_deadline,
            "selected target did not achieve ~8/s under default 12/8/2 budgets: {:?}",
            selected.snapshot()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let elapsed_secs = start_at.elapsed().as_secs_f64();
    let actual_delta = selected.snapshot().stats.explore.connected - start_count;
    let selected_rate = actual_delta as f64 / elapsed_secs;
    assert!(
        selected_rate >= 6.0 && selected_rate <= 10.0,
        "expected selected target rate near 8/s under default budgets, got {selected_rate:.2}/s ({actual_delta} probes in {elapsed_secs:.2}s)"
    );

    let status = manager.status_snapshot();
    assert_eq!(status.summary.selected_targets, 1);
    assert_eq!(status.summary.global_rate_limit, 12);
    assert_eq!(status.summary.selected_rate_limit, 8);
    assert!(
        status.summary.recent_probe_rate_10s > 0.0,
        "expected non-zero recent_probe_rate_10s during active probing"
    );

    let sel_probes = selected.snapshot().stats.explore.connected;
    let max_bg_probes = bg_targets
        .iter()
        .map(|t| t.snapshot().stats.explore.connected)
        .max()
        .unwrap_or(0);
    let total_bg_probes: u64 = bg_targets
        .iter()
        .map(|t| t.snapshot().stats.explore.connected)
        .sum();
    assert!(
        sel_probes > max_bg_probes * 2,
        "selected target ({sel_probes}) must far outpace individual background nodes (max {max_bg_probes})"
    );
    assert!(
        total_bg_probes > 0,
        "background targets should consume remaining global surplus (~4/s)"
    );

    sched_cancel.cancel();
    accept_cancel.cancel();
    let _ = sched_handle.await;
    drop(bg_targets);
}

#[tokio::test]
async fn mismatched_scope_ordinary_fallback_does_not_contaminate_ordinary_stats() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let accept_handle = tokio::spawn(async move {
        if let Ok((s, _)) = listener.accept().await {
            drop(s);
        }
    });

    let manager = EcmpManager::new(GlobalEcmpConfig {
        port_range: "63300-63450".to_string(),
        cooldown_secs: 0,
        ..Default::default()
    });
    let target = manager
        .register_target(
            "scope-isolation-ordinary".to_string(),
            "dualstack.example.test".to_string(),
            server_addr.port(),
            &EcmpOption {
                enabled: true,
                stock: Some(8),
                ..Default::default()
            },
        )
        .unwrap();

    // Active probed scope is a different IP (simulating e.g. IPv6 or another
    // endpoint IP while Happy Eyeballs falls back to `server_addr`).
    let probed_scope = PoolScope {
        dst_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), server_addr.port()),
        local_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
        iface_name: None,
        so_mark: None,
    };
    target.ensure_scope(probed_scope);

    let connector = EcmpConnector::new(Arc::clone(&target));
    let stream = connector
        .dial_endpoint_for_test(
            server_addr,
            false,
            Duration::from_secs(3),
            Duration::from_secs(1),
        )
        .await
        .expect("ordinary fallback connection to localhost should succeed");
    drop(stream);
    let _ = accept_handle.await;

    let snap = target.snapshot();
    assert_eq!(
        snap.fallback_inactive, 1,
        "terminal business outcome must still be recorded for mismatched-scope fallback"
    );
    assert_eq!(
        snap.stats.ordinary.attempted, 0,
        "mismatched-scope ordinary handshake must not contaminate the active scope's ordinary bucket"
    );
    assert_eq!(snap.stats.ordinary.connected, 0);
}

#[tokio::test]
async fn ecmp_target_disable_stops_probing_bypasses_preferred_port_and_api_toggles() {
    use http::header::CONTENT_TYPE;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let (peer_tx, mut peer_rx) = tokio::sync::mpsc::unbounded_channel();
    let accept_cancel = CancellationToken::new();
    let accept_token = accept_cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = accept_token.cancelled() => break,
                res = listener.accept() => {
                    if let Ok((s, peer)) = res {
                        let _ = peer_tx.send(peer);
                        drop(s);
                    } else {
                        break;
                    }
                }
            }
        }
    });

    let global = GlobalEcmpConfig {
        port_range: "63500-63620".to_string(),
        cooldown_secs: 0,
        ..Default::default()
    };
    let manager = EcmpManager::new(global);
    let target = manager
        .register_target(
            "toggle-ecmp-node".to_string(),
            "127.0.0.1".to_string(),
            server_addr.port(),
            &EcmpOption {
                enabled: true,
                stock: Some(8),
                ..Default::default()
            },
        )
        .unwrap();

    let scope = resolve_business_scope(
        target.local_ip_cache(),
        server_addr,
        None,
        #[cfg(target_os = "linux")]
        None,
    )
    .unwrap();
    target.ensure_scope(scope.clone());

    // Seed a qualified preferred port so the target is immediately active.
    let mut jobs = Vec::new();
    while let Some((_, job)) = target.pop_next_probe(64) {
        jobs.push(job);
    }
    for job in jobs {
        let rtt_ms = if job.port % 2 == 0 { 15.0 } else { 45.0 };
        target.finish_probe(
            &scope,
            job,
            ProbeOutcome::Connected(HandshakeMetrics {
                rtt_ms,
                retransmitted: false,
            }),
        );
    }
    assert_eq!(target.snapshot().state, "active");
    assert!(target.snapshot().available > 0);

    let (log_tx, _) = broadcast::channel(16);
    let app_state = Arc::new(AppState {
        instance_id: "test-toggle".to_string(),
        log_source_tx: log_tx,
        statistics_manager: StatisticsManager::new(),
        samplers: Arc::new(StreamSamplers::default()),
    });
    let app = handlers::ecmp::routes(Arc::clone(&manager)).with_state(app_state);

    let status_resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(status_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let target_id = json["targets"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(json["targets"][0]["enabled"], true);
    assert_eq!(json["summary"]["disabled_targets"], 0);

    // Disable target via PATCH /{id}.
    let disable_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/{target_id}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"enabled":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disable_resp.status(), StatusCode::OK);
    assert!(!target.is_enabled());
    assert!(target.pop_next_probe_at(now_mono() + 1000, 16).is_none());
    let snap_disabled = target.snapshot();
    assert!(!snap_disabled.enabled);
    assert_eq!(snap_disabled.state, "disabled");
    assert_eq!(snap_disabled.next_probe_at, 0);
    assert_eq!(snap_disabled.pending_probes, 0);
    assert!(!target.proxy_summary().enabled);
    assert_eq!(target.proxy_summary().state, "disabled");

    // Retest on a disabled target returns 409 Conflict.
    let retest_disabled = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/{target_id}/retest"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retest_disabled.status(), StatusCode::CONFLICT);

    // PATCH on a nonexistent target returns 404 Not Found.
    let missing_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/nonexistent-id")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"enabled":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

    // Running scheduler must not probe the disabled target.
    let explore_before = target.snapshot().stats.explore.attempted;
    let recheck_before = target.snapshot().stats.recheck.attempted;
    let sched_cancel = CancellationToken::new();
    let sched_handle = tokio::spawn(Arc::clone(&manager).run_scheduler(
        Arc::new(MockClashResolver::new()),
        None,
        sched_cancel.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(target.snapshot().stats.explore.attempted, explore_before);
    assert_eq!(target.snapshot().stats.recheck.attempted, recheck_before);

    // Business TCP dial must completely bypass ECMP preferred-port logic and counters.
    let connector = RemoteConnector::Ecmp(EcmpConnector::new(Arc::clone(&target)));
    let resolver = Arc::new(MockClashResolver::new());
    let stream = connector
        .connect_stream(
            Arc::clone(&resolver) as _,
            "127.0.0.1",
            server_addr.port(),
            false,
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .await
        .expect("direct bypass connection should succeed");
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(2), peer_rx.recv())
        .await
        .unwrap()
        .unwrap();

    let snap_after_bypass = target.snapshot();
    assert_eq!(snap_after_bypass.issued, 0);
    assert_eq!(snap_after_bypass.preferred_attempted, 0);
    assert_eq!(snap_after_bypass.fallback_inactive, 0);
    assert_eq!(snap_after_bypass.fallback_empty, 0);
    assert_eq!(snap_after_bypass.stats.business.attempted, 0);
    assert_eq!(snap_after_bypass.stats.ordinary.attempted, 0);

    // Re-enable target via PATCH /{id}: preferred-port dialing resumes.
    let enable_resp = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/{target_id}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"enabled":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enable_resp.status(), StatusCode::OK);
    assert!(target.is_enabled());
    assert_eq!(target.snapshot().state, "active");

    let stream2 = connector
        .connect_stream(
            resolver as _,
            "127.0.0.1",
            server_addr.port(),
            false,
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .await
        .expect("re-enabled ECMP connection should succeed");
    let peer2 = tokio::time::timeout(Duration::from_secs(2), peer_rx.recv())
        .await
        .unwrap()
        .unwrap();
    drop(stream2);

    assert!(
        (63500..=63620).contains(&peer2.port()),
        "expected preferred port in range after re-enabling, got {}",
        peer2.port()
    );
    assert_eq!(target.snapshot().issued, 1);

    sched_cancel.cancel();
    accept_cancel.cancel();
    let _ = sched_handle.await;
}

mod quic_dial;
