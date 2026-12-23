use std::{io, net::UdpSocket};
use parking_lot::Mutex;
use tokio::time::{Instant, sleep, timeout};

use super::*;
use crate::{
    app::{
        dns::ThreadSafeDNSResolver,
        ecmp::{EcmpTarget, config::EcmpMode, quic::{self, QuicDial, QuicSocket}},
    },
    proxy::DialWithConnector,
    session::Session,
};

#[test]
fn quic_outbounds_register_transport_and_validate_fixed_destination() {
    use crate::setup_default_crypto_provider;
    setup_default_crypto_provider();
    let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let manager = EcmpManager::new(GlobalEcmpConfig::default());
    let config = |fields: &str| -> OutboundProxyProtocol {
        yaml_serde::from_str(&format!(
            "name: local\nserver: localhost\nport: 443\npassword: test\necmp: true\n{fields}"
        )).unwrap()
    };
    let explicit: OutboundProxyProtocol = yaml_serde::from_str(
        "type: hysteria2\nname: local\nserver: localhost\nport: 443\npassword: test\necmp: { stock: 16 }",
    ).unwrap();
    let (_, _, resolved) = explicit.validate_ecmp(&manager.global_cfg).unwrap().unwrap();
    assert_eq!(resolved.stock, 16);
    assert_eq!(resolved.plan.initial, 16);
    for key in ["dialer-proxy", "connect-via"] {
        let via = config(&format!("type: hysteria2\n{key}: relay"));
        let err = via.validate_ecmp(&manager.global_cfg).unwrap_err();
        assert!(err.to_string().contains("dialer-proxy"));
    }
    #[cfg(feature = "tuic")]
    {
        use crate::proxy::tuic::Handler;

        let overflow = config(concat!(
            "type: tuic\nuuid: 00000000-0000-0000-0000-000000000000\n",
            "request-timeout: 4611686018427387904",
        ));
        let OutboundProxyProtocol::Tuic(opts) = overflow else { unreachable!() };
        let err = Handler::try_from(opts).unwrap_err();
        assert!(err.to_string().contains("request-timeout"));
    }
    let hopping = config("type: hysteria2\nports: '443-450'");
    assert!(hopping.validate_ecmp(&manager.global_cfg).is_err());
    for fields in [
        "type: hysteria2",
        #[cfg(feature = "tuic")]
        "type: tuic\nuuid: 00000000-0000-0000-0000-000000000000\nip: 127.0.0.1",
        #[cfg(feature = "shadowquic")]
        "type: shadowquic\nusername: test\nserver-name: localhost",
    ] {
        let nodes = OutboundManager::load_plain_outbounds_with_ecmp(
            vec![config(fields)], &registry, Some(&manager),
        ).unwrap();
        let target = nodes[0].ecmp_target().unwrap().clone();
        assert_eq!(target.snapshot().transport, "quic");
        assert_eq!(target.snapshot().stock_target, 4);
        assert_eq!(target.config.plan.cold_limit, 64);
        if fields.contains("tuic") {
            assert_eq!(target.server, "127.0.0.1");
        }
        let probe = target.quic.get().unwrap();
        assert!(probe.upgrade().is_some());
        drop(nodes);
        assert!(probe.upgrade().is_none());
    }
}

#[tokio::test]
async fn quic_probe_and_hysteria_dial_bind_real_udp_source_ports() {
    use quic::probe_quic_port;
    use crate::{
        app::dns::transport::quic_test_support,
        setup_default_crypto_provider,
    };

    setup_default_crypto_provider();
    let (server, _) = quic_test_support::server(b"h3");
    let dst = server.local_addr().unwrap();
    let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let manager = EcmpManager::new(GlobalEcmpConfig {
        port_range: "61200-61400".into(),
        ..Default::default()
    });
    let cfg = yaml_serde::from_str(&format!(
        "type: hysteria2\nname: local\nserver: 127.0.0.1\nport: {}\nsni: localhost\n\
         skip-cert-verify: true\npassword: test\necmp: true", dst.port(),
    )).unwrap();
    let nodes = OutboundManager::load_plain_outbounds_with_ecmp(
        vec![cfg], &registry, Some(&manager),
    ).unwrap();
    let target = nodes[0].ecmp_target().unwrap();
    let scope = resolve_business_scope(
        target.local_ip_cache(), dst, None,
        #[cfg(target_os = "linux")]
        None,
    ).unwrap();
    target.ensure_scope(scope.clone());

    let reserved = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = reserved.local_addr().unwrap().port();
    let probe = || probe_quic_port(target, &scope, port, None, true);
    assert!(matches!(probe().await, ProbeOutcome::BindConflict));
    drop(reserved);
    let (outcome, peer) = timeout(Duration::from_secs(5), async {
        tokio::join!(probe(), async {
            let incoming = server.accept().await.unwrap();
            let port = incoming.remote_address().port();
            let _ = incoming.await;
            port
        })
    }).await.unwrap();
    assert_eq!(peer, port);
    assert!(matches!(outcome, ProbeOutcome::Connected(m) if m.rtt_ms > 0.0));
    assert_eq!(target.snapshot().issued, 0);

    // Keep the best port occupied to force fallback on the first dial.
    let mut free = (61200..=61400).filter_map(|p| UdpSocket::bind((dst.ip(), p)).ok());
    let occupied = free.next().unwrap();
    let preferred = free.next().unwrap();
    let preferred_port = preferred.local_addr().unwrap().port();
    target.seed_ready_port(occupied.local_addr().unwrap().port(), 10.0);
    target.seed_ready_port(preferred_port, 20.0);
    // Leave HTTP/3 auth unanswered to inspect the lease before cancellation.
    let sess = Session::default();
    let dial_once = || async {
        let dial = nodes[0].connect_stream(&sess, Arc::new(MockClashResolver::new()));
        tokio::select! {
            _ = dial => panic!("unexpected auth completion"),
            peer = async {
                let peer = server.accept().await.unwrap().await.unwrap();
                let _control = peer.accept_uni().await.unwrap();
                // select! drops the losing dial before entering its branch body.
                (peer.remote_address().port(), target.snapshot())
            } => peer,
        }
    };
    let (fallback, snapshot) = timeout(Duration::from_secs(5), dial_once()).await.unwrap();
    assert_ne!(fallback, occupied.local_addr().unwrap().port());
    assert_eq!(snapshot.fallback_bind_error, 1);
    assert_eq!(snapshot.issued, 0);
    assert_eq!(snapshot.in_use, 0);

    drop(preferred);
    let (port, snapshot) = timeout(Duration::from_secs(5), dial_once()).await.unwrap();
    assert_eq!(port, preferred_port);
    assert_eq!(snapshot.in_use, 1);
    assert_eq!(snapshot.issued, 0, "HTTP/3 authentication is pending");
    assert_eq!(target.snapshot().in_use, 0);
    assert_eq!(target.snapshot().issued, 0);
}

#[derive(Default)]
struct Dial {
    attempts: Mutex<Vec<SocketAddr>>,
    first_error: Option<io::ErrorKind>,
}

impl DialWithConnector for Dial {}

impl QuicDial for Dial {
    type Transport = ();

    async fn handshake(
        &self, _socket: QuicSocket, dst: SocketAddr,
    ) -> io::Result<((), HandshakeMetrics)> {
        let mut attempts = self.attempts.lock();
        attempts.push(dst);
        if attempts.len() == 1 && let Some(err) = self.first_error {
            return Err(err.into());
        }
        Ok(((), quic::metrics(Duration::from_millis(10), 0)))
    }

    fn close_probe(_: ()) {}
}

fn target(mode: EcmpMode) -> Arc<EcmpTarget> {
    use crate::app::ecmp::config::QUIC_PLAN;
    let manager = EcmpManager::new(GlobalEcmpConfig::default());
    let config = EcmpOption { mode, enabled: true, ..Default::default() }
        .resolve_with_plan(&manager.global_cfg, QUIC_PLAN).unwrap();
    let target = manager.create_target_with_resolved(
        "test".into(), "localhost".into(), 443, config,
    );
    let scope = resolve_business_scope(
        target.local_ip_cache(), "127.0.0.1:443".parse().unwrap(), None,
        #[cfg(target_os = "linux")]
        None,
    ).unwrap();
    target.ensure_scope(scope);
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(65000);
    let start = NEXT.fetch_add(16, Ordering::Relaxed);
    let port = (start..start + 16)
        .find(|&p| UdpSocket::bind((Ipv4Addr::LOCALHOST, p)).is_ok()).unwrap();
    target.seed_ready_port(port, 15.0);
    target
}

fn resolver(dual: bool) -> ThreadSafeDNSResolver {
    Arc::new(StallingTestResolver {
        stalled_host: "unused".into(),
        stall_duration: Duration::ZERO,
        v4_map: HashMap::from([("localhost".into(), Ipv4Addr::LOCALHOST)]),
        v6_map: if dual {
            HashMap::from([("localhost".into(), Ipv6Addr::LOCALHOST)])
        } else {
            HashMap::new()
        },
    })
}

#[tokio::test]
async fn observe_records_ordinary_only_and_retries_other_family() {
    let target = target(EcmpMode::Observe);
    let dial = Dial {
        first_error: Some(io::ErrorKind::NetworkUnreachable),
        ..Default::default()
    };
    let sess = Session::default();
    for dual in [true, false] {
        let (_, lease) = quic::dial(
            &dial, &target, &sess, &resolver(dual),
            Instant::now() + Duration::from_secs(2),
        ).await.unwrap();
        assert!(lease.is_none());
    }
    let attempts = dial.attempts.lock();
    assert_eq!(attempts.len(), 3);
    assert!(attempts[0].is_ipv4() && attempts[1].is_ipv6());
    let s = target.snapshot();
    assert_eq!((s.stats.ordinary.connected, s.stats.ordinary.failed), (1, 1));
    assert_eq!((s.preferred_attempted, s.fallback_inactive, s.available), (0, 0, 1));
}

#[tokio::test]
async fn short_budget_still_allows_one_ordinary_handshake() {
    for mode in [EcmpMode::Live, EcmpMode::Observe] {
        let target = target(mode);
        let dial = Dial::default();
        let (_, lease) = quic::dial(
            &dial, &target, &Session::default(), &resolver(false),
            Instant::now() + Duration::from_millis(200),
        ).await.unwrap();
        assert!(lease.is_none());
        assert_eq!(dial.attempts.lock().len(), 1);
        let s = target.snapshot();
        assert_eq!((s.preferred_attempted, s.stats.ordinary.connected, s.available), (0, 1, 1));
    }
}

#[tokio::test]
async fn expired_budget_never_penalizes_a_ready_port() {
    let target = target(EcmpMode::Live);
    let dial = Dial::default();
    let result = quic::dial(
        &dial, &target, &Session::default(), &resolver(false),
        Instant::now(),
    ).await;
    assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::TimedOut));
    assert!(dial.attempts.lock().is_empty());
    let s = target.snapshot();
    assert_eq!(s.fallback_inactive, 1);
    assert_eq!((s.preferred_attempted, s.stats.ordinary.failed, s.available), (0, 0, 1));
}

#[test]
fn quic_transport_errors_preserve_tls_rejection() {
    use quinn::{ConnectionError, TransportErrorCode};
    let kind = |code: TransportErrorCode| {
        quic::connection_error(ConnectionError::TransportError(code.into())).kind()
    };
    assert_eq!(kind(TransportErrorCode::crypto(42)), io::ErrorKind::PermissionDenied);
    assert_eq!(kind(TransportErrorCode::INTERNAL_ERROR), io::ErrorKind::Other);
}

#[tokio::test]
async fn preferred_refusal_tries_only_the_other_family_and_counts_once() {
    for dual in [true, false] {
        let target = target(EcmpMode::Live);
        let dial = Dial {
            first_error: Some(io::ErrorKind::HostUnreachable),
            ..Default::default()
        };
        let result = quic::dial(
            &dial, &target, &Session::default(), &resolver(dual),
            Instant::now() + Duration::from_secs(2),
        ).await;
        let attempts = dial.attempts.lock();
        assert!(attempts[0].is_ipv4());
        if dual {
            assert!(result.unwrap().1.is_none());
            assert_eq!(attempts.len(), 2);
            assert!(attempts[1].is_ipv6());
        } else {
            assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::HostUnreachable));
            assert_eq!(attempts.len(), 1);
        }
        let s = target.snapshot();
        assert_eq!((s.preferred_attempted, s.issued), (1, 0));
        assert_eq!(s.fallback_connect_error, u64::from(dual));
        assert_eq!(s.preferred_failed, u64::from(!dual));
        assert!(!s.top_ports.is_empty());
    }
}

#[tokio::test]
async fn preferred_commit_is_idempotent() {
    let target = target(EcmpMode::Live);
    let (_, lease) = quic::dial(
        &Dial::default(), &target, &Session::default(), &resolver(false),
        Instant::now() + Duration::from_secs(2),
    ).await.unwrap();
    let mut lease = lease.unwrap();
    lease.commit_quic(true);
    lease.commit_quic(false);
    let s = target.snapshot();
    assert_eq!((s.preferred_attempted, s.issued, s.preferred_failed), (1, 1, 0));
}

#[tokio::test]
async fn path_reset_retries_but_auth_failure_preserves_port_quality() {
    for reset in [true, false] {
        let target = target(EcmpMode::Live);
        let dial = Dial {
            first_error: Some(if reset {
                io::ErrorKind::ConnectionReset
            } else {
                io::ErrorKind::PermissionDenied
            }),
            ..Default::default()
        };
        let result = quic::dial(
            &dial, &target, &Session::default(), &resolver(false),
            Instant::now() + Duration::from_secs(2),
        ).await;
        assert_eq!(result.is_ok(), reset);
        assert_eq!(dial.attempts.lock().len(), if reset { 2 } else { 1 });
        let s = target.snapshot();
        assert_eq!(s.top_ports.is_empty(), reset);
        assert_eq!(s.fallback_connect_error, u64::from(reset));
        assert_eq!(s.preferred_failed, u64::from(!reset));
    }
}

#[tokio::test]
async fn cancelled_probe_holds_port_until_driver_releases_socket() {
    use crate::setup_default_crypto_provider;
    setup_default_crypto_provider();
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dst = silent.local_addr().unwrap();
    let cfg = yaml_serde::from_str(&format!(
        "type: hysteria2\nname: test\nserver: 127.0.0.1\nport: {}\npassword: test\necmp: true",
        dst.port(),
    )).unwrap();
    let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let manager = EcmpManager::new(GlobalEcmpConfig::default());
    let nodes = OutboundManager::load_plain_outbounds_with_ecmp(
        vec![cfg], &registry, Some(&manager),
    ).unwrap();
    let target = nodes[0].ecmp_target().unwrap();
    let scope = resolve_business_scope(
        target.local_ip_cache(), dst, None,
        #[cfg(target_os = "linux")]
        None,
    ).unwrap();
    let port = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    assert!(target.guard.try_acquire(false, port));
    let probe = quic::probe_quic_port(target, &scope, port, None, true);
    assert!(timeout(Duration::from_millis(60), probe).await.is_err());
    target.guard.release(false, port);
    assert!(!target.guard.try_acquire(false, port));
    timeout(Duration::from_secs(6), async {
        while target.guard.is_busy(false, port) {
            sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("QUIC driver retained the port");
    UdpSocket::bind((dst.ip(), port)).expect("reservation released before fd");
}

#[tokio::test]
async fn disabled_quic_target_bypasses_preferred_port() {
    let target = target(EcmpMode::Live);
    assert!(target.set_enabled(false));
    let dial = Dial::default();
    let (_, lease) = quic::dial(
        &dial,
        &target,
        &Session::default(),
        &resolver(false),
        Instant::now() + Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(lease.is_none());
    assert_eq!(dial.attempts.lock().len(), 1);
    let s = target.snapshot();
    assert_eq!((s.preferred_attempted, s.issued, s.available), (0, 0, 1));
}
