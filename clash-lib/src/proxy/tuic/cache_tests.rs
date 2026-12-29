use std::sync::atomic::AtomicBool;
use super::*;
use futures::StreamExt;
use tokio::time::{sleep, timeout};
use crate::common::tls::{client_config_builder, server_config_builder};
use crate::app::dns::transport::quic_test_support;
use crate::proxy::utils::test_utils::noop::NoopResolver;

fn options(port: u16) -> HandlerOptions {
    HandlerOptions {
        name: "local-tuic".to_owned(),
        server: "127.0.0.1".to_owned(),
        port,
        uuid: Uuid::nil(),
        password: "test-password".to_owned(),
        udp_relay_mode: UdpRelayMode::Native,
        disable_sni: false,
        alpn: vec![b"tuic".to_vec()],
        heartbeat_interval: Duration::from_secs(60),
        reduce_rtt: false,
        request_timeout: Duration::from_secs(2),
        idle_timeout: Duration::from_secs(60).try_into().unwrap(),
        congestion_controller: CongestionControl::Cubic,
        max_open_stream: VarInt::from_u32(16),
        gc_interval: Duration::from_secs(60),
        gc_lifetime: Duration::from_secs(60),
        send_window: 1024 * 1024,
        receive_window: VarInt::from_u32(1024 * 1024),
        skip_cert_verify: true,
        fingerprint: None,
        common_opts: HandlerCommonOptions::default(),
        max_udp_relay_packet_size: 1200,
        ip: None,
        sni: Some("localhost".to_owned()),
        tls_cert: None,
        tls_key: None,
    }
}

#[tokio::test]
async fn concurrent_connects_share_cache_and_cached_reads_skip_reconnect_lock() {
    use futures::FutureExt;
    use std::thread;

    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();
    let (connections, remote) = tokio::join!(
        futures::future::join_all((0..16).map(|_| handler.get_conn(&resolver, &session))),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let leases: Vec<_> = connections.into_iter().map(Result::unwrap).collect();
    let first = leases[0].conn().clone();
    assert!(leases.iter().all(|lease| Arc::ptr_eq(lease.conn(), &first)));

    let reconnect = handler.cache.reconnect_lock().lock().await;
    // A new OS thread has no Tokio timer. Even wrapping an immediately-ready
    // cache hit in `timeout` would panic there.
    let cached_lease = thread::scope(|scope| {
        scope
            .spawn(|| {
                handler.get_conn(&resolver, &session).now_or_never()
                    .expect("cache hit must complete on its first poll")
                    .unwrap()
            })
            .join()
            .unwrap()
    });
    assert!(Arc::ptr_eq(cached_lease.conn(), &first));

    first.conn.close(0_u32.into(), b"reconnect test");
    assert!(first.check_open().is_err());
    let error = handler.get_conn(&resolver, &session).await.err().unwrap();
    assert!(error.is::<tokio::time::error::Elapsed>());
    drop(reconnect);
    let (replacement, next_remote) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let replacement_lease = replacement.unwrap();
    assert!(!Arc::ptr_eq(&first, replacement_lease.conn()));
    assert!(replacement_lease.conn().check_open().is_ok());
    replacement_lease.conn().conn.close(0_u32.into(), b"done");
    remote.close(0_u32.into(), b"done");
    next_remote.close(0_u32.into(), b"done");
    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn dropping_handler_retires_connection_and_stops_heartbeat() {
    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();

    let (conn_res, remote) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease = conn_res.unwrap();
    let conn = lease.conn().clone();
    let weak_conn = Arc::downgrade(&conn);
    let quic_conn = conn.conn.clone();

    // Handler stays in keep_idle=true (default) and is dropped as if replaced
    // by a provider refresh or config reload while a stream is still active.
    drop(handler);
    assert!(
        quic_conn.close_reason().is_none(),
        "dropping handler must not cut active stream"
    );

    // Once the final stream finishes, the retired connection must close
    // immediately and all background tasks (including the 60s heartbeat loop)
    // must exit so the Arc<TuicConnection> is released.
    drop(lease);
    drop(conn);

    tokio::time::timeout(Duration::from_secs(2), quic_conn.closed())
        .await
        .expect("retired TUIC connection must close once active streams finish");
    tokio::time::timeout(Duration::from_secs(2), async {
        while weak_conn.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("TUIC background tasks including heartbeat must exit promptly");

    remote.close(0_u32.into(), b"done");
    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn keep_idle_switch_after_upload_ack_respects_grace_window() {
    use tokio::io::AsyncWriteExt;
    use super::stream::TuicStream;

    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();

    let (conn_res, remote) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease = conn_res.unwrap();
    let conn = lease.conn().clone();
    let quic_conn = conn.conn.clone();

    // keep_idle is enabled while client uploads and drops the stream.
    let (tx, rx) = quic_conn.open_bi().await.unwrap();
    let mut stream = TuicStream::new(tx, rx, lease);
    let payload = b"tuic-acked-upload-before-switch";
    stream.write_all(payload).await.unwrap();
    drop(stream);

    // Wait until QUIC ACKs the FIN and the stream lease is released.
    tokio::time::timeout(Duration::from_secs(2), async {
        while conn.active_streams_for_test() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("upload ACK must release kept-idle stream lease");

    // Immediately switch away (disable keep_idle): connection must stay open
    // for the remaining grace period computed from the ACK.
    handler.set_keep_idle(false);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        quic_conn.close_reason().is_none(),
        "switching TUIC node right after upload ACK must honor grace window"
    );

    let (_peer_tx, mut peer_rx) =
        tokio::time::timeout(Duration::from_secs(2), remote.accept_bi())
            .await
            .unwrap()
            .unwrap();
    let received = tokio::time::timeout(
        Duration::from_secs(2),
        peer_rx.read_to_end(1024),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(received, payload);

    tokio::time::timeout(Duration::from_secs(3), quic_conn.closed())
        .await
        .expect("TUIC connection must close after upload ACK grace expires");

    remote.close(0_u32.into(), b"done");
    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn connection_close_clears_udp_sessions_and_wakes_receiver() {
    use crate::session::SocksAddr;
    use super::TuicDatagramOutbound;

    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();

    let (conn_res, remote) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease = conn_res.unwrap();
    let conn = lease.conn().clone();
    let mut udp = TuicDatagramOutbound::new_with_lease(
        42, SocksAddr::any_ipv4(), lease,
    ).unwrap();
    assert!(conn.udp_sessions.read().contains_key(&42));

    // Closing the peer ends `TuicConnection::init`, which must clear
    // `udp_sessions` so waiting receivers observe `None` immediately.
    remote.close(0_u32.into(), b"peer closed");
    let next = tokio::time::timeout(Duration::from_secs(2), udp.next())
        .await
        .expect("TUIC UDP receiver must wake promptly when connection closes");
    assert!(next.is_none());
    assert!(conn.udp_sessions.read().is_empty());

    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn register_udp_after_connection_close_fails_immediately() {
    use crate::session::SocksAddr;
    use super::TuicDatagramOutbound;

    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();

    let (conn_res, remote) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease = conn_res.unwrap();
    let conn = lease.conn().clone();

    // Connection closes and `TuicConnection::init` exits BEFORE registering UDP.
    remote.close(0_u32.into(), b"peer closed");
    tokio::time::timeout(Duration::from_secs(2), async {
        while !conn.udp_sessions.read().is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("TuicConnection::init must close udp_sessions after peer close");

    assert!(TuicDatagramOutbound::new_with_lease(
        43, SocksAddr::any_ipv4(), lease,
    ).is_err());
    assert!(conn.udp_sessions.read().is_empty());

    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn health_check_only_reclaims_conn_and_endpoint_on_success_failure_timeout_and_cancel() {
    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    handler.set_keep_idle(false);
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();

    // 1. Successful probe with keep_idle=false: active connection stays cached
    // while leased so overlapping requests share it without a second handshake,
    // and is evicted & reclaimed immediately once the last lease drops, while
    // TLS client_config stays cached.
    let (conn_res, remote) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease = conn_res.unwrap();
    let conn = lease.conn().clone();
    let quic_conn = conn.conn.clone();
    let weak_conn = Arc::downgrade(&conn);
    assert!(Arc::ptr_eq(&handler.cached_conn_for_test().unwrap(), &conn));
    assert!(handler.cached_endpoint_for_test().is_some());
    assert!(handler.has_client_config_for_test());

    // Overlapping request on keep_idle=false reuses the active connection.
    let lease_overlap = handler.get_conn(&resolver, &session).await.unwrap();
    assert!(Arc::ptr_eq(&conn, lease_overlap.conn()));
    drop(lease_overlap);
    assert!(quic_conn.close_reason().is_none());

    drop(lease);
    drop(conn);
    assert!(handler.cached_conn_for_test().is_none());
    assert!(handler.cached_endpoint_for_test().is_none());
    tokio::time::timeout(Duration::from_secs(2), quic_conn.closed())
        .await
        .expect("probe connection must close after lease drops");
    tokio::time::timeout(Duration::from_secs(2), async {
        while weak_conn.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("probe connection and endpoint must be released");
    remote.close(0_u32.into(), b"done");
    server.close(0_u32.into(), b"done");

    // 2. Handshake failure (ALPN mismatch): no endpoint or connection cached.
    let (bad_server, _) = quic_test_support::server(b"wrong-alpn");
    let bad_handler = Handler::new(options(bad_server.local_addr().unwrap().port()));
    bad_handler.set_keep_idle(false);
    let (res, _) = tokio::join!(
        bad_handler.get_conn(&resolver, &session),
        async {
            if let Some(inc) = bad_server.accept().await {
                let _ = inc.await;
            }
        },
    );
    assert!(res.is_err());
    assert!(bad_handler.cached_conn_for_test().is_none());
    assert!(bad_handler.cached_endpoint_for_test().is_none());
    bad_server.close(0_u32.into(), b"done");

    // 3. Handshake timeout against unresponsive UDP socket.
    use std::net::UdpSocket;
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut timeout_opts = options(silent.local_addr().unwrap().port());
    timeout_opts.request_timeout = Duration::from_millis(100);
    let timeout_handler = Handler::new(timeout_opts);
    timeout_handler.set_keep_idle(false);
    assert!(timeout_handler.get_conn(&resolver, &session).await.is_err());
    assert!(timeout_handler.cached_conn_for_test().is_none());
    assert!(timeout_handler.cached_endpoint_for_test().is_none());

    // 4. Handshake cancelled mid-flight while UDP socket is bound.
    let mut cancel_opts = options(silent.local_addr().unwrap().port());
    cancel_opts.request_timeout = Duration::from_secs(10);
    let cancel_handler = Handler::new(cancel_opts);
    cancel_handler.set_keep_idle(false);
    let fut = cancel_handler.get_conn(&resolver, &session);
    assert!(tokio::time::timeout(Duration::from_millis(50), fut).await.is_err());
    assert!(cancel_handler.cached_conn_for_test().is_none());
    assert!(cancel_handler.cached_endpoint_for_test().is_none());
}

#[tokio::test]
async fn switch_away_keeps_active_stream_and_reclaims_endpoint_after_last_exit() {
    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();

    let (conn_res, remote) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease = conn_res.unwrap();
    let conn = lease.conn().clone();
    let quic_conn = conn.conn.clone();
    let weak_conn = Arc::downgrade(&conn);
    let ep = handler.cached_endpoint_for_test().expect("endpoint cached");
    let weak_ep = Arc::downgrade(&ep);
    drop(ep);

    // Switch node away while stream lease is still held.
    handler.set_keep_idle(false);
    assert!(quic_conn.close_reason().is_none());
    assert!(weak_ep.upgrade().is_some());

    drop(lease);
    drop(conn);

    tokio::time::timeout(Duration::from_secs(2), quic_conn.closed())
        .await
        .expect("TUIC connection must close once active stream finishes");
    tokio::time::timeout(Duration::from_secs(2), async {
        while weak_conn.upgrade().is_some() || weak_ep.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("TUIC endpoint and socket must be released after last user exits");
    assert!(handler.cached_conn_for_test().is_none());
    assert!(handler.cached_endpoint_for_test().is_none());

    remote.close(0_u32.into(), b"done");
    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn deselect_then_reselect_and_concurrent_dial_keep_idle_check() {
    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Arc::new(Handler::new(options(server.local_addr().unwrap().port())));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();

    // 1. Active stream survives brief deselect -> reselect and is reused.
    let (conn_res, remote1) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease1 = conn_res.unwrap();
    let conn1 = lease1.conn().clone();
    let ep1 = handler.cached_endpoint_for_test().unwrap();
    let weak_ep1 = Arc::downgrade(&ep1);
    drop(ep1);

    handler.set_keep_idle(false);
    handler.set_keep_idle(true);
    let lease1_again = handler.get_conn(&resolver, &session).await.unwrap();
    assert!(Arc::ptr_eq(&conn1, lease1_again.conn()));
    drop((lease1, lease1_again));

    // 2. Deselect while idle closes conn1 & releases ep1; reselect rebuilds ep2
    // while reusing cached client_config.
    handler.set_keep_idle(false);
    tokio::time::timeout(Duration::from_secs(2), conn1.conn.closed())
        .await
        .unwrap();
    drop(conn1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while weak_ep1.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(handler.has_client_config_for_test());

    handler.set_keep_idle(true);
    let (conn2_res, remote2) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease2 = conn2_res.unwrap();
    let ep2 = handler.cached_endpoint_for_test().unwrap();
    assert_ne!(Arc::as_ptr(&ep2), weak_ep1.as_ptr());
    drop((ep2, lease2));

    // 3. Concurrent dial loses route reference before caching: must not retain
    // idle carrier after completion.
    handler.set_keep_idle(false);
    let _ = handler.cached_conn_for_test();
    handler.set_keep_idle(true);

    let (incoming, dial_fut) = {
        let handler = handler.clone();
        let resolver = resolver.clone();
        let session = session.clone();
        let accept = async { server.accept().await.unwrap() };
        let dial = tokio::spawn(async move { handler.get_conn(&resolver, &session).await });
        let incoming = accept.await;
        (incoming, dial)
    };
    // Flip keep_idle to false before the handshake finishes.
    handler.set_keep_idle(false);
    let (remote3, dial_res) = tokio::join!(async { incoming.await.unwrap() }, dial_fut);
    let lease3 = dial_res.unwrap().unwrap();
    let quic_conn3 = lease3.conn().conn.clone();
    drop(lease3);
    tokio::time::timeout(Duration::from_secs(2), quic_conn3.closed())
        .await
        .expect("conn dialed across keep_idle=false flip must close once released");
    assert!(handler.cached_conn_for_test().is_none());
    assert!(handler.cached_endpoint_for_test().is_none());

    remote1.close(0_u32.into(), b"done");
    remote2.close(0_u32.into(), b"done");
    remote3.close(0_u32.into(), b"done");
    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn closed_connection_before_publish_is_not_cached_and_eviction_is_instance_scoped() {
    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();

    // 1. Handshake completes and peer closes immediately before `publish` runs,
    // so `TuicConnection::init` executes its eviction while the cache is still empty.
    let quinn_config = Handler::build_client_config(&handler.opts).unwrap();
    let ep1 = handler
        .init_endpoint(quinn_config, &resolver, &session)
        .await
        .unwrap();
    let weak_ep1 = Arc::downgrade(&ep1);
    let (conn1_res, remote1) = tokio::join!(
        ep1.connect(
            &resolver,
            handler.cache.entry(),
        ),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let conn1 = conn1_res.unwrap();
    drop(ep1);
    remote1.close(0_u32.into(), b"immediate peer close");
    tokio::time::timeout(Duration::from_secs(2), async {
        while conn1.is_alive() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("TuicConnection::init must observe close before publish");

    // Handler remains selected (keep_idle = true), yet publishing the dead
    // connection must not retain either connection or endpoint in cache.
    handler.cache.publish(&conn1);
    assert!(handler.cached_conn_for_test().is_none());
    assert!(handler.cached_endpoint_for_test().is_none());
    drop(conn1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while weak_ep1.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dead TUIC endpoint must be released");

    // 2. Evicting an older instance must not clobber a newer cached connection/endpoint.
    let (conn2_res, remote2) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease2 = conn2_res.unwrap();
    let conn2 = lease2.conn().clone();
    let ep2 = handler.cached_endpoint_for_test().unwrap();

    let ep3 = handler
        .init_endpoint(
            Handler::build_client_config(&handler.opts).unwrap(),
            &resolver,
            &session,
        )
        .await
        .unwrap();
    let (conn3_res, remote3) = tokio::join!(
        ep3.connect(
            &resolver,
            handler.cache.entry(),
        ),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let unrelated = conn3_res.unwrap();
    unrelated.evict_from_cache();
    assert!(Arc::ptr_eq(&handler.cached_conn_for_test().unwrap(), &conn2));
    assert!(Arc::ptr_eq(&handler.cached_endpoint_for_test().unwrap(), &ep2));

    drop((ep2, ep3, lease2, conn2, unrelated));
    remote2.close(0_u32.into(), b"done");
    remote3.close(0_u32.into(), b"done");
    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn connect_tcp_encodes_ipv4_and_domain_prefixes_on_stack() {
    use super::proto::{Address, CmdType, Command, Header};
    use bytes::Bytes;
    use std::net::{Ipv4Addr, SocketAddr};

    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();

    let (lease_res, remote) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease_v4 = lease_res.unwrap();
    let lease_domain = lease_v4.conn().try_acquire_lease().unwrap();

    let ipv4_addr = ClashSocksAddr::Ip(SocketAddr::new(
        Ipv4Addr::new(198, 51, 100, 7).into(),
        443,
    ));
    let (client_v4, server_v4) = tokio::join!(
        TuicConnection::connect_tcp(lease_v4, &ipv4_addr),
        async {
            let (_tx, mut rx) = remote.accept_bi().await.unwrap();
            let mut buf = [0u8; 9];
            rx.read_exact(&mut buf).await.unwrap();
            buf
        }
    );
    drop(client_v4.unwrap());
    let mut wire_v4 = Bytes::copy_from_slice(&server_v4);
    assert_eq!(Header::decode(&mut wire_v4).unwrap().command, CmdType::Connect);
    assert_eq!(
        Command::decode(CmdType::Connect, &mut wire_v4).unwrap(),
        Command::Connect
    );
    assert_eq!(
        Address::decode(&mut wire_v4).unwrap(),
        Address::IPv4(Ipv4Addr::new(198, 51, 100, 7), 443)
    );
    assert!(wire_v4.is_empty());

    let domain_addr = ClashSocksAddr::Domain("stream.example.internal".into(), 8443);
    let (client_dom, server_dom) = tokio::join!(
        TuicConnection::connect_tcp(lease_domain, &domain_addr),
        async {
            let (_tx, mut rx) = remote.accept_bi().await.unwrap();
            let mut buf = [0u8; 2 + 1 + 1 + 23 + 2];
            rx.read_exact(&mut buf).await.unwrap();
            buf
        }
    );
    drop(client_dom.unwrap());
    let mut wire_dom = Bytes::copy_from_slice(&server_dom);
    assert_eq!(Header::decode(&mut wire_dom).unwrap().command, CmdType::Connect);
    assert_eq!(
        Address::decode(&mut wire_dom).unwrap(),
        Address::Domain("stream.example.internal".into(), 8443)
    );
    assert!(wire_dom.is_empty());

    remote.close(0_u32.into(), b"done");
    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn native_dispatch_wakes_receiver_after_releasing_session_table() {
    use super::proto::encode_single_packet;
    use futures::{FutureExt, Stream};
    use std::task::{Context, Wake, Waker};

    struct SessionTableWake {
        conn: Arc<TuicConnection>,
        woke: AtomicBool,
    }

    impl Wake for SessionTableWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            assert!(
                self.conn.udp_sessions.try_write().is_some(),
                "dispatch must release the session table before waking the receiver"
            );
            self.woke.store(true, Ordering::Relaxed);
        }
    }

    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();
    let (lease_res, remote) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease = lease_res.unwrap();
    let conn = lease.conn();
    let assoc_id = 42;
    let mut udp =
        TuicDatagramOutbound::new(assoc_id, conn.clone(), ClashSocksAddr::any_ipv4());

    let wake = Arc::new(SessionTableWake {
        conn: conn.clone(),
        woke: AtomicBool::new(false),
    });
    let waker = Waker::from(wake.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(Pin::new(&mut udp).poll_next(&mut cx).is_pending());

    let target = ClashSocksAddr::Domain("udp.example.internal".into(), 53);
    let wire = encode_single_packet(assoc_id, 1, &target, b"reply").unwrap();
    conn.handle_datagram(wire);

    assert!(wake.woke.load(Ordering::Relaxed));
    let packet = udp.next().now_or_never().unwrap().unwrap();
    assert_eq!(packet.data.as_ref(), b"reply");
    assert_eq!(packet.src_addr, target);

    // Simulate cancellation before the association task can detach its sender.
    wake.woke.store(false, Ordering::Relaxed);
    assert!(Pin::new(&mut udp).poll_next(&mut cx).is_pending());
    drop(udp.native.take().unwrap());
    assert!(wake.woke.load(Ordering::Relaxed));
    drop(udp);

    let mut udp = TuicDatagramOutbound::new(
        43, conn.clone(), ClashSocksAddr::any_ipv4(),
    );
    wake.woke.store(false, Ordering::Relaxed);
    assert!(Pin::new(&mut udp).poll_next(&mut cx).is_pending());
    conn.conn.close(0u32.into(), b"closed before registration");
    let (tx, _rx) = mpsc::channel(1);
    assert!(conn.register_udp_session(44, tx).is_err());
    assert!(wake.woke.load(Ordering::Relaxed));
    drop(udp);
    remote.close(0_u32.into(), b"done");
    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn quic_send_stream_packet_handles_empty_sliced_and_large_payloads() {
    use super::proto::decode_packet_frame;
    use bytes::Bytes;
    use std::net::{Ipv4Addr, SocketAddr};

    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();

    let (lease_res, remote) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease = lease_res.unwrap();
    let conn = lease.conn().clone();
    let target = ClashSocksAddr::Ip(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53));

    // An oversized payload is rejected before opening a QUIC uni stream.
    let oversize = Bytes::from(vec![0u8; u16::MAX as usize + 1]);
    assert!(conn.send_stream_packet(oversize, &target, 1, 0).await.is_err());

    let shared_backing = Bytes::from(vec![0x42u8; 2048]);
    let shared_slice = shared_backing.slice(0..512);
    let cases = [
        (10u16, Bytes::new()),
        (11u16, Bytes::from_static(b"small")),
        (12u16, shared_slice),
        (13u16, Bytes::from(vec![0x7au8; 1024])),
    ];
    for (assoc_id, payload) in &cases {
        let send = conn
            .send_stream_packet(payload.clone(), &target, *assoc_id, 0)
            .await
            .unwrap();
        let _ = send.stopped().await;
    }

    for (assoc_id, expected) in &cases {
        let mut rx = tokio::time::timeout(Duration::from_secs(2), remote.accept_uni())
            .await
            .unwrap()
            .unwrap();
        let mut raw = tokio::time::timeout(Duration::from_secs(2), rx.read_to_end(4096))
            .await
            .unwrap()
            .unwrap();
        // `handler.get_conn` spawns `tuic_auth`, which may open the first uni stream.
        while raw.len() >= 2 && raw[1] == 0 {
            rx = tokio::time::timeout(Duration::from_secs(2), remote.accept_uni())
                .await
                .unwrap()
                .unwrap();
            raw = tokio::time::timeout(Duration::from_secs(2), rx.read_to_end(4096))
                .await
                .unwrap()
                .unwrap();
        }
        let parsed = decode_packet_frame(Bytes::from(raw)).unwrap();
        assert_eq!(parsed.assoc_id, *assoc_id);
        assert_eq!(parsed.payload, *expected);
    }

    drop((shared_backing, lease, conn));
    remote.close(0_u32.into(), b"done");
    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn quic_poll_send_batch_enqueues_batches_respects_32_cap_and_drains_on_close() {
    use super::proto::{CmdType, Command, Header, decode_packet_frame};
    use crate::proxy::datagram::{
        UdpPacket,
        batch::{DatagramBatch, MAX_BATCH_PACKETS, PacketBatch},
    };
    use bytes::Bytes;
    use futures::{SinkExt, future::poll_fn};
    use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
    use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
    use rustls::RootCertStore;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::collections::HashSet;
    use std::task::{Context, Poll, Waker};

    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = CertificateDer::from(cert.der().to_vec());
    let key = PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
    let mut tls_srv = server_config_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    tls_srv.alpn_protocols = vec![b"tuic".to_vec()];
    let mut srv_transport = TransportConfig::default();
    srv_transport.max_concurrent_uni_streams(VarInt::from_u32(1));
    let mut srv_cfg = ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls_srv).unwrap(),
    ));
    srv_cfg.transport_config(Arc::new(srv_transport));
    let server = Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut tls_cli = client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cli.alpn_protocols = vec![b"tuic".to_vec()];
    let client_cfg = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls_cli).unwrap(),
    ));
    let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(client_cfg);

    let (client_conn, remote) = tokio::join!(
        async {
            client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap()
                .await
                .unwrap()
        },
        async { server.accept().await.unwrap().await.unwrap() },
    );

    let conn = TuicConnection::new_for_test(client_conn, UdpRelayMode::Quic);
    let mut udp = TuicDatagramOutbound::new(77, conn.clone(), ClashSocksAddr::any_ipv4());
    let target: ClashSocksAddr = "127.0.0.1:5353".parse().unwrap();

    // Push 36 packets across 3 batches while peer has not accepted any stream yet:
    // the background sender takes at most 2 packets (1 in-flight + 1 blocked on
    // `open_uni()` because `max_concurrent_uni_streams=1`), so 32 channel slots
    // fill up before all 36 packets fit and the 3rd batch must admit only a
    // partial prefix and then return `Pending`.
    let mut total_sent = 0usize;
    let mut saw_partial_or_pending = false;
    let mut pending_batch = PacketBatch::default();

    for seq in 0..36u16 {
        pending_batch
            .push(UdpPacket::new(
                Bytes::copy_from_slice(&seq.to_be_bytes()),
                ClashSocksAddr::any_ipv4(),
                target.clone(),
            ))
            .unwrap();
        if pending_batch.is_full() || seq == 35 {
            let mut cx = Context::from_waker(Waker::noop());
            match udp.poll_send_batch(&mut cx, &mut pending_batch) {
                Poll::Ready(res) => {
                    assert!(res.error.is_none());
                    for _ in 0..res.sent {
                        pending_batch.complete();
                    }
                    total_sent += res.sent;
                    if !pending_batch.is_empty() {
                        saw_partial_or_pending = true;
                        assert!(matches!(
                            udp.poll_send_batch(&mut cx, &mut pending_batch),
                            Poll::Pending
                        ));
                    }
                }
                Poll::Pending => {
                    saw_partial_or_pending = true;
                }
            }
            // Yield once after the first batch so the background task pulls packet 0
            // and blocks on stream #1.
            if seq == (MAX_BATCH_PACKETS as u16 - 1) {
                tokio::task::yield_now().await;
            }
        }
    }
    assert!(saw_partial_or_pending);
    assert!(total_sent >= 32 && total_sent <= 34);

    // Start draining peer uni streams concurrently; `poll_send_batch` must wake
    // and submit the remaining suffix, and `poll_close` must drain everything
    // before sending the trailing dissociate frame.
    let accept_task = tokio::spawn(async move {
        let mut received_seqs = HashSet::new();
        let mut saw_dissociate = false;
        while let Ok(mut rx) = remote.accept_uni().await {
            let raw = rx.read_to_end(1024).await.unwrap();
            let mut wire = Bytes::from(raw.clone());
            let hdr = Header::decode(&mut wire).unwrap();
            match hdr.command {
                CmdType::Packet => {
                    let parsed = decode_packet_frame(Bytes::from(raw)).unwrap();
                    assert_eq!(parsed.assoc_id, 77);
                    let seq = u16::from_be_bytes(
                        parsed.payload.as_ref().try_into().unwrap(),
                    );
                    received_seqs.insert(seq);
                }
                CmdType::Dissociate => {
                    assert_eq!(
                        Command::decode(CmdType::Dissociate, &mut wire).unwrap(),
                        Command::Dissociate { assoc_id: 77 }
                    );
                    saw_dissociate = true;
                    break;
                }
                other => panic!("unexpected command {other:?}"),
            }
        }
        (received_seqs, saw_dissociate, remote)
    });

    while !pending_batch.is_empty() {
        let res = poll_fn(|cx| udp.poll_send_batch(cx, &mut pending_batch)).await;
        assert!(res.error.is_none());
        assert!(res.sent > 0);
        for _ in 0..res.sent {
            pending_batch.complete();
        }
    }

    udp.close().await.unwrap();

    // Closed session must reject subsequent batches immediately.
    let mut after_close = PacketBatch::default();
    after_close
        .push(UdpPacket::new(
            Bytes::from_static(b"after-close"),
            ClashSocksAddr::any_ipv4(),
            target,
        ))
        .unwrap();
    let closed_res = poll_fn(|cx| udp.poll_send_batch(cx, &mut after_close)).await;
    assert_eq!(closed_res.sent, 0);
    assert!(closed_res.fatal && closed_res.error.is_some());

    let (received_seqs, saw_dissociate, remote) =
        tokio::time::timeout(Duration::from_secs(5), accept_task)
            .await
            .unwrap()
            .unwrap();
    assert!(saw_dissociate);
    assert_eq!(received_seqs, (0..36u16).collect::<HashSet<_>>());

    remote.close(0_u32.into(), b"done");
    conn.conn.close(0_u32.into(), b"done");
    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn batch_recv_and_segments_respect_budgets_overflow_gc_and_eof() {
    use super::proto::{encode_single_packet, packet_fragments};
    use crate::proxy::datagram::batch::{
        DatagramBatch, MAX_BATCH_BYTES, MAX_BATCH_PACKETS,
    };
    use futures::future::poll_fn;
    use std::net::{Ipv4Addr, SocketAddr};

    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();

    let (lease_res, remote) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease = lease_res.unwrap();
    let conn = TuicConnection::new_for_test_with_gc(
        lease.conn().conn.clone(),
        UdpRelayMode::Native,
        Duration::from_millis(30),
        Duration::from_millis(60),
    );
    let mut udp = TuicDatagramOutbound::new(88, conn.clone(), ClashSocksAddr::any_ipv4());
    let target = ClashSocksAddr::Ip(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53));

    // 1. 10 packets x 16 KiB (= 160 KiB) via `poll_recv_segments` -> 4 + 4 + 2 batches
    //    strictly within `MAX_BATCH_BYTES` (64 KiB) without losing order.
    for idx in 0..10u8 {
        let mut payload = vec![idx; 16 * 1024];
        payload[0] = idx;
        conn.handle_datagram(
            encode_single_packet(88, idx as u16, &target, &payload).unwrap(),
        );
    }
    let mut segs = Vec::new();
    let mut observed_ids = Vec::new();
    for expected_len in [4usize, 4, 2] {
        assert_eq!(
            poll_fn(|cx| udp.poll_recv_segments(cx, &mut segs)).await,
            Some(())
        );
        assert_eq!(segs.len(), expected_len);
        let batch_bytes: usize = segs.iter().map(|s| s.packet.data.len()).sum();
        assert!(batch_bytes <= MAX_BATCH_BYTES);
        for seg in segs.drain(..) {
            observed_ids.push(seg.packet.data[0]);
        }
    }
    assert_eq!(observed_ids, (0..10u8).collect::<Vec<_>>());

    // A smaller packet cannot overtake a packet deferred by the byte budget.
    for (id, kib) in [(1, 48), (2, 24), (3, 8)] {
        let payload = vec![id; kib * 1024];
        conn.handle_datagram(
            encode_single_packet(88, 20 + u16::from(id), &target, &payload)
                .unwrap(),
        );
    }
    for expected in [&[(1, 48)][..], &[(2, 24), (3, 8)][..]] {
        assert_eq!(
            poll_fn(|cx| udp.poll_recv_segments(cx, &mut segs)).await,
            Some(())
        );
        let observed: Vec<_> = segs.drain(..)
            .map(|seg| (seg.packet.data[0], seg.packet.data.len() / 1024))
            .collect();
        assert_eq!(observed, expected);
    }

    // 2. Single-call `MAX_BATCH_PACKETS` (16) limit + Stream::poll_next overflow preservation.
    for idx in 0..20u8 {
        conn.handle_datagram(
            encode_single_packet(88, 100 + idx as u16, &target, &[idx]).unwrap(),
        );
    }
    let mut batch_pkts = Vec::new();
    assert_eq!(
        poll_fn(|cx| udp.poll_recv_batch(cx, &mut batch_pkts)).await,
        Some(())
    );
    assert_eq!(batch_pkts.len(), MAX_BATCH_PACKETS);
    for (i, p) in batch_pkts.drain(..).enumerate() {
        assert_eq!(p.data.as_ref(), &[i as u8]);
    }
    // Pull remaining 4 via `Stream::poll_next`, then via `poll_recv_batch` sanity.
    let p16 = udp.next().await.unwrap();
    assert_eq!(p16.data.as_ref(), &[16u8]);
    assert_eq!(
        poll_fn(|cx| udp.poll_recv_batch(cx, &mut batch_pkts)).await,
        Some(())
    );
    assert_eq!(batch_pkts.len(), 3);
    assert_eq!(
        batch_pkts.drain(..).map(|p| p.data[0]).collect::<Vec<_>>(),
        vec![17u8, 18, 19]
    );

    // 3. Complete multi-fragment packet in same batch allocates 0 GC timers;
    //    partial fragment arms GC timer and expires while idle.
    let big = vec![0x6bu8; 1500];
    let ready_frags: Vec<_> = packet_fragments(88, 200, &target, &big, 1200)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    conn.handle_datagram(ready_frags[0].clone());
    conn.handle_datagram(ready_frags[1].clone());
    assert_eq!(
        poll_fn(|cx| udp.poll_recv_batch(cx, &mut batch_pkts)).await,
        Some(())
    );
    assert_eq!(batch_pkts.len(), 1);
    assert_eq!(batch_pkts.pop().unwrap().data.as_ref(), big.as_slice());
    assert_eq!(udp.gc_timer_allocs_for_test(), 0);

    let stale_frags: Vec<_> = packet_fragments(88, 201, &target, &big, 1200)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    conn.handle_datagram(encode_single_packet(88, 202, &target, b"ok").unwrap());
    conn.handle_datagram(stale_frags[0].clone());
    assert_eq!(
        poll_fn(|cx| udp.poll_recv_batch(cx, &mut batch_pkts)).await,
        Some(())
    );
    assert_eq!(batch_pkts.len(), 1);
    batch_pkts.clear();
    assert!(udp.has_pending_fragments_for_test());
    assert!(udp.has_gc_timer_for_test());
    let _ = tokio::time::timeout(
        Duration::from_millis(200),
        poll_fn(|cx| udp.poll_recv_batch(cx, &mut batch_pkts)),
    )
    .await;
    assert!(!udp.has_pending_fragments_for_test());
    assert!(!udp.has_gc_timer_for_test());

    // 4. Connection close delivers buffered tail batch first, then `None`.
    conn.handle_datagram(
        encode_single_packet(88, 203, &target, b"tail-1").unwrap(),
    );
    let senders = conn.udp_sessions.write().close();
    drop(senders);
    assert_eq!(
        poll_fn(|cx| udp.poll_recv_segments(cx, &mut segs)).await,
        Some(())
    );
    assert_eq!(segs.len(), 1);
    assert_eq!(segs.pop().unwrap().packet.data.as_ref(), b"tail-1");
    assert_eq!(
        poll_fn(|cx| udp.poll_recv_segments(cx, &mut segs)).await,
        None
    );
    assert!(!udp.has_gc_timer_for_test());

    drop((udp, lease, conn));
    remote.close(0_u32.into(), b"done");
    server.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn split_init_loops_isolate_unexpected_streams_and_reclaim_on_close() {
    use super::proto::encode_single_packet;
    use crate::proxy::datagram::batch::DatagramBatch;
    use futures::future::poll_fn;
    use std::net::{Ipv4Addr, SocketAddr};

    let (server, _) = quic_test_support::server(b"tuic");
    let handler = Handler::new(options(server.local_addr().unwrap().port()));
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let session = Session::default();

    let (lease_res, remote) = tokio::join!(
        handler.get_conn(&resolver, &session),
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let lease = lease_res.unwrap();
    let conn = lease.conn().clone();
    let weak_conn = Arc::downgrade(&conn);

    let mut udp = TuicDatagramOutbound::new_with_lease(
        99, ClashSocksAddr::any_ipv4(), conn.try_acquire_lease().unwrap(),
    ).unwrap();

    // Peer opens unexpected uni + bi streams while in Native mode.
    let mut bad_uni = remote.open_uni().await.unwrap();
    let _ = bad_uni.write_all(b"unexpected-uni").await;
    let _ = bad_uni.finish();
    let (mut bad_bi_tx, _bad_bi_rx) = remote.open_bi().await.unwrap();
    let _ = bad_bi_tx.write_all(b"unexpected-bi").await;
    let _ = bad_bi_tx.finish();

    // Native datagram delivery remains unaffected.
    let target = ClashSocksAddr::Ip(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53));
    let wire = encode_single_packet(99, 1, &target, b"native-ok").unwrap();
    remote.send_datagram(wire).unwrap();

    let mut segs = Vec::new();
    let recv_res = tokio::time::timeout(
        Duration::from_secs(2),
        poll_fn(|cx| udp.poll_recv_segments(cx, &mut segs)),
    )
    .await
    .unwrap();
    assert_eq!(recv_res, Some(()));
    assert_eq!(segs.len(), 1);
    assert_eq!(segs.pop().unwrap().packet.data.as_ref(), b"native-ok");

    // Closing the remote connection must tear down both main & aux accept loops,
    // close `udp_sessions`, evict from cache, and release `Arc<TuicConnection>`.
    remote.close(0_u32.into(), b"peer close");
    let eof = tokio::time::timeout(
        Duration::from_secs(2),
        poll_fn(|cx| udp.poll_recv_segments(cx, &mut segs)),
    )
    .await
    .unwrap();
    assert_eq!(eof, None);
    assert!(conn.udp_sessions.read().is_closed());
    assert!(handler.cached_conn_for_test().is_none());

    drop((udp, lease, conn, bad_uni, bad_bi_tx));
    tokio::time::timeout(Duration::from_secs(2), async {
        while weak_conn.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both split init tasks must exit and drop TuicConnection");
    server.close(0_u32.into(), b"done");
}

#[test]
fn packet_id_wraps() {
    let mut id = PacketId(u16::MAX);
    assert_eq!(id.take(), u16::MAX);
    assert_eq!(id.take(), 0);
}

#[tokio::test]
async fn ecmp_tuic_cached_streams_share_one_port() {
    let (server, _) = quic_test_support::server(b"tuic");
    let dst = server.local_addr().unwrap();
    let mut handler = Handler::new(options(dst.port()));
    let (connector, port) = quic::test_connector(dst, 62000);
    handler.connector = Some(connector);
    let handler = quic::attach_quic_handler(handler);
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let sess = Session::default();
    let (lease, peer) = timeout(Duration::from_secs(5), async {
        tokio::join!(handler.get_conn(&resolver, &sess), async {
            server.accept().await.unwrap().await.unwrap()
        })
    }).await.unwrap();
    let lease = lease.unwrap();
    let cached = handler.get_conn(&resolver, &sess).await.unwrap();
    assert!(Arc::ptr_eq(lease.conn(), cached.conn()));
    assert_eq!(peer.remote_address().port(), port);
    let snapshot = handler.ecmp_target().unwrap().snapshot();
    assert_eq!((snapshot.issued, snapshot.in_use), (1, 1));
    peer.close(0u32.into(), b"done");
}

#[tokio::test]
async fn ecmp_tuic_timeout_retries_once_on_an_ephemeral_port() {
    let (server, _) = quic_test_support::server(b"tuic");
    let dst = server.local_addr().unwrap();
    let mut handler = Handler::new(options(dst.port()));
    let (connector, port) = quic::test_connector(dst, 64000);
    handler.connector = Some(connector);
    let handler = quic::attach_quic_handler(handler);
    let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
    let sess = Session::default();
    // Spend over half the request budget waiting for another reconnect.
    // Restarting the inner deadline after the lock would now lose the retry.
    let lock = handler.cache.reconnect_lock().lock().await;
    let (lease, peer) = timeout(Duration::from_secs(5), async {
        tokio::join!(handler.get_conn(&resolver, &sess), async {
            sleep(Duration::from_millis(1100)).await;
            drop(lock);
            // Keep the first Initial pending. Accept only the retry.
            let first = server.accept().await.unwrap();
            assert_eq!(first.remote_address().port(), port);
            let retry = server.accept().await.unwrap();
            assert_ne!(retry.remote_address().port(), port);
            retry.await.unwrap()
        })
    }).await.unwrap();
    let _lease = lease.unwrap();
    let snapshot = handler.ecmp_target().unwrap().snapshot();
    assert_eq!(snapshot.fallback_connect_error, 1);
    assert_eq!((snapshot.issued, snapshot.in_use, snapshot.available), (0, 0, 0));
    assert!(snapshot.top_ports.is_empty());
    peer.close(0u32.into(), b"done");
}
