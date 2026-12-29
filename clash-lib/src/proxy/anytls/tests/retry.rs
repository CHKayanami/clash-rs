use super::{make_handler, make_handler_with_connector, make_handler_with_pool_config, read_frame_raw};
use bytes::{Bytes, BytesMut};
use crate::{
    app::{dns::{MockClashResolver, ThreadSafeDNSResolver}, net::OutboundInterface},
    proxy::{
        AnyOutboundDatagram, AnyStream, OutboundHandler,
        datagram::UdpPacket,
        anytls::{
            padding::PaddingFactory, pool::SessionPoolConfig,
            session::AnyTlsClientSession,
            types::{Command, Frame},
        },
        transport::uot::{encode_uot_packet_request, UDP_OVER_TCP_V2_MAGIC_HOST},
        utils::RemoteConnector,
    },
    session::{Session, SocksAddr},
};
use futures::{SinkExt, StreamExt, future::join_all, poll};
use std::{
    io::{self, IoSlice},
    net::SocketAddr,
    pin::pin,
    sync::{Arc, atomic::{AtomicUsize, Ordering}},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    spawn,
    sync::Barrier,
    time::{Duration, sleep, timeout},
};

#[derive(Debug, Default)]
pub struct CountingConnector {
    dials: AtomicUsize,
    active_dials: AtomicUsize,
    peak_active_dials: AtomicUsize,
    dial_barrier: Option<Arc<Barrier>>,
}

struct ActiveDialGuard<'a> {
    active: &'a AtomicUsize,
}

impl Drop for ActiveDialGuard<'_> {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn consume_auth(stream: &mut (impl AsyncReadExt + Unpin)) {
    let mut hash = [0u8; 32];
    stream.read_exact(&mut hash).await.unwrap();
    let length = stream.read_u16().await.unwrap() as usize;
    let mut padding = vec![0u8; length];
    stream.read_exact(&mut padding).await.unwrap();
}

impl CountingConnector {
    pub async fn connect_stream(
        &self,
        _resolver: ThreadSafeDNSResolver,
        _address: &str,
        _port: u16,
        _tfo: bool,
        _iface: Option<&Arc<OutboundInterface>>,
        #[cfg(target_os = "linux")] _packet_mark: Option<u32>,
    ) -> io::Result<AnyStream> {
        self.dials.fetch_add(1, Ordering::Relaxed);
        let active = self.active_dials.fetch_add(1, Ordering::AcqRel) + 1;
        self.peak_active_dials.fetch_max(active, Ordering::AcqRel);
        let _guard = ActiveDialGuard { active: &self.active_dials };
        if let Some(barrier) = &self.dial_barrier {
            barrier.wait().await;
        } else {
            // Keep the dial pending while the other broken-stream retries arrive.
            sleep(Duration::from_millis(20)).await;
        }
        let (client, mut server) = duplex(65536);
        spawn(async move {
            consume_auth(&mut server).await;
            let mut buffer = [0u8; 8192];
            while server.read(&mut buffer).await.is_ok_and(|n| n > 0) {}
        });
        Ok(AnyStream::new(client))
    }

    pub async fn connect_datagram(
        &self,
        _resolver: ThreadSafeDNSResolver,
        _src: Option<SocketAddr>,
        _destination: SocksAddr,
        _iface: Option<&Arc<OutboundInterface>>,
        #[cfg(target_os = "linux")] _packet_mark: Option<u32>,
    ) -> io::Result<AnyOutboundDatagram> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported, "stream-only test connector",
        ))
    }
}

#[tokio::test]
async fn concurrent_broken_session_retries_share_one_dial() {
    timeout(Duration::from_secs(5), async {
        let handler = Arc::new(make_handler(false, false));
        let (client, mut server) = duplex(65536);
        let stale = AnyTlsClientSession::new(AnyStream::new(client), "secret",
            PaddingFactory::default_factory()).await.unwrap();
        stale.set_peer_version(2);
        handler.session_pool.add_session(stale).await;
        let server = spawn(async move {
            consume_auth(&mut server).await;
            let mut streams = 0;
            while streams < 8 {
                let (command, _, _) = read_frame_raw(&mut server).await;
                if command == Command::Syn as u8 {
                    streams += 1;
                }
            }
            // Break the transport with all eight open_stream calls awaiting ACK.
        });
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let connector = Arc::new(CountingConnector::default());
        let start = Arc::new(Barrier::new(8));
        let mut requests = Vec::new();
        for _ in 0..8 {
            let handler = handler.clone();
            let resolver = resolver.clone();
            let connector = connector.clone();
            let start = start.clone();
            requests.push(spawn(async move {
                let sess = Session {
                    destination: SocksAddr::try_from(("example.com".to_owned(), 80))
                        .unwrap(),
                    ..Default::default()
                };
                start.wait().await;
                handler.open_stream_with_retry(resolver, &RemoteConnector::Counting(connector.clone()),
                    &sess, &sess.destination).await.unwrap()
            }));
        }
        let results = join_all(requests).await;
        let streams: Vec<_> = results.into_iter().map(Result::unwrap).collect();
        assert_eq!(connector.dials.load(Ordering::Relaxed), 1);
        assert_eq!(streams.len(), 8);
        server.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn udp_first_packet_precedes_v2_stream_ack() {
    udp_first_packet_ack(false).await;
}

#[tokio::test(start_paused = true)]
async fn unresponsive_session_is_replaced_after_syn_ack_timeout() {
    let handler = make_handler(false, false);
    // Keep the transport open without responding, as with a lost TCP path.
    let (client, _server) = duplex(65536);
    let stale = AnyTlsClientSession::new(
        AnyStream::new(client), "secret", PaddingFactory::default_factory(),
    ).await.unwrap();
    stale.set_peer_version(2);
    handler.session_pool.add_session(stale.clone()).await;
    let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
    let connector = Arc::new(CountingConnector::default());
    let sess = Session {
        destination: SocksAddr::domain_name("example.test", 80),
        ..Default::default()
    };

    let stream = timeout(Duration::from_secs(11), handler.open_stream_with_retry(
        resolver.clone(), &RemoteConnector::Counting(connector.clone()),
        &sess, &sess.destination,
    )).await.unwrap().unwrap();
    assert!(stale.is_closed());
    assert_eq!(stale.total_streams_count(), 0);
    assert_eq!(connector.dials.load(Ordering::Relaxed), 1);
    drop(stream);

    // Later requests must reuse the replacement rather than the stale session.
    let _stream = handler.open_stream_with_retry(
        resolver, &RemoteConnector::Counting(connector.clone()),
        &sess, &sess.destination,
    ).await.unwrap();
    assert_eq!(connector.dials.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn syn_ack_timeout_retires_session_without_handler_retry() {
    let (client, _server) = duplex(65536);
    let session = AnyTlsClientSession::new(
        AnyStream::new(client), "secret", PaddingFactory::default_factory(),
    ).await.unwrap();
    session.set_peer_version(2);
    let dest = SocksAddr::domain_name("example.test", 80);
    let error = session.open_stream(&dest).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(session.is_closed());
    assert_eq!(session.total_streams_count(), 0);
    let error = session.open_stream(&dest).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
}

#[tokio::test]
async fn remote_rejection_does_not_replace_healthy_session() {
    let handler = make_handler(false, false);
    let (client, mut server) = duplex(65536);
    let session = AnyTlsClientSession::new(
        AnyStream::new(client), "secret", PaddingFactory::default_factory(),
    ).await.unwrap();
    session.set_peer_version(2);
    handler.session_pool.add_session(session.clone()).await;
    let server_task = spawn(async move {
        consume_auth(&mut server).await;
        loop {
            let (command, id, _) = read_frame_raw(&mut server).await;
            if command == Command::Psh as u8 {
                let mut reply = BytesMut::new();
                Frame::with_data(Command::SynAck, id,
                    Bytes::from_static(b"connection closed by remote host"),
                ).encode_into(&mut reply);
                server.write_all(&reply).await.unwrap();
                return server;
            }
        }
    });
    let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
    let connector = Arc::new(CountingConnector::default());
    let sess = Session {
        destination: SocksAddr::domain_name("example.test", 80),
        ..Default::default()
    };
    let error = timeout(Duration::from_secs(2), handler.open_stream_with_retry(
        resolver, &RemoteConnector::Counting(connector.clone()),
        &sess, &sess.destination,
    )).await.unwrap().unwrap_err();
    let mut server = server_task.await.unwrap();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    assert!(!session.is_closed());
    assert_eq!(session.total_streams_count(), 0);
    assert_eq!(connector.dials.load(Ordering::Relaxed), 0);

    // A heartbeat reply is queued behind any spurious FIN from the failed open.
    let request = Frame::control(Command::HeartRequest, 0).encode();
    server.write_all(&request).await.unwrap();
    timeout(Duration::from_secs(2), async {
        loop {
            let (command, _, _) = read_frame_raw(&mut server).await;
            if command != Command::Waste as u8 {
                assert_eq!(command, Command::HeartResponse as u8);
                break;
            }
        }
    }).await.unwrap();
}

#[tokio::test]
async fn udp_late_stream_rejection_is_reported() {
    udp_first_packet_ack(true).await;
}

async fn udp_first_packet_ack(reject: bool) {
    timeout(Duration::from_secs(2), async {
        let handler = make_handler_with_connector(
            true,
            false,
            Some(Arc::new(RemoteConnector::Counting(Arc::new(
                CountingConnector::default(),
            )))),
        );
        let (client, mut server) = duplex(65536);
        let session = AnyTlsClientSession::new(
            AnyStream::new(client), "secret", PaddingFactory::default_factory(),
        ).await.unwrap();
        session.set_peer_version(2);
        handler.session_pool.add_session(session).await;
        let server = spawn(async move {
            consume_auth(&mut server).await;
            let dest = SocksAddr::domain_name(UDP_OVER_TCP_V2_MAGIC_HOST, 0);
            let mut expected = BytesMut::new();
            dest.write_buf(&mut expected);
            let target = "192.0.2.1:53".parse().unwrap();
            expected.extend_from_slice(&encode_uot_packet_request(&target).unwrap());
            let stream_id = loop {
                let (command, id, data) = read_frame_raw(&mut server).await;
                if command == Command::Psh as u8 {
                    // Read UoT setup before routing the UDP connection.
                    assert_eq!(data, expected.as_ref());
                    break id;
                }
            };
            let mut expected_packet = vec![0, 192, 0, 2, 1, 0, 53, 0, 8];
            expected_packet.extend_from_slice(b"dns-test");
            let mut packet = Vec::new();
            let mut packet_frames = 0;
            loop {
                let (command, id, data) = read_frame_raw(&mut server).await;
                if command == Command::Psh as u8 {
                    assert_eq!(id, stream_id);
                    packet_frames += 1;
                    packet.extend_from_slice(&data);
                    assert!(packet.len() <= expected_packet.len());
                    assert_eq!(packet, expected_packet[..packet.len()]);
                    if packet.len() < expected_packet.len() { continue; }
                    assert_eq!(packet_frames, 1, "small UDP packet must use one PSH");
                    // sing-box can sniff the first datagram before opening its
                    // outbound and reporting handshake success.
                    let mut reply = BytesMut::new();
                    if reject {
                        Frame::with_data(Command::SynAck, id,
                            Bytes::from_static(b"UDP route rejected"),
                        ).encode_into(&mut reply);
                    } else {
                        Frame::control(Command::SynAck, stream_id).encode_into(&mut reply);
                        Frame::with_data(Command::Psh, id, Bytes::from(packet))
                            .encode_into(&mut reply);
                    }
                    server.write_all(&reply).await.unwrap();
                    break;
                }
            }
        });
        let sess = Session {
            destination: "192.0.2.1:53".parse().unwrap(),
            ..Default::default()
        };
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let datagram = handler.connect_datagram(&sess, resolver).await.unwrap();
        let read_error = datagram.read_error_handle().unwrap();
        let (mut sink, mut stream) = datagram.split();
        sink.send(UdpPacket::new(
            Bytes::from_static(b"dns-test"), SocksAddr::any_ipv4(),
            sess.destination.clone(),
        )).await.unwrap();
        if reject {
            assert!(stream.next().await.is_none());
            let error = read_error.get().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
            assert!(error.to_string().contains("UDP route rejected"));
            assert!(sink.send(UdpPacket::new(
                Bytes::from_static(b"retry"), SocksAddr::any_ipv4(),
                sess.destination.clone(),
            )).await.is_err());
        } else {
            let reply = stream.next().await.unwrap();
            assert_eq!(reply.data, Bytes::from_static(b"dns-test"));
        }
        server.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn vectored_writes_preserve_frame_limit_and_unwritten_suffix() {
    timeout(Duration::from_secs(2), async {
        let (client, mut server) = duplex(131072);
        let session = AnyTlsClientSession::new(
            AnyStream::new(client), "secret", PaddingFactory::default_factory(),
        ).await.unwrap();
        let dest = SocksAddr::domain_name("example.test", 80);
        let mut stream = session.open_stream(&dest).await.unwrap();
        consume_auth(&mut server).await;
        loop {
            let (command, _, _) = read_frame_raw(&mut server).await;
            if command == Command::Psh as u8 { break; }
        }
        let prefix = vec![42; 65530];
        let suffix = b"remaining-bytes";
        let written = stream.write_vectored(&[
            IoSlice::new(&[]), IoSlice::new(&prefix), IoSlice::new(suffix),
        ]).await.unwrap();
        assert_eq!(written, 65535);
        stream.write_all(&suffix[5..]).await.unwrap();
        let mut frames = Vec::new();
        while frames.len() < 2 {
            let (command, _, data) = read_frame_raw(&mut server).await;
            if command == Command::Psh as u8 { frames.push(data); }
        }
        assert_eq!(frames[0].len(), 65535);
        assert_eq!(&frames[0][..65530], prefix);
        assert_eq!(&frames[0][65530..], &suffix[..5]);
        assert_eq!(frames[1], suffix[5..]);
    }).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn peer_fin_and_ack_timeout_preserve_sibling_stream() {
    let (client, mut server) = duplex(65536);
    let session = AnyTlsClientSession::new(
        AnyStream::new(client), "secret", PaddingFactory::default_factory(),
    ).await.unwrap();
    let dest = SocksAddr::domain_name("example.test", 80);
    let mut first = session.open_stream(&dest).await.unwrap();
    session.set_peer_version(2);
    let peer = spawn(async move {
        consume_auth(&mut server).await;
        loop {
            let (command, id, _) = read_frame_raw(&mut server).await;
            if command != Command::Psh as u8 {
                continue;
            }
            if id == 2 {
                server.write_all(&Frame::control(Command::Fin, id).encode())
                    .await.unwrap();
            } else if id == 3 {
                server.write_all(&Frame::data(1, Bytes::from_static(b"x")).encode())
                    .await.unwrap();
                return server;
            }
        }
    });
    let err = session.open_stream(&dest).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    let err = session.open_stream(&dest).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    let _server = peer.await.unwrap();
    assert!(!session.is_closed());
    assert_eq!(first.read_u8().await.unwrap(), b'x');
    first.write_all(b"ok").await.unwrap();
}

#[tokio::test]
async fn dialer_switch_replaces_carrier_and_preserves_open_streams() {
    use arc_swap::ArcSwap;
    use std::collections::HashMap;
    use crate::{
        app::remote_content_manager::providers::proxy_provider::GroupProvider,
        proxy::{
            OutboundNode, mocks::MockDummyOutboundHandler,
            selector::{self, SelectorControl}, utils::DialerProxyConnector,
        },
    };

    let upstream = |name: &'static str| {
        let mut leaf = MockDummyOutboundHandler::new();
        leaf.expect_name().return_const(name.to_owned());
        leaf.expect_connect_stream().times(1).return_once(move |sess, _| {
            assert_eq!(sess.destination, "[::1]:10002".parse::<SocketAddr>().unwrap().into());
            sess.push_chain(name);
            let (client, mut server) = duplex(65536);
            spawn(async move {
                consume_auth(&mut server).await;
                let mut buffer = [0; 4096];
                while server.read(&mut buffer).await.is_ok_and(|n| n > 0) {}
            });
            Ok(AnyStream::new(client))
        });
        OutboundNode::protocol(Arc::new(leaf))
    };
    let group = Arc::new(selector::Handler::new(selector::HandlerOptions {
        name: "entry".to_owned(), ..Default::default()
    }, vec![GroupProvider::from_proxies(vec![upstream("a"), upstream("b")])], None).await);
    let registry = Arc::new(ArcSwap::from_pointee(HashMap::from([
        ("entry".to_owned(), OutboundNode::group(group.clone())),
    ])));
    let connector = DialerProxyConnector::new("entry".to_owned(), &registry);
    let mut handler = make_handler_with_connector(false, false,
        Some(Arc::new(RemoteConnector::DialerProxy(connector))));
    handler.opts.server = "::1".to_owned();
    handler.opts.common_opts.connector = Some("entry".to_owned());
    let exit = OutboundNode::protocol(Arc::new(handler));
    let mut streams = Vec::new();
    let dial = || async {
        let sess = Session {
            destination: "127.0.0.1:80".parse().unwrap(),
            ..Default::default()
        };
        let stream = exit.connect_stream(&sess, Arc::new(MockClashResolver::new()))
            .await.unwrap();
        (sess, stream)
    };
    let mut sessions = Vec::new();
    for name in ["a", "b"] {
        group.select(name).unwrap();
        let (first, second) = tokio::join!(dial(), dial());
        for (sess, stream) in [first, second] {
            sessions.push((sess, name));
            streams.push(stream);
        }
    }
    for (sess, name) in sessions {
        assert_eq!(sess.proxy_chain.snapshot(), [name, "entry", "test"]);
    }
    for stream in &mut streams {
        stream.write_all(b"still open").await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burst_above_single_session_capacity_dials_concurrently() {
    timeout(Duration::from_secs(5), async {
        let pool_config = SessionPoolConfig {
            max_connections: 4,
            max_streams_per_connection: 4,
            ..SessionPoolConfig::default()
        };
        let handler = Arc::new(make_handler_with_pool_config(
            false,
            false,
            None,
            pool_config,
        ));
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let connector = Arc::new(CountingConnector {
            dial_barrier: Some(Arc::new(Barrier::new(3))),
            ..CountingConnector::default()
        });
        let start = Arc::new(Barrier::new(12));
        let mut requests = Vec::new();
        for _ in 0..12 {
            let handler = handler.clone();
            let resolver = resolver.clone();
            let connector = connector.clone();
            let start = start.clone();
            requests.push(spawn(async move {
                let sess = Session {
                    destination: SocksAddr::domain_name("example.test", 80),
                    ..Default::default()
                };
                start.wait().await;
                handler
                    .open_stream_with_retry(
                        resolver,
                        &RemoteConnector::Counting(connector),
                        &sess,
                        &sess.destination,
                    )
                    .await
                    .unwrap()
            }));
        }
        let streams: Vec<_> = join_all(requests)
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(streams.len(), 12);
        assert_eq!(connector.dials.load(Ordering::Relaxed), 3);
        assert_eq!(connector.peak_active_dials.load(Ordering::Acquire), 3);
        let counts = handler.session_pool.session_stream_counts();
        assert_eq!(counts.len(), 3);
        assert!(
            counts.iter().all(|&c| c == 4),
            "expected balanced 4 streams per session, got {counts:?}"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn released_slot_wakes_waiter_during_slow_dial() {
    use std::task::Poll;

    let handler = make_handler_with_pool_config(false, false, None, SessionPoolConfig {
        max_connections: 2,
        max_streams_per_connection: 2,
        ..Default::default()
    });
    let (client, _server) = duplex(65536);
    let pooled = AnyTlsClientSession::new(
        AnyStream::new(client), "secret", PaddingFactory::default_factory(),
    ).await.unwrap();
    handler.session_pool.add_session(pooled.clone()).await;
    let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
    let counter = Arc::new(CountingConnector {
        dial_barrier: Some(Arc::new(Barrier::new(2))),
        ..Default::default()
    });
    let connector = RemoteConnector::Counting(counter.clone());
    let sess = Session::default();
    let request = || handler.get_or_create_session(&resolver, &connector, &sess);
    let first = request().await.unwrap();
    let dest = SocksAddr::domain_name("example.test", 80);
    let stream = first.open_stream(&dest).await.unwrap();
    let second = request().await.unwrap();
    let mut dial = pin!(request());
    assert!(poll!(&mut dial).is_pending());
    let mut waiting = pin!(request());
    assert!(poll!(&mut waiting).is_pending());

    drop(stream);
    let Poll::Ready(Ok(reused)) = poll!(&mut waiting) else {
        panic!("a free slot must not wait for the dial");
    };
    assert!(Arc::ptr_eq(&reused.session, &pooled));
    assert_eq!(counter.dials.load(Ordering::Relaxed), 1);
    let mut next = pin!(request());
    assert!(poll!(&mut next).is_pending());
    drop(second);
    let Poll::Ready(Ok(again)) = poll!(&mut next) else {
        panic!("releasing a reservation must also wake a waiter");
    };
    assert!(Arc::ptr_eq(&again.session, &pooled));
    drop(reused);
    drop(again);
}

#[tokio::test(start_paused = true)]
async fn cold_bursts_share_dials_and_reuse_sessions_at_the_cap() {
    for requests in [1usize, 8, 9, 32, 128, 256] {
        let handler = make_handler(false, false);
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let counter = Arc::new(CountingConnector::default());
        let connector = RemoteConnector::Counting(counter.clone());
        let sess = Session::default();
        let sessions = join_all((0..requests).map(|_| {
            handler.get_or_create_session(&resolver, &connector, &sess)
        })).await;
        let expected = requests.div_ceil(8).min(16);
        assert_eq!(counter.dials.load(Ordering::Relaxed), expected);
        assert_eq!(counter.peak_active_dials.load(Ordering::Relaxed), expected);
        let counts = handler.session_pool.session_stream_counts();
        assert_eq!(counts.len(), expected);
        assert_eq!(counts.iter().sum::<usize>(), requests);
        if requests == 256 {
            assert!(counts.iter().all(|&count| count == 16));
        }
        for session in sessions {
            drop(session.unwrap());
        }
        let warm = handler.get_or_create_session(&resolver, &connector, &sess)
            .await.unwrap();
        assert_eq!(counter.dials.load(Ordering::Relaxed), expected);
        drop(warm);
    }
}
