use bytes::Bytes;
use h2::{client::handshake as client_handshake, server::Builder as ServerBuilder};
use http::Response;
use std::{
    io::{self, ErrorKind},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::{
    padding::PaddingStream, pool::H2MuxPool, protocol::*,
    session::H2MuxSession, stream::H2MuxStream,
};
use crate::{
    proxy::{AnyStream, ProxyStream, transport::mux::MuxOption},
    session::SocksAddr,
};

#[tokio::test]
async fn test_h2mux_shutdown_without_capacity_is_idempotent() {
    check_shutdown(false).await;
}

#[tokio::test]
async fn test_h2mux_shutdown_after_send_side_closed() {
    check_shutdown(true).await;
}

async fn check_shutdown(end_stream: bool) {
    let (client, peer) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let mut builder = ServerBuilder::new();
        builder.initial_window_size(0);
        let mut conn = builder.handshake::<_, Bytes>(peer).await.unwrap();
        let (req, mut respond) = conn.accept().await.unwrap().unwrap();
        let task = tokio::spawn(async move {
            let response = Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(Bytes::from_static(&[STATUS_SUCCESS, b'x']), false).unwrap();
            let mut recv = req.into_body();
            while let Some(data) = recv.data().await {
                assert!(data.unwrap().is_empty());
            }
            send.send_data(Bytes::from_static(b"y"), true).unwrap();
        });
        while conn.accept().await.is_some() {}
        task.await.unwrap();
    });
    let (mut sender, conn) = client_handshake(client).await.unwrap();
    let driver = tokio::spawn(conn);
    let (response, send) = sender.send_request(build_h2_connect_request().unwrap(), end_stream).unwrap();
    let mut stream = H2MuxStream::new(response, send, Bytes::new(), None);
    let mut data = [0; 1];
    stream.read_exact(&mut data).await.unwrap();
    assert_eq!(data, [b'x']);
    timeout(Duration::from_secs(1), stream.shutdown())
        .await.unwrap().unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(stream.write_all(b"closed").await.unwrap_err().kind(), ErrorKind::BrokenPipe);
    stream.read_exact(&mut data).await.unwrap();
    assert_eq!(data, [b'y']);
    assert_eq!(stream.read(&mut data).await.unwrap(), 0);
    drop((stream, sender));
    driver.abort();
    server.await.unwrap();
}

#[test]
fn test_mux_option_validation() {
    use crate::proxy::transport::mux::MuxProtocol;

    let opt_h2 = MuxOption {
        enable: true,
        protocol: MuxProtocol::H2Mux,
        ..Default::default()
    };
    assert!(opt_h2.validate().is_ok());

    let opt_smux = MuxOption {
        enable: true,
        protocol: MuxProtocol::Smux,
        ..Default::default()
    };
    assert!(opt_smux.validate().is_err());

    let opt_yamux = MuxOption {
        enable: true,
        protocol: MuxProtocol::Yamux,
        ..Default::default()
    };
    assert!(opt_yamux.validate().is_err());
}

#[test]
fn test_stream_request_encoding() {
    let empty = StreamRequest::new(SocksAddr::Domain("".into(), 80), false);
    assert_eq!(empty.encode().unwrap_err().kind(), ErrorKind::InvalidInput);
    let req_ip =
        StreamRequest::new(SocksAddr::Ip("1.2.3.4:80".parse().unwrap()), false);
    let bytes_ip = req_ip.encode().unwrap();
    assert_eq!(&bytes_ip[..3], &[0x00, 0x00, 0x01]); // flags=0, type=1 (ipv4)

    let req_domain =
        StreamRequest::new(SocksAddr::Domain("example.com".into(), 443), false);
    let bytes_domain = req_domain.encode().unwrap();
    assert_eq!(&bytes_domain[..4], &[0x00, 0x00, 0x03, 11]); // flags=0, type=3, len=11
}

#[tokio::test]
async fn test_h2mux_session_echo_and_concurrency() {
    session_echo_and_concurrency(false).await;
}

#[tokio::test]
async fn test_h2mux_padded_session_echo_and_concurrency() {
    session_echo_and_concurrency(true).await;
}

async fn session_echo_and_concurrency(padding_enabled: bool) {
    let (client_io, mut server_io) = tokio::io::duplex(1024 * 1024);

    // Spawn mock sing-box H2Mux server
    tokio::spawn(async move {
        // 1. Read session request header (version + protocol)
        let version = server_io.read_u8().await.unwrap();
        let protocol = server_io.read_u8().await.unwrap();
        assert_eq!(protocol, PROTOCOL_H2MUX);
        if version == VERSION_1 {
            let padding = server_io.read_u8().await.unwrap();
            if padding != 0 {
                let pad_len = server_io.read_u16().await.unwrap();
                let mut pad = vec![0u8; pad_len as usize];
                server_io.read_exact(&mut pad).await.unwrap();
            }
        }

        let mut server_io = AnyStream::new(server_io);
        if padding_enabled {
            assert_eq!(version, VERSION_1);
            server_io = AnyStream::new(PaddingStream::new(server_io));
        }

        // 2. HTTP/2 handshake
        let mut server = h2::server::handshake(server_io).await.unwrap();
        while let Some(Ok((req, mut respond))) = server.accept().await {
            assert_eq!(req.method(), http::Method::CONNECT);
            assert_eq!(
                req.uri().to_string(),
                format!("{MUX_DESTINATION_HOST}:{MUX_DESTINATION_PORT}")
            );

            tokio::spawn(async move {
                let response = Response::builder().status(200).body(()).unwrap();
                let mut send_stream =
                    respond.send_response(response, false).unwrap();
                let mut recv_stream = req.into_body();

                // Send sing-box StreamResponse success (0x00)
                let _ = send_stream
                    .send_data(Bytes::from_static(&[STATUS_SUCCESS]), false);

                let mut first_frame = true;
                while let Some(Ok(chunk)) = recv_stream.data().await {
                    let len = chunk.len();
                    let _ = recv_stream.flow_control().release_capacity(len);

                    if first_frame {
                        // Skip the stream request header (flags + address) in echo test
                        first_frame = false;
                        // Minimum StreamRequest size is 2 (flags) + 1 (addr type) + 4 (ipv4) + 2 (port) = 9
                        if chunk.len() > 9 {
                            let _ = send_stream.send_data(chunk.slice(9..), false);
                        }
                    } else {
                        let _ = send_stream.send_data(chunk, false);
                    }
                }
                let _ = send_stream.send_data(Bytes::new(), true);
            });
        }
    });

    let opt = MuxOption {
        enable: true,
        max_connections: 2,
        min_streams: 2,
        max_streams: 10,
        padding: padding_enabled,
        ..Default::default()
    };

    let session = H2MuxSession::new(AnyStream::new(client_io), opt)
        .await
        .unwrap();

    let invalid = SocksAddr::Domain("x".repeat(256).into(), 80);
    let err = session.open_stream(&invalid, false).await.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(!session.is_closed());
    assert_eq!(session.active_streams(), 0);

    let dst = SocksAddr::Ip("1.2.3.4:8080".parse().unwrap());

    // Test multiple concurrent streams
    let mut handles = Vec::new();
    for i in 0..5 {
        let session = session.clone();
        let dst = dst.clone();
        handles.push(tokio::spawn(async move {
            let mut stream = session.open_stream(&dst, false).await.unwrap();
            let msg = format!("hello h2mux stream {i}");
            stream.write_all(msg.as_bytes()).await.unwrap();

            let mut buf = vec![0u8; msg.len()];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(String::from_utf8(buf).unwrap(), msg);
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    session.retire();
    assert!(session.is_closed());
    assert!(!session.is_available());
}

#[tokio::test]
async fn test_h2mux_pool_dispatch() {
    let opt = MuxOption {
        enable: true,
        max_connections: 2,
        min_streams: 2,
        max_streams: 4,
        padding: false,
        ..Default::default()
    };

    let pool = H2MuxPool::new(opt);

    let dialer = || async {
        let (client_io, mut server_io) = tokio::io::duplex(1024 * 1024);
        tokio::spawn(async move {
            let _version = server_io.read_u8().await.unwrap();
            let _protocol = server_io.read_u8().await.unwrap();
            let mut server = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok((req, mut respond))) = server.accept().await {
                tokio::spawn(async move {
                    let response = Response::builder().status(200).body(()).unwrap();
                    let mut send_stream =
                        respond.send_response(response, false).unwrap();
                    let mut recv_stream = req.into_body();

                    let _ = send_stream
                        .send_data(Bytes::from_static(&[STATUS_SUCCESS]), false);

                    let mut first = true;
                    while let Some(Ok(chunk)) = recv_stream.data().await {
                        let len = chunk.len();
                        let _ = recv_stream.flow_control().release_capacity(len);
                        if first {
                            first = false;
                            if chunk.len() > 9 {
                                let _ =
                                    send_stream.send_data(chunk.slice(9..), false);
                            }
                        } else {
                            let _ = send_stream.send_data(chunk, false);
                        }
                    }
                    let _ = send_stream.send_data(Bytes::new(), true);
                });
            }
        });
        Ok(AnyStream::new(client_io))
    };

    let dst = SocksAddr::Ip("1.2.3.4:9000".parse().unwrap());

    let mut stream1 = pool.open_stream(&dst, false, dialer).await.unwrap();
    stream1.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    let mut stream2 = pool.open_stream(&dst, false, dialer).await.unwrap();
    stream2.write_all(b"pong").await.unwrap();
    let mut buf2 = [0u8; 4];
    stream2.read_exact(&mut buf2).await.unwrap();
    assert_eq!(&buf2, b"pong");
}

#[tokio::test]
async fn test_h2mux_pool_does_not_dial_past_connection_limit() {
    let opt = MuxOption {
        enable: true,
        max_connections: 1,
        max_streams: 1,
        padding: false,
        ..Default::default()
    };
    let pool = H2MuxPool::new(opt);
    let dials = Arc::new(AtomicUsize::new(0));
    let dialer = || {
        let dials = dials.clone();
        async move {
            dials.fetch_add(1, Ordering::SeqCst);
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                server_io.read_u8().await.unwrap();
                server_io.read_u8().await.unwrap();
                let mut server = h2::server::handshake(server_io).await.unwrap();
                while let Some(Ok((_req, mut respond))) = server.accept().await {
                    let response = Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    send.send_data(Bytes::from_static(&[STATUS_SUCCESS]), false)
                        .unwrap();
                }
            });
            Ok(AnyStream::new(client_io))
        }
    };
    let dst = SocksAddr::Ip("1.2.3.4:80".parse().unwrap());
    let first = pool.open_stream(&dst, false, dialer).await.unwrap();
    let error = pool.open_stream(&dst, false, dialer).await.err().unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    drop(first);
}

fn mock_carrier() -> AnyStream {
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        server_io.read_u8().await.unwrap();
        server_io.read_u8().await.unwrap();
        let mut server = h2::server::handshake(server_io).await.unwrap();
        while let Some(Ok((_req, mut respond))) = server.accept().await {
            let response = Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(Bytes::from_static(&[STATUS_SUCCESS]), false)
                .unwrap();
        }
    });
    AnyStream::new(client_io)
}

#[tokio::test]
async fn dialer_switch_gracefully_closes_idle_session() {
    use crate::proxy::{RouteChange, utils::dial_trace::{PooledRoute, watch_change}};

    let pool = H2MuxPool::new(MuxOption {
        enable: true, max_connections: 1, min_streams: 1, max_streams: 10,
        padding: false, ..Default::default()
    });
    let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
    let change = RouteChange::default();
    let dial = || async {
        watch_change(&change);
        Ok(mock_carrier())
    };
    drop(PooledRoute::record(true, pool.open_stream(&dst, false, dial)).await.unwrap());
    let old = pool.sessions_for_test().pop().unwrap();
    assert!(!old.is_closing());
    change.notify();
    let _new = PooledRoute::record(true, pool.open_stream(&dst, false, dial)).await.unwrap();
    assert!(old.is_closing());
    assert_eq!(pool.session_count_for_test(), 1);
}

#[tokio::test]
async fn prune_stale_idle_connections_evicts_only_stale_idle_and_keeps_active_and_current() {
    use crate::proxy::{
        RouteChange,
        utils::dial_trace::{PooledRoute, watch_change},
    };

    let pool = H2MuxPool::new(MuxOption {
        enable: true,
        max_connections: 3,
        min_streams: 1,
        max_streams: 10,
        padding: false,
        ..Default::default()
    });
    let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
    let stale_change = RouteChange::default();
    let current_change = RouteChange::default();

    // Create 1 stale-to-be idle session and 1 stale-to-be active session.
    let s1 = PooledRoute::record(
        true,
        pool.open_stream(&dst, false, || async {
            watch_change(&stale_change);
            Ok(mock_carrier())
        }),
    )
    .await
    .unwrap();
    let s2 = PooledRoute::record(
        true,
        pool.open_stream(&dst, false, || async {
            watch_change(&stale_change);
            Ok(mock_carrier())
        }),
    )
    .await
    .unwrap();
    let s3 = PooledRoute::record(
        true,
        pool.open_stream(&dst, false, || async {
            watch_change(&current_change);
            Ok(mock_carrier())
        }),
    )
    .await
    .unwrap();
    assert_eq!(pool.session_count_for_test(), 3);
    let sessions = pool.sessions_for_test();
    let stale_idle_session = sessions[0].clone();
    let stale_active_session = sessions[1].clone();
    let current_idle_session = sessions[2].clone();

    // Release s1 (becomes stale idle) and s3 (becomes current idle); keep s2 live.
    drop(s1);
    drop(s3);

    stale_change.notify();
    pool.prune_stale_idle_connections();

    assert!(stale_idle_session.is_closing());
    assert!(!stale_active_session.is_closing());
    assert!(!current_idle_session.is_closing());
    assert_eq!(pool.session_count_for_test(), 2);

    // Dropping the last active stream on the stale carrier retires and removes it.
    drop(s2);
    assert!(stale_active_session.is_closing());
    assert!(!current_idle_session.is_closing());
    assert_eq!(pool.session_count_for_test(), 1);
}

#[tokio::test]
async fn test_h2mux_pool_reuses_session_during_slow_dial() {
    let pool = H2MuxPool::new(MuxOption {
        enable: true,
        max_connections: 2,
        min_streams: 1,
        max_streams: 10,
        padding: false,
        ..Default::default()
    });
    let dst = SocksAddr::Ip("1.2.3.4:80".parse().unwrap());
    let first = pool
        .open_stream(&dst, false, || async { Ok(mock_carrier()) })
        .await
        .unwrap();

    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let release_after_reuse = release.clone();
    let started_wait = started.notified();
    let started_for_dial = started.clone();
    let second_pool = pool.clone();
    let second_dst = dst.clone();
    let second = tokio::spawn(async move {
        second_pool
            .open_stream(&second_dst, false, || {
                let started = started_for_dial.clone();
                let release = release.clone();
                async move {
                    started.notify_one();
                    release.notified().await;
                    Ok(mock_carrier())
                }
            })
            .await
    });
    started_wait.await;

    let third = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        pool.open_stream(&dst, false, || async {
            Err(std::io::Error::other("unexpected carrier dial"))
        }),
    )
    .await
    .expect("existing session must remain available during dial")
    .unwrap();

    release_after_reuse.notify_one();
    let second = second.await.unwrap().unwrap();
    drop((first, second, third));
}

#[tokio::test]
async fn test_h2mux_pool_keep_idle_health_check_switch_and_reselect() {
    use parking_lot::Mutex;

    fn spawn_echo_carrier(
        close_txs: &Arc<Mutex<Vec<oneshot::Receiver<()>>>>,
    ) -> AnyStream {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let (tx, rx) = oneshot::channel();
        close_txs.lock().push(rx);
        tokio::spawn(async move {
            if server_io.read_u8().await.is_err() {
                let _ = tx.send(());
                return;
            }
            if server_io.read_u8().await.is_err() {
                let _ = tx.send(());
                return;
            }
            if let Ok(mut server) = h2::server::handshake(server_io).await {
                while let Some(Ok((req, mut respond))) = server.accept().await {
                    tokio::spawn(async move {
                        let response = Response::builder().status(200).body(()).unwrap();
                        let Ok(mut send) = respond.send_response(response, false) else {
                            return;
                        };
                        let _ = send.send_data(Bytes::from_static(&[STATUS_SUCCESS]), false);
                        let mut recv = req.into_body();
                        let mut header_left = 9usize;
                        while let Some(Ok(chunk)) = recv.data().await {
                            let len = chunk.len();
                            let _ = recv.flow_control().release_capacity(len);
                            let payload = if header_left >= len {
                                header_left -= len;
                                continue;
                            } else if header_left > 0 {
                                let rest = chunk.slice(header_left..);
                                header_left = 0;
                                rest
                            } else {
                                chunk
                            };
                            let _ = send.send_data(payload, false);
                        }
                        let _ = send.send_data(Bytes::new(), true);
                    });
                }
            }
            let _ = tx.send(());
        });
        AnyStream::new(client_io)
    }

    let closed_list = Arc::new(Mutex::new(Vec::new()));
    let pool = H2MuxPool::new(MuxOption {
        enable: true,
        max_connections: 2,
        min_streams: 2,
        max_streams: 8,
        padding: false,
        ..Default::default()
    });
    let dst = SocksAddr::Ip("1.2.3.4:80".parse().unwrap());

    // 1. Health check only (keep_idle = false): carrier closes when stream drops.
    pool.set_keep_idle(false);
    let probe = pool
        .open_stream(&dst, false, || {
            let closed_list = closed_list.clone();
            async move { Ok(spawn_echo_carrier(&closed_list)) }
        })
        .await
        .unwrap();
    assert_eq!(pool.session_count_for_test(), 1);
    drop(probe);
    let closed_rx = closed_list.lock().pop().unwrap();
    timeout(Duration::from_secs(2), closed_rx).await.unwrap().unwrap();
    assert_eq!(pool.session_count_for_test(), 0);

    // 2. Active business then switch away: active carrier stays open until last
    // stream finishes, idle carrier is evicted immediately.
    pool.set_keep_idle(true);
    let mut s1 = pool
        .open_stream(&dst, false, || {
            let closed_list = closed_list.clone();
            async move { Ok(spawn_echo_carrier(&closed_list)) }
        })
        .await
        .unwrap();
    s1.write_all(b"keep-alive-msg").await.unwrap();
    let mut buf = [0u8; 14];
    s1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"keep-alive-msg");
    assert_eq!(pool.session_count_for_test(), 1);
    let closed_rx1 = closed_list.lock().pop().unwrap();

    // Brief deselect -> reselect reuses active carrier.
    pool.set_keep_idle(false);
    assert_eq!(pool.session_count_for_test(), 1);
    pool.set_keep_idle(true);
    let s2 = pool
        .open_stream(&dst, false, || async {
            panic!("reselected active carrier must be reused");
        })
        .await
        .unwrap();

    // Deselect permanently while both streams are open.
    pool.set_keep_idle(false);
    drop(s2);
    // Still one active stream (s1), carrier must remain open.
    tokio::task::yield_now().await;
    assert_eq!(pool.session_count_for_test(), 1);

    // Final stream writes and drops: bounded graceful close flushes and closes carrier.
    s1.write_all(b"final").await.unwrap();
    s1.shutdown().await.unwrap();
    let mut final_buf = [0u8; 5];
    s1.read_exact(&mut final_buf).await.unwrap();
    assert_eq!(&final_buf, b"final");
    drop(s1);
    timeout(Duration::from_secs(2), closed_rx1).await.unwrap().unwrap();
    assert_eq!(pool.session_count_for_test(), 0);

    // 3. Concurrent dial loses route reference before completion: must not stay in pool.
    pool.set_keep_idle(true);
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let pool_dial = pool.clone();
    let dst_dial = dst.clone();
    let started_tx = started.clone();
    let release_rx = release.clone();
    let closed_dial = closed_list.clone();
    let dial_task = tokio::spawn(async move {
        pool_dial
            .open_stream(&dst_dial, false, || {
                let started = started_tx.clone();
                let release = release_rx.clone();
                let closed_list = closed_dial.clone();
                async move {
                    started.notify_one();
                    release.notified().await;
                    Ok(spawn_echo_carrier(&closed_list))
                }
            })
            .await
    });
    started.notified().await;
    pool.set_keep_idle(false);
    release.notify_one();
    let s3 = dial_task.await.unwrap().unwrap();
    assert_eq!(pool.session_count_for_test(), 1);
    let closed_rx3 = closed_list.lock().pop().unwrap();
    drop(s3);
    timeout(Duration::from_secs(2), closed_rx3).await.unwrap().unwrap();
    assert_eq!(pool.session_count_for_test(), 0);
}

#[tokio::test]
async fn test_h2mux_keep_idle_false_respects_max_connections_and_stream_limits() {
    use parking_lot::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let closed_list = Arc::new(Mutex::new(Vec::new()));
    let dial_count = Arc::new(AtomicUsize::new(0));
    let pool = H2MuxPool::new(MuxOption {
        enable: true,
        max_connections: 1,
        min_streams: 1,
        max_streams: 2,
        padding: false,
        ..Default::default()
    });
    pool.set_keep_idle(false);

    let dial = || {
        let closed_list = closed_list.clone();
        let dial_count = dial_count.clone();
        async move {
            dial_count.fetch_add(1, Ordering::SeqCst);
            let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
            let (tx, rx) = oneshot::channel();
            closed_list.lock().push(rx);
            tokio::spawn(async move {
                if server_io.read_u8().await.is_ok()
                    && server_io.read_u8().await.is_ok()
                    && let Ok(mut server) = h2::server::handshake(server_io).await
                {
                    while let Some(Ok((_req, mut respond))) = server.accept().await {
                        tokio::spawn(async move {
                            let resp = Response::builder().status(200).body(()).unwrap();
                            if let Ok(mut send) = respond.send_response(resp, false) {
                                let _ = send.send_data(Bytes::from_static(&[STATUS_SUCCESS]), false);
                                let _ = send.send_data(Bytes::new(), true);
                            }
                        });
                    }
                }
                let _ = tx.send(());
            });
            Ok(AnyStream::new(client_io))
        }
    };

    let dst = SocksAddr::Ip("1.2.3.4:80".parse().unwrap());
    let s1 = pool.open_stream(&dst, false, dial).await.unwrap();
    let s2 = pool.open_stream(&dst, false, dial).await.unwrap();
    assert_eq!(dial_count.load(Ordering::SeqCst), 1);
    assert_eq!(pool.session_count_for_test(), 1);

    // Third overlapping stream must hit max_connections=1 * max_streams=2 rather
    // than dialing a second carrier while keep_idle is false.
    let err = pool
        .open_stream(&dst, false, dial)
        .await
        .err()
        .expect("third stream must fail with WouldBlock");
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(dial_count.load(Ordering::SeqCst), 1);

    drop(s1);
    tokio::task::yield_now().await;
    assert_eq!(pool.session_count_for_test(), 1);

    drop(s2);
    let closed_rx = closed_list.lock().pop().unwrap();
    timeout(Duration::from_secs(2), closed_rx).await.unwrap().unwrap();
    assert_eq!(pool.session_count_for_test(), 0);
}

#[tokio::test]
async fn test_h2mux_graceful_close_is_bounded_when_peer_stalls() {
    use parking_lot::Mutex;

    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let _server = tokio::spawn(async move {
        let _ = server_io.read_u8().await;
        let _ = server_io.read_u8().await;
        let mut server = h2::server::handshake(server_io).await.unwrap();
        let (_req, mut respond) = server.accept().await.unwrap().unwrap();
        let mut send = respond.send_response(Response::new(()), false).unwrap();
        let _ = send.send_data(Bytes::from_static(&[STATUS_SUCCESS]), false);
        // Deliberately keep `server` and `send` alive without closing the stream.
        futures::future::pending::<()>().await;
    });

    let pool = H2MuxPool::new(MuxOption {
        enable: true,
        max_connections: 1,
        max_streams: 4,
        ..Default::default()
    });
    let holder = Arc::new(Mutex::new(Some(AnyStream::new(client_io))));
    struct NotifyOnDrop(AnyStream, Option<oneshot::Sender<()>>);
    impl ProxyStream for NotifyOnDrop {}
    impl AsyncRead for NotifyOnDrop {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for NotifyOnDrop {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }
    impl Drop for NotifyOnDrop {
        fn drop(&mut self) {
            if let Some(tx) = self.1.take() {
                let _ = tx.send(());
            }
        }
    }

    let wrapped = AnyStream::Dynamic(Box::new(NotifyOnDrop(
        holder.lock().take().unwrap(),
        Some(dropped_tx),
    )));
    let wrapped = Arc::new(Mutex::new(Some(wrapped)));
    let dst = SocksAddr::Ip("1.2.3.4:80".parse().unwrap());
    let stream = pool
        .open_stream(&dst, false, || {
            let wrapped = wrapped.clone();
            async move { Ok(wrapped.lock().take().unwrap()) }
        })
        .await
        .unwrap();
    pool.sessions_for_test()[0].set_drain_timeout_for_test(Duration::from_millis(50));
    pool.set_keep_idle(false);
    drop(stream);

    timeout(Duration::from_secs(2), dropped_rx)
        .await
        .expect("bounded drain timeout must drop underlying carrier")
        .unwrap();
}

#[tokio::test]
async fn streams_only_can_expand_past_four_carriers() {
    let pool = H2MuxPool::new(MuxOption {
        max_streams: 1, ..Default::default()
    });
    let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
    let mut streams = Vec::new();
    for _ in 0..5 {
        streams.push(pool.open_stream(&dst, false, || async {
            Ok(mock_carrier())
        }).await.unwrap());
    }
    assert_eq!(pool.session_count_for_test(), 5);
}

#[tokio::test(start_paused = true)]
async fn setup_timeout_releases_dial_lock_and_idle_sessions_expire() {
    use parking_lot::Mutex;
    use tokio::time::sleep;

    let pool = H2MuxPool::new(MuxOption::default());
    let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
    // The peer holds the connection open without consuming the session header.
    let (client, _peer) = tokio::io::duplex(1);
    let carrier = Mutex::new(Some(client));
    let error = pool.open_stream(&dst, false, || async {
        Ok(AnyStream::new(carrier.lock().take().unwrap()))
    }).await.err().unwrap();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    drop(pool.open_stream(&dst, false, || async { Ok(mock_carrier()) }).await.unwrap());
    sleep(Duration::from_secs(45)).await;
    assert_eq!(pool.session_count_for_test(), 1);
    sleep(Duration::from_secs(80)).await;
    assert_eq!(pool.session_count_for_test(), 0);
}

#[tokio::test]
async fn reuse_ready_session_before_waiting_on_a_lighter_one() {
    use futures::FutureExt;

    timeout(Duration::from_secs(3), async {
        let pool = H2MuxPool::new(MuxOption {
            max_connections: 2, min_streams: 1, ..Default::default()
        });
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
        let first = pool.open_stream(&dst, false, || async {
            let (client, mut peer) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                peer.read_u16().await.unwrap();
                let mut conn = ServerBuilder::new().max_concurrent_streams(1)
                    .handshake::<_, Bytes>(peer).await.unwrap();
                while let Some(Ok(_)) = conn.accept().await {}
            });
            Ok(AnyStream::new(client))
        }).await.unwrap();
        let second = pool.open_stream(&dst, false, || async {
            Ok(mock_carrier())
        }).await.unwrap();
        let sessions = pool.sessions_for_test();
        drop(first);
        // Cancelling before the driver runs leaves session 0 with no live
        // leases but an unresolved open. Session 1 can accept immediately.
        assert!(sessions[0].open_stream(&dst, false).now_or_never().is_none());
        assert_eq!(sessions[0].active_streams(), 0);
        let third = pool.open_stream(&dst, false, || async {
            panic!("a ready carrier should be reused")
        }).await.unwrap();
        assert_eq!(sessions[1].active_streams(), 2);
        drop((second, third));
    }).await.unwrap();
}

#[tokio::test]
async fn test_h2mux_cold_start_dials_concurrently_by_demand() {
    use tokio::sync::Notify;

    // Case 1: 16 concurrent cold-start requests with max_connections=4, min_streams=4
    // must dial all 4 carriers concurrently (4 in-flight, 12 waiters) without relying on wall clock.
    {
        let pool = H2MuxPool::new(MuxOption {
            enable: true,
            max_connections: 4,
            min_streams: 4,
            max_streams: 64,
            ..Default::default()
        });
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
        let total_dials = Arc::new(AtomicUsize::new(0));
        let active_dials = Arc::new(AtomicUsize::new(0));
        let max_concurrent_dials = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());

        let mut handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let pool = pool.clone();
            let dst = dst.clone();
            let total_dials = total_dials.clone();
            let active_dials = active_dials.clone();
            let max_concurrent_dials = max_concurrent_dials.clone();
            let release = release.clone();
            handles.push(tokio::spawn(async move {
                pool.open_stream(&dst, false, || {
                    let total_dials = total_dials.clone();
                    let active_dials = active_dials.clone();
                    let max_concurrent_dials = max_concurrent_dials.clone();
                    let release = release.clone();
                    async move {
                        total_dials.fetch_add(1, Ordering::SeqCst);
                        let now = active_dials.fetch_add(1, Ordering::SeqCst) + 1;
                        max_concurrent_dials.fetch_max(now, Ordering::SeqCst);
                        release.notified().await;
                        active_dials.fetch_sub(1, Ordering::SeqCst);
                        Ok(mock_carrier())
                    }
                })
                .await
            }));
        }

        timeout(Duration::from_secs(2), async {
            while pool.dial_in_flight_for_test() + pool.dial_waiters_for_test() != 16 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all 16 requests must reach dial or wait state");

        assert_eq!(pool.dial_in_flight_for_test(), 4);
        assert_eq!(pool.dial_waiters_for_test(), 12);
        assert_eq!(total_dials.load(Ordering::SeqCst), 4);
        assert_eq!(max_concurrent_dials.load(Ordering::SeqCst), 4);

        release.notify_waiters();
        let mut streams = Vec::with_capacity(16);
        for h in handles {
            streams.push(timeout(Duration::from_secs(2), h).await.unwrap().unwrap().unwrap());
        }
        assert_eq!(pool.session_count_for_test(), 4);
        assert_eq!(pool.dial_in_flight_for_test(), 0);
        assert_eq!(pool.dial_waiters_for_test(), 0);
        drop(streams);
    }

    // Case 2: 4 concurrent cold-start requests with min_streams=4 should only dial 1 carrier.
    {
        let pool = H2MuxPool::new(MuxOption {
            enable: true,
            max_connections: 4,
            min_streams: 4,
            max_streams: 64,
            ..Default::default()
        });
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
        let total_dials = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());

        let mut handles = Vec::with_capacity(4);
        for _ in 0..4 {
            let pool = pool.clone();
            let dst = dst.clone();
            let total_dials = total_dials.clone();
            let release = release.clone();
            handles.push(tokio::spawn(async move {
                pool.open_stream(&dst, false, || {
                    let total_dials = total_dials.clone();
                    let release = release.clone();
                    async move {
                        total_dials.fetch_add(1, Ordering::SeqCst);
                        release.notified().await;
                        Ok(mock_carrier())
                    }
                })
                .await
            }));
        }

        timeout(Duration::from_secs(2), async {
            while pool.dial_in_flight_for_test() + pool.dial_waiters_for_test() != 4 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all 4 requests must reach dial or wait state");

        assert_eq!(pool.dial_in_flight_for_test(), 1);
        assert_eq!(pool.dial_waiters_for_test(), 3);
        assert_eq!(total_dials.load(Ordering::SeqCst), 1);

        release.notify_waiters();
        let mut streams = Vec::with_capacity(4);
        for h in handles {
            streams.push(timeout(Duration::from_secs(2), h).await.unwrap().unwrap().unwrap());
        }
        assert_eq!(pool.session_count_for_test(), 1);
        assert_eq!(pool.dial_in_flight_for_test(), 0);
        assert_eq!(pool.dial_waiters_for_test(), 0);
        drop(streams);
    }

    // Case 3 (P2-1 regression): max_connections=4, max_streams=1 with default min_streams (0 -> 4)
    // must bound per-dial capacity by max_streams=1 so 2 concurrent requests dial 2 carriers immediately.
    {
        let pool = H2MuxPool::new(MuxOption {
            enable: true,
            max_connections: 4,
            min_streams: 0,
            max_streams: 1,
            ..Default::default()
        });
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
        let total_dials = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());

        let mut handles = Vec::with_capacity(2);
        for _ in 0..2 {
            let pool = pool.clone();
            let dst = dst.clone();
            let total_dials = total_dials.clone();
            let release = release.clone();
            handles.push(tokio::spawn(async move {
                pool.open_stream(&dst, false, || {
                    let total_dials = total_dials.clone();
                    let release = release.clone();
                    async move {
                        total_dials.fetch_add(1, Ordering::SeqCst);
                        release.notified().await;
                        Ok(mock_carrier())
                    }
                })
                .await
            }));
        }

        timeout(Duration::from_secs(2), async {
            while pool.dial_in_flight_for_test() != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both requests must dial concurrently when max_streams=1");

        assert_eq!(total_dials.load(Ordering::SeqCst), 2);
        assert_eq!(pool.dial_waiters_for_test(), 0);

        release.notify_waiters();
        let mut streams = Vec::with_capacity(2);
        for h in handles {
            streams.push(timeout(Duration::from_secs(2), h).await.unwrap().unwrap().unwrap());
        }
        assert_eq!(pool.session_count_for_test(), 2);
        assert_eq!(pool.dial_in_flight_for_test(), 0);
        assert_eq!(pool.dial_waiters_for_test(), 0);
        drop(streams);
    }
}

#[tokio::test]
async fn test_h2mux_dial_cancellation_and_failure_handoff() {
    use tokio::sync::Notify;

    let pool = H2MuxPool::new(MuxOption {
        enable: true,
        max_connections: 1,
        min_streams: 4,
        max_streams: 16,
        ..Default::default()
    });
    let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
    let started = Arc::new(Notify::new());

    let p1 = pool.clone();
    let d1 = dst.clone();
    let s1 = started.clone();
    let stalled = tokio::spawn(async move {
        p1.open_stream(&d1, false, || {
            let s1 = s1.clone();
            async move {
                s1.notify_one();
                futures::future::pending::<io::Result<AnyStream>>().await
            }
        })
        .await
    });
    started.notified().await;

    let p2 = pool.clone();
    let d2 = dst.clone();
    let fail_waiter = tokio::spawn(async move {
        p2.open_stream(&d2, false, || async {
            Err(io::Error::new(ErrorKind::ConnectionRefused, "refused"))
        })
        .await
    });
    timeout(Duration::from_secs(2), async {
        while pool.dial_waiters_for_test() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let p3 = pool.clone();
    let d3 = dst.clone();
    let ok_waiter = tokio::spawn(async move {
        p3.open_stream(&d3, false, || async { Ok(mock_carrier()) }).await
    });
    timeout(Duration::from_secs(2), async {
        while pool.dial_waiters_for_test() != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    stalled.abort();
    let _ = stalled.await;
    assert!(timeout(Duration::from_secs(2), fail_waiter).await.unwrap().unwrap().is_err());
    let stream = timeout(Duration::from_secs(2), ok_waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(pool.session_count_for_test(), 1);
    assert_eq!(pool.dial_in_flight_for_test(), 0);
    assert_eq!(pool.dial_waiters_for_test(), 0);
    drop(stream);
}

#[tokio::test]
async fn test_h2mux_slot_release_wakes_waiter_during_slow_dial() {
    use tokio::sync::Notify;

    let pool = H2MuxPool::new(MuxOption {
        enable: true,
        max_connections: 2,
        min_streams: 1,
        max_streams: 1,
        ..Default::default()
    });
    let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
    let first = pool
        .open_stream(&dst, false, || async { Ok(mock_carrier()) })
        .await
        .unwrap();

    let started = Arc::new(Notify::new());
    let p_slow = pool.clone();
    let d_slow = dst.clone();
    let s_slow = started.clone();
    let slow = tokio::spawn(async move {
        p_slow
            .open_stream(&d_slow, false, || {
                let s_slow = s_slow.clone();
                async move {
                    s_slow.notify_one();
                    futures::future::pending::<io::Result<AnyStream>>().await
                }
            })
            .await
    });
    started.notified().await;

    let p_wait = pool.clone();
    let d_wait = dst.clone();
    let waiting = tokio::spawn(async move {
        p_wait
            .open_stream(&d_wait, false, || async {
                panic!("waiter should reuse released h2mux slot")
            })
            .await
    });
    timeout(Duration::from_secs(2), async {
        while pool.dial_waiters_for_test() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    drop(first);
    let reused = timeout(Duration::from_secs(2), waiting)
        .await
        .expect("slot release must wake waiting caller")
        .unwrap()
        .unwrap();
    slow.abort();
    let _ = slow.await;
    assert_eq!(pool.session_count_for_test(), 1);
    assert_eq!(pool.dial_in_flight_for_test(), 0);
    assert_eq!(pool.dial_waiters_for_test(), 0);
    drop(reused);
}

#[tokio::test]
async fn test_h2mux_slow_dial_does_not_stall_waiter_when_fast_carrier_has_capacity() {
    use tokio::{sync::Notify, task::JoinSet};

    let pool = H2MuxPool::new(MuxOption {
        enable: true,
        max_connections: 2,
        min_streams: 4,
        max_streams: 64,
        ..Default::default()
    });
    let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
    let dial_seq = Arc::new(AtomicUsize::new(0));
    let fast_release = Arc::new(Notify::new());

    // 6 concurrent requests: 2 dials (1 fast, 1 permanently stalled) + 4 waiters.
    let mut tasks = JoinSet::new();
    for _ in 0..6 {
        let pool = pool.clone();
        let dst = dst.clone();
        let dial_seq = dial_seq.clone();
        let fast_release = fast_release.clone();
        tasks.spawn(async move {
            pool.open_stream(&dst, false, || {
                let n = dial_seq.fetch_add(1, Ordering::SeqCst);
                let fast_release = fast_release.clone();
                async move {
                    if n == 0 {
                        fast_release.notified().await;
                        Ok(mock_carrier())
                    } else {
                        futures::future::pending::<io::Result<AnyStream>>().await
                    }
                }
            })
            .await
        });
    }

    timeout(Duration::from_secs(2), async {
        while pool.dial_in_flight_for_test() != 2 || pool.dial_waiters_for_test() != 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("expected 2 in-flight dials and 4 waiters");

    // Complete only the first carrier (spare capacity = 63 >> 4 waiters).
    fast_release.notify_one();

    // Explicitly verify all 5 non-stalled requests (fast dialer + 4 earlier waiters)
    // succeed and return valid streams rather than stalling behind the slow dial.
    let mut streams = Vec::with_capacity(6);
    for _ in 0..5 {
        let stream = timeout(Duration::from_secs(2), tasks.join_next())
            .await
            .expect("all 5 non-stalled requests must succeed promptly")
            .unwrap()
            .unwrap()
            .expect("open_stream must succeed on fast carrier");
        streams.push(stream);
    }
    assert_eq!(pool.sessions_for_test().len(), 1);
    assert_eq!(pool.sessions_for_test()[0].active_streams(), 5);
    assert_eq!(pool.dial_in_flight_for_test(), 1);
    assert_eq!(pool.dial_waiters_for_test(), 0);
    // The 6th task (hung slow dial) must still be pending.
    assert!(tasks.try_join_next().is_none());

    // A 7th late request also succeeds on the fast carrier without waiting or dialing.
    let late = timeout(
        Duration::from_secs(2),
        pool.open_stream(&dst, false, || async {
            panic!("late request must reuse fast carrier")
        }),
    )
    .await
    .unwrap()
    .unwrap();
    streams.push(late);
    assert_eq!(pool.sessions_for_test()[0].active_streams(), 6);
    assert_eq!(pool.dial_in_flight_for_test(), 1);
    assert_eq!(pool.dial_waiters_for_test(), 0);

    // Abort only the remaining hung slow-dial task and verify full cleanup.
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    drop(streams);
    assert_eq!(pool.dial_in_flight_for_test(), 0);
    assert_eq!(pool.dial_waiters_for_test(), 0);
}

#[tokio::test]
async fn test_h2mux_low_peer_limit_rechecks_dial_demand() {
    use tokio::{sync::Notify, task::JoinSet};

    fn mock_carrier_with_limit(limit: u32) -> AnyStream {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            server_io.read_u8().await.unwrap();
            server_io.read_u8().await.unwrap();
            let mut server = ServerBuilder::new()
                .max_concurrent_streams(limit)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            while let Some(Ok((_req, mut respond))) = server.accept().await {
                let response = Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                send.send_data(Bytes::from_static(&[STATUS_SUCCESS]), false)
                    .unwrap();
            }
        });
        AnyStream::new(client_io)
    }

    let pool = H2MuxPool::new(MuxOption {
        enable: true,
        max_connections: 4,
        min_streams: 4,
        max_streams: 64,
        ..Default::default()
    });
    let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
    let dial_seq = Arc::new(AtomicUsize::new(0));
    let first_release = Arc::new(Notify::new());
    let third_release = Arc::new(Notify::new());

    // 6 concurrent requests: 2 dials (dial 0 has peer limit=1, dial 1 is hung) + 4 waiters.
    let mut tasks = JoinSet::new();
    for _ in 0..6 {
        let pool = pool.clone();
        let dst = dst.clone();
        let dial_seq = dial_seq.clone();
        let first_release = first_release.clone();
        let third_release = third_release.clone();
        tasks.spawn(async move {
            pool.open_stream(&dst, false, || {
                let n = dial_seq.fetch_add(1, Ordering::SeqCst);
                let first_release = first_release.clone();
                let third_release = third_release.clone();
                async move {
                    match n {
                        0 => {
                            first_release.notified().await;
                            Ok(mock_carrier_with_limit(1))
                        }
                        1 => futures::future::pending::<io::Result<AnyStream>>().await,
                        _ => {
                            third_release.notified().await;
                            Ok(mock_carrier_with_limit(64))
                        }
                    }
                }
            })
            .await
        });
    }

    timeout(Duration::from_secs(2), async {
        while pool.dial_in_flight_for_test() != 2 || pool.dial_waiters_for_test() != 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("expected 2 in-flight dials and 4 waiters");

    // Dial 0 completes with peer max_concurrent_streams=1 (0 spare capacity).
    // The 1 remaining in-flight dial only covers 3 of the 4 waiters, so one
    // waiter must wake and initiate dial 2 immediately.
    first_release.notify_one();
    let mut streams = Vec::with_capacity(5);
    streams.push(
        timeout(Duration::from_secs(2), tasks.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .expect("first request must succeed on limit=1 carrier"),
    );

    timeout(Duration::from_secs(2), async {
        while dial_seq.load(Ordering::SeqCst) != 3
            || pool.dial_in_flight_for_test() != 2
            || pool.dial_waiters_for_test() != 3
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("peer limit=1 shortfall must wake a waiter to start a 3rd dial");

    // Completing dial 2 (peer limit=64) must resolve the dialer + all 3 remaining waiters.
    third_release.notify_one();
    for _ in 0..4 {
        streams.push(
            timeout(Duration::from_secs(2), tasks.join_next())
                .await
                .expect("3rd dial must resolve all remaining waiting requests")
                .unwrap()
                .unwrap()
                .expect("open_stream must succeed on 3rd carrier"),
        );
    }
    assert_eq!(pool.session_count_for_test(), 2);
    assert_eq!(pool.dial_in_flight_for_test(), 1);
    assert_eq!(pool.dial_waiters_for_test(), 0);
    assert!(tasks.try_join_next().is_none());

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    drop(streams);
    assert_eq!(pool.dial_in_flight_for_test(), 0);
    assert_eq!(pool.dial_waiters_for_test(), 0);
}

#[tokio::test]
async fn settings_growth_wakes_waiters_without_releasing_a_stream() {
    use futures::{future::select_all, poll};
    use std::{future::pending, sync::Mutex};

    let pool = H2MuxPool::new(MuxOption {
        max_connections: 2, min_streams: 4, max_streams: 3, ..Default::default()
    });
    let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
    let (client, mut peer) = tokio::io::duplex(4096);
    let client = Mutex::new(Some(client));
    let mut settings = [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1];
    peer.write_all(&settings).await.unwrap();
    let first = pool.open_stream(&dst, false, || async {
        Ok(AnyStream::new(client.lock().unwrap().take().unwrap()))
    }).await.unwrap();
    let mut slow = Box::pin(pool.open_stream(&dst, false, pending));
    assert!(poll!(&mut slow).is_pending());
    let mut requests = Vec::new();
    for _ in 0..3 {
        let mut request = Box::pin(pool.open_stream(&dst, false, pending));
        assert!(poll!(&mut request).is_pending());
        requests.push(request);
    }
    assert_eq!(pool.dial_waiters_for_test(), 3);
    settings[14] = 8;
    peer.write_all(&settings).await.unwrap();
    let mut held = vec![first];
    for _ in 0..2 {
        let (stream, _, remaining) =
            timeout(Duration::from_secs(1), select_all(requests))
                .await
                .unwrap();
        held.push(stream.unwrap());
        requests = remaining;
    }
    assert_eq!(requests.len(), 1);
    assert!(poll!(&mut requests[0]).is_pending());
    assert_eq!(pool.dial_waiters_for_test(), 1);
    assert_eq!(pool.dial_in_flight_for_test(), 1);
    drop(held.pop());
    let _last = timeout(Duration::from_secs(1), &mut requests[0]).await.unwrap().unwrap();
    drop(slow);
    assert_eq!(pool.dial_waiters_for_test(), 0);
    assert_eq!(pool.dial_in_flight_for_test(), 0);
}

#[tokio::test]
async fn stale_route_settings_growth_does_not_wake_waiters() {
    use crate::proxy::{
        RouteChange,
        utils::dial_trace::{PooledRoute, watch_change},
    };
    use futures::poll;
    use std::{
        future::{Future, pending},
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Wake, Waker},
    };

    struct CountWake(AtomicUsize);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let pool = H2MuxPool::new(MuxOption {
        max_connections: 1, min_streams: 4, max_streams: 8, ..Default::default()
    });
    let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
    let change = Arc::new(RouteChange::default());
    let (client, mut peer) = tokio::io::duplex(4096);
    let client = Mutex::new(Some(client));
    let mut settings = [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1];
    peer.write_all(&settings).await.unwrap();
    let (_first, _) = PooledRoute::record(true, pool.open_stream(&dst, false, || {
        let change = change.clone();
        let client = client.lock().unwrap().take().unwrap();
        async move {
            watch_change(&change);
            Ok(AnyStream::new(client))
        }
    })).await.unwrap();
    let stale_session = pool.sessions_for_test().pop().unwrap();
    assert_eq!(stale_session.spare_capacity(), 0);

    // Switch route while the old session still has an active stream.
    change.notify();
    let mut slow = Box::pin(pool.open_stream(&dst, false, pending));
    assert!(poll!(&mut slow).is_pending());

    let wakes = Arc::new(CountWake(AtomicUsize::new(0)));
    let waker = Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let mut waiter = Box::pin(pool.open_stream(&dst, false, pending));
    assert!(waiter.as_mut().poll(&mut cx).is_pending());
    assert_eq!(pool.dial_waiters_for_test(), 1);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);

    // Peer grows SETTINGS on the stale session; waiters must not be woken.
    settings[14] = 8;
    peer.write_all(&settings).await.unwrap();
    timeout(Duration::from_secs(1), async {
        while stale_session.spare_capacity() == 0 {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
    assert_eq!(pool.dial_waiters_for_test(), 1);

    drop(waiter);
    drop(slow);
    assert_eq!(pool.dial_waiters_for_test(), 0);
    assert_eq!(pool.dial_in_flight_for_test(), 0);
}
