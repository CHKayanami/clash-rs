use std::{collections::HashMap, net::SocketAddr, time::Duration};
use super::*;
use crate::common::errors::new_io_error;
use crate::proxy::{
    datagram::batch::{DatagramBatch, PacketBatch},
    shadowsocks::batch::PendingPacket,
};
use super::super::session::{CLIENT_CONTROL_TTL, ClientControl, ClientSessionKey, SessionTable};
use bytes::BytesMut;
use futures::{SinkExt, StreamExt, future::poll_fn};
use shadowsocks::{
    config::ServerConfig,
    context::Context as SsContext,
    crypto::CipherKind,
    relay::{
        Address,
        udprelay::{
            crypto_io::encrypt_client_payload,
            current_unix_timestamp,
            options::{DecodedControl, UdpSocketControlData},
            proxy_socket::UdpSocketType,
        },
    },
};
use tokio::{net::UdpSocket, time::{advance, sleep, timeout}};

fn accept_test_packet<'a>(
    inbound: &'a mut InboundShadowsocksDatagram,
    src: SocketAddr,
    ctrl: Option<UdpSocketControlData>,
) -> Option<&'a ClientControl> {
    let borrowed = ctrl.as_ref().map(|control| DecodedControl {
        client_session_id: control.client_session_id,
        server_session_id: control.server_session_id,
        packet_id: control.packet_id,
        user: control.user.as_ref(),
    });
    inbound.sessions.accept_packet(src, borrowed, Instant::now())
}

fn response_packet_id(inbound: &InboundShadowsocksDatagram, key: ClientSessionKey) -> u64 {
    let client = &inbound.sessions.client_controls[&key];
    client.aead.as_ref().unwrap().ctrl.packet_id
}

async fn fixture(
    allow_lan: bool,
    bind: &str,
) -> io::Result<(InboundShadowsocksDatagram, SocketAddr)> {
    let socket = UdpSocket::bind(bind).await?;
    let address = socket.local_addr()?;
    let config = ServerConfig::new(
        address, "AAAAAAAAAAAAAAAAAAAAAA==",
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
    ).map_err(new_io_error)?;
    let socket = ProxySocket::from_socket(
        UdpSocketType::Server, SsContext::new_shared(),
        &config, socket.into(),
    );
    Ok((InboundShadowsocksDatagram::new(socket, allow_lan)?, address))
}

fn packet(session: u64, id: u64) -> BytesMut {
    let context = SsContext::default();
    let mut control = UdpSocketControlData::default();
    control.client_session_id = session;
    control.packet_id = id;
    let mut packet = BytesMut::new();
    encrypt_client_payload(
        &context, CipherKind::AEAD2022_BLAKE3_AES_128_GCM, &[0; 16],
        &Address::SocketAddress("1.1.1.1:53".parse().unwrap()),
        &control, &[], b"request", &mut packet,
    );
    packet
}

#[tokio::test]
async fn replay_from_another_address_preserves_destination_and_expiry()
-> io::Result<()> {
    let (mut inbound, address) = fixture(true, "127.0.0.1:0").await?;
    let first = UdpSocket::bind("127.0.0.1:0").await?;
    let other = UdpSocket::bind("127.0.0.1:0").await?;
    let encrypted = packet(101, 7);
    first.send_to(&encrypted, address).await?;
    timeout(Duration::from_secs(1), inbound.next())
        .await.unwrap().unwrap();
    let key = ClientSessionKey::Aead2022 { client_session_id: 101, user_hash: None };
    let last_seen = inbound.sessions.client_controls[&key].last_seen;
    // The following accepted session is a barrier: receiving it proves the
    // earlier replay from the same physical socket has been processed.
    other.send_to(&encrypted, address).await?;
    other.send_to(&packet(202, 0), address).await?;
    timeout(Duration::from_secs(1), inbound.next())
        .await.unwrap().unwrap();
    let client = &inbound.sessions.client_controls[&key];
    assert_eq!(client.client_addr, first.local_addr()?);
    assert_eq!(client.last_seen, last_seen);
    Ok(())
}

#[tokio::test]
async fn local_only_udp_gate_drops_disallowed_sources_before_session_creation()
-> io::Result<()> {
    let (mut inbound, address) = fixture(false, "127.0.0.1:0").await?;
    let allowed = inbound.allowed_sources.as_ref().unwrap();
    assert!(allowed.contains(&"127.0.0.1".parse().unwrap()));
    assert!(!allowed.contains(&"192.0.2.1".parse().unwrap()));
    // Exclude the test socket's physical source to exercise the receive gate.
    inbound.allowed_sources.as_mut().unwrap().clear();
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    client.send_to(&packet(101, 0), address).await?;
    assert!(timeout(Duration::from_millis(20), inbound.next()).await.is_err());
    assert!(inbound.sessions.client_controls.is_empty());
    inbound.allowed_sources.as_mut().unwrap().insert(client.local_addr()?.ip());
    client.send_to(&packet(101, 1), address).await?;
    assert!(timeout(Duration::from_secs(1), inbound.next())
        .await.unwrap().is_some());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn idle_expiration_is_bounded_and_removes_all_session_indexes()
-> io::Result<()> {
    let (mut inbound, _) = fixture(true, "127.0.0.1:0").await?;
    for id in 0..130_u64 {
        let address = SocketAddr::new("127.0.0.1".parse().unwrap(), 1000 + id as u16);
        let ctrl = DecodedControl {
            client_session_id: id,
            server_session_id: 0,
            packet_id: 0,
            user: None,
        };
        inbound.sessions.accept_packet(
            address, Some(ctrl), Instant::now(),
        ).unwrap();
    }
    advance(CLIENT_CONTROL_TTL + Duration::from_secs(1)).await;
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    assert!(inbound.poll_next_unpin(&mut cx).is_pending());
    // Tokio's cooperative budget may yield before our own 128-entry budget.
    let remaining = inbound.sessions.client_controls.len();
    assert!((2..130).contains(&remaining));
    timeout(Duration::from_secs(1), poll_fn(|cx| {
        let _ = inbound.poll_next_unpin(cx);
        if inbound.sessions.client_controls.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })).await.unwrap();
    assert!(inbound.sessions.address_sessions.is_empty());
    assert!(inbound.sessions.server_session_ids.is_empty());
    assert!(inbound.sessions.expirations.is_empty());
    Ok(())
}

#[tokio::test]
async fn wildcard_local_only_udp_accepts_loopback() -> io::Result<()> {
    let (mut inbound, address) = fixture(false, "0.0.0.0:0").await?;
    assert!(!inbound.allowed_sources.as_ref().unwrap()
        .contains(&"192.0.2.1".parse().unwrap()));
    let target = SocketAddr::new("127.0.0.1".parse().unwrap(), address.port());
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    client.send_to(&packet(101, 0), target).await?;
    assert!(timeout(Duration::from_secs(1), inbound.next())
        .await.unwrap().is_some());
    Ok(())
}

#[test]
fn logical_ports_handle_exhaustion_and_reuse() {
    let src: SocketAddr = "127.0.0.1:1234".parse().unwrap();
    let mut sessions: HashMap<_, _> = (1..=u16::MAX)
        .map(|port| (SocketAddr::new(src.ip(), port), ClientSessionKey::Legacy(src)))
        .collect();
    let allocate = SessionTable::new_logical_addr;
    assert_eq!(allocate(src, &sessions), None);
    let last = SocketAddr::new(src.ip(), u16::MAX);
    sessions.remove(&last);
    assert_eq!(allocate(src, &sessions), Some(last));
}

#[tokio::test(start_paused = true)]
async fn successful_response_renews_idle_timer() -> io::Result<()> {
    use futures::task::noop_waker_ref;

    let (mut inbound, _) = fixture(true, "127.0.0.1:0").await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let src = peer.local_addr()?;
    let key = ClientSessionKey::Legacy(src);
    accept_test_packet(&mut inbound, src, None).unwrap();
    advance(Duration::from_secs(300)).await;
    inbound.send(UdpPacket {
        src_addr: SocksAddr::Ip("127.0.0.1:53".parse().unwrap()),
        dst_addr: src.into(),
        data: Bytes::from_static(b"reply"),
        ..Default::default()
    }).await?;
    // The original timer must only schedule the remaining idle interval.
    advance(Duration::from_secs(301)).await;
    let mut cx = Context::from_waker(noop_waker_ref());
    inbound.sessions.poll_expirations(&mut cx);
    assert!(inbound.sessions.client_controls.contains_key(&key));
    assert_eq!(inbound.sessions.expirations.len(), 1);
    advance(Duration::from_secs(298)).await;
    inbound.sessions.poll_expirations(&mut cx);
    assert!(inbound.sessions.client_controls.contains_key(&key));
    advance(Duration::from_secs(2)).await;
    inbound.sessions.poll_expirations(&mut cx);
    assert!(inbound.sessions.client_controls.is_empty());
    assert!(inbound.sessions.expirations.is_empty());
    Ok(())
}

#[tokio::test]
async fn replies_reuse_storage_and_keep_independent_packet_ids() -> anyhow::Result<()> {
    use shadowsocks::relay::udprelay::crypto_io::decrypt_server_payload;

    let (mut inbound, address) = fixture(true, "127.0.0.1:0").await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let context = SsContext::default();
    let mut storage = None;
    for (id, data) in [b"longer reply".as_slice(), b"x"].into_iter().enumerate() {
        peer.send_to(&packet(101, 77 + id as u64), address).await?;
        let request = timeout(Duration::from_secs(1), inbound.next()).await?.unwrap();
        inbound.send(UdpPacket {
            src_addr: SocksAddr::Domain("example.test".into(), 53),
            dst_addr: request.src_addr,
            data: Bytes::from_static(data),
            ..Default::default()
        }).await?;
        let ptr = inbound.send_buf.as_ptr();
        assert_eq!(*storage.get_or_insert(ptr), ptr);
        let mut buf = [0; 1024];
        let n = timeout(Duration::from_secs(1), peer.recv(&mut buf)).await??;
        let (len, addr, ctrl) = decrypt_server_payload(
            &context, CipherKind::AEAD2022_BLAKE3_AES_128_GCM, &[0; 16], &mut buf[..n],
        )?;
        let ctrl = ctrl.unwrap();
        assert_eq!(addr, Address::DomainNameAddress("example.test".into(), 53));
        assert_eq!(ctrl.client_session_id, 101);
        assert_eq!(ctrl.packet_id, id as u64);
        assert_eq!(&buf[..len], data);
    }
    assert_eq!(inbound.sessions.expirations.len(), 1);
    Ok(())
}

#[tokio::test]
async fn batch_receive_and_send_handles_domains_expired_prefix_and_migration() -> anyhow::Result<()> {
    use shadowsocks::relay::udprelay::crypto_io::decrypt_server_payload;

    let (mut inbound, address) = fixture(true, "127.0.0.1:0").await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let migrated_peer = UdpSocket::bind("127.0.0.1:0").await?;
    let context = SsContext::default();

    let make_domain_req = |session: u64, id: u64, payload: &[u8]| {
        let mut control = UdpSocketControlData::default();
        control.client_session_id = session;
        control.packet_id = id;
        let mut wire = BytesMut::new();
        encrypt_client_payload(
            &context,
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            &[0; 16],
            &Address::DomainNameAddress("example.test".to_owned(), 53),
            &control,
            &[],
            payload,
            &mut wire,
        );
        wire
    };

    peer.send_to(&make_domain_req(501, 0, b"first"), address).await?;
    peer.send_to(&make_domain_req(502, 0, b"second"), address).await?;

    let mut incoming = Vec::new();
    timeout(Duration::from_secs(1), async {
        while incoming.len() < 2 {
            assert!(poll_fn(|cx| inbound.poll_recv_batch(cx, &mut incoming)).await.is_some());
        }
    })
    .await?;
    assert_eq!(incoming.len(), 2);
    assert!(inbound.buf.is_empty());
    assert_eq!(
        incoming[0].dst_addr,
        SocksAddr::Domain("example.test".into(), 53)
    );
    assert_eq!(incoming[0].data.as_ref(), b"first");
    assert_eq!(incoming[1].data.as_ref(), b"second");

    // Migrate session 501 to a new peer address before draining replies.
    migrated_peer.send_to(&make_domain_req(501, 1, b"moved"), address).await?;
    let mut moved = Vec::new();
    timeout(Duration::from_secs(1), poll_fn(|cx| inbound.poll_recv_batch(cx, &mut moved))).await?;
    assert_eq!(moved[0].data.as_ref(), b"moved");

    // Mix an expired destination prefix, a valid reply to migrated session 501,
    // and a valid reply to session 502.
    let mut replies = PacketBatch::default();
    replies
        .push(UdpPacket {
            src_addr: SocksAddr::Ip("1.1.1.1:53".parse()?),
            dst_addr: SocksAddr::Ip("127.0.0.1:9999".parse()?),
            data: Bytes::from_static(b"expired"),
            ..Default::default()
        })
        .unwrap();
    replies
        .push(UdpPacket {
            src_addr: SocksAddr::Domain("example.test".into(), 53),
            dst_addr: incoming[0].src_addr.clone(),
            data: Bytes::from_static(b"reply-501"),
            ..Default::default()
        })
        .unwrap();
    replies
        .push(UdpPacket {
            src_addr: SocksAddr::Ip("1.1.1.1:53".parse()?),
            dst_addr: incoming[1].src_addr.clone(),
            data: Bytes::from_static(b"reply-502"),
            ..Default::default()
        })
        .unwrap();

    while !replies.is_empty() {
        let result = poll_fn(|cx| inbound.poll_send_batch(cx, &mut replies)).await;
        assert!(result.error.is_none());
        assert!(result.sent > 0);
        for _ in 0..result.sent {
            replies.complete();
        }
    }

    let mut wire = [0u8; 1024];
    let n = timeout(Duration::from_secs(1), migrated_peer.recv(&mut wire)).await??;
    let (len, addr, ctrl) = decrypt_server_payload(
        &context, CipherKind::AEAD2022_BLAKE3_AES_128_GCM, &[0; 16], &mut wire[..n],
    )?;
    assert_eq!(&wire[..len], b"reply-501");
    assert_eq!(addr, Address::DomainNameAddress("example.test".into(), 53));
    assert_eq!(ctrl.unwrap().client_session_id, 501);

    let n = timeout(Duration::from_secs(1), peer.recv(&mut wire)).await??;
    let (len, addr, ctrl) = decrypt_server_payload(
        &context, CipherKind::AEAD2022_BLAKE3_AES_128_GCM, &[0; 16], &mut wire[..n],
    )?;
    assert_eq!(&wire[..len], b"reply-502");
    assert_eq!(addr, Address::SocketAddress("1.1.1.1:53".parse()?));
    assert_eq!(ctrl.unwrap().client_session_id, 502);
    Ok(())
}

#[tokio::test]
async fn batch_send_spill_retains_packet_ids_across_drain() -> anyhow::Result<()> {
    use shadowsocks::relay::udprelay::crypto_io::decrypt_server_payload;

    let (mut inbound, address) = fixture(true, "127.0.0.1:0").await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let context = SsContext::default();

    peer.send_to(&packet(701, 0), address).await?;
    let mut incoming = Vec::new();
    timeout(Duration::from_secs(1), poll_fn(|cx| inbound.poll_recv_batch(cx, &mut incoming))).await?;
    let logical = incoming[0].src_addr.clone();
    let SocksAddr::Ip(logical_addr) = logical else { unreachable!() };
    let session = inbound.sessions.address_sessions[&logical_addr];

    // Pre-encode one packet into `pending_queue` and verify draining sends it
    // without allocating another packet_id.
    let mut scratch = BytesMut::new();
    let client = inbound.sessions.client_controls.get_mut(&session).unwrap();
    let generation = client.generation;
    let client = client.aead.as_mut().unwrap();
    let (_, codec) = inbound.socket.split_mut();
    codec.encode_next_packet_into_at(
        AddressRef::SocketAddress("1.1.1.1:53".parse()?),
        &mut client.ctrl,
        b"spilled-one",
        &mut scratch,
        current_unix_timestamp(),
    )?;
    assert_eq!(client.ctrl.packet_id, 1);
    let pending = PendingResponse { session, generation };
    inbound
        .pending_queue
        .packets
        .push_back(PendingPacket { data: scratch.freeze(), meta: pending });

    let mut batch = PacketBatch::default();
    batch.push(UdpPacket {
        src_addr: SocksAddr::Ip("1.1.1.1:53".parse()?),
        dst_addr: logical.clone(),
        data: Bytes::from_static(b"ignored-while-draining"),
        ..Default::default()
    }).unwrap();
    let result = poll_fn(|cx| inbound.poll_send_batch(cx, &mut batch)).await;
    assert_eq!(result.sent, 1);
    assert!(result.error.is_none());
    assert_eq!(response_packet_id(&inbound, session), 1);
    assert!(inbound.pending_queue.packets.is_empty());

    let mut wire = [0u8; 1024];
    let n = timeout(Duration::from_secs(1), peer.recv(&mut wire)).await??;
    let (len, _, ctrl) = decrypt_server_payload(
        &context, CipherKind::AEAD2022_BLAKE3_AES_128_GCM, &[0; 16], &mut wire[..n],
    )?;
    assert_eq!(&wire[..len], b"spilled-one");
    assert_eq!(ctrl.unwrap().packet_id, 0);
    Ok(())
}

#[tokio::test]
async fn expired_spilled_prefix_reports_dropped_immediately_without_desync() -> anyhow::Result<()> {
    use shadowsocks::relay::udprelay::crypto_io::decrypt_server_payload;

    let (mut inbound, address) = fixture(true, "127.0.0.1:0").await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let context = SsContext::default();

    peer.send_to(&packet(801, 0), address).await?;
    let mut incoming = Vec::new();
    timeout(Duration::from_secs(1), poll_fn(|cx| inbound.poll_recv_batch(cx, &mut incoming))).await?;
    let logical = incoming[0].src_addr.clone();
    let SocksAddr::Ip(logical_addr) = logical else { unreachable!() };
    let session = inbound.sessions.address_sessions[&logical_addr];

    let mut buf_b = BytesMut::new();
    let mut buf_c = BytesMut::new();
    let client = inbound.sessions.client_controls.get_mut(&session).unwrap();
    let generation = client.generation;
    let client = client.aead.as_mut().unwrap();
    let (_, codec) = inbound.socket.split_mut();
    let now_secs = codec.current_timestamp();
    codec.encode_next_packet_into_at(
        AddressRef::SocketAddress("1.1.1.1:53".parse()?),
        &mut client.ctrl,
        b"live-b",
        &mut buf_b,
        now_secs,
    )?;
    codec.encode_next_packet_into_at(
        AddressRef::SocketAddress("1.1.1.1:53".parse()?),
        &mut client.ctrl,
        b"live-c",
        &mut buf_c,
        now_secs,
    )?;
    assert_eq!(client.ctrl.packet_id, 2);

    // Queue layout: packets = [expired_A, live_B], deferred = Some(live_C).
    inbound.pending_queue.packets.push_back(PendingPacket {
        data: Bytes::from_static(b"expired-a"),
        meta: PendingResponse {
            session: ClientSessionKey::Legacy("127.0.0.1:9999".parse()?),
            generation: 1,
        },
    });
    inbound.pending_queue.packets.push_back(PendingPacket {
        data: buf_b.freeze(),
        meta: PendingResponse { session, generation },
    });
    inbound.pending_queue.deferred = Some(PendingPacket {
        data: buf_c.freeze(),
        meta: PendingResponse { session, generation },
    });

    let mut outer = PacketBatch::default();
    for label in [b"a".as_slice(), b"b", b"c"] {
        outer.push(UdpPacket {
            src_addr: SocksAddr::Ip("1.1.1.1:53".parse()?),
            dst_addr: logical.clone(),
            data: Bytes::from_static(label),
            ..Default::default()
        }).unwrap();
    }

    // First poll must report only the dropped expired prefix so outer stays aligned.
    let first = poll_fn(|cx| inbound.poll_send_batch(cx, &mut outer)).await;
    assert_eq!(first.sent, 1);
    assert!(first.error.is_none());
    assert_eq!(inbound.pending_queue.packets.len(), 1);
    assert!(inbound.pending_queue.deferred.is_some());
    outer.complete();

    while !outer.is_empty() {
        let res = poll_fn(|cx| inbound.poll_send_batch(cx, &mut outer)).await;
        assert!(res.error.is_none());
        assert!(res.sent > 0);
        for _ in 0..res.sent {
            outer.complete();
        }
    }
    assert_eq!(response_packet_id(&inbound, session), 2);

    let mut wire = [0u8; 1024];
    for (expected, expected_id) in [(b"live-b".as_slice(), 0), (b"live-c".as_slice(), 1)] {
        let n = timeout(Duration::from_secs(1), peer.recv(&mut wire)).await??;
        let (len, _, ctrl) = decrypt_server_payload(
            &context, CipherKind::AEAD2022_BLAKE3_AES_128_GCM, &[0; 16], &mut wire[..n],
        )?;
        assert_eq!(&wire[..len], expected);
        assert_eq!(ctrl.unwrap().packet_id, expected_id);
    }
    Ok(())
}

#[tokio::test]
async fn residual_preparation_error_is_returned_after_queue_empties() -> anyhow::Result<()> {
    let (mut inbound, address) = fixture(true, "127.0.0.1:0").await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    peer.send_to(&packet(901, 0), address).await?;
    let mut incoming = Vec::new();
    timeout(Duration::from_secs(1), poll_fn(|cx| inbound.poll_recv_batch(cx, &mut incoming))).await?;
    let logical = incoming[0].src_addr.clone();
    let SocksAddr::Ip(logical_addr) = logical else { unreachable!() };
    let session = inbound.sessions.address_sessions[&logical_addr];
    let packet_id_before = response_packet_id(&inbound, session);

    // Simulate queue drained after a send failure while a trailing encode error remains.
    inbound.pending_queue.preparation_error = Some(io::Error::other("deferred encode error"));

    let mut batch = PacketBatch::default();
    batch.push(UdpPacket {
        src_addr: SocksAddr::Ip("1.1.1.1:53".parse()?),
        dst_addr: logical,
        data: Bytes::from_static(b"must-not-reencode"),
        ..Default::default()
    }).unwrap();

    let result = poll_fn(|cx| inbound.poll_send_batch(cx, &mut batch)).await;
    assert_eq!(result.sent, 0);
    let err = result.error.expect("residual preparation error must be reported");
    assert_eq!(err.to_string(), "deferred encode error");
    assert_eq!(response_packet_id(&inbound, session), packet_id_before);
    assert!(!inbound.pending_queue.has_pending());
    Ok(())
}

#[tokio::test]
async fn single_recv_drops_oversized_mtu_and_yields_after_empty_budget() -> io::Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use futures::task::{ArcWake, waker_ref};
    use crate::proxy::shadowsocks::batch::{
        MAX_CONSECUTIVE_RECV_ERRORS, MAX_EMPTY_RECV_BATCHES_PER_POLL,
    };

    struct WakeCounter(AtomicUsize);
    impl ArcWake for WakeCounter {
        fn wake_by_ref(arc_self: &Arc<Self>) {
            arc_self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let (mut inbound, address) = fixture(true, "127.0.0.1:0").await?;
    let valid = packet(950, 0);
    // Allow the valid packet through while rejecting larger datagrams via MTU.
    inbound.socket.split_mut().0.set_mtu(Some(valid.len()));

    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let oversized = vec![0xAB; valid.len() + 16];
    // Send more oversized datagrams than MAX_CONSECUTIVE_RECV_ERRORS so any
    // regression counting MTU drops as socket errors would terminate the stream.
    for _ in 0..(MAX_CONSECUTIVE_RECV_ERRORS + 2) {
        peer.send_to(&oversized, address).await?;
    }
    peer.send_to(&valid, address).await?;

    // Wait briefly so the kernel has queued packets, then poll once manually to
    // verify single-packet receive yields after MAX_EMPTY_RECV_BATCHES_PER_POLL.
    sleep(Duration::from_millis(10)).await;
    let wakes = Arc::new(WakeCounter(AtomicUsize::new(0)));
    let waker = waker_ref(&wakes);
    let mut cx = Context::from_waker(&waker);
    let first = inbound.poll_next_unpin(&mut cx);
    assert!(first.is_pending());
    assert!(wakes.0.load(Ordering::Relaxed) >= 1);
    let _ = MAX_EMPTY_RECV_BATCHES_PER_POLL;

    let got = timeout(Duration::from_secs(1), inbound.next())
        .await
        .expect("stream should stay alive after oversized MTU packets")
        .expect("stream must not terminate on oversized MTU packets");
    assert_eq!(got.data.as_ref(), b"request");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn legacy_reuse_rejects_stale_responses_without_replay_state() {
    let mut sessions = SessionTable::default();
    let src = "127.0.0.1:12345".parse().unwrap();
    let client = sessions.accept_packet(src, None, Instant::now()).unwrap();
    assert!(client.aead.is_none());
    let pending = PendingResponse {
        session: ClientSessionKey::Legacy(src),
        generation: client.generation,
    };
    assert_eq!(sessions.live_addr(&pending), Some(src));
    advance(CLIENT_CONTROL_TTL + Duration::from_secs(1)).await;
    sessions.poll_expirations(&mut Context::from_waker(futures::task::noop_waker_ref()));
    assert!(sessions.client_controls.is_empty());
    sessions.accept_packet(src, None, Instant::now()).unwrap();
    assert!(sessions.server_session_ids.is_empty());
    assert_eq!(sessions.live_addr(&pending), None);
}
