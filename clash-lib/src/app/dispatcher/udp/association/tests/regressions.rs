use std::collections::HashSet;
use crate::app::dispatcher::FlowKey;
use super::*;

#[tokio::test]
async fn dropping_flow_closes_it_with_all_registration_capacity_reserved() {
    let fixture = Fixture::new(Duration::from_secs(60));
    let (outbound, _, _servers) = outbound();
    let flow = fixture.connect(&outbound, &session(30001)).await;
    let association = flow.association.clone();
    let state = Arc::downgrade(&flow.state);
    let permits: Vec<_> = (0..CONTROL_QUEUE_CAPACITY)
        .map(|_| association.control.try_reserve().unwrap()).collect();
    assert_eq!(association.control.capacity(), 0);
    assert_eq!(association.outgoing.capacity(), DATA_QUEUE_CAPACITY);
    drop(flow);
    timeout(Duration::from_secs(2), async {
        while state.upgrade().is_some() { tokio::task::yield_now().await; }
    }).await.expect("closing must not require space in the registration queue");
    assert!(fixture.manager.active_connections_snapshot().is_empty());
    assert!(!association.outgoing.is_closed());
    drop(permits);
}

#[tokio::test]
async fn admission_failure_preserves_original_domain_address_and_packet() {
    let mut flow = inert_flow();
    let original = SocksAddr::Domain("example.test".into(), 53);
    let state = Arc::get_mut(&mut flow.state).unwrap();
    state.target = "192.0.2.1:53".parse::<SocketAddr>().unwrap().into();
    state.original = original.clone();
    let (outgoing, mut packets) = mpsc::channel(1);
    let (control, _commands) = mpsc::channel(1);
    flow.association = Arc::new(Association { #[cfg(feature = "tun")] direct: None, id: 0, outgoing, control,
        chain: vec![], task: tokio::spawn(std::future::pending()).into() });
    let packet = UdpPacket::new(Bytes::from_static(b"first"), flow.state.source.into(), original.clone());
    flow.try_send(packet).unwrap();
    let mut packet = UdpPacket::new(Bytes::from_static(b"retry"), flow.state.source.into(), original.clone());
    packet.inbound_user = Some("test-user".into());
    let Err(mpsc::error::TrySendError::Full(packet)) = flow.try_send(packet)
        else { panic!("expected full queue"); };
    assert_eq!(packet.dst_addr, original);
    assert_eq!(packet.src_addr, flow.state.source.into());
    assert_eq!(packet.data.as_ref(), b"retry");
    assert_eq!(packet.inbound_user.as_deref(), Some("test-user"));
    packets.close();
    let Err(mpsc::error::TrySendError::Closed(packet)) = flow.try_send(packet)
        else { panic!("expected closed queue"); };
    assert_eq!(packet.dst_addr, original);
}

#[tokio::test]
async fn old_worker_cannot_remove_slot_while_replacement_dial_is_pending() {
    use tokio::net::TcpListener;
    use crate::proxy::socks::outbound::{Handler, HandlerOptions};
    let fixture = Fixture::new(Duration::from_secs(60));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let outbound: ProtocolOutbound = Arc::new(Handler::new(HandlerOptions {
        name: "test-socks".to_owned(), server: "127.0.0.1".to_owned(),
        port: listener.local_addr().unwrap().port(), ..Default::default()
    }, None)).into();
    let sess = session(30001);
    let slot = fixture.pool.slot(&AssociationKey { outbound: outbound.identity(),
        source: sess.source, inbound: sess.typ, user: None, interface: None,
        #[cfg(feature = "tun")]
        network_generation: 0,
        mark: sess.so_mark, direct_ipv6: None, isolated: None }, &outbound);
    slot.generation.store(77, Ordering::Relaxed);
    let (outgoing, packets) = mpsc::channel(1);
    drop(packets);
    let (control, _commands) = mpsc::channel(1);
    *slot.association.lock().await = Some(Arc::new(Association { #[cfg(feature = "tun")] direct: None, id: 77,
        outgoing, control, chain: vec![], task: tokio::spawn(std::future::pending()).into() }));
    let old_worker = WorkerGuard(Arc::downgrade(&slot), 77);
    let pool = fixture.pool.clone();
    let task = tokio::spawn(async move {
        pool.connect(&outbound, &sess, resolver(), Arc::new(TrackerInfo::new(sess.clone(), None))).await
    });
    let (mut stream, _) = timeout(Duration::from_secs(2), listener.accept()).await.unwrap().unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), 5);
    drop(old_worker);
    assert!(fixture.pool.shard(&slot.key).lock().get(&slot.key)
        .is_some_and(|current| Arc::ptr_eq(current, &slot)));
    task.abort();
    assert!(matches!(task.await, Err(err) if err.is_cancelled()));
    assert_eq!(slot_count(&fixture.pool), 0);
    assert_eq!(fixture.pool.config.capacity.available_permits(), 64);
}

#[tokio::test]
async fn waiter_retries_a_slot_removed_before_it_acquires_the_dial_lock() {
    let fixture = Fixture::new(Duration::from_secs(60));
    let (outbound, count, _servers) = outbound();
    let sess = session(30001);
    let slot = fixture.pool.slot(&AssociationKey { outbound: outbound.identity(),
        source: sess.source, inbound: sess.typ, user: None, interface: None,
        #[cfg(feature = "tun")]
        network_generation: 0,
        mark: sess.so_mark, direct_ipv6: None, isolated: None }, &outbound);
    let locked = slot.association.lock().await;
    let pool = fixture.pool.clone();
    let leaf = outbound.clone();
    let task = tokio::spawn(async move {
        pool.connect(&leaf, &sess, resolver(), Arc::new(TrackerInfo::new(sess.clone(), None))).await
    });
    tokio::task::yield_now().await;
    drop(WorkerGuard(Arc::downgrade(&slot), 0));
    assert_eq!(slot_count(&fixture.pool), 0);
    drop(locked);
    let first = timeout(Duration::from_secs(2), task).await.unwrap().unwrap().unwrap();
    let second = fixture.connect(&outbound, &session(30002)).await;
    assert!(Arc::ptr_eq(&first.association, &second.association));
    assert_eq!(slot_count(&fixture.pool), 1);
    assert_eq!(count.load(Ordering::Relaxed), 1);
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn full_tun_reply_queue_preserves_upload_and_close_progress() {
    use crate::proxy::direct::Handler;
    use tokio::net::UdpSocket;

    let fixture = Fixture::new(Duration::from_secs(60));
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let outbound: ProtocolOutbound = Arc::new(Handler::new("DIRECT")).into();
    let mut sess = session(server.local_addr().unwrap().port());
    sess.typ = Type::Tun;
    let flow = fixture.connect(&outbound, &sess).await;
    send(&flow, b"initial");
    let mut buffer = [0; 128];
    let (_, peer) = timeout(Duration::from_secs(2), server.recv_from(&mut buffer)).await.unwrap().unwrap();
    for _ in 0..64 { server.send_to(b"reply", peer).await.unwrap(); }
    timeout(Duration::from_secs(2), async {
        while fixture.replies.available_credits() != 0 { tokio::task::yield_now().await; }
    }).await.unwrap();
    send(&flow, b"upload-while-replies-blocked");
    let (count, _) = timeout(Duration::from_secs(2), server.recv_from(&mut buffer)).await.unwrap().unwrap();
    assert_eq!(&buffer[..count], b"upload-while-replies-blocked");
    let association = flow.association.clone();
    let state = Arc::downgrade(&flow.state);
    drop(flow);
    timeout(Duration::from_secs(2), async {
        while state.upgrade().is_some() { tokio::task::yield_now().await; }
    }).await.unwrap();
    // Fullcone keeps the physical mapping alive after its last logical flow.
    assert!(!association.task.is_finished());
    fixture.manager.close_all();
    timeout(Duration::from_secs(2), async {
        while !association.task.is_finished() { tokio::task::yield_now().await; }
    }).await.unwrap();
}

#[tokio::test]
async fn failed_or_retried_registration_does_not_record_spurious_closed_flows() {
    let fixture = Fixture::new(Duration::from_secs(60));
    let (outbound, _, _servers) = outbound();
    let real = session(30001);
    let first = fixture.connect(&outbound, &real).await;
    let mut conflicting = fake_session(30001);
    conflicting.resolved_ip = Some("127.0.0.1".parse().unwrap());
    let retried = fixture
        .pool
        .connect(
            &outbound,
            &conflicting,
            fake_resolver(),
            Arc::new(TrackerInfo::new(conflicting.clone(), None)),
        )
        .await
        .unwrap();
    drop(first);
    drop(retried);
    timeout(Duration::from_secs(2), async {
        while fixture.manager.traffic_summary().4 != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::task::yield_now().await;
    let closed = fixture.manager.closed_flows_snapshot().await;
    let fake_key = FlowKey {
        dst_host: "fake.example".to_owned(),
        dst_port: 30001,
        is_tcp: false,
    };
    assert_eq!(closed.get(&fake_key).map(|entry| entry.conn_count()), Some(1));

    let flow = inert_flow();
    flow.association.outgoing.try_send(Outgoing {
        id: 0,
        packet: UdpPacket::default(),
    }).ok();
    let (closed_control, rx) = mpsc::channel(1);
    drop(rx);
    let dead = Arc::new(Association {
        #[cfg(feature = "tun")]
        direct: None,
        id: 99,
        outgoing: flow.association.outgoing.clone(),
        control: closed_control,
        chain: vec![],
        task: tokio::spawn(std::future::pending()).into(),
    });
    let mut failed_sess = session(30009);
    failed_sess.destination = SocksAddr::Domain("never-registered.test".into(), 30009);
    let err = fixture
        .pool
        .register(&dead, &failed_sess, Arc::new(TrackerInfo::new(failed_sess.clone(), None)), None, false)
        .await;
    assert!(err.is_err());
    tokio::task::yield_now().await;
    let closed = fixture.manager.closed_flows_snapshot().await;
    assert!(!closed.contains_key(&FlowKey {
        dst_host: "never-registered.test".to_owned(),
        dst_port: 30009,
        is_tcp: false,
    }));
}

#[test]
fn association_pool_shard_distributes_same_source_port_across_clients() {
    let mut shards = HashSet::new();
    for octet in 1..=64u8 {
        let key = AssociationKey {
            outbound: 1,
            source: SocketAddr::from(([192, 168, 1, octet], 5353)),
            inbound: Type::Socks5,
            user: None,
            interface: None,
            #[cfg(feature = "tun")]
            network_generation: 0,
            mark: None,
            direct_ipv6: None,
            isolated: None,
        };
        let mixed = mix_u32(socket_addr_hash(key.source) ^ (key.outbound as u32));
        shards.insert((mixed as usize) % POOL_SHARDS);
    }
    assert_eq!(shards.len(), POOL_SHARDS);
}
