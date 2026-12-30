use super::*;
use futures::{SinkExt, StreamExt, task::{ArcWake, waker}};
use std::{future::{poll_fn, ready as ready_future}, sync::atomic::{AtomicBool, Ordering}};
use tokio::{sync::mpsc, time::{advance, resume}};

fn address(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[derive(Default)]
struct WakeFlag(AtomicBool);

impl ArcWake for WakeFlag {
    fn wake_by_ref(flag: &Arc<Self>) {
        flag.0.store(true, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn rejected_packets_yield_and_wake_with_more_input_queued() {
    let target = "example.org:53".parse().unwrap();
    let mut relay = UdpSession::bind(address("127.0.0.1:0"), &target, false).unwrap();
    let allowed = address("127.0.0.1:1234");
    let denied = address("192.0.2.1:1234");
    for _ in 0..MAX_BATCH_PACKETS {
        relay.socket.queue_received_for_test(UdpPacket {
            src_addr: denied.into(), ..Default::default()
        });
    }
    relay.socket.queue_received_for_test(UdpPacket {
        src_addr: allowed.into(), ..Default::default()
    });
    let flag = Arc::new(WakeFlag::default());
    let waker = waker(flag.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(relay.poll_next_unpin(&mut cx).is_pending());
    assert!(flag.0.load(Ordering::Relaxed));
    let Poll::Ready(Some(packet)) = relay.poll_next_unpin(&mut cx) else {
        panic!("expected the queued allowed packet on the next poll");
    };
    assert_eq!(packet.src_addr, SocksAddr::Ip(allowed));
    assert_eq!(packet.dst_addr, target);
}

#[tokio::test]
async fn dual_stack_batch_filters_only_new_packets_and_wakes_after_empty_batch() {
    let target = "example.org:53".parse().unwrap();
    let mut relay = UdpSession::bind(address("[::]:0"), &target, false).unwrap();
    let port = relay.socket.physical_socket().0.local_addr().unwrap().port();
    let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let v6 = UdpSocket::bind("[::1]:0").await.unwrap();
    let dst4 = SocketAddr::new(v4.local_addr().unwrap().ip(), port);
    let dst6 = SocketAddr::new(v6.local_addr().unwrap().ip(), port);
    let allowed = relay.allowed_sources.clone().unwrap();
    assert!(allowed.load().contains(&dst4.ip()) && allowed.load().contains(&dst6.ip()));
    allowed.store(Arc::new(HashSet::from([dst4.ip()])));
    let mut packets = vec![UdpPacket::default()];
    v6.send_to(b"denied", dst6).await.unwrap();
    timeout(Duration::from_secs(2), relay.socket.physical_socket().0.readable()).await.unwrap().unwrap();
    let flag = Arc::new(WakeFlag::default());
    let waker = waker(flag.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(relay.poll_recv_batch(&mut cx, &mut packets).is_pending());
    assert!(flag.0.load(Ordering::Relaxed));
    assert_eq!(packets.len(), 1);
    v6.send_to(b"denied", dst6).await.unwrap();
    v4.send_to(b"allowed", dst4).await.unwrap();
    timeout(Duration::from_secs(2), poll_fn(|cx| relay.poll_recv_batch(cx, &mut packets)))
        .await.unwrap().unwrap();
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0].dst_addr, UdpPacket::default().dst_addr);
    assert_eq!(packets[1].src_addr, SocksAddr::Ip(v4.local_addr().unwrap()));
    assert_eq!(packets[1].dst_addr, target);
    assert_eq!(packets[1].data, &b"allowed"[..]);
}

#[tokio::test(start_paused = true)]
async fn wildcard_sources_refresh_without_restarting_the_relay() {
    let target = "example.org:53".parse().unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let listener = serve(address("0.0.0.0:0"), &target, false, ListenerReady::default(),
        |relay| {
            let (closer, closed) = oneshot::channel();
            tx.send((relay, closed)).unwrap();
            ready_future(closer)
        });
    let check = async {
        let (relay, _closed) = rx.recv().await.unwrap();
        let sources = relay.allowed_sources.as_ref().unwrap();
        sources.store(Arc::new(HashSet::new()));
        // Trigger the timer with virtual time, then wait for the OS query.
        advance(SOURCE_REFRESH + Duration::from_millis(1)).await;
        resume();
        let loopback = address("127.0.0.1:0").ip();
        timeout(Duration::from_secs(5), async {
            while !sources.load().contains(&loopback) {
                sleep(Duration::from_millis(5)).await;
            }
        }).await.expect("wildcard source refresh did not publish loopback");
        assert!(rx.is_empty());
    };
    tokio::select! {
        result = listener => panic!("listener exited: {result:?}"),
        result = timeout(SOURCE_REFRESH * 2, check) => result.unwrap(),
    }
}

#[tokio::test(start_paused = true)]
async fn stopped_relay_rebinds_same_port_without_ending_listener() {
    let target = "example.org:53".parse().unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let listener = serve(address("127.0.0.1:0"), &target, true, ListenerReady::default(),
        |relay| {
            let (closer, closed) = oneshot::channel();
            tx.send((relay, closed)).unwrap();
            ready_future(closer)
        });
    let check = async {
        let (first, closed) = rx.recv().await.unwrap();
        let addr = first.socket.physical_socket().0.local_addr().unwrap();
        drop(closed);
        // Hold the old socket past the first restart attempt.
        sleep(Duration::from_millis(100)).await;
        drop(first);
        let (next, _) = rx.recv().await.unwrap();
        assert_eq!(next.socket.physical_socket().0.local_addr().unwrap(), addr);
    };
    tokio::select! {
        result = listener => panic!("listener exited: {result:?}"),
        result = timeout(Duration::from_secs(2), check) => result.unwrap(),
    }
}

#[tokio::test]
async fn udp_replies_flush_on_ready_close_and_batch_send() {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = SocksAddr::Ip(client.local_addr().unwrap());
    let mut relay = UdpSession::bind(address("[::]:0"), &dst, true).unwrap();
    assert!(relay.allowed_sources.is_none());
    let reply = |data: &'static [u8]| UdpPacket {
        data: data.into(), dst_addr: dst.clone(), ..Default::default()
    };
    timeout(Duration::from_secs(2), async {
        let mut batch = PacketBatch::default();
        batch.push(reply(b"first")).unwrap();
        batch.push(reply(b"second")).unwrap();
        while !batch.is_empty() {
            let result = poll_fn(|cx| relay.poll_send_batch(cx, &mut batch)).await;
            assert!(result.error.is_none());
            assert!((1..=batch.len()).contains(&result.sent));
            for _ in 0..result.sent {
                batch.complete();
            }
        }
        relay.feed(reply(b"one")).await.unwrap();
        relay.feed(reply(b"two")).await.unwrap();
        relay.close().await.unwrap();
        let mut buf = [0; 16];
        for expected in [b"first".as_slice(), b"second", b"one", b"two"] {
            let len = client.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], expected);
        }
    }).await.unwrap();
}
