use tokio::{task::{consume_budget, coop::has_budget_remaining}, time::{Duration, timeout}};
use super::*;
use crate::proxy::tun::device_io::frame::Frame;

#[tokio::test]
async fn external_batch_preserves_fifo_with_limited_cooperative_budget() {
    tokio::spawn(async {
        let (udp, _socket) = UdpDevice::new(1500).unwrap();
        let (replies, receive) = packet_queue::channel();
        let (path, engine) = DirectPath::integrated(None);
        let packets = UdpIngress::new(path, None);
        let io = MockIo { input: VecDeque::new(), pending: Vec::new(), written: Arc::default(),
            blocked: Arc::new(AtomicBool::new(true)), wake: Arc::new(AtomicWaker::new()) };
        let mut driver = DeviceLoop::new(io, Protocols { tcp: None, udp }, packets, engine, Some(receive), |_| false);
        for i in 0..DEVICE_BATCH { replies.send(BytesMut::from(&[i as u8][..])).await.unwrap(); }
        tokio::task::yield_now().await;
        // Leave less budget than one packet-at-a-time batch needs. A bulk
        // receive should still collect the complete available batch in FIFO.
        for _ in 0..100 { consume_budget().await; }
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        driver.fill_output(&mut cx);
        assert_eq!(driver.output.len(), DEVICE_BATCH);
        for (i, packet) in driver.output.iter().enumerate() { assert_eq!(packet.slices().0, &[i as u8]); }
        assert!(has_budget_remaining());
    }).await.unwrap();
}

#[tokio::test]
async fn prefetched_and_writing_replies_keep_the_same_byte_budget() {
    let (udp, _socket) = UdpDevice::new(1500).unwrap();
    let (replies, receive) = packet_queue::channel();
    let (path, engine) = DirectPath::integrated(None);
    let packets = UdpIngress::new(path, None);
    let blocked = Arc::new(AtomicBool::new(true));
    let io = MockIo { input: VecDeque::new(), pending: Vec::new(), written: Arc::default(),
        blocked: blocked.clone(), wake: Arc::new(AtomicWaker::new()) };
    let mut driver = DeviceLoop::new(io, Protocols { tcp: None, udp }, packets, engine, Some(receive), |_| false);
    let address = "192.0.2.1:1".parse().unwrap();
    driver.udp_output.extend((0..DEVICE_BATCH / 2).map(|_| {
        UdpPacket::from((&b"udp"[..], address, address)).into_parts(None, false).unwrap()
    }));
    for _ in 0..DEVICE_BATCH { replies.send(BytesMut::from(&vec![0; 128 * 1024][..])).await.unwrap(); }
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(driver.poll(&mut cx).is_pending());
    assert_eq!(driver.external.len(), DEVICE_BATCH / 2);
    assert_eq!(driver.credits.len(), DEVICE_BATCH / 2);
    assert!(timeout(Duration::from_millis(5), replies.send(BytesMut::from(&b"next"[..]))).await.is_err());
    blocked.store(false, Ordering::Release);
    assert!(!matches!(driver.poll(&mut cx), Poll::Ready(Err(_))));
    assert!(driver.external.is_empty());
    timeout(Duration::from_secs(1), replies.send(BytesMut::from(&vec![0; 4 * 1024 * 1024][..])))
        .await.unwrap().unwrap();
}
