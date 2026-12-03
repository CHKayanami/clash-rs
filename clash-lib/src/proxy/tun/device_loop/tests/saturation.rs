use clash_netstack::UdpPacket as StackUdpPacket;
use super::*;

#[tokio::test]
async fn saturated_tcp_queues_do_not_stop_udp_uploads() {
    let (tcp, _listener) = TcpDriver::new(1500, 1).unwrap();
    let (udp, socket) = UdpDevice::new(1500).unwrap();
    let (mut upload, _send) = socket.split();
    let (_replies, receive) = packet_queue::channel();
    let (path, engine) = DirectPath::integrated(None);
    let packets = UdpIngress::new(path, None);
    let datagram = StackUdpPacket::from((Bytes::from_static(b"upload after congestion"),
        "192.0.2.2:53000".parse().unwrap(), "198.51.100.2:9000".parse().unwrap()))
        .encode().unwrap();
    let mut input: VecDeque<_> = (10000..10128).map(syn).collect();
    input.push_back(BytesMut::from(datagram.data()));
    let written = Arc::new(Mutex::new(Vec::new()));
    let io = MockIo { input, pending: Vec::new(), written: written.clone(),
        blocked: Arc::new(AtomicBool::new(true)), wake: Arc::new(AtomicWaker::new()) };
    let mut driver = DeviceLoop::new(io,
        Protocols { tcp: Some(tcp), udp }, packets, engine, Some(receive), |_| false);
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    for _ in 0..256 { assert!(!matches!(driver.poll(&mut cx), Poll::Ready(Err(_)))); }
    assert!(driver.io.input.is_empty(), "TCP saturation must not gate device reads");
    assert!(written.lock().unwrap().is_empty(), "the writer must remain blocked");
    let datagram = upload.recv().now_or_never().flatten().expect("UDP upload was starved by TCP");
    assert_eq!(datagram.data.data(), b"upload after congestion");
}

#[tokio::test]
async fn ordinary_udp_batch_preserves_order_across_gro_budget_boundary() {
    let (udp, socket) = UdpDevice::new(1500).unwrap();
    let (mut upload, _send) = socket.split();
    let (_replies, receive) = packet_queue::channel();
    let (path, engine) = DirectPath::integrated(None);
    let dispatcher = UdpIngress::new(path, None);
    let io = MockIo { input: VecDeque::new(), pending: Vec::new(), written: Arc::default(),
        blocked: Arc::new(AtomicBool::new(false)), wake: Arc::new(AtomicWaker::new()) };
    let mut driver = DeviceLoop::new(io, Protocols { tcp: None, udp }, dispatcher, engine, Some(receive), |_| false);
    let source = "192.0.2.2:53000".parse().unwrap();
    let destination = "198.51.100.2:9000".parse().unwrap();
    let packet = |payload| StackUdpPacket::from((Bytes::from(payload), source, destination));
    let tail = (DEVICE_BATCH + 2) as u8;
    driver.input.extend([
        packet(vec![0]).encode().unwrap(),
        packet((1..tail).collect::<Vec<_>>()).encode_segments(1).unwrap(),
        packet(vec![tail]).encode().unwrap(),
    ]);

    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    for expected in [0..DEVICE_BATCH as u8, DEVICE_BATCH as u8..tail + 1] {
        assert!(!matches!(driver.poll(&mut cx), Poll::Ready(Err(_))));
        for value in expected {
            let datagram = upload.recv().now_or_never().flatten().expect("ready UDP upload");
            assert_eq!(datagram.data(), &[value]);
        }
        assert!(upload.recv().now_or_never().is_none());
    }
}

#[tokio::test]
async fn buffered_tcp_bursts_remain_bounded_without_polling() {
    let (mut tcp, _listener) = TcpDriver::new(1500, 1).unwrap();
    for port in 10000..10200 { tcp.receive(syn(port).into()).unwrap(); }
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(!matches!(tcp.poll(&mut cx), Poll::Ready(Err(_))));
    let mut replies = 0;
    for _ in 0..256 {
        if tcp.take_output().is_some() { replies += 1; }
        assert!(!matches!(tcp.poll(&mut cx), Poll::Ready(Err(_))));
    }
    // Only the bounded first ingress batch was admitted, not all 200 SYNs.
    assert_eq!(replies, DEVICE_BATCH);
}
