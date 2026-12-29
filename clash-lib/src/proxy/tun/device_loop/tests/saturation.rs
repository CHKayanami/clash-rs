use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use clash_netstack::UdpPacket as StackUdpPacket;
use super::*;

struct LimitedDirectIo {
    input: VecDeque<BytesMut>,
    pending: VecDeque<OutboundFrame>,
    written: Vec<Bytes>,
    direct_tcp_sent: usize,
    budget: AtomicUsize,
}

impl LimitedDirectIo {
    fn new(budget: usize) -> Self {
        Self {
            input: VecDeque::new(),
            pending: VecDeque::new(),
            written: Vec::new(),
            direct_tcp_sent: 0,
            budget: AtomicUsize::new(budget),
        }
    }
}

impl PacketIo for LimitedDirectIo {
    fn try_send_tcp(&mut self, header: &[u8], payload: &[u8], tail: &[u8], _: Option<u16>) -> io::Result<bool> {
        if self.budget.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)).is_err() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let mut frame = Vec::with_capacity(header.len() + payload.len() + tail.len());
        frame.extend_from_slice(header);
        frame.extend_from_slice(payload);
        frame.extend_from_slice(tail);
        self.written.push(Bytes::from(frame));
        self.direct_tcp_sent += 1;
        Ok(true)
    }

    fn poll_receive(&mut self, _: &mut Context<'_>, packets: &mut VecDeque<Packet>) -> Poll<io::Result<usize>> {
        if self.input.is_empty() { return Poll::Pending; }
        let mut count = 0;
        while count < DEVICE_BATCH && let Some(packet) = self.input.pop_front() {
            packets.push_back(Packet::from(packet));
            count += 1;
        }
        Poll::Ready(Ok(count))
    }

    fn write_pending(&self) -> bool { !self.pending.is_empty() }

    fn poll_send(&mut self, _: &mut Context<'_>, packets: &mut Vec<OutboundFrame>) -> Poll<io::Result<()>> {
        if self.pending.is_empty() { self.pending.extend(packets.drain(..)); }
        while !self.pending.is_empty() {
            if self.budget.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)).is_err() {
                return Poll::Pending;
            }
            self.written.push(self.pending.pop_front().unwrap().into_bytes());
        }
        Poll::Ready(Ok(()))
    }
}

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

#[tokio::test]
async fn mixed_udp_output_caps_direct_tcp_control_replies_under_write_pressure() {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let source: SocketAddr = "198.51.100.2:9000".parse().unwrap();
    let target: SocketAddr = "192.0.2.2:53000".parse().unwrap();

    // 1. Proxied UDP output pending in UdpDevice alongside 16 incoming TCP SYNs.
    let (mut tcp, _listener) = TcpDriver::new(1500, DEVICE_BATCH).unwrap();
    tcp.enable_plain_tcp_output();
    let (udp, socket) = UdpDevice::new(1500).unwrap();
    let (_read, write) = socket.split();
    let udp_replies: Vec<_> = (0..4).map(|i| StackUdpPacket::from((Bytes::from(vec![i]), source, target))).collect();
    assert_eq!(write.send_batch(&udp_replies).sent, 4);
    let (path, engine) = DirectPath::integrated(None);
    let mut io = LimitedDirectIo::new(4);
    io.input.extend((10000..10016).map(syn));
    let mut driver = DeviceLoop::new(io, Protocols { tcp: Some(tcp), udp },
        UdpIngress::new(path, None), engine, None, |_| false);
    assert!(!matches!(driver.poll(&mut cx), Poll::Ready(Err(_))));
    assert_eq!(driver.io.direct_tcp_sent, MIXED_TCP_DIRECT_LIMIT);
    assert_eq!(driver.io.written.len(), 4);
    let udp_in_first_four = driver.io.written.iter()
        .filter(|pkt| Ipv4Packet::new_checked(&pkt[..]).is_ok_and(|ip| ip.next_header() == IpProtocol::Udp))
        .count();
    let tcp_in_first_four = driver.io.written.iter()
        .filter(|pkt| Ipv4Packet::new_checked(&pkt[..]).is_ok_and(|ip| ip.next_header() == IpProtocol::Tcp))
        .count();
    assert!(udp_in_first_four > 0 && tcp_in_first_four > 0,
        "partial write budget must share space with UDP replies instead of filling with direct TCP replies");
    driver.io.budget.store(64, Ordering::Release);
    for _ in 0..8 { assert!(!matches!(driver.poll(&mut cx), Poll::Ready(Err(_)))); }
    let total_udp = driver.io.written.iter()
        .filter(|pkt| Ipv4Packet::new_checked(&pkt[..]).is_ok_and(|ip| ip.next_header() == IpProtocol::Udp))
        .count();
    let total_tcp = driver.io.written.iter()
        .filter(|pkt| Ipv4Packet::new_checked(&pkt[..]).is_ok_and(|ip| ip.next_header() == IpProtocol::Tcp))
        .count();
    assert_eq!((total_udp, total_tcp), (4, 16));

    // 2. Queued DIRECT UDP output also caps TCP direct emission.
    let (mut tcp, _listener) = TcpDriver::new(1500, DEVICE_BATCH).unwrap();
    tcp.enable_plain_tcp_output();
    let (udp, _socket) = UdpDevice::new(1500).unwrap();
    let (path, engine) = DirectPath::integrated(None);
    let mut io = LimitedDirectIo::new(4);
    io.input.extend((10100..10108).map(syn));
    let mut driver = DeviceLoop::new(io, Protocols { tcp: Some(tcp), udp },
        UdpIngress::new(path, None), engine, None, |_| false);
    driver.udp_output.extend((0..4).map(|i| {
        StackUdpPacket::from((Bytes::from(vec![i]), source, target)).into_parts(None, false).unwrap()
    }));
    assert!(!matches!(driver.poll(&mut cx), Poll::Ready(Err(_))));
    assert_eq!(driver.io.direct_tcp_sent, MIXED_TCP_DIRECT_LIMIT);
    assert_eq!(driver.io.written.len(), 4);
    assert!(driver.io.written.iter().any(|pkt| {
        Ipv4Packet::new_checked(&pkt[..]).is_ok_and(|ip| ip.next_header() == IpProtocol::Udp)
    }));

    // 3. Uncontested TCP traffic can still emit a burst via direct output.
    let (mut tcp, _listener) = TcpDriver::new(1500, DEVICE_BATCH).unwrap();
    tcp.enable_plain_tcp_output();
    let (udp, _socket) = UdpDevice::new(1500).unwrap();
    let (path, engine) = DirectPath::integrated(None);
    let mut io = LimitedDirectIo::new(16);
    io.input.extend((10200..10208).map(syn));
    let mut driver = DeviceLoop::new(io, Protocols { tcp: Some(tcp), udp },
        UdpIngress::new(path, None), engine, None, |_| false);
    assert!(!matches!(driver.poll(&mut cx), Poll::Ready(Err(_))));
    assert_eq!(driver.io.direct_tcp_sent, 8);
}

#[tokio::test]
async fn single_write_slot_follows_output_rotation() {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let source: SocketAddr = "198.51.100.2:9000".parse().unwrap();
    let target: SocketAddr = "192.0.2.2:53000".parse().unwrap();

    for (cursor, udp_source, expected) in [
        (2, 2, [IpProtocol::Udp, IpProtocol::Tcp]),
        (3, 3, [IpProtocol::Udp, IpProtocol::Tcp]),
        (3, 2, [IpProtocol::Tcp, IpProtocol::Udp]),
    ] {
        let (mut tcp, _listener) = TcpDriver::new(1500, DEVICE_BATCH).unwrap();
        tcp.enable_plain_tcp_output();
        let (udp, socket) = UdpDevice::new(1500).unwrap();
        let (_read, write) = socket.split();
        let (path, engine) = DirectPath::integrated(None);
        let mut io = LimitedDirectIo::new(1);
        io.input.push_back(syn(10000));
        let mut driver = DeviceLoop::new(io, Protocols { tcp: Some(tcp), udp },
            UdpIngress::new(path, None), engine, None, |_| false);
        driver.source = cursor;

        let reply = StackUdpPacket::from((Bytes::from_static(b"reply"), source, target));
        if udp_source == 2 {
            driver.udp_output.push_back(reply.into_parts(None, false).unwrap());
        } else {
            assert_eq!(write.send_batch(&[reply]).sent, 1);
        }

        assert!(!matches!(driver.poll(&mut cx), Poll::Ready(Err(_))));
        assert_eq!(driver.io.written.len(), 1);
        assert_eq!(driver.io.direct_tcp_sent, usize::from(expected[0] == IpProtocol::Tcp));

        driver.io.budget.store(1, Ordering::Release);
        assert!(!matches!(driver.poll(&mut cx), Poll::Ready(Err(_))));
        assert_eq!(driver.io.written.len(), 2);
        for (packet, protocol) in driver.io.written.iter().zip(expected) {
            assert_eq!(Ipv4Packet::new_checked(&packet[..]).unwrap().next_header(), protocol);
        }
    }
}

#[tokio::test]
async fn exact_udp_segment_budget_polls_device_again_without_an_external_wake() {
    for batches in 1..=4 {
        let (udp, socket) = UdpDevice::new(1500).unwrap();
        let (mut upload, _send) = socket.split();
        let (path, engine) = DirectPath::integrated(None);
        let io = MockIo { input: VecDeque::new(), pending: Vec::new(), written: Arc::default(),
            blocked: Arc::new(AtomicBool::new(false)), wake: Arc::new(AtomicWaker::new()) };
        let mut driver = DeviceLoop::new(io, Protocols { tcp: None, udp },
            UdpIngress::new(path, None), engine, None, |_| false);
        let source = "192.0.2.2:53000".parse().unwrap();
        let target = "198.51.100.2:9000".parse().unwrap();
        let packet = |data| StackUdpPacket::from((data, source, target));
        driver.input.push_back(packet(Bytes::from(vec![1; batches * DEVICE_BATCH]))
            .encode_segments(1).unwrap());
        let next = packet(Bytes::from_static(b"next")).encode().unwrap();
        driver.io.input.push_back(BytesMut::from(next.data()));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        for _ in 0..batches {
            assert!(matches!(driver.poll(&mut cx), Poll::Ready(Ok(()))));
            let mut batch = Vec::new();
            assert_eq!(upload.poll_recv_many(&mut cx, &mut batch, DEVICE_BATCH),
                Poll::Ready(DEVICE_BATCH));
            assert!(batch.iter().all(|packet| packet.data() == [1]));
        }
        assert!(matches!(driver.poll(&mut cx), Poll::Ready(Ok(()))));
        assert_eq!(upload.recv().now_or_never().flatten().unwrap().data(), b"next");
    }
}
