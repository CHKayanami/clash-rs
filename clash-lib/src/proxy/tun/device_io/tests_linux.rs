use super::*;
use std::{io::Write, mem::size_of, net::{SocketAddr, TcpListener, TcpStream},
    os::fd::{AsRawFd, RawFd}, sync::Arc, task::{Context, Poll}, time::Duration};
use futures::{StreamExt, future::poll_fn, task::noop_waker};
use tokio::{io::{Interest, unix::AsyncFd}, net::UdpSocket, time::timeout};
use super::linux::NativeReceive;
use tun_rs::DeviceBuilder;
use socket2::SockRef;
use clash_netstack::{UdpDevice, UdpPacket, parse_udp_packet, split_udp_packet};
use super::super::device_loop::PacketIo;

fn read_descriptor(fd: RawFd, buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: AsyncFd owns this live descriptor. The writable buffer remains
    // exclusively borrowed throughout the synchronous read.
    let length = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
    if length < 0 { Err(io::Error::last_os_error()) } else { Ok(length as usize) }
}
impl<T: AsRawFd + Send + Sync> NativeReceive for AsyncFd<T> {
    fn poll_receive(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        loop {
            let mut ready = match self.poll_read_ready(cx) {
                Poll::Ready(Ok(ready)) => ready,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            if let Ok(result) = ready.try_io(|fd| read_descriptor(fd.get_ref().as_raw_fd(), buffer)) {
                return Poll::Ready(result);
            }
        }
    }
    fn try_receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.try_io(Interest::READABLE, |fd| read_descriptor(fd.as_raw_fd(), buffer))
    }
}

#[tokio::test]
async fn receive_error_after_progress_is_delivered_on_next_read() {
    // A reset stream supplies a deterministic readable prefix followed by an
    // error, without requiring a privileged device or invalidating a live FD.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (stream, _) = listener.accept().unwrap();
    peer.write_all(b"prefix").unwrap();
    SockRef::from(&peer).set_linger(Some(Duration::ZERO)).unwrap();
    drop(peer);
    stream.set_nonblocking(true).unwrap();
    // SAFETY: ownership of this open socket moves into AsyncFd. Its FD is
    // never closed, replaced or exposed as an owner until AsyncFd drops it.
    let device = unsafe { AsyncFd::register(stream) }.unwrap();
    let mut reader = Reader::new_native(65535, false);
    let mut packets = VecDeque::new();
    assert_eq!(poll_fn(|cx| reader.poll_recv_native(cx, &device, &mut packets, false)).await.unwrap(), 1);
    assert_eq!(packets[0].data(), b"prefix");
    packets.clear();
    let error = timeout(Duration::from_secs(2), poll_fn(|cx| reader.poll_recv_native(cx, &device, &mut packets, false)))
        .await.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
}

/// Run with CAP_NET_ADMIN in an isolated network namespace. No default route
/// or host interfaces are changed; dropping the device removes its routes.
async fn kernel_udp_roundtrip(offload: bool, partial_checksum: bool) {
    let device = DeviceBuilder::new().name(if offload { "crs-batch-gso" } else { "crs-batch-plain" })
        .ipv4("198.18.77.1", 24, None).ipv6("fd00:198:18::1", 64)
        .mtu(1500).offload(offload).enable(true).build_async().unwrap();
    if offload { assert!(device.udp_gso(), "test kernel must support TUN UDP GSO"); }
    let (reader, writer) = split(&device, 1500, true).unwrap();
    let mut device_io = DeviceIo::new(Arc::new(device), reader, writer);
    for (bind, target) in [
        ("198.18.77.1:0", "198.18.77.2:5555"),
        ("[fd00:198:18::1]:0", "[fd00:198:18::2]:5555"),
    ] {
        let client = timeout(Duration::from_secs(5), async {
            loop {
                match UdpSocket::bind(bind).await {
                    Ok(socket) => break socket,
                    Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => panic!("bind test client: {error}"),
                }
            }
        }).await.unwrap();
        let target: SocketAddr = target.parse().unwrap();
        // Recover the same eight datagrams from either normal frames or a
        // kernel GSO aggregate.
        let segment_size: libc::c_int = 64;
        // SAFETY: a live socket and c_int option with its exact length.
        assert_eq!(unsafe { libc::setsockopt(client.as_raw_fd(), libc::SOL_UDP,
            libc::UDP_SEGMENT, (&segment_size as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as _) }, 0);
        let payload: Vec<u8> = (0..8).flat_map(|i| [i; 64]).collect();
        client.send_to(&payload, target).await.unwrap();
        let mut packets = VecDeque::new();
        timeout(Duration::from_secs(5), async {
            let mut incoming = VecDeque::new();
            while packets.len() < 8 {
                poll_fn(|cx| device_io.poll_receive(cx, &mut incoming)).await.unwrap();
                for packet in incoming.drain(..) {
                    // Ignore IPv6 neighbor/router discovery generated by setup.
                    if parse_udp_packet(&packet).is_some_and(|(_, destination, _)| destination == target) {
                        packets.extend(split_udp_packet(packet).unwrap());
                    }
                }
            }
        }).await.unwrap();
        assert_eq!(packets.len(), 8);
        for (i, packet) in packets.iter().enumerate() {
            let (source, destination, range) = parse_udp_packet(packet).unwrap();
            assert_eq!((source, destination), (client.local_addr().unwrap(), target));
            assert_eq!(&packet[range], &[i as u8; 64]);
        }
        let (mut udp_device, mut udp) = UdpDevice::new(1500).unwrap();
        if partial_checksum { udp.enable_output_offload(); }
        let (_, send) = udp.split();
        let replies: Vec<_> = (0..16).map(|i| UdpPacket::from((
            Bytes::from(vec![i; if i == 15 { 0 } else { 64 }]), target, client.local_addr().unwrap(),
        ))).collect();
        let result = send.send_batch(&replies);
        assert_eq!(result.sent, 16);
        assert_eq!(result.dropped, 0);
        assert!(result.error.is_none());
        let mut outbound = Vec::new();
        for _ in 0..16 {
            let packet = poll_fn(|cx| udp_device.poll_output(cx)).await.unwrap();
            assert_eq!(packet.udp_checksum_partial(), partial_checksum);
            outbound.push(packet.into());
        }
        let mut credits = Vec::new();
        poll_fn(|cx| device_io.poll_send(cx, &mut outbound, &mut credits)).await.unwrap();
        timeout(Duration::from_secs(5), async {
            let mut buffer = [0; 128];
            for i in 0..16 {
                let (len, source) = client.recv_from(&mut buffer).await.unwrap();
                assert_eq!(source, target);
                assert_eq!(&buffer[..len], &vec![i as u8; if i == 15 { 0 } else { 64 }]);
            }
        }).await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires Linux CAP_NET_ADMIN and an isolated network namespace"]
async fn kernel_udp_roundtrip_plain() { kernel_udp_roundtrip(false, false).await; }

#[tokio::test]
#[ignore = "requires Linux CAP_NET_ADMIN and an isolated network namespace"]
async fn kernel_udp_roundtrip_gso() { kernel_udp_roundtrip(true, true).await; }

#[tokio::test]
#[ignore = "requires Linux CAP_NET_ADMIN and an isolated network namespace"]
async fn kernel_udp_roundtrip_gso_with_full_checksum() {
    kernel_udp_roundtrip(true, false).await;
}

#[tokio::test]
#[ignore = "requires Linux CAP_NET_ADMIN and an isolated network namespace"]
async fn kernel_userspace_tcp_roundtrip() {
    use clash_netstack::TcpDriver;
    use tokio::{io::{AsyncReadExt, AsyncWriteExt, copy, split as split_stream},
        net::TcpStream as AsyncTcpStream};
    use tokio_util::task::AbortOnDropHandle;
    use crate::app::dispatcher::udp::association::direct::DirectPath;
    use crate::proxy::tun::{
        device_loop::{DeviceLoop, Protocols}, packet::UdpIngress, packet_queue,
    };

    for offload in [false, true] {
        let device = Arc::new(DeviceBuilder::new().name("crs-tcp")
            .ipv4("198.18.78.1", 24, None).ipv6("fd00:198:78::1", 64)
            .mtu(1500).offload(offload).enable(true).build_async().unwrap());
        assert_eq!(device.tcp_gso(), offload);
        let (reader, writer) = split(&device, 1500, true).unwrap();
        let (mut tcp, mut listener) = TcpDriver::new(1500, DEVICE_BATCH).unwrap();
        if offload { tcp.enable_tcp_gso(); }
        else { tcp.enable_plain_tcp_output(); }
        let (udp, _socket) = UdpDevice::new(1500).unwrap();
        let (_tx, rx) = packet_queue::channel();
        let (path, engine) = DirectPath::integrated(None);
        let dispatcher = UdpIngress::new(path, None);
        let owner = AbortOnDropHandle::new(tokio::spawn(DeviceLoop::new(
            DeviceIo::new(device, reader, writer), Protocols { tcp: Some(tcp), udp },
            dispatcher, engine, Some(rx), |_| false,
        ).run()));

        for destination in ["198.18.78.3:443", "[fd00:198:78::3]:443"] {
            let destination: SocketAddr = destination.parse().unwrap();
            timeout(Duration::from_secs(10), async {
                let server = async {
                    let stream = listener.next().await.unwrap();
                    assert_eq!(stream.remote_addr(), destination);
                    let (mut read, mut write) = split_stream(stream);
                    copy(&mut read, &mut write).await.unwrap();
                    write.shutdown().await.unwrap();
                };
                let client = async {
                    let stream = AsyncTcpStream::connect(destination).await.unwrap();
                    let (mut read, mut write) = stream.into_split();
                    let payload: Vec<u8> = (0..256 * 1024).map(|index| (index % 251) as u8).collect();
                    let mut echoed = Vec::new();
                    tokio::try_join!(async {
                        write.write_all(&payload).await?;
                        write.shutdown().await
                    }, read.read_to_end(&mut echoed)).unwrap();
                    assert_eq!(echoed, payload);
                };
                tokio::join!(server, client);
            }).await.unwrap_or_else(|error| panic!("TCP over TUN {destination}, GSO {offload}: {error}"));
        }
        owner.abort();
        assert!(owner.await.unwrap_err().is_cancelled());
    }
}

#[tokio::test]
async fn native_receive_drains_one_ready_batch_and_rearms_after_eagain() {
    use std::os::unix::net::UnixDatagram;
    let (receiver, sender) = UnixDatagram::pair().unwrap();
    receiver.set_nonblocking(true).unwrap();
    // SAFETY: AsyncFd exclusively owns the open socket for its entire
    // registration lifetime; no operation replaces or closes its FD.
    let device = unsafe { AsyncFd::register(receiver) }.unwrap();
    let mut reader = Reader::new_native(1500, false);
    sender.send(b"first").unwrap(); sender.send(b"second").unwrap();
    let mut packets = VecDeque::new();
    assert_eq!(poll_fn(|cx| reader.poll_recv_native(cx, &device, &mut packets, false)).await.unwrap(), 2);
    assert_eq!(packets[0].data(), b"first");
    assert_eq!(packets[1].data(), b"second");
    packets.clear();
    assert!(timeout(Duration::from_millis(10), poll_fn(|cx| reader.poll_recv_native(cx, &device, &mut packets, false))).await.is_err());
    sender.send(b"third").unwrap();
    assert_eq!(timeout(Duration::from_secs(1), poll_fn(|cx| reader.poll_recv_native(cx, &device, &mut packets, false))).await.unwrap().unwrap(), 1);
    assert_eq!(packets[0].data(), b"third");
}

#[tokio::test]
async fn poll_recv_drains_burst_waits_when_empty_and_reports_pending_errors() {
    use std::os::unix::net::UnixDatagram;
    let (receiver, sender) = UnixDatagram::pair().unwrap();
    receiver.set_nonblocking(true).unwrap();
    // SAFETY: AsyncFd exclusively owns the open socket for its entire
    // registration lifetime; no operation replaces or closes its FD.
    let device = unsafe { AsyncFd::register(receiver) }.unwrap();
    let mut reader = Reader::new_native(1500, false);
    let mut packets = VecDeque::new();
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);

    // Unready AsyncFd returns Pending synchronously and retains its scratch buffer.
    assert!(reader.poll_recv_native(&mut cx, &device, &mut packets, false).is_pending());
    assert!(reader.scratch.is_some());

    // Fill more than one batch: the first poll consumes DEVICE_BATCH without
    // clearing readiness, so the next synchronous poll drains the remaining tail.
    for index in 0..(DEVICE_BATCH + 4) {
        sender.send(&[index as u8; 32]).unwrap();
    }
    assert_eq!(timeout(Duration::from_secs(1), poll_fn(|cx| reader.poll_recv_native(cx, &device, &mut packets, false))).await.unwrap().unwrap(), DEVICE_BATCH);
    assert!(matches!(reader.poll_recv_native(&mut cx, &device, &mut packets, false), Poll::Ready(Ok(4))));
    assert!(reader.poll_recv_native(&mut cx, &device, &mut packets, false).is_pending());
    assert_eq!(packets.len(), DEVICE_BATCH + 4);
    for (index, packet) in packets.iter().enumerate() {
        assert_eq!(packet.data(), &[index as u8; 32]);
    }

    // After EAGAIN cleared readiness, subsequent data still wakes poll_recv_native.
    packets.clear();
    sender.send(b"wake").unwrap();
    assert_eq!(timeout(Duration::from_secs(1), poll_fn(|cx| reader.poll_recv_native(cx, &device, &mut packets, false))).await.unwrap().unwrap(), 1);
    assert_eq!(packets.pop_front().unwrap().data(), b"wake");

    // Pending errors queued during a previous read are surfaced immediately by poll_recv_native.
    reader.pending_error = Some(io::Error::new(io::ErrorKind::ConnectionReset, "injected"));
    assert!(matches!(reader.poll_recv_native(&mut cx, &device, &mut packets, false), Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::ConnectionReset));
}

#[tokio::test]
async fn poll_recv_reports_eof() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (stream, _) = listener.accept().unwrap();
    drop(peer);
    stream.set_nonblocking(true).unwrap();
    // SAFETY: ownership of this open socket moves into AsyncFd exclusively.
    let device = unsafe { AsyncFd::register(stream) }.unwrap();
    let mut reader = Reader::new_native(1500, false);
    let mut packets = VecDeque::new();
    assert_eq!(timeout(Duration::from_secs(1), poll_fn(|cx| reader.poll_recv_native(cx, &device, &mut packets, false))).await.unwrap().unwrap(), 0);
}
