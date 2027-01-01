use super::*;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use crate::proxy::utils::new_dual_stack_udp_socket;
use tokio::time::{timeout, Duration};

impl NativeDatagram {
    pub(crate) fn queue_received_for_test(&mut self, packet: UdpPacket) {
        self.recv_queue.push_back(packet);
    }
}

#[tokio::test]
async fn native_udp_rejects_domains_and_recovers_after_send_errors() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut datagram = NativeDatagram::new(new_dual_stack_udp_socket(None,
        #[cfg(target_os = "linux")] None).unwrap()).unwrap();
    let domain = SocksAddr::try_from(("example.test".to_owned(), 80)).unwrap();
    let err = datagram.send(UdpPacket::new(Bytes::from_static(b"a"), SocksAddr::any_ipv4(), domain)).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    let target: SocksAddr = server.local_addr().unwrap().into();
    assert!(datagram.send(UdpPacket::new(Bytes::from(vec![0; 70000]), SocksAddr::any_ipv4(), target.clone())).await.is_err());
    datagram.send(UdpPacket::new(Bytes::from_static(b"valid"), SocksAddr::any_ipv4(), target)).await.unwrap();
    let mut buf = [0; 32];
    let (length, source) = timeout(Duration::from_secs(2), server.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..length], b"valid");
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    peer.send_to(b"unknown", source).await.unwrap();
    let reply = timeout(Duration::from_secs(2), datagram.next()).await.unwrap().unwrap();
    assert_eq!(reply.src_addr, SocksAddr::Ip(peer.local_addr().unwrap()));
    assert_eq!(reply.data.as_ref(), b"unknown");
}

#[tokio::test]
async fn native_udp_preserves_ipv6_peers_and_empty_packets() {
    let server = UdpSocket::bind("[::1]:0").await.unwrap();
    let socket = UdpSocket::bind("[::1]:0").await.unwrap();
    let mut datagram = NativeDatagram::new(socket).unwrap();
    let target: SocksAddr = server.local_addr().unwrap().into();
    datagram.send(UdpPacket::new(Bytes::new(), SocksAddr::any_ipv4(), target.clone())).await.unwrap();
    let mut buf = [0; 32];
    let (length, source) = timeout(Duration::from_secs(2), server.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(length, 0);
    server.send_to(b"", source).await.unwrap();
    let reply = timeout(Duration::from_secs(2), datagram.next()).await.unwrap().unwrap();
    assert_eq!(reply.src_addr, target);
    assert!(reply.data.is_empty());
}

#[tokio::test]
async fn cached_packets_keep_their_receive_time_source() {
    use futures::future::poll_fn;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut native = NativeDatagram::new(socket).unwrap();
    let peer: SocketAddr = "127.0.0.1:1234".parse().unwrap();
    let logical = SocksAddr::Domain("cached.test".into(), 1234);
    for src_addr in [SocksAddr::Ip(peer), logical] {
        native.queue_received_for_test(UdpPacket {
            src_addr: src_addr.clone(), ..Default::default()
        });
        let packet = poll_fn(|cx| native.poll_recv_with(cx, |_| {
            panic!("cached packet was mapped twice")
        })).await.unwrap();
        assert_eq!(packet.src_addr, src_addr);
    }
}

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun"))]
#[tokio::test]
async fn invalid_receive_budget_survives_pending_and_resets_only_on_usable_data() {
    use futures::task::noop_waker;
    let mut native = NativeDatagram::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
    for _ in 0..16 { assert!(native.observe_receive(false)); }
    let wake = noop_waker();
    let mut slots = ReceiveSlots::default();
    assert!(native.poll_recv_borrowed_in(
        &mut Context::from_waker(&wake), &mut slots, 8, |_, _| unreachable!(),
    ).is_pending());
    assert_eq!(native.consecutive_recv_errors, 16);
    assert!(native.observe_receive(true));
    assert_eq!(native.consecutive_recv_errors, 0);
    for _ in 0..31 { assert!(native.observe_receive(false)); }
    assert!(!native.observe_receive(false));
}

#[cfg(feature = "tun")]
#[test]
fn rebind_to_current_runtime_transfers_reactor_across_runtimes() {
    use tokio::runtime::Builder as RuntimeBuilder;
    use crate::proxy::utils::new_ipv4_udp_socket;

    let runtime_a = RuntimeBuilder::new_current_thread().enable_all().build().unwrap();
    let (datagram, peer) = runtime_a.block_on(async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = server.local_addr().unwrap();
        let socket = new_ipv4_udp_socket(
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .unwrap();
        (NativeDatagram::new(socket).unwrap(), (server, peer_addr))
    });
    let (server, peer_addr) = peer;
    let std_server = server.into_std().unwrap();
    drop(runtime_a);

    let runtime_b = RuntimeBuilder::new_current_thread().enable_all().build().unwrap();
    runtime_b.block_on(async move {
        let server = UdpSocket::from_std(std_server).unwrap();
        let mut datagram = datagram.rebind_to_current_runtime().unwrap();
        let target: SocksAddr = peer_addr.into();
        datagram
            .send(UdpPacket::new(
                Bytes::from_static(b"rebound"),
                SocksAddr::any_ipv4(),
                target,
            ))
            .await
            .unwrap();
        let mut buf = [0u8; 32];
        let (n, src) = timeout(Duration::from_secs(2), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"rebound");
        server.send_to(b"reply", src).await.unwrap();
        let reply = timeout(Duration::from_secs(2), datagram.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.data.as_ref(), b"reply");
    });
}
