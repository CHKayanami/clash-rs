#[cfg(any(test, feature = "tun", target_os = "linux"))]
use crate::proxy::datagram::segments::DatagramSegments;
use crate::proxy::datagram::batch::{DatagramBatch, PacketBatch, BatchResult, poll_send_single};
use crate::{
    app::{dns::ThreadSafeDNSResolver, net::OutboundInterface},
    proxy::{datagram::UdpPacket, utils::new_dual_stack_udp_socket},
    session::{Session, SocksAddr},
};
use futures::{Sink, Stream, ready};
use std::{collections::HashMap, io, mem::replace, net::SocketAddr, pin::Pin, sync::Arc,
    task::{Context, Poll, Waker}, time::{Duration, Instant}};
use tokio::net::UdpSocket;
#[cfg(feature = "tun")]
use crate::proxy::datagram::segments::SegmentSendResult;
use super::{native::NativeDatagram, resolve::{PendingResolution, poll_resolve_destination}};

type PeerMap = HashMap<SocketAddr, (SocksAddr, Instant)>;

fn logical_source(peers: &PeerMap) -> impl FnMut(SocketAddr) -> SocksAddr {
    |peer| peers.get(&peer).map(|(logical, _)| logical.clone()).unwrap_or_else(|| peer.into())
}

const UDP_DOMAIN_MAP_TTL: Duration = Duration::from_secs(60);
const UDP_DOMAIN_MAP_SWEEP_THRESHOLD: usize = 64;
const UDP_DOMAIN_MAP_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

#[inline]
fn canonicalize_src(mut src: SocketAddr) -> SocketAddr {
    src.set_ip(src.ip().to_canonical());
    src
}

// Only interface-scoped DIRECT dials may need two sockets. Keep the old
// socket readable for late replies when a destination changes binding.
struct InterfaceRoute {
    iface: Arc<OutboundInterface>,
    #[cfg(target_os = "linux")]
    mark: Option<u32>,
    bound: bool,
    active_used: bool,
    #[cfg(any(feature = "tun", all(test, target_os = "linux")))]
    offload: bool,
    // Only a socket that has sent a datagram can have delayed replies.
    other: Option<NativeDatagram>,
    other_first: bool,
    reader: Option<Waker>,
}

impl InterfaceRoute {
    fn select(&mut self, active: &mut NativeDatagram, destination: SocketAddr) -> io::Result<()> {
        let bound = !destination.ip().to_canonical().is_loopback();
        if self.bound == bound { return Ok(()); }
        let (next, reused) = if let Some(other) = self.other.take() {
            (other, true)
        } else {
            let socket = new_dual_stack_udp_socket(
                bound.then_some(self.iface.as_ref()),
                #[cfg(target_os = "linux")]
                self.mark,
            )?;
            (NativeDatagram::new(socket)?, false)
        };
        let previous = replace(active, next);
        #[cfg(any(feature = "tun", all(test, target_os = "linux")))]
        if self.offload && !reused { active.enable_udp_offload(); }
        self.other = self.active_used.then_some(previous);
        self.active_used = reused;
        // A split reader must subscribe to the replacement even if the first
        // socket was never used and is being dropped.
        if let Some(reader) = self.reader.take() { reader.wake(); }
        self.bound = bound;
        Ok(())
    }
}

/// Domain resolution and logical peer restoration for dialer UDP sockets.
/// The association path uses NativeDatagram directly.
#[must_use = "sinks do nothing unless polled"]
pub struct OutboundDatagramImpl {
    native: NativeDatagram,
    route: Option<Box<InterfaceRoute>>,
    resolver: ThreadSafeDNSResolver,
    flushed: bool,
    pkt: Option<UdpPacket>,
    ip_to_logical: PeerMap,
    last_sweep: Instant,
    pending_dns: Option<PendingResolution>,
    resolved_dst: Option<SocketAddr>,
    logical: Option<SocksAddr>,
}

impl OutboundDatagramImpl {
    pub fn new(socket: UdpSocket, resolver: ThreadSafeDNSResolver) -> io::Result<Self> {
        Ok(Self { native: NativeDatagram::new(socket)?, route: None, resolver, flushed: true, pkt: None,
            ip_to_logical: HashMap::new(), last_sweep: Instant::now(), pending_dns: None,
            resolved_dst: None, logical: None })
    }

    pub(super) fn direct(sess: &Session, resolver: ThreadSafeDNSResolver) -> io::Result<Self> {
        let bound = sess.destination.ip().is_some_and(|ip| !ip.to_canonical().is_loopback());
        let socket = new_dual_stack_udp_socket(
            sess.iface.as_deref().filter(|_| bound),
            #[cfg(target_os = "linux")]
            sess.so_mark,
        )?;
        let mut datagram = Self::new(socket, resolver)?;
        datagram.route = sess.iface.as_ref().map(|iface| Box::new(InterfaceRoute {
            iface: iface.clone(),
            #[cfg(target_os = "linux")]
            mark: sess.so_mark,
            bound, active_used: false,
            #[cfg(any(feature = "tun", all(test, target_os = "linux")))]
            offload: false,
            other: None, other_first: false, reader: None,
        }));
        Ok(datagram)
    }

    // Raw socket access would bypass per-destination interface selection.
    pub(crate) fn physical_socket(&self) -> Option<(&UdpSocket, bool)> {
        self.route.is_none().then(|| self.native.physical_socket())
    }

    #[cfg(feature = "tun")]
    pub(crate) fn rebind_to_current_runtime(mut self) -> io::Result<Self> {
        self.native = self.native.rebind_to_current_runtime()?;
        if let Some(route) = &mut self.route {
            route.reader = None;
            route.other = route.other.take().map(NativeDatagram::rebind_to_current_runtime).transpose()?;
        }
        Ok(self)
    }

    #[cfg(feature = "shadowsocks")]
    pub(crate) fn physical_recv_socket(&self) -> Option<&UdpSocket> {
        if self.route.is_some() { return None; }
        self.native.physical_recv_socket()
    }

    // SOCKS relays have a physical IP target and need no logical DNS mapping.
    pub(crate) fn poll_send_to_vectored(
        &self, cx: &mut Context<'_>, header: &[u8], payload: &[u8], destination: SocketAddr,
    ) -> Poll<io::Result<()>> {
        self.native.poll_send_to_vectored(cx, header, payload, destination)
    }

    #[cfg(feature = "tun")]
    pub(crate) fn poll_send_segments(&mut self, cx: &mut Context<'_>,
        group: &DatagramSegments, offset: usize)
        -> Poll<SegmentSendResult> {
        if let Some(route) = &mut self.route
            && let SocksAddr::Ip(addr) = group.packet.dst_addr
            && let Err(error) = route.select(&mut self.native, addr)
        {
            return Poll::Ready(SegmentSendResult { bytes: 0, failed: group.packet.data.len() - offset,
                error: Some(error), fatal: false });
        }
        let result = ready!(self.native.poll_send_segments(cx, group, offset));
        if result.bytes > 0 { self.record_send(); }
        Poll::Ready(result)
    }

    fn record_send(&mut self) {
        if let Some(route) = &mut self.route { route.active_used = true; }
    }

    fn poll_receive<T>(
        &mut self, cx: &mut Context<'_>,
        mut receive: impl FnMut(
            &mut NativeDatagram, &mut Context<'_>, &PeerMap,
        ) -> Poll<Option<T>>,
    ) -> Poll<Option<T>> {
        let Some(route) = &mut self.route else {
            return receive(&mut self.native, cx, &self.ip_to_logical);
        };
        let other_first = route.other_first;
        if route.other.is_some() { route.other_first = !other_first; }
        for is_other in [other_first, !other_first] {
            if is_other {
                let Some(other) = &mut route.other else { continue; };
                match receive(other, cx, &self.ip_to_logical) {
                    Poll::Ready(Some(value)) => return Poll::Ready(Some(value)),
                    Poll::Ready(None) => route.other = None,
                    Poll::Pending => {}
                }
            } else {
                let result = receive(&mut self.native, cx, &self.ip_to_logical);
                if result.is_ready() { return result; }
            }
        }
        if route.other.is_some() { return Poll::Pending; }
        // Only the active socket is armed, including after retiring the old one.
        match &mut route.reader {
            Some(reader) => reader.clone_from(cx.waker()),
            None => route.reader = Some(cx.waker().clone()),
        }
        Poll::Pending
    }

    fn clear_send(&mut self) {
        self.pkt = None;
        self.pending_dns = None;
        self.resolved_dst = None;
        self.logical = None;
        self.flushed = true;
    }

    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(packet) = &self.pkt {
            let destination = match &packet.dst_addr {
                SocksAddr::Ip(address) => *address,
                SocksAddr::Domain(domain, port) => match self.resolved_dst {
                    Some(address) => address,
                    None => ready!(poll_resolve_destination(cx, &mut self.pending_dns, &self.resolver,
                        domain, *port, self.native.local_is_ipv6()))?,
                },
            };
            if let Some(route) = &mut self.route {
                route.select(&mut self.native, destination)?;
            }
            self.resolved_dst = Some(destination);
            ready!(Pin::new(&mut self.native).poll_ready(cx))?;
            let mut packet = self.pkt.take().unwrap();
            self.logical = packet.dst_addr.is_domain().then(|| packet.dst_addr.clone());
            packet.dst_addr = destination.into();
            Pin::new(&mut self.native).start_send(packet)?;
        }
        ready!(Pin::new(&mut self.native).poll_flush(cx))?;
        self.record_send();
        let destination = canonicalize_src(self.resolved_dst.unwrap());
        if let Some(logical) = self.logical.take() {
            let now = Instant::now();
            if self.ip_to_logical.len() > UDP_DOMAIN_MAP_SWEEP_THRESHOLD
                && now.duration_since(self.last_sweep) >= UDP_DOMAIN_MAP_SWEEP_INTERVAL {
                self.ip_to_logical.retain(|_, (_, time)| now.duration_since(*time) < UDP_DOMAIN_MAP_TTL);
                self.last_sweep = now;
            }
            self.ip_to_logical.insert(destination, (logical, now));
        } else { self.ip_to_logical.remove(&destination); }
        self.clear_send();
        Poll::Ready(Ok(()))
    }
}

impl Sink<UdpPacket> for OutboundDatagramImpl {
    type Error = io::Error;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: UdpPacket) -> io::Result<()> {
        self.clear_send();
        self.pkt = Some(item);
        self.flushed = false;
        Ok(())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.flushed { return Poll::Ready(Ok(())); }
        let result = self.poll_send(cx);
        if matches!(&result, Poll::Ready(Err(_))) { self.clear_send(); }
        result
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl Stream for OutboundDatagramImpl {
    type Item = UdpPacket;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<UdpPacket>> {
        self.poll_receive(cx, |native, cx, peers| native.poll_recv_with(cx, logical_source(peers)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::MockClashResolver;
    use bytes::Bytes;
    use futures::{SinkExt, StreamExt};
    use std::{
        collections::HashSet,
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };
    use tokio::net::UdpSocket;

    /// Spawn a loopback UDP echo server; returns its port.
    async fn spawn_echo_server() -> u16 {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        port
    }

    /// Build an `OutboundDatagramImpl` backed by a loopback socket with a mock
    /// resolver that maps every domain to `127.0.0.1`.
    async fn make_datagram() -> OutboundDatagramImpl {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_v4()
            .returning(|_, _| Ok(Some(Ipv4Addr::LOCALHOST)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        OutboundDatagramImpl::new(udp, Arc::new(resolver)).unwrap()
    }

    #[tokio::test]
    async fn direct_loopback_ignores_interface_and_preserves_domain_replies() {
        let port = spawn_echo_server().await;
        let mut dns = MockClashResolver::new();
        dns.expect_resolve().returning(|_, _| Ok(Some(IpAddr::V4(Ipv4Addr::LOCALHOST))));
        dns.expect_resolve_v4().returning(|_, _| Ok(Some(Ipv4Addr::LOCALHOST)));
        let resolver: ThreadSafeDNSResolver = Arc::new(dns);
        let iface = Arc::new(OutboundInterface {
            name: "missing-test-if".into(), index: u32::MAX, ..Default::default()
        });
        for destination in [
            SocksAddr::Ip(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
            SocksAddr::Ip(SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), port))),
            SocksAddr::Domain("local.test".into(), port),
        ] {
            let sess = Session {
                destination: destination.clone(), iface: Some(iface.clone()), ..Default::default()
            };
            let mut d = OutboundDatagramImpl::direct(&sess, resolver.clone()).unwrap();
            assert!(!d.route.as_ref().unwrap().bound);
            d.send(UdpPacket::new(Bytes::from_static(b"local"), SocksAddr::any_ipv4(),
                destination.clone())).await.unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(2), d.next()).await.unwrap().unwrap();
            assert_eq!(reply.data, b"local"[..]);
            if destination.is_domain() { assert_eq!(reply.src_addr, destination); }
        }
    }

    fn scoped_datagram() -> OutboundDatagramImpl {
        let mut dns = MockClashResolver::new();
        dns.expect_resolve().returning(|_, _| Ok(Some(IpAddr::V4(Ipv4Addr::LOCALHOST))));
        dns.expect_resolve_v4().returning(|_, _| Ok(Some(Ipv4Addr::LOCALHOST)));
        let sess = Session {
            iface: Some(Arc::new(OutboundInterface::default())),
            destination: SocksAddr::Domain("local.test".into(), 53),
            ..Default::default()
        };
        OutboundDatagramImpl::direct(&sess, Arc::new(dns)).unwrap()
    }

    #[tokio::test]
    async fn first_binding_change_discards_unused_socket_and_wakes_reader() {
        let mut d = scoped_datagram();
        // Reverse the binding labels to exercise replacement without OS privileges.
        d.route.as_mut().unwrap().bound = true;
        let original = d.native.local_addr().unwrap();
        let mut reader = tokio_test::task::spawn(d);
        assert!(reader.poll_next().is_pending());
        let port = spawn_echo_server().await;
        let domain = SocksAddr::Domain("local.test".into(), port);
        reader.send(UdpPacket::new(Bytes::from_static(b"first"), SocksAddr::any_ipv4(),
            domain.clone())).await.unwrap();
        assert!(reader.is_woken());
        assert_ne!(reader.native.local_addr().unwrap(), original);
        let route = reader.route.as_ref().unwrap();
        assert!(route.active_used && route.other.is_none());
        let reply = tokio::time::timeout(Duration::from_secs(2), reader.next()).await.unwrap().unwrap();
        assert_eq!(reply.src_addr, domain);
    }

    #[tokio::test]
    async fn successful_batch_marks_socket_used_even_for_empty_datagrams() {
        use futures::future::poll_fn;
        let mut d = scoped_datagram();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut batch = PacketBatch::default();
        batch.push(UdpPacket::new(Bytes::new(), SocksAddr::any_ipv4(),
            peer.local_addr().unwrap().into())).unwrap();
        let result = poll_fn(|cx| d.poll_send_batch(cx, &mut batch)).await;
        assert_eq!(result.sent, 1);
        assert!(d.route.as_ref().unwrap().active_used);
    }

    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn segmented_send_retains_used_socket_across_offloaded_switch() {
        use futures::future::poll_fn;
        use std::num::NonZeroU16;
        let mut d = scoped_datagram();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let packet = UdpPacket::new(Bytes::from_static(b"abcd"),
            SocksAddr::any_ipv4(), peer.local_addr().unwrap().into());
        let group = DatagramSegments::new(packet, NonZeroU16::new(2)).unwrap();
        let result = poll_fn(|cx| d.poll_send_segments(cx, &group, 0)).await;
        assert!(result.bytes > 0);
        d.enable_udp_offload();
        let route = d.route.as_mut().unwrap();
        route.bound = true;
        route.select(&mut d.native, peer.local_addr().unwrap()).unwrap();
        assert!(route.offload && route.other.is_some());
        assert!(!route.active_used);
    }

    #[tokio::test]
    async fn retired_socket_eof_keeps_active_reader_alive_in_both_poll_orders() {
        for other_first in [false, true] {
            let mut d = scoped_datagram();
            let active = d.native.local_addr().unwrap();
            let route = d.route.as_mut().unwrap();
            route.other = Some(make_datagram().await.native);
            route.other_first = other_first;
            let mut cx = Context::from_waker(Waker::noop());
            let mut active_polls = 0;
            let result = d.poll_receive(&mut cx, |socket, _, _| {
                if socket.local_addr().unwrap() == active {
                    active_polls += 1;
                    Poll::Pending
                } else { Poll::Ready(None::<()>) }
            });
            assert!(result.is_pending());
            assert_eq!(active_polls, 1);
            let route = d.route.as_ref().unwrap();
            assert!(route.other.is_none() && route.reader.is_some());
            assert_eq!(d.poll_receive(&mut cx, |_, _, _| Poll::Ready(Some(42))),
                Poll::Ready(Some(42)));
            assert_eq!(d.poll_receive(&mut cx, |_, _, _| Poll::Ready(None::<()>)),
                Poll::Ready(None));
        }
    }

    #[tokio::test]
    async fn switching_to_loopback_preserves_pending_reads_on_both_sockets() {
        let port = spawn_echo_server().await;
        let mut d = scoped_datagram();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        d.send(UdpPacket::new(Bytes::from_static(b"initial"), SocksAddr::any_ipv4(),
            peer.local_addr().unwrap().into())).await.unwrap();
        // Stand in for a bound socket after a successful send.
        d.route.as_mut().unwrap().bound = true;
        let original = d.native.local_addr().unwrap().port();
        let mut reader = tokio_test::task::spawn(d);
        assert!(reader.poll_next().is_pending());
        let domain = SocksAddr::Domain("local.test".into(), port);
        reader.send(UdpPacket::new(Bytes::from_static(b"local"), SocksAddr::any_ipv4(),
            domain.clone())).await.unwrap();
        assert!(reader.is_woken());
        assert_ne!(reader.native.local_addr().unwrap().port(), original);
        peer.send_to(b"late", (Ipv4Addr::LOCALHOST, original)).await.unwrap();
        let mut replies = HashSet::new();
        for _ in 0..2 {
            let packet = tokio::time::timeout(Duration::from_secs(2), reader.next()).await.unwrap().unwrap();
            replies.insert((packet.src_addr, packet.data));
        }
        assert!(replies.contains(&(domain, Bytes::from_static(b"local"))));
        assert!(replies.contains(&(peer.local_addr().unwrap().into(), Bytes::from_static(b"late"))));
    }

    #[tokio::test]
    async fn test_ip_send_clears_previous_domain_mapping() {
        let port = spawn_echo_server().await;
        let mut datagram = make_datagram().await;
        let domain = SocksAddr::Domain("echo.test".into(), port);
        let ip = SocksAddr::Ip(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        for destination in [domain, ip] {
            datagram
                .send(UdpPacket {
                    data: bytes::Bytes::from_static(b"probe"),
                    dst_addr: destination.clone(),
                    ..Default::default()
                })
                .await
                .unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(2), datagram.next())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply.src_addr, destination);
        }
    }

    #[tokio::test]
    async fn test_mapped_ipv6_domain_mapping_uses_canonical_key() {
        let port = spawn_echo_server().await;
        let mapped_ip = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        let mut resolver = MockClashResolver::new();
        resolver.expect_resolve().returning(move |_, _| {
            Ok(Some(IpAddr::V6(mapped_ip)))
        });
        let udp = new_dual_stack_udp_socket(
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .unwrap();
        assert!(udp.local_addr().unwrap().is_ipv6());
        let mut datagram = OutboundDatagramImpl::new(udp, Arc::new(resolver)).unwrap();
        let domain = SocksAddr::Domain("echo.test".into(), port);
        let canonical = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mapped = SocketAddr::from((mapped_ip, port));

        // Both mapped and native IP sends must clear a mapping created from
        // a mapped DNS answer; domain replies must restore the logical source.
        for destination in [
            domain.clone(),
            SocksAddr::Ip(mapped),
            domain,
            SocksAddr::Ip(canonical),
        ] {
            datagram
                .send(UdpPacket {
                    data: bytes::Bytes::from_static(b"probe"),
                    dst_addr: destination.clone(),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(!datagram.ip_to_logical.contains_key(&mapped));
            let expected = if matches!(destination, SocksAddr::Domain(..)) {
                assert!(datagram.ip_to_logical.contains_key(&canonical));
                destination
            } else {
                assert!(datagram.ip_to_logical.is_empty());
                SocksAddr::Ip(canonical)
            };
            let reply = tokio::time::timeout(Duration::from_secs(2), datagram.next())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply.src_addr, expected);
        }
    }

    #[tokio::test]
    async fn test_single_dest_domain_src_addr_restored() {
        let echo_port = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        let dst = SocksAddr::Domain("echo.test".into(), echo_port);
        datagram
            .send(UdpPacket {
                data: bytes::Bytes::from_static(b"hello"),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out")
            .expect("stream ended");

        assert_eq!(pkt.src_addr, dst, "src_addr must be restored to the domain");
        assert_eq!(pkt.data.as_ref(), b"hello");
    }

    /// A single outbound socket sends to **two** different domain destinations
    /// (1→N); each response must carry the correct logical src_addr.
    #[tokio::test]
    async fn test_multi_dest_1_to_n_src_addr_restored() {
        let port_a = spawn_echo_server().await;
        let port_b = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        let dst_a = SocksAddr::Domain("echo1.test".into(), port_a);
        let dst_b = SocksAddr::Domain("echo2.test".into(), port_b);

        // One socket, two destinations — 1→N.
        datagram
            .send(UdpPacket {
                data: bytes::Bytes::from_static(b"to-a"),
                dst_addr: dst_a.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        datagram
            .send(UdpPacket {
                data: bytes::Bytes::from_static(b"to-b"),
                dst_addr: dst_b.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        // Responses may arrive in any order.
        let timeout = Duration::from_secs(2);
        let pkt1 = tokio::time::timeout(timeout, datagram.next())
            .await
            .expect("timed out waiting for first response")
            .expect("stream ended");
        let pkt2 = tokio::time::timeout(timeout, datagram.next())
            .await
            .expect("timed out waiting for second response")
            .expect("stream ended");

        let got: HashSet<SocksAddr> =
            [pkt1.src_addr, pkt2.src_addr].into_iter().collect();
        assert!(got.contains(&dst_a), "missing echo1.test src_addr");
        assert!(got.contains(&dst_b), "missing echo2.test src_addr");
    }

    /// When DNS resolution fails, `poll_flush` must return an error and clear
    /// `pending_dns` so that a subsequent `send` can start a fresh DNS query
    /// without polling a completed query again.
    #[tokio::test]
    async fn test_dns_failure_does_not_panic_on_retry() {
        let mut resolver = MockClashResolver::new();
        // First call: resolution fails.
        // Second call (after retry): resolution succeeds.
        let mut call_count = 0u8;
        resolver.expect_resolve_v4().returning(move |_, _| {
            call_count += 1;
            if call_count == 1 {
                Err(anyhow::anyhow!("simulated DNS failure"))
            } else {
                Ok(Some(Ipv4Addr::LOCALHOST))
            }
        });
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut datagram = OutboundDatagramImpl::new(udp, Arc::new(resolver)).unwrap();

        let echo_port = spawn_echo_server().await;
        let dst = SocksAddr::Domain("fail.test".into(), echo_port);

        // First send: DNS fails — must return Err, not panic.
        let result = datagram
            .send(UdpPacket {
                data: bytes::Bytes::from_static(b"hello"),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await;
        assert!(result.is_err(), "expected error on DNS failure");

        // Second send (same destination): DNS succeeds — must NOT panic.
        datagram
            .send(UdpPacket {
                data: bytes::Bytes::from_static(b"hello again"),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .expect("second send must succeed after DNS recovers");
    }
    /// inbound packets to the outbound socket and they are forwarded.
    /// The src_addr of an unsolicited packet falls back to the raw IP.
    #[tokio::test]
    async fn test_full_cone_unsolicited_inbound_accepted() {
        let echo_port = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        // Read the outbound port before moving `datagram` into the stream.
        let outbound_port = {
            let addr = datagram
                .native
                .local_addr()
                .expect("local_addr must be available");
            addr.port()
        };

        // Establish a session to the echo server so ip_to_logical is populated.
        let dst = SocksAddr::Domain("echo.test".into(), echo_port);
        datagram
            .send(UdpPacket {
                data: bytes::Bytes::from_static(b"establish"),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out")
            .expect("stream ended");
        assert_eq!(
            pkt.src_addr, dst,
            "echo response must restore domain src_addr"
        );

        // A third-party socket (absent from ip_to_logical) sends unsolicited.
        let third_party = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let third_party_addr = third_party.local_addr().unwrap();
        third_party
            .send_to(b"unsolicited", ("127.0.0.1", outbound_port))
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out waiting for unsolicited packet")
            .expect("stream ended");

        // Full-cone: the packet is delivered (not dropped).
        assert_eq!(pkt.data.as_ref(), b"unsolicited");
        // src_addr is the raw IP because the sender is not in ip_to_logical.
        assert_eq!(pkt.src_addr, SocksAddr::Ip(third_party_addr));
    }

    /// Pure IP destinations should not insert into `ip_to_logical`,
    /// saving allocations and map lookups.
    #[tokio::test]
    async fn test_pure_ip_dest_bypasses_ip_to_logical() {
        let echo_port = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        let ip_dst =
            SocksAddr::Ip(SocketAddr::from((Ipv4Addr::LOCALHOST, echo_port)));
        datagram
            .send(UdpPacket {
                data: bytes::Bytes::from_static(b"pure-ip"),
                dst_addr: ip_dst.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        // ip_to_logical should remain empty for pure IP destinations
        assert!(datagram.ip_to_logical.is_empty());

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out")
            .expect("stream ended");

        assert_eq!(pkt.src_addr, ip_dst);
        assert_eq!(pkt.data.as_ref(), b"pure-ip");
    }

    /// Verify batch receive drain: multiple packets arriving in burst are queued
    /// and yielded correctly via `Stream::poll_next`.
    #[tokio::test]
    async fn test_batch_recv_burst_packets() {
        let echo_port = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        let dst = SocksAddr::Domain("echo.test".into(), echo_port);

        // Send 5 packets in a burst
        for i in 0..5 {
            let payload = format!("burst-{i}");
            datagram
                .send(UdpPacket {
                    data: bytes::Bytes::from(payload),
                    dst_addr: dst.clone(),
                    ..Default::default()
                })
                .await
                .unwrap();
        }

        let mut received = Vec::new();
        for _ in 0..5 {
            let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
                .await
                .expect("timed out")
                .expect("stream ended");
            assert_eq!(pkt.src_addr, dst);
            received.push(String::from_utf8(pkt.data.to_vec()).unwrap());
        }

        assert_eq!(received.len(), 5);
        for i in 0..5 {
            assert!(received.contains(&format!("burst-{i}")));
        }
    }
}

impl DatagramBatch for OutboundDatagramImpl {
    #[cfg(any(feature = "tun", all(test, target_os = "linux")))]
    fn enable_udp_offload(&mut self) {
        self.native.enable_udp_offload();
        if let Some(route) = &mut self.route {
            route.offload = true;
            if let Some(other) = &mut route.other { other.enable_udp_offload(); }
        }
    }
    #[cfg(any(test, feature = "tun", target_os = "linux"))]
    fn poll_recv_segments(&mut self, cx: &mut Context<'_>, packets: &mut Vec<DatagramSegments>) -> Poll<Option<()>> {
        self.poll_receive(cx, |native, cx, peers| {
            native.poll_recv_segments_with(cx, logical_source(peers), packets)
        })
    }
    fn poll_send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch) -> Poll<BatchResult> {
        // A batch that crosses the interface boundary must select per packet.
        if !self.flushed || batch.packets().next().is_some_and(|packet| packet.dst_addr.is_domain())
            || self.route.as_ref().is_some_and(|route| batch.packets().any(|packet| {
                packet.dst_addr.ip().is_some_and(|ip| ip.to_canonical().is_loopback() == route.bound)
            }))
        {
            return poll_send_single(self, cx, batch);
        }
        let result = ready!(DatagramBatch::poll_send_batch(&mut self.native, cx, batch));
        if result.sent > 0 { self.record_send(); }
        for packet in batch.packets().take(result.sent) {
            if let SocksAddr::Ip(address) = packet.dst_addr {
                self.ip_to_logical.remove(&canonicalize_src(address));
            }
        }
        Poll::Ready(result)
    }
    fn poll_recv_batch(&mut self, cx: &mut Context<'_>, packets: &mut Vec<UdpPacket>) -> Poll<Option<()>> {
        self.poll_receive(cx, |native, cx, peers| {
            native.poll_recv_batch_with(cx, logical_source(peers), packets)
        })
    }
}
