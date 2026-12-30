use crate::{
    proxy::{
        datagram::{UdpPacket, batch::{BatchResult, DatagramBatch, PacketBatch}},
        direct::native::NativeDatagram,
        socks::batch::{BatchTarget, poll_send_socks_batch},
    },
    session::SocksAddr,
};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures::{Sink, SinkExt, Stream, StreamExt, ready};
use std::{
    fmt::{self, Debug},
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::net::UdpSocket;
use tokio_util::codec::Encoder;

// +----+------+------+----------+----------+----------+
// |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
// +----+------+------+----------+----------+----------+
// | 2  |  1   |  1   | Variable |    2     | Variable |
// +----+------+------+----------+----------+----------+
//
// The fields in the UDP request header are:
//
// o  RSV  Reserved X'0000'
// o  FRAG    Current fragment number
// o  ATYP    address type of following addresses:
// o  IP V4 address: X'01'
// o  DOMAINNAME: X'03'
// o  IP V6 address: X'04'
// o  DST.ADDR       desired destination address
// o  DST.PORT       desired destination port
// o  DATA     user data
pub struct Socks5UDPCodec;

impl Socks5UDPCodec {
    pub(crate) fn encode_header(addr: &SocksAddr, dst: &mut BytesMut) {
        dst.reserve(3 + addr.size());
        dst.put_slice(&[0, 0, 0]);
        addr.write_buf(dst);
    }

    pub(crate) fn decode_header(src: &[u8]) -> Option<(SocksAddr, usize)> {
        if src.len() < 3 || src[2] != 0 { return None; }
        let addr = SocksAddr::peek_read(&src[3..]).ok()?;
        let header_len = 3 + addr.size();
        Some((addr, header_len))
    }
}

impl Encoder<(Bytes, SocksAddr)> for Socks5UDPCodec {
    type Error = io::Error;

    fn encode(
        &mut self,
        item: (Bytes, SocksAddr),
        dst: &mut BytesMut,
    ) -> Result<(), Self::Error> {
        dst.reserve(3 + item.1.size() + item.0.len());
        Self::encode_header(&item.1, dst);
        dst.put_slice(item.0.as_ref());

        Ok(())
    }
}

pub(crate) struct InboundUdp {
    inner: NativeDatagram,
    allowed_src: IpAddr,
    header: BytesMut,
    // Own the payload across writable-readiness waits.
    pending: Option<(Bytes, SocketAddr)>,
}

impl InboundUdp {
    pub(crate) fn new(socket: UdpSocket, allowed_src: IpAddr) -> io::Result<Self> {
        Ok(Self {
            inner: NativeDatagram::new(socket)?,
            allowed_src: allowed_src.to_canonical(),
            header: BytesMut::with_capacity(262),
            pending: None,
        })
    }

    fn decode(&self, packet: &mut UdpPacket) -> bool {
        // Only relay traffic from the peer that opened the TCP association.
        if packet.src_addr.ip().is_none_or(|ip| ip.to_canonical() != self.allowed_src) {
            return false;
        }
        let Some((dst, len)) = Socks5UDPCodec::decode_header(&packet.data) else {
            return false;
        };
        packet.dst_addr = dst;
        packet.data.advance(len);
        true
    }
}

impl Debug for InboundUdp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundUdp").finish()
    }
}

impl Stream for InboundUdp {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        for _ in 0..16 {
            let Some(mut packet) = ready!(self.inner.poll_next_unpin(cx)) else {
                return Poll::Ready(None);
            };
            if self.decode(&mut packet) {
                return Poll::Ready(Some(packet));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl Sink<UdpPacket> for InboundUdp {
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.poll_flush(cx)
    }

    fn start_send(
        mut self: Pin<&mut Self>,
        packet: UdpPacket,
    ) -> Result<(), Self::Error> {
        if self.pending.is_some() {
            return Err(io::Error::other("previous SOCKS UDP packet is pending"));
        }
        let SocksAddr::Ip(peer) = packet.dst_addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS UDP client must be an IP address",
            ));
        };
        self.header.clear();
        Socks5UDPCodec::encode_header(&packet.src_addr, &mut self.header);
        self.pending = Some((packet.data, peer));
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let Some((data, peer)) = self.pending.as_ref() else {
            return Poll::Ready(Ok(()));
        };
        let result = ready!(self.inner.poll_send_to_vectored(
            cx, &self.header, data, *peer,
        ));
        self.pending = None;
        Poll::Ready(result)
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.poll_flush(cx)
    }
}

impl DatagramBatch for InboundUdp {
    fn poll_send_batch(
        &mut self,
        cx: &mut Context<'_>,
        batch: &mut PacketBatch,
    ) -> Poll<BatchResult> {
        if let Err(error) = ready!(self.poll_flush_unpin(cx)) {
            return Poll::Ready(BatchResult::failed(error));
        }
        let (socket, ipv6) = self.inner.physical_socket();
        poll_send_socks_batch(socket, ipv6, cx, batch, BatchTarget::Client)
    }

    fn poll_recv_batch(
        &mut self,
        cx: &mut Context<'_>,
        packets: &mut Vec<UdpPacket>,
    ) -> Poll<Option<()>> {
        let start = packets.len();
        if ready!(self.inner.poll_recv_batch(cx, packets)).is_none() {
            return Poll::Ready(None);
        }
        packets.extract_if(start.., |packet| !self.decode(packet)).for_each(drop);
        if packets.len() == start {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(Some(()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::utils::new_dual_stack_udp_socket;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn dual_stack_sink_rejects_domains_then_replies_to_ipv4() {
        let socket = new_dual_stack_udp_socket(
            None,
            #[cfg(target_os = "linux")]
            None,
        ).unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = receiver.local_addr().unwrap();
        let mut relay = InboundUdp::new(socket, peer.ip()).unwrap();
        let packet = UdpPacket::new(
            Bytes::from_static(b"ok"),
            "192.0.2.1:53".parse().unwrap(),
            "client.test:1234".parse().unwrap(),
        );
        let err = relay.send(packet.clone()).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(relay.header.is_empty());
        relay.send(UdpPacket { dst_addr: peer.into(), ..packet }).await.unwrap();
        let mut buf = [0; 64];
        let n = timeout(Duration::from_secs(2), receiver.recv(&mut buf))
            .await.unwrap().unwrap();
        assert_eq!(&buf[..n], &[0, 0, 0, 1, 192, 0, 2, 1, 0, 53, b'o', b'k']);
    }

    #[tokio::test]
    async fn relay_filters_other_clients_and_accepts_mapped_peer() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let allowed = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        let relay = InboundUdp::new(socket, allowed.into()).unwrap();
        let mut packet = UdpPacket {
            data: Bytes::from_static(&[0, 0, 0, 1, 192, 0, 2, 1, 0, 53, 42]),
            src_addr: "192.0.2.2:1234".parse().unwrap(),
            ..Default::default()
        };
        assert!(!relay.decode(&mut packet));
        packet.src_addr = "127.0.0.1:1234".parse().unwrap();
        assert!(relay.decode(&mut packet));
        assert_eq!(packet.dst_addr, "192.0.2.1:53".parse().unwrap());
        assert_eq!(packet.data.as_ref(), &[42]);
    }

    #[tokio::test]
    async fn vectored_send_preserves_datagram_boundaries_and_addresses() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = receiver.local_addr().unwrap();
        let mut framed = InboundUdp::new(socket, peer.ip()).unwrap();
        let addresses = [
            SocksAddr::from((Ipv4Addr::LOCALHOST, 53)),
            SocksAddr::from((Ipv6Addr::LOCALHOST, 443)),
            SocksAddr::try_from(("example.org".to_owned(), 123)).unwrap(),
        ];
        for addr in addresses {
            for len in [0, 1, 8000] {
                let payload = Bytes::from(vec![0x5a; len]);
                framed
                    .send(UdpPacket::new(payload.clone(), addr.clone(), peer.into()))
                    .await
                    .unwrap();
                let mut wire = vec![0; 65535];
                let n = receiver.recv(&mut wire).await.unwrap();
                let (decoded_addr, offset) =
                    Socks5UDPCodec::decode_header(&wire[..n]).unwrap();
                assert_eq!(decoded_addr, addr);
                assert_eq!(&wire[offset..n], payload.as_ref());
            }
        }
        framed.close().await.unwrap();
    }

    #[tokio::test]
    async fn pending_payload_survives_readiness_wait_and_rejects_overwrite() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = receiver.local_addr().unwrap();
        let mut framed = InboundUdp::new(socket, peer.ip()).unwrap();
        let payload = Bytes::from(vec![0x42; 1000]);
        let ptr = payload.as_ptr();
        let addr = SocksAddr::from(peer);
        Pin::new(&mut framed)
            .start_send(UdpPacket::new(payload, addr.clone(), peer.into()))
            .unwrap();
        assert_eq!(framed.pending.as_ref().unwrap().0.as_ptr(), ptr);
        assert!(
            Pin::new(&mut framed)
                .start_send(UdpPacket::new(Bytes::new(), addr, peer.into()))
                .is_err()
        );
        framed.flush().await.unwrap();
        let mut wire = [0; 2048];
        let n = receiver.recv(&mut wire).await.unwrap();
        assert_eq!(&wire[n - 1000..n], &[0x42; 1000]);
        assert!(framed.pending.is_none());
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use futures::future::poll_fn;
    use tokio::time::{timeout, Duration};

    #[tokio::test]
    async fn batch_only_decodes_appended_packets() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = socket.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut inbound = InboundUdp::new(socket, client.local_addr().unwrap().ip()).unwrap();
        let mut packets = vec![UdpPacket {
            data: Bytes::from_static(b"previous"),
            ..Default::default()
        }];
        client.send_to(&[0], relay).await.unwrap();
        client.send_to(&[0, 0, 0, 1, 192, 0, 2, 1, 0, 53, 42], relay).await.unwrap();
        let receive = poll_fn(|cx| inbound.poll_recv_batch(cx, &mut packets));
        assert_eq!(timeout(Duration::from_secs(2), receive).await.unwrap(), Some(()));
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].data.as_ref(), b"previous");
        assert_eq!(packets[1].data.as_ref(), &[42]);
    }

    #[tokio::test]
    async fn inbound_preserves_batch_request_and_reply_addresses() {
        timeout(Duration::from_secs(3), async {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let relay = socket.local_addr().unwrap();
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut inbound = InboundUdp::new(socket, client.local_addr().unwrap().ip()).unwrap();
            let mut expected = Vec::new();
            for (address, data) in [("192.0.2.1:53", b"".as_slice()), ("[2001:db8::1]:443", b"ipv6"), ("example.test:123", b"domain")] {
                let address: SocksAddr = address.parse().unwrap();
                let mut wire = BytesMut::new();
                Socks5UDPCodec.encode((Bytes::copy_from_slice(data), address), &mut wire).unwrap();
                client.send_to(&wire, relay).await.unwrap();
                expected.push(wire.freeze());
            }
            let mut incoming = Vec::new();
            let mut replies = PacketBatch::default();
            let mut count = 0;
            while count < 3 {
                assert!(poll_fn(|cx| inbound.poll_recv_batch(cx, &mut incoming)).await.is_some());
                count += incoming.len();
                for mut packet in incoming.drain(..) {
                    let source = packet.src_addr;
                    packet.src_addr = packet.dst_addr;
                    packet.dst_addr = source;
                    replies.push(packet).unwrap();
                }
            }
            let result = poll_fn(|cx| inbound.poll_send_batch(cx, &mut replies)).await;
            #[cfg(target_os = "linux")]
            assert_eq!(result.sent, 3);
            assert!(result.error.is_none());
            for _ in 0..result.sent { replies.complete(); }
            while !replies.is_empty() {
                let result = poll_fn(|cx| inbound.poll_send_batch(cx, &mut replies)).await;
                assert!(result.error.is_none());
                for _ in 0..result.sent { replies.complete(); }
            }
            for expected in expected {
                let mut wire = [0; 512];
                let len = client.recv(&mut wire).await.unwrap();
                assert_eq!(&wire[..len], expected.as_ref());
            }
        }).await.unwrap();
    }
}
