use super::InboundStream;
use crate::proxy::datagram::batch::{
    BatchResult, DatagramBatch, PacketBatch, poll_send_stream,
};
use std::{fmt, io, mem::take, pin::Pin, task::{Context, Poll}};
use futures::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite};
use crate::{
    proxy::{datagram::UdpPacket, transport::uot::OutboundDatagramUotV2},
    session::SocksAddr,
};

#[cfg(test)]
const MAX_PACKET_LENGTH: usize = u16::MAX as usize;

/// Inbound direction of the common UoT v2 framing implementation.
pub struct InboundDatagramAnytls<S = InboundStream> {
    inner: OutboundDatagramUotV2<S>,
    source: Option<SocksAddr>,
}

impl<S> fmt::Debug for InboundDatagramAnytls<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundDatagramAnytls").finish()
    }
}

impl InboundDatagramAnytls<InboundStream> {
    pub(super) fn from_stream(
        stream: InboundStream, target: SocksAddr, source: SocksAddr, is_connect: bool,
    ) -> Self {
        let mut datagram = Self::with_mode(stream, target, source, is_connect);
        datagram.inner = datagram.inner.with_chunks(InboundStream::poll_chunk);
        datagram
    }
}

impl<S> InboundDatagramAnytls<S> {
    #[cfg(test)]
    pub fn new(inner: S, target: SocksAddr) -> Self {
        Self { inner: OutboundDatagramUotV2::new(inner, target), source: None }
    }

    pub fn with_mode(inner: S, target: SocksAddr,
        source: SocksAddr, is_connect: bool) -> Self {
        let inner = if is_connect {
            OutboundDatagramUotV2::new(inner, target)
        } else { OutboundDatagramUotV2::packet_mode(inner) };
        Self { inner, source: Some(source) }
    }
}

impl<S: AsyncWrite + Unpin> Sink<UdpPacket> for InboundDatagramAnytls<S> {
    type Error = io::Error;
    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_ready(cx)
    }
    fn start_send(self: Pin<&mut Self>, mut packet: UdpPacket) -> io::Result<()> {
        packet.dst_addr = take(&mut packet.src_addr);
        Pin::new(&mut self.get_mut().inner).start_send(packet)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }
}

impl<S: AsyncRead + Unpin> Stream for InboundDatagramAnytls<S> {
    type Item = UdpPacket;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<UdpPacket>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_next(cx).map(|packet| packet.map(|mut packet| {
            if let Some(source) = &this.source { packet.src_addr = source.clone(); }
            packet
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::AnyStream;
    use std::net::SocketAddr;
    use futures::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    fn make_peer_addr() -> SocksAddr {
        SocksAddr::try_from(("127.0.0.1".to_owned(), 9999u16)).unwrap()
    }

    fn make_packet(data: Vec<u8>) -> UdpPacket {
        let addr = make_peer_addr();
        UdpPacket {
            data: bytes::Bytes::from(data),
            src_addr: addr.clone(),
            dst_addr: addr,
            inbound_user: None,
        }
    }

    /// Helper: encode a single packet in wire format `u16(len) | payload`.
    fn encode_wire(payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(2 + payload.len());
        v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    // ── Read path ────────────────────────────────────────────────────────────

    /// `\x00\x05hello` → `UdpPacket { data: b"hello" }`.
    #[tokio::test]
    async fn test_read_normal_packet() {
        let (mut client_side, server_side) = duplex(4096);
        let peer_addr = make_peer_addr();
        let mut datagram = InboundDatagramAnytls::new(
            AnyStream::new(server_side),
            peer_addr.clone(),
        );

        client_side.write_all(&encode_wire(b"hello")).await.unwrap();
        // Close the client end so poll_next can return None after the packet.
        drop(client_side);

        let pkt = datagram.next().await.expect("expected one packet");
        assert_eq!(pkt.data.as_ref(), b"hello");
        assert_eq!(pkt.src_addr, peer_addr);
        assert_eq!(pkt.dst_addr, peer_addr);
        assert!(pkt.inbound_user.is_none());

        assert!(datagram.next().await.is_none(), "expected EOF");
    }

    /// `\x00\x00` (zero-length) → `UdpPacket { data: [] }` — must NOT be
    /// dropped. This was a bug-fix regression case.
    #[tokio::test]
    async fn test_read_zero_length_packet() {
        let (mut client_side, server_side) = duplex(4096);
        let peer_addr = make_peer_addr();
        let mut datagram =
            InboundDatagramAnytls::new(AnyStream::new(server_side), peer_addr);

        client_side.write_all(&[0x00, 0x00]).await.unwrap();
        drop(client_side);

        let pkt = datagram
            .next()
            .await
            .expect("zero-length packet must not be None");
        assert!(
            pkt.data.is_empty(),
            "zero-length packet must yield empty data, got {:?}",
            pkt.data
        );
    }

    /// Two packets concatenated in the stream → both returned in order.
    #[tokio::test]
    async fn test_read_two_consecutive_packets() {
        let (mut client_side, server_side) = duplex(4096);
        let peer_addr = make_peer_addr();
        let mut datagram =
            InboundDatagramAnytls::new(AnyStream::new(server_side), peer_addr);

        let mut wire = encode_wire(b"first");
        wire.extend(encode_wire(b"second"));
        client_side.write_all(&wire).await.unwrap();
        drop(client_side);

        let pkt1 = datagram.next().await.expect("expected first packet");
        assert_eq!(pkt1.data.as_ref(), b"first");

        let pkt2 = datagram.next().await.expect("expected second packet");
        assert_eq!(pkt2.data.as_ref(), b"second");

        assert!(
            datagram.next().await.is_none(),
            "expected EOF after two packets"
        );
    }

    /// EOF on inner stream → `poll_next` returns `None`.
    #[tokio::test]
    async fn test_read_eof_returns_none() {
        let (client_side, server_side) = duplex(4096);
        let mut datagram = InboundDatagramAnytls::new(
            AnyStream::new(server_side),
            make_peer_addr(),
        );

        drop(client_side); // immediate EOF

        assert!(
            datagram.next().await.is_none(),
            "EOF on inner stream must yield None"
        );
    }

    // ── Write path (Sink) ─────────────────────────────────────────────────────

    /// Sending `UdpPacket { data: b"hello" }` writes `\x00\x05hello` to the
    /// inner stream.
    #[tokio::test]
    async fn test_write_normal_packet() {
        let (mut client_side, server_side) = duplex(4096);
        let peer_addr = make_peer_addr();
        let mut datagram = InboundDatagramAnytls::new(
            AnyStream::new(server_side),
            peer_addr.clone(),
        );

        datagram.send(make_packet(b"hello".to_vec())).await.unwrap();

        let mut buf = vec![0u8; 7];
        client_side.read_exact(&mut buf).await.unwrap();

        assert_eq!(
            &buf[..2],
            &[0x00, 0x05],
            "length prefix should be 5 (big-endian)"
        );
        assert_eq!(&buf[2..], b"hello", "payload mismatch");
    }

    /// Sending an empty payload writes exactly `\x00\x00` to the inner stream.
    #[tokio::test]
    async fn test_write_empty_packet() {
        let (mut client_side, server_side) = duplex(4096);
        let peer_addr = make_peer_addr();
        let mut datagram = InboundDatagramAnytls::new(
            AnyStream::new(server_side),
            peer_addr.clone(),
        );

        datagram.send(make_packet(vec![])).await.unwrap();

        let mut buf = vec![0u8; 2];
        client_side.read_exact(&mut buf).await.unwrap();
        assert_eq!(
            &buf,
            &[0x00, 0x00],
            "empty packet must produce two zero bytes"
        );
    }

    /// A payload larger than `u16::MAX` bytes must produce an error — not a
    /// silent truncation or panic.
    #[tokio::test]
    async fn test_write_oversized_packet_returns_error() {
        let (_client_side, server_side) = duplex(4096);
        let peer_addr = make_peer_addr();
        let mut datagram = InboundDatagramAnytls::new(
            AnyStream::new(server_side),
            peer_addr.clone(),
        );

        let oversized = vec![0u8; MAX_PACKET_LENGTH + 1];
        let result = datagram.send(make_packet(oversized)).await;

        assert!(
            result.is_err(),
            "sending a payload > u16::MAX must return an error"
        );
        let err = result.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// Verify the round-trip: write a packet, read the wire bytes back, decode
    /// them manually.
    #[tokio::test]
    async fn test_write_then_read_wire_bytes() {
        let (mut client_side, server_side) = duplex(4096);
        let peer_addr = make_peer_addr();
        let mut datagram = InboundDatagramAnytls::new(
            AnyStream::new(server_side),
            peer_addr.clone(),
        );

        let payload = b"round-trip";
        datagram.send(make_packet(payload.to_vec())).await.unwrap();

        // Read the raw bytes from the other end and verify the framing.
        let expected_len = payload.len();
        let mut buf = vec![0u8; 2 + expected_len];
        client_side.read_exact(&mut buf).await.unwrap();

        let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        assert_eq!(
            len, expected_len,
            "decoded length must match payload length"
        );
        assert_eq!(&buf[2..], payload, "decoded payload must match");
    }
    #[tokio::test]
    async fn packet_mode_preserves_client_target_and_unsolicited_reply() {
        let (client, server) = duplex(128);
        let source: SocksAddr = "127.0.0.1:12345".parse::<SocketAddr>().unwrap().into();
        let mut inbound = InboundDatagramAnytls::with_mode(
            AnyStream::new(server), SocksAddr::any_ipv4(), source.clone(), false,
        );
        let mut outbound = OutboundDatagramUotV2::packet_mode(AnyStream::new(client));
        for host in ["example.com", "192.0.2.1", "2001:db8::1"] {
            let target = SocksAddr::try_from((host.to_owned(), 53)).unwrap();
            let mut packet = make_packet(b"request".to_vec());
            packet.dst_addr = target.clone();
            outbound.send(packet).await.unwrap();
            let packet = inbound.next().await.unwrap();
            assert_eq!(packet.src_addr, source);
            assert_eq!(packet.dst_addr, target);
        }
        let peer = SocksAddr::try_from(("192.0.2.3".to_owned(), 9000)).unwrap();
        let mut reply = make_packet(b"unsolicited".to_vec());
        reply.src_addr = peer.clone();
        reply.dst_addr = source;
        inbound.send(reply).await.unwrap();
        let reply = outbound.next().await.unwrap();
        assert_eq!(reply.src_addr, peer);
        assert_eq!(&reply.data[..], b"unsolicited");
    }

}

impl<S: AsyncRead + AsyncWrite + Unpin> DatagramBatch for InboundDatagramAnytls<S> {
    fn poll_send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch) -> Poll<BatchResult> {
        if self.inner.use_single_writer(batch) {
            return poll_send_stream(self, cx, batch);
        }
        self.inner.poll_send_batch_with_addr(cx, batch, |packet| &packet.src_addr)
    }
    fn poll_recv_batch(&mut self, cx: &mut Context<'_>, packets: &mut Vec<UdpPacket>) -> Poll<Option<()>> {
        let start = packets.len();
        let result = self.inner.poll_recv_batch(cx, packets);
        if let Some(source) = &self.source {
            for packet in &mut packets[start..] { packet.src_addr = source.clone(); }
        }
        result
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use crate::proxy::AnyStream;
    use bytes::Bytes;
    use futures::{future::poll_fn, task::noop_waker_ref};
    use tokio::io::{duplex, AsyncReadExt};

    #[tokio::test]
    async fn pending_single_batch_maps_source_once() {
        let source: SocksAddr = "1.1.1.1:53".parse().unwrap();
        let (writer, mut reader) = duplex(1);
        let mut datagram = InboundDatagramAnytls::new(AnyStream::new(writer), source.clone());
        let mut batch = PacketBatch::default();
        batch.push(UdpPacket { data: Bytes::from_static(b"reply"), src_addr: source, ..Default::default() }).unwrap();
        let mut cx = Context::from_waker(noop_waker_ref());
        assert!(datagram.poll_send_batch(&mut cx, &mut batch).is_pending());
        assert!(datagram.poll_send_batch(&mut cx, &mut batch).is_pending());
        let send = poll_fn(|cx| datagram.poll_send_batch(cx, &mut batch));
        let receive = async {
            let mut wire = [0; 7];
            reader.read_exact(&mut wire).await.unwrap();
            assert_eq!(&wire, b"\x00\x05reply");
        };
        let (result, ()) = tokio::join!(send, receive);
        assert_eq!(result.sent, 1);
        assert!(result.error.is_none());
    }

    #[tokio::test]
    async fn pending_multi_batch_preserves_batch_dst_addr_and_encodes_src_addr() {
        let source_a: SocksAddr = "example.com:53".parse().unwrap();
        let source_b: SocksAddr = "8.8.8.8:5353".parse().unwrap();
        let original_dst = SocksAddr::any_ipv4();
        let (writer, reader) = duplex(8);
        let mut datagram = InboundDatagramAnytls::with_mode(
            AnyStream::new(writer),
            SocksAddr::any_ipv4(),
            SocksAddr::any_ipv4(),
            false,
        );
        let mut batch = PacketBatch::default();
        batch.push(UdpPacket {
            data: Bytes::from_static(b"first"),
            src_addr: source_a.clone(),
            dst_addr: original_dst.clone(),
            inbound_user: None,
        }).unwrap();
        batch.push(UdpPacket {
            data: Bytes::from_static(b"second"),
            src_addr: source_b.clone(),
            dst_addr: original_dst.clone(),
            inbound_user: None,
        }).unwrap();

        let mut cx = Context::from_waker(noop_waker_ref());
        assert!(datagram.poll_send_batch(&mut cx, &mut batch).is_pending());
        // Re-entering poll_send_batch after Pending does not mutate packets in batch.
        assert!(datagram.poll_send_batch(&mut cx, &mut batch).is_pending());
        assert!(batch.packets().all(|pkt| pkt.dst_addr == original_dst));

        let send = poll_fn(|cx| datagram.poll_send_batch(cx, &mut batch));
        let receive = async {
            let mut out = InboundDatagramAnytls::with_mode(
                AnyStream::new(reader),
                SocksAddr::any_ipv4(),
                SocksAddr::any_ipv4(),
                false,
            );
            use futures::StreamExt;
            let p1 = out.next().await.unwrap();
            let p2 = out.next().await.unwrap();
            (p1, p2)
        };
        let (result, (p1, p2)) = tokio::join!(send, receive);
        assert_eq!(result.sent, 2);
        assert!(result.error.is_none());
        assert_eq!(p1.dst_addr, source_a);
        assert_eq!(&p1.data[..], b"first");
        assert_eq!(p2.dst_addr, source_b);
        assert_eq!(&p2.data[..], b"second");
    }

    #[tokio::test]
    async fn partial_batch_error_preserves_suffix_src_addr_retry() {
        let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
        let mismatch: SocksAddr = "9.9.9.9:53".parse().unwrap();
        let (writer, reader) = duplex(1024);
        let mut datagram = InboundDatagramAnytls::with_mode(
            AnyStream::new(writer),
            target.clone(),
            SocksAddr::any_ipv4(),
            true,
        );
        let mut batch = PacketBatch::default();
        batch.push(UdpPacket {
            data: Bytes::from_static(b"ok1"),
            src_addr: target.clone(),
            ..Default::default()
        }).unwrap();
        // Mismatched src_addr in connect mode triggers validation error during prepare.
        batch.push(UdpPacket {
            data: Bytes::from_static(b"bad2"),
            src_addr: mismatch,
            ..Default::default()
        }).unwrap();
        batch.push(UdpPacket {
            data: Bytes::from_static(b"ok3"),
            src_addr: target.clone(),
            ..Default::default()
        }).unwrap();

        let send_first = poll_fn(|cx| datagram.poll_send_batch(cx, &mut batch)).await;
        assert_eq!(send_first.sent, 1);
        assert!(!send_first.fatal);
        assert!(send_first.error.is_some());

        // Complete the sent prefix and the failed middle packet, leaving the suffix.
        batch.complete();
        batch.complete();
        let send_suffix = poll_fn(|cx| datagram.poll_send_batch(cx, &mut batch)).await;
        assert_eq!(send_suffix.sent, 1);
        assert!(send_suffix.error.is_none());
        batch.complete();
        drop(datagram);

        let mut out = InboundDatagramAnytls::with_mode(
            AnyStream::new(reader),
            target.clone(),
            SocksAddr::any_ipv4(),
            true,
        );
        use futures::StreamExt;
        let p1 = out.next().await.unwrap();
        let p3 = out.next().await.unwrap();
        assert_eq!(p1.dst_addr, target);
        assert_eq!(&p1.data[..], b"ok1");
        assert_eq!(p3.dst_addr, target);
        assert_eq!(&p3.data[..], b"ok3");
    }
}

#[cfg(test)]
mod chunk_tests {
    use super::*;
    use bytes::Bytes;
    use futures::StreamExt;
    use tokio::{io::AsyncReadExt, sync::mpsc};
    use tokio_util::sync::CancellationToken;

    fn stream() -> (mpsc::Sender<Bytes>, InboundStream) {
        let (tx, rx) = mpsc::channel(32);
        let (out, _) = mpsc::channel(1);
        (tx, InboundStream::new(1, rx, out, CancellationToken::new()))
    }

    #[tokio::test]
    async fn chunk_after_request_shares_storage_and_preserves_following_packet() {
        let (tx, mut stream) = stream();
        let wire = Bytes::from_static(b"prefix\x00\x03one\x00\x03two");
        tx.send(wire.clone()).await.unwrap();
        drop(tx);
        let mut prefix = [0; 6];
        stream.read_exact(&mut prefix).await.unwrap();
        let mut input = InboundDatagramAnytls::from_stream(
            stream, SocksAddr::any_ipv4(), SocksAddr::any_ipv4(), true,
        );
        let first = input.next().await.unwrap();
        let second = input.next().await.unwrap();
        assert!(input.next().await.is_none());
        assert_eq!(first.data.as_ptr(), wire[8..].as_ptr());
        assert_eq!(second.data.as_ptr(), wire[13..].as_ptr());
        assert_eq!(first.data, b"one"[..]);
        assert_eq!(second.data, b"two"[..]);
    }

    #[tokio::test]
    async fn fragmented_domain_payload_and_empty_packet_at_every_split() {
        let wire = Bytes::from_static(
            b"\x02\x03abc\x00\x35\x00\x03one\x00\x7f\x00\x00\x01\x00\x35\x00\x00",
        );
        for split in 1..wire.len() {
            let (tx, stream) = stream();
            tx.send(wire.slice(..split)).await.unwrap();
            tx.send(wire.slice(split..)).await.unwrap();
            drop(tx);
            let mut input = InboundDatagramAnytls::from_stream(
                stream, SocksAddr::any_ipv4(), SocksAddr::any_ipv4(), false,
            );
            let first = input.next().await.unwrap();
            assert_eq!(first.dst_addr, SocksAddr::domain_name("abc", 53));
            assert_eq!(first.data, b"one"[..]);
            let second = input.next().await.unwrap();
            assert_eq!(second.dst_addr, "127.0.0.1:53".parse().unwrap());
            assert!(second.data.is_empty());
            assert!(input.next().await.is_none());
            assert!(input.inner.read_error_handle().get().is_none());
        }
    }
}
