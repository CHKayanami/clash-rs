use super::*;
use super::super::replies;
use tokio::sync::mpsc;
use std::{io, pin::Pin, sync::{Arc, atomic::{AtomicUsize, Ordering}}};
use bytes::Bytes;
use futures::{Sink, Stream, future::poll_fn, task::{ArcWake, noop_waker_ref, waker}};
use crate::proxy::ProxyStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{timeout, Duration};

struct TestDatagram {
    incoming: mpsc::Receiver<UdpPacket>,
    permits: mpsc::Receiver<()>,
    sent: mpsc::UnboundedSender<UdpPacket>,
    pending: Option<UdpPacket>,
    attempts: Arc<AtomicUsize>,
    fail_first: bool,
}
impl Stream for TestDatagram {
    type Item = UdpPacket;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<UdpPacket>> {
        self.incoming.poll_recv(cx)
    }
}
impl Sink<UdpPacket> for TestDatagram {
    type Error = io::Error;
    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        assert!(self.pending.is_none()); Poll::Ready(Ok(()))
    }
    fn start_send(mut self: Pin<&mut Self>, packet: UdpPacket) -> io::Result<()> {
        assert!(self.pending.is_none());
        self.attempts.fetch_add(1, Ordering::Relaxed);
        self.pending = Some(packet); Ok(())
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending.is_none() { return Poll::Ready(Ok(())); }
        match self.permits.poll_recv(cx) {
            Poll::Ready(Some(())) => {
                let packet = self.pending.take().unwrap();
                if self.fail_first {
                    self.fail_first = false;
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, "bad reply")));
                }
                self.sent.send(packet).unwrap(); Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}
impl DatagramBatch for TestDatagram {}

#[tokio::test]
async fn interrupted_batch_resumes_in_order_without_polling_the_socket() {
    let (tx, incoming) = mpsc::channel(4);
    let (permit_tx, permits) = mpsc::channel(1);
    let (sent, mut received) = mpsc::unbounded_channel();
    let (reply_tx, replies) = replies::channel(4);
    let mut input = InboundIo::new(TestDatagram {
        incoming, permits, sent, pending: None,
        attempts: Arc::new(AtomicUsize::new(0)), fail_first: false,
    }, replies);
    for index in 0..4 {
        tx.try_send(UdpPacket {
            data: Bytes::from(vec![index]),
            src_addr: "[::ffff:127.0.0.1]:53".parse().unwrap(),
            ..Default::default()
        }).unwrap();
    }
    drop(tx);
    poll_fn(|cx| input.poll_batch(cx)).await.unwrap();
    let first = input.packets().next().unwrap();
    assert_eq!(first.src_addr, "127.0.0.1:53".parse::<SocksAddr>().unwrap());
    assert_eq!(first.data[0], 0);
    reply_tx.send(UdpPacket { data: Bytes::from_static(b"reply"), ..Default::default() }).await.unwrap();
    permit_tx.try_send(()).unwrap();
    poll_fn(|cx| input.poll_batch(cx)).await.unwrap();
    assert_eq!(received.try_recv().unwrap().data, b"reply"[..]);
    let rest: Vec<_> = input.packets().map(|packet| packet.data[0]).collect();
    assert_eq!(rest, [1, 2, 3]);
    assert!(poll_fn(|cx| input.poll_batch(cx)).await.is_none());
}

#[tokio::test]
async fn blocked_reply_preserves_reads_and_resumes_without_new_input() {
    timeout(Duration::from_secs(3), async {
        let (incoming_tx, incoming) = mpsc::channel(4);
        let (permits_tx, permits) = mpsc::channel(4);
        let (sent, mut received) = mpsc::unbounded_channel();
        let attempts = Arc::new(AtomicUsize::new(0));
        let (reply_tx, reply_rx) = replies::channel(4);
        let mut io = InboundIo::new(TestDatagram { incoming, permits, sent,
            pending: None, fail_first: false, attempts: attempts.clone() }, reply_rx);
        reply_tx.send(UdpPacket { data: Bytes::from_static(b"reply"), ..Default::default() }).await.unwrap();
        let mut cx = Context::from_waker(noop_waker_ref());
        assert!(io.poll_recv_batch(&mut cx, &mut Vec::new()).is_pending());
        assert!(io.poll_recv_batch(&mut cx, &mut Vec::new()).is_pending());
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        incoming_tx.send(UdpPacket { data: Bytes::from_static(b"request"), ..Default::default() }).await.unwrap();
        let mut packets = Vec::new();
        poll_fn(|cx| io.poll_recv_batch(cx, &mut packets)).await.unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].data, b"request"[..]);
        // Keep the input open but idle. Only a write readiness notification
        // may wake the owner; no additional incoming packet is available.
        let owner = tokio::spawn(async move {
            packets.clear();
            poll_fn(|cx| io.poll_recv_batch(cx, &mut packets)).await
        });
        permits_tx.send(()).await.unwrap();
        assert_eq!(received.recv().await.unwrap().data, b"reply"[..]);
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        drop(incoming_tx);
        assert!(owner.await.unwrap().is_none());
        reply_tx.closed().await;
    }).await.unwrap();
}

#[tokio::test]
async fn reply_only_batches_keep_progressing_and_drop_on_cancellation() {
    timeout(Duration::from_secs(3), async {
        let (incoming_tx, incoming) = mpsc::channel(1);
        let (permits_tx, permits) = mpsc::channel(64);
        let (sent, mut received) = mpsc::unbounded_channel();
        let (reply_tx, reply_rx) = replies::channel(64);
        let mut io = InboundIo::new(TestDatagram { incoming, permits, sent,
            pending: None, fail_first: false, attempts: Arc::new(AtomicUsize::new(0)) }, reply_rx);
        // Cross both the packet-count and payload-byte batch boundaries.
        for index in 0..32 {
            reply_tx.send(UdpPacket { data: Bytes::from(vec![index; 8192]), ..Default::default() }).await.unwrap();
            permits_tx.send(()).await.unwrap();
        }
        let owner = tokio::spawn(async move {
            let mut packets = Vec::new();
            poll_fn(|cx| io.poll_recv_batch(cx, &mut packets)).await
        });
        for index in 0..32 {
            assert_eq!(received.recv().await.unwrap().data, Bytes::from(vec![index; 8192]));
        }
        owner.abort();
        assert!(owner.await.unwrap_err().is_cancelled());
        incoming_tx.closed().await;
        reply_tx.closed().await;
    }).await.unwrap();
}

#[tokio::test]
async fn failed_reply_does_not_discard_suffix_or_block_reads() {
    timeout(Duration::from_secs(3), async {
        let (incoming_tx, incoming) = mpsc::channel(1);
        let (permits_tx, permits) = mpsc::channel(2);
        let (sent, mut received) = mpsc::unbounded_channel();
        let (reply_tx, reply_rx) = replies::channel(2);
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut io = InboundIo::new(TestDatagram { incoming, permits, sent,
            pending: None, fail_first: true, attempts: attempts.clone() }, reply_rx);
        for payload in [b"bad".as_slice(), b"good"] {
            reply_tx.send(UdpPacket { data: Bytes::copy_from_slice(payload), ..Default::default() }).await.unwrap();
            permits_tx.send(()).await.unwrap();
        }
        incoming_tx.send(UdpPacket { data: Bytes::from_static(b"request"), ..Default::default() }).await.unwrap();
        let mut packets = Vec::new();
        poll_fn(|cx| io.poll_recv_batch(cx, &mut packets)).await.unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].data, b"request"[..]);
        let owner = tokio::spawn(async move {
            packets.clear();
            poll_fn(|cx| io.poll_recv_batch(cx, &mut packets)).await
        });
        assert_eq!(received.recv().await.unwrap().data, b"good"[..]);
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        drop(incoming_tx);
        assert!(owner.await.unwrap().is_none());
    }).await.unwrap();
}

struct WakeCount(AtomicUsize);
impl ArcWake for WakeCount {
    fn wake_by_ref(this: &Arc<Self>) { this.0.fetch_add(1, Ordering::Relaxed); }
}

#[tokio::test]
async fn idle_reply_writer_subscribes_to_next_reply_without_self_waking() {
    let (_incoming_tx, incoming) = mpsc::channel(1);
    let (permits_tx, permits) = mpsc::channel(2);
    let (sent, mut received) = mpsc::unbounded_channel();
    let (reply_tx, reply_rx) = replies::channel(2);
    let mut io = InboundIo::new(TestDatagram { incoming, permits, sent, pending: None,
        fail_first: false, attempts: Arc::new(AtomicUsize::new(0)) }, reply_rx);
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = waker(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    for _ in 0..2 {
        reply_tx.send(UdpPacket::default()).await.unwrap();
        permits_tx.send(()).await.unwrap();
        // Ignore the legitimate channel/readiness notification before polling.
        wakes.0.store(0, Ordering::Relaxed);
        assert!(io.poll_recv_batch(&mut cx, &mut Vec::new()).is_pending());
        assert!(received.try_recv().is_ok());
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    }
    reply_tx.send(UdpPacket::default()).await.unwrap();
    assert!(wakes.0.load(Ordering::Relaxed) > 0, "new reply must wake the subscribed receiver");
}

struct FailedStream(Arc<AtomicUsize>);
impl ProxyStream for FailedStream {}
impl AsyncRead for FailedStream {
    fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for FailedStream {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if self.0.fetch_add(1, Ordering::Relaxed) == 0 { Poll::Ready(Ok(data.len().min(1))) }
        else { Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, "write failed mid-frame"))) }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> { Poll::Ready(Ok(())) }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> { Poll::Ready(Ok(())) }
}

#[tokio::test]
async fn stream_write_failure_terminates_single_and_multi_packet_replies() {
    use crate::proxy::{AnyStream, transport::uot::OutboundDatagramUotV2};
    for count in [1, 2] {
        let calls = Arc::new(AtomicUsize::new(0));
        let datagram = OutboundDatagramUotV2::packet_mode(AnyStream::dynamic(FailedStream(calls.clone())));
        let (reply_tx, reply_rx) = replies::channel(4);
        for _ in 0..count { reply_tx.send(UdpPacket::default()).await.unwrap(); }
        let mut io = InboundIo::new(datagram, reply_rx);
        let mut cx = Context::from_waker(noop_waker_ref());
        io.packets.push(UdpPacket::default());
        assert_eq!(io.poll_batch(&mut cx), Poll::Ready(None));
        let remaining = io.sending.len();
        assert!(matches!(io.poll_recv_batch(&mut cx, &mut Vec::new()), Poll::Ready(None)));
        assert_eq!(io.sending.len(), remaining, "terminal writer must not retry its suffix");
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert!(reply_tx.is_closed());
    }
}

#[tokio::test]
async fn socks_ipv4_association_survives_control_data_until_eof() {
    use super::super::tests::test_dispatcher;
    use crate::{
        common::auth::PlainAuthenticator,
        proxy::{
            OutboundType, socks::inbound::handle_tcp,
            utils::{ToCanonical, try_create_dualstack_tcplistener},
        },
    };
    use std::net::Ipv4Addr;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UdpSocket},
    };

    timeout(Duration::from_secs(5), async {
        let listener = try_create_dualstack_tcplistener("[::]:0".parse().unwrap()).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
        let (server, peer) = listener.accept().await.unwrap();
        let handler = tokio::spawn(handle_tcp(
            server, peer.to_canonical(), test_dispatcher(OutboundType::Direct).await,
            Arc::new(PlainAuthenticator::new(vec![])), None,
        ));
        // Pipeline a control byte after the UDP_ASSOCIATE request.
        client.write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0, 42]).await.unwrap();
        let mut reply = [0; 12];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..10], &[5, 0, 5, 0, 0, 1, 127, 0, 0, 1]);
        let relay_port = u16::from_be_bytes([reply[10], reply[11]]);
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut wire = vec![0, 0, 0];
        SocksAddr::Ip(target.local_addr().unwrap()).write_buf(&mut wire);
        wire.extend_from_slice(b"test");
        sender.send_to(&wire, (Ipv4Addr::LOCALHOST, relay_port)).await.unwrap();
        let mut buf = [0; 32];
        let (n, src) = target.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"test");
        target.send_to(&buf[..n], src).await.unwrap();
        let n = sender.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], wire);
        client.shutdown().await.unwrap();
        handler.await.unwrap().unwrap();
    }).await.unwrap();
}
