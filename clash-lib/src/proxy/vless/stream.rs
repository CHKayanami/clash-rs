use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, BufMut, BytesMut};
use futures::ready;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::{debug, error};
use uuid::Uuid;

use crate::{
    proxy::{AnyStream, ProxyStream},
    session::SocksAddr,
};

const VLESS_VERSION: u8 = 0;
// Protobuf field 1 (length-delimited), followed by the fixed flow name.
const VISION_ADDON: &[u8] = b"\x0a\x10xtls-rprx-vision";

/// Largest partial ClientHello we will hold before sending the handshake
/// anyway: a maximum-size TLS record (16384) plus its 5-byte header.
const MAX_BUFFERED_CLIENT_HELLO: usize = 5 + 16384;
pub(crate) const VLESS_COMMAND_TCP: u8 = 1;
pub(crate) const VLESS_COMMAND_MUX: u8 = 3;

enum ResponseState {
    Header([u8; 2]),
    Addon(Box<[u8]>),
    Done,
}

pub struct VlessStream {
    inner: AnyStream,
    handshake_sent: bool,
    uuid: Uuid,
    destination: Option<SocksAddr>,
    command: u8,
    vision: bool,
    response_state: ResponseState,
    response_read: usize,
    write_buf: BytesMut,
    first_write_len: Option<usize>,
    client_hello_remaining: usize,
}

impl ProxyStream for VlessStream {
    fn preferred_write_chunk_size(&self) -> Option<usize> {
        match &self.inner {
            AnyStream::VlessEncryption(stream) if self.command == VLESS_COMMAND_TCP && !self.vision => {
                stream.preferred_write_chunk_size()
            }
            _ => None,
        }
    }

    fn needs_handshake(&self) -> bool {
        // This reports whether the header is still available for first-write
        // coalescing. Once started, poll_handshake must be driven to Ready.
        !self.handshake_sent
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures::ready!(self.poll_send_pending_handshake(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }
}

impl VlessStream {
    #[cfg(test)]
    pub(super) fn transport_alpn(&self) -> Option<&[u8]> {
        match &self.inner {
            AnyStream::VlessEncryption(encrypted) => encrypted.transport_alpn(),
            _ => None,
        }
    }

    pub(super) fn new(
        stream: AnyStream, uuid: Uuid, destination: &SocksAddr, command: u8, vision: bool,
    ) -> Self {
        debug!("VLESS stream created for destination: {}", destination);

        Self {
            inner: stream,
            handshake_sent: false,
            uuid,
            destination: (command != VLESS_COMMAND_MUX).then(|| destination.clone()),
            command,
            vision,
            response_state: ResponseState::Header([0; 2]),
            response_read: 0,
            write_buf: BytesMut::new(),
            first_write_len: None,
            client_hello_remaining: 0,
        }
    }

    fn can_write_vectored(&self) -> bool {
        self.handshake_sent
            && self.first_write_len.is_none()
            && self.inner.is_write_vectored()
    }

    fn build_handshake_header(&self, payload_len: usize) -> BytesMut {
        let destination = self.destination.as_ref();
        let destination_len = destination.map_or(0, SocksAddr::size);
        let addon = if self.vision { VISION_ADDON } else { &[] };
        let estimated_len = 1 + 16 + 1 + addon.len() + 1 + destination_len + payload_len;
        let mut buf = BytesMut::with_capacity(estimated_len);

        // VLESS request header:
        // Version (1 byte) + UUID (16 bytes) + Addon length (1 byte)
        // + Addon bytes (variable) + Command (1 byte) + Port (2 bytes)
        // + Address type + Address
        buf.put_u8(VLESS_VERSION);
        buf.put_slice(self.uuid.as_bytes());

        buf.put_u8(addon.len() as u8);
        buf.put_slice(addon);

        buf.put_u8(self.command);

        if let Some(dest) = destination {
            dest.write_to_buf_vmess(&mut buf);
        }
        buf
    }

    fn prepare_first_write(&mut self, buf: &[u8]) -> bool {
        if self.client_hello_remaining == 0 {
            let mut payload_capacity = buf.len();
            if buf.len() >= 5 && buf[..2] == [0x16, 0x03] {
                let expected = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
                if buf.len() < expected && expected <= MAX_BUFFERED_CLIENT_HELLO {
                    self.client_hello_remaining = expected;
                    payload_capacity = expected;
                }
            }
            self.write_buf = self.build_handshake_header(payload_capacity);
        }
        self.write_buf.put_slice(buf);
        self.client_hello_remaining = self.client_hello_remaining.saturating_sub(buf.len());
        if self.client_hello_remaining != 0
            && let Some(dest) = &self.destination
        {
            debug!(
                "VLESS buffering partial TLS ClientHello ({} bytes remaining) for destination: {}",
                self.client_hello_remaining, dest,
            );
        }
        self.client_hello_remaining == 0
    }

    fn poll_send_pending_handshake(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.handshake_sent {
            return Poll::Ready(Ok(()));
        }

        if self.write_buf.is_empty() {
            self.write_buf = self.build_handshake_header(0);
        }
        self.client_hello_remaining = 0;

        let Self {
            inner, write_buf, ..
        } = self;
        while !write_buf.is_empty() {
            let n =
                futures::ready!(Pin::new(&mut *inner).poll_write(cx, write_buf))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write VLESS handshake",
                )));
            }
            write_buf.advance(n);
        }
        *write_buf = BytesMut::new();

        self.destination = None;
        self.handshake_sent = true;
        debug!("VLESS handshake sent");
        Poll::Ready(Ok(()))
    }
}

fn poll_response_bytes(
    inner: &mut AnyStream, cx: &mut Context<'_>, bytes: &mut [u8], read: &mut usize,
) -> Poll<io::Result<()>> {
    while *read < bytes.len() {
        let mut buf = ReadBuf::new(&mut bytes[*read..]);
        ready!(Pin::new(&mut *inner).poll_read(cx, &mut buf))?;
        if buf.filled().is_empty() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected eof")));
        }
        *read += buf.filled().len();
    }
    Poll::Ready(Ok(()))
}

impl AsyncRead for VlessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if let ResponseState::Header(header) = &mut this.response_state {
            ready!(poll_response_bytes(&mut this.inner, cx, header, &mut this.response_read))?;
            let [version, addon_len] = *header;
            if version != VLESS_VERSION {
                error!("Invalid VLESS response version: {}", version);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid VLESS response version: {}", version),
                )));
            }
            this.response_read = 0;
            this.response_state = if addon_len == 0 {
                debug!("VLESS handshake completed successfully");
                ResponseState::Done
            } else {
                ResponseState::Addon(vec![0; usize::from(addon_len)].into_boxed_slice())
            };
        }
        if let ResponseState::Addon(addon) = &mut this.response_state {
            ready!(poll_response_bytes(&mut this.inner, cx, addon, &mut this.response_read))?;
            debug!(
                "VLESS additional info received: {} bytes: {:02x?}",
                addon.len(),
                &addon[..addon.len().min(32)],
            );
            this.response_state = ResponseState::Done;
            debug!("VLESS handshake completed successfully");
        }

        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        let this = self.get_mut();

        // If a first write was previously buffered into write_buf (which returned Pending),
        // we must finish flushing the handshake (possibly completed by poll_flush)
        // and return the length of that first write, rather than writing buf again to inner!
        if let Some(first_len) = this.first_write_len {
            futures::ready!(this.poll_send_pending_handshake(cx))?;
            this.first_write_len = None;
            return Poll::Ready(Ok(first_len));
        }

        // An explicit handshake or flush may have started sending a request
        // without consuming any bytes from this write.
        if !this.write_buf.is_empty() && this.client_hello_remaining == 0 {
            futures::ready!(this.poll_send_pending_handshake(cx))?;
        }

        // Send handshake with first write
        if !this.handshake_sent {
            if !this.prepare_first_write(buf) {
                return Poll::Ready(Ok(buf.len()));
            }

            if let Some(dest) = &this.destination {
                debug!("VLESS handshake starting for destination: {}", dest);
            }
            this.first_write_len = Some(buf.len());

            futures::ready!(this.poll_send_pending_handshake(cx))?;
            let len = this.first_write_len.take().unwrap_or(0);
            debug!(
                "VLESS handshake sent with {} bytes of data",
                len
            );
            return Poll::Ready(Ok(len));
        }

        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<Result<usize, io::Error>> {
        let this = self.get_mut();
        if this.can_write_vectored() {
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }
        let first = bufs
            .iter()
            .find(|slice| !slice.is_empty())
            .map_or(&[][..], |slice| &**slice);
        Pin::new(this).poll_write(cx, first)
    }

    fn is_write_vectored(&self) -> bool {
        self.can_write_vectored()
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        // Flush accepted payload, but keep an idle request available for
        // coalescing with the first write (e.g. an HTTP probe).
        if !this.write_buf.is_empty() {
            return this.poll_handshake(cx);
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        futures::ready!(this.poll_send_pending_handshake(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SocksAddr;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncRead, AsyncWrite, BufStream, DuplexStream, ReadBuf};

    const TEST_UUID: Uuid = Uuid::from_u128(0x5415d8e0_df92_3655_afa4_b79de66413f5);

    struct BufferedTransport(BufStream<DuplexStream>);

    impl ProxyStream for BufferedTransport {}

    impl AsyncRead for BufferedTransport {
        fn poll_read(
            mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for BufferedTransport {
        fn poll_write(
            mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    fn dummy_stream() -> AnyStream {
        let (client, _server) = tokio::io::duplex(1024);
        AnyStream::new(client)
    }

    fn tcp_dest() -> SocksAddr {
        "1.2.3.4:80".parse().unwrap()
    }

    #[tokio::test]
    async fn fragmented_client_hello_releases_handshake_buffers() {
        use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

        let (client_io, mut server) = duplex(1024);
        let mut client = VlessStream::new(
            AnyStream::new(client_io),
            TEST_UUID,
            &tcp_dest(), VLESS_COMMAND_TCP, true,
        );
        let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x20];
        hello.resize(37, 0x42);
        client.write_all(&hello[..10]).await.unwrap();
        client.write_all(&hello[10..19]).await.unwrap();
        assert_eq!(&client.write_buf[44..], &hello[..19]);
        client.write_all(&hello[19..]).await.unwrap();
        let mut request = [0; 81]; // Header (44) + complete TLS record (37).
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[44..], hello);
        assert_eq!(client.write_buf.capacity(), 0);
        assert_eq!(client.client_hello_remaining, 0);

        server.write_all(&[0, 3, 1, 2, 3]).await.unwrap();
        server.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        assert!(matches!(client.response_state, ResponseState::Done));
    }

    // A mock stream that limits the first write to 10 bytes and then returns Pending,
    // allowing later writes to succeed normally.
    struct ChunkedStream {
        written: Arc<std::sync::Mutex<Vec<u8>>>,
        write_count: Arc<AtomicUsize>,
        response: Vec<u8>,
        resp_offset: usize,
    }

    impl crate::proxy::ProxyStream for ChunkedStream {}

    impl AsyncRead for ChunkedStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.resp_offset < self.response.len() {
                let to_read = (self.response.len() - self.resp_offset).min(buf.remaining());
                buf.put_slice(&self.response[self.resp_offset..self.resp_offset + to_read]);
                self.resp_offset += to_read;
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ChunkedStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, io::Error>> {
            let cnt = self.write_count.fetch_add(1, Ordering::SeqCst);
            if cnt == 0 {
                // First write writes partial (10 bytes) and returns Ready(Ok(10))
                let n = 10.min(buf.len());
                self.written.lock().unwrap().extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            } else if cnt == 1 {
                // Next poll returns Pending to simulate backpressure
                Poll::Pending
            } else {
                self.written.lock().unwrap().extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    // --- build_handshake_header ---

    #[test]
    fn test_handshake_header_no_flow() {
        let s = VlessStream::new(
            dummy_stream(),
            TEST_UUID,
            &tcp_dest(),
            VLESS_COMMAND_TCP,
            false,
        );
        let hdr = s.build_handshake_header(0);
        // byte 17 (0-indexed) is the addon-length byte
        assert_eq!(hdr[17], 0); // no addon
    }

    #[test]
    fn mux_header_omits_destination() {
        let stream = VlessStream::new(
            dummy_stream(), TEST_UUID, &tcp_dest(), VLESS_COMMAND_MUX, false,
        );
        assert!(stream.destination.is_none());
        let header = stream.build_handshake_header(0);
        assert_eq!(&header[18..], &[VLESS_COMMAND_MUX]);
    }

    #[test]
    fn test_handshake_header_with_flow() {
        let flow = "xtls-rprx-vision";
        let s = VlessStream::new(
            dummy_stream(),
            TEST_UUID,
            &tcp_dest(),
            VLESS_COMMAND_TCP,
            true,
        );
        let hdr = s.build_handshake_header(0);
        let addon_len = hdr[17] as usize;
        assert_eq!(addon_len, 2 + flow.len()); // 18
        let addon = &hdr[18..18 + addon_len];
        assert_eq!(addon[0], 0x0A);
        assert_eq!(addon[1], flow.len() as u8);
        assert_eq!(&addon[2..], flow.as_bytes());
    }

    #[tokio::test]
    async fn test_handshake_flow_success() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_raw, mut server_raw) = tokio::io::duplex(1024);
        let mut client = VlessStream::new(
            AnyStream::new(client_raw),
            TEST_UUID,
            &tcp_dest(),
            VLESS_COMMAND_TCP,
            false,
        );

        // 1. Client writes first data
        let test_data = b"hello world";
        let handle = tokio::spawn(async move {
            client.write_all(test_data).await.unwrap();
            client.flush().await.unwrap();

            // Try reading after writing
            let mut read_buf = vec![0u8; 10];
            let n = client.read(&mut read_buf).await.unwrap();
            assert_eq!(&read_buf[..n], b"response12");
        });

        // 2. Server reads handshake request
        let mut req_buf = vec![0u8; 1024];
        let n = server_raw.read(&mut req_buf).await.unwrap();
        // VLESS header is at least 1 + 16 + 1 + 1 + 2 + 1 + 4 = 26 bytes. Plus "hello world" (11 bytes) = 37 bytes.
        assert!(n >= 37);
        assert_eq!(&req_buf[n - 11..n], b"hello world");

        // 3. Server writes response in chunks
        // Response version (0x00), additional info len (0x04)
        server_raw.write_all(&[0x00]).await.unwrap();
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
        server_raw.write_all(&[0x04]).await.unwrap();
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
        // additional info (4 bytes)
        server_raw
            .write_all(&[0x01, 0x02, 0x03, 0x04])
            .await
            .unwrap();
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
        // actual response data
        server_raw.write_all(b"response12").await.unwrap();

        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_handshake_flow_server_speaks_first() {
        use futures::future::poll_fn;
        use std::time::Duration;
        use tokio::{io::{AsyncReadExt, AsyncWriteExt}, time::timeout};

        let (client_raw, mut server_raw) = tokio::io::duplex(1024);
        let mut client = VlessStream::new(
            AnyStream::dynamic(BufferedTransport(BufStream::new(client_raw))),
            TEST_UUID,
            &tcp_dest(),
            VLESS_COMMAND_TCP,
            false,
        );

        let banner = b"SSH-2.0-OpenSSH_9";

        let client_fut = async {
            assert!(client.needs_handshake());
            poll_fn(|cx| client.poll_handshake(cx)).await.unwrap();
            assert!(!client.needs_handshake());
            let mut read_buf = vec![0u8; banner.len()];
            client.read_exact(&mut read_buf).await.unwrap();
            read_buf
        };

        let server_fut = async {
            let mut req_buf = vec![0u8; 1024];
            let n = server_raw.read(&mut req_buf).await.unwrap();
            assert_eq!(n, 26);
            assert_eq!(req_buf[0], VLESS_VERSION);

            server_raw.write_all(&[0x00, 0x00]).await.unwrap();
            server_raw.write_all(banner).await.unwrap();
        };

        let (read_buf, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(client_fut, server_fut)
        }).await.unwrap();
        assert_eq!(&read_buf, banner);
    }

    #[tokio::test]
    async fn test_read_does_not_drive_pending_first_write() {

        let written_bytes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let write_count = Arc::new(AtomicUsize::new(0));

        let mock = ChunkedStream {
            written: written_bytes.clone(),
            write_count: write_count.clone(),
            response: vec![0x00, 0x00], // Valid VLESS response
            resp_offset: 0,
        };

        let mut client = VlessStream::new(
            AnyStream::dynamic(mock),
            TEST_UUID,
            &tcp_dest(),
            VLESS_COMMAND_TCP,
            false,
        );

        let first_payload = b"FIRST_PAYLOAD_TEST_DATA";

        // 1. Initial write: only 10 bytes written, returns Pending
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let res1 = Pin::new(&mut client).poll_write(&mut cx, first_payload);
        assert!(res1.is_pending());

        // A separately polled read must not replace the writer's I/O waker.
        let mut dummy_read_buf = [0u8; 16];
        let mut read_buf = ReadBuf::new(&mut dummy_read_buf);
        let _ = Pin::new(&mut client).poll_read(&mut cx, &mut read_buf);
        assert_eq!(write_count.load(Ordering::SeqCst), 2);

        // A flush finishes the first write, but its retry still has to report
        // the original payload length without sending it again.
        assert!(matches!(Pin::new(&mut client).poll_flush(&mut cx), Poll::Ready(Ok(()))));
        let res2 = Pin::new(&mut client).poll_write(&mut cx, first_payload);
        assert!(res2.is_ready());
        let written_len = res2.map(|r| r.unwrap());
        assert_eq!(written_len, Poll::Ready(first_payload.len()));

        // Verify: first_payload must appear EXACTLY ONCE in written_bytes!
        let total_written = written_bytes.lock().unwrap().clone();
        let payload_occurrences = total_written
            .windows(first_payload.len())
            .filter(|w| *w == first_payload)
            .count();

        assert_eq!(
            payload_occurrences, 1,
            "first_payload must be sent exactly once, but appeared {} times",
            payload_occurrences
        );
    }

    #[test]
    fn write_resumes_handshake_started_by_flush_or_explicit_handshake() {
        let hello_prefix = b"\x16\x03\x01\x00\x20first";
        for buffered in [false, true] {
            for next in [&b"next"[..], &hello_prefix[..]] {
                let written = Arc::new(std::sync::Mutex::new(Vec::new()));
                let transport = ChunkedStream {
                    written: written.clone(),
                    write_count: Arc::new(AtomicUsize::new(0)),
                    response: Vec::new(),
                    resp_offset: 0,
                };
                let mut client = VlessStream::new(
                    AnyStream::dynamic(transport), TEST_UUID,
                    &tcp_dest(), VLESS_COMMAND_TCP, false,
                );
                let header = client.build_handshake_header(0);
                let waker = futures::task::noop_waker();
                let mut cx = Context::from_waker(&waker);
                if buffered {
                    assert!(matches!(
                        Pin::new(&mut client).poll_write(&mut cx, hello_prefix),
                        Poll::Ready(Ok(n)) if n == hello_prefix.len()
                    ));
                    assert!(Pin::new(&mut client).poll_flush(&mut cx).is_pending());
                } else {
                    assert!(client.poll_handshake(&mut cx).is_pending());
                }
                assert!(matches!(
                    Pin::new(&mut client).poll_write(&mut cx, next),
                    Poll::Ready(Ok(n)) if n == next.len()
                ));
                let mut expected = header.to_vec();
                if buffered {
                    expected.extend_from_slice(hello_prefix);
                }
                expected.extend_from_slice(next);
                assert_eq!(*written.lock().unwrap(), expected);
            }
        }
    }

    #[tokio::test]
    async fn idle_read_and_flush_preserve_first_write_coalescing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (raw, mut peer) = tokio::io::duplex(1024);
        let mut client = VlessStream::new(
            AnyStream::new(raw), TEST_UUID,
            &tcp_dest(), VLESS_COMMAND_TCP, false,
        );
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut byte = [0; 1];
        assert!(Pin::new(&mut client).poll_read(&mut cx, &mut ReadBuf::new(&mut byte)).is_pending());
        client.flush().await.unwrap();
        assert!(Pin::new(&mut peer).poll_read(&mut cx, &mut ReadBuf::new(&mut byte)).is_pending());

        client.write_all(b"GET /").await.unwrap();
        let mut request = [0; 31];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[26..], b"GET /");
    }

    #[tokio::test]
    async fn test_shutdown_flushes_pending_first_payload() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_raw, mut server_raw) = tokio::io::duplex(1024);
        let mut client = VlessStream::new(
            AnyStream::new(client_raw),
            TEST_UUID,
            &tcp_dest(),
            VLESS_COMMAND_TCP,
            false,
        );

        // Partial TLS record: indicates 32 bytes of record data (total 37 bytes), but we only write 10 bytes
        let mut partial_tls = vec![0x16, 0x03, 0x01, 0x00, 0x20];
        partial_tls.extend_from_slice(b"12345"); // total 10 bytes

        // 1. poll_write buffers the partial TLS ClientHello
        let n = client.write(&partial_tls).await.unwrap();
        assert_eq!(n, 10);

        // 2. Client shuts down
        client.shutdown().await.unwrap();

        // 3. Server should receive handshake header followed by the 10-byte buffered payload
        let mut server_buf = vec![0u8; 1024];
        let n = server_raw.read(&mut server_buf).await.unwrap();
        // VLESS request header is 26 bytes + 10 bytes payload = 36 bytes
        assert_eq!(n, 36);
        assert_eq!(server_buf[0], VLESS_VERSION);
        assert_eq!(&server_buf[26..36], &partial_tls);
    }

    #[tokio::test]
    async fn test_empty_write_backpressure_does_not_corrupt_handshake() {
        let written_bytes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let write_count = Arc::new(AtomicUsize::new(0));

        let mock = ChunkedStream {
            written: written_bytes.clone(),
            write_count,
            response: vec![0x00, 0x00],
            resp_offset: 0,
        };

        let mut client = VlessStream::new(
            AnyStream::dynamic(mock),
            TEST_UUID,
            &tcp_dest(),
            VLESS_COMMAND_TCP,
            false,
        );

        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);

        // 1. Initial write with empty buffer: generates handshake header, writes partial (10 bytes), returns Pending
        let res1 = Pin::new(&mut client).poll_write(&mut cx, &[]);
        assert!(res1.is_pending());

        // 2. Second poll_write with &[]: must NOT regenerate header or overwrite write_buf!
        let res2 = Pin::new(&mut client).poll_write(&mut cx, &[]);
        assert!(matches!(res2, Poll::Ready(Ok(0))));

        // Verify total written bytes is exactly 1 handshake header (26 bytes), without duplication or truncation
        let total = written_bytes.lock().unwrap().clone();
        assert_eq!(total.len(), 26);
        assert_eq!(total[0], VLESS_VERSION);
    }

    struct VectoredSpyStream {
        written: Arc<std::sync::Mutex<Vec<u8>>>,
        single_calls: Arc<AtomicUsize>,
        vectored_calls: Arc<AtomicUsize>,
        limit: usize,
        pending_once: bool,
    }

    impl VectoredSpyStream {
        fn new(limit: usize, pending_once: bool) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>, Arc<std::sync::Mutex<Vec<u8>>>) {
            let written = Arc::new(std::sync::Mutex::new(Vec::new()));
            let single_calls = Arc::new(AtomicUsize::new(0));
            let vectored_calls = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    written: written.clone(),
                    single_calls: single_calls.clone(),
                    vectored_calls: vectored_calls.clone(),
                    limit,
                    pending_once,
                },
                single_calls,
                vectored_calls,
                written,
            )
        }
    }

    impl ProxyStream for VectoredSpyStream {}

    impl AsyncRead for VectoredSpyStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for VectoredSpyStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.single_calls.fetch_add(1, Ordering::SeqCst);
            if self.pending_once {
                self.pending_once = false;
                return Poll::Pending;
            }
            let n = buf.len().min(self.limit);
            self.written.lock().unwrap().extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.vectored_calls.fetch_add(1, Ordering::SeqCst);
            let mut total = 0;
            let mut guard = self.written.lock().unwrap();
            for slice in bufs {
                let n = slice.len().min(self.limit - total);
                guard.extend_from_slice(&slice[..n]);
                total += n;
                if total == self.limit {
                    break;
                }
            }
            Poll::Ready(Ok(total))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn handshake_releases_domain_destination() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (raw, mut server) = tokio::io::duplex(1024);
        let domain: SocksAddr = "example.org:443".parse().unwrap();
        let mut client = VlessStream::new(
            AnyStream::new(raw),
            TEST_UUID,
            &domain,
            VLESS_COMMAND_TCP,
            false,
        );
        assert!(client.destination.is_some());
        client.write_all(b"GET /").await.unwrap();
        assert!(client.destination.is_none());

        let mut buf = vec![0u8; 64];
        let n = server.read(&mut buf).await.unwrap();
        assert!(buf[..n].ends_with(b"GET /"));
        assert!(buf[..n].windows(b"example.org".len()).any(|w| w == b"example.org"));
    }

    #[test]
    fn vectored_write_forwarded_only_after_handshake_and_first_write() {
        let (spy, single_calls, vectored_calls, written) = VectoredSpyStream::new(1024, false);
        let mut client = VlessStream::new(
            AnyStream::dynamic(spy),
            TEST_UUID,
            &tcp_dest(),
            VLESS_COMMAND_TCP,
            false,
        );
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);

        // Before handshake: must not advertise vectored and fallback handles handshake.
        assert!(!client.is_write_vectored());
        let slices = [IoSlice::new(&[]), IoSlice::new(b"hi")];
        let n = match Pin::new(&mut client).poll_write_vectored(&mut cx, &slices) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("unexpected poll result: {other:?}"),
        };
        assert_eq!(n, 2);
        assert!(client.handshake_sent);
        assert!(client.first_write_len.is_none());
        assert_eq!(single_calls.load(Ordering::SeqCst), 1);
        assert_eq!(vectored_calls.load(Ordering::SeqCst), 0);

        // Now passthrough: vectored writes are advertised and forwarded.
        assert!(client.is_write_vectored());
        let slices = [IoSlice::new(b"ab"), IoSlice::new(b"cd")];
        let n = match Pin::new(&mut client).poll_write_vectored(&mut cx, &slices) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("unexpected poll result: {other:?}"),
        };
        assert_eq!(n, 4);
        assert_eq!(vectored_calls.load(Ordering::SeqCst), 1);
        assert!(written.lock().unwrap().ends_with(b"hiabcd"));

        // While first_write_len is unresolved (even after poll_flush sends handshake),
        // is_write_vectored must remain false and poll_write_vectored must settle first_write_len.
        let (pending_spy, _, pending_vectored, _) = VectoredSpyStream::new(10, true);
        let mut pending_client = VlessStream::new(
            AnyStream::dynamic(pending_spy),
            TEST_UUID,
            &tcp_dest(),
            VLESS_COMMAND_TCP,
            false,
        );
        assert!(Pin::new(&mut pending_client).poll_write(&mut cx, b"first").is_pending());
        assert!(matches!(Pin::new(&mut pending_client).poll_flush(&mut cx), Poll::Ready(Ok(()))));
        assert!(pending_client.handshake_sent);
        assert_eq!(pending_client.first_write_len, Some(5));
        assert!(!pending_client.is_write_vectored());
        let n = match Pin::new(&mut pending_client).poll_write_vectored(&mut cx, &[IoSlice::new(b"first")]) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("unexpected poll result: {other:?}"),
        };
        assert_eq!(n, 5);
        assert!(pending_client.first_write_len.is_none());
        assert_eq!(pending_vectored.load(Ordering::SeqCst), 0);
        assert!(pending_client.is_write_vectored());
    }
}
