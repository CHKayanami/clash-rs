use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, BufMut, BytesMut};
use futures::ready;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_read_buf;
use uuid::Uuid;

use super::VlessStream;
use crate::proxy::{ProxyStream, transport::VisionOptions};
use rand::RngExt;

/// Vision command bytes (first byte of each frame header).
///
/// Source: Xray-core `proxy/proxy.go` (`CommandPadding*` constants).
const CMD_PADDING_CONTINUE: u8 = 0x00; // more Vision frames coming
const CMD_PADDING_END: u8 = 0x01; // last Vision frame, do not splice yet
const CMD_PADDING_DIRECT: u8 = 0x02; // last Vision frame, enter splice mode

/// TLS ApplicationData record type; triggers the direct-mode transition when inner TLS is verified.
const TLS_APPLICATION_DATA: u8 = 0x17;

/// TLS Handshake record type
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;

/// TLS Handshake Types
const TLS_HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_TYPE_SERVER_HELLO: u8 = 0x02;

/// TLS 1.3 Cipher Suites not supported for XTLS direct mode (Xray-core / sing-box rule)
const TLS13_CIPHER_AES_128_CCM_8_SHA256: u16 = 0x1305;

/// Maximum content bytes in a single Vision frame. `content_len` is a 16-bit
/// field, so a longer write has to be split across frames — casting it to `u16`
/// silently wrapped, and the default 64 KiB relay buffer is one byte past the
/// limit, so a full-size write declared a length of 0 and desynchronized the
/// peer permanently.
const MAX_VISION_CONTENT: usize = u16::MAX as usize;

/// Parsed ServerHello information for Vision filtering
#[derive(Debug)]
pub struct ParsedServerHello {
    pub cipher_suite: u16,
    pub is_tls13: bool,
}

/// Parses a ServerHello record to extract cipher suite and TLS 1.3 supported_versions extension.
pub fn parse_server_hello(record: &[u8]) -> Result<ParsedServerHello, io::Error> {
    if record.len() < 47 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello record too short",
        ));
    }
    if record[0] != TLS_CONTENT_TYPE_HANDSHAKE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected Handshake content type",
        ));
    }

    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() < 5 + record_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello record payload truncated",
        ));
    }

    let msg = &record[5..5 + record_len];
    if msg.len() < 38 || msg[0] != TLS_HANDSHAKE_TYPE_SERVER_HELLO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected ServerHello handshake type",
        ));
    }

    let mut offset = 4; // Skip type (1b) + length (3b)
    if msg.len() < offset + 34 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated ServerHello body",
        ));
    }

    // HelloRetryRequest random constant
    const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02,
        0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
        0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ];
    let random = &msg[offset + 2..offset + 34];
    if random == HELLO_RETRY_REQUEST_RANDOM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HelloRetryRequest received",
        ));
    }

    offset += 2 + 32; // Skip legacy version and random
    let session_id_len = msg[offset] as usize;
    offset += 1 + session_id_len;

    if msg.len() < offset + 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated cipher suite",
        ));
    }

    let cipher_suite = u16::from_be_bytes([msg[offset], msg[offset + 1]]);
    offset += 2 + 1; // Skip cipher suite and compression method

    let mut is_tls13 = false;
    if msg.len() >= offset + 2 {
        let ext_len = u16::from_be_bytes([msg[offset], msg[offset + 1]]) as usize;
        offset += 2;
        let ext_end = offset + ext_len;
        if msg.len() >= ext_end {
            let mut ext_offset = offset;
            while ext_offset + 4 <= ext_end {
                let ext_type =
                    u16::from_be_bytes([msg[ext_offset], msg[ext_offset + 1]]);
                let ext_data_len =
                    u16::from_be_bytes([msg[ext_offset + 2], msg[ext_offset + 3]])
                        as usize;
                ext_offset += 4;
                if ext_offset + ext_data_len > ext_end {
                    break;
                }
                if ext_type == 0x002b {
                    // supported_versions extension
                    let ext_bytes = &msg[ext_offset..ext_offset + ext_data_len];
                    if ext_bytes.len() >= 2
                        && ext_bytes[0] == 0x03
                        && ext_bytes[1] == 0x04
                    {
                        is_tls13 = true;
                    }
                }
                ext_offset += ext_data_len;
            }
        }
    }

    Ok(ParsedServerHello {
        cipher_suite,
        is_tls13,
    })
}

/// Filter state for inner TLS handshake detection
#[derive(Debug)]
pub struct VisionFilter {
    record_filter_count: usize,
    is_tls: bool,
    is_tls12_or_above: bool,
    supports_xtls: bool,
}

impl VisionFilter {
    pub fn new() -> Self {
        Self {
            record_filter_count: 8,
            is_tls: false,
            is_tls12_or_above: false,
            supports_xtls: false,
        }
    }

    pub fn is_tls(&self) -> bool {
        self.is_tls
    }

    pub fn supports_xtls(&self) -> bool {
        self.supports_xtls
    }

    pub fn filter_client_data(&mut self, data: &[u8]) {
        if self.is_tls {
            return;
        }
        let mut offset = 0;
        while offset + 5 <= data.len() {
            let record_type = data[offset];
            let version_major = data[offset + 1];
            let record_len =
                u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as usize;

            if record_type == TLS_CONTENT_TYPE_HANDSHAKE && version_major == 3 {
                if offset + 5 + record_len <= data.len() {
                    let record_slice = &data[offset..offset + 5 + record_len];
                    if record_slice.len() >= 6
                        && record_slice[5] == TLS_HANDSHAKE_TYPE_CLIENT_HELLO
                    {
                        self.is_tls = true;
                        break;
                    }
                } else if data.len() >= offset + 6
                    && data[offset + 5] == TLS_HANDSHAKE_TYPE_CLIENT_HELLO
                {
                    self.is_tls = true;
                    break;
                }
            }

            if record_len == 0 || offset + 5 + record_len > data.len() {
                break;
            }
            offset += 5 + record_len;
        }
    }

    pub fn filter_server_record(&mut self, data: &[u8]) {
        if self.record_filter_count == 0 {
            return;
        }
        self.record_filter_count = self.record_filter_count.saturating_sub(1);

        let mut offset = 0;
        while offset + 5 <= data.len() {
            let record_type = data[offset];
            let version_major = data[offset + 1];
            let record_len =
                u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as usize;

            if record_type == TLS_CONTENT_TYPE_HANDSHAKE && version_major == 3 {
                self.is_tls = true;
                if offset + 5 + record_len <= data.len() {
                    let record_slice = &data[offset..offset + 5 + record_len];
                    if record_slice.len() >= 6
                        && record_slice[5] == TLS_HANDSHAKE_TYPE_SERVER_HELLO
                    {
                        self.is_tls12_or_above = true;
                        if let Ok(parsed) = parse_server_hello(record_slice) {
                            if parsed.is_tls13 {
                                if parsed.cipher_suite
                                    != TLS13_CIPHER_AES_128_CCM_8_SHA256
                                {
                                    self.supports_xtls = true;
                                }
                                self.record_filter_count = 0;
                                break;
                            }
                        }
                    }
                } else if data.len() >= offset + 6
                    && data[offset + 5] == TLS_HANDSHAKE_TYPE_SERVER_HELLO
                {
                    self.is_tls12_or_above = true;
                    // must start at this record, not at the start of the buffer
                    if let Ok(parsed) = parse_server_hello(&data[offset..]) {
                        if parsed.is_tls13 {
                            if parsed.cipher_suite
                                != TLS13_CIPHER_AES_128_CCM_8_SHA256
                            {
                                self.supports_xtls = true;
                            }
                            self.record_filter_count = 0;
                            break;
                        }
                    }
                }
            }

            if record_len == 0 || offset + 5 + record_len > data.len() {
                break;
            }
            offset += 5 + record_len;
        }
    }
}

/// State machine for the server-side Vision read path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadState {
    /// Still receiving Vision-framed data.
    Framed,
    /// Final Vision frame (End or Direct) parsed; draining remaining
    /// frame content/padding and any buffered trailing bytes in `raw`.
    Draining,
    /// Framing finished and both `read_frame` and `raw` are empty;
    /// forward reads directly to `inner`.
    Passthrough,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum WriteCommand {
    Continue = CMD_PADDING_CONTINUE,
    End = CMD_PADDING_END,
    Direct = CMD_PADDING_DIRECT,
}

struct ReadFrame {
    content_len: usize,
    padding_len: usize,
}

/// Wraps a VLESS stream with Vision framing (xtls-rprx-vision flow).
///
/// ## Wire format (Xray-core `XtlsPadding`)
///
/// ```text
/// First frame only:   [UUID: 16 bytes]
/// Every frame:        [command: u8]
///                     [content_len: u16 big-endian]
///                     [padding_len: u16 big-endian]
///                     [content: content_len bytes]   ← actual TLS record
///                     [padding: padding_len bytes]   ← random, discarded by receiver
/// ```
///
/// ## Commands
/// - `0x00` `PaddingContinue`: more Vision frames follow.
/// - `0x01` `PaddingEnd`:      last Vision frame; stay on the current transport.
/// - `0x02` `PaddingDirect`:   last Vision frame; enter XTLS-splice (raw) mode.
///
/// ## XTLS-splice mode
/// When CMD_PADDING_DIRECT (0x02) is sent or received, both peers must bypass
/// the outer Reality TLS layer and communicate over raw TCP.  VisionStream
/// signals this via optional flags shared with the
/// `SplicableTlsStream` that sits below VlessStream in the stack.
pub struct VisionStream<S = VlessStream> {
    inner: S,

    // --- write state ---
    /// User UUID to prepend to the very first Vision frame, then `None`.
    user_uuid: Option<[u8; 16]>,
    /// True once an End or Direct frame has been fully written.
    write_unframed: bool,
    /// Buffered Vision-framed bytes for the in-progress write.
    write_buf: BytesMut,
    pending_command: Option<WriteCommand>,

    // --- read state ---
    /// Whether the server's 16-byte UUID prefix has been consumed.
    server_uuid_consumed: bool,
    /// Payload and padding remaining for the current frame in `raw`.
    read_frame: Option<ReadFrame>,
    /// Unconsumed bytes from `inner`.
    raw: BytesMut,
    /// Current Vision read state (framed / end / direct-splice).
    read_state: ReadState,

    /// Filter tracking inner TLS handshake records
    filter: VisionFilter,

    splice: Option<VisionOptions>,
}

impl<S: ProxyStream> ProxyStream for VisionStream<S> {
    fn needs_handshake(&self) -> bool {
        self.inner.needs_handshake()
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_handshake(cx)
    }
}

impl VisionStream<VlessStream> {
    #[cfg(test)]
    pub(super) fn transport_alpn(&self) -> Option<&[u8]> {
        self.inner.transport_alpn()
    }
}

impl<S> VisionStream<S> {
    #[cfg(test)]
    pub(super) fn direct_flags(&self) -> VisionOptions {
        self.splice.as_ref().unwrap().clone()
    }

    /// Create a `VisionStream`.
    ///
    /// Pass `Some(VisionOptions)` when the underlying transport supports
    /// XTLS-splice: once `CMD_PADDING_DIRECT` is exchanged, the flags
    /// signal `SplicableTlsStream` to bypass outer TLS and
    /// communicate over raw TCP. Pass `None` when no splice is available.
    pub(super) fn new(inner: S, uuid: Uuid, splice: Option<VisionOptions>) -> Self {
        Self {
            inner,
            user_uuid: Some(uuid.into_bytes()),
            write_unframed: false,
            write_buf: BytesMut::new(),
            pending_command: None,
            server_uuid_consumed: false,
            read_frame: None,
            raw: BytesMut::new(),
            read_state: ReadState::Framed,
            filter: VisionFilter::new(),
            splice,
        }
    }

    /// Build a Vision frame for `data` into `self.write_buf`.
    fn build_vision_frame(&mut self, data: &[u8]) {
        let is_first_frame = self.user_uuid.is_some();

        self.filter.filter_client_data(data);

        // Check if data is TLS ApplicationData: [0x17, 0x03] and len >= 3
        let is_app_data =
            data.len() >= 3 && data[0] == TLS_APPLICATION_DATA && data[1] == 0x03;

        let command = if is_app_data {
            if self.filter.is_tls() && self.filter.supports_xtls() {
                WriteCommand::Direct
            } else {
                WriteCommand::End
            }
        } else {
            WriteCommand::Continue
        };

        let content_len = data.len() as u16;
        // Add random padding only on the first frame for traffic-analysis
        // resistance; subsequent frames use no padding.
        // Always at least 1 byte of padding on the first frame so receivers
        // can rely on non-zero padding_len (and to avoid a flaky test where
        // rand::random::<u8>() == 0 with probability 1/256).
        let padding_len: u16 = if is_first_frame {
            (rand::random::<u8>() as u16) + 1
        } else {
            0
        };
        let frame_len = 5 + data.len() + padding_len as usize
            + if is_first_frame { 16 } else { 0 };
        self.write_buf.reserve(frame_len);

        if let Some(uuid) = self.user_uuid.take() {
            self.write_buf.put_slice(&uuid);
        }
        self.write_buf.put_u8(command as u8);
        self.write_buf.put_u16(content_len);
        self.write_buf.put_u16(padding_len);
        self.write_buf.put_slice(data);
        if padding_len > 0 {
            let padding_start = self.write_buf.len();
            self.write_buf
                .resize(padding_start + padding_len as usize, 0);
            rand::rng().fill(&mut self.write_buf[padding_start..]);
        }

        self.pending_command = Some(command);
    }

    fn prepare_read_frame(&mut self) -> bool {
        let prefix_len = if self.server_uuid_consumed { 0 } else { 16 };
        let header_len = prefix_len + 5;
        if self.raw.len() < header_len {
            return false;
        }

        let header = &self.raw[prefix_len..header_len];
        let command = header[0];
        let content_len = u16::from_be_bytes([header[1], header[2]]) as usize;
        let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if self.raw.len() < header_len + content_len + padding_len {
            return false;
        }

        self.raw.advance(header_len);
        self.server_uuid_consumed = true;
        self.filter.filter_server_record(&self.raw[..content_len]);
        self.read_frame = Some(ReadFrame { content_len, padding_len });
        match command {
            CMD_PADDING_END => self.read_state = ReadState::Draining,
            CMD_PADDING_DIRECT => {
                self.read_state = ReadState::Draining;
                if let Some(flags) = &self.splice {
                    flags.enable_read_direct();
                }
            }
            _ => {}
        }
        true
    }
}

impl<S: AsyncWrite + Unpin> VisionStream<S> {
    fn can_write_vectored(&self) -> bool {
        self.write_unframed
            && self.pending_command.is_none()
            && self.inner.is_write_vectored()
    }

    fn poll_drain_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let written = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_buf))?;
            if written == 0 {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "broken pipe")));
            }
            self.write_buf.advance(written);
        }

        let command = self.pending_command.take();
        if matches!(command, Some(WriteCommand::End | WriteCommand::Direct)) {
            self.write_unframed = true;
            // Framing is finished permanently; an empty BytesMut still owns
            // its allocation after advance(), so release the scratch buffer.
            self.write_buf = BytesMut::new();
            if matches!(command, Some(WriteCommand::Direct))
                && let Some(flags) = &self.splice
            {
                flags.enable_write_direct();
            }
        }
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// AsyncRead
// ---------------------------------------------------------------------------

impl<S: AsyncRead + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut(); // safe: VisionStream is Unpin

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match this.read_state {
                ReadState::Passthrough => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                ReadState::Draining => {
                    if let Some(frame) = &mut this.read_frame {
                        let count = frame.content_len.min(buf.remaining());
                        buf.put_slice(&this.raw[..count]);
                        this.raw.advance(count);
                        frame.content_len -= count;
                        if frame.content_len == 0 {
                            this.raw.advance(frame.padding_len);
                            this.read_frame = None;
                            if this.raw.is_empty() {
                                this.raw = BytesMut::new();
                                this.read_state = ReadState::Passthrough;
                            }
                        }
                        if count != 0 {
                            return Poll::Ready(Ok(()));
                        }
                    }

                    if this.raw.is_empty() {
                        this.raw = BytesMut::new();
                        this.read_state = ReadState::Passthrough;
                        return Pin::new(&mut this.inner).poll_read(cx, buf);
                    }
                    // Bytes read past the last frame still precede the inner stream.
                    let count = this.raw.len().min(buf.remaining());
                    buf.put_slice(&this.raw[..count]);
                    this.raw.advance(count);
                    if this.raw.is_empty() {
                        this.raw = BytesMut::new();
                        this.read_state = ReadState::Passthrough;
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::Framed => {
                    if let Some(frame) = &mut this.read_frame {
                        let count = frame.content_len.min(buf.remaining());
                        buf.put_slice(&this.raw[..count]);
                        this.raw.advance(count);
                        frame.content_len -= count;
                        if frame.content_len == 0 {
                            this.raw.advance(frame.padding_len);
                            this.read_frame = None;
                        }
                        if count != 0 {
                            return Poll::Ready(Ok(()));
                        }
                    }

                    if !this.prepare_read_frame() {
                        this.raw.reserve(8192);
                        if ready!(poll_read_buf(Pin::new(&mut this.inner), cx, &mut this.raw))?
                            == 0
                        {
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// AsyncWrite
// ---------------------------------------------------------------------------

impl<S: AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut(); // safe: VisionStream is Unpin

        if this.pending_command.is_some() {
            ready!(this.poll_drain_frame(cx))?;
        }
        if this.write_unframed {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        let consumed = buf.len().min(MAX_VISION_CONTENT);
        this.build_vision_frame(&buf[..consumed]);
        // Report ownership of the copied bytes even if the transport stalls.
        // A later flush can then drain the frame without a caller retrying it.
        if let Poll::Ready(Err(error)) = this.poll_drain_frame(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(consumed))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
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
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        ready!(this.poll_drain_frame(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::AnyStream;
    use futures::task::noop_waker;
    use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
        spawn,
        task::yield_now,
    };

    const TEST_UUID_STR: &str = "5415d8e0-df92-3655-afa4-b79de66413f5";
    const TEST_UUID: [u8; 16] = [
        0x54, 0x15, 0xd8, 0xe0, 0xdf, 0x92, 0x36, 0x55, 0xaf, 0xa4, 0xb7, 0x9d,
        0xe6, 0x64, 0x13, 0xf5,
    ];

    fn make_vision_pair() -> (VisionStream<DuplexStream>, DuplexStream) {
        let (client, server) = duplex(65536);
        (
            VisionStream::new(client, Uuid::parse_str(TEST_UUID_STR).unwrap(), None),
            server,
        )
    }

    #[tokio::test]
    async fn forwarding_vision_completes_deferred_vless_handshake() {
        use std::time::Duration;
        use tokio::time::timeout;
        use crate::{
            app::{dispatcher::TrafficTracker, sniffer::PrefixedStream},
            common::io::{SlideBuffer, copy_bidirectional},
            proxy::vless::stream::{VLESS_COMMAND_TCP, VlessStream},
        };

        for cached in [false, true] {
            let (raw, mut server) = duplex(8192);
            let vless = VlessStream::new(
                AnyStream::new(raw), Uuid::from_bytes(TEST_UUID),
                &"192.0.2.1:80".parse().unwrap(), VLESS_COMMAND_TCP, true,
            );
            let vision = VisionStream::new(vless, Uuid::parse_str(TEST_UUID_STR).unwrap(), None);
            assert!(vision.needs_handshake());

            let (mut client, inbound) = duplex(1024);
            let inbound = AnyStream::new(inbound);
            let inbound = if cached {
                let mut prefix = SlideBuffer::new(7);
                prefix.extend_from_slice(b"request");
                AnyStream::new(PrefixedStream::new(prefix, inbound))
            } else {
                inbound
            };
            let copy = copy_bidirectional(
                inbound, AnyStream::new(vision), 1024, TrafficTracker::noop(),
            );
            let serve = async {
                let mut header = [0; 44];
                server.read_exact(&mut header).await.unwrap();
                assert_eq!(&header[1..17], &TEST_UUID);
                if cached {
                    let mut frame = [0; 21];
                    server.read_exact(&mut frame).await.unwrap();
                    assert_eq!(&frame[..16], &TEST_UUID);
                    let len = u16::from_be_bytes([frame[17], frame[18]]) as usize;
                    assert_eq!(len, 7);
                    let padding = u16::from_be_bytes([frame[19], frame[20]]) as usize;
                    let mut body = vec![0; len + padding];
                    server.read_exact(&mut body).await.unwrap();
                    assert_eq!(&body[..len], b"request");
                }
                server.write_all(&[0, 0]).await.unwrap();
                server.write_all(&server_first_frame(&TEST_UUID, CMD_PADDING_END, b"hello", 0))
                    .await.unwrap();
                server.shutdown().await.unwrap();
            };
            let receive = async {
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"hello");
                client.shutdown().await.unwrap();
            };
            let (copied, _, _) = timeout(Duration::from_secs(2), async {
                tokio::join!(copy, serve, receive)
            }).await.unwrap();
            assert_eq!(copied.unwrap(), (if cached { 7 } else { 0 }, 5));
        }
    }

    fn make_vision_pair_with_splice_flags()
    -> (VisionStream<DuplexStream>, DuplexStream, VisionOptions) {
        let (client, server) = duplex(65536);
        let flags = VisionOptions::default();
        let vision = VisionStream::new(
            client, Uuid::parse_str(TEST_UUID_STR).unwrap(), Some(flags.clone()),
        );
        (vision, server, flags)
    }

    #[tokio::test]
    async fn fragmented_large_frames_survive_small_reads_and_direct_transition() {
        let (mut stream, mut server) = make_vision_pair();
        let payload: Vec<u8> = (0..60000).map(|i| (i % 251) as u8).collect();
        let mut wire =
            server_first_frame(&TEST_UUID, CMD_PADDING_CONTINUE, &payload, 31);
        wire.extend(server_frame(CMD_PADDING_CONTINUE, b""));
        let mut direct = server_frame(CMD_PADDING_DIRECT, b"last");
        direct[3..5].copy_from_slice(&13u16.to_be_bytes());
        wire.extend(direct);
        wire.extend_from_slice(&[0; 13]);
        wire.extend_from_slice(b"raw-tail");
        let writer = spawn(async move {
            for part in wire.chunks(173) {
                server.write_all(part).await.unwrap();
                yield_now().await;
            }
        });
        assert_eq!(stream.read(&mut []).await.unwrap(), 0);
        let mut received = Vec::new();
        let mut chunk = [0; 113];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..n]);
        }
        let mut expected = payload;
        expected.extend_from_slice(b"lastraw-tail");
        assert_eq!(received, expected);
        writer.await.unwrap();
    }

    // -----------------------------------------------------------------------
    // Write-side tests
    // -----------------------------------------------------------------------

    /// Parse a Vision frame starting at `buf[offset]`.
    /// Returns `(command, content, padding_len, next_offset)`.
    fn parse_frame(buf: &[u8], offset: usize) -> (u8, Vec<u8>, u16, usize) {
        let cmd = buf[offset];
        let clan = u16::from_be_bytes([buf[offset + 1], buf[offset + 2]]) as usize;
        let plen = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]);
        let content = buf[offset + 5..offset + 5 + clan].to_vec();
        let next = offset + 5 + clan + plen as usize;
        (cmd, content, plen, next)
    }

    #[tokio::test]
    async fn test_write_first_frame_has_uuid_and_padding() {
        let (mut vs, mut server) = make_vision_pair();

        let payload = b"hello";
        vs.write_all(payload).await.unwrap();
        vs.flush().await.unwrap();

        let mut received = vec![0u8; 65536];
        let n = server.read(&mut received).await.unwrap();
        let received = &received[..n];

        // First 16 bytes: UUID
        assert_eq!(&received[..16], &TEST_UUID);

        // Frame header at offset 16
        let (cmd, content, plen, _) = parse_frame(received, 16);
        assert_eq!(cmd, CMD_PADDING_CONTINUE);
        assert_eq!(content, payload);
        assert!(plen > 0, "first frame should carry padding");
    }

    #[tokio::test]
    async fn test_write_second_frame_no_uuid_no_padding() {
        let (mut vs, mut server) = make_vision_pair();

        vs.write_all(b"first").await.unwrap();
        vs.flush().await.unwrap();

        let mut buf = vec![0u8; 65536];
        let _ = server.read(&mut buf).await.unwrap(); // drain first frame

        let payload = b"second";
        vs.write_all(payload).await.unwrap();
        vs.flush().await.unwrap();

        let n = server.read(&mut buf).await.unwrap();
        let received = &buf[..n];

        // No UUID prefix on second frame.
        let (cmd, content, plen, _) = parse_frame(received, 0);
        assert_eq!(cmd, CMD_PADDING_CONTINUE);
        assert_eq!(content, payload);
        assert_eq!(plen, 0);
    }

    fn make_tls13_server_hello_record() -> Vec<u8> {
        let mut msg = Vec::new();
        msg.push(0x02); // ServerHello handshake type
        msg.extend_from_slice(&[0x00, 0x00, 0x2A]); // Handshake length = 42
        msg.extend_from_slice(&[0x03, 0x03]); // Legacy version = 3.3
        msg.extend_from_slice(&[0x01; 32]); // Server Random
        msg.push(0x00); // Session ID len = 0
        msg.extend_from_slice(&[0x13, 0x01]); // CipherSuite: TLS_AES_128_GCM_SHA256 (0x1301)
        msg.push(0x00); // Compression method = 0
        // Extensions
        msg.extend_from_slice(&[0x00, 0x06]); // Extensions length = 6
        msg.extend_from_slice(&[0x00, 0x2B]); // Ext Type: supported_versions (0x002B)
        msg.extend_from_slice(&[0x00, 0x02]); // Ext Length = 2
        msg.extend_from_slice(&[0x03, 0x04]); // Version: TLS 1.3 (0x0304)

        let mut record = Vec::new();
        record.push(0x16); // Record Type: Handshake
        record.extend_from_slice(&[0x03, 0x03]); // Version 3.3
        record
            .extend_from_slice(&[(msg.len() >> 8) as u8, (msg.len() & 0xFF) as u8]);
        record.extend_from_slice(&msg);
        record
    }

    fn make_client_hello_record() -> Vec<u8> {
        vec![
            0x16, 0x03, 0x01, 0x00, 0x06, 0x01, 0x00, 0x00, 0x02, 0x03, 0x03,
        ]
    }

    #[tokio::test]
    async fn test_write_app_data_uses_direct_command_and_switches_to_raw() {
        let (mut vs, mut server) = make_vision_pair();

        // 1. Send ClientHello from client
        let client_hello = make_client_hello_record();
        vs.write_all(&client_hello).await.unwrap();
        vs.flush().await.unwrap();

        let mut buf = vec![0u8; 65536];
        let _ = server.read(&mut buf).await.unwrap();

        // 2. Receive TLS 1.3 ServerHello from server
        let server_hello = make_tls13_server_hello_record();
        server
            .write_all(&server_first_frame(
                &TEST_UUID,
                CMD_PADDING_CONTINUE,
                &server_hello,
                0,
            ))
            .await
            .unwrap();

        let mut read_buf = vec![0u8; 64];
        let _ = vs.read(&mut read_buf).await.unwrap();

        // 3. Send TLS ApplicationData record
        let app_data = [TLS_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
        vs.write_all(&app_data).await.unwrap();
        vs.flush().await.unwrap();

        let n = server.read(&mut buf).await.unwrap();
        let received = &buf[..n];

        let (cmd, content, ..) = parse_frame(received, 0);
        assert_eq!(cmd, CMD_PADDING_DIRECT);
        assert_eq!(content, app_data);

        // Next write must be raw (no Vision framing).
        let raw_payload = b"raw bytes after splice";
        vs.write_all(raw_payload).await.unwrap();
        vs.flush().await.unwrap();

        let n = server.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], raw_payload.as_slice());
    }

    #[tokio::test]
    async fn test_write_app_data_without_verified_tls_uses_end_command() {
        let (mut vs, mut server) = make_vision_pair();

        // Send a byte sequence starting with 0x17 0x03 0x03, BUT without prior ClientHello/ServerHello TLS 1.3 handshake.
        let non_tls_app_data =
            [TLS_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
        vs.write_all(&non_tls_app_data).await.unwrap();
        vs.flush().await.unwrap();

        let mut buf = vec![0u8; 65536];
        let n = server.read(&mut buf).await.unwrap();
        let received = &buf[..n];

        // Should receive CMD_PADDING_END (0x01) instead of CMD_PADDING_DIRECT (0x02)
        assert_eq!(&received[..16], &TEST_UUID);
        let (cmd, content, ..) = parse_frame(received, 16);
        assert_eq!(cmd, CMD_PADDING_END);
        assert_eq!(content, non_tls_app_data);
    }

    #[tokio::test]
    async fn pending_end_frame_keeps_its_command_after_server_hello() {
        use tokio::time::{Duration, timeout};

        for drain_via_flush in [false, true] {
            let (client, mut server) = duplex(128);
            let flags = VisionOptions::default();
            let mut vision = VisionStream::new(
                client, Uuid::parse_str(TEST_UUID_STR).unwrap(), Some(flags.clone()),
            );
            let mut app_data = [0x42; 256];
            app_data[..5].copy_from_slice(&[TLS_APPLICATION_DATA, 3, 3, 0, 251]);

            // The first write fills the pipe and leaves part of the End frame pending.
            let waker = noop_waker();
            let mut cx = Context::from_waker(&waker);
            assert!(matches!(
                Pin::new(&mut vision).poll_write(&mut cx, &app_data),
                Poll::Ready(Ok(n)) if n == app_data.len()
            ));
            assert!(Pin::new(&mut vision).poll_write(&mut cx, b"tail").is_pending());

            let server_hello = make_tls13_server_hello_record();
            server
                .write_all(&server_first_frame(&TEST_UUID, CMD_PADDING_CONTINUE, &server_hello, 0))
                .await.unwrap();
            let mut reply = vec![0; server_hello.len()];
            vision.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, server_hello);
            assert!(vision.filter.supports_xtls());

            let finish = async {
                if drain_via_flush {
                    vision.flush().await.unwrap();
                }
                vision.write_all(b"tail").await.unwrap();
                assert!(!flags.write_direct());
                vision.shutdown().await.unwrap();
            };
            let mut wire = Vec::new();
            let (_, received) = timeout(Duration::from_secs(2), async {
                tokio::join!(finish, server.read_to_end(&mut wire))
            }).await.unwrap();
            received.unwrap();
            let (command, payload, _, next) = parse_frame(&wire, TEST_UUID.len());
            assert_eq!(command, CMD_PADDING_END);
            assert_eq!(payload, app_data);
            assert_eq!(&wire[next..], b"tail");
        }
    }

    // -----------------------------------------------------------------------
    // Read-side tests
    // -----------------------------------------------------------------------

    /// Build a server-side first Vision frame (with UUID prefix).
    fn server_first_frame(
        uuid: &[u8; 16],
        command: u8,
        content: &[u8],
        padding_len: u16,
    ) -> Vec<u8> {
        let mut v = uuid.to_vec();
        v.push(command);
        v.push((content.len() >> 8) as u8);
        v.push(content.len() as u8);
        v.push((padding_len >> 8) as u8);
        v.push(padding_len as u8);
        v.extend_from_slice(content);
        v.resize(v.len() + padding_len as usize, 0x00); // zero padding
        v
    }

    /// Build a subsequent Vision frame (no UUID prefix).
    fn server_frame(command: u8, content: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(5 + content.len());
        v.push(command);
        v.push((content.len() >> 8) as u8);
        v.push(content.len() as u8);
        v.push(0); // padding_len hi
        v.push(0); // padding_len lo
        v.extend_from_slice(content);
        v
    }

    #[tokio::test]
    async fn test_read_decodes_first_server_frame() {
        let (mut vs, mut server) = make_vision_pair();

        let tls_hello = b"server hello";
        server
            .write_all(&server_first_frame(
                &TEST_UUID,
                CMD_PADDING_CONTINUE,
                tls_hello,
                10,
            ))
            .await
            .unwrap();

        let mut out = vec![0u8; 64];
        let n = vs.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], tls_hello);
    }

    #[tokio::test]
    async fn test_read_skips_padding_in_frames() {
        let (mut vs, mut server) = make_vision_pair();

        let payload = b"cert data";
        server
            .write_all(&server_first_frame(
                &TEST_UUID,
                CMD_PADDING_CONTINUE,
                payload,
                32,
            ))
            .await
            .unwrap();

        let mut out = vec![0u8; 64];
        let n = vs.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], payload);
    }

    #[tokio::test]
    async fn test_read_switches_to_direct_on_cmd_direct() {
        let (mut vs, mut server) = make_vision_pair();

        let tls_finished = b"finished";
        let raw_after = b"\x17\x03\x03\x00\x05hello";

        // First frame: continue; second frame: direct (triggers splice).
        let mut msg =
            server_first_frame(&TEST_UUID, CMD_PADDING_CONTINUE, tls_finished, 0);
        msg.extend(server_frame(CMD_PADDING_DIRECT, b"last-vision"));
        msg.extend_from_slice(raw_after);
        server.write_all(&msg).await.unwrap();
        drop(server);

        let mut out = Vec::new();
        vs.read_to_end(&mut out).await.unwrap();

        // Content from both Vision frames, then raw splice bytes.
        let mut expected = tls_finished.to_vec();
        expected.extend_from_slice(b"last-vision");
        expected.extend_from_slice(raw_after);
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn test_read_switches_to_direct_on_cmd_end() {
        let (mut vs, mut server) = make_vision_pair();

        let content = b"end-frame-content";
        let raw_after = b"direct-data";

        let mut msg = server_first_frame(&TEST_UUID, CMD_PADDING_END, content, 0);
        msg.extend_from_slice(raw_after);
        server.write_all(&msg).await.unwrap();
        drop(server);

        let mut out = Vec::new();
        vs.read_to_end(&mut out).await.unwrap();

        let mut expected = content.to_vec();
        expected.extend_from_slice(raw_after);
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn test_read_cmd_end_does_not_trigger_splice_flag() {
        let (mut vs, mut server, flags) = make_vision_pair_with_splice_flags();

        let content = b"end-frame-content";
        server
            .write_all(&server_first_frame(&TEST_UUID, CMD_PADDING_END, content, 0))
            .await
            .unwrap();

        let mut out = vec![0u8; 64];
        let n = vs.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], content);
        assert!(
            !flags.read_direct(),
            "CMD_PADDING_END must not enable XTLS splice"
        );
    }

    #[tokio::test]
    async fn test_read_cmd_direct_triggers_splice_flag() {
        let (mut vs, mut server, flags) = make_vision_pair_with_splice_flags();

        let content = b"direct-frame-content";
        server
            .write_all(&server_first_frame(
                &TEST_UUID,
                CMD_PADDING_DIRECT,
                content,
                0,
            ))
            .await
            .unwrap();

        let mut out = vec![0u8; 64];
        let n = vs.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], content);
        assert!(
            flags.read_direct(),
            "CMD_PADDING_DIRECT must enable XTLS splice"
        );
    }

    #[tokio::test]
    async fn test_read_multiple_continue_frames() {
        let (mut vs, mut server) = make_vision_pair();

        let part1 = b"chunk1";
        let part2 = b"chunk2";

        let mut msg = server_first_frame(&TEST_UUID, CMD_PADDING_CONTINUE, part1, 0);
        msg.extend(server_frame(CMD_PADDING_DIRECT, part2));
        server.write_all(&msg).await.unwrap();
        drop(server);

        let mut out = Vec::new();
        vs.read_to_end(&mut out).await.unwrap();

        let mut expected = part1.to_vec();
        expected.extend_from_slice(part2);
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn test_flush_client_direct_does_not_enable_read_splice_flag() {
        let (mut vs, mut server, flags) = make_vision_pair_with_splice_flags();

        // 1. Client sends ClientHello
        let client_hello = make_client_hello_record();
        vs.write_all(&client_hello).await.unwrap();
        vs.flush().await.unwrap();

        let mut buf = vec![0u8; 65536];
        let _ = server.read(&mut buf).await.unwrap();

        // 2. Server replies with TLS 1.3 ServerHello
        let server_hello = make_tls13_server_hello_record();
        server
            .write_all(&server_first_frame(
                &TEST_UUID,
                CMD_PADDING_CONTINUE,
                &server_hello,
                0,
            ))
            .await
            .unwrap();

        let mut read_buf = vec![0u8; 64];
        let _ = vs.read(&mut read_buf).await.unwrap();

        // 3. Client writes Application Data and flushes (sends CMD_PADDING_DIRECT on write side)
        let app_data = b"\x17\x03\x03\x00\x05hello";
        vs.write_all(app_data).await.unwrap();
        vs.flush().await.unwrap();

        // Write splice must be enabled, but read splice must NOT be enabled yet!
        assert!(
            flags.write_direct(),
            "client CMD_PADDING_DIRECT must enable write splice flag"
        );
        assert!(
            !flags.read_direct(),
            "client CMD_PADDING_DIRECT must NOT prematurely enable read splice flag"
        );

        // 4. Server sends CMD_PADDING_DIRECT; only now read splice flag is enabled
        server
            .write_all(&server_frame(CMD_PADDING_DIRECT, b"srv-direct"))
            .await
            .unwrap();
        let _ = vs.read(&mut read_buf).await.unwrap();
        assert!(
            flags.read_direct(),
            "read splice flag must only be enabled after receiving server CMD_PADDING_DIRECT"
        );
    }

    #[tokio::test]
    async fn test_shutdown_flushes_pending_write_buf() {
        use std::sync::atomic::AtomicUsize;

        struct ChunkedWriter {
            written: Arc<Mutex<Vec<u8>>>,
            write_count: Arc<AtomicUsize>,
            shutdown_called: Arc<AtomicBool>,
        }

        impl crate::proxy::ProxyStream for ChunkedWriter {}

        impl AsyncRead for ChunkedWriter {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for ChunkedWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize, io::Error>> {
                let cnt = self.write_count.fetch_add(1, Ordering::SeqCst);
                if cnt == 0 {
                    // First write only accepts 10 bytes then Pending
                    let n = 10.min(buf.len());
                    self.written.lock().unwrap().extend_from_slice(&buf[..n]);
                    Poll::Ready(Ok(n))
                } else if cnt == 1 {
                    Poll::Pending
                } else {
                    self.written.lock().unwrap().extend_from_slice(buf);
                    Poll::Ready(Ok(buf.len()))
                }
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                self.shutdown_called.store(true, Ordering::SeqCst);
                Poll::Ready(Ok(()))
            }
        }

        let written = Arc::new(Mutex::new(Vec::new()));
        let write_count = Arc::new(AtomicUsize::new(0));
        let shutdown_called = Arc::new(AtomicBool::new(false));

        let mock = ChunkedWriter {
            written: written.clone(),
            write_count,
            shutdown_called: shutdown_called.clone(),
        };

        let mut vs =
            VisionStream::new(mock, Uuid::parse_str(TEST_UUID_STR).unwrap(), None);

        // 1. Initial write of 50 bytes of app data
        let payload = vec![0x42; 50];
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let res = Pin::new(&mut vs).poll_write(&mut cx, &payload);
        assert!(matches!(res, Poll::Ready(Ok(n)) if n == payload.len()));

        // The frame owns the payload while the transport has only written 10 bytes.
        assert_eq!(written.lock().unwrap().len(), 10);
        assert!(!shutdown_called.load(Ordering::SeqCst));

        // 2. Client calls shutdown: poll_shutdown must flush the remaining write_buf before calling inner.poll_shutdown
        let res_shut = Pin::new(&mut vs).poll_shutdown(&mut cx);
        assert!(res_shut.is_ready());
        assert!(shutdown_called.load(Ordering::SeqCst));

        // Total written bytes must be the complete Vision frame (uuid + header + content + padding)
        let total_written = written.lock().unwrap().clone();
        assert!(total_written.len() > 16);
        assert_eq!(&total_written[..16], &TEST_UUID);
        let (cmd, content, _plen, next) = parse_frame(&total_written, 16);
        assert_eq!(cmd, CMD_PADDING_CONTINUE);
        assert_eq!(content, payload);
        assert_eq!(next, total_written.len());
    }

    #[tokio::test]
    async fn read_passthrough_entered_only_after_draining_frame_and_raw() {
        // Case A: empty-content End frame with padding + trailing raw bytes in `raw`.
        let (mut vs, mut server) = make_vision_pair();
        let mut wire = server_first_frame(&TEST_UUID, CMD_PADDING_END, b"", 5);
        wire.extend_from_slice(b"tail");
        server.write_all(&wire).await.unwrap();

        let mut small = [0u8; 2];
        assert_eq!(vs.read(&mut small).await.unwrap(), 2);
        assert_eq!(&small, b"ta");
        assert!(matches!(vs.read_state, ReadState::Draining));

        assert_eq!(vs.read(&mut small).await.unwrap(), 2);
        assert_eq!(&small, b"il");
        assert!(matches!(vs.read_state, ReadState::Passthrough));
        assert_eq!(vs.raw.capacity(), 0);

        server.write_all(b"next").await.unwrap();
        let mut rest = [0u8; 4];
        vs.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"next");

        // Case B: Direct frame with content drained across multiple reads, no trailing raw.
        let (mut vs, mut server) = make_vision_pair();
        server
            .write_all(&server_first_frame(&TEST_UUID, CMD_PADDING_DIRECT, b"hello", 4))
            .await
            .unwrap();
        let mut part = [0u8; 3];
        assert_eq!(vs.read(&mut part).await.unwrap(), 3);
        assert_eq!(&part, b"hel");
        assert!(matches!(vs.read_state, ReadState::Draining));

        assert_eq!(vs.read(&mut part).await.unwrap(), 2);
        assert_eq!(&part[..2], b"lo");
        assert!(matches!(vs.read_state, ReadState::Passthrough));
        assert_eq!(vs.raw.capacity(), 0);
    }

    #[test]
    fn vectored_write_forwarded_only_when_unframed_and_drained() {
        use std::sync::atomic::AtomicUsize;

        struct VectoredSpyWriter {
            written: Arc<Mutex<Vec<u8>>>,
            single_calls: Arc<AtomicUsize>,
            vectored_calls: Arc<AtomicUsize>,
            pending_once: bool,
        }

        impl AsyncRead for VectoredSpyWriter {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for VectoredSpyWriter {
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
                self.written.lock().unwrap().extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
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
                    guard.extend_from_slice(slice);
                    total += slice.len();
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

        let written = Arc::new(Mutex::new(Vec::new()));
        let single_calls = Arc::new(AtomicUsize::new(0));
        let vectored_calls = Arc::new(AtomicUsize::new(0));
        let spy = VectoredSpyWriter {
            written: written.clone(),
            single_calls: single_calls.clone(),
            vectored_calls: vectored_calls.clone(),
            pending_once: true,
        };
        let mut vs = VisionStream::new(spy, Uuid::parse_str(TEST_UUID_STR).unwrap(), None);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        // Framed stage: must not advertise vectored and must encode End frame even via poll_write_vectored.
        assert!(!vs.is_write_vectored());
        let app_data = [TLS_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x01, 0xaa];
        let slices = [IoSlice::new(&[]), IoSlice::new(&app_data)];
        assert!(matches!(
            Pin::new(&mut vs).poll_write_vectored(&mut cx, &slices),
            Poll::Ready(Ok(6))
        ));
        assert_eq!(single_calls.load(Ordering::SeqCst), 1);
        assert_eq!(vectored_calls.load(Ordering::SeqCst), 0);
        assert!(!vs.write_unframed);
        assert!(!vs.is_write_vectored());

        // Flush drains the End frame and transitions to write_unframed.
        assert!(matches!(Pin::new(&mut vs).poll_flush(&mut cx), Poll::Ready(Ok(()))));
        assert!(vs.write_unframed);
        assert!(vs.is_write_vectored());

        // Now vectored writes are forwarded directly.
        let raw_slices = [IoSlice::new(b"ab"), IoSlice::new(b"cd")];
        assert!(matches!(
            Pin::new(&mut vs).poll_write_vectored(&mut cx, &raw_slices),
            Poll::Ready(Ok(4))
        ));
        assert_eq!(vectored_calls.load(Ordering::SeqCst), 1);
        assert!(written.lock().unwrap().ends_with(b"abcd"));
    }
}
