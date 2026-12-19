//! AEAD packet I/O facilities
//!
//! AEAD protocol is defined in <https://shadowsocks.org/doc/aead.html>.
//!
//! ```plain
//! TCP request (before encryption)
//! +------+---------------------+------------------+
//! | ATYP | Destination Address | Destination Port |
//! +------+---------------------+------------------+
//! |  1   |       Variable      |         2        |
//! +------+---------------------+------------------+
//!
//! TCP request (after encryption, *ciphertext*)
//! +--------+--------------+------------------+--------------+---------------+
//! | NONCE  |  *HeaderLen* |   HeaderLen_TAG  |   *Header*   |  Header_TAG   |
//! +--------+--------------+------------------+--------------+---------------+
//! | Fixed  |       2      |       Fixed      |   Variable   |     Fixed     |
//! +--------+--------------+------------------+--------------+---------------+
//!
//! TCP Chunk (before encryption)
//! +----------+
//! |  DATA    |
//! +----------+
//! | Variable |
//! +----------+
//!
//! TCP Chunk (after encryption, *ciphertext*)
//! +--------------+---------------+--------------+------------+
//! |  *DataLen*   |  DataLen_TAG  |    *Data*    |  Data_TAG  |
//! +--------------+---------------+--------------+------------+
//! |      2       |     Fixed     |   Variable   |   Fixed    |
//! +--------------+---------------+--------------+------------+
//! ```
use std::{
    io::{self, ErrorKind, IoSlice},
    marker::Unpin,
    task::{self, Poll},
};

use byte_string::ByteStr;
use bytes::{Buf, BufMut, BytesMut};
use futures::ready;
use log::trace;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{crypto_io::{advance_frame, poll_read_retry}, write::{PendingWrite, Plaintext}};
use crate::{
    context::Context,
    crypto::{CipherKind, v1::Cipher},
    small_bytes::SmallBytes,
};

/// AEAD packet payload must be smaller than 0x3FFF
pub const MAX_PACKET_SIZE: usize = 0x3FFF;
const MAX_COALESCED_WRITE_SIZE: usize = 64 * 1024;
const READ_AHEAD_MIN_CAPACITY: usize = 2048;

/// AEAD Protocol Error
#[derive(thiserror::Error, Debug)]
pub enum ProtocolError {
    #[error(transparent)]
    IoError(#[from] io::Error),
    #[error("header too short, expecting {0} bytes, but found {1} bytes")]
    HeaderTooShort(usize, usize),
    #[error("decrypt data failed")]
    DecryptDataError,
    #[error("decrypt length failed")]
    DecryptLengthError,
    #[error(
        "buffer size too large ({0:#x}), AEAD encryption protocol requires buffer to be smaller than 0x3FFF, the higher two bits must be set to zero"
    )]
    DataTooLong(usize),
}

/// AEAD Protocol result
pub type ProtocolResult<T> = Result<T, ProtocolError>;

impl From<ProtocolError> for io::Error {
    fn from(e: ProtocolError) -> Self {
        match e {
            ProtocolError::IoError(err) => err,
            _ => Self::other(e),
        }
    }
}

#[derive(Debug)]
enum DecryptReadState {
    WaitSalt { key: SmallBytes },
    ReadLength,
    ReadData { length: usize },
    BufferedData { pos: usize, end: usize, frame_end: usize },
    Failed(Option<ProtocolError>),
}

/// Reader wrapper that will decrypt data automatically
pub struct DecryptedReader {
    state: DecryptReadState,
    cipher: Option<Cipher>,
    buffer: BytesMut,
    method: CipherKind,
    salt: Option<SmallBytes>,
    has_handshaked: bool,
}

impl DecryptedReader {
    pub fn new(method: CipherKind, key: &[u8]) -> Self {
        if method.salt_len() > 0 {
            Self {
                state: DecryptReadState::WaitSalt {
                    key: SmallBytes::from_slice(key),
                },
                cipher: None,
                buffer: BytesMut::new(),
                method,
                salt: None,
                has_handshaked: false,
            }
        } else {
            Self {
                state: DecryptReadState::ReadLength,
                cipher: Some(Cipher::new(method, key, &[])),
                buffer: BytesMut::new(),
                method,
                salt: None,
                has_handshaked: false,
            }
        }
    }

    pub fn salt(&self) -> Option<&[u8]> {
        self.salt.as_ref().map(SmallBytes::as_slice)
    }

    fn record_error(&mut self, err: ProtocolError, copied: bool) -> Poll<ProtocolResult<()>> {
        if copied {
            self.state = DecryptReadState::Failed(Some(err));
            Ok(()).into()
        } else {
            self.state = DecryptReadState::Failed(None);
            Err(err).into()
        }
    }

    /// Attempt to read decrypted data from stream
    pub fn poll_read_decrypted<S>(
        &mut self,
        cx: &mut task::Context<'_>,
        context: &Context,
        stream: &mut S,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<ProtocolResult<()>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        let mut copied = false;
        loop {
            match self.state {
                DecryptReadState::Failed(ref mut pending) => {
                    let err = pending.take().unwrap_or_else(|| {
                        io::Error::new(ErrorKind::InvalidData, "shadowsocks reader already failed").into()
                    });
                    return Err(err).into();
                }
                DecryptReadState::WaitSalt { ref key } => {
                    let key = key.clone();
                    if let Err(err) = ready!(self.poll_read_salt(cx, stream, key.as_slice())) {
                        return self.record_error(err, copied);
                    }

                    self.buffer.advance(self.method.salt_len());
                    self.state = DecryptReadState::ReadLength;
                    self.has_handshaked = true;
                }
                DecryptReadState::ReadLength => {
                    let length_len = 2 + self.method.tag_len();
                    if copied && self.buffer.len() < length_len {
                        return Ok(()).into();
                    }
                    match ready!(self.poll_read_length(cx, stream)) {
                        Ok(None) => return Ok(()).into(),
                        Ok(Some(length)) => {
                            self.state = DecryptReadState::ReadData { length };
                        }
                        Err(err) => return self.record_error(err, copied),
                    }
                }
                DecryptReadState::ReadData { length } => {
                    let data_len = length + self.method.tag_len();
                    if copied && self.buffer.len() < data_len {
                        return Ok(()).into();
                    }
                    match ready!(self.poll_read_data(cx, context, stream, length)) {
                        Ok(frame_end) => {
                            self.state = DecryptReadState::BufferedData {
                                pos: 0,
                                end: length,
                                frame_end,
                            };
                        }
                        Err(err) => return self.record_error(err, copied),
                    }
                }
                DecryptReadState::BufferedData { ref mut pos, end, frame_end } => {
                    if *pos < end {
                        let buffered = &self.buffer[*pos..end];
                        let consumed = usize::min(buffered.len(), buf.remaining());
                        buf.put_slice(&buffered[..consumed]);
                        *pos += consumed;
                        copied = true;

                        if *pos < end {
                            return Ok(()).into();
                        }
                    }

                    advance_frame(&mut self.buffer, frame_end);
                    self.state = DecryptReadState::ReadLength;
                    if copied && buf.remaining() == 0 {
                        return Ok(()).into();
                    }
                }
            }
        }
    }

    fn poll_read_salt<S>(&mut self, cx: &mut task::Context<'_>, stream: &mut S, key: &[u8]) -> Poll<ProtocolResult<()>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        let salt_len = self.method.salt_len();
        if self.buffer.capacity() < READ_AHEAD_MIN_CAPACITY {
            self.buffer.reserve(READ_AHEAD_MIN_CAPACITY - self.buffer.len());
        }

        let n = ready!(self.poll_read_buffered(cx, stream, salt_len))?;
        if n < salt_len {
            return Err(io::Error::from(ErrorKind::UnexpectedEof).into()).into();
        }

        let salt = &self.buffer[..salt_len];
        // #442 Remember salt in filter after first successful decryption.
        //
        // If we check salt right here will allow attacker to flood our filter and eventually block all of our legitimate clients' requests.
        self.salt = Some(SmallBytes::from_slice(salt));

        trace!("got AEAD salt {:?}", ByteStr::new(salt));

        let cipher = Cipher::new(self.method, key, salt);

        self.cipher = Some(cipher);

        Ok(()).into()
    }

    fn poll_read_length<S>(&mut self, cx: &mut task::Context<'_>, stream: &mut S) -> Poll<ProtocolResult<Option<usize>>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        let length_len = 2 + self.method.tag_len();

        let n = ready!(self.poll_read_buffered(cx, stream, length_len))?;
        if n == 0 {
            return Ok(None).into();
        }

        let cipher = self.cipher.as_mut().expect("cipher is None");

        let m = &mut self.buffer[..length_len];
        let length = Self::decrypt_length(cipher, m)?;
        self.buffer.advance(length_len);

        Ok(Some(length)).into()
    }

    fn poll_read_data<S>(
        &mut self,
        cx: &mut task::Context<'_>,
        context: &Context,
        stream: &mut S,
        size: usize,
    ) -> Poll<ProtocolResult<usize>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        let data_len = size + self.method.tag_len();

        let n = ready!(self.poll_read_buffered(cx, stream, data_len))?;
        if n == 0 {
            return Err(io::Error::from(ErrorKind::UnexpectedEof).into()).into();
        }

        let cipher = self.cipher.as_mut().expect("cipher is None");

        let m = &mut self.buffer[..data_len];
        if !cipher.decrypt_packet(m) {
            return Err(ProtocolError::DecryptDataError).into();
        }

        // Check repeated salt after first successful decryption #442
        if let Some(salt) = self.salt.take() {
            context.check_nonce_replay(self.method, salt.as_slice())?;
        }

        Ok(data_len).into()
    }

    fn poll_read_buffered<S>(
        &mut self,
        cx: &mut task::Context<'_>,
        stream: &mut S,
        min_size: usize,
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        assert!(min_size != 0);

        while self.buffer.len() < min_size {
            self.buffer.reserve(min_size - self.buffer.len());
            let mut read_buf = ReadBuf::uninit(self.buffer.spare_capacity_mut());
            ready!(poll_read_retry(stream, cx, &mut read_buf))?;

            let n = read_buf.filled().len();
            if n == 0 {
                if !self.buffer.is_empty() {
                    return Err(ErrorKind::UnexpectedEof.into()).into();
                } else {
                    return Ok(0).into();
                }
            }

            // SAFETY: `poll_read` initialized the first `n` bytes of `spare_capacity_mut()`.
            unsafe {
                self.buffer.advance_mut(n);
            }
        }

        Ok(min_size).into()
    }

    fn decrypt_length(cipher: &mut Cipher, m: &mut [u8]) -> ProtocolResult<usize> {
        let plen = {
            if !cipher.decrypt_packet(m) {
                return Err(ProtocolError::DecryptLengthError);
            }

            u16::from_be_bytes([m[0], m[1]]) as usize
        };

        if plen > MAX_PACKET_SIZE {
            // https://shadowsocks.org/doc/aead.html
            //
            // AEAD TCP protocol have reserved the higher two bits for future use
            return Err(ProtocolError::DataTooLong(plen));
        }

        Ok(plen)
    }

    /// Check if handshake finished
    pub fn handshaked(&self) -> bool {
        self.has_handshaked
    }
}

/// Writer wrapper that will encrypt data automatically
pub struct EncryptedWriter {
    cipher: Cipher,
    buffer: BytesMut,
    pending: PendingWrite,
    salt: SmallBytes,
}

impl EncryptedWriter {
    /// Creates a new EncryptedWriter
    pub fn new(method: CipherKind, key: &[u8], nonce: &[u8]) -> Self {
        // nonce should be sent with the first packet
        let mut buffer = BytesMut::with_capacity(nonce.len());
        buffer.put(nonce);

        Self {
            cipher: Cipher::new(method, key, nonce),
            buffer,
            pending: PendingWrite::default(),
            salt: SmallBytes::from_slice(nonce),
        }
    }

    /// Salt (nonce)
    pub fn salt(&self) -> &[u8] {
        self.salt.as_slice()
    }

    fn encode_record(&mut self, input: &mut Plaintext<'_>, len: usize) {
        let tag_len = self.cipher.tag_len();
        let start = self.buffer.len();
        self.buffer.put_u16(len as u16);
        self.buffer.resize(start + 2 + tag_len, 0);
        self.cipher.encrypt_packet(&mut self.buffer[start..]);

        let start = self.buffer.len();
        input.append(&mut self.buffer, len);
        self.buffer.resize(start + len + tag_len, 0);
        self.cipher.encrypt_packet(&mut self.buffer[start..]);
    }

    pub(super) fn poll_drain<S: AsyncWrite + Unpin + ?Sized>(
        &mut self, cx: &mut task::Context<'_>, stream: &mut S,
    ) -> Poll<io::Result<()>> {
        self.pending.poll_drain(cx, stream, &mut self.buffer)
    }

    /// Attempt to write encrypted data into the writer
    pub fn poll_write_encrypted<S>(
        &mut self,
        cx: &mut task::Context<'_>,
        stream: &mut S,
        buf: &[u8],
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        self.poll_write_vectored(cx, stream, &[IoSlice::new(buf)])
    }

    pub(super) fn poll_write_vectored<S>(
        &mut self,
        cx: &mut task::Context<'_>,
        stream: &mut S,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        ready!(self.poll_drain(cx, stream))?;
        let mut input = Plaintext::new(slices);
        let len = input.prefix_len(MAX_COALESCED_WRITE_SIZE);
        let tag_len = self.cipher.tag_len();
        let record_count = len.div_ceil(MAX_PACKET_SIZE).max(1);
        self.buffer.reserve(len + record_count * (2 + 2 * tag_len));
        for index in 0..record_count {
            self.encode_record(&mut input, (len - index * MAX_PACKET_SIZE).min(MAX_PACKET_SIZE));
        }

        self.pending.submit(cx, stream, &mut self.buffer)?;
        Poll::Ready(Ok(len))
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use super::*;
    use std::{collections::VecDeque, future::poll_fn};
    use futures::task::noop_waker;
    use tokio::io::AsyncWriteExt;

    use crate::{
        config::ServerType,
        context::Context as SsContext,
        relay::tcprelay::crypto_io::{CryptoRead, CryptoStream, StreamType},
    };

    #[derive(Default)]
    struct CountingWriter {
        writes: Vec<usize>,
        data: Vec<u8>,
        max_chunk: Option<usize>,
        block_every: usize,
        calls: usize,
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.calls += 1;
            if self.block_every > 0 && self.calls % self.block_every == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = self.max_chunk.map_or(buf.len(), |limit| buf.len().min(limit));
            self.writes.push(n);
            self.data.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct ScriptedReader {
        chunks: VecDeque<Vec<u8>>,
        poll_count: usize,
        eof: bool,
    }

    impl AsyncRead for ScriptedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.poll_count += 1;
            if let Some(front) = self.chunks.front_mut() {
                let n = front.len().min(buf.remaining());
                buf.put_slice(&front[..n]);
                front.drain(..n);
                if front.is_empty() {
                    self.chunks.pop_front();
                }
                Poll::Ready(Ok(()))
            } else if self.eof {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    async fn encrypt_chunks(method: CipherKind, key: &[u8], salt: &[u8], chunks: &[&[u8]]) -> Vec<u8> {
        let mut writer = EncryptedWriter::new(method, key, salt);
        let mut sink = CountingWriter::default();
        for chunk in chunks {
            let mut offset = 0;
            if chunk.is_empty() {
                poll_fn(|cx| writer.poll_write_encrypted(cx, &mut sink, &[])).await.unwrap();
                continue;
            }
            while offset < chunk.len() {
                let n = poll_fn(|cx| writer.poll_write_encrypted(cx, &mut sink, &chunk[offset..]))
                    .await
                    .unwrap();
                offset += n;
            }
        }
        sink.data
    }

    #[tokio::test]
    async fn received_nonce_available_before_first_payload_decryption() {
        let method = CipherKind::AES_256_GCM;
        let key = [5u8; 32];
        let salt = [9u8; 32];
        let wire = encrypt_chunks(method, &key, &salt, &[b"hello"]).await;
        // Split right before the end of the first encrypted payload chunk.
        let split = salt.len() + 2 + method.tag_len() + 2;

        let reader = ScriptedReader {
            chunks: VecDeque::from([wire[..split].to_vec()]),
            poll_count: 0,
            eof: false,
        };
        struct DummyRw(ScriptedReader);
        impl AsyncRead for DummyRw {
            fn poll_read(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for DummyRw {
            fn poll_write(self: Pin<&mut Self>, _: &mut task::Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let context = SsContext::new_shared(ServerType::Local);
        let mut stream = CryptoStream::from_stream(&context, DummyRw(reader), StreamType::Client, method, &key);
        let waker = noop_waker();
        let mut cx = task::Context::from_waker(&waker);
        let mut out = [0u8; 16];
        let mut rb = ReadBuf::new(&mut out);

        assert!(Pin::new(&mut stream).poll_read_decrypted(&mut cx, &context, &mut rb).is_pending());
        assert_eq!(stream.received_nonce(), Some(&salt[..]));

        stream.get_mut().0.chunks.push_back(wire[split..].to_vec());
        assert!(matches!(
            Pin::new(&mut stream).poll_read_decrypted(&mut cx, &context, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), b"hello");
        assert_eq!(stream.received_nonce(), None);
    }

    #[tokio::test]
    async fn coalesced_write_packs_16k_plus_one_and_70k_across_backpressure() {
        let method = CipherKind::AES_256_GCM;
        let key = [3u8; 32];
        let salt = [7u8; 32];

        // 16384B (MAX_PACKET_SIZE + 1) fits in a single underlying write syscall.
        let mut writer = EncryptedWriter::new(method, &key, &salt);
        let mut sink = CountingWriter::default();
        let payload_16k: Vec<u8> = (0..(MAX_PACKET_SIZE + 1)).map(|i| (i % 251) as u8).collect();
        let consumed = poll_fn(|cx| writer.poll_write_encrypted(cx, &mut sink, &payload_16k)).await.unwrap();
        assert_eq!(consumed, payload_16k.len());
        assert_eq!(sink.writes.len(), 1);

        let context = SsContext::new(ServerType::Local);
        let mut reader = DecryptedReader::new(method, &key);
        let mut wire = ScriptedReader {
            chunks: VecDeque::from([sink.data]),
            poll_count: 0,
            eof: true,
        };
        let mut decoded = Vec::new();
        let mut scratch = [0u8; 4096];
        loop {
            let mut rb = ReadBuf::new(&mut scratch);
            poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire, &mut rb)).await.unwrap();
            if rb.filled().is_empty() {
                break;
            }
            decoded.extend_from_slice(rb.filled());
        }
        assert_eq!(decoded, payload_16k);

        // 70 KiB across Pending and short writes (> MAX_COALESCED_WRITE_SIZE).
        let mut writer = EncryptedWriter::new(method, &key, &salt);
        let mut sink = CountingWriter {
            max_chunk: Some(5000),
            block_every: 3,
            ..Default::default()
        };
        let payload_70k: Vec<u8> = (0..(70 * 1024)).map(|i| (i % 239) as u8).collect();
        let mut sent = 0;
        while sent < payload_70k.len() {
            let n = poll_fn(|cx| writer.poll_write_encrypted(cx, &mut sink, &payload_70k[sent..]))
                .await
                .unwrap();
            assert!(n <= MAX_COALESCED_WRITE_SIZE);
            sent += n;
        }
        poll_fn(|cx| writer.poll_drain(cx, &mut sink)).await.unwrap();
        sink.shutdown().await.unwrap();

        let mut reader = DecryptedReader::new(method, &key);
        let mut wire = ScriptedReader {
            chunks: VecDeque::from([sink.data]),
            poll_count: 0,
            eof: true,
        };
        decoded.clear();
        loop {
            let mut rb = ReadBuf::new(&mut scratch);
            poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire, &mut rb)).await.unwrap();
            if rb.filled().is_empty() {
                break;
            }
            decoded.extend_from_slice(rb.filled());
        }
        assert_eq!(decoded, payload_70k);
    }

    #[tokio::test]
    async fn read_ahead_batches_subsequent_chunks_with_small_read_bufs() {
        let method = CipherKind::AES_256_GCM;
        let key = [4u8; 32];
        let salt = [8u8; 32];
        let large_chunk = vec![0x5a; 4096];
        let c1 = b"first-small-chunk".as_slice();
        let c2 = b"".as_slice();
        let c3 = b"second-small-chunk-after-empty".as_slice();
        let wire = encrypt_chunks(method, &key, &salt, &[&large_chunk, c1, c2, c3]).await;

        let first_frame_end = salt.len() + 2 + method.tag_len() + large_chunk.len() + method.tag_len();
        let mut reader = DecryptedReader::new(method, &key);
        let context = SsContext::new(ServerType::Local);
        let mut wire_reader = ScriptedReader {
            chunks: VecDeque::from([
                wire[..first_frame_end].to_vec(),
                wire[first_frame_end..].to_vec(),
            ]),
            poll_count: 0,
            eof: true,
        };

        let mut out = Vec::new();
        let mut large_buf = [0u8; 4096];
        while out.len() < large_chunk.len() {
            let mut rb = ReadBuf::new(&mut large_buf);
            poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire_reader, &mut rb))
                .await
                .unwrap();
            out.extend_from_slice(rb.filled());
        }
        assert_eq!(out, large_chunk);
        let polls_after_first = wire_reader.poll_count;

        let mut small = [0u8; 7];
        let mut tail = Vec::new();
        loop {
            let mut rb = ReadBuf::new(&mut small);
            poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire_reader, &mut rb))
                .await
                .unwrap();
            if rb.filled().is_empty() {
                break;
            }
            tail.extend_from_slice(rb.filled());
        }
        let mut expected_tail = Vec::new();
        expected_tail.extend_from_slice(c1);
        expected_tail.extend_from_slice(c3);
        assert_eq!(tail, expected_tail);
        // One read for all 3 small chunks (length+data) plus one read returning EOF.
        assert_eq!(wire_reader.poll_count - polls_after_first, 2);

        // Truncated trailing frame yields UnexpectedEof.
        let mut reader = DecryptedReader::new(method, &key);
        let mut truncated = ScriptedReader {
            chunks: VecDeque::from([wire[..wire.len() - 3].to_vec()]),
            poll_count: 0,
            eof: true,
        };
        let mut err = None;
        loop {
            let mut rb = ReadBuf::new(&mut large_buf);
            match poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut truncated, &mut rb)).await {
                Ok(()) if rb.filled().is_empty() => break,
                Ok(()) => {}
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        assert!(matches!(err, Some(ProtocolError::IoError(e)) if e.kind() == ErrorKind::UnexpectedEof));
    }

    #[tokio::test]
    async fn read_ahead_does_not_reallocate_when_next_frame_already_buffered() {
        let method = CipherKind::AES_256_GCM;
        let key = [6u8; 32];
        let salt = [2u8; 32];
        let warm_chunk = vec![0x11; 4096];
        let prefetched_chunk = vec![0x22; 3500];
        let wire = encrypt_chunks(method, &key, &salt, &[&warm_chunk, &prefetched_chunk]).await;

        let warm_end = salt.len() + 2 + method.tag_len() + warm_chunk.len() + method.tag_len();
        let mut reader = DecryptedReader::new(method, &key);
        let context = SsContext::new(ServerType::Local);
        let mut wire_reader = ScriptedReader {
            chunks: VecDeque::from([
                wire[..warm_end].to_vec(),
                wire[warm_end..].to_vec(),
            ]),
            poll_count: 0,
            eof: true,
        };

        let mut out = vec![0u8; 4096];
        let mut got = Vec::new();
        while got.len() < warm_chunk.len() {
            let mut rb = ReadBuf::new(&mut out);
            poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire_reader, &mut rb))
                .await
                .unwrap();
            got.extend_from_slice(rb.filled());
        }
        assert_eq!(got, warm_chunk);

        let cap_before = reader.buffer.capacity();
        // Read just 1 byte first to trigger one read-ahead that pulls the whole 3500B frame.
        let mut one = [0u8; 1];
        let mut rb = ReadBuf::new(&mut one);
        poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire_reader, &mut rb))
            .await
            .unwrap();
        assert_eq!(rb.filled(), &[0x22]);
        assert!(reader.buffer.capacity() <= cap_before);

        got.clear();
        got.extend_from_slice(rb.filled());
        loop {
            let mut rb = ReadBuf::new(&mut out);
            poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire_reader, &mut rb))
                .await
                .unwrap();
            if rb.filled().is_empty() {
                break;
            }
            got.extend_from_slice(rb.filled());
        }
        assert_eq!(got, prefetched_chunk);
        assert!(reader.buffer.capacity() <= cap_before);
    }

    #[tokio::test]
    async fn salt_and_first_frame_read_in_one_poll_and_coalesce_small_frames() {
        let method = CipherKind::AES_256_GCM;
        let key = [1u8; 32];
        let salt = [9u8; 32];
        let wire = encrypt_chunks(method, &key, &salt, &[b"one-", b"two-", b"three"]).await;
        let mut reader = DecryptedReader::new(method, &key);
        let context = SsContext::new(ServerType::Local);
        let mut wire_reader = ScriptedReader {
            chunks: VecDeque::from([wire]),
            poll_count: 0,
            eof: true,
        };
        let mut out = [0u8; 64];
        let mut rb = ReadBuf::new(&mut out);
        poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire_reader, &mut rb))
            .await
            .unwrap();
        assert_eq!(rb.filled(), b"one-two-three");
        assert_eq!(wire_reader.poll_count, 1);
    }

    #[tokio::test]
    async fn coalesced_read_defers_second_frame_data_error_until_next_poll() {
        let method = CipherKind::AES_256_GCM;
        let key = [1u8; 32];
        let salt = [9u8; 32];
        let mut wire = encrypt_chunks(method, &key, &salt, &[b"one", b"two"]).await;
        let last = wire.len() - 1;
        wire[last] ^= 0xff;

        let mut reader = DecryptedReader::new(method, &key);
        let context = SsContext::new(ServerType::Local);
        let mut wire_reader = ScriptedReader {
            chunks: VecDeque::from([wire]),
            poll_count: 0,
            eof: true,
        };

        let mut out = [0u8; 64];
        let mut rb = ReadBuf::new(&mut out);
        poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire_reader, &mut rb))
            .await
            .unwrap();
        assert_eq!(rb.filled(), b"one");

        let mut rb = ReadBuf::new(&mut out);
        let err = poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire_reader, &mut rb))
            .await
            .unwrap_err();
        assert!(matches!(err, ProtocolError::DecryptDataError));
        assert!(rb.filled().is_empty());

        let mut rb = ReadBuf::new(&mut out);
        let err = poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire_reader, &mut rb))
            .await
            .unwrap_err();
        assert!(matches!(err, ProtocolError::IoError(e) if e.kind() == ErrorKind::InvalidData));
    }

    #[tokio::test]
    async fn coalesced_read_defers_second_frame_length_error_until_next_poll() {
        let method = CipherKind::AES_256_GCM;
        let key = [1u8; 32];
        let salt = [9u8; 32];
        let mut wire = encrypt_chunks(method, &key, &salt, &[b"one", b"two"]).await;
        let frame2_len_start = salt.len() + 2 + method.tag_len() + 3 + method.tag_len();
        wire[frame2_len_start] ^= 0xff;

        let mut reader = DecryptedReader::new(method, &key);
        let context = SsContext::new(ServerType::Local);
        let mut wire_reader = ScriptedReader {
            chunks: VecDeque::from([wire]),
            poll_count: 0,
            eof: true,
        };

        let mut out = [0u8; 64];
        let mut rb = ReadBuf::new(&mut out);
        poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire_reader, &mut rb))
            .await
            .unwrap();
        assert_eq!(rb.filled(), b"one");

        let mut rb = ReadBuf::new(&mut out);
        let err = poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire_reader, &mut rb))
            .await
            .unwrap_err();
        assert!(matches!(err, ProtocolError::DecryptLengthError));
        assert!(rb.filled().is_empty());

        let mut rb = ReadBuf::new(&mut out);
        let err = poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut wire_reader, &mut rb))
            .await
            .unwrap_err();
        assert!(matches!(err, ProtocolError::IoError(e) if e.kind() == ErrorKind::InvalidData));
    }
}
