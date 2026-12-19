//! AEAD 2022 packet I/O facilities
//!
//! ```plain
//! TCP Header (before encryption)
//!
//! +--------+--------+--------+--------+--------+--------+--------+--------+--------+
//! | TYPE   | TIMESTAMP (BE)                                                        |
//! +--------+--------+--------+--------+--------+--------+--------+--------+--------+
//! | ATYP   | ADDRESS ... (Variable Length ...)
//! +--------+--------+--------+--------+--------+--------+--------+--------+--------+
//! | PORT (BE)       | Padding Length  | Padding (Variable Length ...)
//! +--------+--------+--------+--------+--------+--------+--------+--------+--------+
//!
//! TCP Request Header (after encryption, *ciphertext*)
//!
//! +--------+--------+--------+--------+--------+--------+--------+--------+
//! | SALT (Variable Length ...)
//! +--------+--------+--------+--------+--------+--------+--------+--------+--------+--------+--------+
//! | AEAD (TYPE + TIMESTAMP + HEADER_LENGTH)                                                          |
//! +--------+--------+--------+--------+--------+--------+--------+--------+--------+--------+--------+
//! | AEAD (ATYP + ADDRESS + PORT + PADDING_LENGTH + PADDING)
//! +--------+--------+--------+--------+--------+--------+--------+--------+--------+--------+--------+
//!
//! TCP Respond Header (after encryption, *ciphertext*)
//!
//! +--------+--------+--------+--------+--------+--------+--------+--------+
//! | SALT (Variable Length ...)
//! +--------+--------+--------+--------+--------+--------+--------+--------+--------+--------+--------+
//! | AEAD (TYPE + TIMESTAMP + REQUEST_SALT + DATA_LENGTH)
//! +--------+--------+--------+--------+--------+--------+--------+--------+--------+--------+--------+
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
    io::{self, Cursor, ErrorKind, IoSlice},
    marker::Unpin,
    sync::Arc,
    task::{self, Poll},
    time::SystemTime,
};

use aws_lc_rs::cipher::{DecryptingKey, EncryptingKey};
use byte_string::ByteStr;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures::ready;
use log::{error, trace};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    crypto_io::{StreamType, advance_frame, poll_read_retry},
    request_header::{Aead2022TcpRequestHeader, SERVER_STREAM_TIMESTAMP_MAX_DIFF},
    write::{PendingWrite, Plaintext},
};
use crate::{
    config::{ServerUserManager, method_support_eih},
    context::Context,
    crypto::{CipherKind, v2::tcp::TcpCipher},
    relay::aead_2022::{aes_block_key, decrypt_aes_block, encrypt_aes_block},
    small_bytes::SmallBytes,
};

#[inline]
fn get_now_timestamp() -> u64 {
    match SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        Ok(n) => n.as_secs(),
        Err(_) => panic!("SystemTime::now() is before UNIX Epoch!"),
    }
}

/// AEAD packet payload must be smaller than 0xFFFF (u16::MAX)
pub const MAX_PACKET_SIZE: usize = 0xFFFF;
const READ_AHEAD_MIN_CAPACITY: usize = 1024;

const AEAD2022_EIH_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

#[inline]
fn derive_eih_subkey(key: &[u8], salt: &[u8]) -> [u8; blake3::OUT_LEN] {
    let mut hasher = blake3::Hasher::new_derive_key(AEAD2022_EIH_SUBKEY_CONTEXT);
    hasher.update(key);
    hasher.update(salt);
    *hasher.finalize().as_bytes()
}

/// AEAD 2022 Protocol Error
#[derive(thiserror::Error, Debug)]
pub enum ProtocolError {
    #[error(transparent)]
    IoError(#[from] io::Error),
    #[error("header too short, expecting {0} bytes, but found {1} bytes")]
    HeaderTooShort(usize, usize),
    #[error("missing extended identity header")]
    MissingExtendedIdentityHeader,
    #[error("invalid client user identity {:?}", ByteStr::new(.0))]
    InvalidClientUser(Bytes),
    #[error("decrypt header chunk failed")]
    DecryptHeaderChunkError,
    #[error("decrypt data failed")]
    DecryptDataError,
    #[error("decrypt length failed")]
    DecryptLengthError,
    #[error("invalid stream type, expecting {0:#x}, but found {1:#x}")]
    InvalidStreamType(u8, u8),
    #[error("invalid timestamp {0} - now {1} = {ts_diff}", ts_diff = *.0 as i64 - *.1 as i64)]
    InvalidTimestamp(u64, u64),
}

/// AEAD 2022 Protocol result
pub type ProtocolResult<T> = Result<T, ProtocolError>;

impl From<ProtocolError> for io::Error {
    fn from(e: ProtocolError) -> Self {
        match e {
            ProtocolError::IoError(err) => err,
            _ => Self::other(e),
        }
    }
}

enum DecryptReadState {
    ReadHeader { key: SmallBytes },
    ReadLength,
    ReadData { length: usize },
    BufferedData { pos: usize, end: usize, frame_end: usize },
    Failed(Option<ProtocolError>),
}

enum ChunkReadStatus {
    Ready,
    Eof,
    NeedMore,
}

/// Reader wrapper that will decrypt data automatically
pub struct DecryptedReader {
    stream_ty: StreamType,
    state: DecryptReadState,
    cipher: Option<TcpCipher>,
    buffer: BytesMut,
    method: CipherKind,
    salt: Option<SmallBytes>,
    request_salt: Option<SmallBytes>,
    user_manager: Option<Arc<ServerUserManager>>,
    user_key: Option<SmallBytes>,
    has_handshaked: bool,
}

impl DecryptedReader {
    pub fn new(stream_ty: StreamType, method: CipherKind, key: &[u8]) -> Self {
        Self::with_user_manager(stream_ty, method, key, None)
    }

    pub fn with_user_manager(
        stream_ty: StreamType,
        method: CipherKind,
        key: &[u8],
        user_manager: Option<Arc<ServerUserManager>>,
    ) -> Self {
        if method.salt_len() > 0 {
            Self {
                stream_ty,
                state: DecryptReadState::ReadHeader {
                    key: SmallBytes::from_slice(key),
                },
                cipher: None,
                buffer: BytesMut::new(),
                method,
                salt: None,
                request_salt: None,
                user_manager,
                user_key: None,
                has_handshaked: false,
            }
        } else {
            Self {
                stream_ty,
                state: DecryptReadState::ReadHeader {
                    key: SmallBytes::empty(), // EMPTY SALT, no allocation
                },
                cipher: Some(TcpCipher::new(method, key, &[])),
                buffer: BytesMut::new(),
                method,
                salt: None,
                request_salt: None,
                user_manager,
                user_key: None,
                has_handshaked: false,
            }
        }
    }

    pub fn salt(&self) -> Option<&[u8]> {
        self.salt.as_ref().map(SmallBytes::as_slice)
    }

    // Before the handshake this slot holds the expected salt. A matching
    // response authenticates it, so we can reuse the same storage afterwards.
    pub(super) fn expect_request_salt(&mut self, salt: &[u8]) {
        self.request_salt = Some(SmallBytes::from_slice(salt));
    }

    pub fn request_salt(&self) -> Option<&[u8]> {
        if !self.has_handshaked {
            return None;
        }
        self.request_salt
            .as_ref()
            .map(SmallBytes::as_slice)
            .filter(|&n| !n.is_empty())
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
                DecryptReadState::BufferedData { ref mut pos, end, frame_end } => {
                    if *pos < end {
                        let consumed = (end - *pos).min(buf.remaining());
                        buf.put_slice(&self.buffer[*pos..*pos + consumed]);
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
                _ => match ready!(self.poll_read_chunk(cx, context, stream, !copied)) {
                    Ok(ChunkReadStatus::Ready) => {}
                    Ok(ChunkReadStatus::Eof | ChunkReadStatus::NeedMore) => return Ok(()).into(),
                    Err(err) => return self.record_error(err, copied),
                },
            }
        }
    }

    pub(super) fn poll_read_request<S>(
        &mut self, cx: &mut task::Context<'_>, context: &Context, stream: &mut S,
    ) -> Poll<ProtocolResult<Aead2022TcpRequestHeader>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        match ready!(self.poll_read_chunk(cx, context, stream, true)) {
            Ok(ChunkReadStatus::Ready) => {}
            Ok(ChunkReadStatus::Eof | ChunkReadStatus::NeedMore) => {
                self.state = DecryptReadState::Failed(None);
                return Err(io::Error::from(ErrorKind::UnexpectedEof).into()).into();
            }
            Err(err) => {
                self.state = DecryptReadState::Failed(None);
                return Err(err).into();
            }
        }
        let DecryptReadState::BufferedData { end, frame_end, .. } = self.state else {
            unreachable!("completed read must buffer a data chunk");
        };
        let (header, consumed) = Aead2022TcpRequestHeader::read_chunk(&self.buffer[..end])?;
        self.state = DecryptReadState::BufferedData { pos: consumed, end, frame_end };
        Ok(header).into()
    }

    fn poll_read_chunk<S>(
        &mut self, cx: &mut task::Context<'_>, context: &Context, stream: &mut S, allow_read: bool,
    ) -> Poll<ProtocolResult<ChunkReadStatus>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        loop {
            let length = match self.state {
                DecryptReadState::Failed(ref mut pending) => {
                    let err = pending.take().unwrap_or_else(|| {
                        io::Error::new(ErrorKind::InvalidData, "shadowsocks reader already failed").into()
                    });
                    return Err(err).into();
                }
                DecryptReadState::ReadHeader { ref key } => {
                    if !allow_read {
                        return Ok(ChunkReadStatus::NeedMore).into();
                    }
                    let key = key.clone();
                    let length = ready!(self.poll_read_header(cx, context, stream, key.as_slice()))?;
                    self.has_handshaked = length.is_some();
                    // Header is read in a single call without read-ahead.
                    self.buffer.clear();
                    if let Some(first_len) = length {
                        // The first length is in the header. Subsequent records
                        // also need room for a separately authenticated length.
                        let tag = self.method.tag_len();
                        let target = (first_len + tag + 2 + tag).max(READ_AHEAD_MIN_CAPACITY);
                        if self.buffer.capacity() < target {
                            self.buffer.reserve(target);
                        }
                    }
                    length
                }
                DecryptReadState::ReadLength => {
                    if !allow_read && self.buffer.len() < 2 + self.method.tag_len() {
                        return Ok(ChunkReadStatus::NeedMore).into();
                    }
                    ready!(self.poll_read_length(cx, stream))?
                }
                DecryptReadState::ReadData { length } => {
                    if !allow_read && self.buffer.len() < length + self.method.tag_len() {
                        return Ok(ChunkReadStatus::NeedMore).into();
                    }
                    let frame_end = ready!(self.poll_read_data(cx, stream, length))?;
                    self.state = DecryptReadState::BufferedData { pos: 0, end: length, frame_end };
                    return Ok(ChunkReadStatus::Ready).into();
                }
                DecryptReadState::BufferedData { .. } => return Ok(ChunkReadStatus::Ready).into(),
            };
            let Some(length) = length else {
                return Ok(ChunkReadStatus::Eof).into();
            };
            self.state = DecryptReadState::ReadData { length };
        }
    }

    fn poll_read_header<S>(
        &mut self,
        cx: &mut task::Context<'_>,
        context: &Context,
        stream: &mut S,
        key: &[u8],
    ) -> Poll<ProtocolResult<Option<usize>>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        let salt_len = self.method.salt_len();

        // Header chunk, SALE + AEAD(TYPE + TIMESTAMP [+ REQUEST_SALT] + LENGTH) must be read in one call
        let request_salt_len = match self.stream_ty {
            StreamType::Client => salt_len,
            StreamType::Server => 0,
        };
        let require_eih =
            self.stream_ty == StreamType::Server && method_support_eih(self.method) && self.user_manager.is_some();
        let eih_len = if require_eih { 16 } else { 0 };
        let header_len = salt_len + eih_len + 1 + 8 + request_salt_len + 2 + self.method.tag_len();
        if self.buffer.len() < header_len {
            self.buffer.resize(header_len, 0);
        }
        let mut read_buf = ReadBuf::new(&mut self.buffer[..header_len]);
        ready!(poll_read_retry(stream, cx, &mut read_buf))?;
        let header_buf = read_buf.filled_mut();
        if header_buf.is_empty() {
            // EOF.
            return Ok(None).into();
        } else if header_buf.len() != header_len {
            return Err(ProtocolError::HeaderTooShort(header_len, header_buf.len())).into();
        }

        let (salt, mut header_chunk) = header_buf.split_at_mut(salt_len);

        trace!("got AEAD salt {:?}", ByteStr::new(salt));

        // Extensible Identity Header
        // https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/main/2022-2-shadowsocks-2022-extensible-identity-headers.md
        let mut cipher = if require_eih {
            match self.user_manager {
                Some(ref user_manager) => {
                    // Assume we have at least 1 EIH
                    if header_chunk.len() < 16 {
                        error!("expecting EIH, but header chunk len: {}", header_chunk.len());
                        return Err(ProtocolError::MissingExtendedIdentityHeader).into();
                    }

                    let (eih, remain_header_chunk) = header_chunk.split_at_mut(16);
                    header_chunk = remain_header_chunk;

                    let identity_sub_key = derive_eih_subkey(key, salt);
                    let key = aes_block_key(self.method, &identity_sub_key[..self.method.key_len()]);
                    let cipher = DecryptingKey::ecb(key).expect("AES identity decryption key");
                    let mut user_hash = <[u8; 16]>::try_from(&*eih).expect("fixed EIH block");
                    decrypt_aes_block(&cipher, &mut user_hash);

                    let user_hash = user_hash.as_slice();
                    trace!(
                        "server EIH {:?}, hash: {:?}",
                        ByteStr::new(eih),
                        ByteStr::new(user_hash)
                    );

                    match user_manager.get_user_by_hash(user_hash) {
                        None => {
                            return Err(ProtocolError::InvalidClientUser(Bytes::copy_from_slice(user_hash))).into();
                        }
                        Some(user) => {
                            trace!("{:?} chosen by EIH", user);
                            self.user_key = Some(SmallBytes::from_slice(user.key()));
                            TcpCipher::new(self.method, user.key(), salt)
                        }
                    }
                }
                _ => {
                    unreachable!("user_manager must not be None")
                }
            }
        } else {
            TcpCipher::new(self.method, key, salt)
        };

        // Decrypt the header chunk
        if !cipher.decrypt_packet(header_chunk) {
            return Err(ProtocolError::DecryptHeaderChunkError).into();
        }

        let mut header_reader = Cursor::new(header_chunk);

        let stream_ty = header_reader.get_u8();
        let expected_stream_ty = match self.stream_ty {
            StreamType::Client => 1, // Receive from server, so type == SERVER (1)
            StreamType::Server => 0,
        };
        if stream_ty != expected_stream_ty {
            return Err(ProtocolError::InvalidStreamType(expected_stream_ty, stream_ty)).into();
        }

        let timestamp = header_reader.get_u64();
        let now = get_now_timestamp();
        if now.abs_diff(timestamp) > SERVER_STREAM_TIMESTAMP_MAX_DIFF {
            return Err(ProtocolError::InvalidTimestamp(timestamp, now)).into();
        }

        // Server respond packet will contain a request salt
        if request_salt_len > 0 {
            let pos = header_reader.position() as usize;
            let end = pos + salt_len;
            if header_reader.get_ref().len() < end {
                return Err(io::Error::from(ErrorKind::UnexpectedEof).into()).into();
            }
            let received = &header_reader.get_ref()[pos..end];
            if let Some(expected) = &self.request_salt {
                if expected.as_slice() != received {
                    return Err(io::Error::other("received TCP response header with unmatched salt").into()).into();
                }
            } else {
                self.request_salt = Some(SmallBytes::from_slice(received));
            }
            header_reader.advance(salt_len);
        }

        let data_length = header_reader.get_u16();

        trace!(
            "got AEAD header stream_type: {}, timestamp: {}, length: {}, request_salt: {:?}",
            stream_ty,
            timestamp,
            data_length,
            self.request_salt.as_ref().map(SmallBytes::as_slice).map(ByteStr::new)
        );

        // Salt doesn't need to be checked in client, because it has request_salt in respond header
        if self.stream_ty == StreamType::Server {
            // Check repeated salt after first successful decryption #442
            //
            // If we check salt right here will allow attacker to flood our filter and eventually block all of our legitimate clients' requests.

            context.check_nonce_replay(self.method, salt)?;
        }

        self.salt = Some(SmallBytes::from_slice(salt));

        self.cipher = Some(cipher);
        Ok(Some(data_length as usize)).into()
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

    fn poll_read_data<S>(&mut self, cx: &mut task::Context<'_>, stream: &mut S, size: usize) -> Poll<ProtocolResult<usize>>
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

        Ok(data_len).into()
    }

    fn poll_read_buffered<S>(&mut self, cx: &mut task::Context<'_>, stream: &mut S, min_size: usize) -> Poll<io::Result<usize>>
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

    fn decrypt_length(cipher: &mut TcpCipher, m: &mut [u8]) -> ProtocolResult<usize> {
        let plen = {
            if !cipher.decrypt_packet(m) {
                return Err(ProtocolError::DecryptLengthError);
            }

            u16::from_be_bytes([m[0], m[1]]) as usize
        };

        Ok(plen)
    }

    /// Get authenticated user key
    pub fn user_key(&self) -> Option<&[u8]> {
        self.user_key.as_ref().map(SmallBytes::as_slice)
    }

    /// Check if handshake finished
    pub fn handshaked(&self) -> bool {
        self.has_handshaked
    }
}

/// Writer wrapper that will encrypt data automatically
pub struct EncryptedWriter {
    stream_ty: StreamType,
    cipher: TcpCipher,
    method: CipherKind,
    buffer: BytesMut,
    pending: PendingWrite,
    first: bool,
    salt: SmallBytes,
    request_salt: Option<SmallBytes>,
}

impl EncryptedWriter {
    /// Creates a new EncryptedWriter
    pub fn new(stream_ty: StreamType, method: CipherKind, key: &[u8], nonce: &[u8]) -> Self {
        const EMPTY_IDENTITY: [Bytes; 0] = [];
        Self::with_identity(stream_ty, method, key, nonce, &EMPTY_IDENTITY)
    }

    /// Creates a new EncryptedWriter with identities
    pub fn with_identity(
        stream_ty: StreamType,
        method: CipherKind,
        key: &[u8],
        nonce: &[u8],
        identity_keys: &[Bytes],
    ) -> Self {
        // nonce should be sent with the first packet
        let mut buffer = BytesMut::with_capacity(nonce.len() + identity_keys.len() * 16);
        buffer.put(nonce);

        // Extensible Identity Headers
        // https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/main/2022-2-shadowsocks-2022-extensible-identity-headers.md
        #[inline]
        fn make_eih(method: CipherKind, sub_key: &[u8], ipsk: &[u8], buffer: &mut BytesMut) {
            let ipsk_hash = blake3::hash(ipsk);
            let ipsk_plain_text = &ipsk_hash.as_bytes()[0..16];

            let key = aes_block_key(method, &sub_key[..method.key_len()]);
            let cipher = EncryptingKey::ecb(key).expect("AES identity encryption key");
            let mut block = <[u8; 16]>::try_from(ipsk_plain_text).expect("fixed identity hash");
            encrypt_aes_block(&cipher, &mut block);

            trace!(
                "client EIH {:?}, hash: {:?}",
                ByteStr::new(&block),
                ByteStr::new(ipsk_plain_text)
            );
            buffer.put_slice(&block);
        }

        if stream_ty == StreamType::Client && method_support_eih(method) {
            let mut sub_key: Option<[u8; blake3::OUT_LEN]> = None;

            for ipsk in identity_keys {
                if let Some(ref sub_key) = sub_key {
                    make_eih(method, sub_key, ipsk, &mut buffer);
                }

                sub_key = Some(derive_eih_subkey(ipsk, nonce));
            }

            if let Some(ref sub_key) = sub_key {
                make_eih(method, sub_key, key, &mut buffer);
            }
        }

        Self {
            stream_ty,
            cipher: TcpCipher::new(method, key, nonce),
            method,
            buffer,
            pending: PendingWrite::default(),
            first: true,
            salt: SmallBytes::from_slice(nonce),
            request_salt: None,
        }
    }

    /// Salt (nonce)
    pub fn salt(&self) -> &[u8] {
        self.salt.as_slice()
    }

    /// Set request salt (for server stream type)
    pub fn set_request_salt(&mut self, request_salt: &[u8]) {
        debug_assert!(self.stream_ty == StreamType::Server);
        self.request_salt = Some(SmallBytes::from_slice(request_salt));
    }

    /// Reset cipher with key
    pub fn reset_cipher_with_key(&mut self, key: &[u8]) {
        self.cipher = TcpCipher::new(self.method, key, self.salt.as_slice());
    }

    fn encrypt_chunk(&mut self, start: usize) {
        self.buffer.resize(self.buffer.len() + self.cipher.tag_len(), 0);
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
        let len = input.prefix_len(MAX_PACKET_SIZE);
        let first = self.first;
        self.first = false;
        let tag_len = self.cipher.tag_len();
        let header_len = if first {
            1 + 8 + self.request_salt.as_ref().map_or(0, SmallBytes::len)
        } else {
            0
        };
        self.buffer.reserve(header_len + 2 + len + 2 * tag_len);

        let start = self.buffer.len();
        if first {
            let stream_ty = match self.stream_ty {
                StreamType::Client => 0,
                StreamType::Server => 1,
            };
            self.buffer.put_u8(stream_ty);
            self.buffer.put_u64(get_now_timestamp());
            if let Some(ref salt) = self.request_salt {
                self.buffer.put_slice(salt.as_slice());
            }
        }
        self.buffer.put_u16(len as u16);
        self.encrypt_chunk(start);

        let start = self.buffer.len();
        input.append(&mut self.buffer, len);
        self.encrypt_chunk(start);

        self.pending.submit(cx, stream, &mut self.buffer)?;
        Poll::Ready(Ok(len))
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use super::*;
    use std::{collections::VecDeque, future::poll_fn};

    use crate::{config::ServerType, context::Context as SsContext, relay::Address};

    struct ScriptedIo {
        chunks: VecDeque<Vec<u8>>,
        written: Vec<u8>,
        poll_reads: usize,
        eof: bool,
    }

    impl AsyncRead for ScriptedIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.poll_reads += 1;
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

    impl AsyncWrite for ScriptedIo {
        fn poll_write(mut self: Pin<&mut Self>, _: &mut task::Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn equal_sized_records_reuse_capacity_after_small_frames() {
        let method = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
        let key = [7; 32];
        let context = SsContext::new(ServerType::Server);
        let mut writer = EncryptedWriter::new(StreamType::Client, method, &key, &[3; 32]);
        let mut reader = DecryptedReader::new(StreamType::Server, method, &key);
        let mut capacity = None;
        for size in [16383, 16383, 64, 16383] {
            let payload = vec![42; size];
            let mut wire = Vec::new();
            poll_fn(|cx| writer.poll_write_encrypted(cx, &mut wire, &payload))
                .await.unwrap();
            let mut input = wire.as_slice();
            let mut out = vec![0; size];
            let mut buf = ReadBuf::new(&mut out);
            poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut input, &mut buf))
                .await.unwrap();
            assert_eq!(buf.filled(), payload);
            let current = reader.buffer.capacity();
            assert_eq!(*capacity.get_or_insert(current), current);
        }
    }

    #[tokio::test]
    async fn short_fixed_header_still_fails_and_server_request_isolates_read_ahead() {
        let method = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
        let key = [7u8; 32];
        let context = SsContext::new(ServerType::Server);

        // SIP022 fixed header must be read in one call.
        let mut short_reader = DecryptedReader::new(StreamType::Server, method, &key);
        let mut io = ScriptedIo {
            chunks: VecDeque::from([vec![0u8; 10]]),
            written: Vec::new(),
            poll_reads: 0,
            eof: false,
        };
        let err = poll_fn(|cx| short_reader.poll_read_request(cx, &context, &mut io))
            .await
            .unwrap_err();
        assert!(matches!(err, ProtocolError::HeaderTooShort(_, 10)));

        // Build a request chunk (addr + padding + large payload) followed by two small chunks.
        let salt = [3u8; 32];
        let mut writer = EncryptedWriter::new(StreamType::Client, method, &key, &salt);
        let mut capture = ScriptedIo {
            chunks: VecDeque::new(),
            written: Vec::new(),
            poll_reads: 0,
            eof: false,
        };
        let target = Address::from(("example.test".to_owned(), 443));
        let first_payload = vec![0x3c; 4096];
        let mut first_chunk = BytesMut::new();
        target.write_to_buf(&mut first_chunk);
        first_chunk.put_u16(0);
        first_chunk.put_slice(&first_payload);

        let tail_a = b"chunk-a".as_slice();
        let tail_b = b"chunk-b".as_slice();
        for data in [first_chunk.as_ref(), tail_a, b"", tail_b] {
            let mut off = 0;
            if data.is_empty() {
                poll_fn(|cx| writer.poll_write_encrypted(cx, &mut capture, &[]))
                    .await
                    .unwrap();
                continue;
            }
            while off < data.len() {
                off += poll_fn(|cx| writer.poll_write_encrypted(cx, &mut capture, &data[off..]))
                    .await
                    .unwrap();
            }
        }
        let wire = capture.written;
        let header_len = method.salt_len() + 1 + 8 + 2 + method.tag_len();
        let first_end = header_len + first_chunk.len() + method.tag_len();

        // Feed fixed header + first chunk, then coalesce all remaining chunks in one read.
        let mut server_io = ScriptedIo {
            chunks: VecDeque::from([
                wire[..header_len].to_vec(),
                wire[header_len..first_end].to_vec(),
                wire[first_end..].to_vec(),
            ]),
            written: Vec::new(),
            poll_reads: 0,
            eof: true,
        };
        let mut server_reader = DecryptedReader::new(StreamType::Server, method, &key);
        let req = poll_fn(|cx| server_reader.poll_read_request(cx, &context, &mut server_io))
            .await
            .unwrap();
        assert_eq!(req.addr, target);

        let mut got_first = Vec::new();
        let mut buf = [0u8; 4096];
        while got_first.len() < first_payload.len() {
            let mut rb = ReadBuf::new(&mut buf);
            poll_fn(|cx| server_reader.poll_read_decrypted(cx, &context, &mut server_io, &mut rb))
                .await
                .unwrap();
            got_first.extend_from_slice(rb.filled());
        }
        assert_eq!(got_first, first_payload);
        let polls_before_tail = server_io.poll_reads;

        let mut small = [0u8; 5];
        let mut got_tail = Vec::new();
        loop {
            let mut rb = ReadBuf::new(&mut small);
            poll_fn(|cx| server_reader.poll_read_decrypted(cx, &context, &mut server_io, &mut rb))
                .await
                .unwrap();
            if rb.filled().is_empty() {
                break;
            }
            got_tail.extend_from_slice(rb.filled());
        }
        let mut expected_tail = Vec::new();
        expected_tail.extend_from_slice(tail_a);
        expected_tail.extend_from_slice(tail_b);
        assert_eq!(got_tail, expected_tail);
        assert_eq!(server_io.poll_reads - polls_before_tail, 2);
    }

    #[tokio::test]
    async fn read_decrypted_coalesces_already_buffered_small_frames() {
        let method = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
        let key = [7u8; 32];
        let salt = [5u8; 32];
        let context = SsContext::new(ServerType::Server);
        let mut writer = EncryptedWriter::new(StreamType::Client, method, &key, &salt);
        let mut capture = ScriptedIo {
            chunks: VecDeque::new(),
            written: Vec::new(),
            poll_reads: 0,
            eof: false,
        };
        for data in [b"alpha-".as_slice(), b"beta-", b"gamma"] {
            poll_fn(|cx| writer.poll_write_encrypted(cx, &mut capture, data))
                .await
                .unwrap();
        }
        let wire = capture.written;
        let header_len = method.salt_len() + 1 + 8 + 2 + method.tag_len();
        let mut server_io = ScriptedIo {
            chunks: VecDeque::from([wire[..header_len].to_vec(), wire[header_len..].to_vec()]),
            written: Vec::new(),
            poll_reads: 0,
            eof: true,
        };
        let mut reader = DecryptedReader::new(StreamType::Server, method, &key);
        let mut out = [0u8; 64];
        let mut rb = ReadBuf::new(&mut out);
        poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut server_io, &mut rb))
            .await
            .unwrap();
        assert_eq!(rb.filled(), b"alpha-beta-gamma");
        assert_eq!(server_io.poll_reads, 2);
    }

    #[tokio::test]
    async fn coalesced_read_defers_second_frame_data_error_until_next_poll() {
        let method = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
        let key = [7u8; 32];
        let salt = [5u8; 32];
        let context = SsContext::new(ServerType::Server);
        let mut writer = EncryptedWriter::new(StreamType::Client, method, &key, &salt);
        let mut capture = ScriptedIo {
            chunks: VecDeque::new(),
            written: Vec::new(),
            poll_reads: 0,
            eof: false,
        };
        for data in [b"one".as_slice(), b"two"] {
            poll_fn(|cx| writer.poll_write_encrypted(cx, &mut capture, data))
                .await
                .unwrap();
        }
        let mut wire = capture.written;
        let last = wire.len() - 1;
        wire[last] ^= 0xff;
        let header_len = method.salt_len() + 1 + 8 + 2 + method.tag_len();
        let mut server_io = ScriptedIo {
            chunks: VecDeque::from([wire[..header_len].to_vec(), wire[header_len..].to_vec()]),
            written: Vec::new(),
            poll_reads: 0,
            eof: true,
        };
        let mut reader = DecryptedReader::new(StreamType::Server, method, &key);
        let mut out = [0u8; 64];
        let mut rb = ReadBuf::new(&mut out);
        poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut server_io, &mut rb))
            .await
            .unwrap();
        assert_eq!(rb.filled(), b"one");

        let mut rb = ReadBuf::new(&mut out);
        let err = poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut server_io, &mut rb))
            .await
            .unwrap_err();
        assert!(matches!(err, ProtocolError::DecryptDataError));
        assert!(rb.filled().is_empty());

        let mut rb = ReadBuf::new(&mut out);
        let err = poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut server_io, &mut rb))
            .await
            .unwrap_err();
        assert!(matches!(err, ProtocolError::IoError(e) if e.kind() == ErrorKind::InvalidData));
    }

    #[tokio::test]
    async fn coalesced_read_defers_second_frame_length_error_until_next_poll() {
        let method = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
        let key = [7u8; 32];
        let salt = [5u8; 32];
        let context = SsContext::new(ServerType::Server);
        let mut writer = EncryptedWriter::new(StreamType::Client, method, &key, &salt);
        let mut capture = ScriptedIo {
            chunks: VecDeque::new(),
            written: Vec::new(),
            poll_reads: 0,
            eof: false,
        };
        for data in [b"one".as_slice(), b"two"] {
            poll_fn(|cx| writer.poll_write_encrypted(cx, &mut capture, data))
                .await
                .unwrap();
        }
        let mut wire = capture.written;
        let header_len = method.salt_len() + 1 + 8 + 2 + method.tag_len();
        let frame2_len_start = header_len + 3 + method.tag_len();
        wire[frame2_len_start] ^= 0xff;
        let mut server_io = ScriptedIo {
            chunks: VecDeque::from([wire[..header_len].to_vec(), wire[header_len..].to_vec()]),
            written: Vec::new(),
            poll_reads: 0,
            eof: true,
        };
        let mut reader = DecryptedReader::new(StreamType::Server, method, &key);
        let mut out = [0u8; 64];
        let mut rb = ReadBuf::new(&mut out);
        poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut server_io, &mut rb))
            .await
            .unwrap();
        assert_eq!(rb.filled(), b"one");

        let mut rb = ReadBuf::new(&mut out);
        let err = poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut server_io, &mut rb))
            .await
            .unwrap_err();
        assert!(matches!(err, ProtocolError::DecryptLengthError));
        assert!(rb.filled().is_empty());

        let mut rb = ReadBuf::new(&mut out);
        let err = poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut server_io, &mut rb))
            .await
            .unwrap_err();
        assert!(matches!(err, ProtocolError::IoError(e) if e.kind() == ErrorKind::InvalidData));
    }
}
