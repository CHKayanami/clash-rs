//! IO facilities for TCP relay

use std::{
    fmt,
    io::{self, IoSlice},
    marker::Unpin,
    pin::Pin,
    sync::Arc,
    task::{self, Poll},
};

#[cfg(any(feature = "stream-cipher", feature = "aead-cipher", feature = "aead-cipher-2022"))]
use byte_string::ByteStr;
use bytes::Bytes;
#[cfg(any(feature = "aead-cipher", feature = "aead-cipher-2022"))]
use bytes::{Buf, BufMut, BytesMut};
use futures::ready;
#[cfg(any(feature = "stream-cipher", feature = "aead-cipher", feature = "aead-cipher-2022"))]
use log::trace;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(feature = "aead-cipher-2022")]
use crate::relay::socks5::Address;
use crate::{
    config::ServerUserManager,
    context::Context,
    crypto::{CipherCategory, CipherKind},
};

#[cfg(feature = "aead-cipher")]
use super::aead::{
    DecryptedReader as AeadDecryptedReader, EncryptedWriter as AeadEncryptedWriter,
    MAX_PACKET_SIZE as AEAD_MAX_PACKET_SIZE,
};
#[cfg(feature = "aead-cipher-2022")]
use super::aead_2022::{
    DecryptedReader as Aead2022DecryptedReader, EncryptedWriter as Aead2022EncryptedWriter,
    MAX_PACKET_SIZE as AEAD2022_MAX_PACKET_SIZE,
};
#[cfg(feature = "stream-cipher")]
use super::stream::{DecryptedReader as StreamDecryptedReader, EncryptedWriter as StreamEncryptedWriter};

/// TCP shadowsocks protocol error
#[derive(thiserror::Error, Debug)]
pub enum ProtocolError {
    #[error(transparent)]
    IoError(#[from] io::Error),
    #[cfg(feature = "stream-cipher")]
    #[error(transparent)]
    StreamError(#[from] super::stream::ProtocolError),
    #[cfg(feature = "aead-cipher")]
    #[error(transparent)]
    AeadError(#[from] super::aead::ProtocolError),
    #[cfg(feature = "aead-cipher-2022")]
    #[error(transparent)]
    Aead2022Error(#[from] super::aead_2022::ProtocolError),
}

/// TCP shadowsocks protocol result
pub type ProtocolResult<T> = Result<T, ProtocolError>;

impl From<ProtocolError> for io::Error {
    fn from(e: ProtocolError) -> Self {
        match e {
            ProtocolError::IoError(err) => err,
            #[cfg(feature = "stream-cipher")]
            ProtocolError::StreamError(err) => err.into(),
            #[cfg(feature = "aead-cipher")]
            ProtocolError::AeadError(err) => err.into(),
            #[cfg(feature = "aead-cipher-2022")]
            ProtocolError::Aead2022Error(err) => err.into(),
        }
    }
}

/// The type of TCP stream
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamType {
    /// Client -> Server
    Client,
    /// Server -> Client
    Server,
}

/// Reclaim the consumed prefix while the buffer is empty. Waiting until the
/// next large frame is partially buffered can force BytesMut to grow instead.
#[cfg(any(feature = "aead-cipher", feature = "aead-cipher-2022"))]
#[inline]
pub(super) fn advance_frame(buffer: &mut BytesMut, frame_end: usize) {
    let capacity = buffer.capacity();
    buffer.advance(frame_end);
    if buffer.is_empty() {
        let _ = buffer.try_reclaim(capacity);
    }
}

/// An interrupted read consumes no input. Yield before retrying so a transport
/// that repeatedly reports EINTR cannot spin inside one poll.
#[cfg(any(feature = "aead-cipher", feature = "aead-cipher-2022"))]
pub(super) fn poll_read_retry<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S, cx: &mut task::Context<'_>, buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    match Pin::new(stream).poll_read(cx, buf) {
        Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        result => result,
    }
}

/// Read into `buffer` until it holds at least `min_size` bytes or EOF is reached.
/// Returns `Ok(0)` only on clean EOF with an empty buffer; partial trailing bytes
/// report `UnexpectedEof`.
#[cfg(any(feature = "aead-cipher", feature = "aead-cipher-2022"))]
pub(super) fn poll_read_buffered<S: AsyncRead + Unpin + ?Sized>(
    buffer: &mut BytesMut,
    stream: &mut S,
    cx: &mut task::Context<'_>,
    min_size: usize,
) -> Poll<io::Result<usize>> {
    assert!(min_size != 0);

    while buffer.len() < min_size {
        buffer.reserve(min_size - buffer.len());
        let mut read_buf = ReadBuf::uninit(buffer.spare_capacity_mut());
        ready!(poll_read_retry(stream, cx, &mut read_buf))?;

        let n = read_buf.filled().len();
        if n == 0 {
            if !buffer.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into()).into();
            } else {
                return Ok(0).into();
            }
        }

        // SAFETY: `poll_read_retry` delegates to `AsyncRead::poll_read`, which
        // guarantees the first `n = read_buf.filled().len()` bytes of
        // `buffer.spare_capacity_mut()` have been initialized.
        unsafe {
            buffer.advance_mut(n);
        }
    }

    Ok(min_size).into()
}

/// Reader for reading encrypted data stream from shadowsocks' tunnel
#[allow(clippy::large_enum_variant)]
pub enum DecryptedReader {
    None,
    #[cfg(feature = "aead-cipher")]
    Aead(AeadDecryptedReader),
    #[cfg(feature = "stream-cipher")]
    Stream(StreamDecryptedReader),
    #[cfg(feature = "aead-cipher-2022")]
    Aead2022(Aead2022DecryptedReader),
}

impl DecryptedReader {
    /// Create a new reader for reading encrypted data
    pub fn new(stream_ty: StreamType, method: CipherKind, key: &[u8]) -> Self {
        Self::with_user_manager(stream_ty, method, key, None)
    }

    /// Create a new reader for reading encrypted data
    pub fn with_user_manager(
        stream_ty: StreamType,
        method: CipherKind,
        key: &[u8],
        user_manager: Option<Arc<ServerUserManager>>,
    ) -> Self {
        if cfg!(not(feature = "aead-cipher-2022")) {
            let _ = stream_ty;
            let _ = user_manager;
        }

        match method.category() {
            #[cfg(feature = "stream-cipher")]
            CipherCategory::Stream => Self::Stream(StreamDecryptedReader::new(method, key)),
            #[cfg(feature = "aead-cipher")]
            CipherCategory::Aead => Self::Aead(AeadDecryptedReader::new(method, key)),
            CipherCategory::None => {
                let _ = method;
                let _ = key;
                Self::None
            }
            #[cfg(feature = "aead-cipher-2022")]
            CipherCategory::Aead2022 => Self::Aead2022(Aead2022DecryptedReader::with_user_manager(
                stream_ty,
                method,
                key,
                user_manager,
            )),
        }
    }

    /// Attempt to read decrypted data from `stream`
    #[inline]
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
        match *self {
            #[cfg(feature = "stream-cipher")]
            Self::Stream(ref mut reader) => reader.poll_read_decrypted(cx, context, stream, buf).map_err(Into::into),
            #[cfg(feature = "aead-cipher")]
            Self::Aead(ref mut reader) => reader.poll_read_decrypted(cx, context, stream, buf).map_err(Into::into),
            Self::None => {
                let _ = context;
                Pin::new(stream).poll_read(cx, buf).map_err(Into::into)
            }
            #[cfg(feature = "aead-cipher-2022")]
            Self::Aead2022(ref mut reader) => reader.poll_read_decrypted(cx, context, stream, buf).map_err(Into::into),
        }
    }

    /// Get received IV (Stream) or Salt (AEAD, AEAD2022)
    pub fn nonce(&self) -> Option<&[u8]> {
        match *self {
            #[cfg(feature = "stream-cipher")]
            Self::Stream(ref reader) => reader.iv(),
            #[cfg(feature = "aead-cipher")]
            Self::Aead(ref reader) => reader.salt(),
            Self::None => None,
            #[cfg(feature = "aead-cipher-2022")]
            Self::Aead2022(ref reader) => reader.salt(),
        }
    }

    /// Get received request Salt (AEAD2022)
    pub fn request_nonce(&self) -> Option<&[u8]> {
        match *self {
            #[cfg(feature = "stream-cipher")]
            Self::Stream(..) => None,
            #[cfg(feature = "aead-cipher")]
            Self::Aead(..) => None,
            Self::None => None,
            #[cfg(feature = "aead-cipher-2022")]
            Self::Aead2022(ref reader) => reader.request_salt(),
        }
    }

    /// Get authenticated user key (AEAD2022)
    pub fn user_key(&self) -> Option<&[u8]> {
        match *self {
            #[cfg(feature = "stream-cipher")]
            Self::Stream(..) => None,
            #[cfg(feature = "aead-cipher")]
            Self::Aead(..) => None,
            Self::None => None,
            #[cfg(feature = "aead-cipher-2022")]
            Self::Aead2022(ref reader) => reader.user_key(),
        }
    }

    pub fn handshaked(&self) -> bool {
        match *self {
            #[cfg(feature = "stream-cipher")]
            Self::Stream(ref reader) => reader.handshaked(),
            #[cfg(feature = "aead-cipher")]
            Self::Aead(ref reader) => reader.handshaked(),
            Self::None => true,
            #[cfg(feature = "aead-cipher-2022")]
            Self::Aead2022(ref reader) => reader.handshaked(),
        }
    }
}

/// Writer for writing encrypted data stream into shadowsocks' tunnel
#[allow(clippy::large_enum_variant)]
pub enum EncryptedWriter {
    None,
    #[cfg(feature = "aead-cipher")]
    Aead(AeadEncryptedWriter),
    #[cfg(feature = "stream-cipher")]
    Stream(StreamEncryptedWriter),
    #[cfg(feature = "aead-cipher-2022")]
    Aead2022(Aead2022EncryptedWriter),
}

impl EncryptedWriter {
    /// Create a new writer for writing encrypted data
    pub fn new(stream_ty: StreamType, method: CipherKind, key: &[u8], nonce: &[u8]) -> Self {
        if cfg!(not(feature = "aead-cipher-2022")) {
            let _ = stream_ty;
        }

        match method.category() {
            #[cfg(feature = "stream-cipher")]
            CipherCategory::Stream => Self::Stream(StreamEncryptedWriter::new(method, key, nonce)),
            #[cfg(feature = "aead-cipher")]
            CipherCategory::Aead => Self::Aead(AeadEncryptedWriter::new(method, key, nonce)),
            CipherCategory::None => {
                let _ = key;
                let _ = nonce;
                Self::None
            }
            #[cfg(feature = "aead-cipher-2022")]
            CipherCategory::Aead2022 => Self::Aead2022(Aead2022EncryptedWriter::new(stream_ty, method, key, nonce)),
        }
    }

    /// Create a new writer for writing encrypted data
    pub fn with_identity(
        stream_ty: StreamType,
        method: CipherKind,
        key: &[u8],
        nonce: &[u8],
        identity_keys: &[Bytes],
    ) -> Self {
        if cfg!(not(feature = "aead-cipher-2022")) {
            let _ = stream_ty;
            let _ = identity_keys;
        }

        match method.category() {
            #[cfg(feature = "stream-cipher")]
            CipherCategory::Stream => Self::Stream(StreamEncryptedWriter::new(method, key, nonce)),
            #[cfg(feature = "aead-cipher")]
            CipherCategory::Aead => Self::Aead(AeadEncryptedWriter::new(method, key, nonce)),
            CipherCategory::None => {
                let _ = key;
                let _ = nonce;
                Self::None
            }
            #[cfg(feature = "aead-cipher-2022")]
            CipherCategory::Aead2022 => Self::Aead2022(Aead2022EncryptedWriter::with_identity(
                stream_ty,
                method,
                key,
                nonce,
                identity_keys,
            )),
        }
    }

    /// Finish buffered ciphertext before flushing or closing the transport.
    pub fn poll_drain<S: AsyncWrite + Unpin + ?Sized>(
        &mut self, cx: &mut task::Context<'_>, stream: &mut S,
    ) -> Poll<io::Result<()>> {
        match self {
            #[cfg(feature = "stream-cipher")]
            Self::Stream(writer) => writer.poll_drain(cx, stream),
            #[cfg(feature = "aead-cipher")]
            Self::Aead(writer) => writer.poll_drain(cx, stream),
            #[cfg(feature = "aead-cipher-2022")]
            Self::Aead2022(writer) => writer.poll_drain(cx, stream),
            Self::None => {
                let _ = (cx, stream);
                Poll::Ready(Ok(()))
            }
        }
    }

    /// Accept plaintext, buffering one encrypted write under backpressure.
    /// Call `poll_drain` before flushing the underlying stream.
    #[inline]
    pub fn poll_write_encrypted<S>(
        &mut self,
        cx: &mut task::Context<'_>,
        stream: &mut S,
        buf: &[u8],
    ) -> Poll<ProtocolResult<usize>>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        match *self {
            #[cfg(feature = "stream-cipher")]
            Self::Stream(ref mut writer) => writer.poll_write_encrypted(cx, stream, buf).map_err(Into::into),
            #[cfg(feature = "aead-cipher")]
            Self::Aead(ref mut writer) => writer.poll_write_encrypted(cx, stream, buf).map_err(Into::into),
            Self::None => Pin::new(stream).poll_write(cx, buf).map_err(Into::into),
            #[cfg(feature = "aead-cipher-2022")]
            Self::Aead2022(ref mut writer) => writer.poll_write_encrypted(cx, stream, buf).map_err(Into::into),
        }
    }

    fn poll_write_vectored<S>(
        &mut self,
        cx: &mut task::Context<'_>,
        stream: &mut S,
        buf: &[IoSlice<'_>],
    ) -> Poll<ProtocolResult<usize>>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        match *self {
            #[cfg(feature = "stream-cipher")]
            Self::Stream(ref mut writer) => writer.poll_write_vectored(cx, stream, buf).map_err(Into::into),
            #[cfg(feature = "aead-cipher")]
            Self::Aead(ref mut writer) => writer.poll_write_vectored(cx, stream, buf).map_err(Into::into),
            Self::None => Pin::new(stream).poll_write_vectored(cx, buf).map_err(Into::into),
            #[cfg(feature = "aead-cipher-2022")]
            Self::Aead2022(ref mut writer) => writer.poll_write_vectored(cx, stream, buf).map_err(Into::into),
        }
    }

    /// Get sent IV (Stream) or Salt (AEAD, AEAD2022)
    pub fn nonce(&self) -> &[u8] {
        match *self {
            #[cfg(feature = "stream-cipher")]
            Self::Stream(ref writer) => writer.iv(),
            #[cfg(feature = "aead-cipher")]
            Self::Aead(ref writer) => writer.salt(),
            Self::None => &[],
            #[cfg(feature = "aead-cipher-2022")]
            Self::Aead2022(ref writer) => writer.salt(),
        }
    }

    /// Set request nonce (for server stream of AEAD2022)
    pub fn set_request_nonce(&mut self, request_nonce: &[u8]) {
        match *self {
            #[cfg(feature = "aead-cipher-2022")]
            Self::Aead2022(ref mut writer) => writer.set_request_salt(request_nonce),
            _ => {
                let _ = request_nonce;
                panic!("only AEAD-2022 cipher could send request salt");
            }
        }
    }

    /// Reset cipher with authenticated user key
    pub fn reset_cipher_with_key(&mut self, key: &[u8]) {
        match *self {
            #[cfg(feature = "aead-cipher-2022")]
            Self::Aead2022(ref mut writer) => writer.reset_cipher_with_key(key),
            _ => {
                let _ = key;
                panic!("only AEAD-2022 cipher could authenticate with multiple users");
            }
        }
    }
}

/// A bidirectional stream for read/write encrypted data in shadowsocks' tunnel
pub struct CryptoStream<S> {
    stream: S,
    dec: DecryptedReader,
    enc: EncryptedWriter,
    method: CipherKind,
    has_handshaked: bool,
}

impl<S> fmt::Debug for CryptoStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CryptoStream")
            .field("method", &self.method)
            .field("has_handshaked", &self.has_handshaked)
            .finish()
    }
}

impl<S> CryptoStream<S> {
    /// Create a new CryptoStream with the underlying stream connection
    pub fn from_stream(context: &Context, stream: S, stream_ty: StreamType, method: CipherKind, key: &[u8]) -> Self {
        const EMPTY_IDENTITY: [Bytes; 0] = [];
        Self::from_stream_with_identity(context, stream, stream_ty, method, key, &EMPTY_IDENTITY, None)
    }

    /// Create a new CryptoStream with the underlying stream connection
    pub fn from_stream_with_identity(
        context: &Context,
        stream: S,
        stream_ty: StreamType,
        method: CipherKind,
        key: &[u8],
        identity_keys: &[Bytes],
        user_manager: Option<Arc<ServerUserManager>>,
    ) -> Self {
        let category = method.category();

        if category == CipherCategory::None {
            // Fast-path for none cipher
            return Self::new_none(stream, method);
        }

        let prev_len = match category {
            #[cfg(feature = "stream-cipher")]
            CipherCategory::Stream => method.iv_len(),
            #[cfg(feature = "aead-cipher")]
            CipherCategory::Aead => method.salt_len(),
            CipherCategory::None => 0,
            #[cfg(feature = "aead-cipher-2022")]
            CipherCategory::Aead2022 => method.salt_len(),
        };

        #[cfg(any(feature = "aead-cipher", feature = "aead-cipher-2022"))]
        const MAX_STACK_SALT_LEN: usize = 64;
        #[cfg(any(feature = "aead-cipher", feature = "aead-cipher-2022"))]
        let mut stack_salt = [0u8; MAX_STACK_SALT_LEN];
        #[cfg(any(feature = "stream-cipher", feature = "aead-cipher", feature = "aead-cipher-2022"))]
        let mut heap_iv: Vec<u8> = Vec::new();

        let iv: &[u8] = match category {
            #[cfg(feature = "stream-cipher")]
            CipherCategory::Stream => {
                heap_iv.resize(prev_len, 0);
                context.generate_nonce(method, &mut heap_iv);
                trace!("generated Stream cipher IV {:?}", ByteStr::new(&heap_iv));
                &heap_iv
            }
            #[cfg(feature = "aead-cipher")]
            CipherCategory::Aead => {
                let nonce = if prev_len <= stack_salt.len() {
                    &mut stack_salt[..prev_len]
                } else {
                    heap_iv.resize(prev_len, 0);
                    &mut heap_iv
                };
                context.generate_nonce(method, nonce);
                trace!("generated AEAD cipher salt {:?}", ByteStr::new(nonce));
                nonce
            }
            CipherCategory::None => {
                debug_assert_eq!(prev_len, 0);
                let _ = context;
                &[]
            }
            #[cfg(feature = "aead-cipher-2022")]
            CipherCategory::Aead2022 => {
                // AEAD-2022 has a request-salt in respond header, so the generated salt doesn't need to be remembered.
                let nonce = if prev_len <= stack_salt.len() {
                    &mut stack_salt[..prev_len]
                } else {
                    heap_iv.resize(prev_len, 0);
                    &mut heap_iv
                };
                context.generate_nonce(method, nonce);
                trace!("generated AEAD cipher salt {:?}", ByteStr::new(nonce));
                nonce
            }
        };

        Self {
            stream,
            dec: DecryptedReader::with_user_manager(stream_ty, method, key, user_manager),
            enc: EncryptedWriter::with_identity(stream_ty, method, key, iv, identity_keys),
            method,
            has_handshaked: false,
        }
    }

    fn new_none(stream: S, method: CipherKind) -> Self {
        Self {
            stream,
            dec: DecryptedReader::None,
            enc: EncryptedWriter::None,
            method,
            has_handshaked: false,
        }
    }

    /// Return a reference to the underlying stream
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Return a mutable reference to the underlying stream
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Consume the CryptoStream and return the internal stream instance
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Get received IV (Stream) or Salt (AEAD, AEAD2022)
    #[inline]
    pub fn received_nonce(&self) -> Option<&[u8]> {
        self.dec.nonce()
    }

    /// Get authenticated user key (AEAD2022).
    /// Returns the key of the user that was authenticated during the handshake,
    /// or `None` for single-user mode or non-AEAD2022 ciphers.
    #[inline]
    pub fn user_key(&self) -> Option<&[u8]> {
        self.dec.user_key()
    }

    /// Get sent IV (Stream) or Salt (AEAD, AEAD2022)
    #[inline]
    pub fn sent_nonce(&self) -> &[u8] {
        self.enc.nonce()
    }

    /// Received request salt from server (AEAD2022)
    #[inline]
    pub fn received_request_nonce(&self) -> Option<&[u8]> {
        self.dec.request_nonce()
    }

    /// Set request nonce (for server stream of AEAD2022)
    #[inline]
    pub fn set_request_nonce(&mut self, request_nonce: &[u8]) {
        self.enc.set_request_nonce(request_nonce)
    }

    #[cfg(feature = "aead-cipher-2022")]
    pub(crate) fn set_request_nonce_with_received(&mut self) -> bool {
        match self.dec.nonce() {
            None => false,
            Some(nonce) => {
                self.enc.set_request_nonce(nonce);
                true
            }
        }
    }

    #[cfg(feature = "aead-cipher-2022")]
    pub(super) fn expect_response_nonce(&mut self) {
        if let DecryptedReader::Aead2022(reader) = &mut self.dec {
            reader.expect_request_salt(self.enc.nonce());
        }
    }
}

/// Cryptographic reader trait
pub trait CryptoRead {
    fn poll_read_decrypted(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        context: &Context,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<ProtocolResult<()>>;
}

/// Cryptographic writer trait
pub trait CryptoWrite {
    fn poll_write_encrypted(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<ProtocolResult<usize>>;
}

impl<S> CryptoStream<S> {
    /// Get encryption method
    pub fn method(&self) -> CipherKind {
        self.method
    }

    pub(super) fn preferred_write_chunk_size(&self) -> Option<usize> {
        match self.method.category() {
            #[cfg(feature = "aead-cipher")]
            CipherCategory::Aead => Some(AEAD_MAX_PACKET_SIZE),
            #[cfg(feature = "aead-cipher-2022")]
            CipherCategory::Aead2022 => Some(AEAD2022_MAX_PACKET_SIZE),
            #[cfg(feature = "stream-cipher")]
            CipherCategory::Stream => None,
            CipherCategory::None => None,
        }
    }
}

impl<S: AsyncRead + Unpin> CryptoStream<S> {
    #[cfg(feature = "aead-cipher-2022")]
    pub(super) fn poll_read_aead2022_request(
        &mut self, cx: &mut task::Context<'_>, context: &Context,
    ) -> Poll<ProtocolResult<Address>> {
        let DecryptedReader::Aead2022(ref mut reader) = self.dec else {
            unreachable!("AEAD-2022 request requires an AEAD-2022 reader");
        };
        let header = ready!(reader.poll_read_request(cx, context, &mut self.stream))?;
        self.finish_handshake();
        Ok(header.addr).into()
    }

    fn finish_handshake(&mut self) {
        if !self.has_handshaked && self.dec.handshaked() {
            self.has_handshaked = true;
            if let Some(user_key) = self.dec.user_key() {
                self.enc.reset_cipher_with_key(user_key);
            }
        }
    }
}

impl<S> CryptoRead for CryptoStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Attempt to read decrypted data from `stream`
    #[inline]
    fn poll_read_decrypted(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        context: &Context,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<ProtocolResult<()>> {
        let this = &mut *self;
        ready!(this.dec.poll_read_decrypted(cx, context, &mut this.stream, buf))?;
        this.finish_handshake();

        Ok(()).into()
    }
}

impl<S> CryptoWrite for CryptoStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Attempt to write encrypted data to `stream`
    #[inline]
    fn poll_write_encrypted(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<ProtocolResult<usize>> {
        let Self {
            ref mut enc,
            ref mut stream,
            ..
        } = *self;
        enc.poll_write_encrypted(cx, stream, buf)
    }
}

impl<S> CryptoStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub(super) fn is_write_vectored(&self) -> bool {
        !matches!(self.enc, EncryptedWriter::None) || self.stream.is_write_vectored()
    }

    pub(super) fn poll_write_vectored(
        self: Pin<&mut Self>, cx: &mut task::Context<'_>, slices: &[IoSlice<'_>],
    ) -> Poll<ProtocolResult<usize>> {
        let this = self.get_mut();
        this.enc.poll_write_vectored(cx, &mut this.stream, slices)
    }

    /// Polls `flush` on the underlying stream
    #[inline]
    pub fn poll_flush(&mut self, cx: &mut task::Context<'_>) -> Poll<ProtocolResult<()>> {
        ready!(self.enc.poll_drain(cx, &mut self.stream))?;
        Pin::new(&mut self.stream).poll_flush(cx).map_err(Into::into)
    }

    /// Polls `shutdown` on the underlying stream
    #[inline]
    pub fn poll_shutdown(&mut self, cx: &mut task::Context<'_>) -> Poll<ProtocolResult<()>> {
        ready!(self.enc.poll_drain(cx, &mut self.stream))?;
        Pin::new(&mut self.stream).poll_shutdown(cx).map_err(Into::into)
    }
}
