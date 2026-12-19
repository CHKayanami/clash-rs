//! TCP stream for communicating with shadowsocks' proxy server

use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{self, Poll},
};

use bytes::{BufMut, BytesMut};
use futures::ready;
use pin_project::pin_project;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(feature = "aead-cipher-2022")]
use crate::relay::{AEAD2022_MAX_PADDING_SIZE, get_aead_2022_padding_size, write_aead_2022_padding};

#[cfg(feature = "aead-cipher-2022")]
const MAX_FIRST_HEADER_LEN: usize = 1 + 1 + u8::MAX as usize + 2 + 2 + AEAD2022_MAX_PADDING_SIZE;
#[cfg(not(feature = "aead-cipher-2022"))]
const MAX_FIRST_HEADER_LEN: usize = 1 + 1 + u8::MAX as usize + 2;
use crate::{
    config::ServerConfig,
    context::SharedContext,
    crypto::CipherKind,
    relay::{
        socks5::Address,
        tcprelay::crypto_io::{CryptoRead, CryptoStream, CryptoWrite, StreamType},
    },
};

#[derive(Debug)]
enum ProxyClientStreamWriteState {
    Connect(Address),
    Connecting {
        buffer: BytesMut,
        written: usize,
        error: Option<io::Error>,
    },
    Connected,
}

/// A stream for sending / receiving data stream from remote server via shadowsocks' proxy server
///
/// Writes can be buffered under backpressure. Flush before waiting for a
/// response or extracting the underlying stream.
#[derive(Debug)]
#[pin_project]
pub struct ProxyClientStream<S> {
    #[pin]
    stream: CryptoStream<S>,
    writer_state: ProxyClientStreamWriteState,
    context: SharedContext,
}

impl<S> ProxyClientStream<S> {
    /// Create a `ProxyClientStream` with a connected `stream` to a shadowsocks' server
    ///
    /// NOTE: `stream` must be connected to the server with the same configuration as `svr_cfg`, otherwise strange errors would occurs
    pub fn from_stream<A>(context: SharedContext, stream: S, svr_cfg: &ServerConfig, addr: A) -> Self
    where
        A: Into<Address>,
    {
        let addr = addr.into();
        let stream = CryptoStream::from_stream_with_identity(
            &context,
            stream,
            StreamType::Client,
            svr_cfg.method(),
            svr_cfg.key(),
            svr_cfg.identity_keys(),
            None,
        );

        #[cfg(feature = "aead-cipher-2022")]
        let stream = {
            let mut stream = stream;
            stream.expect_response_nonce();
            stream
        };

        Self {
            stream,
            writer_state: ProxyClientStreamWriteState::Connect(addr),
            context,
        }
    }

    /// Get reference to the underlying stream
    pub fn get_ref(&self) -> &S {
        self.stream.get_ref()
    }

    /// Get mutable reference to the underlying stream
    pub fn get_mut(&mut self) -> &mut S {
        self.stream.get_mut()
    }

    /// Consumes the `ProxyClientStream` and return the underlying stream
    pub fn into_inner(self) -> S {
        self.stream.into_inner()
    }
}

impl<S> AsyncRead for ProxyClientStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    #[inline]
    fn poll_read(self: Pin<&mut Self>, cx: &mut task::Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = self.project();
        this.stream.poll_read_decrypted(cx, this.context, buf).map_err(Into::into)
    }
}

#[inline]
fn write_zero_error() -> io::Error {
    io::Error::new(io::ErrorKind::WriteZero, "failed to write shadowsocks request")
}

#[inline]
fn write_first_header(method: CipherKind, addr: &Address, payload: &[u8], dst: &mut impl BufMut) -> usize {
    addr.write_to_buf(dst);
    #[cfg(feature = "aead-cipher-2022")]
    if method.is_aead_2022() {
        let padding_size = get_aead_2022_padding_size(payload);
        dst.put_u16(padding_size as u16);
        write_aead_2022_padding(dst, padding_size);
        return addr.serialized_len() + 2 + padding_size;
    }
    let _ = (method, payload);
    addr.serialized_len()
}

#[inline]
fn save_first_packet_tail(header: &[u8], payload: &[u8], written: usize) -> BytesMut {
    let total = header.len() + payload.len();
    let mut buffer = BytesMut::with_capacity(total - written);
    if written < header.len() {
        buffer.put_slice(&header[written..]);
        buffer.put_slice(payload);
    } else {
        buffer.put_slice(&payload[written - header.len()..]);
    }
    buffer
}

impl<S> ProxyClientStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Preferred plaintext write chunk size matching the protocol's record limit.
    pub fn preferred_write_chunk_size(&self) -> Option<usize> {
        self.stream.preferred_write_chunk_size()
    }

    /// Returns whether the target address header has not yet been fully written.
    pub fn needs_handshake(&self) -> bool {
        !matches!(self.writer_state, ProxyClientStreamWriteState::Connected)
    }

    /// Send the Shadowsocks request header without waiting for application payload and flush it.
    pub fn poll_handshake(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_request(cx, Some(&[])))?;
        self.project().stream.poll_flush(cx).map_err(Into::into)
    }

    // None drains an existing request without starting one on an idle flush.
    fn poll_request(
        self: Pin<&mut Self>, cx: &mut task::Context<'_>, payload: Option<&[u8]>,
    ) -> Poll<io::Result<usize>> {
        let mut this = self.project();
        let mut accepted = 0;
        if let ProxyClientStreamWriteState::Connect(addr) = this.writer_state {
            let Some(payload) = payload else { return Poll::Ready(Ok(0)); };
            // Target Address should be sent with the first packet together,
            // which would prevent from being detected.
            let mut header_storage = [0u8; MAX_FIRST_HEADER_LEN];
            let mut cursor = &mut header_storage[..];
            let header_len = write_first_header(this.stream.method(), addr, payload, &mut cursor);
            let header = &header_storage[..header_len];
            let max_packet_size = this.stream.preferred_write_chunk_size().unwrap_or(usize::MAX);
            let payload_len = payload.len().min(max_packet_size.saturating_sub(header_len));
            let first_payload = &payload[..payload_len];
            let total = header_len + payload_len;

            let first_attempt = if this.stream.is_write_vectored() {
                let slices = [IoSlice::new(header), IoSlice::new(first_payload)];
                (None, this.stream.as_mut().poll_write_vectored(cx, &slices))
            } else {
                let buffer = save_first_packet_tail(header, first_payload, 0);
                let result = this.stream.as_mut().poll_write_encrypted(cx, &buffer);
                (Some(buffer), result)
            };
            match first_attempt {
                (_, Poll::Ready(Ok(n))) if n == total => {
                    *this.writer_state = ProxyClientStreamWriteState::Connected;
                    return Poll::Ready(Ok(payload_len));
                }
                (_, Poll::Ready(Ok(0))) => return Poll::Ready(Err(write_zero_error())),
                (buffer, Poll::Ready(Ok(n))) => {
                    debug_assert!(n <= total);
                    let (buffer, written) = match buffer {
                        Some(buffer) => (buffer, n),
                        None => (save_first_packet_tail(header, first_payload, n), 0),
                    };
                    *this.writer_state = ProxyClientStreamWriteState::Connecting {
                        buffer,
                        written,
                        error: None,
                    };
                    accepted = payload_len;
                }
                (buffer, Poll::Pending) => {
                    let buffer = buffer
                        .unwrap_or_else(|| save_first_packet_tail(header, first_payload, 0));
                    *this.writer_state = ProxyClientStreamWriteState::Connecting {
                        buffer,
                        written: 0,
                        error: None,
                    };
                    return if payload_len > 0 {
                        Poll::Ready(Ok(payload_len))
                    } else {
                        Poll::Pending
                    };
                }
                (_, Poll::Ready(Err(err))) => return Poll::Ready(Err(err.into())),
            }
        }
        if let ProxyClientStreamWriteState::Connecting { buffer, written, error } = this.writer_state {
            if let Some(err) = error.take() {
                return Poll::Ready(Err(err));
            }
            while *written < buffer.len() {
                let result = match this.stream.as_mut().poll_write_encrypted(cx, &buffer[*written..]) {
                    Poll::Ready(Ok(0)) => Err(write_zero_error()),
                    Poll::Ready(Ok(n)) => Ok(n),
                    Poll::Ready(Err(err)) => Err(err.into()),
                    // Only the call that copied this payload can acknowledge it.
                    Poll::Pending if accepted > 0 => return Poll::Ready(Ok(accepted)),
                    Poll::Pending => return Poll::Pending,
                };
                match result {
                    Ok(n) => *written += n,
                    Err(err) if accepted > 0 => {
                        *error = Some(err);
                        return Poll::Ready(Ok(accepted));
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
            *this.writer_state = ProxyClientStreamWriteState::Connected;
        }
        Poll::Ready(Ok(accepted))
    }
}

impl<S> AsyncWrite for ProxyClientStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let accepted = ready!(self.as_mut().poll_request(cx, Some(buf)))?;
        if accepted > 0 || buf.is_empty() {
            return Poll::Ready(Ok(accepted));
        }
        self.project().stream.poll_write_encrypted(cx, buf).map_err(Into::into)
    }

    fn is_write_vectored(&self) -> bool { self.stream.is_write_vectored() }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>, cx: &mut task::Context<'_>, slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let Some(first) = slices.iter().find(|slice| !slice.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        // Preserve first-write address coalescing and acknowledge only the
        // prefix actually included in the request.
        let accepted = ready!(self.as_mut().poll_request(cx, Some(first)))?;
        if accepted != 0 {
            return Poll::Ready(Ok(accepted));
        }
        self.project().stream.poll_write_vectored(cx, slices).map_err(Into::into)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_request(cx, None))?;
        self.project().stream.poll_flush(cx).map_err(Into::into)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_request(cx, Some(&[])))?;
        ready!(self.as_mut().project().stream.poll_flush(cx))?;
        self.project().stream.poll_shutdown(cx).map_err(Into::into)
    }
}
