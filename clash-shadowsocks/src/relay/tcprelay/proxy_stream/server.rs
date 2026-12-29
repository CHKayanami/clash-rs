//! A TCP stream for communicating with shadowsocks' proxy client

use std::{
    io::{self, IoSlice},
    pin::Pin,
    sync::Arc,
    task::{self, Poll},
};

#[cfg(feature = "aead-cipher-2022")]
use std::future::poll_fn;

use bytes::Bytes;
use futures::ready;
use pin_project::pin_project;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    config::{ServerUser, ServerUserManager},
    context::SharedContext,
    crypto::CipherKind,
    relay::{
        socks5::Address,
        tcprelay::crypto_io::{CryptoRead, CryptoStream, CryptoWrite, StreamType},
    },
};

#[derive(Debug)]
enum ProxyServerStreamWriteState {
    #[cfg(feature = "aead-cipher-2022")]
    PrepareHeader(Option<std::task::Waker>),
    Established,
}

/// A stream for communicating with shadowsocks' proxy client
///
/// Writes can be buffered under backpressure. Flush before waiting for a
/// response or extracting the underlying stream.
#[derive(Debug)]
#[pin_project]
pub struct ProxyServerStream<S> {
    #[pin]
    stream: CryptoStream<S>,
    context: SharedContext,
    writer_state: ProxyServerStreamWriteState,
    has_handshaked: bool,
}

impl<S> ProxyServerStream<S> {
    /// Create a `ProxyServerStream` from a connection stream
    pub fn from_stream(context: SharedContext, stream: S, method: CipherKind, key: &[u8]) -> Self {
        Self::from_stream_with_user_manager(context, stream, method, key, None)
    }

    /// Create a `ProxyServerStream` from a connection stream
    ///
    /// Set `user_manager` to enable support of verifying EIH users.
    pub fn from_stream_with_user_manager(
        context: SharedContext,
        stream: S,
        method: CipherKind,
        key: &[u8],
        user_manager: Option<Arc<ServerUserManager>>,
    ) -> Self {
        #[cfg(feature = "aead-cipher-2022")]
        let writer_state = if method.is_aead_2022() {
            ProxyServerStreamWriteState::PrepareHeader(None)
        } else {
            ProxyServerStreamWriteState::Established
        };

        #[cfg(not(feature = "aead-cipher-2022"))]
        let writer_state = ProxyServerStreamWriteState::Established;

        const EMPTY_IDENTITY: [Bytes; 0] = [];
        Self {
            stream: CryptoStream::from_stream_with_identity(
                &context,
                stream,
                StreamType::Server,
                method,
                key,
                &EMPTY_IDENTITY,
                user_manager,
            ),
            context,
            writer_state,
            has_handshaked: false,
        }
    }

    /// Get reference of the internal stream
    pub fn get_ref(&self) -> &S {
        self.stream.get_ref()
    }

    /// Get mutable reference of the internal stream
    pub fn get_mut(&mut self) -> &mut S {
        self.stream.get_mut()
    }

    /// Consumes the object and return the internal stream
    pub fn into_inner(self) -> S {
        self.stream.into_inner()
    }

    /// Get authenticated user after handshake (AEAD2022 multi-user mode).
    /// Returns `None` in single-user mode or before the handshake completes.
    pub fn user(&self) -> Option<&ServerUser> {
        self.stream.user()
    }
}

impl<S> ProxyServerStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Preferred plaintext write chunk size matching the protocol's record limit.
    pub fn preferred_write_chunk_size(&self) -> Option<usize> {
        self.stream.preferred_write_chunk_size()
    }

    /// Handshaking. Getting the destination address from client
    ///
    /// This method should be called only once after accepted.
    pub async fn handshake(&mut self) -> io::Result<Address> {
        if self.has_handshaked {
            return Err(io::Error::other("stream is already handshaked"));
        }

        self.has_handshaked = true;
        #[cfg(feature = "aead-cipher-2022")]
        if self.stream.method().is_aead_2022() {
            let addr = poll_fn(|cx| self.stream.poll_read_aead2022_request(cx, &self.context)).await?;
            if let ProxyServerStreamWriteState::PrepareHeader(waker) = &mut self.writer_state
                && let Some(waker) = waker.take()
            {
                waker.wake();
            }
            return Ok(addr);
        }

        Address::read_from(self).await.map_err(Into::into)
    }
}

impl<S> AsyncRead for ProxyServerStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    #[inline]
    fn poll_read(self: Pin<&mut Self>, cx: &mut task::Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if !self.has_handshaked {
            return Err(io::Error::other("stream is not handshaked yet")).into();
        }

        let this = self.project();
        ready!(this.stream.poll_read_decrypted(cx, this.context, buf))?;

        // Wakeup writer task because we have already received the salt
        #[cfg(feature = "aead-cipher-2022")]
        if let ProxyServerStreamWriteState::PrepareHeader(waker) = this.writer_state
            && let Some(waker) = waker.take()
        {
            waker.wake();
        }

        Ok(()).into()
    }
}

impl<S> ProxyServerStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    #[inline]
    fn poll_prepare_write(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<()> {
        #[allow(unused_mut)]
        let mut this = self.project();
        match *this.writer_state {
            ProxyServerStreamWriteState::Established => {
                let _ = cx;
                Poll::Ready(())
            }
            #[cfg(feature = "aead-cipher-2022")]
            ProxyServerStreamWriteState::PrepareHeader(ref mut waker) => {
                if this.stream.set_request_nonce_with_received() {
                    *(this.writer_state) = ProxyServerStreamWriteState::Established;
                    Poll::Ready(())
                } else {
                    // Reader didn't receive the salt from client yet.
                    if let Some(waker) = waker.take()
                        && !waker.will_wake(cx.waker())
                    {
                        waker.wake();
                    }
                    *waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        }
    }
}

impl<S> AsyncWrite for ProxyServerStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    #[inline]
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>, buf: &[u8]) -> Poll<Result<usize, io::Error>> {
        ready!(self.as_mut().poll_prepare_write(cx));
        self.project().stream.poll_write_encrypted(cx, buf).map_err(Into::into)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<Result<usize, io::Error>> {
        ready!(self.as_mut().poll_prepare_write(cx));
        self.project().stream.poll_write_vectored(cx, slices).map_err(Into::into)
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Result<(), io::Error>> {
        self.project().stream.poll_flush(cx).map_err(Into::into)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Result<(), io::Error>> {
        self.project().stream.poll_shutdown(cx).map_err(Into::into)
    }
}
