//! AnyTLS Stream implementation
//!
//! A Stream represents a single multiplexed connection within an AnyTLS Session.
//! It implements AsyncRead and AsyncWrite for transparent integration into clash-rs.

use bytes::{Buf, Bytes};
use std::io::{self, IoSlice};
use std::mem::take;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::PollSender;

use crate::proxy::ProxyStream;
use super::session::{AnyTlsClientSession, OutgoingMessage};
use super::types::{Frame, MAX_FRAME_DATA_SIZE};

/// Buffer size for bounded channels (number of messages, not bytes)
pub const STREAM_CHANNEL_BUFFER: usize = 16;

pub(super) fn write_len(slices: &[IoSlice<'_>], limit: usize) -> usize {
    let mut len = 0;
    for slice in slices {
        len += slice.len().min(limit - len);
        if len == limit {
            break;
        }
    }
    len
}

pub(super) fn read_data(data: &mut Bytes, buf: &mut ReadBuf<'_>) {
    let len = buf.remaining().min(data.len());
    buf.put_slice(&data[..len]);
    if len == data.len() {
        *data = Bytes::new();
    } else {
        data.advance(len);
    }
}

/// AnyTlsStream represents a multiplexed stream within an AnyTLS session
pub struct AnyTlsStream {
    /// Stream ID (unique within session)
    id: u32,

    /// Receiver for incoming data from session (bounded for backpressure)
    data_rx: mpsc::Receiver<Bytes>,

    /// Buffer for partial reads
    read_buffer: Bytes,

    /// Poll-based sender for outgoing messages to the session writer.
    /// Wraps the session's bounded channel to provide poll-compatible
    /// backpressure without an intermediate forwarder task.
    outgoing_tx: PollSender<OutgoingMessage>,

    /// Local stream write side closed flag
    write_closed: bool,

    /// Flag indicating shutdown is in progress (FIN being sent)
    shutdown_in_progress: bool,

    /// Flag to track if we've received EOF
    eof: bool,

    /// Reference to the session for unregistering on Drop and keepalive
    session: Arc<AnyTlsClientSession>,

    /// Receiver for stream error notification (e.g. remote SynAck rejection)
    err_rx: oneshot::Receiver<String>,

    /// Cached local error
    cached_error: Option<io::Error>,

    /// Flag indicating remote sent FIN and closed this stream
    peer_closed: Arc<AtomicBool>,
}

impl ProxyStream for AnyTlsStream {
    fn preferred_write_chunk_size(&self) -> Option<usize> {
        Some(MAX_FRAME_DATA_SIZE)
    }
}

impl std::fmt::Debug for AnyTlsStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsStream")
            .field("id", &self.id)
            .finish()
    }
}

impl AnyTlsStream {
    /// Create a new AnyTlsStream with a session reference
    pub(super) fn new(
        id: u32,
        data_rx: mpsc::Receiver<Bytes>,
        outgoing_tx: mpsc::Sender<OutgoingMessage>,
        session: Arc<AnyTlsClientSession>,
        err_rx: oneshot::Receiver<String>,
        peer_closed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            id,
            data_rx,
            read_buffer: Bytes::new(),
            outgoing_tx: PollSender::new(outgoing_tx),
            write_closed: false,
            shutdown_in_progress: false,
            eof: false,
            session,
            err_rx,
            cached_error: None,
            peer_closed,
        }
    }

    /// Get the stream ID
    #[allow(dead_code)]
    pub fn id(&self) -> u32 {
        self.id
    }

    fn poll_write_slices(
        &mut self, cx: &mut Context<'_>, buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if let Some(err) = self.check_stream_error() {
            self.write_closed = true;
            return Poll::Ready(Err(err));
        }

        if self.peer_closed.load(Ordering::Acquire) || self.eof {
            self.write_closed = true;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream closed by remote (received FIN)",
            )));
        }

        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream write side closed",
            )));
        }

        if self.shutdown_in_progress {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream is shutting down",
            )));
        }

        if self.session.is_transport_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "session closed",
            )));
        }

        let write_len = write_len(buffers, MAX_FRAME_DATA_SIZE);
        if write_len == 0 { return Poll::Ready(Ok(0)); }
        match self.outgoing_tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let data = Frame::encode_data_slices(self.id, write_len, buffers);
                match self.outgoing_tx.send_item(OutgoingMessage::Buffered { data }) {
                    Ok(()) => Poll::Ready(Ok(write_len)),
                    Err(_) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe, "session channel closed",
                    ))),
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe, "session channel closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Retrieve a cloned copy of the stream error, if any
    fn check_stream_error(&mut self) -> Option<io::Error> {
        if let Some(err) = self.cached_error.as_ref() {
            return Some(io::Error::new(err.kind(), err.to_string()));
        }

        match self.err_rx.try_recv() {
            Ok(msg) => {
                let err = io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("AnyTLS remote rejected stream: {msg}"),
                );
                let ret_err = io::Error::new(err.kind(), err.to_string());
                self.cached_error = Some(err);
                Some(ret_err)
            }
            Err(_) => None,
        }
    }

    pub(super) fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        // Drain a partial read before reporting any later stream error.
        if !self.read_buffer.is_empty() {
            return Poll::Ready(Ok(take(&mut self.read_buffer)));
        }

        // 缓冲区排空后，检查远端是否有拒绝错误
        if let Some(err) = self.check_stream_error() {
            return Poll::Ready(Err(err));
        }

        if self.eof {
            return Poll::Ready(Ok(Bytes::new()));
        }

        // 从 data_rx 正常异步读取
        match Pin::new(&mut self.data_rx).poll_recv(cx) {
            Poll::Ready(Some(data)) => Poll::Ready(Ok(data)),
            Poll::Ready(None) => {
                if let Some(err) = self.check_stream_error() {
                    return Poll::Ready(Err(err));
                }
                if self.eof || self.peer_closed.load(Ordering::Acquire) {
                    self.eof = true;
                    Poll::Ready(Ok(Bytes::new()))
                } else if self.session.is_transport_closed() {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "session closed",
                    )))
                } else {
                    self.eof = true;
                    Poll::Ready(Ok(Bytes::new()))
                }
            }
            Poll::Pending => {
                if let Some(err) = self.check_stream_error() {
                    return Poll::Ready(Err(err));
                }
                if self.session.is_transport_closed() {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "session closed",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 { return Poll::Ready(Ok(())); }
        if self.read_buffer.is_empty() {
            self.read_buffer = ready!(self.poll_chunk(cx))?;
        }
        read_data(&mut self.read_buffer, buf);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write_slices(cx, &[IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write_slices(cx, buffers)
    }

    fn is_write_vectored(&self) -> bool { true }

    /// Always ready.
    ///
    /// Writes are handed to the session's writer loop, which flushes the shared
    /// transport after every message; there is no per-stream acknowledgement to
    /// wait on, so this cannot report when bytes actually reached the wire.
    /// Callers relying on flush for ordering against the peer will not get it.
    fn poll_flush(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(err) = self.check_stream_error() {
            return Poll::Ready(Err(err));
        }
        // A remote FIN can follow a complete response while the caller is still
        // flushing a request. It closes the stream but does not retroactively
        // make previously accepted writes fail. The session writer owns those
        // writes and flushes them in order.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(err) = self.check_stream_error() {
            self.write_closed = true;
            return Poll::Ready(Err(err));
        }

        if self.write_closed {
            return Poll::Ready(Ok(()));
        }

        if self.session.is_transport_closed()
            || self.peer_closed.load(Ordering::Acquire)
            || self.eof
        {
            self.write_closed = true;
            return Poll::Ready(Ok(()));
        }

        self.shutdown_in_progress = true;

        match self.outgoing_tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let id = self.id;
                match self.outgoing_tx.send_item(OutgoingMessage::Fin {
                    stream_id: id,
                }) {
                    Ok(()) => {
                        self.write_closed = true;
                        self.shutdown_in_progress = false;
                        Poll::Ready(Ok(()))
                    }
                    Err(_) => {
                        self.write_closed = true;
                        self.shutdown_in_progress = false;
                        Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "session channel closed during shutdown",
                        )))
                    }
                }
            }
            Poll::Ready(Err(_)) => {
                self.write_closed = true;
                self.shutdown_in_progress = false;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "session channel closed",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        let send_fin = !self.write_closed
            && !self.session.is_transport_closed()
            && !self.peer_closed.load(Ordering::Acquire);
        if send_fin {
            self.write_closed = true;
        }
        self.session.enqueue_fin_and_unregister(self.id, send_fin);
    }
}
