//! AnyTLS Stream implementation
//!
//! A Stream represents a single multiplexed connection within an AnyTLS Session.
//! It implements AsyncRead and AsyncWrite for transparent integration into clash-rs.

use bytes::{Buf, Bytes};
use std::io::{self, IoSlice};
use std::mem::take;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio_util::sync::PollSender;

use crate::proxy::ProxyStream;
use super::session::{
    AnyTlsClientSession, OutgoingMessage, STREAM_FLAG_HAS_ERROR,
    STREAM_FLAG_PEER_CLOSED, StreamShared,
};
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

/// Fast-path sender that uses `Sender::try_reserve()` when capacity is available
/// and lazily allocates a boxed `PollSender` only on backpressure.
struct FastOutgoing {
    tx: mpsc::Sender<OutgoingMessage>,
    poll_sender: Option<Box<PollSender<OutgoingMessage>>>,
    waiting: bool,
}

impl FastOutgoing {
    fn new(tx: mpsc::Sender<OutgoingMessage>) -> Self {
        Self {
            tx,
            poll_sender: None,
            waiting: false,
        }
    }

    fn poll_send<F>(
        &mut self,
        cx: &mut Context<'_>,
        make_msg: F,
    ) -> Poll<Result<(), ()>>
    where
        F: FnOnce() -> OutgoingMessage,
    {
        if !self.waiting {
            match self.tx.try_reserve() {
                Ok(permit) => {
                    permit.send(make_msg());
                    return Poll::Ready(Ok(()));
                }
                Err(TrySendError::Closed(())) => {
                    return Poll::Ready(Err(()));
                }
                Err(TrySendError::Full(())) => {
                    self.poll_sender
                        .get_or_insert_with(|| Box::new(PollSender::new(self.tx.clone())));
                    self.waiting = true;
                }
            }
        }

        let ps = self.poll_sender.as_mut().expect("poll_sender initialized");
        match ps.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let res = ps.send_item(make_msg()).map_err(|_| ());
                self.waiting = false;
                Poll::Ready(res)
            }
            Poll::Ready(Err(_)) => {
                self.waiting = false;
                Poll::Ready(Err(()))
            }
            Poll::Pending => Poll::Pending,
        }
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

    /// Bounded outgoing sender with lazy PollSender fallback on backpressure
    outgoing: FastOutgoing,

    /// Local stream write side closed flag
    write_closed: bool,

    /// Flag indicating shutdown is in progress (FIN being sent)
    shutdown_in_progress: bool,

    /// Flag to track if we've received EOF
    eof: bool,

    /// Reference to the session for unregistering on Drop and keepalive
    session: Arc<AnyTlsClientSession>,

    /// Shared peer-closed and remote rejection state
    shared: Arc<StreamShared>,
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
        shared: Arc<StreamShared>,
    ) -> Self {
        Self {
            id,
            data_rx,
            read_buffer: Bytes::new(),
            outgoing: FastOutgoing::new(outgoing_tx),
            write_closed: false,
            shutdown_in_progress: false,
            eof: false,
            session,
            shared,
        }
    }

    /// Get the stream ID
    #[allow(dead_code)]
    pub fn id(&self) -> u32 {
        self.id
    }

    #[inline]
    fn remote_error_from_flags(&self, flags: u8) -> Option<io::Error> {
        if (flags & STREAM_FLAG_HAS_ERROR) == 0 {
            return None;
        }
        let msg = self.shared.error_message().unwrap_or("unknown error");
        Some(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("AnyTLS remote rejected stream: {msg}"),
        ))
    }

    fn poll_write_slices(
        &mut self, cx: &mut Context<'_>, buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let flags = self.shared.flags();
        if let Some(err) = self.remote_error_from_flags(flags) {
            self.write_closed = true;
            return Poll::Ready(Err(err));
        }

        if (flags & STREAM_FLAG_PEER_CLOSED) != 0 || self.eof {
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
        let id = self.id;
        match self.outgoing.poll_send(cx, || {
            OutgoingMessage::Buffered {
                data: Frame::encode_data_slices(id, write_len, buffers),
            }
        }) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(write_len)),
            Poll::Ready(Err(())) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe, "session channel closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    pub(super) fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        // Drain a partial read before reporting any later stream error.
        if !self.read_buffer.is_empty() {
            return Poll::Ready(Ok(take(&mut self.read_buffer)));
        }

        // 缓冲区排空后，检查远端是否有拒绝错误
        let flags = self.shared.flags();
        if let Some(err) = self.remote_error_from_flags(flags) {
            return Poll::Ready(Err(err));
        }

        if self.eof {
            return Poll::Ready(Ok(Bytes::new()));
        }

        // 从 data_rx 正常异步读取
        match Pin::new(&mut self.data_rx).poll_recv(cx) {
            Poll::Ready(Some(data)) => Poll::Ready(Ok(data)),
            Poll::Ready(None) => {
                let flags = self.shared.flags();
                if let Some(err) = self.remote_error_from_flags(flags) {
                    return Poll::Ready(Err(err));
                }
                if flags & STREAM_FLAG_PEER_CLOSED == 0 && self.session.is_transport_closed() {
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
                let flags = self.shared.flags();
                if let Some(err) = self.remote_error_from_flags(flags) {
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
        if !self.read_buffer.is_empty() {
            read_data(&mut self.read_buffer, buf);
            return Poll::Ready(Ok(()));
        }
        let mut data = ready!(self.poll_chunk(cx))?;
        if data.len() <= buf.remaining() {
            buf.put_slice(&data);
        } else {
            let len = buf.remaining();
            buf.put_slice(&data[..len]);
            data.advance(len);
            self.read_buffer = data;
        }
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
    /// Writes are handed to the session's driver loop, which flushes the shared
    /// transport when the outgoing batch drains; there is no per-stream
    /// acknowledgement to wait on, so this cannot report when bytes actually
    /// reached the wire. Callers relying on flush for ordering against the peer
    /// will not get it.
    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let flags = self.shared.flags();
        if let Some(err) = self.remote_error_from_flags(flags) {
            return Poll::Ready(Err(err));
        }
        // A remote FIN can follow a complete response while the caller is still
        // flushing a request. It closes the stream but does not retroactively
        // make previously accepted writes fail. The session driver owns those
        // writes and flushes them in order.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let flags = self.shared.flags();
        if let Some(err) = self.remote_error_from_flags(flags) {
            self.write_closed = true;
            return Poll::Ready(Err(err));
        }

        if self.write_closed {
            return Poll::Ready(Ok(()));
        }

        if self.session.is_transport_closed()
            || (flags & STREAM_FLAG_PEER_CLOSED) != 0
            || self.eof
        {
            self.write_closed = true;
            return Poll::Ready(Ok(()));
        }

        self.shutdown_in_progress = true;
        let id = self.id;
        let result = ready!(self.outgoing.poll_send(cx, || {
            OutgoingMessage::Fin { stream_id: id }
        }));
        self.write_closed = true;
        self.shutdown_in_progress = false;
        Poll::Ready(result.map_err(|()| io::Error::new(
            io::ErrorKind::BrokenPipe, "session channel closed during shutdown",
        )))
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        let send_fin = !self.write_closed
            && !self.session.is_transport_closed()
            && (self.shared.flags() & STREAM_FLAG_PEER_CLOSED) == 0;
        if send_fin {
            self.write_closed = true;
        }
        self.session.enqueue_fin_and_unregister(self.id, send_fin);
    }
}
