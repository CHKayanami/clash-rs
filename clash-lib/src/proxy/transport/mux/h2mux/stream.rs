use bytes::{Bytes, BytesMut};
use futures::{Future, ready};
use h2::{RecvStream, SendStream, client::ResponseFuture};
use http::StatusCode;
use std::{
    fmt::Debug,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{protocol::parse_stream_response, session::StreamLease};
use crate::proxy::{
    ProxyStream,
    transport::h2_common::{
        MAX_WRITE_SIZE, poll_send_capacity, release_receive_capacity, shutdown_h2_send,
    },
};

enum ResponseState {
    Pending(BytesMut),
    Established,
    Failed(Arc<io::Error>),
}

pub struct H2MuxStream {
    recv: Option<RecvStream>,
    recv_pending: Option<ResponseFuture>,
    send: SendStream<Bytes>,
    recv_buf: Bytes,
    _lease: Option<StreamLease>,
    /// Pending initial request bytes to prepend on first write
    request_bytes: Option<Bytes>,
    response: ResponseState,
    write_closed: bool,
}

impl ProxyStream for H2MuxStream {}

impl Debug for H2MuxStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2MuxStream")
            .field("recv_buf_len", &self.recv_buf.len())
            .field("response_read", &matches!(self.response, ResponseState::Established))
            .finish()
    }
}

impl H2MuxStream {
    pub fn new(
        response_future: ResponseFuture,
        send: SendStream<Bytes>,
        request_bytes: Bytes,
        _lease: Option<StreamLease>,
    ) -> Self {
        Self {
            recv: None,
            recv_pending: Some(response_future),
            send,
            recv_buf: Bytes::new(),
            _lease,
            request_bytes: Some(request_bytes),
            response: ResponseState::Pending(BytesMut::new()),
            write_closed: false,
        }
    }

    fn poll_resolve_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.recv.is_some() {
            return Poll::Ready(Ok(()));
        }

        let Some(response) = self.recv_pending.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe, "h2mux response is unavailable",
            )));
        };
        let response = ready!(Pin::new(response).poll(cx));
        self.recv_pending = None;
        let response = response.map_err(|e| {
            io::Error::new(io::ErrorKind::ConnectionReset, e)
        })?;
        if response.status() != StatusCode::OK {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("h2mux server returned status: {}", response.status()),
            )));
        }
        self.recv = Some(response.into_body());
        Poll::Ready(Ok(()))
    }

    // Only the writer may poll h2 send capacity: a split reader would
    // overwrite its waker. h2 queues the single bounded address header
    // (at most 261 bytes) even at zero window and applies flow control on wire.
    fn send_prefix(&mut self, payload: &[u8]) -> io::Result<usize> {
        let Some(prefix) = self.request_bytes.as_ref() else { return Ok(0); };
        if prefix.is_empty() {
            self.request_bytes = None;
            return Ok(0);
        }
        let mut n = 0;
        if !payload.is_empty() {
            let want = prefix.len() + payload.len().min(MAX_WRITE_SIZE.saturating_sub(prefix.len()));
            self.send.reserve_capacity(want);
            n = self.send.capacity().min(want).saturating_sub(prefix.len());
        }
        let data = if n == 0 {
            prefix.clone()
        } else {
            let mut frame = BytesMut::with_capacity(prefix.len() + n);
            frame.extend_from_slice(prefix);
            frame.extend_from_slice(&payload[..n]);
            frame.freeze()
        };
        self.send.send_data(data, false)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
        self.request_bytes = None;
        Ok(n)
    }

    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.recv.is_none() && self.poll_resolve_recv(cx)?.is_pending() {
            self.send_prefix(&[])?;
            return Poll::Pending;
        }
        // Prefer a buffered rejection over a send error, but never wait for
        // the peer to reply before sending the destination.
        let status = self.poll_status(cx)?;
        self.send_prefix(&[])?;
        status.map(Ok)
    }

    fn poll_status(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let Some(data) = ready!(self.poll_h2_stream(cx))? else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof, "EOF while reading stream response",
                )));
            };
            if data.is_empty() { continue; }
            let ResponseState::Pending(partial) = &mut self.response else {
                unreachable!("status read after handshake");
            };
            let parsed = if partial.is_empty() {
                parse_stream_response(&data)?
            } else {
                partial.extend_from_slice(&data);
                parse_stream_response(partial)?
            };
            let Some((size, error)) = parsed else {
                if partial.is_empty() {
                    partial.extend_from_slice(&data);
                }
                continue;
            };
            if let Some(message) = error {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused,
                    format!("h2mux stream rejected: {message}"))));
            }
            // A success status is one byte and never needs reassembly.
            self.recv_buf = data.slice(size..);
            self.response = ResponseState::Established;
            return Poll::Ready(Ok(()));
        }
    }

    fn poll_h2_stream(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<Bytes>>> {
        let recv = self.recv.as_mut().expect("recv should be resolved");
        match Pin::new(&mut *recv).poll_data(cx) {
            Poll::Ready(Some(Ok(data))) => {
                release_receive_capacity(recv, data.len())?;
                Poll::Ready(Ok(Some(data)))
            }
            Poll::Ready(Some(Err(e))) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, e)))
            }
            Poll::Ready(None) => Poll::Ready(Ok(None)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for H2MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !matches!(self.response, ResponseState::Established) {
            if let ResponseState::Failed(error) = &self.response {
                return Poll::Ready(Err(io::Error::new(error.kind(), error.clone())));
            }
            if let Err(error) = ready!(self.poll_response(cx)) {
                let error = Arc::new(error);
                self.response = ResponseState::Failed(error.clone());
                return Poll::Ready(Err(io::Error::new(error.kind(), error)));
            }
        }

        if !self.recv_buf.is_empty() {
            let to_copy = self.recv_buf.len().min(buf.remaining());
            buf.put_slice(&self.recv_buf[..to_copy]);
            self.recv_buf = self.recv_buf.slice(to_copy..);
            return Poll::Ready(Ok(()));
        }

        loop {
            match self.poll_h2_stream(cx) {
                Poll::Ready(Ok(Some(data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    let to_copy = data.len().min(buf.remaining());
                    buf.put_slice(&data[..to_copy]);
                    if to_copy < data.len() {
                        self.recv_buf = data.slice(to_copy..);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(None)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe, "H2 stream write side is closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.request_bytes.is_some() {
            let sent = self.send_prefix(buf)?;
            if sent > 0 { return Poll::Ready(Ok(sent)); }
        }
        let capacity = ready!(poll_send_capacity(&mut self.send, cx, buf.len()))?;
        let n = buf.len().min(capacity);
        self.send.send_data(Bytes::copy_from_slice(&buf[..n]), false)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(self.send_prefix(&[]).map(|_| ()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.send_prefix(&[])?;
        }
        let this = self.get_mut();
        shutdown_h2_send(&mut this.send, &mut this.write_closed, cx)
    }
}

#[cfg(test)]
#[path = "stream_tests.rs"]
mod tests;
