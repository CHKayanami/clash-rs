//! Buffer management for length-delimited datagrams over a byte stream.
use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::io::poll_read_buf;

pub(crate) const INITIAL_BUFFER_SIZE: usize = 2048;
pub(crate) const MAX_WINDOW: usize = 16 * 1024;
const COALESCE_PAYLOAD_LIMIT: usize = 2048;

#[derive(Default)]
pub(crate) struct PacketWriter {
    header: BytesMut,
    written: usize,
    payload: Bytes,
    pending: bool,
}

impl PacketWriter {
    pub fn prepare(
        &mut self,
        vectored: bool,
        data: Bytes,
        encode: impl FnOnce(&mut BytesMut) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.pending {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock, "previous datagram not yet sent",
            ));
        }
        self.header.clear();
        encode(&mut self.header)?;
        // Keep small packets in one write on non-vectored transports.
        if !vectored && data.len() <= COALESCE_PAYLOAD_LIMIT {
            self.header.extend_from_slice(&data);
        } else {
            self.payload = data;
        }
        self.written = 0;
        self.pending = true;
        Ok(())
    }

    pub fn poll_flush<W: AsyncWrite + Unpin>(
        &mut self, writer: &mut W, cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.pending {
            return Poll::Ready(Ok(()));
        }
        let mut writer = Pin::new(writer);
        while self.written < self.header.len() || !self.payload.is_empty() {
            let header = &self.header[self.written..];
            let n = if header.is_empty() {
                ready!(writer.as_mut().poll_write(cx, &self.payload))?
            } else if !self.payload.is_empty() && writer.is_write_vectored() {
                ready!(writer.as_mut().poll_write_vectored(cx, &[
                    IoSlice::new(header), IoSlice::new(&self.payload),
                ]))?
            } else {
                ready!(writer.as_mut().poll_write(cx, header))?
            };
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero, "failed to write datagram",
                )));
            }
            let consumed = n.min(header.len());
            self.written += consumed;
            self.payload.advance(n - consumed);
        }
        self.payload = Bytes::new();
        ready!(writer.poll_flush(cx))?;
        self.pending = false;
        Poll::Ready(Ok(()))
    }
}

pub(crate) fn poll_fill<S: AsyncRead + Unpin>(
    buffer: &mut BytesMut, window: &mut usize, stream: &mut S,
    cx: &mut Context<'_>, needed: usize,
) -> Poll<io::Result<usize>> {
    let len = buffer.len();
    let large = needed > *window;
    let size = needed.max(*window);
    // Reclaim a released slab before allocating. Avoid BytesMut's geometric
    // growth when a queued packet still owns the prefix of this slab.
    if !buffer.try_reclaim(size - len)
        && (buffer.capacity() < needed || buffer.capacity() < size / 2)
    {
        let mut next = BytesMut::with_capacity(size);
        next.extend_from_slice(buffer);
        *buffer = next;
    }
    // Oversized payloads get their own allocation, with no read-ahead.
    let limit = size.min(buffer.capacity()) - len;
    let mut dst = buffer.limit(limit);
    let n = ready!(poll_read_buf(Pin::new(stream), cx, &mut dst))?;
    if !large {
        if n == limit && limit >= *window / 2 {
            *window = (*window * 2).min(MAX_WINDOW);
        } else if n < limit && n < *window / 4 {
            *window = (*window / 2).max(INITIAL_BUFFER_SIZE);
        }
    }
    Poll::Ready(Ok(n))
}

#[cfg(test)]
#[path = "stream_tests.rs"]
mod tests;
