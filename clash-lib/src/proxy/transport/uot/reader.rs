use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::AsyncRead;
use tokio_util::io::poll_read_buf;

use super::codec::{Header, PacketHeader, decode_header};
use crate::{proxy::datagram::UdpPacket, session::SocksAddr};

pub(super) const INITIAL_BUFFER_SIZE: usize = 2048;
const MAX_WINDOW: usize = 16 * 1024;

/// Returns a nonempty stream chunk, or `Ok(Bytes::new())` at EOF.
/// A zero-length UDP payload still has a nonempty UoT frame header.
pub(crate) type PollChunk<S> = fn(&mut S, &mut Context<'_>) -> Poll<io::Result<Bytes>>;

pub(super) struct Reader<S> {
    pub(super) buffer: BytesMut,
    pub(super) window: usize,
    pub(super) poll_chunk: Option<PollChunk<S>>,
    chunk: Bytes,
    header: Option<PacketHeader>,
}

impl<S> Default for Reader<S> {
    fn default() -> Self {
        Self {
            buffer: BytesMut::new(),
            window: INITIAL_BUFFER_SIZE,
            poll_chunk: None,
            chunk: Bytes::new(),
            header: None,
        }
    }
}

impl<S: AsyncRead + Unpin> Reader<S> {
    // The mutable buffer owns stream reads or one fragmented AnyTLS field.
    // An intact chunk stays immutable and can be shared with queued packets.
    fn data(&self) -> &[u8] {
        if self.buffer.is_empty() { &self.chunk } else { &self.buffer }
    }

    pub(super) fn poll_packet(
        &mut self, stream: &mut S, cx: &mut Context<'_>,
        target: &SocksAddr, packet_mode: bool,
    ) -> Poll<io::Result<Option<UdpPacket>>> {
        loop {
            let needed = if let Some(header) = &self.header {
                if self.data().len() >= header.payload_len {
                    let header = self.header.take().unwrap();
                    let data = if self.buffer.is_empty() {
                        self.chunk.split_to(header.payload_len)
                    } else {
                        let data = self.buffer.split_to(header.payload_len).freeze();
                        if header.payload_len > MAX_WINDOW {
                            // Oversized reads stop exactly at the payload boundary.
                            debug_assert!(self.buffer.is_empty());
                            if self.buffer.is_empty() {
                                self.window = INITIAL_BUFFER_SIZE;
                                self.buffer = BytesMut::new();
                            }
                        }
                        data
                    };
                    return Poll::Ready(Ok(Some(UdpPacket {
                        data, src_addr: header.address.clone(),
                        dst_addr: header.address, inbound_user: None,
                    })));
                }
                header.payload_len
            } else {
                match decode_header(self.data(), target, packet_mode)? {
                    Header::Ready(header) => {
                        if self.buffer.is_empty() {
                            self.chunk.advance(header.header_len);
                        } else {
                            self.buffer.advance(header.header_len);
                        }
                        self.header = Some(header);
                        continue;
                    }
                    Header::Need(len) => len,
                }
            };

            if let Some(poll_chunk) = self.poll_chunk {
                if self.chunk.is_empty() {
                    self.chunk = ready!(poll_chunk(stream, cx))?;
                    if !self.chunk.is_empty() && self.buffer.is_empty() {
                        continue;
                    }
                }
                if !self.chunk.is_empty() {
                    let missing = needed - self.buffer.len();
                    self.buffer.reserve(missing);
                    let n = missing.min(self.chunk.len());
                    self.buffer.extend_from_slice(&self.chunk[..n]);
                    self.chunk.advance(n);
                    continue;
                }
            } else if ready!(self.poll_fill(stream, cx, needed))? != 0 {
                continue;
            }
            if self.header.is_some() || !self.buffer.is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof, "UoT stream ended mid-packet",
                )));
            }
            return Poll::Ready(Ok(None));
        }
    }

    fn poll_fill(
        &mut self, stream: &mut S, cx: &mut Context<'_>, needed: usize,
    ) -> Poll<io::Result<usize>> {
        let len = self.buffer.len();
        let large = needed > self.window;
        let size = needed.max(self.window);
        // Reclaim a released slab before allocating. Avoid BytesMut's geometric
        // growth when a queued packet still owns the prefix of this slab.
        if !self.buffer.try_reclaim(size - len)
            && (self.buffer.capacity() < needed || self.buffer.capacity() < size / 2)
        {
            let mut next = BytesMut::with_capacity(size);
            next.extend_from_slice(&self.buffer);
            self.buffer = next;
        }
        // Oversized payloads get their own allocation, with no read-ahead.
        let limit = size.min(self.buffer.capacity()) - len;
        let mut dst = (&mut self.buffer).limit(limit);
        let n = ready!(poll_read_buf(Pin::new(stream), cx, &mut dst))?;
        if !large {
            if n == limit && limit >= self.window / 2 {
                self.window = (self.window * 2).min(MAX_WINDOW);
            } else if n < limit && n < self.window / 4 {
                self.window = (self.window / 2).max(INITIAL_BUFFER_SIZE);
            }
        }
        Poll::Ready(Ok(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::future::poll_fn;

    #[tokio::test]
    async fn constrained_full_read_preserves_window_but_short_read_shrinks_it() {
        for (available, expected_window) in [(2048, 8192), (512, 4096)] {
            let mut reader = Reader {
                buffer: BytesMut::with_capacity(8192),
                window: 8192,
                ..Reader::default()
            };
            reader.buffer.resize(7000, 0);
            let data = vec![1u8; available];
            let mut stream = data.as_slice();
            let n = poll_fn(|cx| reader.poll_fill(&mut stream, cx, 8000)).await.unwrap();
            assert_eq!(n, available.min(1192));
            assert_eq!(reader.window, expected_window);
        }
    }
}
