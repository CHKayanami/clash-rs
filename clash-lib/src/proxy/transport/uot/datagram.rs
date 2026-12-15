use crate::proxy::datagram::{batch::{DatagramBatch, PacketBatch, BatchResult, poll_send_stream}, framed::FramedBatch};
use std::{
    io::{self, IoSlice},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use futures::{ready, Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{trace, warn};

use crate::{
    proxy::{datagram::{DatagramReadError, UdpPacket}, AnyStream},
    session::SocksAddr,
};
use super::{codec::{encode_header, append_header}, reader::{PollChunk, Reader}};

const COALESCE_PAYLOAD_LIMIT: usize = 2048;

pub struct OutboundDatagramUotV2<S = AnyStream> {
    inner: S,
    batch_writer: FramedBatch,
    target_addr: SocksAddr,
    packet_mode: bool,

    header_buf: BytesMut,
    header_written: usize,
    payload_buf: Option<Bytes>,
    payload_written: usize,
    flushed: bool,

    reader: Reader<S>,
    read_error: DatagramReadError,
    is_eof: bool,
}

impl<S> OutboundDatagramUotV2<S> {
    pub fn new(inner: S, target_addr: SocksAddr) -> Self {
        Self {
            inner, batch_writer: FramedBatch::default(), target_addr, packet_mode: false,
            header_buf: BytesMut::new(), header_written: 0,
            payload_buf: None, payload_written: 0, flushed: true,
            reader: Reader::default(),
            read_error: Arc::new(OnceLock::new()), is_eof: false,
        }
    }

    pub fn packet_mode(inner: S) -> Self {
        let mut datagram = Self::new(inner, SocksAddr::any_ipv4());
        datagram.packet_mode = true;
        datagram
    }

    pub(crate) fn with_chunks(mut self, poll_chunk: PollChunk<S>) -> Self {
        self.reader.poll_chunk = Some(poll_chunk);
        self
    }

    pub(crate) fn use_single_writer(&self, batch: &PacketBatch) -> bool {
        self.batch_writer.use_single_writer(batch)
    }

    pub(crate) fn supports_multi_target(&self) -> bool { self.packet_mode }

    pub(crate) fn read_error_handle(&self) -> DatagramReadError {
        Arc::clone(&self.read_error)
    }

    fn fail_read(&mut self, error: io::Error) -> Poll<Option<UdpPacket>> {
        warn!(%error, "UoT receive failed");
        let _ = self.read_error.set(error);
        self.is_eof = true;
        self.reader = Reader::default();
        Poll::Ready(None)
    }
}

impl<S: AsyncWrite + Unpin> Sink<UdpPacket> for OutboundDatagramUotV2<S> {
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>, cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.read_error.get() {
            return Poll::Ready(Err(io::Error::new(error.kind(), error.to_string())));
        }
        Pin::new(this).poll_flush(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> io::Result<()> {
        let this = self.get_mut();
        if !this.flushed {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock, "previous UoT packet not yet sent",
            ));
        }
        if !this.packet_mode && item.dst_addr != this.target_addr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput, "UoT connect destination mismatch",
            ));
        }
        encode_header(
            &mut this.header_buf, &item.dst_addr, item.data.len(), this.packet_mode,
        )?;
        // Non-vectored transports can send small packets in one encrypted record.
        if !this.inner.is_write_vectored() && item.data.len() <= COALESCE_PAYLOAD_LIMIT {
            this.header_buf.extend_from_slice(&item.data);
            this.payload_buf = None;
        } else {
            this.payload_buf = Some(item.data);
        }
        this.header_written = 0;
        this.payload_written = 0;
        this.flushed = false;
        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>, cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.flushed { return Poll::Ready(Ok(())); }
        let mut inner = Pin::new(&mut this.inner);
        loop {
            let header = &this.header_buf[this.header_written..];
            let payload = this.payload_buf.as_ref()
                .map_or(&[][..], |data| &data[this.payload_written..]);
            if header.is_empty() && payload.is_empty() { break; }
            let n = if inner.is_write_vectored() && !header.is_empty() && !payload.is_empty() {
                ready!(inner.as_mut().poll_write_vectored(cx, &[
                    IoSlice::new(header), IoSlice::new(payload),
                ]))?
            } else {
                let data = if header.is_empty() { payload } else { header };
                ready!(inner.as_mut().poll_write(cx, data))?
            };
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero, "failed to write UoT packet",
                )));
            }
            let header_bytes = n.min(header.len());
            this.header_written += header_bytes;
            this.payload_written += n - header_bytes;
        }
        ready!(inner.poll_flush(cx))?;
        trace!("sent UoT packet");
        this.payload_buf = None;
        this.flushed = true;
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>, cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> Stream for OutboundDatagramUotV2<S> {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>, cx: &mut Context<'_>,
    ) -> Poll<Option<UdpPacket>> {
        let this = self.get_mut();
        if this.is_eof { return Poll::Ready(None); }
        match ready!(this.reader.poll_packet(
            &mut this.inner, cx, &this.target_addr, this.packet_mode,
        )) {
            Ok(packet) => {
                this.is_eof = packet.is_none();
                Poll::Ready(packet)
            }
            Err(error) => this.fail_read(error),
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

impl<S: AsyncRead + AsyncWrite + Unpin> OutboundDatagramUotV2<S> {
    pub(crate) fn poll_send_batch_with_addr<F>(
        &mut self,
        cx: &mut Context<'_>,
        batch: &mut PacketBatch,
        addr_of: F,
    ) -> Poll<BatchResult>
    where
        F: Fn(&UdpPacket) -> &SocksAddr,
    {
        if !self.batch_writer.is_active() {
            if let Err(error) = ready!(Pin::new(&mut *self).poll_ready(cx)) {
                return Poll::Ready(BatchResult::terminated(error));
            }
            let packet_mode = self.packet_mode;
            let target = &self.target_addr;
            self.batch_writer.prepare(batch, |packet, header| {
                let addr = addr_of(packet);
                if !packet_mode && addr != target {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "UoT connect destination mismatch",
                    ));
                }
                append_header(header, addr, packet.data.len(), packet_mode)
            });
        }
        self.batch_writer.poll_write(&mut self.inner, cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> DatagramBatch for OutboundDatagramUotV2<S> {
    fn poll_send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch) -> Poll<BatchResult> {
        if self.use_single_writer(batch) {
            return poll_send_stream(self, cx, batch);
        }
        self.poll_send_batch_with_addr(cx, batch, |packet| &packet.dst_addr)
    }
}
