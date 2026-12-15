use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    pin::Pin,
    str::from_utf8,
    task::{Context, Poll},
};

use bytes::{Buf, BufMut, BytesMut};
use futures::{Sink, Stream, ready};
use tokio::io::AsyncWrite;
use tracing::debug;

use super::validate_address;

use crate::{
    proxy::{AnyStream, datagram::{
        UdpPacket,
        batch::{BatchResult, DatagramBatch, PacketBatch, poll_send_stream},
        framed::FramedBatch,
        stream::{INITIAL_BUFFER_SIZE, MAX_WINDOW, PacketWriter, poll_fill},
    }},
    session::{SocksAddr, SocksAddrType},
};

pub struct OutboundDatagramTrojan {
    inner: AnyStream,
    read_buf: BytesMut,
    read_done: bool,
    window: usize,
    needed: usize,
    writer: PacketWriter,
    batch_writer: FramedBatch,
}

impl OutboundDatagramTrojan {
    pub fn new(inner: AnyStream) -> Self {
        Self {
            inner,
            read_buf: BytesMut::new(),
            read_done: false,
            window: INITIAL_BUFFER_SIZE,
            needed: 1,
            writer: PacketWriter::default(),
            batch_writer: FramedBatch::default(),
        }
    }

    fn finish_read(&mut self) -> Poll<Option<UdpPacket>> {
        self.read_done = true;
        self.read_buf = BytesMut::new();
        Poll::Ready(None)
    }
}

impl Sink<UdpPacket> for OutboundDatagramTrojan {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.as_mut().poll_flush(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> io::Result<()> {
        let this = self.get_mut();
        let len = item.data.len();
        this.writer.prepare(this.inner.is_write_vectored(), item.data, |buf| {
            encode_header(&item.dst_addr, len, buf)
        })
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.writer.poll_flush(&mut this.inner, cx)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn encode_header(
    address: &SocksAddr, len: usize, buffer: &mut BytesMut,
) -> io::Result<()> {
    let len = u16::try_from(len).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput,
            "Trojan UDP packet exceeds u16 length")
    })?;
    validate_address(address)?;
    address.write_buf(buffer);
    buffer.put_u16(len);
    buffer.put_slice(b"\r\n");
    Ok(())
}

impl DatagramBatch for OutboundDatagramTrojan {
    fn poll_send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch)
        -> Poll<BatchResult>
    {
        if self.batch_writer.use_single_writer(batch) {
            return poll_send_stream(self, cx, batch);
        }
        if !self.batch_writer.is_active() {
            if let Err(error) = ready!(Pin::new(&mut *self).poll_flush(cx)) {
                return Poll::Ready(BatchResult::terminated(error));
            }
            self.batch_writer.prepare(batch, |packet, buf| {
                encode_header(&packet.dst_addr, packet.data.len(), buf)
            });
        }
        self.batch_writer.poll_write(&mut self.inner, cx)
    }
}

enum Frame {
    Need(usize),
    Ready { addr: SocksAddr, header_len: usize, frame_len: usize },
}

fn parse_packet(buf: &[u8]) -> io::Result<Frame> {
    let Some(&atyp) = buf.first() else {
        return Ok(Frame::Need(1));
    };
    let addr_len = match atyp {
        SocksAddrType::V4 => 1 + 4,
        SocksAddrType::V6 => 1 + 16,
        SocksAddrType::DOMAIN => {
            if buf.len() < 2 {
                return Ok(Frame::Need(2));
            }
            if buf[1] == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData, "empty Trojan UDP domain",
                ));
            }
            2 + buf[1] as usize
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Trojan UDP address type",
            ));
        }
    };
    let header_len = addr_len + 2 + 2 + 2; // port, payload length, CRLF
    if buf.len() < header_len {
        return Ok(Frame::Need(header_len));
    }

    let data_len =
        u16::from_be_bytes([buf[addr_len + 2], buf[addr_len + 3]]) as usize;
    if &buf[addr_len + 4..header_len] != b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Trojan UDP separator",
        ));
    }
    let frame_len = header_len + data_len;
    // Reject malformed headers before reserving space for their payload.
    let domain = || {
        from_utf8(&buf[2..addr_len]).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid Trojan UDP domain")
        })
    };
    if buf.len() < frame_len {
        if atyp == SocksAddrType::DOMAIN {
            domain()?;
        }
        return Ok(Frame::Need(frame_len));
    }

    let port = u16::from_be_bytes([buf[addr_len], buf[addr_len + 1]]);
    let addr = match atyp {
        SocksAddrType::V4 => {
            SocksAddr::from((Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]), port))
        }
        SocksAddrType::V6 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&buf[1..17]).unwrap());
            SocksAddr::from((ip, port))
        }
        SocksAddrType::DOMAIN => {
            SocksAddr::try_from((domain()?, port))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        }
        _ => unreachable!(),
    };

    Ok(Frame::Ready { addr, header_len, frame_len })
}

impl Stream for OutboundDatagramTrojan {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        if self.read_done {
            return Poll::Ready(None);
        }

        loop {
            if self.read_buf.len() < self.needed {
                let this = &mut *self;
                match ready!(poll_fill(
                    &mut this.read_buf, &mut this.window, &mut this.inner,
                    cx, this.needed,
                )) {
                    Ok(0) => {
                        if !self.read_buf.is_empty() {
                            debug!("Trojan UDP stream ended mid-frame");
                        }
                        return self.finish_read();
                    }
                    Ok(_) => continue,
                    Err(err) => {
                        debug!("failed to read Trojan UDP stream: {err}");
                        return self.finish_read();
                    }
                }
            }

            match parse_packet(&self.read_buf) {
                Ok(Frame::Ready { addr, header_len, frame_len }) => {
                    self.needed = 1;
                    let mut frame = self.read_buf.split_to(frame_len);
                    frame.advance(header_len);
                    if frame_len > MAX_WINDOW {
                        debug_assert!(self.read_buf.is_empty());
                        if self.read_buf.is_empty() {
                            self.read_buf = BytesMut::new();
                            self.window = INITIAL_BUFFER_SIZE;
                        }
                    }
                    return Poll::Ready(Some(UdpPacket {
                        data: frame.freeze(),
                        src_addr: addr,
                        dst_addr: SocksAddr::any_ipv4(),
                        inbound_user: None,
                    }));
                }
                Ok(Frame::Need(len)) => self.needed = len,
                Err(err) => {
                    debug!("invalid Trojan UDP frame: {err}");
                    return self.finish_read();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use futures::{SinkExt, StreamExt, poll};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        spawn,
    };

    fn packet(addr: SocksAddr, data: &'static [u8]) -> UdpPacket {
        UdpPacket::new(Bytes::from_static(data), SocksAddr::any_ipv4(), addr)
    }

    fn frame(addr: &SocksAddr, data: &[u8]) -> Vec<u8> {
        let mut buf = BytesMut::new();
        addr.write_buf(&mut buf);
        buf.put_u16(data.len() as u16);
        buf.put_slice(b"\r\n");
        buf.put_slice(data);
        buf.to_vec()
    }

    #[tokio::test]
    async fn flush_resumes_after_partial_write() {
        let addr = SocksAddr::try_from(("example.org".to_owned(), 53)).unwrap();
        let expected = frame(&addr, b"hello world");
        let (client, mut server) = duplex(3);
        let mut datagram =
            OutboundDatagramTrojan::new(AnyStream::new(client));
        Pin::new(&mut datagram)
            .start_send(packet(addr, b"hello world"))
            .unwrap();

        assert!(matches!(poll!(datagram.flush()), Poll::Pending));

        let reader = spawn(async move {
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.unwrap();
            received
        });
        datagram.close().await.unwrap();
        assert_eq!(reader.await.unwrap(), expected);
    }

    #[tokio::test]
    async fn fragmented_frames_preserve_read_progress() {
        let addr = SocksAddr::try_from(("example.org".to_owned(), 53)).unwrap();
        let first = frame(&addr, b"hello");
        let second = frame(&addr, b"next");
        let (mut server, client) = duplex(128);
        let mut datagram =
            OutboundDatagramTrojan::new(AnyStream::new(client));

        server.write_all(&first[..3]).await.unwrap();
        assert!(matches!(poll!(datagram.next()), Poll::Pending));
        server.write_all(&first[3..first.len() - 2]).await.unwrap();
        assert!(matches!(poll!(datagram.next()), Poll::Pending));
        server.write_all(&first[first.len() - 2..]).await.unwrap();
        server.write_all(&second).await.unwrap();

        let received = datagram.next().await.unwrap();
        assert_eq!(received.src_addr, addr);
        assert_eq!(received.data.as_ref(), b"hello");
        assert_eq!(datagram.next().await.unwrap().data.as_ref(), b"next");
        drop(server);
        assert!(datagram.next().await.is_none());
    }
}

#[cfg(test)]
#[path = "batch_tests.rs"]
mod batch_tests;
