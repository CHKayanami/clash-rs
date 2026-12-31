use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use quinn_jls::{Connection, SendDatagramError, SendStream};
use tokio::sync::oneshot;

use crate::{common::errors::new_io_error, proxy::datagram::UdpPacket, session::SocksAddr};

use super::{protocol::payload_len, registry::Registry, udp::registration};

// The association can reclaim the stream and IDs on peer close even if the
// caller retains its Sink. Registration, first submission and teardown share this lock.
pub(super) struct Control {
    pub stream: Option<SendStream>,
    pub ids: Vec<u16>,
    pub sent: bool,
}

struct Registration {
    header: BytesMut,
    id: u16,
    addr: SocksAddr,
    data: Bytes,
}

pub(super) struct DirectSender {
    conn: Connection,
    registry: Arc<Registry>,
    control: Arc<Mutex<Control>>,
    destinations: HashMap<SocksAddr, u16>,
    pending: Option<Registration>,
    finished: Option<oneshot::Sender<()>>,
    sent_recorded: bool,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "shadowquic UDP association closed")
}

impl DirectSender {
    pub fn new(
        conn: Connection, registry: Arc<Registry>, control: Arc<Mutex<Control>>,
        finished: oneshot::Sender<()>,
    ) -> Self {
        Self {
            conn, registry, control, destinations: HashMap::new(),
            pending: None, finished: Some(finished), sent_recorded: false,
        }
    }

    pub fn check_open(&self) -> io::Result<()> {
        if self.finished.as_ref().is_none_or(oneshot::Sender::is_closed) {
            return Err(closed());
        }
        Ok(())
    }

    pub fn destination(&self, addr: &SocksAddr) -> Option<u16> {
        self.destinations.get(addr).copied()
    }

    pub fn submit(&mut self, id: u16, payload: &[u8]) -> io::Result<()> {
        payload_len(payload.len())?;
        let mut data = BytesMut::with_capacity(2 + payload.len());
        data.put_u16(id);
        data.extend_from_slice(payload);
        // Serialize the first success with teardown. Later sends only need
        // the channel's closed bit, including between packets of a batch.
        let mut first = (!self.sent_recorded).then(|| self.control.lock());
        self.check_open()?;
        let result = self.conn.send_datagram(data.freeze());
        if result.is_ok() && let Some(control) = &mut first {
            control.sent = true;
            self.sent_recorded = true;
        }
        drop(first);
        match result {
            Ok(()) => Ok(()),
            Err(err @ SendDatagramError::TooLarge) => {
                Err(io::Error::new(io::ErrorKind::InvalidInput, err))
            }
            Err(err) => {
                self.close();
                Err(new_io_error(err))
            }
        }
    }

    pub fn start(&mut self, packet: UdpPacket) -> io::Result<()> {
        debug_assert!(self.pending.is_none());
        self.check_open()?;
        if let Some(id) = self.destination(&packet.dst_addr) {
            return self.submit(id, &packet.data);
        }
        // Avoid spending a context ID or writing a registration for a packet
        // that cannot fit. Quinn still checks the current MTU on submission.
        let Some(max) = self.conn.max_datagram_size() else {
            self.close();
            return Err(new_io_error(SendDatagramError::UnsupportedByPeer));
        };
        if 2 + packet.data.len() > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput, SendDatagramError::TooLarge,
            ));
        }
        let mut control = self.control.lock();
        if control.stream.is_none() { return Err(closed()); }
        let (id, header) = registration(
            &self.registry, &mut control.ids, &packet.dst_addr,
        )?;
        self.pending = Some(Registration {
            header, id, addr: packet.dst_addr, data: packet.data,
        });
        Ok(())
    }

    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending.is_none() { return Poll::Ready(Ok(())); }
        if let Err(err) = ready!(self.poll_registration(cx)) {
            self.close();
            return Poll::Ready(Err(err));
        }
        let reg = self.pending.take().unwrap();
        self.destinations.insert(reg.addr, reg.id);
        Poll::Ready(self.submit(reg.id, &reg.data))
    }

    fn poll_registration(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let reg = self.pending.as_mut().unwrap();
        let mut control = self.control.lock();
        let stream = control.stream.as_mut().ok_or_else(closed)?;
        while !reg.header.is_empty() {
            match Pin::new(&mut *stream).poll_write(cx, &reg.header) {
                Poll::Pending => {
                    // Peer shutdown must also wake a writer blocked on credit.
                    let done = self.finished.as_mut().ok_or_else(closed)?;
                    return done.poll_closed(cx).map(|()| Err(closed()));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => reg.header.advance(n),
                Poll::Ready(Err(err)) => return Poll::Ready(Err(new_io_error(err))),
            }
        }
        Poll::Ready(Ok(()))
    }

    pub fn close(&mut self) {
        self.pending = None;
        if let Some(done) = self.finished.take() {
            let _ = done.send(());
        }
    }

    #[cfg(test)]
    pub async fn closed(&mut self) {
        if let Some(done) = &mut self.finished { done.closed().await; }
    }
}

impl Drop for DirectSender {
    fn drop(&mut self) {
        self.close();
    }
}
