use std::{future::{Future, poll_fn}, io, pin::Pin, task::{Context, Poll}};

use bytes::{Bytes, BytesMut};
use futures::ready;
use parking_lot::RwLock;
use tokio::{
    io::AsyncWrite,
    sync::{mpsc, oneshot},
    time::{Duration, Sleep, sleep},
};
use tokio_util::io::poll_read_buf;
use tracing::trace;

use super::{SessionTable, RECV_BUFFER_INITIAL_CAPACITY};
use super::super::frame::{SessionStatus, XudpFrame, decode_xudp_frame_from_buf};
use crate::{
    proxy::{AnyStream, datagram::{UdpPacket, batch::MAX_BATCH_PACKETS}},
    session::SocksAddr,
};

pub(super) enum OutgoingFrame {
    Data {
        session_id: u16,
        first: bool,
        destination: SocksAddr,
        payload_len: u16,
        payload: Bytes,
    },
    End(u16),
    #[cfg(test)]
    Raw(Bytes),
}

impl OutgoingFrame {
    fn len(&self) -> usize {
        match self {
            Self::Data { first, destination, payload_len, .. } =>
                XudpFrame::data_len(*first, Some(destination), *payload_len),
            Self::End(_) => 6,
            #[cfg(test)]
            Self::Raw(bytes) => bytes.len(),
        }
    }

    fn encode(self, buffer: &mut BytesMut) {
        buffer.reserve(self.len());
        match self {
            Self::Data { session_id, first, destination, payload_len, payload } =>
                XudpFrame::write_data(buffer, session_id, first, Some(&destination), payload_len, &payload),
            Self::End(session_id) => XudpFrame::write_end(buffer, session_id),
            #[cfg(test)]
            Self::Raw(bytes) => buffer.extend_from_slice(&bytes),
        }
    }
}

pub(super) async fn run(
    mut stream: AnyStream, carrier_id: u64,
    sessions: &RwLock<SessionTable>,
    rx: mpsc::Receiver<OutgoingFrame>, drain_signal: oneshot::Receiver<()>,
    drain_timeout: impl Fn() -> Duration,
) -> io::Result<()> {
    let mut reader = BytesMut::with_capacity(RECV_BUFFER_INITIAL_CAPACITY);
    let mut writer = CarrierWriter {
        rx, drain_signal: Some(drain_signal), drain_timer: None, shutting_down: false,
        buffer: BytesMut::new(), written: 0,
    };

    poll_fn(|cx| {
        // A blocked write leaves the stream available for reads in the same poll.
        if let Poll::Ready(result) = writer.poll(cx, &mut stream, &drain_timeout) {
            return Poll::Ready(result);
        }
        poll_read(cx, &mut stream, &mut reader, carrier_id, sessions)
    }).await
}

struct CarrierWriter {
    rx: mpsc::Receiver<OutgoingFrame>,
    drain_signal: Option<oneshot::Receiver<()>>,
    drain_timer: Option<Pin<Box<Sleep>>>,
    shutting_down: bool,
    buffer: BytesMut,
    written: usize,
}

impl CarrierWriter {
    fn poll(
        &mut self, cx: &mut Context<'_>, stream: &mut AnyStream,
        drain_timeout: &impl Fn() -> Duration,
    ) -> Poll<io::Result<()>> {
        for _ in 0..MAX_BATCH_PACKETS {
            if let Some(signal) = &mut self.drain_signal
                && Pin::new(signal).poll(cx).is_ready()
            {
                self.drain_signal = None;
                self.drain_timer = Some(Box::pin(sleep(drain_timeout())));
            }
            if let Some(timer) = &mut self.drain_timer
                && timer.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(if self.shutting_down { Ok(()) } else {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "XUDP drain timed out"))
                });
            }

            if self.buffer.is_empty() && !self.shutting_down {
                let frame = if self.drain_timer.is_some() {
                    // Normal drain starts after the last lease is released. A child
                    // sending its final frames in the background keeps its lease.
                    self.rx.try_recv().ok()
                } else {
                    ready!(self.rx.poll_recv(cx))
                };

                if let Some(frame) = frame {
                    self.prepare_batch(frame);
                } else {
                    self.shutting_down = true;
                    // A disconnected queue also gets a bounded shutdown.
                    if self.drain_timer.is_none() {
                        self.drain_signal = None;
                        self.drain_timer = Some(Box::pin(sleep(drain_timeout())));
                        continue;
                    }
                }
            }

            if self.shutting_down {
                return Pin::new(stream).poll_shutdown(cx).map(|_| Ok(()));
            }

            if self.written < self.buffer.len() {
                let count = ready!(Pin::new(&mut *stream).poll_write(cx, &self.buffer[self.written..]))?;
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.written += count;
            } else {
                ready!(Pin::new(&mut *stream).poll_flush(cx))?;
                self.buffer.clear();
                self.written = 0;
            }
        }
        // Ready work can remain even though no I/O operation gave us a wakeup.
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn prepare_batch(&mut self, frame: OutgoingFrame) {
        frame.encode(&mut self.buffer);
        for _ in 1..MAX_BATCH_PACKETS {
            let Ok(next) = self.rx.try_recv() else { break; };
            next.encode(&mut self.buffer);
        }
    }
}

fn poll_read(
    cx: &mut Context<'_>, stream: &mut AnyStream, buffer: &mut BytesMut, carrier_id: u64,
    sessions: &RwLock<SessionTable>,
) -> Poll<io::Result<()>> {
    for _ in 0..MAX_BATCH_PACKETS {
        let Some(frame) = decode_xudp_frame_from_buf(buffer)? else {
            if ready!(poll_read_buf(Pin::new(&mut *stream), cx, buffer))? == 0 {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF")));
            }
            continue;
        };

        let session_id = frame.session_id;
        if let Some(data) = frame.payload {
            let tx_and_peer = {
                let map = sessions.read();
                map.children.get(&session_id).map(|session| {
                    let peer = frame.peer_addr.unwrap_or_else(|| session.peer.clone());
                    (session.tx.clone(), peer)
                })
            };
            if let Some((tx, peer)) = tx_and_peer {
                let packet = UdpPacket {
                    data, src_addr: peer, dst_addr: SocksAddr::any_ipv4(), inbound_user: None,
                };
                if let Err(error) = tx.try_send(packet) {
                    trace!("XUDP carrier [{}] dropped packet for session {}: {}", carrier_id, session_id, error);
                }
            }
        }
        if frame.status == SessionStatus::End {
            trace!("XUDP carrier [{}] session {} ended by server", carrier_id, session_id);
            sessions.write().children.remove(&session_id);
        }
    }
    cx.waker().wake_by_ref();
    Poll::Pending
}
