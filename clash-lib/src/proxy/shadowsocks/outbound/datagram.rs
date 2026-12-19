use crate::proxy::datagram::batch::{DatagramBatch, PacketBatch, BatchResult, MAX_BATCH_PACKETS};
use shadowsocks::{net::UdpSocket as ShadowsocksUdpSocket, relay::AddressRef};
mod batch;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Instant,
};

use bytes::{Bytes, BytesMut};
use futures::{Sink, SinkExt, Stream, StreamExt, ready};
use parking_lot::Mutex;
use shadowsocks::{
    ProxySocket,
    relay::udprelay::{
        DatagramReceive, DatagramSend,
        options::{DecodedControl, UdpSocketControlData},
        proxy_socket::ProxySocketError,
    },
};
use tokio::io::ReadBuf;
use tracing::{debug, error, trace};

use crate::{
    common::errors::new_io_error,
    proxy::{AnyOutboundDatagram, datagram::UdpPacket},
    session::SocksAddr,
};

use super::udp_replay::ServerSessions;

/// OutboundDatagram wrapper for shadowsocks socket, that takes ShadowsocksUdpIo
/// as underlying I/O
/// How many consecutive receive failures to tolerate before giving up on the
/// association. A decrypt failure means one bad datagram — from a replay, a
/// stale key, or anything else that can reach the socket — and must not end the
/// session, but a permanently broken socket still has to terminate.
const MAX_CONSECUTIVE_RECV_ERRORS: usize = 32;
const MAX_UDP_DATAGRAM_SIZE: usize = 65535;

use std::cell::RefCell;

thread_local! {
    static UDP_RECV_BUFS: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
}

// Lease outside the TLS borrow: a chained SS outbound may poll this again.
struct RecvBuffer(Option<Box<[u8]>>);

impl RecvBuffer {
    fn acquire() -> Self {
        Self(Some(UDP_RECV_BUFS.with(|pool| pool.borrow_mut().pop())
            .unwrap_or_else(|| vec![0; MAX_UDP_DATAGRAM_SIZE].into_boxed_slice())))
    }
}

impl Drop for RecvBuffer {
    fn drop(&mut self) {
        if let Some(buf) = self.0.take() {
            UDP_RECV_BUFS.with(|pool| pool.borrow_mut().push(buf));
        }
    }
}

pub struct OutboundDatagramShadowsocks<S> {
    inner: ProxySocket<S>,
    encrypted: PacketBatch,
    deferred_encrypted: Option<UdpPacket>,
    encrypted_recv: Vec<UdpPacket>,
    preparation_error: Option<io::Error>,
    /// The SS server addr
    remote_addr: SocketAddr,

    // for Sink
    pending_send: Option<Bytes>,

    // for Stream
    consecutive_recv_errors: usize,

    ss_control: UdpSocketControlData,
    server_sessions: ServerSessions,
}

impl<S> OutboundDatagramShadowsocks<S> {
    pub fn new(inner: ProxySocket<S>, remote_addr: SocketAddr) -> Self {
        let mut ss_control = UdpSocketControlData::default();
        ss_control.client_session_id = rand::random::<u64>();

        Self {
            inner,
            encrypted: PacketBatch::default(),
            deferred_encrypted: None,
            encrypted_recv: Vec::new(),
            preparation_error: None,
            pending_send: None,
            remote_addr,
            consecutive_recv_errors: 0,

            ss_control,
            server_sessions: ServerSessions::default(),
        }
    }
}

impl<S> Sink<UdpPacket> for OutboundDatagramShadowsocks<S>
where
    S: DatagramSend + Unpin,
{
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.poll_flush(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let this = self.get_mut();
        let addr = AddressRef::from(&item.dst_addr);
        let (_, codec) = this.inner.split_mut();
        this.pending_send = Some(codec.encode_next_packet_ref(addr, &mut this.ss_control, &item.data)?);
        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        let Some(packet) = &this.pending_send else { return Poll::Ready(Ok(())); };
        let result = ready!(this.inner.poll_send_encoded(this.remote_addr, packet, cx));
        this.pending_send = None;
        Poll::Ready(result.map_err(Into::into))
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        ready!(self.poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }
}

impl<S> Stream for OutboundDatagramShadowsocks<S>
where
    S: DatagramReceive + Unpin,
{
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let me = self.get_mut();

        let mut lease = RecvBuffer::acquire();
        let recv_buf = lease.0.as_mut().expect("leased receive buffer");
        loop {
            let mut read_buf = ReadBuf::new(recv_buf.as_mut());

            let (io, codec) = me.inner.split_mut();
            let rv = ready!(io.poll_recv(cx, &mut read_buf))
                .map_err(ProxySocketError::IoError)
                .and_then(|()| {
                    codec.decode_packet_range_ref_at(
                        read_buf.filled_mut(),
                        codec.current_timestamp(),
                    )
                });
            trace!("recv udp packet from remote ss server: {:?}", rv);

            match rv {
                Ok((range, src, ctrl)) => {
                    me.consecutive_recv_errors = 0;
                    if !accept_response(
                        ctrl,
                        me.ss_control.client_session_id,
                        &mut me.server_sessions,
                        None,
                    ) {
                        continue;
                    }
                    let src_addr = SocksAddr::from(src);
                    let data = Bytes::copy_from_slice(&read_buf.filled()[range]);
                    return Poll::Ready(Some(UdpPacket {
                        data,
                        src_addr,
                        // overwritten by the dispatcher with the original client
                        // address on the reply path
                        dst_addr: SocksAddr::any_ipv4(),
                        inbound_user: None,
                    }));
                }
                // A single undecryptable datagram used to end the whole
                // association: the dispatcher drives this stream with
                // `while let Some(..)`, so `None` tears down the relay task.
                // Drop the packet and keep the session alive instead.
                Err(e) => {
                    if e.is_packet_error() {
                        me.consecutive_recv_errors = 0;
                        debug!(
                            "dropping invalid shadowsocks udp packet: {}",
                            e
                        );
                        continue;
                    }
                    me.consecutive_recv_errors += 1;
                    if me.consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                        error!(
                            "shadowsocks udp recv failed {} times in a row, \
                             ending association: {}",
                            me.consecutive_recv_errors, e
                        );
                        return Poll::Ready(None);
                    }
                    debug!("dropping undecryptable shadowsocks udp packet: {}", e);
                }
            }
        }
    }
}

fn accept_response(
    control: Option<DecodedControl<'_>>,
    client_session_id: u64,
    sessions: &mut ServerSessions,
    now: Option<Instant>,
) -> bool {
    let Some(control) = control else { return true; };
    if control.client_session_id != client_session_id {
        debug!("dropping shadowsocks UDP response with mismatched client session");
        return false;
    }
    let now = now.unwrap_or_else(Instant::now);
    if sessions.check_and_set(control.server_session_id, control.packet_id, now) {
        debug!("dropping replayed shadowsocks UDP response or excess server session");
        return false;
    }
    true
}

/// Shadowsocks UDP I/O that ProxySocket requires. The guard is held only
/// during each poll, so a pending send leaves receives free to make progress.
pub struct ShadowsocksUdpIo {
    state: Mutex<UdpIoState>,
}

struct UdpIoState {
    inner: AnyOutboundDatagram,
    /// A new send can follow a cancelled one with the same length and destination.
    queued: Option<(Bytes, SocketAddr)>,
}

impl ShadowsocksUdpIo {
    pub fn new(inner: AnyOutboundDatagram) -> Self {
        Self {
            state: Mutex::new(UdpIoState {
                inner,
                queued: None,
            }),
        }
    }
}

impl DatagramSend for ShadowsocksUdpIo {
    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        let mut state = self.state.lock();
        if state.queued.is_some() {
            let result = ready!(state.inner.poll_flush_unpin(cx));
            let (queued, destination) = state.queued.take().expect("pending datagram");
            result?;
            if destination == target && queued.as_ref() == buf {
                return Poll::Ready(Ok(buf.len()));
            }
        }

        ready!(state.inner.poll_ready_unpin(cx))?;
        let data = Bytes::copy_from_slice(buf);
        state.inner.start_send_unpin(UdpPacket {
            data: data.clone(),
            src_addr: SocksAddr::any_ipv4(),
            dst_addr: target.into(),
            inbound_user: None,
        })?;
        state.queued = Some((data, target));

        let result = ready!(state.inner.poll_flush_unpin(cx));
        state.queued = None;
        Poll::Ready(result.map(|()| buf.len()))
    }
}

impl DatagramReceive for ShadowsocksUdpIo {
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.state.lock();

        match state.inner.poll_next_unpin(cx) {
            Poll::Ready(Some(pkt)) => {
                // Datagram boundaries are significant: the remainder of an
                // oversized packet is not a new packet. Carrying it over to the
                // next call made the tail get decrypted as its own AEAD frame,
                // so truncate and drop it the way a real UDP socket would.
                let to_consume = buf.remaining().min(pkt.data.len());
                if to_consume < pkt.data.len() {
                    error!(
                        "shadowsocks udp datagram of {} bytes truncated to {}",
                        pkt.data.len(),
                        to_consume
                    );
                }
                buf.put_slice(&pkt.data[..to_consume]);
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
            // Reporting a zero-length read here looks like an empty datagram,
            // which fails to decrypt and takes the association down anyway —
            // and leaves the caller free to re-poll an ended stream forever.
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "shadowsocks udp transport closed",
            ))),
        }
    }

    fn poll_recv_from(
        &self,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<std::net::SocketAddr>> {
        Poll::Ready(Err(new_io_error("not supported for shadowsocks udp io")))
    }
}

#[cfg(test)]
#[path = "datagram_tests.rs"]
mod tests;
