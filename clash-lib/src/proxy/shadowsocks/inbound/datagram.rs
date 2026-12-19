use std::{
    collections::HashSet,
    fmt,
    io,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use futures::ready;
use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use shadowsocks::{
    ProxySocket,
    net::UdpSocket as SsUdpSocket,
    relay::AddressRef,
};
use tokio::{io::ReadBuf, time::Instant};
use tracing::{debug, error, trace};

use crate::{
    common::errors::new_io_error,
    proxy::{
        datagram::UdpPacket,
        shadowsocks::batch::{MAX_CONSECUTIVE_RECV_ERRORS, SpillQueue},
        utils::ToCanonical,
    },
    session::SocksAddr,
};

use super::session::{PendingResponse, SessionTable};

const MAX_UDP_DATAGRAM_SIZE: usize = 65535;

pub(crate) struct InboundShadowsocksDatagram {
    pub(super) sessions: SessionTable,
    pub(super) allowed_sources: Option<HashSet<IpAddr>>,

    pub(super) socket: ProxySocket<SsUdpSocket>,

    // Keep the encoded bytes unchanged across Pending, then reuse the allocation.
    send_buf: BytesMut,
    pub(super) pending_send: Option<PendingResponse>,

    // Unified spill state retained across WouldBlock without reallocating packet IDs.
    pub(super) pending_queue: SpillQueue<PendingResponse>,

    // Lazily allocated only if the single-packet `Stream::poll_next` fallback is used.
    buf: BytesMut,
    pub(super) consecutive_recv_errors: usize,
}

impl fmt::Debug for InboundShadowsocksDatagram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundShadowsocksDatagram")
            .field("socket", &self.socket)
            .finish()
    }
}

impl InboundShadowsocksDatagram {
    pub fn new(
        socket: ProxySocket<SsUdpSocket>,
        allow_lan: bool,
    ) -> io::Result<Self> {
        let local_ip = socket.local_addr()?.ip().to_canonical();
        let allowed_sources = if allow_lan {
            None
        } else if local_ip.is_unspecified() {
            // Wildcard UDP sockets have no per-packet local endpoint. Resolve
            // local interface addresses once instead of allowing remote hosts.
            let interfaces = NetworkInterface::show().map_err(new_io_error)?;
            Some(
                interfaces
                    .into_iter()
                    .flat_map(|iface| iface.addr)
                    .map(|addr| addr.ip().to_canonical())
                    .collect(),
            )
        } else {
            Some(HashSet::from([local_ip]))
        };
        Ok(Self {
            sessions: SessionTable::default(),
            allowed_sources,
            socket,
            send_buf: BytesMut::new(),
            pending_send: None,
            pending_queue: SpillQueue::default(),
            buf: BytesMut::new(),
            consecutive_recv_errors: 0,
        })
    }
}

impl futures::Stream for InboundShadowsocksDatagram {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.sessions.poll_expirations(cx);

        if this.buf.capacity() < MAX_UDP_DATAGRAM_SIZE {
            this.buf.reserve(MAX_UDP_DATAGRAM_SIZE - this.buf.len());
        }

        loop {
            this.buf.resize(MAX_UDP_DATAGRAM_SIZE, 0);
            let mut read_buf = ReadBuf::new(&mut this.buf);
            let (io, codec) = this.socket.split_mut();
            let src = match ready!(io.poll_recv_from(cx, &mut read_buf)) {
                Ok(src) => src.to_canonical(),
                Err(e) => {
                    this.consecutive_recv_errors += 1;
                    if this.consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                        error!(
                            "shadowsocks inbound udp recv failed {} times in a \
                             row, ending stream: {}",
                            this.consecutive_recv_errors, e
                        );
                        return Poll::Ready(None);
                    }
                    error!("failed to receive udp packet from socket: {}", e);
                    continue;
                }
            };
            this.consecutive_recv_errors = 0;
            if this
                .allowed_sources
                .as_ref()
                .is_some_and(|ips| !ips.contains(&src.ip()))
            {
                debug!("dropping non-local shadowsocks UDP source {}", src);
                continue;
            }
            let now_secs = codec.current_timestamp();
            let filled = read_buf.filled().len();
            let decoded =
                codec.decode_packet_range_ref_at(&mut this.buf[..filled], now_secs);
            trace!("recv udp packet from inbound: {:?}", decoded);
            match decoded {
                Ok((range, target, ctrl)) => {
                    let Some(client) =
                        this.sessions.accept_packet(src, ctrl, Instant::now())
                    else {
                        continue;
                    };
                    let dst_addr = SocksAddr::from(target);
                    let src_addr = client.logical_addr.into();
                    let inbound_user = client.inbound_user.clone();
                    return Poll::Ready(Some(UdpPacket {
                        data: Bytes::copy_from_slice(&this.buf[..filled][range]),
                        src_addr,
                        dst_addr,
                        inbound_user,
                    }));
                }
                Err(e) => {
                    debug!("dropping invalid shadowsocks udp packet: {}", e);
                    continue;
                }
            }
        }
    }
}

impl futures::Sink<UdpPacket> for InboundShadowsocksDatagram {
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.poll_flush(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let this = self.get_mut();
        let SocksAddr::Ip(logical_addr) = item.dst_addr else {
            debug!(
                "dropping Shadowsocks UDP response to non-IP destination {}",
                item.dst_addr
            );
            return Ok(());
        };
        let Some((session, client)) = this.sessions.resolve_by_logical_mut(logical_addr) else {
            debug!("dropping Shadowsocks UDP response to expired session {logical_addr}");
            return Ok(());
        };
        let (_, codec) = this.socket.split_mut();
        this.send_buf.clear();
        codec.encode_next_packet_into(
            AddressRef::from(&item.src_addr),
            &mut client.ctrl,
            &item.data,
            &mut this.send_buf,
        )?;
        this.pending_send = Some(PendingResponse {
            session,
            server_session_id: client.ctrl.server_session_id,
        });
        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        let Some(pending) = &this.pending_send else {
            return Poll::Ready(Ok(()));
        };
        // A validated packet may move an active session while a response is pending.
        let result = match this.sessions.live_addr(pending) {
            Some(client_addr) => {
                let sent = ready!(this.socket.poll_send_encoded(
                    client_addr,
                    &this.send_buf,
                    cx,
                ));
                if sent.is_ok() {
                    this.sessions.touch(pending, Instant::now());
                }
                sent
            }
            None => Ok(()),
        };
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

#[cfg(test)]
#[path = "datagram_tests.rs"]
mod tests;
