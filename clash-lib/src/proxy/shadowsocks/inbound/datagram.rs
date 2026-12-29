use std::{
    collections::HashSet,
    fmt,
    io,
    net::{IpAddr, SocketAddr},
    ops::Range,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use futures::ready;
use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use shadowsocks::{
    ProxySocket,
    net::UdpSocket as SsUdpSocket,
    relay::{AddressRef, udprelay::proxy_socket::UdpPacketCodec},
};
use tokio::{
    io::ReadBuf,
    net::UdpSocket as TokioUdpSocket,
    time::Instant,
};
use tracing::debug;

use crate::{
    common::errors::new_io_error,
    proxy::{
        datagram::UdpPacket,
        shadowsocks::batch::{
            FreshEncode, MAX_EMPTY_RECV_BATCHES_PER_POLL, RecvErrorTracker, SpillQueue,
        },
        utils::ToCanonical,
    },
    session::SocksAddr,
};

use super::session::{PendingResponse, SessionTable};

const MAX_UDP_DATAGRAM_SIZE: usize = 65535;

pub(super) fn decode_inbound_packet(
    codec: &mut UdpPacketCodec,
    allowed_sources: Option<&HashSet<IpAddr>>,
    sessions: &mut SessionTable,
    mtu: Option<usize>,
    now_secs: u64,
    now: Instant,
    data: &mut [u8],
    raw_src: SocketAddr,
) -> Option<(Range<usize>, SocksAddr, SocksAddr, Option<Arc<str>>)> {
    if mtu.is_some_and(|mtu| data.len() > mtu) {
        debug!(
            "dropping oversized shadowsocks UDP packet ({} bytes)",
            data.len()
        );
        return None;
    }
    let src = raw_src.to_canonical();
    if allowed_sources.is_some_and(|ips| !ips.contains(&src.ip())) {
        debug!("dropping non-local shadowsocks UDP source {}", src);
        return None;
    }
    let (range, target, ctrl) = match codec.decode_packet_range_ref_at(data, now_secs) {
        Ok(decoded) => decoded,
        Err(error) => {
            debug!("dropping invalid shadowsocks udp packet: {}", error);
            return None;
        }
    };
    let client = sessions.accept_packet(src, ctrl, now)?;
    let dst_addr = SocksAddr::from(target);
    let src_addr = client.logical_addr.into();
    let inbound_user = client.aead.as_ref()
        .and_then(|state| state.ctrl.user.as_ref())
        .map(|user| user.shared_name());
    Some((range, src_addr, dst_addr, inbound_user))
}

pub(super) fn encode_inbound_response(
    sessions: &mut SessionTable,
    codec: &mut UdpPacketCodec,
    packet: &UdpPacket,
    dst: &mut BytesMut,
    now_secs: u64,
) -> FreshEncode<PendingResponse> {
    let SocksAddr::Ip(logical_addr) = packet.dst_addr else {
        debug!(
            "dropping Shadowsocks UDP response to non-IP destination {}",
            packet.dst_addr
        );
        return FreshEncode::Skip;
    };
    let Some((session, client)) = sessions.resolve_by_logical_mut(logical_addr) else {
        debug!("dropping Shadowsocks UDP response to expired session {logical_addr}");
        return FreshEncode::Skip;
    };
    let mut legacy = Default::default();
    let control = client.aead.as_mut().map_or(&mut legacy, |state| &mut state.ctrl);
    match codec.encode_next_packet_into_at(
        AddressRef::from(&packet.src_addr),
        control,
        &packet.data,
        dst,
        now_secs,
    ) {
        Ok(()) => FreshEncode::Encoded {
            dst_addr: client.client_addr,
            meta: PendingResponse {
                session,
                generation: client.generation,
            },
        },
        Err(error) => FreshEncode::Error(error.into()),
    }
}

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
    pub(super) recv_errors: RecvErrorTracker,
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
            recv_errors: RecvErrorTracker::default(),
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

        this.buf.resize(MAX_UDP_DATAGRAM_SIZE, 0);
        let mut empty_reads = 0usize;
        while empty_reads < MAX_EMPTY_RECV_BATCHES_PER_POLL {
            let mut read_buf = ReadBuf::new(&mut this.buf);
            let (io, codec) = this.socket.split_mut();
            let mtu = io.mtu();
            // Receive via the underlying socket so oversized datagrams are
            // dropped consistently with the batch path instead of counting as
            // consecutive socket errors.
            let raw_src = match ready!(TokioUdpSocket::poll_recv_from(io, cx, &mut read_buf)) {
                Ok(src) => src,
                Err(error) => {
                    if this.recv_errors.record("shadowsocks inbound udp recv", &error) {
                        return Poll::Ready(None);
                    }
                    continue;
                }
            };
            this.recv_errors.reset();
            let filled = read_buf.filled().len();
            let now_secs = codec.current_timestamp();
            let now = Instant::now();
            if let Some((range, src_addr, dst_addr, inbound_user)) = decode_inbound_packet(
                codec,
                this.allowed_sources.as_ref(),
                &mut this.sessions,
                mtu,
                now_secs,
                now,
                &mut this.buf[..filled],
                raw_src,
            ) {
                return Poll::Ready(Some(UdpPacket {
                    data: Bytes::copy_from_slice(&this.buf[..filled][range]),
                    src_addr,
                    dst_addr,
                    inbound_user,
                }));
            }
            empty_reads += 1;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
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
        let (_, codec) = this.socket.split_mut();
        let now_secs = codec.current_timestamp();
        this.send_buf.clear();
        match encode_inbound_response(
            &mut this.sessions,
            codec,
            &item,
            &mut this.send_buf,
            now_secs,
        ) {
            FreshEncode::Encoded { meta, .. } => {
                this.pending_send = Some(meta);
                Ok(())
            }
            FreshEncode::Skip => Ok(()),
            FreshEncode::Error(error) => Err(error),
        }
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
