use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    task::{Context, Poll, ready},
    time::Duration,
};

use boringtun::{
    noise::{Tunn, TunnResult, errors::WireGuardError},
    x25519::{PublicKey, StaticSecret},
};

use bytes::{Bytes, BytesMut};
use ipnet::IpNet;
use smoltcp::wire::{IpProtocol, IpVersion, Ipv4Packet, Ipv6Packet};
use tokio::{
    sync::mpsc::{Receiver, Sender, error::TrySendError},
    time::{Instant, Interval, MissedTickBehavior, interval_at},
};
use tokio_util::sync::PollSender;
use tracing::{enabled, error, trace, trace_span, warn};

use crate::{
    Error,
    app::dns::ThreadSafeDNSResolver,
    common::io::datagram_relay::{RelayContext, relay},
    proxy::{
        AnyOutboundDatagram,
        datagram::{
            UdpPacket,
            batch::MAX_DIRECT_BATCH_PACKETS,
        },
        utils::RemoteConnector,
    },
    session::{Session, SocksAddr},
};

use super::events::PortProtocol;

type DevicePacket = (PortProtocol, Bytes);

pub struct WireguardTunnel {
    udp: AnyOutboundDatagram,
    state: TunnelState,
}

struct TunnelState {
    source_peer_ip: Ipv4Addr,
    source_peer_ipv6: Option<Ipv6Addr>,
    peer: Tunn,
    allowed_ips: Vec<IpNet>,
    endpoint: SocketAddr,
    reserved_bits: [u8; 3],
    packet_writer: PollSender<DevicePacket>,
    packet_reader: Receiver<Bytes>,
    pending: VecDeque<DevicePacket>,
    responses: VecDeque<Bytes>,
    drain_peer: bool,
    heartbeat: Interval,
    buffer: Vec<u8>,
}

pub struct Config {
    pub private_key: StaticSecret,
    pub endpoint_public_key: PublicKey,
    pub pre_shared_key: Option<StaticSecret>,
    pub remote_endpoint: SocketAddr,
    pub source_peer_ip: Ipv4Addr,
    pub source_peer_ipv6: Option<Ipv6Addr>,
    pub keepalive_seconds: Option<u16>,
    pub allowed_ips: Vec<IpNet>,
    pub reserved_bits: [u8; 3],
}

impl WireguardTunnel {
    pub async fn new(
        config: Config,
        packet_writer: Sender<DevicePacket>,
        packet_reader: Receiver<Bytes>,
        resolver: ThreadSafeDNSResolver,
        connector: &RemoteConnector,
        sess: &Session,
    ) -> Result<Self, Error> {
        let remote_endpoint = config.remote_endpoint;

        let udp = connector
            .connect_datagram(
                resolver,
                None,
                remote_endpoint.into(),
                sess.iface.as_ref(),
                #[cfg(target_os = "linux")]
                sess.so_mark,
            )
            .await?;

        Ok(Self {
            udp,
            state: TunnelState::new(config, packet_writer, packet_reader),
        })
    }

    pub async fn start_polling(self) {
        relay(self.udp, self.state).await;
    }
}

impl TunnelState {
    fn new(config: Config, packet_writer: Sender<DevicePacket>, packet_reader: Receiver<Bytes>) -> Self {
        let peer = Tunn::new(
            config.private_key,
            config.endpoint_public_key,
            config.pre_shared_key.map(|x| x.to_bytes()),
            config.keepalive_seconds,
            0,
            None,
        );

        let period = Duration::from_millis(100);
        let mut heartbeat = interval_at(Instant::now() + period, period);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Self {
            source_peer_ip: config.source_peer_ip,
            source_peer_ipv6: config.source_peer_ipv6,
            peer,
            allowed_ips: config.allowed_ips,
            endpoint: config.remote_endpoint,
            reserved_bits: config.reserved_bits,
            packet_writer: PollSender::new(packet_writer),
            packet_reader,
            pending: VecDeque::new(),
            responses: VecDeque::new(),
            drain_peer: false,
            heartbeat,
            // Encapsulation requires 32 bytes beyond the IP packet.
            buffer: vec![0; u16::MAX as usize + 32],
        }
    }

    fn network_packet(&self, data: Bytes) -> UdpPacket {
        UdpPacket::new(data, SocksAddr::any_ipv4(), self.endpoint.into())
    }

    fn encode(packet: &mut [u8], reserved_bits: [u8; 3]) -> Bytes {
        if packet.len() >= 4 {
            packet[1..4].copy_from_slice(&reserved_bits);
        }
        Bytes::copy_from_slice(packet)
    }

    fn decapsulate(&mut self, mut data: Bytes) -> Option<DevicePacket> {
        let _span = trace_span!(
            "wg_decapsulate", endpoint = %self.endpoint, size = data.len(),
        ).entered();
        if data.len() >= 4 && data[1..4] != [0; 3] {
            let mut packet = BytesMut::from(data);
            packet[1..4].fill(0);
            data = packet.freeze();
        }
        if data.is_empty() { return None; }
        let (packet, addr) = match self.peer.decapsulate(None, &data, &mut self.buffer) {
            TunnResult::Done => return None,
            TunnResult::Err(e) => {
                error!("failed to decapsulate packet: {e:?}");
                return None;
            }
            TunnResult::WriteToNetwork(packet) => {
                // Keep reading even if a multiplexed transport needs inbound
                // progress to flush. Bound control replies to one receive batch.
                if self.responses.len() < MAX_DIRECT_BATCH_PACKETS {
                    self.responses.push_back(Self::encode(packet, self.reserved_bits));
                } else {
                    warn!("dropping WireGuard control reply under sustained backpressure");
                }
                self.drain_peer = true;
                return None;
            }
            TunnResult::WriteToTunnelV4(packet, addr) => (packet, IpAddr::V4(addr)),
            TunnResult::WriteToTunnelV6(packet, addr) => (packet, IpAddr::V6(addr)),
        };
        if !self.allowed_ips.is_empty() && !self.allowed_ips.iter().any(|ip| ip.contains(&addr)) {
            trace!("received packet from {addr} which is not in allowed_ips");
            return None;
        }
        trace_ip_packet("Received IP packet", packet);
        let Some(proto) = Self::route_protocol(packet, self.source_peer_ip, self.source_peer_ipv6) else {
            warn!("wg stack received unknown data");
            return None;
        };
        Some((proto, Bytes::copy_from_slice(packet)))
    }

    /// Determine the inner protocol of the incoming IP packet (TCP/UDP).
    fn route_protocol(packet: &[u8], ipv4: Ipv4Addr, ipv6: Option<Ipv6Addr>) -> Option<PortProtocol> {
        match IpVersion::of_packet(packet) {
            Ok(IpVersion::Ipv4) => Ipv4Packet::new_checked(&packet)
                .ok()
                .filter(|packet| packet.dst_addr() == ipv4)
                .and_then(|packet| {
                    match packet.next_header() {
                        IpProtocol::Tcp => Some(PortProtocol::Tcp),
                        IpProtocol::Udp => Some(PortProtocol::Udp),
                        // Unrecognized protocol, so we cannot determine where
                        // to route
                        _ => None,
                    }
                }),
            Ok(IpVersion::Ipv6) => Ipv6Packet::new_checked(&packet)
                .ok()
                .filter(|packet| Some(packet.dst_addr()) == ipv6)
                .and_then(|packet| {
                    match packet.next_header() {
                        IpProtocol::Tcp => Some(PortProtocol::Tcp),
                        IpProtocol::Udp => Some(PortProtocol::Udp),
                        // Unrecognized protocol, so we cannot determine where
                        // to route
                        _ => None,
                    }
                }),
            _ => None,
        }
    }
}

impl RelayContext for TunnelState {
    // The relay calls this only when it can fill a new batch. A blocked
    // write cannot accumulate timer output or stall reads behind keepalives.
    fn poll_outgoing(&mut self, cx: &mut Context<'_>) -> Poll<Option<UdpPacket>> {
        if let Some(data) = self.responses.pop_front() {
            return Poll::Ready(Some(self.network_packet(data)));
        }
        loop {
            let result = if self.drain_peer {
                // Leave queued IP packets in the peer until the relay has room.
                self.peer.decapsulate(None, &[], &mut self.buffer)
            } else if self.heartbeat.poll_tick(cx).is_ready() {
                match self.peer.update_timers(&mut self.buffer) {
                    TunnResult::Err(WireGuardError::ConnectionExpired) => {
                        warn!("wireguard connection expired");
                        self.peer.format_handshake_initiation(&mut self.buffer, false)
                    }
                    result => result,
                }
            } else {
                let Some(packet) = ready!(self.packet_reader.poll_recv(cx)) else {
                    return Poll::Ready(None);
                };
                trace_ip_packet("Sending IP packet", &packet);
                self.peer.encapsulate(&packet, &mut self.buffer)
            };
            match result {
                TunnResult::WriteToNetwork(packet) => {
                    let data = Self::encode(packet, self.reserved_bits);
                    return Poll::Ready(Some(self.network_packet(data)));
                }
                TunnResult::Done => {}
                TunnResult::Err(e) => error!("wireguard error: {e:?}"),
                _ => error!("unexpected output from wireguard"),
            }
            self.drain_peer = false;
        }
    }

    fn sent_batch(&mut self, lengths: impl Iterator<Item = usize>) {
        for size in lengths {
            trace!(endpoint = %self.endpoint, size, "wg_send");
        }
    }

    fn failed(&mut self, error: io::Error) -> bool {
        error!("failed to send WireGuard packet: {error}");
        // The relay stops on fatal transport errors even when we can
        // tolerate a failed individual datagram.
        true
    }

    fn received_batch(&mut self, packets: &mut Vec<UdpPacket>) -> bool {
        for item in packets.drain(..) {
            let Some(packet) = self.decapsulate(item.data) else { continue };
            if self.pending.is_empty() {
                let Some(writer) = self.packet_writer.get_ref() else { return false };
                match writer.try_send(packet) {
                    Ok(()) => {}
                    Err(TrySendError::Full(packet)) => self.pending.push_back(packet),
                    Err(TrySendError::Closed(_)) => return false,
                }
            } else {
                self.pending.push_back(packet);
            }
        }
        true
    }

    fn poll_control(&mut self, cx: &mut Context<'_>) -> bool {
        while !self.pending.is_empty() {
            match self.packet_writer.poll_reserve(cx) {
                Poll::Pending => break,
                Poll::Ready(Err(_)) => return false,
                Poll::Ready(Ok(())) => {
                    let packet = self.pending.pop_front().expect("pending device packet");
                    if self.packet_writer.send_item(packet).is_err() { return false; }
                }
            }
        }
        true
    }

    fn poll_replies(&mut self, _cx: &mut Context<'_>) -> Poll<()> {
        if self.pending.is_empty() { Poll::Ready(()) } else { Poll::Pending }
    }
}

fn trace_ip_packet(message: &str, packet: &[u8]) {
    if enabled!(tracing::Level::TRACE) {
        use smoltcp::wire::*;

        match IpVersion::of_packet(packet) {
            Ok(IpVersion::Ipv4) => trace!(
                "{}: {}",
                message,
                PrettyPrinter::<Ipv4Packet<&mut [u8]>>::new("", &packet)
            ),
            Ok(IpVersion::Ipv6) => trace!(
                "{}: {}",
                message,
                PrettyPrinter::<Ipv6Packet<&mut [u8]>>::new("", &packet)
            ),
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "wireguard_tests.rs"]
mod tests;
