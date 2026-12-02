mod headers;
pub use headers::PacketHeaders;
use bytes::Bytes;
use futures::future::poll_fn;
use std::{io, iter::once};
use futures::Stream;
use log::debug;
use tracing::{enabled, Level};
use smoltcp::wire::IpProtocol;
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::sync::mpsc;

use crate::{
    UdpSocket,
    link::debug::trace_ip_packet,
    link::packet::IpPacket,
    link::icmp::IcmpResponder,
    link::output::Output,
    tcp::listener::TcpListener,
    udp::socket::UdpPacket,
};

/// Thin `Stream` wrapper around a bounded `mpsc::Receiver`.
struct ReceiverStream(Option<mpsc::Receiver<Packet>>);

impl Stream for ReceiverStream {
    type Item = Packet;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        match self.0.as_mut() {
            Some(receiver) => receiver.poll_recv(cx),
            None => Poll::Ready(None),
        }
    }
}

/// IO of the stack:
/// Sink to the stack with any IP packets
/// it will be demultiplexed to the correct protocol handler and each handler
/// will process the packets accordingly and write back to the stack Stream
/// Application can Stream the packets from the stack
pub struct NetStack {
    // where the packets get into UDP Stack
    udp_inbound: mpsc::Sender<crate::udp::socket::UdpPacket>,
    // inject TCP packets into the stack
    // where the packets get into TCP Stack
    tcp_inbound: Option<mpsc::Sender<Packet>>,

    // outside poll this to receive packets from the stack
    tcp_outbound: Option<mpsc::Receiver<Packet>>,
    udp_outbound: mpsc::Receiver<Packet>,
    icmp_outbound: Option<mpsc::Sender<Packet>>,
    enable_icmp: bool,
    mtu: usize,
}

mod packet;
pub use packet::Packet;

impl NetStack {
    /// Returns the NetStack instance, a TcpListener and a UdpSocket
    pub fn new() -> (
        Self,
        crate::tcp::listener::TcpListener,
        crate::udp::socket::UdpSocket,
    ) {
        let (stack, listener, udp) = Self::new_with_protocols(true, true);
        (stack, listener.expect("TCP enabled"), udp)
    }

    /// Select TCP and local ICMP handling independently; UDP is always enabled.
    pub fn new_with_protocols(enable_tcp: bool, enable_icmp: bool) -> (Self, Option<TcpListener>, UdpSocket) {
        Self::new_with_mtu(enable_tcp, enable_icmp, 1500).expect("valid default MTU")
    }

    /// Configure the actual L3 link MTU, independently of read buffer capacity.
    pub fn new_with_mtu(enable_tcp: bool, enable_icmp: bool, mtu: usize)
        -> io::Result<(Self, Option<TcpListener>, UdpSocket)> {
        check_mtu(mtu)?;
        let (udp, inbound, outbound) = udp_channels();
        let icmp_outbound = (!enable_tcp && enable_icmp).then(|| outbound.clone());
        let udp_socket = UdpSocket::new(inbound, outbound);
        let (tcp_inbound_app, tcp_packet_receiver, tcp_listener) = if enable_tcp {
            // Bound local TCP output residence independently of ingress capacity.
            let (sender, receiver) = mpsc::channel(512);
            let (inbound, packets) = mpsc::channel(4096);
            (Some(inbound), Some(receiver), Some(TcpListener::new(packets, sender, mtu)))
        } else { (None, None, None) };

        let stack = NetStack {
            udp_inbound: udp.inbound,
            tcp_inbound: tcp_inbound_app,
            tcp_outbound: tcp_packet_receiver,
            udp_outbound: udp.outbound,
            icmp_outbound,
            enable_icmp, mtu,
        };

        Ok((stack, tcp_listener, udp_socket))
    }

    pub fn split(self) -> (StackSplitSink, StackSplitStream) {
        (
            StackSplitSink::new(self.udp_inbound, self.tcp_inbound, self.icmp_outbound, self.enable_icmp, self.mtu),
            StackSplitStream::new(self.tcp_outbound, self.udp_outbound),
        )
    }
}

/// The device side of a UDP socket. TCP and ICMP are handled separately.
pub struct UdpDevice {
    inbound: mpsc::Sender<UdpPacket>,
    outbound: mpsc::Receiver<Packet>,
}

impl UdpDevice {
    pub fn new(mtu: usize) -> io::Result<(Self, UdpSocket)> {
        check_mtu(mtu)?;
        let (device, inbound, outbound) = udp_channels();
        Ok((device, UdpSocket::new(inbound, outbound)))
    }

    pub fn send_payloads(&self, packets: impl ExactSizeIterator<Item = UdpPacket>) {
        send_udp_payloads(&self.inbound, packets);
    }

    pub fn poll_output(&mut self, cx: &mut Context<'_>) -> Poll<Option<Packet>> {
        let result = self.outbound.poll_recv(cx);
        if enabled!(Level::TRACE) && let Poll::Ready(Some(packet)) = &result {
            trace_ip_packet("tun reply packet", packet.data());
        }
        result
    }
}

fn check_mtu(mtu: usize) -> io::Result<()> {
    if !(1280..=65535).contains(&mtu) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid dual-stack MTU"));
    }
    Ok(())
}

fn udp_channels() -> (UdpDevice, mpsc::Receiver<UdpPacket>, mpsc::Sender<Packet>) {
    // Full queues drop datagrams instead of stalling the device owner.
    let (inbound, socket_rx) = mpsc::channel(4096);
    let (socket_tx, outbound) = mpsc::channel(4096);
    (UdpDevice { inbound, outbound }, socket_rx, socket_tx)
}

fn send_udp_payloads(inbound: &mpsc::Sender<UdpPacket>, packets: impl ExactSizeIterator<Item = UdpPacket>) {
    let count = packets.len();
    if count == 0 { return; }
    let permits = match inbound.try_reserve_many(count) {
        Err(mpsc::error::TrySendError::Full(())) => {
            let available = inbound.capacity().min(count);
            if available == 0 {
                log::trace!("UDP inbound queue full, dropped {count} packets");
                return;
            }
            inbound.try_reserve_many(available)
        }
        result => result,
    };
    match permits {
        Ok(permits) => {
            let mut sent = 0;
            for (permit, packet) in permits.zip(packets) {
                permit.send(packet);
                sent += 1;
            }
            if sent < count { log::trace!("UDP inbound queue full, dropped {} packets", count - sent); }
        }
        Err(mpsc::error::TrySendError::Full(())) => {
            // Another producer may have reserved some slots since the
            // capacity snapshot. Keep submitting until the first miss.
            for (index, packet) in packets.enumerate() {
                if let Err(error) = inbound.try_send(packet) {
                    match error {
                        mpsc::error::TrySendError::Full(_) => log::trace!(
                            "UDP inbound queue full, dropped {} packets", count - index,
                        ),
                        mpsc::error::TrySendError::Closed(_) => log::debug!("UDP inbound queue closed"),
                    }
                    break;
                }
            }
        }
        Err(mpsc::error::TrySendError::Closed(())) => log::debug!("UDP inbound queue closed"),
    }
}

enum PendingInbound {
    Udp(crate::udp::socket::UdpPacket),
    Tcp(Packet),
}

pub struct StackSplitSink {
    udp_inbound: mpsc::Sender<crate::udp::socket::UdpPacket>,
    tcp_inbound: Option<mpsc::Sender<Packet>>,

    packet_container: Option<PendingInbound>,
    icmp_outbound: Option<mpsc::Sender<Packet>>,
    enable_icmp: bool,
    mtu: usize,
    icmp: Option<Box<IcmpResponder>>,
}

impl StackSplitSink {
    pub fn new(
        udp_inbound: mpsc::Sender<crate::udp::socket::UdpPacket>,
        tcp_inbound: Option<mpsc::Sender<Packet>>,
        icmp_outbound: Option<mpsc::Sender<Packet>>,
        enable_icmp: bool,
        mtu: usize,
    ) -> Self {
        Self {
            udp_inbound,
            tcp_inbound,
            packet_container: None,
            icmp_outbound,
            enable_icmp, mtu,
            icmp: None,
        }
    }
}

impl StackSplitSink {
    /// Submit synchronously without creating a per-packet Sink future.
    /// Full queues retain the same drop policy as the Sink adapter.
    pub fn send_packet(&mut self, item: Packet) -> io::Result<()> {
        self.flush_pending()?;
        self.enqueue_packet(item)?;
        self.flush_pending()
    }

    /// Submit a non-UDP packet whose IP header was checked by the caller.
    /// `protocol` must come from this same packet, without intervening mutation.
    pub fn send_checked_packet(&mut self, item: Packet, protocol: IpProtocol) -> io::Result<()> {
        self.flush_pending()?;
        self.enqueue_protocol(item, protocol)?;
        self.flush_pending()
    }

    /// A logical datagram already validated by ingress parsing or GSO decoding.
    /// Admission keeps the existing bounded drop-on-full queue policy.
    pub fn send_udp_payload(&mut self, packet: UdpPacket) -> io::Result<()> {
        self.send_udp_payloads(once(packet))
    }

    /// Reserve ingress slots for the ready prefix of a validated batch.
    /// Each datagram uses one slot and the unadmitted suffix is dropped.
    pub fn send_udp_payloads(
        &mut self, packets: impl ExactSizeIterator<Item = UdpPacket>,
    ) -> io::Result<()> {
        self.flush_pending()?;
        send_udp_payloads(&self.udp_inbound, packets);
        Ok(())
    }
    fn enqueue_packet(&mut self, item: Packet) -> io::Result<()> {
        if item.udp_segmentation().is_some() {
            return Err(io::Error::new(io::ErrorKind::Unsupported,
                "UDP aggregates must be materialized before stack admission"));
        }
        if item.data().is_empty() {
            return Ok(());
        }

        trace_ip_packet("tun inbound packet", item.data());

        // Fast-path: single-pass zero-copy parsing for UDP packets
        if let Some((src_addr, dst_addr, payload_range)) =
            crate::udp::socket::parse_udp_packet(item.data())
        {
            let payload = item.into_payload(payload_range);
            self.packet_container = Some(PendingInbound::Udp(
                crate::udp::socket::UdpPacket {
                    data: Packet::new(payload),
                    local_addr: src_addr,
                    remote_addr: dst_addr,
                },
            ));
            return Ok(());
        }

        // TCP / ICMP parsing
        let packet = match IpPacket::new_checked(item.data()) {
            Ok(packet) => packet,
            Err(error) => {
                log::trace!("dropping malformed TUN IP packet: {error}");
                return Ok(());
            }
        };

        let protocol = packet.protocol();
        self.enqueue_protocol(item, protocol)
    }

    fn enqueue_protocol(&mut self, item: Packet, protocol: IpProtocol) -> io::Result<()> {
        if !self.enable_icmp && matches!(protocol, IpProtocol::Icmp | IpProtocol::Icmpv6) {
            return Ok(());
        }
        if self.tcp_inbound.is_some() && matches!(protocol,
            IpProtocol::Tcp | IpProtocol::Icmp | IpProtocol::Icmpv6) {
            self.packet_container = Some(PendingInbound::Tcp(item));
        } else if matches!(protocol, IpProtocol::Icmp | IpProtocol::Icmpv6) {
            let this = self;
            let mut outbound = Output::Channel(this.icmp_outbound.as_ref().expect("ICMP output without TCP").clone());
            this.icmp.get_or_insert_with(|| Box::new(IcmpResponder::new(&mut outbound, this.mtu))).respond(item, &mut outbound);
        } else {
            debug!("tun IP packet ignored (protocol: {protocol:?})");
        }

        Ok(())
    }

    fn flush_pending(&mut self) -> io::Result<()> {
        let pending = match self.packet_container.take() {
            Some(val) => val,
            None => return Ok(()),
        };

        match pending {
            PendingInbound::Udp(udp_pkt) => {
                match self.udp_inbound.try_send(udp_pkt) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        log::trace!("UDP inbound queue full, dropped packet");
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        log::debug!("UDP inbound queue closed");
                    }
                }
            }
            PendingInbound::Tcp(tcp_pkt) => {
                match self.tcp_inbound.as_ref().expect("TCP enabled").try_send(tcp_pkt) {
                    Ok(()) => {}
                    // TCP retransmission recovers congestion loss. Never block
                    // the shared TUN reader (and UDP) on this queue.
                    Err(mpsc::error::TrySendError::Full(_)) => log::trace!("TCP input queue full"),
                    Err(mpsc::error::TrySendError::Closed(_)) => return Err(
                        io::Error::new(io::ErrorKind::BrokenPipe, "TCP stack stopped")),
                }
            }
        }
        Ok(())
    }
}

impl futures::Sink<Packet> for StackSplitSink {
    type Error = std::io::Error;

    fn poll_ready(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        if self.packet_container.is_none() {
            std::task::Poll::Ready(Ok(()))
        } else {
            std::task::Poll::Pending
        }
    }

    fn start_send(self: Pin<&mut Self>, item: Packet) -> Result<(), Self::Error> {
        self.get_mut().enqueue_packet(item)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(self.get_mut().flush_pending())
    }

    fn poll_close(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }
}

pub struct StackSplitStream {
    inner: futures::stream::Select<ReceiverStream, ReceiverStream>,
}
impl StackSplitStream {
    pub fn new(
        tcp_outbound: Option<mpsc::Receiver<Packet>>,
        udp_outbound: mpsc::Receiver<Packet>,
    ) -> Self {
        Self {
            inner: futures::stream::select(
                ReceiverStream(tcp_outbound),
                ReceiverStream(Some(udp_outbound)),
            ),
        }
    }

    /// Drain currently ready replies into reusable storage without waiting for
    /// a full batch. A partial batch is returned as soon as the stream parks.
    pub async fn recv_many(&mut self, packets: &mut Vec<Bytes>, limit: usize) -> io::Result<usize> {
        let initial = packets.len();
        poll_fn(|cx| {
            while packets.len() - initial < limit {
                match Pin::new(&mut *self).poll_next(cx) {
                    Poll::Ready(Some(Ok(packet))) => packets.push(packet.into_bytes()),
                    Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(error)),
                    Poll::Ready(None) => break,
                    Poll::Pending if packets.len() == initial => return Poll::Pending,
                    Poll::Pending => break,
                }
            }
            Poll::Ready(Ok(packets.len() - initial))
        }).await
    }

}
impl futures::Stream for StackSplitStream {
    type Item = std::io::Result<Packet>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use futures::StreamExt;
        self.inner.poll_next_unpin(cx).map(|opt| {
            opt.map(|packet| {
                if enabled!(Level::TRACE) { trace_ip_packet("tun reply packet", packet.data()); }
                Ok(packet)
            })
        })
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod payload_tests {
    use super::*;

    #[test]
    fn payload_compaction_depends_on_retained_storage_not_just_frame_length() {
        let packet = Packet::new(vec![0x5a; 1500]);
        let pointer = packet.data()[28..].as_ptr();
        let payload = packet.into_payload(28..1500);
        assert_eq!(payload.as_ptr(), pointer, "small allocations should stay shared");
        let packet = Packet::new(vec![0x5a; 1500]).with_backing_capacity(65535);
        let pointer = packet.data()[28..].as_ptr();
        let payload = packet.into_payload(28..1500);
        assert_ne!(payload.as_ptr(), pointer, "small datagrams must release large receive storage");
        assert_eq!(payload.len(), 1472);
    }
}
