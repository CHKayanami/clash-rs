//! DIRECT UDP replies stay in the TUN owner and preserve GRO metadata until
//! encoding. At most one group's bounded fallback segments are materialized.
use std::{collections::VecDeque, io};
use clash_netstack::{UdpFrame, UdpPacket as StackPacket};
use tracing::warn;
use crate::{app::dispatcher::udp::association::direct::DirectReply,
    proxy::datagram::UdpPacket, session::SocksAddr};

pub(in crate::proxy::tun) fn encode(reply: DirectReply, mtu: Option<usize>, packets: &mut VecDeque<UdpFrame>) {
    let DirectReply { group, compact } = reply;
    let header = if group.packet.src_addr.ip().is_some_and(|ip| ip.is_ipv6()) { 48 } else { 28 };
    let segmentation = group.size.filter(|size| mtu.is_some_and(|mtu|
        header + usize::from(size.get()) <= mtu) && header + group.packet.data.len() <= 65535);
    if let Some(size) = segmentation {
        append(packets, group.packet, Some(size.get()), mtu.is_some(), compact);
    } else {
        for packet in group.into_packets() { append(packets, packet, None, mtu.is_some(), compact); }
    }
}
fn append(packets: &mut VecDeque<UdpFrame>, packet: UdpPacket, size: Option<u16>, offload: bool, compact: bool) {
    let encoded = match (&packet.src_addr, &packet.dst_addr) {
        (SocksAddr::Ip(source), SocksAddr::Ip(destination)) => {
            let packet = StackPacket::from((packet.data, *source, *destination));
            packet.into_parts(size, offload)
        },
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "TUN UDP reply requires IP addresses")),
    };
    match encoded {
        Ok(packet) => packets.push_back(if compact { packet.with_compact_payload() } else { packet }),
        Err(error) => warn!("dropping invalid DIRECT UDP reply: {error}"),
    }
}
#[cfg(test)]
#[path = "direct_tests.rs"]
mod tests;
