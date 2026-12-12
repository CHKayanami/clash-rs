//! Decode virtio metadata while the receive slab is still writable.
use std::io;
use super::super::native::Metadata;
use clash_netstack::PacketHeaders;
use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet, UdpPacket, checksum};
use super::{DATA_VALID, HEADER_LEN, NEEDS_CSUM, invalid, validate_tcp};

pub(in crate::proxy::tun::device_io) fn prepare(frame: &mut [u8]) -> io::Result<Metadata> {
    if frame.len() <= HEADER_LEN { return Err(invalid("truncated virtio frame")); }
    let (header, data) = frame.split_at_mut(HEADER_LEN);
    if header[0] & !(NEEDS_CSUM | DATA_VALID) != 0 {
        return Err(invalid("unsupported virtio header"));
    }
    let kind = header[1];
    match kind {
        0 if header[0] == 0 => Ok(Metadata::Plain),
        0 if PacketHeaders::peek_protocol(data) == Some(IpProtocol::Tcp) => {
            validate_tcp(header, data, kind)?;
            Ok(Metadata::VerifiedTcp)
        },
        0 => {
            complete_checksum(header, data)?;
            Ok(Metadata::Plain)
        },
        1 | 4 | 0x81 | 0x84 => {
            validate_tcp(header, data, kind & 0x7f)?;
            Ok(if header[0] != 0 { Metadata::VerifiedTcp } else { Metadata::Plain })
        },
        5 => Ok(Metadata::UdpSegments(udp_segment_size(header, data)?)),
        _ => Err(invalid("unsupported GSO type")),
    }
}

fn complete_checksum(header: &[u8], data: &mut [u8]) -> io::Result<()> {
    if header[0] & NEEDS_CSUM == 0 { return Ok(()); }
    let start = u16::from_ne_bytes([header[6], header[7]]) as usize;
    let offset = u16::from_ne_bytes([header[8], header[9]]) as usize;
    let at = start + offset;
    if start >= data.len() || at + 2 > data.len() { return Err(invalid("invalid checksum offset")); }
    // The kernel-provided pseudo-header seed is included exactly once.
    let mut sum = !checksum::data(&data[start..]);
    if sum == 0 && offset == 6 { sum = u16::MAX; }
    data[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    Ok(())
}

fn udp_segment_size(header: &[u8], data: &[u8]) -> io::Result<u16> {
    let start = match data.first().map(|byte| byte >> 4) {
        Some(4) => Ipv4Packet::new_checked(data).ok().filter(|ip|
            ip.next_header() == IpProtocol::Udp && !ip.more_frags() && ip.frag_offset() == 0
                && usize::from(ip.total_len()) == data.len())
            .map(|ip| usize::from(ip.header_len())),
        Some(6) => Ipv6Packet::new_checked(data).ok().filter(|ip|
            ip.next_header() == IpProtocol::Udp && 40 + usize::from(ip.payload_len()) == data.len())
            .map(|_| 40),
        _ => None,
    }.ok_or_else(|| invalid("UDP GSO metadata does not match IP header"))?;
    let transport = &data[start..];
    let udp = UdpPacket::new_checked(transport).map_err(|_| invalid("invalid UDP GSO header"))?;
    if usize::from(udp.len()) != transport.len() { return Err(invalid("invalid UDP GSO length")); }

    // DATA_VALID aggregates may leave checksum offsets zero.
    if header[0] & NEEDS_CSUM != 0 && (usize::from(u16::from_ne_bytes([header[6], header[7]])) != start
        || u16::from_ne_bytes([header[8], header[9]]) != 6) {
        return Err(invalid("invalid UDP checksum metadata"));
    }
    let size = u16::from_ne_bytes([header[4], header[5]]);
    let length = transport.len() - 8;
    if size == 0 || length == 0 || length.div_ceil(usize::from(size)) > 128 {
        return Err(invalid("invalid UDP GSO metadata"));
    }
    Ok(size)
}
