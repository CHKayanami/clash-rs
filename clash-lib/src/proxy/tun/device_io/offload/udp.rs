//! Merge equal-sized, adjacent UDP datagrams using payload iovecs. Headers are
//! copied once; datagram payloads remain in their owning queue batch.
use std::io;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, UdpPacket, checksum};
use super::HEADER_LEN;
struct View { ip: usize, payload: usize }

fn view(data: &[u8]) -> Option<View> {
    let ip = match data.first()? >> 4 {
        4 => {
            let packet = Ipv4Packet::new_checked(data).ok()?;
            if packet.header_len() != 20 || packet.next_header() != IpProtocol::Udp
                || packet.more_frags() || packet.frag_offset() != 0 || packet.ident() != 0
                || usize::from(packet.total_len()) != data.len() { return None; }
            20
        }
        6 => {
            let packet = Ipv6Packet::new_checked(data).ok()?;
            if packet.next_header() != IpProtocol::Udp || 40 + usize::from(packet.payload_len()) != data.len() { return None; }
            40
        }
        _ => return None,
    };
    let udp = UdpPacket::new_checked(&data[ip..]).ok()?;
    if usize::from(udp.len()) != data.len() - ip || udp.payload().is_empty() { return None; }
    Some(View { ip, payload: udp.payload().len() })
}

pub(in crate::proxy::tun::device_io) fn transmit_header(data: &[u8], size: u16, mtu: usize) -> io::Result<[u8; HEADER_LEN]> {
    let packet = view(data).ok_or_else(|| super::invalid("invalid UDP offload frame"))?;
    if size == 0 || packet.payload <= usize::from(size) || packet.ip + 8 + usize::from(size) > mtu {
        return Err(super::invalid("invalid UDP offload segment size"));
    }
    Ok(virtio_header(packet.ip, Some(size), true))
}

pub(in crate::proxy::tun::device_io) fn virtio_header(ip_len: usize, size: Option<u16>, partial: bool) -> [u8; HEADER_LEN] {
    let mut header = [0; HEADER_LEN];
    if partial {
        header[0] = 1;
        header[6..8].copy_from_slice(&(ip_len as u16).to_ne_bytes());
        header[8..10].copy_from_slice(&6u16.to_ne_bytes());
    }
    if let Some(size) = size {
        header[1] = 5;
        header[2..4].copy_from_slice(&((ip_len + 8) as u16).to_ne_bytes());
        header[4..6].copy_from_slice(&size.to_ne_bytes());
    }
    header
}

/// The split frame encoder has already validated the datagram and filled
/// its checksum. Only an aggregate needs new lengths and a new checksum seed.
pub(super) fn resize_header(header: &mut [u8], payload: usize) {
    let ip_length = header.len() - 8;
    let length = payload + 8;
    let (source, destination) = if ip_length == 20 {
        let mut ip = Ipv4Packet::new_unchecked(&mut header[..20]);
        ip.set_total_len((20 + length) as u16); ip.fill_checksum();
        (IpAddress::from(ip.src_addr()), IpAddress::from(ip.dst_addr()))
    } else {
        let mut ip = Ipv6Packet::new_unchecked(&mut header[..40]); ip.set_payload_len(length as u16);
        (IpAddress::from(ip.src_addr()), IpAddress::from(ip.dst_addr()))
    };
    let mut udp = UdpPacket::new_unchecked(&mut header[ip_length..]); udp.set_len(length as u16);
    udp.set_checksum(checksum::pseudo_header(&source, &destination, IpProtocol::Udp, length as u32));
}
