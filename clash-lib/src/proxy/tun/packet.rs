use std::sync::Arc;

use tokio::time::Instant;
use clash_netstack::{Packet, UdpPacket, parse_udp_packet};
#[cfg(test)]
use bytes::BytesMut;
#[cfg(test)]
use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet};

use crate::app::dispatcher::udp::association::direct::{DirectPath, Upload, UploadCache};

pub(super) struct UdpIngress {
    direct: Arc<DirectPath>,
    uploads: UploadCache,
}

pub(super) enum Dispatch {
    Udp(UdpPacket),
    Direct(Upload),
    Split(Packet),
    Drop,
}

impl UdpIngress {
    pub(super) fn new(direct: Arc<DirectPath>) -> Self {
        Self { direct, uploads: UploadCache::default() }
    }

    pub(super) fn prepare_udp(&mut self, packet: Packet, now: Instant) -> Dispatch {
        let Some(udp) = parse_udp_packet(packet.data()) else { return Dispatch::Drop; };
        match self.direct.upload_parsed(packet, udp.clone(), &mut self.uploads, now) {
            Ok(Some(upload)) => Dispatch::Direct(upload),
            Ok(None) => Dispatch::Drop,
            Err(packet) if packet.udp_segmentation().is_some() => Dispatch::Split(packet),
            Err(packet) => Dispatch::Udp(UdpPacket {
                data: Packet::new(packet.into_payload(udp.2)),
                local_addr: udp.0,
                remote_addr: udp.1,
            }),
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::net::IpAddr;
    use bytes::Bytes;
    use smoltcp::wire::{IpAddress, TcpPacket, TcpSeqNumber};

    #[tokio::test]
    async fn udp_route_miss_keeps_checked_payload_and_addresses() {
        let (direct, _engine) = DirectPath::integrated(None);
        let mut dispatcher = UdpIngress::new(direct);
        for (source, destination) in [
            ("192.0.2.1:1234", "198.51.100.1:53"),
            ("[2001:db8::1]:1234", "[2001:db8::2]:53"),
        ] {
            let source = source.parse().unwrap();
            let destination = destination.parse().unwrap();
            let frame = UdpPacket::from((Bytes::from_static(b"query"), source, destination)).encode().unwrap();
            let Dispatch::Udp(packet) = dispatcher.prepare_udp(frame, Instant::now()) else {
                panic!("unregistered UDP must enter the ordinary route");
            };
            assert_eq!(packet.local_addr, source);
            assert_eq!(packet.remote_addr, destination);
            assert_eq!(packet.data.data(), b"query");
        }
    }

    pub(in crate::proxy::tun) fn tcp_syn(ipv6: bool) -> BytesMut {
        let (source, destination, offset): (IpAddr, IpAddr, usize) = if ipv6 {
            ("2001:db8::2".parse().unwrap(), "2001:db8::3".parse().unwrap(), 40)
        } else {
            ("192.0.2.2".parse().unwrap(), "198.51.100.2".parse().unwrap(), 20)
        };
        let mut bytes = BytesMut::zeroed(offset + 20);
        match (source, destination) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
                ip.set_version(4);
                ip.set_header_len(20);
                ip.set_total_len(40);
                ip.set_next_header(IpProtocol::Tcp);
                ip.set_hop_limit(64);
                ip.set_src_addr(source);
                ip.set_dst_addr(destination);
                ip.fill_checksum();
            }
            (IpAddr::V6(source), IpAddr::V6(destination)) => {
                let mut ip = Ipv6Packet::new_unchecked(&mut bytes[..]);
                ip.set_version(6);
                ip.set_payload_len(20);
                ip.set_next_header(IpProtocol::Tcp);
                ip.set_hop_limit(64);
                ip.set_src_addr(source);
                ip.set_dst_addr(destination);
            }
            _ => unreachable!(),
        }
        let mut tcp = TcpPacket::new_unchecked(&mut bytes[offset..]);
        tcp.set_src_port(23456);
        tcp.set_dst_port(443);
        tcp.set_header_len(20);
        tcp.set_seq_number(TcpSeqNumber(1));
        tcp.set_syn(true);
        tcp.set_window_len(65535);
        tcp.fill_checksum(&IpAddress::from(source), &IpAddress::from(destination));
        bytes
    }
}
