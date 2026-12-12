mod headers;
mod packet;

pub use headers::PacketHeaders;
pub use packet::Packet;

use std::{io, task::{Context, Poll}};
use tokio::sync::mpsc;
use tracing::{Level, enabled};
use crate::{UdpFrame, UdpSocket, link::debug::trace_ip_packet, udp::socket::UdpPacket};

/// The device side of a UDP socket. TCP and ICMP are handled separately.
pub struct UdpDevice {
    inbound: mpsc::Sender<UdpPacket>,
    outbound: mpsc::Receiver<UdpFrame>,
}

impl UdpDevice {
    pub fn new(mtu: usize) -> io::Result<(Self, UdpSocket)> {
        if !(1280..=65535).contains(&mtu) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid dual-stack MTU"));
        }
        // Full queues drop datagrams instead of stalling the device owner.
        let (inbound, socket_rx) = mpsc::channel(4096);
        let (socket_tx, outbound) = mpsc::channel(4096);
        Ok((Self { inbound, outbound }, UdpSocket::new(socket_rx, socket_tx)))
    }

    pub fn send_payloads(&self, packets: impl ExactSizeIterator<Item = UdpPacket>) {
        send_udp_payloads(&self.inbound, packets);
    }

    pub fn has_output(&self) -> bool { !self.outbound.is_empty() }

    pub fn poll_output(&mut self, cx: &mut Context<'_>) -> Poll<Option<UdpFrame>> {
        let result = self.outbound.poll_recv(cx);
        if enabled!(Level::TRACE) && let Poll::Ready(Some(packet)) = &result {
            trace_ip_packet("tun reply packet", &packet.to_bytes());
        }
        result
    }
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

#[cfg(test)]
mod tests;

#[cfg(test)]
mod payload_tests {
    use super::*;

    #[test]
    fn pooled_udp_slices_survive_page_replacement() {
        let mut storage = bytes::BytesMut::new();
        let mut extract = |value| Packet::new(vec![value; 1500]).with_backing_capacity(65536)
            .into_pooled_payload(28..1500, &mut storage);
        let first = extract(1);
        let second = extract(2);
        assert_eq!(first.as_ptr().wrapping_add(first.len()), second.as_ptr());
        let third = extract(3);
        for (index, data) in [first, second, third].iter().enumerate() {
            assert_eq!(&data[..], &[(index + 1) as u8; 1472]);
        }
    }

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
