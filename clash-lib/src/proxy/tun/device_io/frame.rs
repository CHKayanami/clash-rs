use bytes::Bytes;
use clash_netstack::{Packet, UdpFrame};

/// UDP headers are inline only in the egress queues.
pub(in crate::proxy::tun) enum OutboundFrame {
    Packet(Packet),
    Udp(UdpFrame),
}

impl From<Packet> for OutboundFrame {
    fn from(packet: Packet) -> Self { Self::Packet(packet) }
}

impl From<UdpFrame> for OutboundFrame {
    fn from(packet: UdpFrame) -> Self { Self::Udp(packet) }
}

impl OutboundFrame {
    pub fn len(&self) -> usize {
        match self { Self::Packet(packet) => packet.len(), Self::Udp(packet) => packet.len() }
    }

    #[cfg(test)]
    pub fn into_bytes(self) -> Bytes {
        match self { Self::Packet(packet) => packet.into_bytes(), Self::Udp(packet) => packet.into_bytes() }
    }
}

/// The first slice contains the IP header. A second slice carries a separate
/// UDP payload and must be sent in the same device write.
pub(in crate::proxy::tun) trait Frame {
    fn slices(&self) -> (&[u8], Option<&[u8]>);
    #[cfg(target_os = "linux")]
    fn compact(&mut self) {}
    fn udp_partial(&self) -> bool { false }
    #[cfg(any(target_os = "linux", test))]
    fn tcp_segmentation(&self) -> Option<u16> { None }
    fn udp_segmentation(&self) -> Option<u16> { None }
}

impl Frame for Bytes {
    fn slices(&self) -> (&[u8], Option<&[u8]>) { (self, None) }
}

impl Frame for Packet {
    fn slices(&self) -> (&[u8], Option<&[u8]>) { (self.data(), None) }
    #[cfg(any(target_os = "linux", test))]
    fn tcp_segmentation(&self) -> Option<u16> { self.tcp_segmentation() }
    fn udp_segmentation(&self) -> Option<u16> { self.udp_segmentation() }
}

impl Frame for UdpFrame {
    fn slices(&self) -> (&[u8], Option<&[u8]>) {
        let (header, payload) = self.parts();
        (header, Some(payload))
    }
    #[cfg(target_os = "linux")]
    fn compact(&mut self) { self.compact_payload(); }
    fn udp_partial(&self) -> bool { self.udp_checksum_partial() }
    fn udp_segmentation(&self) -> Option<u16> { self.udp_segmentation() }
}

impl Frame for OutboundFrame {
    fn slices(&self) -> (&[u8], Option<&[u8]>) {
        match self { Self::Packet(packet) => packet.slices(), Self::Udp(packet) => packet.slices() }
    }
    #[cfg(target_os = "linux")]
    fn compact(&mut self) {
        if let Self::Udp(packet) = self { packet.compact_payload(); }
    }
    fn udp_partial(&self) -> bool {
        matches!(self, Self::Udp(packet) if packet.udp_checksum_partial())
    }
    #[cfg(any(target_os = "linux", test))]
    fn tcp_segmentation(&self) -> Option<u16> {
        match self { Self::Packet(packet) => packet.tcp_segmentation(), Self::Udp(_) => None }
    }
    fn udp_segmentation(&self) -> Option<u16> {
        match self { Self::Packet(packet) => packet.udp_segmentation(), Self::Udp(packet) => packet.udp_segmentation() }
    }
}
