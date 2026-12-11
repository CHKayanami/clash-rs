use crate::{Packet, PacketHeaders};
use smoltcp::wire::{IpAddress, IpProtocol, checksum};
use bytes::{Bytes, BytesMut};
use std::{io, net::SocketAddr, task::{Context, Poll}};
use tokio::sync::mpsc;

/// Single-pass, zero-allocation fast parser for IPv4 and IPv6 UDP packets.
///
/// Returns `(src_addr, dst_addr, payload_range_in_bytes)`.
pub fn parse_udp_packet(
    data: &[u8],
) -> Option<(SocketAddr, SocketAddr, std::ops::Range<usize>)> {
    PacketHeaders::new(data)?.udp()
}

pub struct UdpPacket {
    pub data: Packet,
    /// src of the packet
    pub local_addr: SocketAddr,
    /// dst of the packet
    pub remote_addr: SocketAddr,
}

impl std::fmt::Debug for UdpPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpPacket")
            .field("local_addr", &self.local_addr)
            .field("remote_addr", &self.remote_addr)
            .field("data_len", &self.data().len())
            .finish()
    }
}

impl<T> From<(T, SocketAddr, SocketAddr)> for UdpPacket
where
    T: Into<Packet>,
{
    fn from((data, local_addr, remote_addr): (T, SocketAddr, SocketAddr)) -> Self {
        UdpPacket {
            data: data.into(),
            local_addr,
            remote_addr,
        }
    }
}

impl UdpPacket {
    /// Encode one complete IP/UDP datagram for a direct device reply.
    pub fn encode(&self) -> io::Result<Packet> { encode_packet(self, None) }

    /// Native device output keeps header and payload separate. A partial
    /// checksum is valid only when the device receives matching virtio metadata.
    pub fn into_parts(self, segmentation: Option<u16>, partial: bool) -> io::Result<UdpFrame> {
        let (header, header_len) = encode_header(&self, segmentation, partial)?;
        Ok(UdpFrame { header, header_len, payload: self.data.into_bytes(),
            segmentation, partial: partial || segmentation.is_some(), payload_compact: false })
    }
    /// Encode a kernel-segmented UDP payload without scanning every segment.
    pub fn encode_segments(&self, size: u16) -> io::Result<Packet> { encode_packet(self, Some(size)) }

    pub fn data(&self) -> &[u8] {
        self.data.data()
    }
}

/// An outbound IP/UDP frame with its header inline and its payload separately
/// owned. The receive and TCP packet queues use the smaller contiguous Packet.
#[derive(Debug)]
pub struct UdpFrame {
    header: [u8; 48],
    payload: Bytes,
    header_len: u8,
    segmentation: Option<u16>,
    partial: bool,
    payload_compact: bool,
}

impl UdpFrame {
    pub fn parts(&self) -> (&[u8], &[u8]) {
        (&self.header[..usize::from(self.header_len)], self.payload.as_ref())
    }

    pub fn len(&self) -> usize { usize::from(self.header_len) + self.payload.len() }
    pub fn is_empty(&self) -> bool { false }
    pub fn udp_segmentation(&self) -> Option<u16> { self.segmentation }
    pub fn udp_checksum_partial(&self) -> bool { self.partial }

    /// The payload already occupies bounded storage suitable for a pending write.
    pub fn with_compact_payload(mut self) -> Self {
        self.payload_compact = true;
        self
    }

    /// Release a shared receive slab before parking with an unsent frame.
    pub fn compact_payload(&mut self) {
        if !self.payload_compact && !self.payload.is_unique() {
            self.payload = Bytes::copy_from_slice(&self.payload);
        }
        self.payload_compact = true;
    }

    /// Materialize this frame for a consumer that requires contiguous bytes.
    /// Callers that use offload must preserve the device metadata separately.
    pub fn into_bytes(self) -> Bytes { self.to_bytes() }

    pub(crate) fn to_bytes(&self) -> Bytes {
        let (header, payload) = self.parts();
        let mut bytes = BytesMut::with_capacity(self.len());
        bytes.extend_from_slice(header);
        bytes.extend_from_slice(payload);
        bytes.freeze()
    }
}

pub struct UdpSocket {
    inbound: mpsc::Receiver<UdpPacket>,
    outbound: mpsc::Sender<UdpFrame>,
    partial_checksum: bool,
}

impl UdpSocket {
    pub fn new(
        inbound: mpsc::Receiver<UdpPacket>,
        outbound: mpsc::Sender<UdpFrame>,
    ) -> Self {
        Self { inbound, outbound, partial_checksum: false }
    }

    /// Enable only when the final device writer preserves partial-checksum
    /// metadata. This changes final TUN encoding, never proxy wire framing.
    pub fn enable_output_offload(&mut self) {
        self.partial_checksum = true;
    }
    pub fn split(self) -> (SplitRead, SplitWrite) {
        let read = SplitRead { recv: self.inbound };
        let write = SplitWrite {
            send: self.outbound, partial_checksum: self.partial_checksum,
        };
        (read, write)
    }
}

pub struct SplitRead {
    recv: mpsc::Receiver<UdpPacket>,
}

impl SplitRead {
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<UdpPacket>> {
        self.recv.poll_recv(cx)
    }

    pub fn poll_recv_many(&mut self, cx: &mut Context<'_>,
        buffer: &mut Vec<UdpPacket>, limit: usize) -> Poll<usize> {
        self.recv.poll_recv_many(cx, buffer, limit)
    }

    /// Receive a single UDP packet.
    pub async fn recv(&mut self) -> Option<UdpPacket> {
        self.recv.recv().await
    }

    /// Receive multiple UDP packets in a batch to minimize async scheduling overhead.
    pub async fn recv_many(
        &mut self,
        buffer: &mut Vec<UdpPacket>,
        limit: usize,
    ) -> usize {
        self.recv.recv_many(buffer, limit).await
    }
}

/// Successful submissions and deliberate congestion drops form one prefix.
/// An error, if present, refers to the packet immediately after that prefix.
pub struct UdpSendResult {
    pub sent: usize,
    pub dropped: usize,
    pub error: Option<io::Error>,
}

#[derive(Clone)]
pub struct SplitWrite {
    send: mpsc::Sender<UdpFrame>,
    partial_checksum: bool,
}

impl SplitWrite {
    pub async fn closed(&self) {
        self.send.closed().await;
    }

    /// Submit without waiting; a saturated queue deliberately drops the packet.
    /// The async signature is retained for compatibility and does not yield.
    /// A closed outbound channel returns `io::ErrorKind::BrokenPipe`.
    pub async fn send(&mut self, packet: UdpPacket) -> io::Result<()> {
        let packet = packet.into_parts(None, self.partial_checksum)?;
        match self.send.try_send(packet) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "packet outbound channel closed"))
            }
        }
    }

    /// Submit a contiguous prefix, stopping at the first invalid packet.
    /// Queue saturation drops the unsubmitted suffix without blocking reads.
    /// `sent + dropped` packets are consumed; an error belongs to the next one.
    pub fn send_batch(&self, packets: &[UdpPacket]) -> UdpSendResult {
        self.send_encoded_batch(packets.len(), |index| {
            let packet = &packets[index];
            UdpPacket::from((packet.data.clone(), packet.local_addr, packet.remote_addr))
                .into_parts(None, self.partial_checksum)
        })
    }

    /// Map and encode each datagram after reserving its output slot.
    /// The mapper may take ownership of payloads for vectored device output.
    pub fn send_batch_mapped<T>(
        &self, packets: &mut [T], mut map: impl FnMut(&mut T) -> io::Result<UdpPacket>,
    ) -> UdpSendResult {
        self.send_encoded_batch(packets.len(), |index| {
            map(&mut packets[index])?.into_parts(None, self.partial_checksum)
        })
    }

    fn send_encoded_batch(
        &self, count: usize, mut encode: impl FnMut(usize) -> io::Result<UdpFrame>,
    ) -> UdpSendResult {
        let mut result = UdpSendResult { sent: 0, dropped: 0, error: None };
        if self.send.is_closed() {
            result.error = Some(io::Error::new(io::ErrorKind::BrokenPipe, "packet outbound channel closed"));
            return result;
        }
        if count == 0 { return result; }
        let mut permits = self.send.try_reserve_many(count).ok();
        for index in 0..count {
            let permit = match permits.as_mut().and_then(Iterator::next) {
                Some(permit) => permit,
                None => match self.send.try_reserve() {
                    Ok(permit) => permit,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        result.dropped = count - index;
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        result.error = Some(io::Error::new(io::ErrorKind::BrokenPipe, "packet outbound channel closed"));
                        break;
                    }
                },
            };
            match encode(index) {
                Ok(packet) => { permit.send(packet); result.sent += 1; }
                Err(error) => { result.error = Some(error); break; }
            }
        }
        result
    }

}

pub fn encode_udp_header(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    total_payload_len: usize,
    partial_checksum: bool,
) -> io::Result<([u8; 48], usize)> {
    let source = IpAddress::from(src.ip());
    let target = IpAddress::from(dst.ip());
    let ip_len = match (source, target) {
        (IpAddress::Ipv4(_), IpAddress::Ipv4(_)) => 20,
        (IpAddress::Ipv6(_), IpAddress::Ipv6(_)) => 40,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "UDP socket only supports homogeneous IPv4 and IPv6")),
    };
    let header_len = ip_len + 8;
    if total_payload_len > usize::from(u16::MAX) - header_len {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "packet exceeds max IP packet length"));
    }
    let udp_len = (8 + total_payload_len) as u16;
    let mut header = [0u8; 48];
    let (ip, udp) = header[..header_len].split_at_mut(ip_len);
    match (source, target) {
        (IpAddress::Ipv4(source), IpAddress::Ipv4(target)) => {
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(20 + udp_len).to_be_bytes());
            ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            ip[8] = 64;
            ip[9] = 17;
            ip[12..16].copy_from_slice(&source.octets());
            ip[16..20].copy_from_slice(&target.octets());
            let value = !checksum::data(ip);
            ip[10..12].copy_from_slice(&value.to_be_bytes());
        }
        (IpAddress::Ipv6(source), IpAddress::Ipv6(target)) => {
            ip[0] = 0x60;
            ip[4..6].copy_from_slice(&udp_len.to_be_bytes());
            ip[6] = 17;
            ip[7] = 64;
            ip[8..24].copy_from_slice(&source.octets());
            ip[24..40].copy_from_slice(&target.octets());
        }
        _ => unreachable!("address families validated above"),
    }
    udp[..2].copy_from_slice(&src.port().to_be_bytes());
    udp[2..4].copy_from_slice(&dst.port().to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    let seed = checksum::pseudo_header(&source, &target, IpProtocol::Udp, u32::from(udp_len));
    let value = if partial_checksum { seed } else {
        let value = !checksum::combine(&[seed, checksum::data(udp), checksum::data(payload)]);
        if value == 0 { u16::MAX } else { value }
    };
    udp[6..8].copy_from_slice(&value.to_be_bytes());
    Ok((header, header_len))
}

fn encode_header(packet: &UdpPacket, segmentation: Option<u16>, partial: bool) -> io::Result<([u8; 48], u8)> {
    let payload = packet.data.data();
    if let Some(size) = segmentation && (size == 0 || payload.len() <= usize::from(size)
        || payload.len().div_ceil(usize::from(size)) > 128) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid UDP segmentation size"));
    }
    let (header, header_len) = encode_udp_header(
        packet.local_addr,
        packet.remote_addr,
        payload,
        payload.len(),
        partial || segmentation.is_some(),
    )?;
    Ok((header, header_len as u8))
}

fn encode_packet(packet: &UdpPacket, segmentation: Option<u16>) -> io::Result<Packet> {
    let (header, length) = encode_header(packet, segmentation, false)?;
    let length = usize::from(length);
    let mut bytes = BytesMut::with_capacity(length + packet.data.data().len());
    bytes.extend_from_slice(&header[..length]);
    bytes.extend_from_slice(packet.data.data());
    let packet = Packet::new(bytes.freeze());
    Ok(match segmentation { Some(size) => packet.with_udp_segmentation(size), None => packet })
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use std::mem::take;
    use smoltcp::wire::{IpAddress, UdpPacket as WireUdpPacket};

    #[test]
    fn split_output_keeps_receive_packets_compact_and_releases_shared_backing() {
        use std::mem::size_of;

        assert!(size_of::<Packet>() < size_of::<UdpFrame>());
        let backing = Bytes::from(vec![0x5a; 128 * 1024]);
        let payload = backing.slice(20..120);
        let pointer = payload.as_ptr();
        let source = "192.0.2.1:1".parse().unwrap();
        let target = "192.0.2.2:2".parse().unwrap();
        let mut frame = UdpPacket::from((payload, source, target)).into_parts(None, false).unwrap();
        assert_eq!(frame.parts().1.as_ptr(), pointer);
        frame.compact_payload();
        assert_ne!(frame.parts().1.as_ptr(), pointer);
        assert_eq!(frame.parts().1, &[0x5a; 100]);
    }

    #[test]
    fn complete_udp_checksum_maps_zero_to_all_ones() {
        for (source, target) in [("192.0.2.1:1", "192.0.2.2:2"), ("[::1]:1", "[::2]:2")] {
            let source: SocketAddr = source.parse().unwrap();
            let target: SocketAddr = target.parse().unwrap();
            let seed = checksum::pseudo_header(
                &source.ip().into(), &target.ip().into(), IpProtocol::Udp, 10);
            let word = !checksum::combine(&[seed, source.port(), target.port(), 10]);
            let frame = UdpPacket::from((Vec::from(word.to_be_bytes()), source, target))
                .into_parts(None, false).unwrap();
            let (header, _) = frame.parts();
            assert_eq!(&header[header.len() - 2..], &[0xff, 0xff]);
        }
    }

    #[tokio::test]
    async fn vectored_udp_reuses_payload_with_complete_ipv4_and_ipv6_checksums() {
        for (source, target, header_len) in [
            ("127.0.0.1:1234", "127.0.0.2:5678", 20),
            ("[::1]:1234", "[::2]:5678", 40),
        ] {
            let source: SocketAddr = source.parse().unwrap();
            let target: SocketAddr = target.parse().unwrap();
            let (_inbound, input) = mpsc::channel(1);
            let (output, mut receive) = mpsc::channel(2);
            let socket = UdpSocket::new(input, output);
            let (_, writer) = socket.split();
            let mut payloads = [Bytes::from_static(b"odd"), Bytes::new()];
            let pointer = payloads[0].as_ptr();
            let result = writer.send_batch_mapped(&mut payloads, |payload| {
                Ok((take(payload), source, target).into())
            });
            assert_eq!((result.sent, result.dropped), (2, 0));
            assert!(result.error.is_none());
            let check = |packet: UdpFrame, expected: &[u8]| {
                let (header, payload) = packet.parts();
                assert_eq!(header.len(), header_len + 8);
                assert_eq!(payload, expected);
                if !expected.is_empty() { assert_eq!(payload.as_ptr(), pointer); }
                assert!(!packet.udp_checksum_partial());
                assert_eq!(packet.udp_segmentation(), None);
                if header_len == 20 { assert_eq!(!checksum::data(&header[..20]), 0); }
                let bytes = packet.into_bytes();
                let wire = WireUdpPacket::new_checked(&bytes[header_len..]).unwrap();
                assert!(wire.verify_checksum(&IpAddress::from(source.ip()), &IpAddress::from(target.ip())));
            };
            for expected in [b"odd".as_slice(), b"".as_slice()] {
                check(receive.try_recv().unwrap(), expected);
            }
            let result = writer.send_batch(&[UdpPacket::from((Bytes::from_static(b"odd"), source, target))]);
            assert_eq!((result.sent, result.dropped), (1, 0));
            assert!(result.error.is_none());
            check(receive.try_recv().unwrap(), b"odd");
        }
    }

    #[tokio::test]
    async fn batches_preserve_empty_packets_addresses_and_checksums() {
        for (source, target, header_len) in [
            ("127.0.0.1:1234", "127.0.0.2:5678", 20),
            ("[::1]:1234", "[::2]:5678", 40),
        ] {
            let source: SocketAddr = source.parse().unwrap();
            let target: SocketAddr = target.parse().unwrap();
            let (send, mut receive) = mpsc::channel(4);
            let writer = SplitWrite { send, partial_checksum: false };
            let packets = [
                UdpPacket::from((Bytes::new(), source, target)),
                UdpPacket::from((Bytes::from_static(b"odd"), source, target)),
            ];
            let result = writer.send_batch(&packets);
            assert_eq!((result.sent, result.dropped), (2, packets.len() - 2));
            assert!(result.error.is_none());
            for expected in &packets {
                let packet = receive.recv().await.unwrap();
                let raw = packet.into_bytes();
                let (src, dst, payload) = parse_udp_packet(&raw).unwrap();
                assert_eq!((src, dst), (source, target));
                assert_eq!(&raw[payload], expected.data());
                let udp = WireUdpPacket::new_checked(&raw[header_len..]).unwrap();
                assert!(udp.verify_checksum(&IpAddress::from(source.ip()), &IpAddress::from(target.ip())));
                if header_len == 20 { assert_eq!(!checksum::data(&raw[..20]), 0); }
            }
        }
    }

    #[tokio::test]
    async fn batches_keep_packet_capacity_and_do_not_block_on_full_queue() {
        let (send, mut receive) = mpsc::channel(2);
        let writer = SplitWrite { send, partial_checksum: false };
        let packets: Vec<_> = (0..4).map(|i| UdpPacket::from((
            Bytes::from(vec![i]), "127.0.0.1:1".parse().unwrap(), "127.0.0.2:2".parse().unwrap(),
        ))).collect();
        let result = writer.send_batch(&packets);
        assert_eq!((result.sent, result.dropped), (2, 2));
        assert!(result.error.is_none());
        let result = writer.send_batch(&packets);
        assert_eq!((result.sent, result.dropped), (0, 4));
        assert!(result.error.is_none());
        for expected in &packets[..2] {
            let packet = receive.recv().await.unwrap();
            let packet = packet.into_bytes();
            let (_, _, payload) = parse_udp_packet(&packet).unwrap();
            assert_eq!(&packet[payload], expected.data());
        }
        drop(receive);
        assert_eq!(writer.send_batch(&packets).error.unwrap().kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn competing_reservations_keep_available_batch_prefix() {
        let (send, mut receive) = mpsc::channel(4);
        let competing = send.clone();
        let _held = competing.try_reserve_many(2).unwrap();
        let writer = SplitWrite { send, partial_checksum: false };
        let packets: Vec<_> = (0..4).map(|i| UdpPacket::from((
            Bytes::from(vec![i]), "127.0.0.1:1".parse().unwrap(), "127.0.0.2:2".parse().unwrap(),
        ))).collect();
        let result = writer.send_batch(&packets);
        assert_eq!((result.sent, result.dropped), (2, 2));
        assert!(result.error.is_none());
        for expected in &packets[..2] {
            let packet = receive.try_recv().unwrap();
            let packet = packet.into_bytes();
            let (_, _, payload) = parse_udp_packet(&packet).unwrap();
            assert_eq!(&packet[payload], expected.data());
        }
        assert!(receive.try_recv().is_err());
    }

    #[tokio::test]
    async fn invalid_packet_does_not_discard_valid_batch_suffix() {
        let (send, mut receive) = mpsc::channel(2);
        let writer = SplitWrite { send, partial_checksum: false };
        let valid = || UdpPacket::from((Bytes::from_static(b"ok"),
            "127.0.0.1:1".parse().unwrap(), "127.0.0.2:2".parse().unwrap()));
        let invalid = UdpPacket::from((Bytes::new(),
            "127.0.0.1:1".parse().unwrap(), "[::1]:2".parse().unwrap()));
        let packets = [valid(), invalid, valid()];
        let result = writer.send_batch(&packets);
        assert_eq!((result.sent, result.dropped), (1, 0));
        assert_eq!(result.error.unwrap().kind(), io::ErrorKind::InvalidInput);
        assert!(receive.try_recv().is_ok());
        assert!(receive.try_recv().is_err());
        // Consume the successful prefix and invalid packet before retrying.
        let result = writer.send_batch(&packets[2..]);
        assert_eq!((result.sent, result.dropped), (1, 0));
        assert!(result.error.is_none());
        assert!(receive.try_recv().is_ok());
        assert!(receive.try_recv().is_err());
    }

    fn wire(ipv6: bool) -> Vec<u8> {
        let (source, target) = if ipv6 { ("[::1]:1", "[::2]:2") }
            else { ("127.0.0.1:1", "127.0.0.2:2") };
        encode_packet(&UdpPacket::from((Bytes::from_static(b"payload"),
            source.parse().unwrap(), target.parse().unwrap())), None).unwrap().data().to_vec()
    }

    #[test]
    fn rejects_fragments_and_truncated_datagrams_without_clamping() {
        for flags in [0x2000u16, 1, 0x2001] {
            let mut packet = wire(false);
            packet[6..8].copy_from_slice(&flags.to_be_bytes());
            assert!(parse_udp_packet(&packet).is_none());
        }
        for ipv6 in [false, true] {
            let original = wire(ipv6);
            let header = if ipv6 { 40 } else { 20 };
            for size in 0..original.len() {
                assert!(parse_udp_packet(&original[..size]).is_none(), "accepted truncated packet: {ipv6}/{size}");
            }
            for length in [0u16, 7, 16, u16::MAX] {
                let mut packet = original.clone();
                packet[header + 4..header + 6].copy_from_slice(&length.to_be_bytes());
                assert!(parse_udp_packet(&packet).is_none(), "accepted UDP length {length}");
            }
            let mut padded = original.clone();
            padded.extend_from_slice(b"padding");
            let (_, _, payload) = parse_udp_packet(&padded).unwrap();
            assert_eq!(&padded[payload], b"payload");
        }
        let mut ipv6 = wire(true);
        ipv6[6] = 44; // Fragment header is not handled by this fast parser.
        assert!(parse_udp_packet(&ipv6).is_none());
    }

    #[tokio::test]
    async fn malformed_input_does_not_stop_following_valid_udp() {
        use crate::UdpDevice;
        use tokio::time::{timeout, Duration};
        let (device, udp) = UdpDevice::new(1500).unwrap();
        let (mut reader, _writer) = udp.split();
        let valid = wire(false);
        let mut fragment = valid.clone();
        fragment[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        for raw in [valid[..27].to_vec(), fragment, valid] {
            let packet = Packet::new(raw);
            if let Some((source, target, payload)) = parse_udp_packet(packet.data()) {
                device.send_payloads([UdpPacket::from((packet.into_payload(payload), source, target))].into_iter());
            }
        }
        let packet = timeout(Duration::from_secs(1), reader.recv()).await.unwrap().unwrap();
        assert_eq!(packet.data(), b"payload");
        assert!(timeout(Duration::from_millis(10), reader.recv()).await.is_err());
    }

}
