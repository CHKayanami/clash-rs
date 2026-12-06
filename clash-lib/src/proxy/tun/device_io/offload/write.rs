//! Construct borrowed scatter/gather frames independently of platform syscalls.
use std::io::{self, IoSlice};
use super::{HEADER_LEN, transmit_header, udp};
use super::super::{DEVICE_BATCH, frame::Frame};

pub(in crate::proxy::tun::device_io) struct WriteFrame<'a, P> {
    virtio: [u8; HEADER_LEN],
    body: Body<'a, P>,
    pub count: usize,
    length: usize,
}

enum Body<'a, P> {
    Single(&'a [u8], Option<&'a [u8]>),
    Group { header: [u8; 48], header_len: usize, packets: &'a [P] },
}

pub(in crate::proxy::tun::device_io) enum Vectors<'a> {
    Single([IoSlice<'a>; 3], usize),
    Group([IoSlice<'a>; DEVICE_BATCH + 2], usize),
}

impl<'a> AsRef<[IoSlice<'a>]> for Vectors<'a> {
    fn as_ref(&self) -> &[IoSlice<'a>] {
        match self {
            Self::Single(vectors, count) => &vectors[..*count],
            Self::Group(vectors, count) => &vectors[..*count],
        }
    }
}

impl<'a, P: Frame> WriteFrame<'a, P> {
    pub fn new(packets: &'a [P], udp_gso: bool, mtu: usize) -> io::Result<Self> {
        assert!(!packets.is_empty() && packets.len() <= DEVICE_BATCH);
        let first = &packets[0];
        let (header, payload) = first.slices();
        let size = first.udp_segmentation();
        if size.is_some() && !udp_gso {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "UDP GSO is not supported by device"));
        }
        let virtio = if let Some(payload) = payload {
            let partial = first.udp_partial();
            if size.is_some_and(|size| {
                let size = usize::from(size);
                !partial || size == 0 || size >= payload.len() || header.len() + size > mtu
            }) {
                return Err(super::invalid("invalid split UDP frame"));
            }
            let segment = size.map_or(payload.len(), usize::from);
            if udp_gso && packets.len() > 1 && segment > 0
                && header.len() + segment <= mtu && payload.len() % segment == 0
                && let Some((count, length)) = group(packets, header, payload.len(), segment)
            {
                let mut merged = [0; 48];
                merged[..header.len()].copy_from_slice(header);
                udp::resize_header(&mut merged[..header.len()], length);
                return Ok(Self {
                    virtio: udp::virtio_header(header.len() - 8, Some(segment as u16), true),
                    body: Body::Group { header: merged, header_len: header.len(), packets: &packets[..count] },
                    count,
                    length: HEADER_LEN + header.len() + length,
                });
            }
            udp::virtio_header(header.len() - 8, size, partial)
        } else if let Some(size) = size {
            udp::transmit_header(header, size, mtu)?
        } else {
            transmit_header(header, first.tcp_segmentation())?
        };
        Ok(Self {
            virtio,
            body: Body::Single(header, payload),
            count: 1,
            length: HEADER_LEN + header.len() + payload.map_or(0, <[u8]>::len),
        })
    }

    pub fn vectors(&self) -> Vectors<'_> {
        let virtio = IoSlice::new(&self.virtio);
        match &self.body {
            Body::Single(header, payload) => Vectors::Single(
                [virtio, IoSlice::new(header), IoSlice::new(payload.unwrap_or_default())],
                2 + usize::from(payload.is_some()),
            ),
            Body::Group { header, header_len, packets } => {
                let mut vectors = [IoSlice::new(&[]); DEVICE_BATCH + 2];
                vectors[0] = virtio;
                vectors[1] = IoSlice::new(&header[..*header_len]);
                for (target, packet) in vectors[2..].iter_mut().zip(*packets) {
                    *target = IoSlice::new(packet.slices().1.expect("grouped UDP payload"));
                }
                Vectors::Group(vectors, packets.len() + 2)
            }
        }
    }

    pub fn length(&self) -> usize { self.length }
}

fn group<P: Frame>(packets: &[P], header: &[u8], mut length: usize, size: usize) -> Option<(usize, usize)> {
    let mut count = 1;
    let mut segments = length / size;
    for packet in &packets[1..] {
        let (next, data) = packet.slices();
        let Some(data) = data else { break; };
        let next_size = packet.udp_segmentation().map(usize::from);
        let next_segments = data.len().div_ceil(size);
        if next.len() != header.len() || data.is_empty()
            || next_size.is_some_and(|next| next != size)
            || (next_size.is_none() && data.len() > size)
            || header.len() + length + data.len() > 65535
            || segments + next_segments > 64
            || next[next.len() - 8..next.len() - 4] != header[header.len() - 8..header.len() - 4]
            || (header.len() == 28 && (next[12..20] != header[12..20]
                || next[..2] != header[..2] || next[4..10] != header[4..10]))
            || (header.len() == 48 && (next[8..40] != header[8..40]
                || next[..4] != header[..4] || next[6..8] != header[6..8])) { break; }
        count += 1;
        length += data.len();
        segments += next_segments;
        // A short final logical datagram cannot precede another group.
        if data.len() % size != 0 { break; }
    }
    (count > 1).then_some((count, length))
}
