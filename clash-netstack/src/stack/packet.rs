//! Contiguous packet ownership for ingress and TCP output.
use bytes::{Bytes, BytesMut};
use std::ops::{Deref, Range};

#[derive(Debug, Clone, Copy)]
enum Segmentation { Tcp(u16), Udp(u16) }

#[derive(Debug, Clone)]
pub struct Packet {
    data: Bytes,
    segmentation: Option<Segmentation>,
    rx_checksum_verified: bool,
    backing_capacity: usize,
}

impl Packet {
    #[inline]
    pub fn new(data: impl Into<Bytes>) -> Self {
        Packet {
            data: data.into(),
            segmentation: None,
            rx_checksum_verified: false,
            backing_capacity: 0,
        }
    }

    #[inline]
    pub fn data(&self) -> &[u8] {
        self.data.as_ref()
    }

    pub fn len(&self) -> usize { self.data.len() }
    pub fn is_empty(&self) -> bool { self.data.is_empty() }

    /// Storage retained by this packet, including reusable device headroom.
    pub fn backing_capacity(&self) -> usize { self.backing_capacity.max(self.len()) }

    /// Describe an owned receive allocation so small queued datagrams can be
    /// compacted without unnecessarily copying packets from small buffers.
    pub fn with_backing_capacity(mut self, capacity: usize) -> Self {
        self.backing_capacity = capacity;
        self
    }

    fn needs_compaction(&self, len: usize) -> bool {
        let capacity = self.backing_capacity();
        capacity > 4096 && len < capacity / 4
    }

    /// Extract a payload without pinning a disproportionately large receive
    /// allocation in a downstream datagram queue.
    pub fn into_payload(self, range: Range<usize>) -> Bytes {
        if self.needs_compaction(range.len()) {
            Bytes::copy_from_slice(&self.data()[range])
        } else { self.into_bytes().slice(range) }
    }

    /// Pack small queued payloads into bounded shared storage. A split view
    /// cannot be overwritten when the writer reclaims or replaces its tail.
    pub fn into_pooled_payload(self, range: Range<usize>, storage: &mut BytesMut) -> Bytes {
        const PAGE: usize = 4096;
        if range.is_empty() { return Bytes::new(); }
        if !self.needs_compaction(range.len()) {
            return self.into_bytes().slice(range);
        }
        if range.len() > PAGE / 2 { return Bytes::copy_from_slice(&self.data()[range]); }
        storage.clear();
        if storage.capacity() < range.len() && !storage.try_reclaim(PAGE) {
            *storage = BytesMut::with_capacity(PAGE);
        }
        storage.extend_from_slice(&self.data()[range]);
        storage.split().freeze()
    }

    /// Segment size for a TCP frame whose checksum is completed by the device.
    pub fn tcp_segmentation(&self) -> Option<u16> {
        match self.segmentation { Some(Segmentation::Tcp(size)) => Some(size), _ => None }
    }

    pub fn udp_segmentation(&self) -> Option<u16> {
        match self.segmentation { Some(Segmentation::Udp(size)) => Some(size), _ => None }
    }

    /// Attach validated UDP L4 segmentation metadata to an aggregate IP frame.
    pub fn with_udp_segmentation(mut self, size: u16) -> Self {
        self.segmentation = Some(Segmentation::Udp(size));
        self
    }

    pub(crate) fn with_tcp_segmentation(mut self, size: u16) -> Self {
        self.segmentation = Some(Segmentation::Tcp(size));
        self
    }

    /// Trust transport checksums only after validating kernel offload metadata.
    /// IP headers and TCP structure are still checked by the protocol driver.
    pub fn with_verified_rx_checksum(mut self) -> Self {
        self.rx_checksum_verified = true;
        self
    }

    pub(crate) fn rx_checksum_verified(&self) -> bool { self.rx_checksum_verified }

    /// Raw IP bytes. Offload callers must retain segmentation metadata separately.
    #[inline]
    pub fn into_bytes(self) -> Bytes {
        self.data
    }
}

impl AsRef<[u8]> for Packet {
    fn as_ref(&self) -> &[u8] { self.data() }
}

impl Deref for Packet {
    type Target = [u8];
    fn deref(&self) -> &[u8] { self.data() }
}

impl From<Bytes> for Packet {
    fn from(data: Bytes) -> Self {
        Packet::new(data)
    }
}

impl From<Vec<u8>> for Packet {
    fn from(data: Vec<u8>) -> Self {
        let capacity = data.capacity();
        Packet::new(Bytes::from(data)).with_backing_capacity(capacity)
    }
}

impl From<&'static [u8]> for Packet {
    fn from(data: &'static [u8]) -> Self {
        Packet::new(Bytes::from_static(data))
    }
}

impl From<BytesMut> for Packet {
    fn from(data: BytesMut) -> Self {
        let capacity = data.capacity();
        Packet::new(data.freeze()).with_backing_capacity(capacity)
    }
}
