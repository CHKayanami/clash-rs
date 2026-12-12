//! Native Linux TUN writes with optional virtio offload.
use std::{io::{self, IoSlice}, os::fd::AsRawFd};
#[cfg(test)]
use bytes::Bytes;
use tun_rs::{AsyncDevice, VIRTIO_NET_HDR_LEN};
use super::{congestion::{self, Backoff}, frame::Frame, offload};
use crate::app::dispatcher::udp::association::direct::BorrowedUdpReply;
use offload::{borrowed::{self, Framing}, write::WriteFrame};

const _: () = assert!(VIRTIO_NET_HDR_LEN == offload::HEADER_LEN);

/// Position and deferred plain-write error for the unsent suffix of a batch.
#[derive(Default)]
pub(super) struct SendBatch {
    next: usize,
    congested: bool,
    backoff: Backoff,
    error: Option<io::Error>,
}

impl SendBatch {
    pub(super) fn finish(self) -> io::Result<()> { self.error.map_or(Ok(()), Err) }

    fn advance(&mut self, result: io::Result<usize>, length: usize, count: usize, offload: bool) -> io::Result<()> {
        match result {
            Ok(written) if written == length => self.backoff.progress(),
            Ok(_) => return Err(io::Error::new(io::ErrorKind::WriteZero, "partial TUN frame")),
            Err(error) if congestion::full(&error) => {
                if self.backoff.available() {
                    self.congested = true;
                    return Ok(());
                }
                self.error.get_or_insert(error);
            }
            Err(error) if !offload && matches!(error.kind(), io::ErrorKind::InvalidInput
                | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => { self.error.get_or_insert(error); }
            Err(error) => return Err(error),
        }
        self.next += count;
        Ok(())
    }

    /// Stop at the first frame that would block. The caller still owns all
    /// packet storage and credits when the whole batch completes synchronously.
    pub(super) fn try_send<P: Frame>(&mut self, device: &AsyncDevice, packets: &[P], mtu: usize) -> io::Result<bool> {
        let udp_gso = device.udp_gso();
        self.try_send_frames(packets, mtu, device.tcp_gso() || udp_gso, udp_gso, |vectors| {
            if let [data] = vectors { write(device, data) }
            else { writev(device, vectors) }
        })
    }

    fn try_send_frames<P: Frame>(&mut self, packets: &[P], mtu: usize, offload: bool,
        udp_gso: bool, mut send: impl FnMut(&[IoSlice<'_>]) -> io::Result<usize>) -> io::Result<bool> {
        while self.next < packets.len() {
            let (header, payload) = packets[self.next].slices();
            if !super::valid_packet(header) { self.next += 1; continue; }
            let (result, length, count) = if offload {
                let frame = WriteFrame::new(&packets[self.next..], udp_gso, mtu)?;
                (send(frame.vectors().as_ref()), frame.length(), frame.count)
            } else {
                validate_plain(&packets[self.next])?;
                let result = if let Some(payload) = payload {
                    send(&plain_vectors(header, payload))
                } else { send(&[IoSlice::new(header)]) };
                (result, header.len() + payload.map_or(0, <[u8]>::len), 1)
            };
            if let Err(error) = &result {
                if error.kind() == io::ErrorKind::Interrupted { continue; }
                if error.kind() == io::ErrorKind::WouldBlock { return Ok(false); }
            }
            self.advance(result, length, count, offload)?;
            if self.congested { return Ok(false); }
        }
        Ok(true)
    }

    /// Wait on the already blocked frame, then continue synchronously from
    /// the next frame. Compact payloads before retaining the blocked suffix.
    pub(super) async fn resume<P: Frame>(mut self, device: &AsyncDevice, packets: &mut [P], mtu: usize) -> io::Result<()> {
        let udp_gso = device.udp_gso();
        let offload = device.tcp_gso() || udp_gso;
        for packet in &mut packets[self.next..] { packet.compact(); }
        loop {
            if self.congested {
                self.backoff.wait().await;
                self.congested = false;
            }
            let (result, length, count) = if offload {
                let frame = WriteFrame::new(&packets[self.next..], udp_gso, mtu)?;
                (device.send_vectored(frame.vectors().as_ref()).await, frame.length(), frame.count)
            } else {
                let (header, payload) = packets[self.next].slices();
                let result = if let Some(payload) = payload {
                    device.send_vectored(&plain_vectors(header, payload)).await
                } else { device.send(header).await };
                (result, header.len() + payload.map_or(0, <[u8]>::len), 1)
            };
            if !matches!(&result, Err(error) if error.kind() == io::ErrorKind::Interrupted) {
                self.advance(result, length, count, offload)?;
            }
            if !self.congested && self.try_send(device, packets, mtu)? { return self.finish(); }
        }
    }
}

fn validate_plain<P: Frame>(packet: &P) -> io::Result<()> {
    if packet.udp_partial() || packet.udp_segmentation().is_some() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "UDP frame requires TUN offload"));
    }
    Ok(())
}

fn plain_vectors<'a>(header: &'a [u8], payload: &'a [u8]) -> [IoSlice<'a>; 2] {
    [IoSlice::new(header), IoSlice::new(payload)]
}

fn write(device: &AsyncDevice, data: &[u8]) -> io::Result<usize> {
    // SAFETY: the descriptor is owned by device and data stays readable
    // for the synchronous write. The kernel retains no userspace pointers.
    let count = unsafe { libc::write(device.as_raw_fd(), data.as_ptr().cast(), data.len()) };
    if count < 0 { Err(io::Error::last_os_error()) } else { Ok(count as usize) }
}

fn writev(device: &AsyncDevice, vectors: &[IoSlice<'_>]) -> io::Result<usize> {
    // SAFETY: the device owns its nonblocking fd and both the iovecs and all
    // bytes they borrow stay valid for the synchronous write. TUN retains none.
    let count = unsafe { libc::writev(device.as_raw_fd(), vectors.as_ptr().cast(), vectors.len() as _) };
    if count < 0 { Err(io::Error::last_os_error()) } else { Ok(count as usize) }
}

/// Borrow socket storage for one atomic nonblocking TUN write. EAGAIN leaves
/// ownership with the caller, which can encode a queued packet instead.
pub(super) fn try_send_tcp(device: &AsyncDevice, header: &[u8], payload: &[u8], tail: &[u8], size: Option<u16>) -> io::Result<bool> {
    let framing = if device.tcp_gso() { Framing::Offload(size) }
        else if device.udp_gso() { Framing::Virtio }
        else { Framing::Plain };
    borrowed::send(device.as_raw_fd(), header, payload, tail, framing)
}

pub(super) fn try_send_udp(device: &AsyncDevice, replies: &[BorrowedUdpReply<'_>], mtu: usize) -> io::Result<usize> {
    let udp_gso = device.udp_gso();
    let offload = device.tcp_gso() || udp_gso;
    borrowed::send_udp_batch(device.as_raw_fd(), replies, mtu, offload, udp_gso)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_cursor_retries_only_the_unsent_suffix() {
        for offload in [false, true] {
            let packets = [
                Bytes::from_static(b"\x45first"),
                Bytes::from_static(b"\x45blocked"),
                Bytes::from_static(b"\x60last"),
            ];
            let mut batch = SendBatch::default();
            let mut sent = Vec::new();
            let mut block = true;
            let mut send = |vectors: &[IoSlice<'_>]| {
                let data: &[u8] = &vectors[usize::from(offload)];
                if data.ends_with(b"blocked") && block {
                    block = false;
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                sent.push(Bytes::copy_from_slice(data));
                Ok(vectors.iter().map(|vector| vector.len()).sum())
            };
            assert!(!batch.try_send_frames(&packets, 1500, offload, offload, &mut send).unwrap());
            assert_eq!(batch.next, 1);
            assert!(batch.try_send_frames(&packets, 1500, offload, offload, send).unwrap());
            batch.finish().unwrap();
            assert_eq!(sent, packets);
        }
    }

    #[tokio::test]
    async fn enobufs_preserves_cursor_and_attempts_suffix_after_retry_limit() {
        for offload in [false, true] {
            let packets = [
                Bytes::from_static(b"\x45first"),
                Bytes::from_static(b"\x45blocked"),
                Bytes::from_static(b"\x60last"),
            ];
            let mut batch = SendBatch::default();
            let mut sent = Vec::new();
            let mut send = |vectors: &[IoSlice<'_>]| {
                let data = &vectors[usize::from(offload)];
                if data.ends_with(b"blocked") {
                    return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
                }
                sent.push(Bytes::copy_from_slice(data));
                Ok(vectors.iter().map(|v| v.len()).sum())
            };
            for _ in 0..2 {
                assert!(!batch.try_send_frames(&packets, 1500, offload, offload, &mut send).unwrap());
                assert_eq!(batch.next, 1);
                assert!(batch.congested);
                assert!(batch.backoff.wait().await);
                batch.congested = false;
            }
            assert!(batch.try_send_frames(&packets, 1500, offload, offload, send).unwrap());
            assert!(congestion::full(&batch.finish().unwrap_err()));
            assert_eq!(sent, [packets[0].clone(), packets[2].clone()]);
        }
    }
}
