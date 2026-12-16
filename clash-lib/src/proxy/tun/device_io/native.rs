//! Linux and Android read one packet per syscall into a shared burst buffer.
use std::{collections::VecDeque, io, mem::MaybeUninit, task::{Context, Poll}};
use bytes::Bytes;
use clash_netstack::Packet;
use tracing::debug;
#[cfg(any(target_os = "linux", test))]
use tracing::warn;
use tun_rs::AsyncDevice;
use super::{DEVICE_BATCH, receive_pool};
#[cfg(any(target_os = "linux", test))]
use super::offload::{HEADER_LEN, receive};

const BYTE_LIMIT: usize = 64 * 1024;

#[derive(Clone, Copy)]
pub(in crate::proxy::tun::device_io) enum Metadata {
    Plain,
    #[cfg(any(target_os = "linux", test))]
    VerifiedTcp,
    #[cfg(any(target_os = "linux", test))]
    UdpSegments(u16),
}

impl Metadata {
    pub fn packet(self, bytes: Bytes, capacity: usize) -> Packet {
        let packet = Packet::new(bytes).with_backing_capacity(capacity);
        match self {
            Self::Plain => packet,
            #[cfg(any(target_os = "linux", test))]
            Self::VerifiedTcp => packet.with_verified_rx_checksum(),
            #[cfg(any(target_os = "linux", test))]
            Self::UdpSegments(size) => packet.with_udp_segmentation(size),
        }
    }
}

// Statically dispatched so tests can exercise real readiness without passing
// a socket to tun-rs APIs whose safety contract requires an actual TUN device.
pub(super) trait NativeReceive: Sync {
    fn poll_receive(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>>;
    fn try_receive(&self, buffer: &mut [u8]) -> io::Result<usize>;
}
impl NativeReceive for AsyncDevice {
    fn poll_receive(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        self.poll_recv(cx, buffer)
    }
    fn try_receive(&self, buffer: &mut [u8]) -> io::Result<usize> { self.try_recv(buffer) }
}

pub(in crate::proxy::tun) struct Reader {
    #[cfg(target_os = "linux")]
    pub(super) mtu: usize,
    pub(super) pending_error: Option<io::Error>,
    pool: receive_pool::Pool,
    pub(super) scratch: Option<receive_pool::Buffer>,
    frame_capacity: usize,
    #[cfg(any(target_os = "linux", test))]
    offload: bool,
}

impl Reader {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn new(device: &AsyncDevice, frame_size: usize, _native: bool) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let offload = device.tcp_gso() || device.udp_gso();
        #[cfg(target_os = "android")]
        let offload = { let _ = device; false };
        Ok(Self::new_native(frame_size, offload))
    }

    pub(super) fn new_native(frame_size: usize, offload: bool) -> Self {
        let frame_capacity = if offload { 65535 + 80 } else { frame_size + 1 };
        // A burst ends at the first of the frame and byte budgets.
        let capacity = (frame_capacity * DEVICE_BATCH).min(frame_capacity + BYTE_LIMIT);
        Self {
            #[cfg(target_os = "linux")]
            mtu: frame_size,
            #[cfg(any(target_os = "linux", test))]
            offload,
            pending_error: None, scratch: None, frame_capacity,
            pool: receive_pool::Pool::new(capacity),
        }
    }

    fn take_buffer(&mut self) -> receive_pool::Buffer {
        let mut buffer = self.scratch.take().unwrap_or_else(|| self.pool.acquire());
        buffer.reset();
        buffer
    }

    fn commit_batch(mut buffer: receive_pool::Buffer, ranges: &[(usize, usize, Metadata)],
        bytes: usize, packets: &mut VecDeque<Packet>) -> usize {
        let capacity = buffer.capacity();
        buffer.truncate(bytes);
        let storage = Bytes::from_owner(buffer);
        for &(start, end, metadata) in ranges {
            packets.push_back(metadata.packet(storage.slice(start..end), capacity));
        }
        ranges.len()
    }

    pub(super) fn poll_recv<D: NativeReceive>(&mut self, cx: &mut Context<'_>, device: &D,
        packets: &mut VecDeque<Packet>) -> Poll<io::Result<usize>> {
        if let Some(error) = self.pending_error.take() { return Poll::Ready(Err(error)); }
        // One allocation/owner per burst, with room for a final maximum
        // frame after the 64 KiB byte budget. Slots stay immutable until
        // every packet slice has been sent, compacted or dropped.
        let mut buffer = self.take_buffer();
        let mut ranges = [const { MaybeUninit::<(usize, usize, Metadata)>::uninit() }; DEVICE_BATCH];
        #[cfg(any(target_os = "linux", test))]
        let header_len = if self.offload { HEADER_LEN } else { 0 };
        #[cfg(not(any(target_os = "linux", test)))]
        let header_len = 0;
        let (mut count, mut bytes) = (0, 0);
        let mut eof = false;
        let mut pending = false;
        for _ in 0..DEVICE_BATCH {
            let target = buffer.writable(bytes, self.frame_capacity);
            // Only the first frame polls readiness; try_recv clears stale
            // readiness on EAGAIN without retaining a per-frame operation.
            let result = if count == 0 {
                match device.poll_receive(cx, target) {
                    Poll::Ready(result) => result,
                    Poll::Pending => { pending = true; break; },
                }
            } else {
                device.try_receive(target)
            };
            let length = match result {
                Ok(0) => { eof = true; break; },
                Ok(length) => length,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if count > 0 && error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if count > 0 => { self.pending_error = Some(error); break; },
                Err(error) => {
                    self.scratch = Some(buffer);
                    return Poll::Ready(Err(error));
                }
            };
            if length == self.frame_capacity && header_len == 0 {
                debug!(length, "dropping oversized TUN packet");
                continue;
            }
            #[cfg(not(any(target_os = "linux", test)))]
            let metadata = Metadata::Plain;
            #[cfg(any(target_os = "linux", test))]
            let metadata = if self.offload {
                match receive::prepare(&mut buffer.as_mut()[bytes..bytes + length]) {
                    Ok(metadata) => metadata,
                    Err(error) => { warn!("dropping invalid TUN frame: {error}"); continue; },
                }
            } else { Metadata::Plain };
            ranges[count].write((bytes + header_len, bytes + length, metadata));
            count += 1;
            bytes += length;
            if bytes >= BYTE_LIMIT { break; }
        }
        if count == 0 {
            self.scratch = Some(buffer);
            if eof { return Poll::Ready(Ok(0)); }
            if !pending { cx.waker().wake_by_ref(); }
            return Poll::Pending;
        }
        // SAFETY: `ranges[..count]` was initialized element-by-element above.
        let ranges = unsafe { std::slice::from_raw_parts(ranges.as_ptr().cast::<(usize, usize, Metadata)>(), count) };
        Poll::Ready(Ok(Self::commit_batch(buffer, ranges, bytes, packets)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{future::poll_fn, task::noop_waker};
    use tokio::{io::ReadBuf, time::{Duration, timeout}};
    #[cfg(unix)]
    use tokio::net::UnixDatagram as Datagram;
    #[cfg(not(unix))]
    use tokio::net::UdpSocket as Datagram;

    impl NativeReceive for Datagram {
        fn poll_receive(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
            let mut buf = ReadBuf::new(buffer);
            self.poll_recv(cx, &mut buf).map_ok(|()| buf.filled().len())
        }

        fn try_receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
            self.try_recv(buffer)
        }
    }

    #[tokio::test]
    async fn plain_burst_preserves_boundaries_and_rearms_after_drain() {
        #[cfg(unix)]
        let (peer, device) = Datagram::pair().unwrap();
        #[cfg(not(unix))]
        let (peer, device) = {
            let peer = Datagram::bind("127.0.0.1:0").await.unwrap();
            let device = Datagram::bind("127.0.0.1:0").await.unwrap();
            peer.connect(device.local_addr().unwrap()).await.unwrap();
            device.connect(peer.local_addr().unwrap()).await.unwrap();
            (peer, device)
        };
        let mut reader = Reader::new_native(1500, false);
        let mut packets = VecDeque::new();
        for bytes in [&b"first"[..], &[0; 1501], b"second"] {
            peer.send(bytes).await.unwrap();
        }
        let count = poll_fn(|cx| reader.poll_recv(cx, &device, &mut packets)).await.unwrap();
        assert_eq!(count, 2);
        let first = packets.pop_front().unwrap();
        assert_eq!(packets[0].data(), b"second");
        assert_eq!(packets[0].data().as_ptr(), first.data().as_ptr().wrapping_add(5));
        packets.clear();
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(reader.poll_recv(&mut cx, &device, &mut packets).is_pending());
        let read = poll_fn(|cx| reader.poll_recv(cx, &device, &mut packets));
        let send = async { peer.send(b"third").await.unwrap(); };
        let (result, ()) = tokio::join!(timeout(Duration::from_secs(1), read), send);
        assert_eq!(result.unwrap().unwrap(), 1);
        assert_eq!(packets[0].data(), b"third");
        assert_eq!(first.data(), b"first");
    }
}
