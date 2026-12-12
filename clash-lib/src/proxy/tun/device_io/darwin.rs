//! Darwin multi-datagram I/O. ABI: XNU bsd/sys/socket_private.h msghdr_x;
//! syscall numbers: bsd/kern/syscalls.master. All pointers are call-local.
//! These are private XNU interfaces, not a stable public macOS ABI. The libc
//! syscall() entry point is deprecated; verify both numbers and layout when
//! updating supported macOS versions. CLASH_RS_MACOS_TUN_NATIVE_IO=0 selects tun-rs
//! ordinary reads and writes without either private batch syscall.
use std::{collections::VecDeque, io, mem::{MaybeUninit, replace, size_of, zeroed}, os::fd::{AsRawFd, BorrowedFd, OwnedFd}, ptr::null_mut, slice::from_raw_parts_mut, sync::Arc};

use bytes::{Bytes, BytesMut};
use clash_netstack::Packet;
use libc::{iovec, msghdr};
use socket2::SockRef;
use tokio::io::unix::AsyncFd;
use tun_rs::AsyncDevice;
use tracing::debug;

use super::{congestion::{self, Backoff}, DEVICE_BATCH, frame::Frame, receive_pool::{Buffer as PoolBuffer, Pool}, valid_packet};

const RECVMSG_X: i32 = 480;
const SENDMSG_X: i32 = 481;
const FAMILY_SIZE: usize = 4;
const SMALL_SLAB_CAPACITY: usize = 4096;
const SMALL_SLAB_CACHE: usize = 16;
const SLOT_POOL_BUDGET: usize = 1024 * 1024;

#[repr(C)]
struct Message {
    header: msghdr,
    data_len: usize,
}

const _: () = assert!(size_of::<Message>() == 56);
const _: () = assert!(std::mem::offset_of!(Message, data_len) == 48);

fn messages() -> [Message; DEVICE_BATCH] {
    // SAFETY: the C structure consists exclusively of integers and raw pointers;
    // zero is a valid empty value for all fields, including ABI padding.
    unsafe { zeroed() }
}

fn descriptor(device: &AsyncDevice) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: device owns the open FD for this borrow. The duplicate takes its
    // own ownership and registration, never outliving an unowned descriptor.
    let borrowed = unsafe { BorrowedFd::borrow_raw(device.as_raw_fd()) };
    let owned = borrowed.try_clone_to_owned()?;
    // SAFETY: OwnedFd returns one stable descriptor and keeps its file
    // description open until AsyncFd releases ownership or drops it.
    unsafe { AsyncFd::register(owned) }.map_err(io::Error::from)
}

fn syscall(fd: i32, headers: &mut [Message], operation: i32) -> io::Result<usize> {
    debug_assert!(!headers.is_empty() && headers.len() <= DEVICE_BATCH);
    // SAFETY: the caller pins live message/iovec/payload storage for this
    // synchronous call. XNU may write only the submitted headers and receive
    // buffers, and retains no userspace pointer after returning. No raw pointer
    // is stored in an async future or used across an await point.
    let result = unsafe {
        libc::syscall(operation, fd, headers.as_mut_ptr(), headers.len() as u32, libc::MSG_DONTWAIT)
    };
    if result < 0 { return Err(io::Error::last_os_error()); }
    let count = result as usize;
    if count > headers.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Darwin batch count exceeds capacity"));
    }
    Ok(count)
}

pub(super) struct Reader {
    io: Arc<AsyncFd<OwnedFd>>,
    slot_pool: Pool,
    small_pool: Pool,
    slots: Vec<Option<PoolBuffer>>,
    frame_size: usize,
    small_slab_capacity: usize,
}

impl Reader {
    pub(super) fn new(device: &AsyncDevice, frame_size: usize) -> io::Result<Self> {
        if frame_size == 0 || frame_size > 65535 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN frame capacity"));
        }
        // One frame plus a truncation guard per slot. Small packets copy into
        // shared pooled slabs; large packets take exclusive slot ownership and
        // return to slot_pool once released.
        let slot_size = frame_size + 1;
        let max_slots = (SLOT_POOL_BUDGET / slot_size).clamp(4, DEVICE_BATCH * 2);
        let slot_pool = Pool::with_limit(slot_size, max_slots);
        let small_slab_capacity = SMALL_SLAB_CAPACITY.min(slot_size * DEVICE_BATCH);
        let small_pool = Pool::with_limit(small_slab_capacity, SMALL_SLAB_CACHE);
        Ok(Self {
            io: Arc::new(descriptor(device)?),
            slots: (0..DEVICE_BATCH).map(|_| Some(slot_pool.acquire())).collect(),
            slot_pool,
            small_pool,
            frame_size,
            small_slab_capacity,
        })
    }

    pub(super) fn writer(&self) -> io::Result<Writer> {
        Writer::new(self.io.clone())
    }

    pub(super) async fn recv(&mut self, packets: &mut VecDeque<Packet>) -> io::Result<usize> {
        let initial = packets.len();
        loop {
            let mut ready = self.io.readable().await?;
            let count = match ready.try_io(|fd| receive(
                fd.as_raw_fd(),
                &mut self.slots,
                &self.slot_pool,
                &self.small_pool,
                self.frame_size,
                self.small_slab_capacity,
                packets,
            )) {
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(result) => result?,
                Err(_) => continue,
            };
            let delivered = packets.len() - initial;
            if count == 0 || delivered > 0 { return Ok(delivered); }
            // A consumed batch containing only invalid packets is not EOF.
            // Keep draining, but cooperate even if malformed input stays ready.
            drop(ready);
            tokio::task::consume_budget().await;
        }
    }
}

enum Outcome {
    Skip,
    Owned(Packet),
    Small { slab: u8, start: usize, end: usize },
}

fn freeze_slab(slabs: &mut [Option<(Bytes, usize)>; DEVICE_BATCH], slab_count: &mut usize, slab: PoolBuffer) {
    let capacity = slab.capacity();
    slabs[*slab_count] = Some((Bytes::from_owner(slab), capacity));
    *slab_count += 1;
}

fn freeze_compact(slabs: &mut [Option<(Bytes, usize)>; DEVICE_BATCH], slab_count: &mut usize, slab: BytesMut) {
    let capacity = slab.capacity();
    slabs[*slab_count] = Some((slab.freeze(), capacity));
    *slab_count += 1;
}

fn receive(fd: i32, slots: &mut [Option<PoolBuffer>], slot_pool: &Pool, small_pool: &Pool,
    frame_size: usize, small_slab_capacity: usize, packets: &mut VecDeque<Packet>) -> io::Result<usize> {
    let mut headers = messages();
    let mut families = [[0u8; FAMILY_SIZE]; DEVICE_BATCH];
    let empty = iovec { iov_base: null_mut(), iov_len: 0 };
    let mut vectors = [[empty; 2]; DEVICE_BATCH];
    let slot_size = frame_size + 1;
    for (index, slot) in slots.iter_mut().enumerate() {
        let buffer = slot.get_or_insert_with(|| slot_pool.acquire());
        buffer.clear();
        debug_assert!(buffer.capacity() >= slot_size);
        vectors[index] = [
            iovec { iov_base: families[index].as_mut_ptr().cast(), iov_len: FAMILY_SIZE },
            iovec { iov_base: buffer.spare_capacity_mut().as_mut_ptr().cast(), iov_len: slot_size },
        ];
        headers[index].header.msg_iov = vectors[index].as_mut_ptr();
        headers[index].header.msg_iovlen = 2;
    }
    let count = syscall(fd, &mut headers, RECVMSG_X)?;
    let large_threshold = slot_size.div_ceil(2);
    let small_threshold = small_slab_capacity / 2;
    let min_pool_fill = (small_slab_capacity / 4).max(1);
    let mut lengths = [0u16; DEVICE_BATCH];
    let (mut small_count, mut small_bytes) = (0usize, 0usize);
    for index in 0..count {
        let message = &headers[index];
        let family = u32::from_be_bytes(families[index]);
        if message.header.msg_flags & libc::MSG_TRUNC != 0
            || message.data_len <= FAMILY_SIZE || message.data_len > frame_size + FAMILY_SIZE
            || (family != libc::AF_INET as u32 && family != libc::AF_INET6 as u32) {
            debug!(index, family, size = message.data_len, flags = message.header.msg_flags,
                "dropping invalid or truncated utun datagram");
            continue;
        }
        let payload_len = message.data_len - FAMILY_SIZE;
        lengths[index] = payload_len as u16;
        if payload_len < large_threshold && payload_len <= small_threshold {
            small_count += 1;
            small_bytes += payload_len;
        }
    }

    let mut outcomes = [const { Outcome::Skip }; DEVICE_BATCH];
    let mut slabs: [Option<(Bytes, usize)>; DEVICE_BATCH] = [const { None }; DEVICE_BATCH];
    let mut slab_count = 0usize;
    let mut active_small: Option<PoolBuffer> = None;
    let mut compact_small: Option<BytesMut> = None;
    let (mut remaining_small_count, mut remaining_small_bytes) = (small_count, small_bytes);

    for index in 0..count {
        let payload_len = usize::from(lengths[index]);
        if payload_len == 0 { continue; }
        if payload_len >= large_threshold {
            let mut buffer = slots[index].take().unwrap();
            // SAFETY: recvmsg_x initialized exactly data_len bytes across the two
            // declared iovecs. Bounds and truncation were verified above, and
            // payload_len <= frame_size < slot_size <= buffer.capacity().
            unsafe { buffer.set_len(payload_len); }
            let capacity = buffer.capacity();
            // No shared tail remains in the reader. A retained packet owns
            // its entire slot until drop returns it to slot_pool.
            outcomes[index] = Outcome::Owned(Packet::new(Bytes::from_owner(buffer)).with_backing_capacity(capacity));
            continue;
        }

        let buffer = slots[index].as_mut().unwrap();
        // SAFETY: recvmsg_x initialized exactly data_len bytes across the two
        // declared iovecs. Bounds and truncation were verified above.
        unsafe { buffer.set_len(payload_len); }
        if payload_len <= small_threshold {
            if let Some(current) = active_small.as_ref()
                && current.capacity() - current.as_ref().len() < payload_len
            {
                let finished = active_small.take().unwrap();
                freeze_slab(&mut slabs, &mut slab_count, finished);
            }
            if active_small.is_none() && compact_small.is_none() {
                // Only use a pooled 4 KiB slab when batched small packets fill a
                // meaningful share; sparse packets stay on compact allocations.
                if remaining_small_count >= 2 && remaining_small_bytes >= min_pool_fill {
                    let mut slab = small_pool.acquire();
                    slab.clear();
                    active_small = Some(slab);
                } else if remaining_small_count == 1 {
                    outcomes[index] = Outcome::Owned(Packet::from(BytesMut::from(buffer.as_ref())));
                    remaining_small_count -= 1;
                    remaining_small_bytes -= payload_len;
                    buffer.clear();
                    continue;
                } else {
                    compact_small = Some(BytesMut::with_capacity(remaining_small_bytes));
                }
            }
            let (start, end) = if let Some(current) = active_small.as_mut() {
                let start = current.as_ref().len();
                current.extend_from_slice(buffer.as_ref());
                (start, current.as_ref().len())
            } else {
                let current = compact_small.as_mut().expect("active small buffer");
                let start = current.len();
                current.extend_from_slice(buffer.as_ref());
                (start, current.len())
            };
            outcomes[index] = Outcome::Small { slab: slab_count as u8, start, end };
            remaining_small_count -= 1;
            remaining_small_bytes -= payload_len;
        } else {
            outcomes[index] = Outcome::Owned(Packet::from(BytesMut::from(buffer.as_ref())));
        }
        buffer.clear();
    }

    if let Some(finished) = active_small.take() {
        freeze_slab(&mut slabs, &mut slab_count, finished);
    }
    if let Some(finished) = compact_small.take() {
        freeze_compact(&mut slabs, &mut slab_count, finished);
    }

    for slot in &mut outcomes[..count] {
        match replace(slot, Outcome::Skip) {
            Outcome::Skip => {}
            Outcome::Owned(packet) => packets.push_back(packet),
            Outcome::Small { slab, start, end } => {
                let (bytes, capacity) = slabs[usize::from(slab)].as_ref().unwrap();
                packets.push_back(Packet::new(bytes.slice(start..end)).with_backing_capacity(*capacity));
            }
        }
    }
    Ok(count)
}

pub(super) struct Writer {
    io: Arc<AsyncFd<OwnedFd>>,
    max_bytes: usize,
}

impl Writer {
    fn new(io: Arc<AsyncFd<OwnedFd>>) -> io::Result<Self> {
        SockRef::from(io.as_ref().get_ref()).set_nosigpipe(true)?;
        let max_bytes = (SockRef::from(io.as_ref().get_ref()).send_buffer_size()? / 2).max(1);
        Ok(Self { io, max_bytes })
    }

    pub(super) async fn send<P: Frame>(&mut self, packets: &[P]) -> io::Result<()> {
        let mut start = 0;
        let mut backoff = Backoff::default();
        let mut dropped = None;
        while start < packets.len() {
            if !valid_packet(packets[start].slices().0) { start += 1; continue; }
            let count = batch_len(&packets[start..], self.max_bytes);
            let mut ready = self.io.writable().await?;
            let result = ready.try_io(|fd| transmit(fd.as_raw_fd(), &packets[start..start + count]));
            match result {
                Ok(Ok(0)) => return Err(io::Error::new(io::ErrorKind::WriteZero, "Darwin batch made no progress")),
                Ok(Ok(sent)) => { start += sent; backoff.progress(); }
                // XNU returns a positive count for a prefix followed by
                // ENOBUFS/EINTR/EWOULDBLOCK (uipc_syscalls.c sendmsg_x done).
                // These errors with no count therefore have no sent prefix.
                // ENOBUFS need not change kqueue writability, so yield using a
                // bounded delay rather than spinning on a writable socket.
                Ok(Err(error)) if congestion::full(&error) => {
                    drop(ready);
                    if !backoff.wait().await {
                        dropped.get_or_insert(error);
                        start += 1;
                    }
                }
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                // Never replay an errored suffix: a non-retryable error may
                // have consumed an unreported prefix inside the utun driver.
                Ok(Err(error)) => return Err(error),
                Err(_) => continue,
            }
        }
        dropped.map_or(Ok(()), Err)
    }
}

fn batch_len<P: Frame>(packets: &[P], max_bytes: usize) -> usize {
    let mut total = 0;
    let mut count = 0;
    for packet in packets.iter().take(DEVICE_BATCH) {
        let (header, payload) = packet.slices();
        if !matches!(header.first().map(|byte| byte >> 4), Some(4 | 6)) { break; }
        let size = header.len() + payload.map_or(0, <[u8]>::len) + FAMILY_SIZE;
        if count > 0 && total + size > max_bytes { break; }
        total += size;
        count += 1;
    }
    count
}

fn transmit<P: Frame>(fd: i32, packets: &[P]) -> io::Result<usize> {
    let mut headers = [const { MaybeUninit::<Message>::uninit() }; DEVICE_BATCH];
    let mut families = [const { MaybeUninit::<[u8; FAMILY_SIZE]>::uninit() }; DEVICE_BATCH];
    let mut vectors = [const { MaybeUninit::<[iovec; 3]>::uninit() }; DEVICE_BATCH];
    for (index, packet) in packets.iter().enumerate() {
        let (header, payload) = packet.slices();
        if payload.is_some() && (packet.udp_partial() || packet.udp_segmentation().is_some()) {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "UDP frame requires TUN offload"));
        }
        let family = match header.first().map(|byte| byte >> 4) {
            Some(4) => libc::AF_INET,
            Some(6) => libc::AF_INET6,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN IP version")),
        };
        let family = families[index].write((family as u32).to_be_bytes());
        let payload_len = payload.map_or(0, <[u8]>::len);
        let data = vectors[index].write([
            iovec { iov_base: family.as_mut_ptr().cast(), iov_len: FAMILY_SIZE },
            // sendmsg_x borrows these bytes read-only despite the C void* ABI.
            iovec { iov_base: header.as_ptr().cast_mut().cast(), iov_len: header.len() },
            iovec { iov_base: payload.unwrap_or_default().as_ptr().cast_mut().cast(), iov_len: payload_len },
        ]);
        // SAFETY: Message contains only integer and pointer fields.
        let mut message: Message = unsafe { zeroed() };
        message.header.msg_iov = data.as_mut_ptr();
        message.header.msg_iovlen = 2 + i32::from(payload.is_some());
        headers[index].write(message);
    }
    // SAFETY: the loop initialized exactly this prefix. The message, family
    // and iovec arrays stay in place, with the packet owners borrowed, until
    // the synchronous syscall returns. The unused slots are never exposed.
    let messages = unsafe { from_raw_parts_mut(headers.as_mut_ptr().cast(), packets.len()) };
    syscall(fd, messages, SENDMSG_X)
}

#[cfg(test)]
#[path = "darwin_tests.rs"]
mod tests;
