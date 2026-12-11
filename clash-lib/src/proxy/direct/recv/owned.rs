//! Initialized views own individual receive slots, never sparse whole slabs.
use std::{io, mem::MaybeUninit, net::SocketAddr, num::NonZeroU16, sync::LazyLock};
use parking_lot::Mutex;
use bytes::Bytes;
use tokio::net::UdpSocket;
use super::{native, slots::Loan, MAX_DATAGRAM_SIZE, MAX_GRO_PACKETS, ReceivedPacket};
#[cfg(feature = "tun")]
use crate::proxy::datagram::segments::DatagramSegments;
#[cfg(feature = "tun")]
use tracing::trace;

#[cfg(feature = "tun")]
#[derive(Clone, Copy)]
pub(crate) struct BorrowedPacket<'a> {
    pub data: &'a [u8],
    pub peer: SocketAddr,
    pub size: Option<NonZeroU16>,
}

const CACHE_BYTES: usize = 4 * 1024 * 1024;
type Slot = Box<[MaybeUninit<u8>]>;
static POOL: LazyLock<Mutex<Vec<Slot>>> = LazyLock::new(|| Mutex::new(Vec::new()));
struct Storage { slot: Option<Slot>, length: usize }
impl AsRef<[u8]> for Storage {
    fn as_ref(&self) -> &[u8] {
        let slot = self.slot.as_ref().expect("owned UDP receive slot");
        // SAFETY: recvmmsg initialized precisely this prefix before Storage
        // became a Bytes owner. The unread spare capacity is never exposed.
        unsafe { std::slice::from_raw_parts(slot.as_ptr().cast::<u8>(), self.length) }
    }
}
impl Drop for Storage {
    fn drop(&mut self) {
        let Some(slot) = self.slot.take() else { return; };
        let mut pool = POOL.lock();
        if (pool.len() + 1) * MAX_DATAGRAM_SIZE <= CACHE_BYTES { pool.push(slot); }
    }
}
pub(in crate::proxy::direct) fn recv_groups(socket: &UdpSocket, limit: usize,
    mut on_packet: impl FnMut(Bytes, SocketAddr, Option<NonZeroU16>)) -> io::Result<usize> {
    assert!(limit > 0 && limit <= MAX_GRO_PACKETS);
    let mut slots: [Option<Storage>; MAX_GRO_PACKETS] = std::array::from_fn(|_| None);
    {
        let mut pool = POOL.lock();
        for slot in &mut slots[..limit] {
            *slot = Some(Storage { slot: pool.pop(), length: 0 });
        }
    }
    for storage in slots[..limit].iter_mut().flatten() {
        if storage.slot.is_none() { storage.slot = Some(Box::new_uninit_slice(MAX_DATAGRAM_SIZE)); }
    }
    let pointers = std::array::from_fn::<_, MAX_GRO_PACKETS, _>(|i| {
        slots[i].as_mut().map_or(std::ptr::null_mut(), |storage| storage.slot.as_mut().unwrap().as_mut_ptr())
    });
    let mut packets: [Option<ReceivedPacket>; MAX_GRO_PACKETS] = [None; MAX_GRO_PACKETS];
    // SAFETY: each Box is a disjoint full-size allocation, stays owned by slots
    // during the call, and is exposed as u8 only after its initialized length is known.
    let count = unsafe { native::receive_slots(socket, limit, true, &pointers, &mut packets) }?;
    for (index, packet) in packets[..count].iter().enumerate() {
        let Some((_, length, address, size)) = packet else { continue; };
        let mut storage = slots[index].take().unwrap(); storage.length = *length;
        on_packet(Bytes::from_owner(storage), *address, *size);
    }
    Ok(count)
}

/// The integrated owner reuses slots without the process-wide recycle lock.
pub(in crate::proxy::direct) fn recv_groups_in(socket: &UdpSocket, limit: usize, gro: bool,
    pool: &mut super::ReceiveSlots,
    mut on_packet: impl FnMut(Bytes, SocketAddr, Option<NonZeroU16>)) -> io::Result<usize> {
    assert!(limit > 0 && limit <= MAX_GRO_PACKETS);
    let mut slots = pool.acquire::<MAX_GRO_PACKETS>(limit);
    let pointers = std::array::from_fn(|index| slots[index].as_mut()
        .map_or(std::ptr::null_mut(), Loan::pointer));
    let mut packets: [Option<ReceivedPacket>; MAX_GRO_PACKETS] = [None; MAX_GRO_PACKETS];
    // SAFETY: loans are exclusive and disjoint throughout this synchronous call.
    let result = unsafe {
        native::receive_slots_with(socket, limit, gro, &pointers, pool.workspace_mut(), &mut packets)
    };
    if let Ok(count) = result {
        for (index, packet) in packets[..count].iter().enumerate() {
            if let Some((_, length, address, size)) = packet {
                // SAFETY: receive_slots_with reported exactly this initialized prefix.
                let data = unsafe { slots[index].as_ref().unwrap().freeze(*length) };
                on_packet(data, *address, *size);
            }
        }
    }
    for slot in slots.into_iter().flatten() {
        pool.keep(slot);
    }
    result
}

#[cfg(feature = "tun")]
/// Borrow initialized receive slots synchronously without creating `Bytes` owners
/// unless the caller explicitly freezes an unsent tail packet via the callback.
pub(in crate::proxy::direct) fn recv_borrowed_in(
    socket: &UdpSocket,
    limit: usize,
    gro: bool,
    pool: &mut super::ReceiveSlots,
    consume: impl FnOnce(&[BorrowedPacket<'_>], &mut dyn FnMut(usize) -> Bytes),
) -> io::Result<usize> {
    assert!(limit > 0 && limit <= MAX_GRO_PACKETS);
    let mut ptrs = [std::ptr::null_mut(); MAX_GRO_PACKETS];
    pool.prepare_active_ptrs(limit, &mut ptrs);
    // SAFETY: active slots are exclusive and disjoint throughout this synchronous call.
    let result = unsafe {
        native::recvmmsg_raw(socket, limit, gro, &ptrs[..limit], pool.workspace_mut())
    };
    if let Ok(count) = result && count > 0 {
        let mut borrowed = [const { MaybeUninit::<BorrowedPacket<'_>>::uninit() }; MAX_GRO_PACKETS];
        let mut slot_indices = [0usize; MAX_GRO_PACKETS];
        let mut valid = 0usize;
        {
            let workspace = pool.workspace();
            for index in 0..count {
                if let Some((length, peer, size)) = native::decode_message(workspace, index, gro) {
                    let size = match DatagramSegments::normalize_gro_size(length, size) {
                        Ok(size) => size,
                        Err(error) => {
                            trace!("dropping invalid UDP GRO message: {error}");
                            continue;
                        }
                    };
                    // SAFETY: recvmmsg_raw initialized `..length` of active slot `index`.
                    let data = unsafe { pool.active_slot(index).as_bytes(length) };
                    borrowed[valid].write(BorrowedPacket { data, peer, size });
                    slot_indices[valid] = index;
                    valid += 1;
                }
            }
        }
        if valid > 0 {
            // SAFETY: `borrowed[..valid]` was initialized element-by-element above.
            let borrowed_slice = unsafe {
                std::slice::from_raw_parts(borrowed.as_ptr().cast::<BorrowedPacket<'_>>(), valid)
            };
            let mut freeze = |idx: usize| -> Bytes {
                let slot_idx = slot_indices[idx];
                let len = borrowed_slice[idx].data.len();
                // SAFETY: `len` bytes were initialized by recvmmsg_raw.
                unsafe { pool.active_slot(slot_idx).freeze(len) }
            };
            consume(borrowed_slice, &mut freeze);
        }
    }
    result
}
