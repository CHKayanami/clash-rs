//! Synchronous views of initialized UDP slots shared by Android and Linux.
use std::{io, mem::MaybeUninit, net::SocketAddr, num::NonZeroU16};
use bytes::Bytes;
use tokio::net::UdpSocket;
use super::{native, MAX_GRO_PACKETS};
use crate::proxy::datagram::segments::DatagramSegments;
use tracing::trace;

#[derive(Clone, Copy)]
pub(crate) struct BorrowedPacket<'a> {
    pub data: &'a [u8],
    pub peer: SocketAddr,
    pub size: Option<NonZeroU16>,
}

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
