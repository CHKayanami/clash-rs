use std::{cell::RefCell, io, net::SocketAddr, num::NonZeroU16, ops::Range};

use bytes::{Bytes, BytesMut};
use tokio::net::UdpSocket;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod native;
#[cfg(target_os = "linux")]
mod owned;
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun"))]
mod borrowed;
#[cfg(any(target_os = "linux", all(target_os = "android", feature = "tun"), test))]
mod slots;
#[cfg(any(target_os = "linux", all(target_os = "android", feature = "tun")))]
pub(crate) use slots::ReceiveSlots;
#[cfg(any(target_os = "linux", all(target_os = "android", feature = "tun"), test))]
mod budget;
#[cfg(any(target_os = "linux", all(target_os = "android", feature = "tun")))]
pub(super) use budget::ReceiveBudget;

type ReceivedPacket = (usize, usize, SocketAddr, Option<NonZeroU16>);

pub(super) const MAX_RECV_BATCH: usize = 16;
const MAX_DATAGRAM_SIZE: usize = 65535;
const PACK_SLAB_MAX_BYTES: usize = 32 * 1024;
const INDEPENDENT_PACKET_THRESHOLD: usize = 4096;

#[cfg(any(target_os = "linux", target_os = "android"))]
thread_local! {
    // At most 1 MiB of scratch per receiving worker, never per association.
    // Kernel writes initialize the returned ranges; packets handed to queues
    // share compact batch payloads and cannot pin this scratch allocation.
    static RECV_BUFFER: RefCell<Box<[std::mem::MaybeUninit<u8>]>> =
        RefCell::new(Box::new_uninit_slice(MAX_RECV_BATCH * MAX_DATAGRAM_SIZE));
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
thread_local! {
    static RECV_BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0; MAX_RECV_BATCH * MAX_DATAGRAM_SIZE]);
}

/// Small payloads share bounded slabs. Large packets own their storage and
/// empty packets retain neither a slab nor the thread-local receive scratch.
pub(crate) fn recv_batch(
    socket: &UdpSocket,
    limit: usize,
    mut on_packet: impl FnMut(Bytes, SocketAddr),
) -> io::Result<usize> {
    recv_batch_map(socket, limit, |data, _| Some((0..data.len(), ())),
        |data, address, ()| on_packet(data, address))
}

/// Transform initialized packets before compacting their accepted output. The
/// callback runs synchronously, cannot retain the scratch borrow, and must not
/// re-enter this receive helper. A returned range must fit the received packet.
pub(crate) fn recv_batch_map<M>(
    socket: &UdpSocket,
    limit: usize,
    transform: impl FnMut(&mut [u8], SocketAddr) -> Option<(Range<usize>, M)>,
    on_packet: impl FnMut(Bytes, SocketAddr, M),
) -> io::Result<usize> {
    recv_batch_map_impl(socket, limit, transform, on_packet)
}

#[cfg(target_os = "linux")]
pub(super) use owned::{recv_groups, recv_groups_in};
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun"))]
pub(super) use borrowed::recv_borrowed_in;
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun"))]
pub(crate) use borrowed::BorrowedPacket;
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) const MAX_GRO_PACKETS: usize = 64;


fn recv_batch_map_impl<M>(socket: &UdpSocket, limit: usize,
    mut transform: impl FnMut(&mut [u8], SocketAddr) -> Option<(Range<usize>, M)>,
    mut on_packet: impl FnMut(Bytes, SocketAddr, M),
) -> io::Result<usize> {
    let limit = limit.min(MAX_RECV_BATCH);
    if limit == 0 {
        return Ok(0);
    }
    RECV_BUFFER.with_borrow_mut(|buffer| {
        let mut packets: [Option<ReceivedPacket>; MAX_RECV_BATCH] = [None; MAX_RECV_BATCH];
        let count;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        { count = native::receive(socket, limit, false, buffer.as_mut(), &mut packets)?; }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let mut received = 0;
            while received < limit {
                match socket.try_recv_from(
                    &mut buffer[received * MAX_DATAGRAM_SIZE
                        ..(received + 1) * MAX_DATAGRAM_SIZE],
                ) {
                    Ok((len, address)) => {
                        packets[received] =
                            Some((received * MAX_DATAGRAM_SIZE, len, address, None));
                        received += 1;
                    }
                    Err(err) if received > 0 => {
                        if err.kind() != io::ErrorKind::WouldBlock {
                            tracing::trace!(
                                "UDP batch receive error after progress: {err}"
                            );
                        }
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
            count = received;
        }

        let mut metadata = std::array::from_fn::<_, MAX_RECV_BATCH, _>(|_| None);
        let mut small_bytes = 0;
        for i in 0..count {
            let Some((offset, len, address, segment)) = packets[i] else { continue; };
            #[cfg(any(target_os = "linux", target_os = "android"))]
            // SAFETY: only initialized, non-truncated ranges are exposed. The
            // exclusive scratch borrow remains held until all copies finish.
            let data = unsafe {
                std::slice::from_raw_parts_mut(buffer.as_mut_ptr().add(offset).cast::<u8>(), len)
            };
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let data = &mut buffer[offset..offset + len];
            if let Some((range, value)) = transform(data, address) {
                assert!(range.start <= range.end && range.end <= len,
                    "packet transform exceeded its initialized range");
                let output_len = range.len();
                packets[i] = Some((offset + range.start, output_len, address, segment));
                metadata[i] = Some(value);
                if output_len <= INDEPENDENT_PACKET_THRESHOLD {
                    small_bytes += output_len;
                }
            } else { packets[i] = None; }
        }
        pack_payloads(&packets[..count], small_bytes, |offset, len| {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            // SAFETY: offsets and lengths come only from the checked subranges
            // of initialized, non-truncated packets above. No writes or scratch
            // reuse occur until pack_payloads returns.
            unsafe {
                std::slice::from_raw_parts(buffer.as_ptr().add(offset).cast::<u8>(), len)
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            &buffer[offset..offset + len]
        }, |i, payload, address| {
            on_packet(payload, address, metadata[i].take().unwrap());
        });
        Ok(count)
    })
}

// The common case (16 MTU-sized packets) fits in one slab. Only scan for
// split points when the remaining small payloads exceed the slab budget.
fn pack_payloads<'a>(
    packets: &[Option<ReceivedPacket>],
    mut small_bytes: usize,
    data: impl Fn(usize, usize) -> &'a [u8],
    mut emit: impl FnMut(usize, Bytes, SocketAddr),
) {
    let mut start = 0;
    while start < packets.len() {
        let mut end = packets.len();
        let mut size = small_bytes;
        if size > PACK_SLAB_MAX_BYTES {
            size = 0;
            for (i, packet) in packets.iter().enumerate().skip(start) {
                let Some((_, len, _, _)) = *packet else { continue };
                if len > INDEPENDENT_PACKET_THRESHOLD { continue; }
                if size + len > PACK_SLAB_MAX_BYTES {
                    end = i;
                    break;
                }
                size += len;
            }
        }
        let group = &packets[start..end];
        let mut slab = BytesMut::with_capacity(size);
        for &(offset, len, _, _) in group.iter().flatten() {
            if len > 0 && len <= INDEPENDENT_PACKET_THRESHOLD {
                slab.extend_from_slice(data(offset, len));
            }
        }
        let slab = slab.freeze();
        let mut pos = 0;
        for (i, packet) in group.iter().enumerate() {
            let Some((offset, len, address, _)) = *packet else { continue };
            let payload = if len == 0 {
                Bytes::new()
            } else if len > INDEPENDENT_PACKET_THRESHOLD {
                Bytes::copy_from_slice(data(offset, len))
            } else {
                let bytes = slab.slice(pos..pos + len);
                pos += len;
                bytes
            };
            emit(start + i, payload, address);
        }
        small_bytes -= size;
        start = end;
    }
}

#[cfg(test)]
mod tests;
