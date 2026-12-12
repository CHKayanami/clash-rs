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

/// Drain a bounded batch into one compact allocation shared by its payloads.
/// A retained packet keeps its batch alive, but never retains the thread-local
/// maximum-size receive scratch. Empty payloads do not retain batch storage.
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
        let mut total_len = 0;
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
                total_len += output_len;
            } else { packets[i] = None; }
        }
        let mut payloads = BytesMut::with_capacity(total_len);
        for &(offset, len, _, _) in packets[..count].iter().flatten() {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            // SAFETY: recvmmsg initialized these ranges and truncated packets
            // were excluded above. The scratch remains borrowed until copying ends.
            let data = unsafe {
                std::slice::from_raw_parts(
                    buffer.as_ptr().add(offset).cast::<u8>(),
                    len,
                )
            };
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let data = &buffer[offset..offset + len];
            payloads.extend_from_slice(data);
        }
        let payloads = payloads.freeze();
        let mut offset = 0;
        for (packet, value) in packets[..count].iter().zip(&mut metadata) {
            if let Some((_, len, address, _)) = packet {
                on_packet(payloads.slice(offset..offset + *len), *address, value.take().unwrap());
                offset += len;
            }
        }
        Ok(count)
    })
}

#[cfg(test)]
mod tests;
