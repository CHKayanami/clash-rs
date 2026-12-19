use std::{
    array::from_fn,
    cell::RefCell,
    collections::VecDeque,
    io,
    net::SocketAddr,
    ops::Range,
};

use bytes::{Bytes, BytesMut};

use crate::proxy::{
    datagram::{
        UdpPacket,
        batch::{BatchResult, MAX_BATCH_BYTES, MAX_BATCH_PACKETS, PacketBatch},
    },
    utils::udp_batch::DatagramSlice,
};

pub(crate) const MAX_SEND_SCRATCH_CAPACITY: usize = 128 * 1024;
/// How many consecutive receive failures to tolerate before ending the stream.
pub(crate) const MAX_CONSECUTIVE_RECV_ERRORS: usize = 32;
/// How many empty/invalid receive batches to process per poll before yielding.
pub(crate) const MAX_EMPTY_RECV_BATCHES_PER_POLL: usize = 4;

thread_local! {
    static UDP_SEND_SCRATCH: RefCell<BytesMut> = RefCell::new(BytesMut::new());
}

/// An already-encoded UDP datagram paired with its transport-specific metadata.
pub(crate) struct PendingPacket<M> {
    pub(crate) data: Bytes,
    pub(crate) meta: M,
}

/// Unified spill state for Shadowsocks UDP batch sends. Keeping ciphertext,
/// metadata, deferred overflow, and preparation error together prevents queue
/// desynchronization and guarantees residual errors are never skipped.
pub(crate) struct SpillQueue<M> {
    pub(crate) packets: VecDeque<PendingPacket<M>>,
    pub(crate) deferred: Option<PendingPacket<M>>,
    pub(crate) preparation_error: Option<io::Error>,
}

impl<M> Default for SpillQueue<M> {
    fn default() -> Self {
        Self {
            packets: VecDeque::new(),
            deferred: None,
            preparation_error: None,
        }
    }
}

impl<M> SpillQueue<M> {
    #[inline]
    pub(crate) fn has_pending(&self) -> bool {
        !self.packets.is_empty() || self.deferred.is_some() || self.preparation_error.is_some()
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.packets.len()
    }

    #[cfg(test)]
    pub(crate) fn push(&mut self, data: Bytes, meta: M) {
        self.packets.push_back(PendingPacket { data, meta });
    }

    #[inline]
    pub(crate) fn pop_front(&mut self) -> Option<PendingPacket<M>> {
        self.packets.pop_front()
    }

    #[inline]
    pub(crate) fn front(&self) -> Option<&PendingPacket<M>> {
        self.packets.front()
    }

    #[inline]
    pub(crate) fn promote_deferred(&mut self) -> bool {
        if self.packets.is_empty()
            && let Some(packet) = self.deferred.take()
        {
            self.packets.push_back(packet);
            return true;
        }
        false
    }

    #[inline]
    pub(crate) fn take_error_if_drained(&mut self) -> Option<io::Error> {
        if self.packets.is_empty() && self.deferred.is_none() {
            self.preparation_error.take()
        } else {
            None
        }
    }
}

/// Save unsent ciphertext directly in the transport's persistent queue.
pub(crate) trait SpillTarget<M> {
    fn retain(&mut self, packet: PendingPacket<M>);
    fn finish(&mut self, deferred: Option<PendingPacket<M>>, error: Option<io::Error>);
}

impl<M> SpillTarget<M> for SpillQueue<M> {
    fn retain(&mut self, packet: PendingPacket<M>) {
        self.packets.push_back(packet);
    }

    fn finish(&mut self, deferred: Option<PendingPacket<M>>, error: Option<io::Error>) {
        self.deferred = deferred;
        self.preparation_error = error;
    }
}

struct ScratchEntry<M> {
    range: Range<usize>,
    dst_addr: SocketAddr,
    meta: M,
}

pub(crate) enum FreshEncode<M> {
    Encoded { dst_addr: SocketAddr, meta: M },
    Skip,
    Error(io::Error),
}

pub(crate) enum FreshSendOutcome {
    Ready(BatchResult),
    WouldBlock,
}

fn with_send_scratch<R>(f: impl FnOnce(&mut BytesMut) -> R) -> R {
    UDP_SEND_SCRATCH.with_borrow_mut(|scratch| {
        scratch.clear();
        let result = f(scratch);
        if scratch.capacity() > MAX_SEND_SCRATCH_CAPACITY {
            *scratch = BytesMut::new();
        } else {
            scratch.clear();
        }
        result
    })
}

fn pack_scratch_entries<M>(
    scratch: &BytesMut,
    entries: &mut [Option<ScratchEntry<M>>],
    queue: &mut impl SpillTarget<M>,
) {
    let total: usize = entries
        .iter()
        .map(|slot| slot.as_ref().expect("encoded suffix").range.len())
        .sum();
    let mut packed = BytesMut::with_capacity(total);
    for slot in entries.iter() {
        let slot = slot.as_ref().expect("encoded suffix");
        packed.extend_from_slice(&scratch[slot.range.clone()]);
    }
    let packed = packed.freeze();
    let mut offset = 0;
    for slot in entries.iter_mut() {
        let entry = slot.take().expect("encoded suffix");
        let len = entry.range.len();
        queue.retain(PendingPacket {
            data: packed.slice(offset..offset + len),
            meta: entry.meta,
        });
        offset += len;
    }
}

/// Encode up to `max_packets` from `batch` into the shared thread-local scratch
/// buffer, submit via `try_send`, and spill any unsent suffix into `queue`.
/// Returns `FreshSendOutcome::Ready` whenever progress or a non-WouldBlock
/// error should be reported immediately to the caller.
pub(crate) fn send_fresh_in_scratch<C, M>(
    ctx: &mut C,
    batch: &PacketBatch,
    mtu: Option<usize>,
    max_packets: usize,
    queue: &mut impl SpillTarget<M>,
    mut encode: impl FnMut(&mut C, &UdpPacket, &mut BytesMut) -> FreshEncode<M>,
    try_send: impl FnOnce(&[DatagramSlice<'_>]) -> io::Result<BatchResult>,
    mut on_sent: impl FnMut(&mut C, &M),
) -> FreshSendOutcome {
    with_send_scratch(|scratch| {
        let mut encoded: [Option<ScratchEntry<M>>; MAX_BATCH_PACKETS] =
            from_fn(|_| None);
        let mut encoded_count = 0usize;
        let mut send_count = 0usize;
        let mut dropped_prefix = 0usize;
        let mut mtu_error: Option<io::Error> = None;
        let mut prep_error: Option<io::Error> = None;
        let mut deferred: Option<PendingPacket<M>> = None;

        for packet in batch.packets().take(max_packets.min(MAX_BATCH_PACKETS)) {
            let start = scratch.len();
            match encode(ctx, packet, scratch) {
                FreshEncode::Encoded { dst_addr, meta } => {
                    let end = scratch.len();
                    if encoded_count > 0 && end > MAX_BATCH_BYTES {
                        let data = Bytes::copy_from_slice(&scratch[start..end]);
                        scratch.truncate(start);
                        deferred = Some(PendingPacket { data, meta });
                        break;
                    }
                    let pkt_len = end - start;
                    encoded[encoded_count] = Some(ScratchEntry {
                        range: start..end,
                        dst_addr,
                        meta,
                    });
                    encoded_count += 1;
                    if mtu.is_some_and(|mtu| pkt_len > mtu) {
                        if send_count == 0 {
                            mtu_error = Some(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "encrypted UDP packet exceeds MTU",
                            ));
                        }
                        break;
                    }
                    send_count += 1;
                }
                FreshEncode::Skip => {
                    scratch.truncate(start);
                    if encoded_count == 0 {
                        dropped_prefix += 1;
                    } else {
                        break;
                    }
                }
                FreshEncode::Error(error) => {
                    scratch.truncate(start);
                    prep_error = Some(error);
                    break;
                }
            }
        }

        if send_count == 0 {
            let result = if let Some(error) = mtu_error.or(prep_error) {
                BatchResult {
                    sent: dropped_prefix,
                    error: Some(error),
                    fatal: false,
                }
            } else {
                BatchResult::sent(dropped_prefix)
            };
            return FreshSendOutcome::Ready(result);
        }

        let mut slices = from_fn::<_, MAX_BATCH_PACKETS, _>(|_| DatagramSlice {
            header: &[],
            payload: &[],
            destination: SocketAddr::from(([0, 0, 0, 0], 0)),
        });
        for (slice, slot) in slices.iter_mut().zip(&encoded[..send_count]) {
            let slot = slot.as_ref().expect("encoded slice");
            *slice = DatagramSlice {
                header: &[],
                payload: &scratch[slot.range.clone()],
                destination: slot.dst_addr,
            };
        }

        let mut result = match try_send(&slices[..send_count]) {
            Ok(result) => result,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                pack_scratch_entries(scratch, &mut encoded[..encoded_count], queue);
                queue.finish(deferred, prep_error);
                return if dropped_prefix > 0 {
                    FreshSendOutcome::Ready(BatchResult::sent(dropped_prefix))
                } else {
                    FreshSendOutcome::WouldBlock
                };
            }
            Err(error) => BatchResult::failed(error),
        };
        for slot in &encoded[..result.sent] {
            on_sent(ctx, &slot.as_ref().expect("sent slice").meta);
        }
        let retain_start = result.sent + usize::from(result.error.is_some());
        if retain_start < encoded_count {
            pack_scratch_entries(scratch, &mut encoded[retain_start..encoded_count], queue);
        }
        // A preparation error belongs to the packet after the encoded prefix.
        // Report it only once every earlier packet has been accounted for.
        if retain_start == encoded_count && result.error.is_none() && deferred.is_none() {
            result.error = prep_error;
        } else {
            queue.finish(deferred, prep_error);
        }
        result.sent += dropped_prefix;
        FreshSendOutcome::Ready(result)
    })
}
