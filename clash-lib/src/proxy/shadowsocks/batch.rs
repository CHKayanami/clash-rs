use std::{
    array::from_fn,
    cell::RefCell,
    collections::VecDeque,
    fmt,
    io,
    net::SocketAddr,
    ops::Range,
};

use bytes::{Bytes, BytesMut};
use tracing::{debug, error};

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

/// Shared consecutive receive error counter and logging for Shadowsocks UDP.
#[derive(Default)]
pub(crate) struct RecvErrorTracker {
    consecutive: usize,
}

impl RecvErrorTracker {
    #[inline]
    pub(crate) fn reset(&mut self) {
        self.consecutive = 0;
    }

    /// Record a receive error and return `true` when the failure limit has
    /// been reached and the stream should end.
    pub(crate) fn record(&mut self, context: &str, error: &dyn fmt::Display) -> bool {
        self.consecutive += 1;
        if self.consecutive >= MAX_CONSECUTIVE_RECV_ERRORS {
            error!(
                "{context} failed {} times in a row, ending stream: {error}",
                self.consecutive
            );
            true
        } else {
            debug!("{context} failed: {error}");
            false
        }
    }
}

#[inline]
pub(crate) fn mtu_exceeded_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "encrypted UDP packet exceeds MTU",
    )
}

#[inline]
pub(crate) fn empty_datagram_slices<'a>() -> [DatagramSlice<'a>; MAX_BATCH_PACKETS] {
    from_fn(|_| DatagramSlice {
        header: &[],
        payload: &[],
        destination: SocketAddr::from(([0, 0, 0, 0], 0)),
    })
}

pub(crate) enum SliceBuild {
    Ready(usize),
    Oversized,
}

/// Populate `slices` from `(payload, destination)` pairs while enforcing `mtu`.
/// Returns `SliceBuild::Oversized` only when the first item exceeds `mtu`; a
/// later oversized item ends the current prefix so earlier packets send first.
pub(crate) fn collect_datagram_slices<'a>(
    slices: &mut [DatagramSlice<'a>; MAX_BATCH_PACKETS],
    mtu: Option<usize>,
    items: impl Iterator<Item = (&'a [u8], SocketAddr)>,
) -> SliceBuild {
    let mut count = 0;
    for (payload, destination) in items.take(MAX_BATCH_PACKETS) {
        if mtu.is_some_and(|mtu| payload.len() > mtu) {
            return if count == 0 {
                SliceBuild::Oversized
            } else {
                SliceBuild::Ready(count)
            };
        }
        slices[count] = DatagramSlice {
            header: &[],
            payload,
            destination,
        };
        count += 1;
    }
    SliceBuild::Ready(count)
}

/// An already-encoded UDP datagram paired with its transport-specific metadata.
pub(crate) struct PendingPacket<M> {
    pub(crate) data: Bytes,
    pub(crate) meta: M,
}

/// Backing queue storage for `SpillQueue`. Inbound uses `VecDeque` with session
/// metadata; outbound uses `PacketBatch` so chained transports can consume it
/// directly via `DatagramBatch::poll_send_batch`.
pub(crate) trait PacketQueue<M> {
    fn is_empty(&self) -> bool;
    fn len(&self) -> usize;
    fn push_pending(&mut self, packet: PendingPacket<M>);
}

impl<M> PacketQueue<M> for VecDeque<PendingPacket<M>> {
    #[inline]
    fn is_empty(&self) -> bool {
        self.is_empty()
    }

    #[inline]
    fn len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn push_pending(&mut self, packet: PendingPacket<M>) {
        self.push_back(packet);
    }
}

/// Outbound packet queue pairing a `PacketBatch` with its fixed server
/// destination so spilled packets do not duplicate `SocketAddr` per entry.
pub(crate) struct OutboundPacketBatch {
    pub(crate) remote_addr: SocketAddr,
    pub(crate) batch: PacketBatch,
}

impl OutboundPacketBatch {
    pub(crate) fn new(remote_addr: SocketAddr) -> Self {
        Self {
            remote_addr,
            batch: PacketBatch::default(),
        }
    }
}

impl PacketQueue<()> for OutboundPacketBatch {
    #[inline]
    fn is_empty(&self) -> bool {
        self.batch.is_empty()
    }

    #[inline]
    fn len(&self) -> usize {
        self.batch.len()
    }

    #[inline]
    fn push_pending(&mut self, packet: PendingPacket<()>) {
        self.batch
            .push(UdpPacket {
                data: packet.data,
                dst_addr: self.remote_addr.into(),
                ..Default::default()
            })
            .expect("spilled ciphertext fits encrypted packet batch");
    }
}

/// Unified spill state for Shadowsocks UDP batch sends. Keeping ciphertext,
/// metadata, deferred overflow, and preparation error together prevents queue
/// desynchronization and guarantees residual errors are never skipped.
pub(crate) struct SpillQueue<M, Q = VecDeque<PendingPacket<M>>> {
    pub(crate) packets: Q,
    pub(crate) deferred: Option<PendingPacket<M>>,
    pub(crate) preparation_error: Option<io::Error>,
}

impl<M, Q> SpillQueue<M, Q> {
    pub(crate) fn with_packets(packets: Q) -> Self {
        Self {
            packets,
            deferred: None,
            preparation_error: None,
        }
    }
}

impl<M, Q: Default> Default for SpillQueue<M, Q> {
    fn default() -> Self {
        Self::with_packets(Q::default())
    }
}

impl<M, Q: PacketQueue<M>> SpillQueue<M, Q> {
    #[inline]
    pub(crate) fn has_pending(&self) -> bool {
        !self.packets.is_empty() || self.deferred.is_some() || self.preparation_error.is_some()
    }

    #[inline]
    pub(crate) fn retain(&mut self, packet: PendingPacket<M>) {
        self.packets.push_pending(packet);
    }

    #[inline]
    pub(crate) fn finish(
        &mut self,
        deferred: Option<PendingPacket<M>>,
        error: Option<io::Error>,
    ) {
        self.deferred = deferred;
        self.preparation_error = error;
    }

    #[inline]
    pub(crate) fn promote_deferred(&mut self) -> bool {
        if self.packets.is_empty()
            && let Some(packet) = self.deferred.take()
        {
            self.packets.push_pending(packet);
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

struct ScratchEntry<M> {
    range: Range<usize>,
    dst_addr: SocketAddr,
    meta: M,
}

struct EncodedBatch<M> {
    entries: [Option<ScratchEntry<M>>; MAX_BATCH_PACKETS],
    encoded_count: usize,
    send_count: usize,
    dropped_prefix: usize,
    mtu_error: Option<io::Error>,
    prep_error: Option<io::Error>,
    deferred: Option<PendingPacket<M>>,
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

fn encode_batch_into<'a, C, M>(
    ctx: &mut C,
    packets: impl Iterator<Item = &'a UdpPacket>,
    dst: &mut BytesMut,
    existing_packets: usize,
    existing_bytes: usize,
    mtu: Option<usize>,
    max_packets: usize,
    mut encode: impl FnMut(&mut C, &UdpPacket, &mut BytesMut) -> FreshEncode<M>,
) -> EncodedBatch<M> {
    let mut entries: [Option<ScratchEntry<M>>; MAX_BATCH_PACKETS] = from_fn(|_| None);
    let mut encoded_count = 0usize;
    let mut send_count = 0usize;
    let mut dropped_prefix = 0usize;
    let mut mtu_error = None;
    let mut prep_error = None;
    let mut deferred = None;

    let remaining_slots = max_packets
        .min(MAX_BATCH_PACKETS)
        .saturating_sub(existing_packets);
    for packet in packets.take(remaining_slots) {
        let start = dst.len();
        match encode(ctx, packet, dst) {
            FreshEncode::Encoded { dst_addr, meta } => {
                let end = dst.len();
                if existing_packets + encoded_count > 0 && existing_bytes + end > MAX_BATCH_BYTES {
                    let data = Bytes::copy_from_slice(&dst[start..end]);
                    dst.truncate(start);
                    deferred = Some(PendingPacket { data, meta });
                    break;
                }
                let pkt_len = end - start;
                entries[encoded_count] = Some(ScratchEntry {
                    range: start..end,
                    dst_addr,
                    meta,
                });
                encoded_count += 1;
                if mtu.is_some_and(|mtu| pkt_len > mtu) {
                    if send_count == 0 {
                        mtu_error = Some(mtu_exceeded_error());
                    }
                    break;
                }
                send_count += 1;
            }
            FreshEncode::Skip => {
                dst.truncate(start);
                if existing_packets + encoded_count == 0 {
                    dropped_prefix += 1;
                } else {
                    break;
                }
            }
            FreshEncode::Error(error) => {
                dst.truncate(start);
                prep_error = Some(error);
                break;
            }
        }
    }

    EncodedBatch {
        entries,
        encoded_count,
        send_count,
        dropped_prefix,
        mtu_error,
        prep_error,
        deferred,
    }
}

fn pack_scratch_entries<M, Q: PacketQueue<M>>(
    scratch: &BytesMut,
    entries: &mut [Option<ScratchEntry<M>>],
    queue: &mut SpillQueue<M, Q>,
) {
    let Some(first) = entries.first() else {
        return;
    };
    let base = first.as_ref().expect("encoded suffix").range.start;
    let end = entries
        .last()
        .expect("non-empty suffix")
        .as_ref()
        .expect("encoded suffix")
        .range
        .end;
    debug_assert!(entries.windows(2).all(|pair| {
        pair[0].as_ref().expect("encoded suffix").range.end
            == pair[1].as_ref().expect("encoded suffix").range.start
    }));
    let packed = Bytes::copy_from_slice(&scratch[base..end]);
    for slot in entries.iter_mut() {
        let entry = slot.take().expect("encoded suffix");
        queue.retain(PendingPacket {
            data: packed.slice(entry.range.start - base..entry.range.end - base),
            meta: entry.meta,
        });
    }
}

/// Encode an outbound `batch` into an owned contiguous buffer and push the
/// resulting slices into `queue`, promoting any deferred packet first.
/// Callers must drain `queue.packets` first so deferred packet alignment with
/// the front of `batch` stays intact.
pub(crate) fn encode_outbound_batch_to_queue<C>(
    ctx: &mut C,
    batch: &PacketBatch,
    max_packets: usize,
    queue: &mut SpillQueue<(), OutboundPacketBatch>,
    mut encode: impl FnMut(&mut C, &UdpPacket, &mut BytesMut) -> io::Result<()>,
) {
    debug_assert!(
        queue.packets.is_empty(),
        "encode_outbound_batch_to_queue requires an empty queue"
    );
    let remote_addr = queue.packets.remote_addr;
    let mut packets = batch.packets();
    let mut existing_bytes = 0usize;
    if let Some(deferred) = queue.deferred.take() {
        existing_bytes = deferred.data.len();
        queue.packets.push_pending(deferred);
        packets
            .next()
            .expect("deferred ciphertext belongs to the first pending packet");
    }
    if existing_bytes >= MAX_BATCH_BYTES {
        return;
    }
    let existing_packets = queue.packets.len();
    let reserve_hint = batch
        .bytes()
        .saturating_add(batch.len() * 128)
        .min(MAX_BATCH_BYTES);
    let mut packed = BytesMut::with_capacity(reserve_hint);
    let mut encoded = encode_batch_into(
        ctx,
        packets,
        &mut packed,
        existing_packets,
        existing_bytes,
        None,
        max_packets,
        |ctx, packet, dst| match encode(ctx, packet, dst) {
            Ok(()) => FreshEncode::Encoded {
                dst_addr: remote_addr,
                meta: (),
            },
            Err(error) => FreshEncode::Error(error),
        },
    );
    debug_assert_eq!(encoded.dropped_prefix, 0);
    if encoded.encoded_count > 0 {
        let packed = packed.freeze();
        for slot in &mut encoded.entries[..encoded.encoded_count] {
            let entry = slot.take().expect("encoded entry");
            queue.retain(PendingPacket {
                data: packed.slice(entry.range),
                meta: (),
            });
        }
    }
    queue.finish(encoded.deferred, encoded.prep_error);
}

/// Encode up to `max_packets` from `batch` into the shared thread-local scratch
/// buffer, submit via `try_send`, and spill any unsent suffix into `queue`.
/// Returns `FreshSendOutcome::Ready` whenever progress or a non-WouldBlock
/// error should be reported immediately to the caller.
pub(crate) fn send_fresh_in_scratch<C, M, Q>(
    ctx: &mut C,
    batch: &PacketBatch,
    mtu: Option<usize>,
    max_packets: usize,
    queue: &mut SpillQueue<M, Q>,
    encode: impl FnMut(&mut C, &UdpPacket, &mut BytesMut) -> FreshEncode<M>,
    try_send: impl FnOnce(&[DatagramSlice<'_>]) -> io::Result<BatchResult>,
    mut on_sent: impl FnMut(&mut C, &M),
) -> FreshSendOutcome
where
    Q: PacketQueue<M>,
{
    with_send_scratch(|scratch| {
        let mut encoded =
            encode_batch_into(ctx, batch.packets(), scratch, 0, 0, mtu, max_packets, encode);

        if encoded.send_count == 0 {
            let result = if let Some(error) = encoded.mtu_error.or(encoded.prep_error) {
                BatchResult {
                    sent: encoded.dropped_prefix,
                    error: Some(error),
                    fatal: false,
                }
            } else {
                BatchResult::sent(encoded.dropped_prefix)
            };
            return FreshSendOutcome::Ready(result);
        }

        let mut slices = empty_datagram_slices();
        let SliceBuild::Ready(slice_count) = collect_datagram_slices(
            &mut slices,
            None,
            encoded.entries[..encoded.send_count].iter().map(|slot| {
                let slot = slot.as_ref().expect("encoded slice");
                (&scratch[slot.range.clone()], slot.dst_addr)
            }),
        ) else {
            unreachable!("MTU already checked during encoding")
        };
        debug_assert_eq!(slice_count, encoded.send_count);

        let mut result = match try_send(&slices[..slice_count]) {
            Ok(result) => result,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                pack_scratch_entries(scratch, &mut encoded.entries[..encoded.encoded_count], queue);
                queue.finish(encoded.deferred, encoded.prep_error);
                return if encoded.dropped_prefix > 0 {
                    FreshSendOutcome::Ready(BatchResult::sent(encoded.dropped_prefix))
                } else {
                    FreshSendOutcome::WouldBlock
                };
            }
            Err(error) => BatchResult::failed(error),
        };
        for slot in &encoded.entries[..result.sent] {
            on_sent(ctx, &slot.as_ref().expect("sent slice").meta);
        }
        let retain_start = result.sent + usize::from(result.error.is_some());
        if retain_start < encoded.encoded_count {
            pack_scratch_entries(
                scratch,
                &mut encoded.entries[retain_start..encoded.encoded_count],
                queue,
            );
        }
        // A preparation error belongs to the packet after the encoded prefix.
        // Report it only once every earlier packet has been accounted for.
        if retain_start == encoded.encoded_count
            && result.error.is_none()
            && encoded.deferred.is_none()
        {
            result.error = encoded.prep_error;
        } else {
            queue.finish(encoded.deferred, encoded.prep_error);
        }
        result.sent += encoded.dropped_prefix;
        FreshSendOutcome::Ready(result)
    })
}
