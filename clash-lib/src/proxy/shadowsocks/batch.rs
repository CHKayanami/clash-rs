use std::{
    cell::RefCell,
    collections::VecDeque,
    fmt,
    io,
    net::SocketAddr,
    ops::Range,
    task::{Context, Poll},
};

use arrayvec::ArrayVec;
use bytes::{Bytes, BytesMut};
use shadowsocks::net::UdpSocket;
use tracing::{debug, error};

use crate::proxy::{
    datagram::{
        UdpPacket,
        batch::{BatchResult, MAX_BATCH_BYTES, MAX_BATCH_PACKETS, PacketBatch},
    },
    utils::udp_batch::{self, DatagramSlice},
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
fn mtu_exceeded_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "encrypted UDP packet exceeds MTU",
    )
}

/// Callers must supply at least one queued packet.
/// A later oversized packet waits until the preceding packets have been sent.
pub(crate) fn poll_send_queued<'a>(
    socket: &mut UdpSocket,
    cx: &mut Context<'_>,
    items: impl Iterator<Item = (&'a [u8], SocketAddr)>,
) -> Poll<BatchResult> {
    let mtu = socket.mtu();
    let mut slices = ArrayVec::<_, MAX_BATCH_PACKETS>::new();
    for (payload, destination) in items.take(MAX_BATCH_PACKETS) {
        if mtu.is_some_and(|mtu| payload.len() > mtu) {
            if slices.is_empty() {
                return Poll::Ready(BatchResult::failed(mtu_exceeded_error()));
            }
            break;
        }
        slices.push(DatagramSlice { header: &[], payload, destination });
    }
    let ipv6 = match socket.local_is_ipv6() {
        Ok(ipv6) => ipv6,
        Err(error) => return Poll::Ready(BatchResult::failed(error)),
    };
    udp_batch::poll_send_batch(socket, ipv6, cx, &slices)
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
    fn push_pending(&mut self, packet: PendingPacket<M>);
}

impl<M> PacketQueue<M> for VecDeque<PendingPacket<M>> {
    #[inline]
    fn is_empty(&self) -> bool {
        self.is_empty()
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
    entries: ArrayVec<ScratchEntry<M>, MAX_BATCH_PACKETS>,
    send_count: usize,
    dropped_prefix: usize,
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
    mut encode: impl FnMut(&mut C, &UdpPacket, &mut BytesMut) -> FreshEncode<M>,
) -> EncodedBatch<M> {
    let mut entries = ArrayVec::new();
    let mut send_count = 0usize;
    let mut dropped_prefix = 0usize;
    let mut prep_error = None;
    let mut deferred = None;

    debug_assert!(existing_packets <= MAX_BATCH_PACKETS);
    let remaining_slots = MAX_BATCH_PACKETS - existing_packets;
    for packet in packets.take(remaining_slots) {
        let start = dst.len();
        match encode(ctx, packet, dst) {
            FreshEncode::Encoded { dst_addr, meta } => {
                let end = dst.len();
                if existing_packets + entries.len() > 0 && existing_bytes + end > MAX_BATCH_BYTES {
                    let data = Bytes::copy_from_slice(&dst[start..end]);
                    dst.truncate(start);
                    deferred = Some(PendingPacket { data, meta });
                    break;
                }
                let pkt_len = end - start;
                entries.push(ScratchEntry {
                    range: start..end,
                    dst_addr,
                    meta,
                });
                if mtu.is_some_and(|mtu| pkt_len > mtu) {
                    if send_count == 0 {
                        prep_error = Some(mtu_exceeded_error());
                    }
                    break;
                }
                send_count += 1;
            }
            FreshEncode::Skip => {
                dst.truncate(start);
                if existing_packets + entries.len() == 0 {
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
        send_count,
        dropped_prefix,
        prep_error,
        deferred,
    }
}

fn pack_scratch_entries<M, Q: PacketQueue<M>>(
    scratch: &BytesMut,
    entries: ArrayVec<ScratchEntry<M>, MAX_BATCH_PACKETS>,
    start: usize,
    queue: &mut SpillQueue<M, Q>,
) {
    let Some(first) = entries.get(start) else { return };
    // Encoding appends contiguously and rolls back failed/deferred packets.
    debug_assert!(entries.windows(2).all(|pair| pair[0].range.end == pair[1].range.start));
    debug_assert_eq!(scratch.len(), entries.last().unwrap().range.end);
    let base = first.range.start;
    let packed = Bytes::copy_from_slice(&scratch[base..]);
    for entry in entries.into_iter().skip(start) {
        queue.packets.push_pending(PendingPacket {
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
    let existing_packets = queue.packets.batch.len();
    let reserve_hint = batch
        .bytes()
        .saturating_add(batch.len() * 128)
        .min(MAX_BATCH_BYTES);
    let mut packed = BytesMut::with_capacity(reserve_hint);
    let encoded = encode_batch_into(
        ctx,
        packets,
        &mut packed,
        existing_packets,
        existing_bytes,
        None,
        |ctx, packet, dst| match encode(ctx, packet, dst) {
            Ok(()) => FreshEncode::Encoded {
                dst_addr: remote_addr,
                meta: (),
            },
            Err(error) => FreshEncode::Error(error),
        },
    );
    debug_assert_eq!(encoded.dropped_prefix, 0);
    if !encoded.entries.is_empty() {
        let packed = packed.freeze();
        for entry in encoded.entries {
            queue.packets.push_pending(PendingPacket {
                data: packed.slice(entry.range),
                meta: (),
            });
        }
    }
    queue.finish(encoded.deferred, encoded.prep_error);
}

/// Encode a batch into the shared thread-local scratch
/// buffer, submit via `try_send`, and spill any unsent suffix into `queue`.
/// Returns `FreshSendOutcome::Ready` whenever progress or a non-WouldBlock
/// error should be reported immediately to the caller.
pub(crate) fn send_fresh_in_scratch<C, M, Q>(
    ctx: &mut C,
    batch: &PacketBatch,
    mtu: Option<usize>,
    queue: &mut SpillQueue<M, Q>,
    encode: impl FnMut(&mut C, &UdpPacket, &mut BytesMut) -> FreshEncode<M>,
    try_send: impl FnOnce(&[DatagramSlice<'_>]) -> io::Result<BatchResult>,
    mut on_sent: impl FnMut(&mut C, &M),
) -> FreshSendOutcome
where
    Q: PacketQueue<M>,
{
    with_send_scratch(|scratch| {
        let encoded =
            encode_batch_into(ctx, batch.packets(), scratch, 0, 0, mtu, encode);

        if encoded.send_count == 0 {
            let result = if let Some(error) = encoded.prep_error {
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

        let mut slices = ArrayVec::<_, MAX_BATCH_PACKETS>::new();
        for entry in &encoded.entries[..encoded.send_count] {
            slices.push(DatagramSlice {
                header: &[],
                payload: &scratch[entry.range.clone()],
                destination: entry.dst_addr,
            });
        }

        let mut result = match try_send(&slices) {
            Ok(result) => result,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                pack_scratch_entries(scratch, encoded.entries, 0, queue);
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
            on_sent(ctx, &slot.meta);
        }
        let retain_start = result.sent + usize::from(result.error.is_some());
        let drained = retain_start == encoded.entries.len();
        if !drained {
            pack_scratch_entries(scratch, encoded.entries, retain_start, queue);
        }
        // A preparation error belongs to the packet after the encoded prefix.
        // Report it only once every earlier packet has been accounted for.
        if drained && result.error.is_none() && encoded.deferred.is_none() {
            result.error = encoded.prep_error;
        } else {
            queue.finish(encoded.deferred, encoded.prep_error);
        }
        result.sent += encoded.dropped_prefix;
        FreshSendOutcome::Ready(result)
    })
}
