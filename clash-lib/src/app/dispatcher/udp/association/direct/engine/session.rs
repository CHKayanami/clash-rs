//! One bounded step, never an async forwarding loop. Policy state is shared
//! with ordinary proxy associations; only packet transport differs.
#[cfg(any(target_os = "linux", target_os = "android"))]
use {
    std::mem::MaybeUninit,
    crate::proxy::direct::recv::{MAX_GRO_PACKETS, ReceiveSlots},
    tracing::debug,
    bytes::BytesMut,
    super::super::BorrowedUdpReply,
    crate::proxy::datagram::batch::MAX_BATCH_PACKETS,
};
use std::{io, sync::Arc, collections::VecDeque, num::NonZeroU16, task::{Context, Poll}};
use futures::future::BoxFuture;
use bytes::Bytes;
use tokio::{sync::mpsc, time::Instant};
use crate::proxy::{AnyOutboundDatagram, datagram::{UdpPacket, segments::DatagramSegments,
    batch::{DatagramBatch, PacketBatch, MAX_DIRECT_BATCH_PACKETS}}};
pub(in crate::app::dispatcher::udp::association::direct::engine) mod borrowed;
use super::super::super::{Outgoing, DirectLifetime, state::AssociationState, task::DirectState};
use super::super::DirectReply;

#[cfg(any(target_os = "linux", target_os = "android"))]
const DIRECT_DRAIN_BATCHES: usize = 4;
#[cfg(any(target_os = "linux", target_os = "android"))]
const DIRECT_DRAIN_BYTES: usize = 256 * 1024;
#[cfg(any(target_os = "linux", target_os = "android"))]
const SMALL_REPLY_BYTES: usize = 2048;

#[cfg(any(target_os = "linux", target_os = "android"))]
fn retain_replies(
    queue: &mut VecDeque<DirectReply>,
    replies: &[BorrowedUdpReply<'_>],
    original: &[usize],
    user: Option<&Arc<str>>,
    freeze: &mut dyn FnMut(usize) -> Bytes,
) {
    // Bound what the last queued datagram can retain from a shared allocation.
    for (batch, indices) in replies.chunks(MAX_BATCH_PACKETS).zip(original.chunks(MAX_BATCH_PACKETS)) {
        let small_bytes = batch.iter().filter(|reply| reply.payload.len() <= SMALL_REPLY_BYTES)
            .map(|reply| reply.payload.len()).sum();
        let mut small = BytesMut::with_capacity(small_bytes);
        for reply in batch.iter().filter(|reply| reply.payload.len() <= SMALL_REPLY_BYTES) {
            small.extend_from_slice(reply.payload);
        }
        let small = small.freeze();
        let mut offset = 0;
        for (reply, index) in batch.iter().zip(indices) {
            let len = reply.payload.len();
            let compact = len <= SMALL_REPLY_BYTES;
            let data = if compact {
                let data = small.slice(offset..offset + len);
                offset += len;
                data
            } else {
                freeze(*index)
            };
            let packet = UdpPacket {
                data, src_addr: reply.src.into(), dst_addr: reply.dst.into(),
                inbound_user: user.cloned(),
            };
            let group = DatagramSegments { packet, size: reply.size };
            queue.push_back(DirectReply { group, compact });
        }
    }
}

pub(in crate::app::dispatcher::udp::association) struct Session {
    pub id: u64,
    pub direct: Arc<DirectState>,
    datagram: AnyOutboundDatagram,
    state: AssociationState,
    cold: mpsc::Receiver<Outgoing>,
    sending: PacketBatch,
    aggregate: Option<(DatagramSegments, usize)>,
    deferred: Option<UdpPacket>,
    pub replies: VecDeque<DirectReply>,
    received: Vec<DatagramSegments>,
    closed: BoxFuture<'static, ()>,
    _lifetime: DirectLifetime,
}
#[derive(Default)]
pub(super) struct Work { pub frames: usize, pub bytes: usize, pub progress: bool, pub close: bool, pub again: bool }
impl Work {
    fn merge(&mut self, next: Self) {
        self.frames += next.frames; self.bytes += next.bytes;
        self.progress |= next.progress; self.close |= next.close; self.again |= next.again;
    }
}
impl Session {
    pub fn new(id: u64, mut datagram: AnyOutboundDatagram, state: AssociationState,
        cold: mpsc::Receiver<Outgoing>, closed: BoxFuture<'static, ()>, lifetime: DirectLifetime, offload: bool,
    ) -> Self {
        if offload { datagram.enable_udp_offload(); }
        let direct = lifetime.direct_state();
        Self { id, direct, datagram, state, cold, sending: PacketBatch::with_limit(MAX_DIRECT_BATCH_PACKETS), aggregate: None, deferred: None,
            replies: VecDeque::new(), received: Vec::new(), closed, _lifetime: lifetime }
    }
    pub(super) fn rebind_to_current_runtime(mut self) -> io::Result<Self> {
        self.datagram = self.datagram.rebind_to_current_runtime()?;
        self.state.rebind_timer();
        Ok(self)
    }
    fn can_upload(&self, segmentation: Option<u16>) -> bool {
        // Never accept ahead of the route owner's buffered first burst.
        self.aggregate.is_none() && (segmentation.is_none() || self.sending.is_empty())
            && !self.sending.is_full() && self.deferred.is_none() && self.cold.is_empty()
    }
    pub fn upload(&mut self, outgoing: Outgoing, segmentation: Option<u16>, now: Instant) -> bool {
        if !self.can_upload(segmentation) { return false; }
        if let Some(packet) = self.state.outgoing(outgoing, now) {
            if let Some(size) = segmentation.and_then(NonZeroU16::new) {
                self.aggregate = Some((DatagramSegments { packet, size: Some(size) }, 0));
                return true;
            }
            if let Err(packet) = self.sending.push(packet) { self.deferred = Some(packet); }
        }
        true
    }
    pub(super) fn has_buffered_upload(&self) -> bool {
        self.aggregate.is_some() || !self.sending.is_empty() || self.deferred.is_some()
    }
    pub(super) fn has_upload(&self) -> bool {
        self.aggregate.is_some() || !self.sending.is_empty() || self.deferred.is_some() || !self.cold.is_empty()
    }
    pub(super) fn upload_full(&self) -> bool { self.sending.is_full() || self.deferred.is_some() }
    pub(super) fn compact_pending(&mut self) {
        // Only retained sends copy: a successful synchronous batch releases
        // its shared TUN receive storage without allocating per datagram.
        for packet in self.sending.packets_mut() { compact(packet); }
        if let Some(packet) = &mut self.deferred { compact(packet); }
        if let Some((group, _)) = &mut self.aggregate { compact(&mut group.packet); }
    }
    pub(super) fn has_aggregate(&self) -> bool { self.aggregate.is_some() }
    pub(super) fn poll_control(&mut self, cx: &mut Context<'_>) -> bool {
        self.closed.as_mut().poll(cx).is_pending() && self.state.poll_control(cx)
    }
    pub(super) fn poll(&mut self, cx: &mut Context<'_>, receive: bool, checked: bool, now: Instant,
        #[cfg(any(target_os = "linux", target_os = "android"))] receive_budget: (usize, usize, &mut ReceiveSlots),
        #[cfg(any(target_os = "linux", target_os = "android"))] transmit: &mut dyn FnMut(&[BorrowedUdpReply<'_>]) -> io::Result<usize>,
    ) -> Work {
        // The engine may skip control only when no event has advanced this
        // session's readiness generation since the previous control poll.
        if !checked && !self.poll_control(cx) { return Work { close: true, ..Work::default() }; }
        let mut work = if checked && !self.has_upload() { Work::default() } else { self.poll_send(cx, now) };
        if work.close { return work; }
        if receive && self.replies.is_empty() {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if let Some(native) = self.datagram.native_udp() {
                let (frame_budget, byte_budget, slots) = receive_budget;
                let frame_budget = frame_budget.saturating_sub(work.frames);
                let byte_budget = byte_budget.saturating_sub(work.bytes).min(DIRECT_DRAIN_BYTES);
                let mut frames = 0usize;
                let mut batches = 0usize;
                let mut drained_bytes = 0usize;
                let mut stop = false;
                let mut pending = false;
                while batches < DIRECT_DRAIN_BATCHES && frames < frame_budget
                    && drained_bytes < byte_budget
                {
                    let mut batch_progress = false;
                    match native.poll_recv_borrowed_in(cx, slots, frame_budget - frames, |packets, freeze| {
                        let mut mapped = [const { MaybeUninit::<BorrowedUdpReply<'_>>::uninit() }; MAX_GRO_PACKETS];
                        let mut orig_indices = [0usize; MAX_GRO_PACKETS];
                        let (mapped_count, batch_bytes) = self.state.map_received_batch(
                            packets,
                            now,
                            &mut mapped,
                            &mut orig_indices,
                        );
                        work.frames += packets.len();
                        frames += packets.len();
                        work.bytes += batch_bytes;
                        drained_bytes += batch_bytes;
                        batch_progress = true;
                        if mapped_count == 0 {
                            return;
                        }
                        // SAFETY: `map_received_batch` initialized `mapped[..mapped_count]`.
                        let mapped = unsafe {
                            std::slice::from_raw_parts(
                                mapped.as_ptr().cast::<BorrowedUdpReply<'_>>(),
                                mapped_count,
                            )
                        };
                        let sent = match transmit(mapped) {
                            Ok(sent) => sent,
                            Err(error) => {
                                debug!("direct UDP borrowed write failed, queuing batch: {error}");
                                0
                            }
                        };
                        if sent < mapped_count {
                            stop = true;
                            retain_replies(&mut self.replies, &mapped[sent..],
                                &orig_indices[sent..mapped_count], self.state.user(), freeze);
                        }
                    }) {
                        Poll::Ready(Some(_)) => {
                            batches += 1;
                            work.progress |= batch_progress;
                            if stop || !self.replies.is_empty() {
                                if self.replies.is_empty() { work.again = true; }
                                break;
                            }
                        }
                        Poll::Ready(None) => {
                            work.close = true;
                            break;
                        }
                        Poll::Pending => {
                            pending = true;
                            break;
                        }
                    }
                }
                if !work.close && !pending && !stop && self.replies.is_empty() {
                    work.again = true;
                }
                return work;
            }
            match self.datagram.poll_recv_segments(cx, &mut self.received) {
                Poll::Ready(Some(())) => {
                    for mut group in self.received.drain(..) {
                        work.frames += 1; work.bytes += group.packet.data.len();
                        if self.state.map_received(&mut group.packet, now) {
                            self.replies.push_back(DirectReply { group, compact: false });
                        }
                    }
                    work.progress = true;
                    if self.replies.is_empty() { work.again = true; }
                },
                Poll::Ready(None) => work.close = true,
                Poll::Pending => {},
            }
        }
        work
    }
    pub(super) fn poll_send(&mut self, cx: &mut Context<'_>, now: Instant) -> Work {
        let mut work = Work::default();
        if let Some((group, offset)) = &mut self.aggregate {
            if let Poll::Ready(result) = self.datagram.poll_send_segments(cx, group, *offset) {
                assert!(result.bytes > 0 || result.error.is_some(), "UDP aggregate send made no progress");
                *offset += result.bytes;
                work.frames += 1; work.bytes += result.bytes; work.progress = true;
                if result.bytes > 0 { self.state.sent_part(result.bytes, now); }
                if let Some(error) = result.error {
                    *offset += result.failed;
                    if !self.state.send_error(error) || result.fatal { work.close = true; return work; }
                }
                if *offset >= group.packet.data.len() {
                    self.aggregate = None; self.state.finish_send();
                }
                if self.has_upload() { work.again = true; }
            }
            return work;
        }
        if let Some(packet) = self.deferred.take() && let Err(packet) = self.sending.push(packet) {
            self.deferred = Some(packet);
        }
        for _ in 0..MAX_DIRECT_BATCH_PACKETS {
            if self.sending.is_full() || self.deferred.is_some() { break; }
            match self.cold.poll_recv(cx) {
                Poll::Ready(Some(outgoing)) => if let Some(packet) = self.state.outgoing(outgoing, now)
                    && let Err(packet) = self.sending.push(packet) { self.deferred = Some(packet); },
                Poll::Ready(None) => { work.close = true; return work; },
                Poll::Pending => break,
            }
        }
        if !self.sending.is_empty() && let Poll::Ready(result) = self.datagram.poll_send_batch(cx, &mut self.sending) {
            assert!(result.sent > 0 || result.error.is_some(), "DIRECT UDP send made no progress");
            self.state.sent_batch((0..result.sent).map(|_| {
                let bytes = self.sending.complete(); work.bytes += bytes; bytes
            }), now);
            work.frames += result.sent;
            // Accounting is combined per consecutive flow, including actual
            // prefix completion when the socket only accepts part of a batch.

            if let Some(error) = result.error {
                self.sending.complete(); work.frames += 1;
                if !self.state.sent(Err(error), now) || result.fatal { work.close = true; return work; }
            }
            work.progress = true;
            // A short syscall result need not register write readiness.
            if !self.sending.is_empty() || self.deferred.is_some() || !self.cold.is_empty() {
                work.again = true;
            }
        }
        work
    }
}

fn compact(packet: &mut UdpPacket) {
    // try_into_mut is deliberately avoided: payloads may share a receive slab.
    if !packet.data.is_unique() { packet.data = Bytes::copy_from_slice(&packet.data); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn pending_small_replies_share_compact_storage_and_only_large_replies_freeze() {
        let src = "192.0.2.1:80".parse().unwrap();
        let dst = "192.0.2.2:10000".parse().unwrap();
        let large = Bytes::from(vec![1; SMALL_REPLY_BYTES + 1]);
        let size = NonZeroU16::new(1200);
        let replies = [
            BorrowedUdpReply { src, dst, payload: b"first", size: None },
            BorrowedUdpReply { src, dst, payload: &large, size },
            BorrowedUdpReply { src, dst, payload: b"", size: None },
            BorrowedUdpReply { src, dst, payload: b"last", size: None },
        ];
        let mut pending = VecDeque::new();
        retain_replies(&mut pending, &replies, &[1, 3, 5, 7], None, &mut |index| {
            assert_eq!(index, 3);
            large.clone()
        });
        assert_eq!(pending.len(), 4);
        let first = &pending[0].group.packet.data;
        let last = &pending[3].group.packet.data;
        assert_eq!(&first[..], b"first");
        assert_eq!(&last[..], b"last");
        assert_eq!(first.as_ptr().wrapping_add(first.len()), last.as_ptr());
        assert!(pending[0].compact && pending[2].compact && pending[3].compact);
        assert!(pending[2].group.packet.data.is_empty());
        assert!(!pending[1].compact);
        assert_eq!(pending[1].group.size, size);
        assert_eq!(pending[1].group.packet.data.as_ptr(), large.as_ptr());
    }

    #[test]
    fn retained_payload_releases_shared_slab_and_is_not_copied_again() {
        let slab = Bytes::from(vec![0x5a; 128 * 1024]);
        let mut packet = UdpPacket { data: slab.slice(100..200), ..Default::default() };
        let shared = packet.data.as_ptr();
        compact(&mut packet);
        assert_ne!(packet.data.as_ptr(), shared);
        assert_eq!(packet.data.as_ref(), &[0x5a; 100]);
        let compacted = packet.data.as_ptr();
        compact(&mut packet);
        assert_eq!(packet.data.as_ptr(), compacted);
        assert_eq!(&slab[100..200], &[0x5a; 100]);
    }
}
