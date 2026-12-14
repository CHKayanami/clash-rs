//! Owner-local UDP I/O. Each ready association gets one send and receive batch;
//! a whole relay future is never polled inside the device task.
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::proxy::direct::recv::ReceiveSlots;
mod ready;
mod entries;
mod upload;
use entries::Entries;
use upload::Uploads;
pub(in crate::app::dispatcher::udp::association) mod session;
use std::{collections::{BTreeMap, HashSet, VecDeque}, future::Future, io, pin::Pin,
    sync::Arc, task::{Context, Poll}};
use futures::{future::poll_fn, task::waker_ref};
use tokio::{sync::mpsc, task::unconstrained};
use tracing::warn;
use ready::{Queue, Ready};
use bytes::Bytes;
use tokio::time::Instant;
use session::Session;
use super::{BorrowedUdpReply, DirectReply, Upload};
use crate::proxy::datagram::batch::{MAX_BATCH_PACKETS, MAX_BATCH_BYTES};

const ASSOCIATIONS: usize = 32;
const FRAMES: usize = 256;
const BYTES: usize = 1024 * 1024;
const PENDING_FRAMES: usize = 512;
const PENDING_BYTES: usize = 4 * 1024 * 1024;
struct Entry {
    session: Session, ready: Arc<Ready>, output_queued: bool,
    output_frames: usize, output_bytes: usize, upload_head: usize, upload_tail: usize, control_generation: Option<u64>, local_queued: bool, compact_queued: bool, serviced: u64,
}
pub(crate) struct Engine {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    receive_slots: ReceiveSlots,
    incoming: mpsc::UnboundedReceiver<Session>,
    entries: Entries,
    ingress: Uploads,
    ready: Arc<Queue>,
    external: VecDeque<Arc<Ready>>,
    outputs: VecDeque<u64>,
    local: VecDeque<u64>,
    compact: VecDeque<u64>,
    blocked: BTreeMap<u64, Arc<Ready>>,
    pending_uploads: HashSet<u64>,
    received: bool,
    output_blocked: bool,
    pending_bytes: usize,
    pending_frames: usize,
    mtu: Option<usize>,
}
#[derive(Clone)]
pub(in crate::app::dispatcher::udp::association) struct Sender { channel: mpsc::UnboundedSender<Session>, offload: bool }

pub(super) fn channel(mtu: Option<usize>) -> (Sender, Engine) {
    let (sender, incoming) = mpsc::unbounded_channel();
    (Sender { channel: sender, offload: mtu.is_some() }, Engine { #[cfg(any(target_os = "linux", target_os = "android"))] receive_slots: Default::default(), incoming, entries: Entries::default(), ingress: Uploads::new(), ready: Arc::default(),
        external: VecDeque::new(), outputs: VecDeque::new(), local: VecDeque::new(), compact: VecDeque::new(), blocked: BTreeMap::new(), pending_uploads: HashSet::new(), received: false, output_blocked: false, pending_bytes: 0, pending_frames: 0, mtu })
}
impl Sender {
    // Each queued registration owns an association-capacity permit.
    pub fn offload(&self) -> bool { self.offload }
    pub fn install(&self, session: Session) -> io::Result<()> {
        self.channel.send(session).map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}
impl Engine {
    pub(crate) fn set_output_blocked(&mut self, blocked: bool) { self.output_blocked = blocked; }
    pub(crate) fn received_in_pass(&self) -> bool { self.received }
    pub(crate) fn has_reply(&self) -> bool { self.pending_frames > 0 }
    fn track_upload(&mut self, id: u64) {
        if self.entries.get(&id).is_some_and(|entry| entry.session.has_buffered_upload()) {
            self.pending_uploads.insert(id);
        } else { self.pending_uploads.remove(&id); }
    }
    fn schedule_local(&mut self, id: u64) {
        if let Some(entry) = self.entries.get_mut(&id) && !entry.local_queued {
            entry.local_queued = true; self.local.push_back(id);
        }
    }
    pub(crate) fn mtu(&self) -> Option<usize> { self.mtu }
    pub(crate) fn poll(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        self.poll_with_mode(cx, now, None)
    }
    pub(crate) fn poll_with_output(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        transmit: &mut dyn FnMut(&[BorrowedUdpReply<'_>]) -> io::Result<usize>,
    ) -> bool {
        self.poll_with_mode(cx, now, Some(transmit))
    }
    fn poll_with_mode(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        transmit: Option<&mut dyn FnMut(&[BorrowedUdpReply<'_>]) -> io::Result<usize>>,
    ) -> bool {
        // Only this explicitly bounded step bypasses Tokio's task budget. The
        // surrounding TUN loop keeps its own budget and visits every stage.
        let mut transmit = transmit;
        let mut step = unconstrained(poll_fn(|cx| Poll::Ready(self.poll_bounded(cx, now, &mut transmit))));
        match Pin::new(&mut step).poll(cx) {
            Poll::Ready(progress) => progress,
            Poll::Pending => unreachable!("bounded UDP step is synchronous"),
        }
    }
    fn receive_available(&self) -> bool {
        !self.output_blocked && self.pending_bytes < PENDING_BYTES && self.pending_frames < PENDING_FRAMES
    }
    fn poll_bounded(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        transmit: &mut Option<&mut dyn FnMut(&[BorrowedUdpReply<'_>]) -> io::Result<usize>>,
    ) -> bool {
        self.received = false;
        let inline = transmit.is_some();
        self.ready.waker.register(cx.waker());
        let mut progress = false;
        for index in 0..ASSOCIATIONS {
            match self.incoming.poll_recv(cx) {
                Poll::Ready(Some(session)) => {
                    progress = true;
                    if index + 1 == ASSOCIATIONS && !inline { cx.waker().wake_by_ref(); }
                    let id = session.id;
                    let session = match session.rebind_to_current_runtime() {
                        Ok(session) => session,
                        Err(error) => {
                            warn!(id, "failed to rebind direct UDP session to TUN runtime: {error}");
                            continue;
                        }
                    };
                    let ready = Ready::new(id, &self.ready);
                    self.entries.insert(id, Entry { session, ready, output_queued: false, output_frames: 0, output_bytes: 0, upload_head: usize::MAX, upload_tail: usize::MAX, control_generation: None, local_queued: false, compact_queued: false, serviced: 0 });
                    self.schedule_local(id);
                },
                _ => break,
            }
        }
        if self.receive_available() {
            for _ in 0..ASSOCIATIONS {
                let Some((_, ready)) = self.blocked.pop_first() else { break; };
                self.schedule_local(ready.id);
            }
        }
        self.ready.drain_into(&mut self.external);
        // Requeued sessions belong to the next pass, even when this pass
        // started with only external readiness events.
        let mut local_left = self.local.len();
        let visits = (local_left + self.external.len()).min(ASSOCIATIONS);
        let (mut frames, mut bytes) = (0, 0);
        let mut receive_paused = false;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let mut queue_reply = |_: &[BorrowedUdpReply<'_>]| Ok(0);
        for index in 0..visits {
            if frames >= FRAMES || bytes >= BYTES { break; }
            let (id, local) = if local_left > 0 && (index % 2 == 0 || self.external.is_empty()) {
                local_left -= 1;
                (self.local.pop_front().expect("local UDP work"), true)
            } else if let Some(ready) = self.external.pop_front() {
                ready.mark_dequeued();
                (ready.id, false)
            } else {
                break;
            };
            let receive = !receive_paused && self.receive_available();
            let Some(entry) = self.entries.get_mut(&id) else { continue; };
            let generation = entry.ready.generation();
            if !local && (entry.local_queued || generation == entry.serviced) { continue; }
            // Events arriving after this snapshot remain eligible next pass.
            entry.serviced = generation;
            entry.local_queued = false;
            let wake = waker_ref(&entry.ready);
            let mut local = Context::from_waker(&wake);
            let before = entry.session.replies.len();
            let checked = entry.control_generation == Some(generation);
            let work = entry.session.poll(
                &mut local,
                receive,
                checked,
                now,
                #[cfg(any(target_os = "linux", target_os = "android"))]
                (
                    (FRAMES - frames).min(PENDING_FRAMES.saturating_sub(self.pending_frames)),
                    (BYTES - bytes).min(PENDING_BYTES.saturating_sub(self.pending_bytes)),
                    &mut self.receive_slots,
                ),
                #[cfg(any(target_os = "linux", target_os = "android"))]
                transmit.as_deref_mut().unwrap_or(&mut queue_reply),
            );
            if inline && entry.session.replies.len() > before {
                // A partial direct write leaves a suffix for the queued writer.
                // Keep servicing uploads and timers without receiving another batch.
                receive_paused = true;
            }
            entry.control_generation = Some(generation);
            self.received |= work.received;
            frames += work.frames; bytes += work.bytes; progress |= work.progress;
            if work.close { self.remove(id); continue; }
            for reply in entry.session.replies.iter().skip(before) {
                if !reply.compact && !entry.compact_queued {
                    entry.compact_queued = true; self.compact.push_back(id);
                }
                self.pending_bytes += reply.group.packet.data.len(); self.pending_frames += 1;
            }
            if !entry.session.replies.is_empty() && !entry.output_queued {
                self.outputs.push_back(id); entry.output_queued = true;
            }
            if !receive && entry.session.replies.is_empty() {
                self.blocked.insert(id, entry.ready.clone());
            }
            self.track_upload(id);
            if work.again { self.schedule_local(id); }
        }
        if !inline
            && (!self.local.is_empty()
                || !self.external.is_empty()
                || !self.ready.is_empty()
                || (self.receive_available() && !self.blocked.is_empty()))
        {
            cx.waker().wake_by_ref();
        }
        progress
    }
    pub(crate) fn take_reply(&mut self) -> Option<DirectReply> {
        while let Some(id) = self.outputs.pop_front() {
            let Some(entry) = self.entries.get_mut(&id) else {
                continue;
            };
            let reply = entry.session.replies.pop_front().expect("UDP reply frame");
            let len = reply.group.packet.data.len();
            self.pending_bytes -= len; self.pending_frames -= 1;
            entry.output_frames += 1; entry.output_bytes += len;
            if entry.session.replies.is_empty() {
                entry.output_queued = false; entry.output_frames = 0; entry.output_bytes = 0;
                self.schedule_local(id);
            } else if entry.output_frames < MAX_BATCH_PACKETS && entry.output_bytes < MAX_BATCH_BYTES {
                // Keep a transport batch contiguous so native TUN UDP GSO can
                // coalesce it. Rotate at the frame/byte limit to preserve fairness.
                self.outputs.push_front(id);
            } else {
                entry.output_frames = 0; entry.output_bytes = 0; self.outputs.push_back(id);
            }
            return Some(reply);
        }
        None
    }
    pub(crate) fn needs_poll(&self) -> bool {
        !self.local.is_empty()
            || !self.external.is_empty()
            || !self.ready.is_empty()
            || (self.receive_available() && !self.blocked.is_empty())
    }
    pub(crate) fn compact_pending(&mut self) {
        for id in &self.pending_uploads {
            if let Some(entry) = self.entries.get_mut(id) { entry.session.compact_pending(); }
        }
        // Only output owners are visited, bounded by the pending-frame budget.
        while let Some(id) = self.compact.pop_front() {
            if let Some(entry) = self.entries.get_mut(&id) {
                entry.compact_queued = false;
                for reply in &mut entry.session.replies {
                    let data = &mut reply.group.packet.data;
                    if !reply.compact && !data.is_unique() {
                        *data = Bytes::copy_from_slice(data);
                    }
                    reply.compact = true;
                }
            }
        }
    }
    fn remove(&mut self, id: u64) {
        if let Some(entry) = self.entries.remove(&id) {
            entry.ready.close();
            for reply in &entry.session.replies {
                self.pending_bytes -= reply.group.packet.data.len(); self.pending_frames -= 1;
            }
        }
        self.pending_uploads.remove(&id);
        self.blocked.remove(&id);
    }
}

#[cfg(test)]
mod tests;
