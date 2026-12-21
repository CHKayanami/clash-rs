//! Readiness is coalesced per association; only the owner drains the queue.
use std::{collections::VecDeque, sync::{Arc, Weak, atomic::{AtomicBool, AtomicU64, Ordering}}};
use super::EntryKey;
use parking_lot::Mutex;
use futures::task::{ArcWake, AtomicWaker};

#[derive(Default)]
pub(super) struct Queue {
    ids: Mutex<VecDeque<Arc<Ready>>>,
    nonempty: AtomicBool,
    pub waker: AtomicWaker,
}
pub(super) struct Ready {
    pub key: EntryKey,
    queued: AtomicBool,
    generation: AtomicU64,
    live: AtomicBool,
    queue: Weak<Queue>,
}
impl Ready {
    pub fn new(key: EntryKey, queue: &Arc<Queue>) -> Arc<Self> {
        Arc::new(Self { key, queued: AtomicBool::new(false), generation: AtomicU64::new(0), live: AtomicBool::new(true), queue: Arc::downgrade(queue) })
    }
    pub fn generation(&self) -> u64 { self.generation.load(Ordering::Acquire) }
    pub fn mark_dequeued(&self) {
        // Pair AcqRel RMW with schedule()'s swap(true, AcqRel) so concurrent
        // wakeups cannot be reordered past reading generation().
        self.queued.swap(false, Ordering::AcqRel);
    }
    pub fn schedule(self: &Arc<Self>) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        if self.live.load(Ordering::Acquire) && let Some(queue) = self.queue.upgrade()
            && !self.queued.swap(true, Ordering::AcqRel) {
            {
                let mut ids = queue.ids.lock();
                let was_empty = ids.is_empty();
                ids.push_back(self.clone());
                // Publish under the queue lock so a concurrent drain cannot
                // clear the flag after this insertion has been published.
                if was_empty { queue.nonempty.store(true, Ordering::Release); }
            }
            queue.waker.wake();
        }
    }
    pub fn close(&self) { self.live.store(false, Ordering::Release); }
}
impl ArcWake for Ready {
    fn wake_by_ref(this: &Arc<Self>) { this.schedule(); }
}
impl Queue {
    pub fn drain_into(&self, dst: &mut VecDeque<Arc<Ready>>) -> usize {
        if self.is_empty() { return 0; }
        let mut ids = self.ids.lock();
        let count = ids.len();
        dst.append(&mut ids);
        self.nonempty.store(false, Ordering::Release);
        count
    }
    pub fn is_empty(&self) -> bool { !self.nonempty.load(Ordering::Acquire) }
}
