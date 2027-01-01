//! Readiness is coalesced per association; only the owner drains the queue.
use std::{collections::VecDeque, mem::swap, sync::{Arc, Weak, atomic::{AtomicBool, AtomicU64, Ordering}}};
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
        if self.live.load(Ordering::Acquire)
            && !self.queued.swap(true, Ordering::AcqRel)
            && let Some(queue) = self.queue.upgrade()
        {
            let mut ids = queue.ids.lock();
            ids.push_back(self.clone());
            if ids.len() == 1 {
                queue.nonempty.store(true, Ordering::Release);
            }
            drop(ids);
            queue.waker.wake();
        }
    }
    pub fn close(&self) { self.live.store(false, Ordering::Release); }
}
impl ArcWake for Ready {
    fn wake_by_ref(this: &Arc<Self>) { this.schedule(); }
}
impl Queue {
    #[cfg(test)]
    pub fn len(&self) -> usize { self.ids.lock().len() }

    pub fn refill(&self, external: &mut VecDeque<Arc<Ready>>) {
        if !external.is_empty() || self.is_empty() { return; }
        let mut ids = self.ids.lock();
        swap(external, &mut *ids);
        self.nonempty.store(false, Ordering::Release);
    }
    pub fn is_empty(&self) -> bool { !self.nonempty.load(Ordering::Acquire) }
}
