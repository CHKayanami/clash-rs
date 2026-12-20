//! Coordinate concurrent cold-miss dials without serializing warm reuse.
//!
//! Callers check for an already-available pooled carrier outside the
//! coordinator. Only when a cold miss or scale-out decision is needed do they
//! enter [`DialCoordinator::acquire`], which serializes admission and
//! publication under a short synchronous lock without holding any lock across
//! `.await`.

use parking_lot::Mutex;
use std::{
    convert::Infallible,
    future::{Future, pending, poll_fn},
    ops::Deref,
    task::Poll,
    sync::{Arc, atomic::{AtomicU64, AtomicUsize, Ordering}},
};
use tokio::sync::Notify;
#[cfg(test)]
use tokio::sync::oneshot;

#[derive(Default)]
pub(crate) struct DialCoordinator {
    /// Serializes cold-path admission, in-flight counter mutations, and
    /// carrier publication so a carrier never counts as both live and in flight.
    gate: Mutex<()>,
    in_flight: AtomicUsize,
    waiters: AtomicUsize,
    /// Incremented whenever `notify_waiters()` broadcasts to all parked callers
    /// so woken callers can distinguish a broadcast from a single-waiter handoff.
    broadcast_epoch: AtomicU64,
    changed: Notify,
    #[cfg(test)]
    before_wait_gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
}

/// Snapshot and demand helpers passed to the admission callback while holding
/// the coordinator's short synchronous lock.
#[derive(Clone, Copy)]
pub(crate) struct Admission<'a> {
    coord: &'a DialCoordinator,
    in_flight: usize,
}

impl Admission<'_> {
    /// Current number of in-flight dials.
    #[inline]
    pub(crate) fn in_flight(self) -> usize {
        self.in_flight
    }

    /// Number of callers currently in the cold-path admission / wait loop,
    /// including this caller. Call after scanning the pool so a woken caller
    /// that already left the wait set and took a warm slot is not counted twice.
    #[inline]
    pub(crate) fn waiting(self) -> usize {
        self.coord.waiters.load(Ordering::SeqCst)
    }

    /// Whether the pool still has room for another connection when counting
    /// both live carriers and in-flight dials.
    #[inline]
    pub(crate) fn can_grow(self, live: usize, max_connections: usize) -> bool {
        live.saturating_add(self.in_flight) < max_connections
    }

    /// Whether current waiting demand exceeds the spare stream capacity
    /// expected from in-flight dials.
    ///
    /// Each in-flight dial serves its own dialing caller first, leaving
    /// `extra_per_dial` spare slots for waiting callers.
    #[inline]
    pub(crate) fn needs_capacity(self, extra_per_dial: usize) -> bool {
        self.waiting() > self.in_flight.saturating_mul(extra_per_dial)
    }

    /// Standard on-demand scale-out admission rule: dial when nothing is in
    /// flight or waiting demand exceeds in-flight spare capacity, while under
    /// `max_connections`.
    #[inline]
    pub(crate) fn should_dial(
        self,
        live: usize,
        max_connections: usize,
        extra_per_dial: usize,
    ) -> bool {
        self.can_grow(live, max_connections)
            && (self.in_flight == 0 || self.needs_capacity(extra_per_dial))
    }
}

/// Decision returned by a pool's admission callback under the coordinator lock.
pub(crate) enum DialDecision<T, E, D = Infallible> {
    /// A warm carrier was obtained; leave the coordinator without dialing.
    Ready(T),
    /// Start a new dial; the coordinator increments `in_flight` and returns a
    /// [`DialPermit`].
    Dial,
    /// Wait for an in-flight dial or slot release, then re-evaluate.
    Wait,
    /// Recheck admission at this deadline even if no dial completes.
    WaitUntil(D),
    /// Pool cannot make progress (e.g. hard capacity limit reached); return
    /// immediately.
    Exhausted(E),
}

/// Result returned by [`DialCoordinator::acquire`].
pub(crate) enum AcquireOutcome<'a, T> {
    /// Reuse an existing carrier (no dial permit held).
    Ready(T),
    /// Caller owns one in-flight dial slot and must either publish or drop it.
    Dial(DialPermit<&'a DialCoordinator>),
}

struct Waiter<'a>(&'a DialCoordinator);

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.0.waiters.fetch_sub(1, Ordering::SeqCst);
    }
}

/// RAII guard representing one in-flight dial slot.
///
/// Dropping the permit without calling [`DialPermit::publish`] releases the
/// in-flight slot and wakes at most one waiting caller if remaining in-flight
/// capacity no longer covers waiting demand.
pub(crate) struct DialPermit<C: Deref<Target = DialCoordinator>> {
    coord: C,
    extra_per_dial: usize,
    completed: bool,
}

impl DialPermit<&DialCoordinator> {
    /// Move the same reservation to a background dial without an admission gap.
    pub(crate) fn into_owned(
        mut self,
        owner: &Arc<DialCoordinator>,
    ) -> DialPermit<Arc<DialCoordinator>> {
        assert!(std::ptr::eq(self.coord, owner.as_ref()));
        self.completed = true;
        DialPermit {
            coord: owner.clone(),
            extra_per_dial: self.extra_per_dial,
            completed: false,
        }
    }
}

impl<C: Deref<Target = DialCoordinator>> DialPermit<C> {
    /// Atomically publish a newly dialed carrier and release this in-flight
    /// dial slot under the same lock used for admission.
    ///
    /// `wake_capacity` is the actual remaining stream capacity available on
    /// the newly published carrier (which may exceed the admission scale-out
    /// threshold `extra_per_dial`, e.g. H2Mux `min_streams` vs `max_streams`).
    ///
    /// `insert` runs under the coordinator lock and returns `(live, payload)`,
    /// where `live` is `Some(live_count)` if the carrier was accepted into the
    /// pool or `None` if rejected (e.g. stale route or pool already full).
    /// `after_unlock` runs after releasing the coordinator lock and before
    /// waking waiters.
    pub(crate) fn publish<R>(
        mut self,
        max_connections: usize,
        wake_capacity: usize,
        insert: impl FnOnce() -> (Option<usize>, R),
        after_unlock: impl FnOnce(Option<usize>, R),
    ) {
        let (live, remaining, payload) = {
            let _guard = self.coord.gate.lock();
            let (live, payload) = insert();
            let remaining = self.coord.in_flight.fetch_sub(1, Ordering::SeqCst) - 1;
            self.completed = true;
            (live, remaining, payload)
        };
        after_unlock(live, payload);
        self.coord.notify_after_publish(
            live,
            remaining,
            max_connections,
            self.extra_per_dial,
            wake_capacity,
        );
    }
}

impl<C: Deref<Target = DialCoordinator>> Drop for DialPermit<C> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let remaining = {
            let _guard = self.coord.gate.lock();
            self.coord.in_flight.fetch_sub(1, Ordering::SeqCst) - 1
        };
        // One failed or cancelled dial frees at most one dial position.
        if self.coord.waiters.load(Ordering::SeqCst)
            > remaining.saturating_mul(self.extra_per_dial)
        {
            self.coord.changed.notify_one();
        }
    }
}

impl DialCoordinator {
    /// Current number of in-flight dials (lock-free atomic read).
    #[inline]
    pub(crate) fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }

    /// Whether any caller is currently waiting in the admission queue.
    #[inline]
    pub(crate) fn has_waiters(&self) -> bool {
        self.waiters.load(Ordering::SeqCst) != 0
    }

    #[cfg(test)]
    pub(crate) fn waiters(&self) -> usize {
        self.waiters.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn set_before_wait_gate_for_test(
        &self,
        entered_tx: oneshot::Sender<()>,
        resume_rx: oneshot::Receiver<()>,
    ) {
        *self.before_wait_gate.lock() = Some((entered_tx, resume_rx));
    }

    /// Wake a single waiter when a warm slot is released or a carrier retires.
    #[inline]
    pub(crate) fn wake_waiter(&self) {
        if self.waiters.load(Ordering::SeqCst) != 0 {
            self.changed.notify_one();
        }
    }

    fn notify_after_publish(
        &self,
        live: Option<usize>,
        remaining: usize,
        max_connections: usize,
        extra_per_dial: usize,
        wake_capacity: usize,
    ) {
        let waiting = self.waiters.load(Ordering::SeqCst);
        if waiting == 0 {
            return;
        }
        // If the published carrier delivers less capacity than the admission
        // estimate `extra_per_dial`, remaining in-flight dials may no longer
        // cover queued waiters. Wake just enough waiters to re-evaluate
        // scale-out while the pool still has room to grow.
        let scale_wakes = match live {
            Some(n) => {
                let room =
                    max_connections.saturating_sub(n.saturating_add(remaining));
                let covered = wake_capacity
                    .saturating_add(remaining.saturating_mul(extra_per_dial));
                let unmet = waiting.saturating_sub(covered);
                if room > 0 && unmet > 0 {
                    unmet.div_ceil(extra_per_dial.saturating_add(1)).min(room)
                } else {
                    0
                }
            }
            None => 0,
        };
        let wake_count = wake_capacity.saturating_add(scale_wakes);
        if remaining == 0 || live.is_none_or(|n| n >= max_connections) {
            self.broadcast();
        } else {
            self.wake_available(wake_count);
        }
    }

    fn broadcast(&self) {
        self.broadcast_epoch.fetch_add(1, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    pub(crate) fn wake_available(&self, wake_count: usize) {
        let waiting = self.waiters.load(Ordering::SeqCst);
        if waiting == 0 { return; }
        if wake_count >= waiting {
            self.broadcast();
        } else {
            for _ in 0..wake_count {
                self.changed.notify_one();
            }
        }
    }

    /// Coordinate acquisition with an unlocked fast path and a serialized
    /// cold-path admission loop without holding any lock across `.await`.
    ///
    /// `try_fast` runs outside the coordinator lock both on initial entry and
    /// immediately after waking from a notification, so a batch of woken
    /// callers can reserve warm capacity concurrently without contending on the
    /// coordinator mutex.
    ///
    /// `decide` executes while holding the short synchronous coordinator lock
    /// and must not block on I/O or `.await`. Cleanup work collected during the
    /// scan (such as closing evicted carriers) runs in `after_scan` after the
    /// coordinator lock is released.
    pub(crate) fn acquire<'a, T, E, C>(
        &'a self,
        extra_per_dial: usize,
        try_fast: impl FnMut() -> Option<T>,
        decide: impl FnMut(Admission<'_>) -> (DialDecision<T, E>, C),
        after_scan: impl FnMut(C),
    ) -> impl Future<Output = Result<AcquireOutcome<'a, T>, E>> {
        self.acquire_with_timer(
            extra_per_dial, try_fast, decide, after_scan,
            |_: Infallible| pending(),
        )
    }

    // Keep the timer future out of the state machine for untimed callers.
    pub(crate) async fn acquire_with_timer<'a, T, E, C, D, F: Future<Output = ()>>(
        &'a self,
        extra_per_dial: usize,
        mut try_fast: impl FnMut() -> Option<T>,
        mut decide: impl FnMut(Admission<'_>) -> (DialDecision<T, E, D>, C),
        mut after_scan: impl FnMut(C),
        timer: impl Fn(D) -> F,
    ) -> Result<AcquireOutcome<'a, T>, E> {
        let mut wait_epoch: Option<u64> = None;
        loop {
            if let Some(value) = try_fast() {
                // Only relay if we were woken by a single-waiter handoff rather
                // than a broadcast; broadcast already woke all parked callers.
                if let Some(epoch) = wait_epoch
                    && self.broadcast_epoch.load(Ordering::SeqCst) == epoch
                    && self.in_flight.load(Ordering::SeqCst) == 0
                {
                    self.wake_waiter();
                }
                return Ok(AcquireOutcome::Ready(value));
            }
            let changed = self.changed.notified();
            tokio::pin!(changed);
            let mut deadline = None;
            let (waiter, cleanup, result) = {
                let _guard = self.gate.lock();
                let active = self.in_flight.load(Ordering::SeqCst);
                // Register before scanning so neither a slot release nor a
                // completed dial can be missed between the check and await.
                self.waiters.fetch_add(1, Ordering::SeqCst);
                let waiter = Waiter(self);
                changed.as_mut().enable();
                let epoch_now = self.broadcast_epoch.load(Ordering::SeqCst);
                let single_woke = wait_epoch.is_some_and(|e| e == epoch_now);

                let (decision, cleanup) = decide(Admission {
                    coord: self,
                    in_flight: active,
                });
                match decision {
                    DialDecision::Ready(value) => {
                        let relay = active == 0 && single_woke;
                        drop(waiter);
                        (
                            None,
                            cleanup,
                            Some((Ok(AcquireOutcome::Ready(value)), relay)),
                        )
                    }
                    DialDecision::Dial => {
                        self.in_flight.store(active + 1, Ordering::SeqCst);
                        drop(waiter);
                        let permit = DialPermit {
                            coord: self,
                            extra_per_dial,
                            completed: false,
                        };
                        (
                            None,
                            cleanup,
                            Some((Ok(AcquireOutcome::Dial(permit)), false)),
                        )
                    }
                    DialDecision::Exhausted(err) => {
                        let relay = active == 0 && single_woke;
                        drop(waiter);
                        (None, cleanup, Some((Err(err), relay)))
                    }
                    DialDecision::Wait | DialDecision::WaitUntil(_) => {
                        if let DialDecision::WaitUntil(until) = decision {
                            deadline = Some(until);
                        }
                        wait_epoch = Some(epoch_now);
                        (Some(waiter), cleanup, None)
                    }
                }
            };

            after_scan(cleanup);

            if let Some((outcome, relay)) = result {
                // If no dial is in flight and this caller consumed a handoff
                // wakeup without starting a replacement dial, pass the baton
                // to the next waiter so it cannot stall indefinitely.
                if relay {
                    self.wake_waiter();
                }
                return outcome;
            }

            #[cfg(test)]
            {
                let gate = self.before_wait_gate.lock().take();
                if let Some((entered_tx, resume_rx)) = gate {
                    let _ = entered_tx.send(());
                    let _ = resume_rx.await;
                }
            }

            // Poll the notification first so a simultaneous handoff keeps
            // its relay semantics. A timeout alone never consumes a handoff.
            let timer = deadline.map(&timer);
            tokio::pin!(timer);
            let notified = poll_fn(move |cx| {
                if changed.as_mut().poll(cx).is_ready() {
                    Poll::Ready(true)
                } else if let Some(t) = timer.as_mut().as_pin_mut() {
                    t.poll(cx).map(|_| false)
                } else {
                    Poll::Pending
                }
            }).await;
            if !notified { wait_epoch = None; }
            drop(waiter);
        }
    }
}

#[cfg(test)]
#[path = "dial_coordinator_tests.rs"]
mod tests;
