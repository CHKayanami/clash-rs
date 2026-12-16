use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use arc_swap::ArcSwapOption;
use parking_lot::Mutex;
use tokio::sync::Notify;

mod guards {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use super::{BuildFailure, LifecycleSlot, SlotState};

    pub struct CloseGuard<'a, T> {
        slot: &'a LifecycleSlot<T>,
        armed: bool,
    }

    impl<'a, T> CloseGuard<'a, T> {
        pub fn new(slot: &'a LifecycleSlot<T>) -> Self {
            Self { slot, armed: true }
        }

        pub fn complete(mut self) {
            self.slot.active.store(None);
            {
                let mut inner = self.slot.inner.lock();
                inner.state = SlotState::Closed;
            }
            self.slot.close_count.fetch_add(1, Ordering::SeqCst);
            self.armed = false;
            self.slot.changed.notify_waiters();
        }
    }

    impl<T> Drop for CloseGuard<'_, T> {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            self.slot.active.store(None);
            {
                let mut inner = self.slot.inner.lock();
                match &mut inner.state {
                    // Eviction owns no resumable cleanup. Let queries rebuild.
                    SlotState::Evicting => inner.state = SlotState::Closed,
                    // Shutdown retains the resource for the next close caller.
                    SlotState::Closing { owner, .. } => *owner = false,
                    _ => unreachable!("close guard lost ownership"),
                }
            }
            self.slot.changed.notify_waiters();
        }
    }

    pub struct BuildGuard<'a, T> {
        slot: &'a LifecycleSlot<T>,
        generation: u64,
        armed: bool,
    }

    impl<'a, T> BuildGuard<'a, T> {
        pub fn new(slot: &'a LifecycleSlot<T>, generation: u64) -> Self {
            Self {
                slot,
                generation,
                armed: true,
            }
        }

        pub fn publish(mut self, value: T) -> Arc<T> {
            let value = Arc::new(value);
            {
                let mut inner = self.slot.inner.lock();
                inner.state = SlotState::Ready(Arc::clone(&value));
                self.slot.active.store(Some(Arc::clone(&value)));
            }
            self.armed = false;
            self.slot.changed.notify_waiters();
            value
        }

        pub fn fail(mut self, message: Arc<str>) {
            self.record_failure(message);
            self.armed = false;
        }

        fn record_failure(&self, message: Arc<str>) {
            self.slot.active.store(None);
            {
                let mut inner = self.slot.inner.lock();
                if matches!(
                    inner.state,
                    SlotState::Building { generation } if generation == self.generation
                ) {
                    inner.state = SlotState::Closed;
                    inner.last_failure = Some(BuildFailure {
                        generation: self.generation,
                        message,
                    });
                }
            }
            self.slot.changed.notify_waiters();
        }
    }

    impl<T> Drop for BuildGuard<'_, T> {
        fn drop(&mut self) {
            if self.armed {
                self.record_failure(Arc::from("transport initialization cancelled"));
            }
        }
    }
}

use guards::{BuildGuard, CloseGuard};

struct BuildFailure {
    generation: u64,
    message: Arc<str>,
}

enum SlotState<T> {
    Building { generation: u64 },
    Ready(Arc<T>),
    Evicting,
    Closing { value: Arc<T>, owner: bool },
    Closed,
}

struct SlotInner<T> {
    state: SlotState<T>,
    generation: u64,
    last_failure: Option<BuildFailure>,
}

pub struct LifecycleSlot<T> {
    active: ArcSwapOption<T>,
    inner: Mutex<SlotInner<T>>,
    changed: Notify,
    init_count: AtomicUsize,
    close_count: AtomicUsize,
}

impl<T> Default for LifecycleSlot<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> LifecycleSlot<T> {
    pub fn new() -> Self {
        Self {
            active: ArcSwapOption::new(None),
            inner: Mutex::new(SlotInner {
                state: SlotState::Closed,
                generation: 0,
                last_failure: None,
            }),
            changed: Notify::new(),
            init_count: AtomicUsize::new(0),
            close_count: AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    pub fn init_count(&self) -> usize {
        self.init_count.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub fn close_count(&self) -> usize {
        self.close_count.load(Ordering::SeqCst)
    }

    pub async fn acquire<F, Fut>(&self, build: F) -> anyhow::Result<Arc<T>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = anyhow::Result<T>>,
    {
        if let Some(ready) = self.active.load_full() {
            return Ok(ready);
        }

        let mut build = Some(build);
        let mut waited_generation = None;
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let action = {
                let mut inner = self.inner.lock();
                if let Some(generation) = waited_generation
                    && let Some(failure) = &inner.last_failure
                    && failure.generation == generation
                {
                    return Err(anyhow::anyhow!("{}", failure.message));
                }
                match &inner.state {
                    SlotState::Ready(value) => {
                        let value = Arc::clone(value);
                        self.active.store(Some(Arc::clone(&value)));
                        return Ok(value);
                    }
                    SlotState::Building { generation } => {
                        waited_generation = Some(*generation);
                        None
                    }
                    SlotState::Evicting | SlotState::Closing { .. } => None,
                    SlotState::Closed => {
                        inner.generation = inner.generation.wrapping_add(1);
                        let generation = inner.generation;
                        inner.state = SlotState::Building { generation };
                        self.init_count.fetch_add(1, Ordering::SeqCst);
                        tracing::debug!(
                            phase = "start",
                            "DNS transport initialization"
                        );
                        Some(generation)
                    }
                }
            };

            let Some(generation) = action else {
                notified.await;
                continue;
            };
            let guard = BuildGuard::new(self, generation);
            let initializer = build.take().ok_or_else(|| {
                anyhow::anyhow!("initializer was already consumed")
            })?;
            match initializer().await {
                Ok(value) => return Ok(guard.publish(value)),
                Err(error) => {
                    let message: Arc<str> = Arc::from(error.to_string());
                    guard.fail(Arc::clone(&message));
                    return Err(anyhow::anyhow!("{}", message));
                }
            }
        }
    }

    pub async fn close_if<F, Fut>(&self, expected: &Arc<T>, close: F)
    where
        F: FnOnce(Arc<T>) -> Fut,
        Fut: Future<Output = ()>,
    {
        let resource = {
            let mut inner = self.inner.lock();
            match &inner.state {
                SlotState::Ready(value) if Arc::ptr_eq(value, expected) => {
                    let value = Arc::clone(value);
                    inner.state = SlotState::Evicting;
                    self.active.store(None);
                    value
                }
                _ => return,
            }
        };
        let guard = CloseGuard::new(self);
        close(resource).await;
        guard.complete();
    }

    pub async fn close<F, Fut>(&self, close: F)
    where
        F: FnOnce(Arc<T>) -> Fut,
        Fut: Future<Output = ()>,
    {
        let mut close = Some(close);
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let resource = {
                let mut inner = self.inner.lock();
                match &mut inner.state {
                    SlotState::Ready(value) => {
                        let value = Arc::clone(value);
                        inner.state = SlotState::Closing {
                            value: Arc::clone(&value),
                            owner: true,
                        };
                        self.active.store(None);
                        Some(value)
                    }
                    SlotState::Closing { value, owner } if !*owner => {
                        *owner = true;
                        Some(Arc::clone(value))
                    }
                    SlotState::Building { .. } | SlotState::Closed => return,
                    SlotState::Evicting | SlotState::Closing { .. } => None,
                }
            };
            let Some(resource) = resource else {
                notified.await;
                continue;
            };
            let guard = CloseGuard::new(self);
            let close_resource = close.take().ok_or_else(|| {
                anyhow::anyhow!("close operation was already consumed")
            });
            if let Ok(close_resource) = close_resource {
                close_resource(resource).await;
            }
            guard.complete();
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::LifecycleSlot;

    #[tokio::test]
    async fn cancelled_shutdown_can_be_resumed() {
        use futures::poll;
        use std::future::pending;

        let slot = LifecycleSlot::new();
        let first = slot.acquire(|| async { Ok(1) }).await.unwrap();
        let mut closing = Box::pin(slot.close(|_| pending()));
        assert!(poll!(&mut closing).is_pending());
        drop(closing);
        let mut waiting = Box::pin(slot.acquire(|| async { Ok(2) }));
        assert!(poll!(&mut waiting).is_pending());
        slot.close(|old| async move { assert_eq!(*old, 1) }).await;
        assert_eq!(*waiting.await.unwrap(), 2);
        assert_eq!(Arc::strong_count(&first), 1);
    }

    #[tokio::test]
    async fn test_lifecycle_slot_fast_path_and_deduplication() {
        let slot = Arc::new(LifecycleSlot::<String>::new());
        let build_count = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..10 {
            let slot = Arc::clone(&slot);
            let build_count = Arc::clone(&build_count);
            handles.push(tokio::spawn(async move {
                slot.acquire(|| async {
                    build_count.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok("connected".to_string())
                })
                .await
            }));
        }

        for h in handles {
            let res = h.await.unwrap().unwrap();
            assert_eq!(*res, "connected");
        }

        // Only 1 build should have occurred (Singleflight)
        assert_eq!(build_count.load(Ordering::SeqCst), 1);
        assert_eq!(slot.init_count(), 1);

        // Fast-path test: acquiring again should return immediately without calling initializer
        let res = slot
            .acquire(|| async { panic!("Should hit fast-path!") })
            .await
            .unwrap();
        assert_eq!(*res, "connected");

        // Close test
        let closed = Arc::new(AtomicUsize::new(0));
        let closed_clone = Arc::clone(&closed);
        slot.close(|val| async move {
            assert_eq!(*val, "connected");
            closed_clone.fetch_add(1, Ordering::SeqCst);
        })
        .await;

        assert_eq!(closed.load(Ordering::SeqCst), 1);
        assert_eq!(slot.close_count(), 1);

        // Next acquire should trigger re-initialization
        let res = slot
            .acquire(|| async {
                build_count.fetch_add(1, Ordering::SeqCst);
                Ok("reconnected".to_string())
            })
            .await
            .unwrap();
        assert_eq!(*res, "reconnected");
        assert_eq!(build_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_lifecycle_close_during_building_does_not_abort_new_session() {
        let slot = Arc::new(LifecycleSlot::<String>::new());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (finish_tx, finish_rx) = tokio::sync::oneshot::channel();

        // Task 1: Starts building
        let slot_clone = Arc::clone(&slot);
        let builder = tokio::spawn(async move {
            slot_clone
                .acquire(|| async move {
                    let _ = started_tx.send(());
                    finish_rx.await.unwrap();
                    Ok("brand_new_session".to_string())
                })
                .await
        });

        // Wait until Task 1 has entered building state
        started_rx.await.unwrap();

        // Task 2: Calls close while slot is currently in Building state
        let slot_clone2 = Arc::clone(&slot);
        let closer = tokio::spawn(async move {
            slot_clone2
                .close(|_| async { panic!("Should not close building session!") })
                .await;
        });

        // Close should return immediately without blocking or waiting for building session
        tokio::time::timeout(Duration::from_millis(100), closer)
            .await
            .expect("close during Building state must return immediately")
            .unwrap();

        // Now let builder finish
        let _ = finish_tx.send(());
        let val = builder.await.unwrap().unwrap();
        assert_eq!(*val, "brand_new_session");

        // The session should still be active and usable, not killed by closer
        let current = slot
            .acquire(|| async { panic!("Should be Ready") })
            .await
            .unwrap();
        assert_eq!(*current, "brand_new_session");
    }
    #[tokio::test]
    async fn stale_failure_does_not_close_replacement() {
        let slot = LifecycleSlot::new();
        let old = slot.acquire(|| async { Ok(1) }).await.unwrap();
        slot.close_if(&old, |_| async {}).await;
        let new = slot.acquire(|| async { Ok(2) }).await.unwrap();
        slot.close_if(&old, |_| async {
            panic!("stale failure closed new session")
        })
        .await;
        let current = slot
            .acquire(|| async { panic!("replacement must survive") })
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&new, &current));
        assert_eq!(slot.close_count(), 1);
    }
}
