use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;

use super::{lifecycle::LifecycleSlot, retry::ConnectionFailure};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CloseReason {
    Stale,
    Failed,
    Shutdown,
}

impl CloseReason {
    pub(super) fn grace(self) -> Duration {
        match self {
            Self::Shutdown => Duration::from_millis(100),
            Self::Stale | Self::Failed => Duration::ZERO,
        }
    }
}

pub(super) trait ReusableSession {
    fn is_closed(&self) -> bool;

    fn connection_failed(&self, _error: &anyhow::Error) -> bool {
        self.is_closed()
    }

    fn retire(&self, reason: CloseReason) -> impl Future<Output = ()> + Send;
}

impl<S> LifecycleSlot<S> {
    pub(super) async fn acquire_live<Fut>(
        &self,
        build: impl Fn() -> Fut,
    ) -> anyhow::Result<Arc<S>>
    where
        S: ReusableSession,
        Fut: Future<Output = anyhow::Result<S>>,
    {
        let session = self.acquire(&build).await?;
        if !session.is_closed() {
            return Ok(session);
        }
        self.close_if(&session, |old| async move {
            old.retire(CloseReason::Stale).await;
        })
        .await;
        self.acquire(build).await
    }

    pub(super) async fn exchange_on(
        &self,
        session: &Arc<S>,
        label: &str,
        limit: Duration,
        exchange: impl Future<Output = anyhow::Result<Vec<u8>>>,
    ) -> anyhow::Result<Vec<u8>>
    where
        S: ReusableSession,
    {
        let result = timeout(limit, exchange).await.unwrap_or_else(|_| {
            Err(anyhow::anyhow!("{label} timed out after {limit:?}"))
        });
        self.finish_exchange(session, result).await
    }

    // A late error from an old connection must not evict its replacement.
    pub(super) async fn finish_exchange(
        &self,
        session: &Arc<S>,
        result: anyhow::Result<Vec<u8>>,
    ) -> anyhow::Result<Vec<u8>>
    where
        S: ReusableSession,
    {
        match result {
            Err(error) if session.connection_failed(&error) => {
                self.close_if(session, |old| async move {
                    old.retire(CloseReason::Failed).await;
                })
                .await;
                Err(ConnectionFailure(error).into())
            }
            other => other,
        }
    }

    pub(super) async fn close_session(&self)
    where
        S: ReusableSession,
    {
        self.close(|session| async move {
            session.retire(CloseReason::Shutdown).await;
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Session(AtomicBool);

    impl ReusableSession for Session {
        fn is_closed(&self) -> bool {
            self.0.load(Ordering::Relaxed)
        }

        async fn retire(&self, _: CloseReason) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_eviction_releases_waiters_and_the_old_session() {
        use futures::poll;
        use std::future::pending;

        struct Blocked;
        impl ReusableSession for Blocked {
            fn is_closed(&self) -> bool { true }

            async fn retire(&self, _: CloseReason) {
                pending().await
            }
        }

        for stale in [true, false] {
            let slot = LifecycleSlot::new();
            let first = slot.acquire(|| async { Ok(Blocked) }).await.unwrap();
            let old = Arc::downgrade(&first);
            let mut eviction = Box::pin(async {
                if stale {
                    let _ = slot.acquire_live(|| async { Ok(Blocked) }).await;
                } else {
                    let error = Err(anyhow::anyhow!("lost connection"));
                    let _ = slot.finish_exchange(&first, error).await;
                }
            });
            assert!(poll!(&mut eviction).is_pending());
            let mut waiting = Box::pin(slot.acquire(|| async { Ok(Blocked) }));
            assert!(poll!(&mut waiting).is_pending());
            drop(eviction);
            drop(first);
            assert!(old.upgrade().is_none());
            timeout(Duration::from_secs(1), waiting).await.unwrap().unwrap();
            assert_eq!(slot.init_count(), 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_only_retries_a_closed_session() {
        use std::future::pending;

        let slot = LifecycleSlot::new();
        let session = slot.acquire(|| async { Ok(Session(AtomicBool::new(false))) })
            .await.unwrap();
        for closed in [false, true] {
            let error = slot.exchange_on(&session, "test", Duration::from_secs(1), async {
                session.0.store(closed, Ordering::Relaxed);
                pending().await
            }).await.unwrap_err();
            assert_eq!(error.is::<ConnectionFailure>(), closed);
            assert_eq!(slot.close_count(), usize::from(closed));
        }
    }

    #[tokio::test]
    async fn stale_session_is_replaced_once_even_with_a_late_error() {
        let slot = LifecycleSlot::new();
        let build = || async { Ok(Session(AtomicBool::new(false))) };
        let first = slot.acquire_live(build).await.unwrap();
        first.0.store(true, Ordering::Relaxed);
        let next = slot.acquire_live(build).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &next));

        let error = slot
            .finish_exchange(&first, Err(anyhow::anyhow!("connection lost")))
            .await
            .unwrap_err();
        assert!(error.is::<ConnectionFailure>());
        let current = slot.acquire_live(build).await.unwrap();
        assert!(Arc::ptr_eq(&next, &current));
        assert_eq!(slot.init_count(), 2);
        slot.close_session().await;
        assert!(current.is_closed());
    }
}
