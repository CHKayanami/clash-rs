//! Coordinate cold misses without serializing reservations on warm sessions.

use parking_lot::Mutex;
use std::{
    future::Future,
    io,
    sync::{Arc, atomic::{AtomicUsize, Ordering}},
};
use tokio::sync::Notify;

use super::{AnyTlsClientSession, SessionPool};

#[derive(Default)]
pub(super) struct DialCoordinator {
    in_flight: Mutex<usize>,
    waiters: AtomicUsize,
    changed: Notify,
}

impl DialCoordinator {
    pub(super) fn wake_waiter(&self) {
        if self.waiters.load(Ordering::SeqCst) != 0 {
            self.changed.notify_one();
        }
    }
}

struct Waiter<'a>(&'a DialCoordinator);

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.0.waiters.fetch_sub(1, Ordering::SeqCst);
    }
}

struct DialGuard<'a> {
    pool: &'a SessionPool,
    completed: bool,
}

impl DialGuard<'_> {
    fn publish(mut self, session: &Arc<AnyTlsClientSession>) {
        let coord = &self.pool.inner.dials;
        let mut to_close = Vec::new();
        // The same lock protects admission. A carrier can never count as
        // both live and in flight in an admission decision.
        let (live, remaining) = {
            let mut active = coord.in_flight.lock();
            let live = self.pool.insert_session(session, &mut to_close);
            *active -= 1;
            self.completed = true;
            (live, *active)
        };
        self.pool.finish_publication(session, live.is_some(), to_close);

        let waiting = coord.waiters.load(Ordering::SeqCst);
        if waiting == 0 {
            return;
        }
        let config = self.pool.config();
        if remaining == 0 || live.is_none_or(|n| n >= config.max_connections) {
            coord.changed.notify_waiters();
        } else {
            let extra = config.max_streams_per_connection.saturating_sub(1);
            for _ in 0..extra.min(waiting) {
                coord.changed.notify_one();
            }
        }
    }
}

impl Drop for DialGuard<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let coord = &self.pool.inner.dials;
        let remaining = {
            let mut active = coord.in_flight.lock();
            *active -= 1;
            *active
        };
        // One failed or cancelled dial frees at most one dial position.
        let extra = self.pool.config().max_streams_per_connection.saturating_sub(1);
        if coord.waiters.load(Ordering::SeqCst) > remaining.saturating_mul(extra) {
            coord.changed.notify_one();
        }
    }
}

impl SessionPool {
    pub(in crate::proxy::anytls) async fn reserve_or_dial<F>(
        &self,
        dial: impl FnOnce() -> F,
    ) -> io::Result<Arc<AnyTlsClientSession>>
    where
        F: Future<Output = io::Result<Arc<AnyTlsClientSession>>>,
    {
        let coord = &self.inner.dials;
        let config = self.config();
        let extra = config.max_streams_per_connection.saturating_sub(1);
        loop {
            // A completed dial may wake many callers at the connection cap.
            // They can reserve concurrently without the coordination mutex.
            if let Some(session) = self.reserve() {
                return Ok(session);
            }
            let changed = coord.changed.notified();
            tokio::pin!(changed);
            let waiter = {
                let mut active = coord.in_flight.lock();
                // Register before checking capacity. Neither a slot release nor
                // a completed dial can be missed between the check and await.
                coord.waiters.fetch_add(1, Ordering::SeqCst);
                let waiter = Waiter(coord);
                changed.as_mut().enable();
                let live = match self.reserve_or_live_count() {
                    Ok(session) => return Ok(session),
                    Err(live) => live,
                };
                // Count after the scan. A woken caller can leave the wait set
                // and take the last free slot while we scan. Counting it
                // twice would start a redundant dial. Include our own request.
                let waiting = coord.waiters.load(Ordering::SeqCst);
                let needs_capacity = waiting > active.saturating_mul(extra);
                let can_grow = live.saturating_add(*active) < config.max_connections;
                if *active == 0 || (needs_capacity && can_grow) {
                    *active += 1;
                    break;
                }
                waiter
            };
            changed.await;
            drop(waiter);
        }

        let guard = DialGuard { pool: self, completed: false };
        let session = dial().await?;
        // The dialling caller owns the first slot before the session is visible.
        if !session.try_reserve_stream(1) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected, "AnyTLS closed during setup",
            ));
        }
        guard.publish(&session);
        Ok(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{
        AnyStream, anytls::{padding::PaddingFactory, pool::SessionPoolConfig},
    };
    use futures::poll;
    use std::{future::pending, task::Poll};
    use tokio::io::duplex;

    #[tokio::test]
    async fn unavailable_session_reopens_dial_capacity() {
        for hard_close in [true, false] {
            let pool = SessionPool::new(SessionPoolConfig {
                max_connections: 2,
                max_streams_per_connection: 1,
                ..Default::default()
            });
            let (client, _server) = duplex(4096);
            let session = AnyTlsClientSession::new(
                AnyStream::new(client), "secret", PaddingFactory::default_factory(),
            ).await.unwrap();
            assert!(session.try_reserve_stream(1));
            pool.add_session(session.clone()).await;
            let mut slow = Box::pin(pool.reserve_or_dial(pending));
            assert!(poll!(&mut slow).is_pending());
            let mut waiting = Box::pin(pool.reserve_or_dial(|| async {
                Err(io::ErrorKind::ConnectionRefused.into())
            }));
            assert!(poll!(&mut waiting).is_pending());
            if hard_close {
                session.mark_closed();
            } else {
                session.begin_graceful_close();
            }
            assert!(matches!(poll!(&mut waiting), Poll::Ready(Err(_))));
            session.release_reserved_stream();
        }
    }

    #[tokio::test]
    async fn published_session_does_not_consume_two_dial_positions() {
        let pool = SessionPool::new(SessionPoolConfig {
            max_connections: 3,
            max_streams_per_connection: 1,
            ..Default::default()
        });
        let mut slow = Box::pin(pool.reserve_or_dial(pending));
        assert!(poll!(&mut slow).is_pending());
        let (client, _server) = duplex(4096);
        let session = AnyTlsClientSession::new(
            AnyStream::new(client), "secret", PaddingFactory::default_factory(),
        ).await.unwrap();
        let published = pool.reserve_or_dial(|| async { Ok(session.clone()) })
            .await.unwrap();
        assert!(Arc::ptr_eq(&session, &published));
        assert_eq!(pool.session_stream_counts(), [1]);
        assert_eq!(*pool.inner.dials.in_flight.lock(), 1);
        let mut waiting = Box::pin(pool.reserve_or_dial(|| async {
            Err(io::ErrorKind::ConnectionRefused.into())
        }));
        assert!(matches!(poll!(&mut waiting), Poll::Ready(Err(_))));
        session.release_reserved_stream();
    }

    #[tokio::test]
    async fn cancellation_and_failure_pass_dial_to_next_waiter() {
        let pool = SessionPool::new(SessionPoolConfig {
            max_connections: 1,
            ..Default::default()
        });
        let mut blocked = Box::pin(pool.reserve_or_dial(pending));
        assert!(poll!(&mut blocked).is_pending());
        let request = || pool.reserve_or_dial(|| async {
            Err(io::ErrorKind::ConnectionRefused.into())
        });
        let mut cancelled = Box::pin(request());
        let mut first = Box::pin(request());
        let mut second = Box::pin(request());
        assert!(poll!(&mut cancelled).is_pending());
        assert!(poll!(&mut first).is_pending());
        assert!(poll!(&mut second).is_pending());
        drop(blocked);
        drop(cancelled);
        assert!(matches!(poll!(&mut first), Poll::Ready(Err(_))));
        assert!(matches!(poll!(&mut second), Poll::Ready(Err(_))));
        assert_eq!(*pool.inner.dials.in_flight.lock(), 0);
        assert_eq!(pool.inner.dials.waiters.load(Ordering::SeqCst), 0);
    }
}
