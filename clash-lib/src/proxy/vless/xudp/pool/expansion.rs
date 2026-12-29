//! Optional expansion must never hold a usable child behind a slow dial.
use super::XudpPool;
use crate::proxy::{
    AnyStream,
    utils::{
        dial_coordinator::{DialCoordinator, DialPermit},
        dial_trace::PooledRoute,
    },
};
use parking_lot::Mutex;
use std::{
    future::Future,
    io,
    mem,
    sync::{Arc, atomic::Ordering},
};
use tokio::time::{Duration, Instant, timeout};
use tokio_util::sync::CancellationToken;
use tracing::debug;

pub(super) const COOLDOWN: Duration = Duration::from_secs(3);
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Expansion {
    cooldown_until: Mutex<Option<Instant>>,
    stop: Mutex<CancellationToken>,
}

impl Expansion {
    pub(super) fn cooling_down(&self) -> bool {
        let mut deadline = self.cooldown_until.lock();
        let Some(until) = *deadline else { return false };
        if Instant::now() < until {
            return true;
        }
        *deadline = None;
        false
    }

    pub(super) fn failed(&self) {
        *self.cooldown_until.lock() = Some(Instant::now() + COOLDOWN);
    }

    pub(super) fn reset(&self) {
        *self.cooldown_until.lock() = None;
    }

    fn token(&self) -> CancellationToken {
        self.stop.lock().clone()
    }

    /// Cancel currently running background expansions while keeping the pool
    /// usable if it is later re-selected.
    pub(super) fn cancel_active(&self) {
        let prev = mem::replace(&mut *self.stop.lock(), CancellationToken::new());
        prev.cancel();
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn cooldown_expires_at_deadline() {
    use tokio::time::advance;

    let expansion = Expansion::default();
    expansion.failed();
    assert!(expansion.cooling_down());
    advance(COOLDOWN).await;
    assert!(!expansion.cooling_down());
    assert!(expansion.cooldown_until.lock().is_none());
}

impl XudpPool {
    pub(super) fn continue_expansion(
        self: &Arc<Self>,
        permit: DialPermit<&DialCoordinator>,
        dial: impl Future<Output = io::Result<(AnyStream, PooledRoute)>> + Send + 'static,
    ) {
        let stop = self.inner.expansion.token();
        if !self.inner.keep_idle.load(Ordering::SeqCst) {
            return;
        }
        let permit = permit.into_owned(&self.inner.dials);
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let result = tokio::select! {
                biased;
                _ = stop.cancelled() => return,
                result = timeout(SETUP_TIMEOUT, dial) => result,
            };
            let Some(pool) = weak.upgrade() else { return };
            let result = result
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))
                .and_then(|dial| dial);
            let (stream, route) = match result {
                Ok(pair) => pair,
                Err(error) => {
                    pool.inner.expansion.failed();
                    debug!("XUDP background expansion failed: {error}");
                    return;
                }
            };
            if !pool.inner.keep_idle.load(Ordering::SeqCst) || !route.current() {
                return;
            }
            // The initiating child already reused a warm carrier. All slots
            // of this one are available when it becomes visible.
            let carrier = pool.new_carrier(stream, route);
            permit.publish(
                pool.inner.max_carriers,
                pool.inner.max_streams_per_carrier,
                || pool.inner.insert_carrier(&carrier),
                |live, old| pool.finish_publication(&carrier, live.is_some(), old),
            );
        });
    }
}
