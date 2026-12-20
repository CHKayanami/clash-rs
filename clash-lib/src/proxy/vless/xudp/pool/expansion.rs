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
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::time::{Duration, Instant, timeout};
use tokio_util::sync::CancellationToken;
use tracing::debug;

pub(super) const COOLDOWN: Duration = Duration::from_secs(3);
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct Expansion {
    // Initialized lazily on first failure inside an active runtime so
    // `XudpPool::new` stays runtime-independent and fast paths avoid reading
    // the clock when no cooldown is active.
    clock_origin: OnceLock<Instant>,
    // Milliseconds since `clock_origin` until which optional expansion is
    // suppressed. `0` means no cooldown is active.
    cooldown_until_ms: AtomicU64,
    stop: Mutex<CancellationToken>,
}

impl Default for Expansion {
    fn default() -> Self {
        Self {
            clock_origin: OnceLock::new(),
            cooldown_until_ms: AtomicU64::new(0),
            stop: Mutex::new(CancellationToken::new()),
        }
    }
}

impl Expansion {
    fn now_ms(&self) -> u64 {
        let origin = self.clock_origin.get_or_init(Instant::now);
        origin.elapsed().as_millis().min(u64::MAX as u128) as u64
    }

    #[inline]
    pub(super) fn cooling_down(&self) -> bool {
        let until = self.cooldown_until_ms.load(Ordering::Acquire);
        if until == 0 {
            return false;
        }
        let now = self.now_ms();
        if now < until {
            return true;
        }
        // Clear only the expired deadline we observed. A concurrent failure
        // may already have installed a new one.
        match self.cooldown_until_ms.compare_exchange(
            until, 0, Ordering::AcqRel, Ordering::Acquire,
        ) {
            Ok(_) => false,
            Err(current) => current > now,
        }
    }

    pub(super) fn failed(&self) {
        let until = self
            .now_ms()
            .saturating_add(COOLDOWN.as_millis() as u64)
            .max(1);
        self.cooldown_until_ms.store(until, Ordering::Release);
    }

    pub(super) fn reset(&self) {
        self.cooldown_until_ms.store(0, Ordering::Release);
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
async fn expired_cooldown_restores_clock_free_fast_path() {
    use tokio::time::advance;

    let expansion = Expansion::default();
    expansion.failed();
    advance(COOLDOWN).await;
    assert!(!expansion.cooling_down());
    assert_eq!(expansion.cooldown_until_ms.load(Ordering::Acquire), 0);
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
