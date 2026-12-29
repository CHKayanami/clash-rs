use std::{
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwapOption;
use tokio::{sync::Mutex, time::{Instant, error::Elapsed, timeout_at}};

use super::{
    lease::{LeaseState, Release},
    quic_stream::{QUIC_HALF_CLOSED_DRAIN_GRACE, QuicUploadGrace},
};

/// One reusable QUIC connection per handler. Only cache misses take the lock.
pub(crate) struct ConnectionCache<C: CachedConnection> {
    slot: Arc<ArcSwapOption<C>>,
    keep_idle: Arc<AtomicBool>,
    reconnect: Mutex<()>,
}

/// The weak slot lets a close callback remove its own connection without
/// keeping the handler alive. A retired entry cannot be revived by reselecting.
pub(crate) struct CacheEntry<C> {
    slot: Weak<ArcSwapOption<C>>,
    keep_idle: Arc<AtomicBool>,
    retired: AtomicBool,
    leases: LeaseState,
    pub upload_grace: QuicUploadGrace,
}

impl<C> CacheEntry<C> {
    fn new(slot: Weak<ArcSwapOption<C>>, keep_idle: Arc<AtomicBool>) -> Self {
        Self {
            slot,
            keep_idle,
            retired: AtomicBool::new(false),
            leases: LeaseState::default(),
            upload_grace: QuicUploadGrace::default(),
        }
    }

    #[cfg(test)]
    pub fn detached() -> Self {
        Self::new(Weak::new(), Arc::new(AtomicBool::new(true)))
    }

    fn should_keep_idle(&self) -> bool {
        self.keep_idle.load(Ordering::SeqCst) && !self.retired.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub fn leases(&self) -> &LeaseState {
        &self.leases
    }
}

pub(crate) trait CachedConnection: Sized + Send + Sync + 'static {
    fn entry(&self) -> &CacheEntry<Self>;
    fn is_alive(&self) -> bool;
    fn close_with_grace(self: &Arc<Self>);

    fn try_acquire_lease(self: &Arc<Self>) -> Option<ConnectionLease<Self>> {
        self.entry().leases.try_acquire().then(|| ConnectionLease(self.clone()))
    }

    fn evict_from_cache(self: &Arc<Self>) {
        if let Some(slot) = self.entry().slot.upgrade() {
            remove_if_same(&slot, self);
        }
    }

    fn retire(self: &Arc<Self>) {
        self.entry().retired.store(true, Ordering::SeqCst);
        self.close_if_idle();
    }

    fn close_if_idle(self: &Arc<Self>) {
        if self.entry().leases.try_close_if_idle() {
            self.evict_from_cache();
            self.close_with_grace();
        }
    }

    #[cfg(all(test, feature = "tuic"))]
    fn set_keep_idle_for_test(self: &Arc<Self>, keep: bool) {
        self.entry().keep_idle.store(keep, Ordering::SeqCst);
        if !keep {
            self.close_if_idle();
        }
    }
}

pub(crate) struct ConnectionLease<C: CachedConnection>(Arc<C>);

impl<C: CachedConnection> ConnectionLease<C> {
    pub fn conn(&self) -> &Arc<C> {
        &self.0
    }

    pub fn record_upload_ack_grace(&self) {
        self.record_upload_ack_at(Instant::now());
    }

    pub fn record_upload_ack_at(&self, ack: Instant) {
        self.0.entry().upload_grace.extend_until(ack + QUIC_HALF_CLOSED_DRAIN_GRACE);
    }
}

impl<C: CachedConnection> Drop for ConnectionLease<C> {
    fn drop(&mut self) {
        let entry = self.0.entry();
        let action = entry.leases.release(
            entry.should_keep_idle(), || entry.should_keep_idle(),
        );
        if action == Release::Close {
            self.0.evict_from_cache();
            self.0.close_with_grace();
        }
    }
}

fn remove_if_same<C>(slot: &ArcSwapOption<C>, failed: &Arc<C>) -> bool {
    // Only the successful update owns retirement, never a retried RCU closure.
    let previous = slot.rcu(|current| match current {
        Some(cached) if Arc::ptr_eq(cached, failed) => None,
        _ => current.clone(),
    });
    previous.as_ref().is_some_and(|cached| Arc::ptr_eq(cached, failed))
}

impl<C: CachedConnection> ConnectionCache<C> {
    pub fn new() -> Self {
        Self {
            slot: Arc::new(ArcSwapOption::empty()),
            keep_idle: Arc::new(AtomicBool::new(true)),
            reconnect: Mutex::new(()),
        }
    }

    pub fn entry(&self) -> CacheEntry<C> {
        CacheEntry::new(Arc::downgrade(&self.slot), self.keep_idle.clone())
    }

    pub fn try_acquire(&self) -> Option<ConnectionLease<C>> {
        let cached = self.slot.load();
        let conn = cached.as_ref()?;
        if conn.is_alive() { conn.try_acquire_lease() } else { None }
    }

    /// Only cache misses pay for a timer. Queueing and dialing share one budget.
    pub async fn get_or_connect<E: From<Elapsed>, F>(
        &self,
        budget: Duration,
        dial: impl FnOnce(Instant) -> F,
    ) -> Result<ConnectionLease<C>, E>
    where
        F: Future<Output = Result<Arc<C>, E>>,
    {
        if let Some(lease) = self.try_acquire() {
            return Ok(lease);
        }
        let deadline = Instant::now() + budget;
        timeout_at(deadline, async {
            let _guard = self.reconnect.lock().await;
            if let Some(lease) = self.try_acquire() {
                return Ok(lease);
            }
            if let Some(old) = self.slot.swap(None) {
                old.retire();
            }
            let conn = dial(deadline).await?;
            // The first lease must exist before publishing to idle reclamation.
            let lease = conn.try_acquire_lease()
                .expect("fresh QUIC connection must accept an initial lease");
            self.publish_fresh(&conn);
            Ok(lease)
        }).await?
    }

    #[cfg(test)]
    pub fn publish(&self, conn: &Arc<C>) {
        if let Some(old) = self.slot.load_full()
            && !Arc::ptr_eq(&old, conn)
        {
            self.invalidate(&old);
        }
        self.publish_fresh(conn);
        if !self.keep_idle.load(Ordering::SeqCst) {
            conn.close_if_idle();
        }
    }

    fn publish_fresh(&self, conn: &Arc<C>) {
        if !conn.is_alive() {
            conn.retire();
            return;
        }
        // The reconnect lock serializes writers. A close callback can still
        // run between the first liveness check and publication.
        self.slot.store(Some(conn.clone()));
        if !conn.is_alive() {
            conn.evict_from_cache();
            conn.retire();
        }
    }

    pub fn invalidate(&self, failed: &Arc<C>) -> bool {
        if !remove_if_same(&self.slot, failed) {
            return false;
        }
        failed.retire();
        true
    }

    pub fn set_keep_idle(&self, keep: bool) {
        self.keep_idle.store(keep, Ordering::SeqCst);
        if !keep {
            self.close_idle();
        }
    }

    pub fn close_idle(&self) {
        if let Some(conn) = self.slot.load_full() {
            conn.close_if_idle();
        }
    }

    #[cfg(test)]
    pub fn cached(&self) -> Option<Arc<C>> {
        self.slot.load_full()
    }

    #[cfg(all(test, feature = "tuic"))]
    pub fn reconnect_lock(&self) -> &Mutex<()> {
        &self.reconnect
    }
}

impl<C: CachedConnection> Drop for ConnectionCache<C> {
    fn drop(&mut self) {
        self.keep_idle.store(false, Ordering::SeqCst);
        if let Some(conn) = self.slot.swap(None) {
            conn.retire();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{io, future::pending, sync::atomic::AtomicUsize};

    use futures::FutureExt;
    use tokio::task::yield_now;

    use super::*;

    const BUDGET: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn reconnect_queue_consumes_budget() {
        let cache = ConnectionCache::<TestConnection>::new();
        let _lock = cache.reconnect.lock().await;
        let result = cache.get_or_connect(Duration::from_millis(10), |_| async {
            Ok::<_, io::Error>(TestConnection::new(&cache))
        }).await;
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
    }

    struct TestConnection {
        entry: CacheEntry<Self>,
        closes: AtomicUsize,
    }

    impl TestConnection {
        fn new(cache: &ConnectionCache<Self>) -> Arc<Self> {
            Arc::new(Self { entry: cache.entry(), closes: AtomicUsize::new(0) })
        }
    }

    impl CachedConnection for TestConnection {
        fn entry(&self) -> &CacheEntry<Self> {
            &self.entry
        }

        fn is_alive(&self) -> bool {
            self.closes.load(Ordering::SeqCst) == 0
        }

        fn close_with_grace(self: &Arc<Self>) {
            assert_eq!(self.closes.fetch_add(1, Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn test_publication_retires_replaced_and_deselected_idle_entries() {
        let cache = ConnectionCache::new();
        let old = TestConnection::new(&cache);
        let replacement = TestConnection::new(&cache);
        cache.publish(&old);
        cache.publish(&replacement);
        assert!(!old.is_alive());
        cache.set_keep_idle(false);
        assert!(!replacement.is_alive());
        let idle = TestConnection::new(&cache);
        cache.publish(&idle);
        assert!(!idle.is_alive());
        assert!(cache.cached().is_none());
    }

    #[test]
    fn republishing_idle_or_leased_connection_keeps_it_reusable() {
        let cache = ConnectionCache::new();
        let conn = TestConnection::new(&cache);
        cache.publish(&conn);
        cache.publish(&conn);
        let lease = cache.try_acquire().unwrap();
        cache.publish(&conn);
        drop(lease);
        assert!(conn.is_alive());
        assert!(Arc::ptr_eq(&cache.cached().unwrap(), &conn));
        cache.close_idle();
        assert!(!conn.is_alive());
        assert!(cache.cached().is_none());
    }

    #[tokio::test]
    async fn cancelled_and_failed_dials_release_lock_and_waiters_share_retry() {
        let cache = ConnectionCache::<TestConnection>::new();
        let cancelled = cache.get_or_connect(BUDGET, |_| pending::<io::Result<_>>());
        assert!(cancelled.now_or_never().is_none());
        let fail = |_| async { Err(io::Error::other("dial failed")) };
        assert!(cache.get_or_connect(BUDGET, fail).await.is_err());
        assert!(cache.cached().is_none());

        let dial = async {
            yield_now().await;
            Ok::<_, io::Error>(TestConnection::new(&cache))
        };
        // Any second dial would fail, so both leases must come from the first.
        let (first, second) = tokio::join!(
            biased;
            cache.get_or_connect(BUDGET, |_| dial),
            cache.get_or_connect(BUDGET, fail),
        );
        let (first, second) = (first.unwrap(), second.unwrap());
        assert!(Arc::ptr_eq(first.conn(), second.conn()));
        cache.set_keep_idle(false);
        drop(first);
        assert!(second.conn().is_alive());
        drop(second);
        assert!(cache.cached().is_none());
    }

    #[tokio::test]
    async fn retiring_active_connection_cannot_remove_replacement() {
        let cache = ConnectionCache::<TestConnection>::new();
        let old = TestConnection::new(&cache);
        let lease = cache.get_or_connect(BUDGET, |_| async {
            Ok::<_, io::Error>(old.clone())
        }).await.unwrap();
        assert!(cache.invalidate(&old));
        let replacement = TestConnection::new(&cache);
        cache.publish(&replacement);
        assert!(!cache.invalidate(&old));
        assert!(old.is_alive());
        drop(lease);
        assert!(!old.is_alive());
        assert!(Arc::ptr_eq(&cache.cached().unwrap(), &replacement));
        drop(cache);
        assert!(!replacement.is_alive());
    }
}
