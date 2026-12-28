//! Bounded transport routes keyed by retained protocol node identity.

use std::{
    collections::HashMap,
    hash::{Hash, Hasher},
    sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}},
};
use parking_lot::Mutex;
use arc_swap::ArcSwap;
use crate::proxy::{OutboundNode, ProtocolOutbound};
#[cfg(test)]
use crate::proxy::direct::Handler;

const MAX_ROUTES: usize = 128;

/// Retain the node so a recycled allocation cannot collide with a live pool.
#[derive(Clone, Debug, Default)]
pub struct TransportKey {
    node: Option<OutboundNode>,
}

impl TransportKey {
    pub(super) fn new(handler: Option<&OutboundNode>) -> Self {
        Self { node: handler.cloned() }
    }

    pub(super) fn is_direct(&self) -> bool { self.node.is_none() }

    #[cfg(test)]
    pub(super) fn named(name: &str) -> Self {
        Self::new(Some(&OutboundNode::protocol(Arc::new(
            Handler::new(name),
        ))))
    }
}

impl PartialEq for TransportKey {
    fn eq(&self, other: &Self) -> bool {
        match (&self.node, &other.node) {
            (Some(a), Some(b)) => a.ptr_eq(b),
            (None, None) => true,
            _ => false,
        }
    }
}
impl Eq for TransportKey {}
impl Hash for TransportKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.node.as_ref().map(OutboundNode::identity).hash(state);
    }
}

struct CachedRoute<T> {
    value: Arc<T>,
    // Only writers change binding counts, even when snapshots share this entry.
    references: AtomicUsize,
    pinned: AtomicBool,
    sequence: u64,
}

type Routes<T> = HashMap<TransportKey, Arc<CachedRoute<T>>>;

pub(super) struct RouteCache<T> {
    routes: ArcSwap<Routes<T>>,
    update: Mutex<u64>,
}

impl<T> Default for RouteCache<T> {
    fn default() -> Self {
        Self {
            routes: ArcSwap::from_pointee(HashMap::new()),
            update: Mutex::new(0),
        }
    }
}

impl<T> RouteCache<T> {
    fn make(sequence: &mut u64, value: T, pinned: bool) -> Arc<CachedRoute<T>> {
        *sequence = sequence.wrapping_add(1);
        Arc::new(CachedRoute {
            value: Arc::new(value),
            references: AtomicUsize::new(usize::from(!pinned)),
            pinned: AtomicBool::new(pinned),
            sequence: *sequence,
        })
    }

    fn oldest_unbound(entries: &Routes<T>) -> Option<&TransportKey> {
        entries.iter()
            .filter(|(_, route)| route.references.load(Ordering::Relaxed) == 0)
            .min_by_key(|(_, route)| route.sequence)
            .map(|(key, _)| key)
    }

    pub(super) fn get(&self, key: &TransportKey, create: impl FnOnce() -> T) -> Arc<T> {
        if let Some(route) = self.routes.load().get(key) {
            if !route.pinned.load(Ordering::Relaxed) { route.pinned.store(true, Ordering::Relaxed); }
            return route.value.clone();
        }
        let mut update = self.update.lock();
        let current = self.routes.load_full();
        if let Some(route) = current.get(key) {
            route.pinned.store(true, Ordering::Relaxed);
            return route.value.clone();
        }
        let evict = if current.len() >= MAX_ROUTES {
            let Some(oldest) = Self::oldest_unbound(&current) else {
                drop(update);
                return Arc::new(create());
            };
            Some(oldest)
        } else {
            None
        };
        let mut entries = (*current).clone();
        if let Some(key) = evict { entries.remove(key); }
        let route = Self::make(&mut update, create(), true);
        let value = route.value.clone();
        entries.insert(key.clone(), route);
        self.routes.store(Arc::new(entries));
        drop(update);
        value
    }

    pub(super) fn get_routed(&self, key: &TransportKey, managed: bool,
        create: impl FnOnce() -> T,
    ) -> Arc<T> {
        if !managed { return self.get(key, create); }
        if let Some(route) = self.routes.load().get(key) {
            return route.value.clone();
        }
        // A query may hold the previous selection after notification publication.
        // Let it finish with an uncached slot instead of resurrecting that route.
        Arc::new(create())
    }

    /// Calls from a binding are serialized and pair each acquisition with release.
    pub(super) fn rebind(&self, previous: Option<&TransportKey>, next: Option<&TransportKey>,
        create: impl FnOnce() -> T,
    ) {
        if previous == next { return; }
        let mut update = self.update.lock();
        let current = self.routes.load_full();
        // Construct a missing slot before releasing the previous binding.
        let mut insert = None;
        if let Some(key) = next {
            if let Some(route) = current.get(key) {
                route.references.fetch_add(1, Ordering::Relaxed);
            } else {
                insert = Some((key, Self::make(&mut update, create(), false)));
            }
        }

        let mut retire = None;
        // Shutdown may already have drained the previous binding.
        if let Some(key) = previous
            && let Some(route) = current.get(key)
            && let Some(remaining) = route.references.load(Ordering::Relaxed)
                .checked_sub(1)
        {
            route.references.store(remaining, Ordering::Relaxed);
            // Only live bindings may exceed the limit, even on pinned routes.
            if remaining == 0
                && (current.len() > MAX_ROUTES || !route.pinned.load(Ordering::Relaxed))
            {
                retire = Some(key);
            }
        }
        if retire.is_none() && insert.is_none() { return; }
        let mut entries = (*current).clone();
        if let Some(key) = retire { entries.remove(key); }
        if let Some((key, route)) = insert {
            if entries.len() >= MAX_ROUTES
                && let Some(oldest) = Self::oldest_unbound(&entries).cloned()
            {
                entries.remove(&oldest);
            }
            entries.insert(key.clone(), route);
        }
        self.routes.store(Arc::new(entries));
        drop(update);
    }

    pub(super) fn take(&self) -> Vec<Arc<T>> {
        let update = self.update.lock();
        let previous = self.routes.swap(Arc::new(HashMap::new()));
        drop(update);
        previous.values().map(|route| route.value.clone()).collect()
    }

    #[cfg(test)]
    pub(super) fn values(&self) -> Vec<Arc<T>> {
        self.routes.load().values().map(|route| route.value.clone()).collect()
    }
    #[cfg(test)]
    pub(super) fn len(&self) -> usize { self.routes.load().len() }
}

pub(super) struct ResolvedOutbound {
    pub key: TransportKey,
    pub managed: bool,
}
impl ResolvedOutbound {
    pub(super) fn new(handler: Option<OutboundNode>) -> Self {
        Self {
            key: TransportKey { node: handler }, managed: false,
        }
    }
    pub(super) fn selected(handler: &OutboundNode) -> Self {
        let mut route = Self::new(Some(handler.clone()));
        route.managed = true;
        route
    }
    pub(super) fn handler(&self) -> Option<&OutboundNode> { self.key.node.as_ref() }
    pub(super) fn name(&self) -> Option<&str> { self.handler().map(OutboundNode::name) }
    pub(super) fn protocol(handler: &ProtocolOutbound) -> Self {
        Self::new(Some(OutboundNode::Protocol(handler.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct Value(Arc<AtomicUsize>);
    impl Drop for Value {
        fn drop(&mut self) { self.0.fetch_add(1, Ordering::Relaxed); }
    }

    #[tokio::test(start_paused = true)]
    async fn route_changes_preserve_query_ownership() {
        let routes = RouteCache::default();
        let dropped = Arc::new(AtomicUsize::new(0));
        let a = TransportKey::named("same-name");
        let b = TransportKey::named("same-name");
        assert_ne!(a, b);
        assert_eq!(a, a.clone());
        routes.rebind(None, Some(&a), || Value(dropped.clone()));
        let pending = routes.get_routed(&a, true, || panic!("bound route"));
        routes.rebind(Some(&a), Some(&b), || Value(dropped.clone()));
        let current = routes.get_routed(&b, true, || panic!("bound route"));
        assert_eq!(routes.len(), 1);
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
        drop(pending);
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        drop(routes.take());
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        drop(current);
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn warm_hits_do_not_wait_for_writer() {
        let routes = Arc::new(RouteCache::default());
        let key = TransportKey::default();
        let expected = routes.get(&key, || 1);
        let writer = routes.update.lock();
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker_routes = routes.clone();
        let worker = std::thread::spawn(move || {
            sender.send(worker_routes.get(&key, || panic!("warm route must not rebuild")))
                .unwrap();
        });
        let result = receiver.recv_timeout(Duration::from_secs(1));
        drop(writer);
        worker.join().unwrap();
        assert!(Arc::ptr_eq(&expected, &result.unwrap()));
    }

    #[test]
    fn concurrent_misses_initialize_one_route() {
        let routes = Arc::new(RouteCache::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(std::sync::Barrier::new(16));
        let mut workers = Vec::new();
        for _ in 0..16 {
            let routes = routes.clone(); let calls = calls.clone(); let start = start.clone();
            workers.push(std::thread::spawn(move || {
                start.wait();
                routes.get(&TransportKey::default(), || {
                    calls.fetch_add(1, Ordering::Relaxed);
                    1
                })
            }));
        }
        let values: Vec<_> = workers.into_iter().map(|worker| worker.join().unwrap()).collect();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(values.iter().all(|value| Arc::ptr_eq(value, &values[0])));
    }

    #[tokio::test(start_paused = true)]
    async fn stable_routes_survive_long_idle_periods() {
        let routes = RouteCache::default();
        let key = TransportKey::default();
        let expected = routes.get(&key, || 1);
        tokio::time::advance(Duration::from_secs(3600)).await;
        assert!(Arc::ptr_eq(&expected, &routes.get(&key, || panic!("stable route"))));
    }

    #[test]
    fn shared_and_pinned_routes_survive_another_owner_switch() {
        let routes = RouteCache::default();
        let a = TransportKey::named("a");
        let b = TransportKey::named("b");
        routes.rebind(None, Some(&a), || 1);
        routes.rebind(None, Some(&a), || panic!("reuse shared slot"));
        let shared = routes.get_routed(&a, true, || panic!("shared route"));
        routes.rebind(Some(&a), Some(&b), || 2);
        assert!(Arc::ptr_eq(&shared, &routes.get_routed(&a, true, || panic!("second owner"))));
        routes.rebind(Some(&a), None, || panic!("unbind"));
        assert_eq!(routes.len(), 1);
        let pinned = routes.get(&b, || panic!("existing slot"));
        routes.rebind(Some(&b), None, || panic!("unbind"));
        assert!(Arc::ptr_eq(&pinned, &routes.get(&b, || panic!("pinned slot"))));
    }

    #[test]
    fn fifo_skips_bound_routes_until_the_last_release() {
        let routes = RouteCache::default();
        let first = TransportKey::named("first");
        let second = TransportKey::named("second");
        let pinned = routes.get(&first, || 1);
        routes.rebind(None, Some(&first), || panic!("reuse pinned route"));
        routes.get(&second, || 2);
        for index in 2..=MAX_ROUTES {
            routes.get(&TransportKey::named(&format!("node-{index}")), || index);
        }
        assert!(Arc::ptr_eq(&pinned, &routes.get(&first, || panic!("bound"))));
        assert!(!routes.routes.load().contains_key(&second));

        routes.rebind(Some(&first), None, || panic!("unbind"));
        assert_eq!(routes.len(), MAX_ROUTES);
        routes.get(&TransportKey::named("next"), || 0);
        assert!(!routes.routes.load().contains_key(&first));
    }

    #[test]
    fn full_bound_table_does_not_cache_unmanaged_misses() {
        let routes = RouteCache::default();
        for index in 0..MAX_ROUTES {
            let key = TransportKey::named(&format!("node-{index}"));
            routes.rebind(None, Some(&key), || index);
        }
        let key = TransportKey::default();
        let first = routes.get(&key, || 1);
        let second = routes.get(&key, || 2);
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(!routes.routes.load().contains_key(&key));
        assert_eq!(routes.len(), MAX_ROUTES);
    }

    #[test]
    fn excess_pinned_routes_retire_on_last_release() {
        let routes = RouteCache::default();
        let keys: Vec<_> = (0..MAX_ROUTES + 2)
            .map(|index| TransportKey::named(&format!("node-{index}")))
            .collect();
        for key in &keys {
            routes.rebind(None, Some(key), || ());
            routes.get(key, || panic!("bound route"));
        }
        routes.rebind(None, Some(&keys[0]), || panic!("shared route"));
        routes.rebind(Some(&keys[0]), None, || panic!("unbind"));
        assert_eq!(routes.len(), MAX_ROUTES + 2);
        for key in &keys {
            routes.rebind(Some(key), None, || panic!("unbind"));
        }
        assert_eq!(routes.len(), MAX_ROUTES);
        assert!(!routes.routes.load().contains_key(&keys[0]));
        assert!(!routes.routes.load().contains_key(&keys[1]));
    }

    #[test]
    fn late_releases_after_take_leave_rebuilt_routes_unbound() {
        let routes = RouteCache::default();
        let a = TransportKey::named("a");
        let b = TransportKey::named("b");
        routes.rebind(None, Some(&a), || 1);
        routes.rebind(None, Some(&b), || 2);
        drop(routes.take());
        routes.rebind(Some(&a), None, || panic!("unbind"));
        assert_eq!(routes.len(), 0);
        let rebuilt = routes.get(&b, || 3);
        routes.rebind(Some(&b), None, || panic!("unbind"));
        let current = routes.routes.load();
        assert!(Arc::ptr_eq(&current[&b].value, &rebuilt));
        assert_eq!(current[&b].references.load(Ordering::Relaxed), 0);
    }

    #[test]
    #[cfg(panic = "unwind")]
    fn failed_construction_preserves_previous_binding() {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let routes = RouteCache::default();
        let a = TransportKey::named("a");
        let b = TransportKey::named("b");
        routes.rebind(None, Some(&a), || 1);
        let result = catch_unwind(AssertUnwindSafe(|| {
            routes.rebind(Some(&a), Some(&b), || panic!("construction failed"));
        }));
        assert!(result.is_err());
        assert_eq!(routes.routes.load()[&a].references.load(Ordering::Relaxed), 1);
        routes.rebind(Some(&a), Some(&b), || 2);
        assert_eq!(routes.len(), 1);
        assert!(routes.routes.load().contains_key(&b));
    }

    #[test]
    fn route_retention_is_bounded() {
        let routes = RouteCache::default();
        for index in 0..MAX_ROUTES * 2 {
            routes.get(&TransportKey::named(&format!("node-{index}")), || ());
        }
        assert_eq!(routes.len(), MAX_ROUTES);
    }
}
