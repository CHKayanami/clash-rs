//! Group selection cache backed by the shared `RouteStateHub`.
//!
//! Eliminates per-group background watcher tasks, linear `SourceWait` polling,
//! and background `UrlTest` sticky mutations while preserving sticky hysteresis
//! for live DNS traffic.

use std::{
    io,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
};

use super::{bindings::SelectionBinding, entries::UpstreamState};
use crate::{
    app::outbound::route_state::{
        GroupRouteObserver, GroupRouteState, GroupRouteSubscription,
        RouteStateHub, commit_urltest_chain,
    },
    proxy::OutboundNode,
};

struct BindingObserver {
    binding: Arc<SelectionBinding>,
}

impl GroupRouteObserver for BindingObserver {
    fn on_group_route_changed(&self, state: &GroupRouteState) {
        self.binding.update(state.generation, state.resolved.as_ref());
    }
}

pub(super) struct SelectionCache {
    subscription: GroupRouteSubscription,
    binding: Arc<SelectionBinding>,
    /// Retained solely so the weak observer registered with `RouteStateHub`
    /// stays alive for the lifetime of this cache entry.
    _observer: Arc<BindingObserver>,
    committed_generation: AtomicU64,
}

impl SelectionCache {
    pub(super) fn new(node: OutboundNode, hub: &RouteStateHub) -> Self {
        let binding = Arc::new(SelectionBinding::new());
        let observer = Arc::new(BindingObserver {
            binding: Arc::clone(&binding),
        });
        let weak_observer: Weak<dyn GroupRouteObserver> =
            Arc::downgrade(&observer) as _;
        let subscription = hub.subscribe_group_with_observer(&node, weak_observer);
        let initial = subscription.load();
        binding.update(initial.generation, initial.resolved.as_ref());
        Self {
            subscription,
            binding,
            _observer: observer,
            committed_generation: AtomicU64::new(0),
        }
    }

    pub(super) fn attach(&self, state: &Arc<UpstreamState>) {
        self.binding.attach(state);
    }

    pub(super) fn get(&self) -> io::Result<Arc<GroupRouteState>> {
        let state = self.subscription.load();
        if let Some(error) = &state.error {
            return Err(io::Error::other(error.clone()));
        }
        Ok(state)
    }

    /// Commits `UrlTest` sticky hysteresis at most once per generation when
    /// actual DNS traffic consumes the resolved route.
    ///
    /// Uses a monotonic CAS without an extra mutex:
    /// - At most one concurrent caller wins and commits for any given
    ///   `generation`.
    /// - `committed_generation` advances monotonically, so late-arriving older
    ///   generations are ignored and never regress the counter.
    /// - Concurrent commits across different generations are intentionally not
    ///   serialized with a lock, matching concurrent regular proxy traffic.
    pub(super) fn commit_for_traffic(&self, state: &GroupRouteState) -> bool {
        let urltests = state.urltests();
        if urltests.is_empty() {
            return false;
        }
        let target = state.generation;
        let mut current = self.committed_generation.load(Ordering::Acquire);
        loop {
            if current >= target {
                return false;
            }
            match self.committed_generation.compare_exchange_weak(
                current,
                target,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        commit_urltest_chain(urltests);
        true
    }

    #[cfg(test)]
    pub(super) fn committed_generation_for_test(&self) -> u64 {
        self.committed_generation.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Arc, time::Duration};

    use arc_swap::ArcSwap;
    use tokio_util::sync::CancellationToken;

    use super::SelectionCache;
    use crate::{
        app::{
            outbound::route_state::{
                NOTIFY_COALESCE_WINDOW, RouteStateHub,
                run_registry_publication_tracker,
            },
            remote_content_manager::ProxyManager,
        },
        proxy::{
            OutboundNode, RouteChange,
            direct::Handler as DirectHandler,
            group::{
                selector::{
                    Handler as Selector, HandlerOptions as SelectorOptions,
                    SelectorControl,
                },
                urltest::{Handler as UrlTest, HandlerOptions as UrlTestOptions},
            },
            mocks::MockDummyProxyProvider,
            utils::test_utils::noop::NoopResolver,
        },
    };

    async fn settle() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shared_hub_publishes_selector_switches_without_extra_tasks_and_cleans_up() {
        let nodes: Arc<Vec<OutboundNode>> = Arc::new(
            ["a", "b", "c"]
                .into_iter()
                .map(|name| OutboundNode::protocol(Arc::new(DirectHandler::new(name))))
                .collect(),
        );
        let prov_changes = RouteChange::default();
        let mut provider = MockDummyProxyProvider::new();
        provider.expect_proxies().returning(move || nodes.clone());
        let changes_clone = prov_changes.clone();
        provider
            .expect_route_changes()
            .returning(move || Some(changes_clone.clone()));
        provider.expect_touch().never();

        let group = Arc::new(
            Selector::new(
                SelectorOptions {
                    name: "group".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![Arc::new(provider)],
                None,
            )
            .await,
        );
        let group_node = OutboundNode::group(group.clone());
        let registry = Arc::new(ArcSwap::from_pointee(HashMap::from([(
            "group".to_owned(),
            group_node.clone(),
        )])));
        let hub = Arc::new(RouteStateHub::new());
        let cancel = CancellationToken::new();
        let tracker = tokio::spawn(run_registry_publication_tracker(
            registry,
            hub.clone(),
            cancel.clone(),
        ));
        settle().await;
        assert_eq!(prov_changes.subscribers(), 1);

        // Two DNS SelectionCache entries for the same group reuse the single
        // coordinator without adding any underlying RouteChange subscribers.
        let cache1 = SelectionCache::new(group_node.clone(), &hub);
        let cache2 = SelectionCache::new(group_node, &hub);
        assert_eq!(prov_changes.subscribers(), 1);
        assert_eq!(cache1.get().unwrap().resolved.as_ref().unwrap().name(), "a");
        assert_eq!(cache2.get().unwrap().resolved.as_ref().unwrap().name(), "a");

        // Rapid burst collapses within the coordinator coalesce window (~50ms,
        // no 5s manual-switch delay).
        group.select("b").unwrap();
        group.select("c").unwrap();
        settle().await;
        tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(10)).await;
        settle().await;
        assert_eq!(cache1.get().unwrap().resolved.as_ref().unwrap().name(), "c");
        assert_eq!(cache2.get().unwrap().resolved.as_ref().unwrap().name(), "c");
        assert_eq!(prov_changes.subscribers(), 1);

        drop(cache1);
        drop(cache2);
        cancel.cancel();
        tracker.await.unwrap();
        assert_eq!(prov_changes.subscribers(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn background_urltest_refresh_does_not_self_trigger_while_traffic_commits_sticky() {
        let a = OutboundNode::protocol(Arc::new(DirectHandler::new("a")));
        let b = OutboundNode::protocol(Arc::new(DirectHandler::new("b")));
        let nodes = Arc::new(vec![a.clone(), b.clone()]);
        let mut provider = MockDummyProxyProvider::new();
        provider.expect_proxies().returning(move || nodes.clone());
        provider.expect_route_changes().return_const(None);
        provider.expect_touch().never();

        let pm = ProxyManager::new(Arc::new(NoopResolver), None);
        pm.report_delay(&a, true, Duration::from_millis(100)).await;
        pm.report_delay(&b, true, Duration::from_millis(150)).await;

        let group = Arc::new(UrlTest::new(
            UrlTestOptions {
                name: "auto".to_owned(),
                udp: true,
                ..Default::default()
            },
            50,
            vec![Arc::new(provider)],
            pm.clone(),
        ));
        let group_node = OutboundNode::group(group);
        let registry = Arc::new(ArcSwap::from_pointee(HashMap::from([(
            "auto".to_owned(),
            group_node.clone(),
        )])));
        let hub = Arc::new(RouteStateHub::new());
        let cancel = CancellationToken::new();
        let tracker = tokio::spawn(run_registry_publication_tracker(
            registry,
            hub.clone(),
            cancel.clone(),
        ));
        settle().await;

        let cache = SelectionCache::new(group_node, &hub);
        let initial = cache.get().unwrap();
        assert_eq!(initial.resolved.as_ref().unwrap().name(), "a");

        // Before live traffic commits sticky, `b` improving to 70ms (within 50ms
        // tolerance of 100ms) switches because background refresh did not commit `a`.
        pm.report_delay(&b, true, Duration::from_millis(70)).await;
        settle().await;
        tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(10)).await;
        settle().await;
        let after_bg = cache.get().unwrap();
        assert_eq!(after_bg.resolved.as_ref().unwrap().name(), "b");
        let publishes_after_bg = hub.group_publish_count();

        // Live DNS traffic now commits `b` as sticky: this must NOT trigger any
        // extra downstream publication (0 self-triggered re-publishes).
        cache.commit_for_traffic(&after_bg);
        settle().await;
        tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(10)).await;
        settle().await;
        assert_eq!(
            hub.group_publish_count(),
            publishes_after_bg,
            "committing sticky for live traffic must not self-trigger downstream publication"
        );

        // Now `a` improves to 40ms (within 50ms tolerance of sticky `b` at 70ms):
        // sticky hysteresis must keep DNS routed through `b`.
        pm.report_delay(&a, true, Duration::from_millis(40)).await;
        settle().await;
        tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(10)).await;
        settle().await;
        assert_eq!(cache.get().unwrap().resolved.as_ref().unwrap().name(), "b");
        assert_eq!(hub.group_publish_count(), publishes_after_bg);

        cancel.cancel();
        tracker.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn switching_between_urltests_with_same_leaf_updates_sticky_chain_without_clearing_binding() {
        use std::sync::{
            Weak,
            atomic::{AtomicUsize, Ordering},
        };
        use crate::app::outbound::route_state::{
            GroupRouteObserver, GroupRouteState,
        };

        struct CountingObserver(AtomicUsize);
        impl GroupRouteObserver for CountingObserver {
            fn on_group_route_changed(&self, _state: &GroupRouteState) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let shared_leaf = OutboundNode::protocol(Arc::new(DirectHandler::new("node-1")));
        let alt_leaf = OutboundNode::protocol(Arc::new(DirectHandler::new("node-2")));
        let pm = ProxyManager::new(Arc::new(NoopResolver), None);
        pm.report_delay(&shared_leaf, true, Duration::from_millis(100)).await;
        pm.report_delay(&alt_leaf, true, Duration::from_millis(150)).await;

        let make_urltest = |name: &str| {
            let members = Arc::new(vec![shared_leaf.clone(), alt_leaf.clone()]);
            let mut prov = MockDummyProxyProvider::new();
            prov.expect_proxies().returning(move || members.clone());
            prov.expect_route_changes().return_const(None);
            prov.expect_touch().never();
            Arc::new(UrlTest::new(
                UrlTestOptions {
                    name: name.to_owned(),
                    udp: true,
                    ..Default::default()
                },
                50,
                vec![Arc::new(prov)],
                pm.clone(),
            ))
        };

        let ut_a = make_urltest("ut-a");
        let ut_b = make_urltest("ut-b");
        let ut_a_node = OutboundNode::group(ut_a.clone());
        let ut_b_node = OutboundNode::group(ut_b.clone());

        let sel_members = Arc::new(vec![ut_a_node.clone(), ut_b_node.clone()]);
        let mut sel_prov = MockDummyProxyProvider::new();
        sel_prov.expect_proxies().returning(move || sel_members.clone());
        sel_prov.expect_route_changes().return_const(None);
        sel_prov.expect_touch().never();
        let selector = Arc::new(
            Selector::new(
                SelectorOptions {
                    name: "root".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![Arc::new(sel_prov)],
                Some("ut-a".to_owned()),
            )
            .await,
        );
        let root_node = OutboundNode::group(selector.clone());

        let registry = Arc::new(ArcSwap::from_pointee(HashMap::from([
            ("root".to_owned(), root_node.clone()),
            ("ut-a".to_owned(), ut_a_node),
            ("ut-b".to_owned(), ut_b_node),
        ])));
        let hub = Arc::new(RouteStateHub::new());
        let cancel = CancellationToken::new();
        let tracker = tokio::spawn(run_registry_publication_tracker(
            registry,
            hub.clone(),
            cancel.clone(),
        ));
        settle().await;

        let cache = SelectionCache::new(root_node.clone(), &hub);
        let observer = Arc::new(CountingObserver(AtomicUsize::new(0)));
        let weak_obs: Weak<dyn GroupRouteObserver> = Arc::downgrade(&observer) as _;
        let _obs_rx = hub.subscribe_group_with_observer(&root_node, weak_obs);

        let initial = cache.get().unwrap();
        assert_eq!(initial.resolved.as_ref().unwrap().name(), "node-1");
        assert!(cache.commit_for_traffic(&initial));

        // Switch Selector from ut-a -> ut-b where both resolve to the EXACT same
        // `node-1` instance. Hub must publish a new generation so DNS updates its
        // UrlTest chain, while NOT firing binding observers (keep DNS pool warm).
        selector.select("ut-b").unwrap();
        settle().await;
        tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(10)).await;
        settle().await;

        let switched = cache.get().unwrap();
        assert!(switched.generation > initial.generation);
        assert!(
            switched
                .resolved
                .as_ref()
                .unwrap()
                .ptr_eq(&shared_leaf)
        );
        assert_eq!(
            observer.0.load(Ordering::Relaxed),
            0,
            "switching UrlTest chains with identical resolved leaf must not clear DNS pool"
        );

        // Live DNS traffic commits sticky on ut-b (not ut-a).
        assert!(cache.commit_for_traffic(&switched));
        // Now node-2 improves to 70ms (within 50ms tolerance of node-1 at 100ms):
        // ut-b must honor sticky hysteresis and keep node-1!
        pm.report_delay(&alt_leaf, true, Duration::from_millis(70)).await;
        settle().await;
        tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(10)).await;
        settle().await;
        assert_eq!(cache.get().unwrap().resolved.as_ref().unwrap().name(), "node-1");
        assert_eq!(observer.0.load(Ordering::Relaxed), 0);

        // Once node-2 exceeds tolerance (20ms < 100ms - 50ms), resolved leaf
        // changes and the binding observer DOES fire to rotate DNS pools.
        pm.report_delay(&alt_leaf, true, Duration::from_millis(20)).await;
        settle().await;
        tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(10)).await;
        settle().await;
        assert_eq!(cache.get().unwrap().resolved.as_ref().unwrap().name(), "node-2");
        assert_eq!(observer.0.load(Ordering::Relaxed), 1);

        cancel.cancel();
        tracker.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_dns_traffic_deduplicates_commit_and_commits_consumed_member() {
        use std::{
            sync::{
                Barrier,
                atomic::{AtomicUsize, Ordering},
            },
            thread,
        };

        let a = OutboundNode::protocol(Arc::new(DirectHandler::new("a")));
        let b = OutboundNode::protocol(Arc::new(DirectHandler::new("b")));
        let nodes = Arc::new(vec![a.clone(), b.clone()]);
        let mut provider = MockDummyProxyProvider::new();
        provider.expect_proxies().returning(move || nodes.clone());
        provider.expect_route_changes().return_const(None);
        provider.expect_touch().never();

        let pm = ProxyManager::new(Arc::new(NoopResolver), None);
        pm.report_delay(&a, true, Duration::from_millis(100)).await;
        pm.report_delay(&b, true, Duration::from_millis(150)).await;

        let group = Arc::new(UrlTest::new(
            UrlTestOptions {
                name: "auto".to_owned(),
                udp: true,
                ..Default::default()
            },
            50,
            vec![Arc::new(provider)],
            pm.clone(),
        ));
        let group_node = OutboundNode::group(group.clone());
        let hub = Arc::new(RouteStateHub::new());
        let cache = Arc::new(SelectionCache::new(group_node, &hub));
        let state_a = cache.get().unwrap();
        assert_eq!(state_a.resolved.as_ref().unwrap().name(), "a");

        // Before live traffic commits `a`, `b` improves to 70ms (within 50ms
        // tolerance of `a` at 100ms). Re-evaluating via `select_cached()` would
        // have switched sticky to `b` even though live DNS consumed `a`.
        pm.report_delay(&b, true, Duration::from_millis(70)).await;

        let workers = 8;
        let barrier = Arc::new(Barrier::new(workers));
        let winners = Arc::new(AtomicUsize::new(0));
        thread::scope(|scope| {
            for _ in 0..workers {
                let cache = Arc::clone(&cache);
                let state_a = state_a.clone();
                let barrier = Arc::clone(&barrier);
                let winners = Arc::clone(&winners);
                scope.spawn(move || {
                    barrier.wait();
                    if cache.commit_for_traffic(&state_a) {
                        winners.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });

        assert_eq!(
            winners.load(Ordering::Relaxed),
            1,
            "strictly one concurrent caller may commit a given generation"
        );
        assert_eq!(cache.committed_generation_for_test(), state_a.generation);
        // Because sticky committed the actually consumed member `a` (100ms),
        // `b` (70ms, within 50ms tolerance) must NOT preempt `a`.
        assert_eq!(group.peek_selected().unwrap().name(), "a");
    }

    #[tokio::test(start_paused = true)]
    async fn late_older_generation_commit_never_regresses_generation_or_sticky() {
        let a = OutboundNode::protocol(Arc::new(DirectHandler::new("a")));
        let b = OutboundNode::protocol(Arc::new(DirectHandler::new("b")));
        let nodes = Arc::new(vec![a.clone(), b.clone()]);
        let mut provider = MockDummyProxyProvider::new();
        provider.expect_proxies().returning(move || nodes.clone());
        provider.expect_route_changes().return_const(None);
        provider.expect_touch().never();

        let pm = ProxyManager::new(Arc::new(NoopResolver), None);
        pm.report_delay(&a, true, Duration::from_millis(100)).await;
        pm.report_delay(&b, true, Duration::from_millis(200)).await;

        let group = Arc::new(UrlTest::new(
            UrlTestOptions {
                name: "auto".to_owned(),
                udp: true,
                ..Default::default()
            },
            50,
            vec![Arc::new(provider)],
            pm.clone(),
        ));
        let group_node = OutboundNode::group(group.clone());
        let registry = Arc::new(ArcSwap::from_pointee(HashMap::from([(
            "auto".to_owned(),
            group_node.clone(),
        )])));
        let hub = Arc::new(RouteStateHub::new());
        let cancel = CancellationToken::new();
        let tracker = tokio::spawn(run_registry_publication_tracker(
            registry,
            hub.clone(),
            cancel.clone(),
        ));
        settle().await;

        let cache = SelectionCache::new(group_node, &hub);
        // Request 1 observes generation 1 (`a`), but does not commit yet.
        let stale_gen1 = cache.get().unwrap();
        assert_eq!(stale_gen1.resolved.as_ref().unwrap().name(), "a");

        // Route switches to `b` (generation 2).
        pm.report_delay(&b, true, Duration::from_millis(20)).await;
        settle().await;
        tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(10)).await;
        settle().await;
        let newer_gen2 = cache.get().unwrap();
        assert!(newer_gen2.generation > stale_gen1.generation);
        assert_eq!(newer_gen2.resolved.as_ref().unwrap().name(), "b");

        // Request 2 commits generation 2 (`b`) first.
        assert!(cache.commit_for_traffic(&newer_gen2));
        assert_eq!(cache.committed_generation_for_test(), newer_gen2.generation);

        // Request 1 arrives late with generation 1 (`a`) after generation 2
        // already advanced `committed_generation`: CAS rejects it without
        // regressing `committed_generation` or re-triggering a commit.
        assert!(!cache.commit_for_traffic(&stale_gen1));
        assert_eq!(cache.committed_generation_for_test(), newer_gen2.generation);

        // Verify sticky remained `b` (a improves to 50ms, within 50ms of b=20ms).
        pm.report_delay(&a, true, Duration::from_millis(50)).await;
        assert_eq!(group.peek_selected().unwrap().name(), "b");

        cancel.cancel();
        tracker.await.unwrap();
    }
}
