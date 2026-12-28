use std::sync::Arc;

use arc_swap::ArcSwapOption;
use fancy_regex::Regex;
use parking_lot::Mutex;

use crate::proxy::OutboundNode;

use super::ProviderState;

struct FilteredSnapshot {
    raw_snapshot: Arc<Vec<OutboundNode>>,
    filtered_snapshot: Arc<Vec<OutboundNode>>,
}

/// A view over `ProviderState` that filters its proxy nodes by a regular
/// expression matching against their names.
pub struct FilteredProviderView {
    inner: Arc<ProviderState>,
    filter: Arc<Regex>,
    empty_fallback: Option<OutboundNode>,
    cache: ArcSwapOption<FilteredSnapshot>,
    publish_lock: Mutex<()>,
}

impl FilteredProviderView {
    pub fn new(
        inner: Arc<ProviderState>,
        filter: Arc<Regex>,
        empty_fallback: Option<OutboundNode>,
    ) -> Self {
        Self {
            inner,
            filter,
            empty_fallback,
            cache: ArcSwapOption::new(None),
            publish_lock: Mutex::new(()),
        }
    }

    fn filter_nodes(&self, raw: &[OutboundNode]) -> Arc<Vec<OutboundNode>> {
        let mut filtered: Vec<OutboundNode> = raw
            .iter()
            .filter(|p| self.filter.is_match(p.name()).unwrap_or(false))
            .cloned()
            .collect();

        if filtered.is_empty()
            && let Some(fb) = &self.empty_fallback
        {
            filtered.push(fb.clone());
        }

        Arc::new(filtered)
    }

    pub fn proxies(&self) -> Arc<Vec<OutboundNode>> {
        let current = self.inner.proxies();
        self.resolve_from_raw_snapshot(current)
    }

    pub(super) fn state(&self) -> &ProviderState {
        &self.inner
    }

    pub(crate) fn resolve_from_raw_snapshot(
        &self,
        raw: Arc<Vec<OutboundNode>>,
    ) -> Arc<Vec<OutboundNode>> {
        if let Some(cached) = self.cache.load().as_deref()
            && Arc::ptr_eq(&cached.raw_snapshot, &raw)
        {
            return cached.filtered_snapshot.clone();
        }

        let filtered_arc = self.filter_nodes(&raw);

        // Validate under `publish_lock` so a concurrent provider refresh +
        // cache invalidation can never be overwritten with a superseded snapshot,
        // while allowing tracker rebuilds and traffic lookups to share one Arc.
        let _guard = self.publish_lock.lock();
        if let Some(cached) = self.cache.load().as_deref()
            && Arc::ptr_eq(&cached.raw_snapshot, &raw)
        {
            return cached.filtered_snapshot.clone();
        }
        if self.inner.is_snapshot_current(&raw) {
            self.cache.store(Some(Arc::new(FilteredSnapshot {
                raw_snapshot: raw,
                filtered_snapshot: filtered_arc.clone(),
            })));
        }

        filtered_arc
    }

    pub(crate) fn is_snapshot_current(
        &self,
        snapshot: &Arc<Vec<OutboundNode>>,
    ) -> bool {
        self.cache.load().as_deref().is_some_and(|cached| {
            Arc::ptr_eq(&cached.filtered_snapshot, snapshot)
                && self.inner.is_snapshot_current(&cached.raw_snapshot)
        })
    }

    pub(crate) fn invalidate_stale_cache(&self) {
        let _guard = self.publish_lock.lock();
        if let Some(cached) = self.cache.load().as_deref()
            && !self.inner.is_snapshot_current(&cached.raw_snapshot)
        {
            self.cache.store(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use arc_swap::ArcSwap;

    use super::*;
    use crate::{
        app::remote_content_manager::providers::proxy_provider::TestProviderSource,
        proxy::{direct, reject},
    };

    #[test]
    fn test_filtered_provider_view() {
        let p1 = OutboundNode::protocol(Arc::new(direct::Handler::new("HK 01")));
        let p2 = OutboundNode::protocol(Arc::new(direct::Handler::new("US 01")));
        let p3 = OutboundNode::protocol(Arc::new(direct::Handler::new("TW 01")));
        let reject_handler =
            OutboundNode::protocol(Arc::new(reject::Handler::new("REJECT")));

        let state = ProviderState::from_static(vec![p1, p2, p3]);

        // Test 1: Match HK
        let filter_hk = Arc::new(Regex::new(r"HK.*").unwrap());
        let filtered = FilteredProviderView::new(state.clone(), filter_hk, None);
        let res = filtered.proxies();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].name(), "HK 01");

        // Test 2: Caching check
        let res2 = filtered.proxies();
        assert!(Arc::ptr_eq(&res, &res2));

        // Test 3: No match without fallback
        let filter_sg = Arc::new(Regex::new(r"SG.*").unwrap());
        let filtered_empty =
            FilteredProviderView::new(state.clone(), filter_sg, None);
        let res_empty = filtered_empty.proxies();
        assert_eq!(res_empty.len(), 0);

        // Test 4: No match with fallback
        let filter_sg2 = Arc::new(Regex::new(r"SG.*").unwrap());
        let filtered_fallback = FilteredProviderView::new(
            state.clone(),
            filter_sg2,
            Some(reject_handler),
        );
        let res_fb = filtered_fallback.proxies();
        assert_eq!(res_fb.len(), 1);
        assert_eq!(res_fb[0].name(), "REJECT");

        // Test 5: Negative lookahead (filter out TW and US)
        let filter_lookahead =
            Arc::new(Regex::new(r"^(?!.*(?:TW|US)).*$").unwrap());
        let filtered_la =
            FilteredProviderView::new(state.clone(), filter_lookahead, None);
        let res_la = filtered_la.proxies();
        assert_eq!(res_la.len(), 1);
        assert_eq!(res_la[0].name(), "HK 01");

        // Test 6: Positive lookbehind
        let filter_lookbehind = Arc::new(Regex::new(r"(?<=HK\s)01").unwrap());
        let filtered_lb = FilteredProviderView::new(state, filter_lookbehind, None);
        let res_lb = filtered_lb.proxies();
        assert_eq!(res_lb.len(), 1);
        assert_eq!(res_lb[0].name(), "HK 01");
    }

    #[test]
    fn concurrent_refresh_during_filter_does_not_cache_stale_snapshot() {
        struct AdvancingSource {
            current: ArcSwap<Vec<OutboundNode>>,
            next: Arc<Vec<OutboundNode>>,
            advanced: AtomicBool,
        }

        impl TestProviderSource for AdvancingSource {
            fn proxies(&self) -> Arc<Vec<OutboundNode>> {
                let snap = self.current.load_full();
                // Simulate a provider refresh occurring immediately after the
                // reader grabbed the old snapshot and before cache publish.
                if !self.advanced.swap(true, Ordering::SeqCst) {
                    self.current.store(self.next.clone());
                }
                snap
            }

            fn is_snapshot_current(
                &self,
                snapshot: &Arc<Vec<OutboundNode>>,
            ) -> bool {
                Arc::ptr_eq(snapshot, &self.current.load_full())
            }
        }

        let old_node =
            OutboundNode::protocol(Arc::new(direct::Handler::new("HK 01")));
        let old_weak = old_node.downgrade();
        let new_node =
            OutboundNode::protocol(Arc::new(direct::Handler::new("HK 02")));
        let new_id = new_node.identity();

        let state = ProviderState::from_custom(
            Arc::new(AdvancingSource {
                current: ArcSwap::from_pointee(vec![old_node]),
                next: Arc::new(vec![new_node]),
                advanced: AtomicBool::new(false),
            }),
            None,
            None,
        );
        let filtered = FilteredProviderView::new(
            state,
            Arc::new(Regex::new(r"HK.*").unwrap()),
            None,
        );

        let stale_result = filtered.proxies();
        assert_eq!(stale_result.len(), 1);
        assert_eq!(stale_result[0].name(), "HK 01");
        drop(stale_result);

        assert!(
            old_weak.upgrade().is_none(),
            "stale filtered snapshot must not be written back into cache after refresh"
        );

        let fresh_1 = filtered.proxies();
        let fresh_2 = filtered.proxies();
        assert_eq!(fresh_1[0].identity(), new_id);
        assert!(Arc::ptr_eq(&fresh_1, &fresh_2));
    }
}
