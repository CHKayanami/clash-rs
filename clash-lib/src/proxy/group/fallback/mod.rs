#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{collections::HashSet, fmt::Debug, io, sync::Arc};
use tracing::debug;

use super::{GroupHandler, UdpPolicy, health_cache::GroupHealthCache};
use crate::{
    app::remote_content_manager::{
        HealthInterest, ProxyHealthHandle, ProxyManager,
        providers::proxy_provider::ArcProxyProvider,
    },
    proxy::{
        HandlerCommonOptions, OutboundNode, OutboundType, RouteChange,
        group::GroupProxyAPIResponse,
        utils::provider_helper::{MemberUrls, Providers},
    },
    session::Session,
};

#[derive(Default, Clone)]
pub struct HandlerOptions {
    pub common_opts: HandlerCommonOptions,
    pub name: String,
    pub udp: bool,
}

struct CachedFallbackSelection {
    health_version: u64,
    selected_index: usize,
}

pub struct Handler {
    health_cache: GroupHealthCache<CachedFallbackSelection>,
    opts: HandlerOptions,
    providers: Providers,
    proxy_manager: ProxyManager,
    #[cfg(test)]
    scan_count: AtomicUsize,
}

impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fallback")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub(crate) fn select_cached(&self) -> Option<OutboundNode> {
        self.find_alive_proxy(false)
    }

    pub(crate) fn peek_selected_from(
        &self,
        proxies: &Arc<Vec<OutboundNode>>,
        urls: &MemberUrls,
    ) -> Option<OutboundNode> {
        self.find_alive_in(proxies, urls, false)
    }

    pub(crate) fn providers(&self) -> &Providers {
        &self.providers
    }

    pub(crate) fn invalidate_stale_cache(&self) {
        self.providers.invalidate_stale_cache();
        self.health_cache.invalidate_stale_cache();
    }

    pub(crate) fn route_changes_from(
        &self,
        proxies: &Arc<Vec<OutboundNode>>,
        urls: &MemberUrls,
        sources: &mut Vec<RouteChange>,
    ) {
        self.providers.route_changes(sources);
        self.health_cache.route_changes_from(
            proxies,
            urls,
            self.opts.common_opts.url.as_deref(),
            &self.proxy_manager,
            sources,
        );
    }

    pub fn new(
        opts: HandlerOptions,
        providers: Vec<ArcProxyProvider>,
        proxy_manager: ProxyManager,
    ) -> Self {
        if let Some(url) = opts.common_opts.url.as_deref() {
            proxy_manager.register_probe_url(url);
        }
        Self {
            health_cache: GroupHealthCache::new(HealthInterest::Alive),
            opts,
            providers: Providers::new(providers),
            proxy_manager,
            #[cfg(test)]
            scan_count: AtomicUsize::new(0),
        }
    }

    fn get_proxies(&self, touch: bool) -> Arc<Vec<OutboundNode>> {
        self.providers.get_proxies(touch)
    }

    fn find_alive_proxy(&self, touch: bool) -> Option<OutboundNode> {
        let (proxies, urls) = self.providers.get_members(touch);
        self.find_alive_in(&proxies, &urls, true)
    }

    fn find_alive_in(
        &self,
        proxies: &Arc<Vec<OutboundNode>>,
        urls: &MemberUrls,
        allow_replace_live: bool,
    ) -> Option<OutboundNode> {
        if proxies.is_empty() {
            return None;
        }

        if let Some(cache) = self.health_cache.load().as_deref()
            && cache.matches(proxies, urls)
            && let Some(sel) = cache.selection().load().as_deref()
            && sel.health_version == cache.health_version()
        {
            return proxies.get(sel.selected_index).cloned();
        }

        let cache = self.health_cache.get_or_build(
            proxies,
            urls,
            self.opts.common_opts.url.as_deref(),
            &self.proxy_manager,
            allow_replace_live,
        );

        let health_version = cache.health_version();
        if let Some(sel) = cache.selection().load().as_deref()
            && sel.health_version == health_version
        {
            return proxies.get(sel.selected_index).cloned();
        }

        let selected_index = self.first_alive_handles(proxies, cache.handles());
        let next = Arc::new(CachedFallbackSelection {
            health_version,
            selected_index,
        });
        cache.selection().rcu(|current| {
            if let Some(existing) = current
                && existing.health_version >= health_version
            {
                return Some(existing.clone());
            }
            Some(next.clone())
        });
        proxies.get(selected_index).cloned()
    }

    fn first_alive_handles(
        &self,
        proxies: &[OutboundNode],
        handles: &[ProxyHealthHandle],
    ) -> usize {
        #[cfg(test)]
        self.scan_count.fetch_add(1, Ordering::Relaxed);

        for (index, (proxy, handle)) in proxies.iter().zip(handles).enumerate() {
            if handle.alive() {
                debug!("`{}` fallback to `{}`", self.name(), proxy.name());
                return index;
            }
        }
        0
    }
}

impl GroupHandler for Handler {
    fn route_changes(&self, sources: &mut Vec<RouteChange>) {
        let (proxies, urls) = self.providers.get_members(false);
        self.route_changes_from(&proxies, &urls, sources);
    }

    fn name(&self) -> &str {
        &self.opts.name
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Fallback
    }

    fn udp_policy(&self) -> UdpPolicy {
        if self.opts.udp {
            UdpPolicy::Enabled
        } else {
            UdpPolicy::Selected
        }
    }

    fn select(
        &self,
        sess: &Session,
        excluded: &HashSet<usize>,
    ) -> io::Result<Option<OutboundNode>> {
        let _ = (sess, excluded);
        Ok(self.find_alive_proxy(true))
    }
}

impl GroupProxyAPIResponse for Handler {
    async fn get_proxies(&self) -> Vec<OutboundNode> {
        Handler::get_proxies(self, false).to_vec()
    }

    async fn get_active_proxy(&self) -> Option<OutboundNode> {
        Handler::find_alive_proxy(self, false)
    }

    fn get_latency_test_url(&self) -> Option<String> {
        self.opts.common_opts.url.clone()
    }

    fn icon(&self) -> Option<String> {
        self.opts.common_opts.icon.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, atomic::Ordering},
        time::Duration,
    };

    use arc_swap::ArcSwap;

    use super::{Handler, HandlerOptions};
    use crate::{
        app::remote_content_manager::ProxyManager,
        proxy::{
            OutboundNode,
            group::GroupProxyAPIResponse,
            mocks::MockDummyProxyProvider,
            utils::{
                provider_helper::MemberUrls,
                test_utils::noop::{NoopOutboundHandler, NoopResolver},
            },
        },
    };

    fn make_node(name: &str) -> OutboundNode {
        OutboundNode::protocol(Arc::new(NoopOutboundHandler {
            name: name.to_owned(),
        }))
    }

    #[tokio::test]
    async fn delay_only_changes_do_not_invalidate_fallback_cache_and_alive_changes_rescan_once() {
        let a = make_node("a");
        let b = make_node("b");
        let a_weak = a.downgrade();
        let slot = Arc::new(ArcSwap::from_pointee(vec![a.clone(), b.clone()]));
        let mut provider = MockDummyProxyProvider::new();
        provider.expect_proxies().returning({
            let slot = slot.clone();
            move || slot.load_full()
        });
        provider.expect_route_changes().returning(|| None);

        let pm = ProxyManager::new(Arc::new(NoopResolver), None);
        let handler = Handler::new(
            HandlerOptions {
                name: "FALLBACK".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(provider)],
            pm.clone(),
        );

        let snap = slot.load_full();
        let mut sources = Vec::new();
        handler.route_changes_from(&snap, &MemberUrls::Uniform(None), &mut sources);
        assert_eq!(sources.len(), 2);
        assert_eq!(handler.health_cache.snapshot_builds(), 1);

        // Initial selection scans once and shares the handles built by route_changes_from.
        assert_eq!(handler.select_cached().unwrap().name(), "a");
        assert_eq!(handler.scan_count.load(Ordering::Relaxed), 1);
        assert_eq!(handler.health_cache.snapshot_builds(), 1);

        // Repeated delay-only updates must NOT invalidate Fallback cache or emit alive changes.
        let alive_rxs: Vec<_> = sources.iter().map(|s| s.subscribe()).collect();
        for delay in [15, 60, 120] {
            pm.report_delay(&a, true, Duration::from_millis(delay)).await;
            pm.report_delay(&b, true, Duration::from_millis(delay + 5)).await;
            assert_eq!(handler.select_cached().unwrap().name(), "a");
            assert_eq!(
                handler
                    .peek_selected_from(&snap, &MemberUrls::Uniform(None))
                    .unwrap()
                    .name(),
                "a"
            );
        }
        assert_eq!(
            handler.scan_count.load(Ordering::Relaxed),
            1,
            "delay-only updates must trigger 0 Fallback rescans"
        );
        assert!(alive_rxs.iter().all(|rx| !rx.has_changed().unwrap()));

        // Alive transition invalidates and rescans exactly once.
        pm.report_alive(&a, false, None).await;
        assert!(alive_rxs[0].has_changed().unwrap());
        assert_eq!(handler.select_cached().unwrap().name(), "b");
        assert_eq!(handler.scan_count.load(Ordering::Relaxed), 2);
        assert_eq!(handler.get_active_proxy().await.unwrap().name(), "b");
        assert_eq!(handler.scan_count.load(Ordering::Relaxed), 2);

        // Provider refresh + invalidate_stale_cache releases retired nodes.
        drop((a, b, snap, sources, alive_rxs));
        let fresh = make_node("fresh");
        slot.store(Arc::new(vec![fresh]));
        handler.invalidate_stale_cache();
        assert!(
            a_weak.upgrade().is_none(),
            "fallback health cache must not pin retired handlers"
        );
        assert_eq!(handler.select_cached().unwrap().name(), "fresh");
        assert_eq!(handler.scan_count.load(Ordering::Relaxed), 3);
        assert_eq!(handler.health_cache.snapshot_builds(), 2);
    }
}
