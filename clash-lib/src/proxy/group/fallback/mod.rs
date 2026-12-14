use super::{GroupHandler, UdpPolicy};
use arc_swap::ArcSwapOption;
use std::{
    collections::HashSet,
    fmt::Debug, io,
    sync::{Arc, Weak, atomic::{AtomicU64, Ordering}},
};
use tracing::debug;

use crate::{
    app::remote_content_manager::{
        ProxyManager, providers::proxy_provider::ArcProxyProvider,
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

// Share one health version across all carriers for the same membership.
struct CachedFallback {
    members: Weak<Vec<OutboundNode>>,
    version: Arc<AtomicU64>,
    observed: u64,
    index: usize,
}

pub struct Handler {
    cached: ArcSwapOption<CachedFallback>,
    opts: HandlerOptions,
    providers: Providers,
    proxy_manager: ProxyManager,
}

impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fallback")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub(crate) fn select_cached(&self) -> Option<OutboundNode> { self.find_alive_proxy(false) }

    pub(crate) fn peek_selected_from(
        &self,
        proxies: &[OutboundNode],
        urls: &MemberUrls,
    ) -> Option<OutboundNode> {
        proxies.get(self.first_alive(proxies, urls)).cloned()
    }

    pub(crate) fn providers(&self) -> &Providers {
        &self.providers
    }

    pub(crate) fn route_changes_from(
        &self,
        proxies: &[OutboundNode],
        urls: &MemberUrls,
        sources: &mut Vec<RouteChange>,
    ) {
        self.providers.route_changes(sources);
        let fallback_url = self.opts.common_opts.url.as_deref();
        sources.extend(proxies.iter().enumerate().map(|(index, node)| {
            self.proxy_manager.route_changes_for(
                node,
                urls.url_at(index, fallback_url),
                false,
            )
        }));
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
            cached: ArcSwapOption::empty(),
            opts,
            providers: Providers::new(providers),
            proxy_manager,
        }
    }

    fn get_proxies(&self, touch: bool) -> Arc<Vec<OutboundNode>> {
        self.providers.get_proxies(touch)
    }

    fn find_alive_proxy(&self, touch: bool) -> Option<OutboundNode> {
        let (proxies, urls) = self.providers.get_members(touch);
        if proxies.is_empty() { return None; }
        let cached = self.cached.load();
        let version = match cached.as_deref() {
            Some(entry) if entry.members.as_ptr() == Arc::as_ptr(&proxies) => {
                if entry.observed == entry.version.load(Ordering::Acquire) {
                    return proxies.get(entry.index).cloned();
                }
                entry.version.clone()
            }
            _ => {
                let version = Arc::new(AtomicU64::new(0));
                let url = self.opts.common_opts.url.as_deref();
                for (index, node) in proxies.iter().enumerate() {
                    self.proxy_manager.health_handle_for(node, urls.url_at(index, url))
                        .register_version(Arc::downgrade(&version));
                }
                version
            }
        };
        let observed = version.load(Ordering::Acquire);
        let index = self.first_alive(&proxies, &urls);
        self.cached.store(Some(Arc::new(CachedFallback {
            members: Arc::downgrade(&proxies), version, observed, index,
        })));
        proxies.get(index).cloned()
    }

    fn first_alive(
        &self,
        proxies: &[OutboundNode],
        urls: &MemberUrls,
    ) -> usize {
        let fallback_url = self.opts.common_opts.url.as_deref();
        for (index, proxy) in proxies.iter().enumerate() {
            let probe_url = urls.url_at(index, fallback_url);
            if self.proxy_manager.alive_for(proxy, probe_url) {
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
        if self.opts.udp { UdpPolicy::Enabled } else { UdpPolicy::Selected }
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
