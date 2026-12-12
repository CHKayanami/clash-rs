#[cfg(test)]
use arc_swap::ArcSwap;
#[cfg(test)]
use crate::proxy::utils::provider_helper::MemberUrls;
use super::{
    OutboundSnapshots,
    dependencies::{validate, validate_plain},
    utils::proxy_groups_dag_sort,
};
#[cfg(feature = "shadowquic")]
use crate::proxy::shadowquic;
#[cfg(feature = "shadowsocks")]
use crate::proxy::shadowsocks;
#[cfg(feature = "ssh")]
use crate::proxy::ssh;
#[cfg(feature = "tailscale")]
use crate::proxy::tailscale;
#[cfg(feature = "onion")]
use crate::proxy::tor;
#[cfg(feature = "tuic")]
use crate::proxy::tuic;
#[cfg(feature = "wireguard")]
use crate::proxy::wg;
use crate::{
    Error,
    app::{
        dns::ThreadSafeDNSResolver,
        profile::ThreadSafeCacheFile,
        remote_content_manager::{
            ProxyManager,
            healthcheck::HealthCheck,
            providers::{
                ProviderVehicleType, ThreadSafeProviderVehicle, file_vehicle,
                http_vehicle,
                proxy_provider::{
                    ArcProxyProvider, FilteredProxyProvider, PlainProvider,
                    ProxySetProvider, provider_identity,
                },
            },
        },
    },
    config::internal::proxy::{
        OutboundGroupProtocol, OutboundProxyProtocol, OutboundProxyProviderDef,
        PROXY_DIRECT, PROXY_GLOBAL, PROXY_REJECT,
    },
    print_and_exit,
    proxy::{
        OutboundNode, OutboundType, RouteChange, anytls,
        direct::{self},
        fallback,
        group::smart,
        converters::http::build_handler as build_http_handler,
        hysteria2, loadbalance, reject,
        selector::{self, ThreadSafeSelectorControl},
        socks, trojan, urltest,
        utils::{
            DialerProxyConnector, OutboundNodeRegistry, ProviderRegistry, RemoteConnector,
        },
        vless, vmess,
    },
};
use anyhow::Result;
use erased_serde::Serialize;
use hyper::Uri;
use fancy_regex::Regex;
use std::{collections::{HashMap, HashSet}, path::PathBuf, sync::Arc, time::Duration};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

static RESERVED_PROVIDER_NAME: &str = "default";

pub struct OutboundManager {
    /// Shared registry used by both OutboundManager lookups and the DNS /
    /// HTTP bootstrap clients.  Populated at the end of `new()` and is the
    /// single source of truth for all handlers after initialization.
    registry: OutboundNodeRegistry,
    /// name -> provider
    proxy_providers: HashMap<String, ArcProxyProvider>,
    proxy_manager: ProxyManager,
    selector_control: HashMap<String, ThreadSafeSelectorControl>,
}

static DEFAULT_LATENCY_TEST_URL: &str = "http://www.gstatic.com/generate_204";

pub type ThreadSafeOutboundManager = Arc<OutboundManager>;

impl Drop for OutboundManager {
    fn drop(&mut self) {
        // DNS and HTTP bootstrap clients share the outbound registry.
        // Groups in it hold health checks which refer back to DNS. Release
        // the owned entries when the manager goes away to break that cycle.
        // Publish the empty registry before releasing the old snapshot, since
        // cleanup may itself access shared runtime resources.
        let handlers = self.registry.swap(Arc::new(HashMap::new()));
        drop(handlers);
    }
}

/// Init process:
/// 1. Construct plain outbounds and publish bootstrap entries using
///    `load_plain_outbounds`, so available plain routes can be used to
///    download datasets
/// 2. Load all proxy providers from config, this should happen before loading
///    groups as groups may reference providers with `use_provider`
/// 3. Finally load all groups, and create `PlainProvider` for each explicit
///    referenced proxies in each group and register them in the
///    `proxy_providers` map.
/// 4. Create a `PlainProvider` for the global proxy set, which is the GLOBAL
///    selector, which should contain all plain outbound + provider proxies +
///    groups
///
/// Note that the `PlainProvider` is a special provider that contains plain
/// proxies for API compatibility with actual remote providers.
/// TODO: refactor this giant class
#[allow(clippy::too_many_arguments)]
impl OutboundManager {
    pub async fn new(
        outbounds: Vec<OutboundNode>,
        outbound_groups: Vec<OutboundGroupProtocol>,
        proxy_providers: HashMap<String, OutboundProxyProviderDef>,
        proxy_names: Vec<String>,
        dns_resolver: ThreadSafeDNSResolver,
        system_resolver: Option<ThreadSafeDNSResolver>,
        cache_store: ThreadSafeCacheFile,
        cwd: String,
        fw_mark: Option<u32>,
        registry: OutboundNodeRegistry,
    ) -> Result<Self, Error> {
        // Build all handlers in a plain HashMap during initialization.
        // Once fully assembled it is written into the shared registry so that
        // DNS clients and the HTTP client can look up any handler by name.
        let mut handlers: HashMap<String, OutboundNode> = HashMap::new();
        let provider_registry = HashMap::new();
        let selector_control = HashMap::new();
        let proxy_manager = ProxyManager::new(dns_resolver.clone(), fw_mark);

        let mut m = Self {
            registry,
            proxy_manager,
            selector_control,
            proxy_providers: provider_registry,
        };

        debug!("initializing proxy providers");
        m.load_proxy_providers(cwd, proxy_providers, dns_resolver, system_resolver)
            .await?;

        debug!("initializing handlers");
        m.load_handlers(
            &mut handlers,
            outbounds,
            outbound_groups,
            proxy_names,
            cache_store,
        )
        .await?;

        validate(&handlers).await?;

        // Publish the complete generation, removing stale bootstrap entries.
        m.registry.store(Arc::new(handlers));

        Ok(m)
    }

    /// Look up a handler by name. Returns `None` when the name is not
    /// registered.  The registry is read from an immutable snapshot.
    pub fn get_outbound(&self, name: &str) -> Option<OutboundNode> {
        self.registry.load().get(name).cloned()
    }

    pub(crate) fn get_outbound_or_direct(&self, name: &str) -> OutboundNode {
        let registry = self.registry.load();
        if let Some(handler) = registry.get(name) {
            return handler.clone();
        }
        debug!("unknown rule: {}, fallback to direct", name);
        registry.get(PROXY_DIRECT).unwrap().clone()
    }

    /// this doesn't populate history/liveness information
    pub fn get_proxy_provider(&self, name: &str) -> Option<ArcProxyProvider> {
        self.proxy_providers.get(name).cloned()
    }

    // API handles start
    pub fn get_selector_control(
        &self,
        name: &str,
    ) -> Option<ThreadSafeSelectorControl> {
        self.selector_control.get(name).cloned()
    }

    /// Get all proxies in the manager, excluding those in providers.
    pub async fn get_proxies(&self) -> HashMap<String, Box<dyn Serialize + Send>> {
        let mut r = HashMap::new();

        let handlers = self.registry.load_full();

        for (k, v) in handlers.iter() {
            let mut m = v.as_map().await;

            self.apply_common_proxy_fields(&mut m, v, k).await;

            r.insert(k.clone(), Box::new(m) as _);
        }

        r
    }

    pub async fn get_proxy(
        &self,
        proxy: &OutboundNode,
    ) -> HashMap<String, Box<dyn Serialize + Send>> {
        let mut r = proxy.as_map().await;
        self.apply_common_proxy_fields(&mut r, proxy, proxy.name())
            .await;

        r
    }

    async fn apply_common_proxy_fields(
        &self,
        m: &mut HashMap<String, Box<dyn Serialize + Send>>,
        proxy: &OutboundNode,
        name: &str,
    ) {
        let alive = self.proxy_manager.alive(name);
        let history = self.proxy_manager.delay_history(name).await;
        let support_udp = proxy.support_udp().await;

        let id = Uuid::new_v5(&Uuid::NAMESPACE_OID, name.as_bytes());
        m.insert("id".to_string(), Box::new(id.to_string()));
        m.insert("history".to_string(), Box::new(history));
        m.insert("alive".to_string(), Box::new(alive));
        m.insert("name".to_string(), Box::new(name.to_owned()));
        m.insert("type".to_string(), Box::new(proxy.proto().to_string()));
        m.insert("udp".to_string(), Box::new(support_udp));
        m.insert("uot".to_string(), Box::new(false));
        m.insert("xudp".to_string(), Box::new(false));
        m.insert("tfo".to_string(), Box::new(false));
        m.insert("mptcp".to_string(), Box::new(false));
        m.insert("smux".to_string(), Box::new(false));
        m.insert("interface".to_string(), Box::new(""));
        m.insert("dialer-proxy".to_string(), Box::new(""));
        m.insert("routing-mark".to_string(), Box::new(0));
        m.insert("provider-name".to_string(), Box::new(""));
        m.insert(
            "extra".to_string(),
            Box::new(HashMap::<String, String>::new()),
        );
    }

    /// a wrapper of proxy_manager.url_test so that proxy_manager is not exposed
    pub async fn url_test(
        &self,
        outbounds: &Vec<OutboundNode>,
        url: &str,
        timeout: Duration,
    ) -> Vec<std::io::Result<(Duration, Duration)>> {
        let proxy_manager = self.proxy_manager.clone();
        proxy_manager.check(outbounds, url, Some(timeout)).await
    }

    pub fn get_proxy_providers(&self) -> HashMap<String, ArcProxyProvider> {
        self.proxy_providers.clone()
    }

    pub(crate) fn capture_outbound_snapshots(&self) -> OutboundSnapshots {
        OutboundSnapshots {
            registry: self.registry.load_full(),
            providers: self.proxy_providers.values()
                .map(|provider| (provider_identity(provider), provider.proxies()))
                .collect(),
        }
    }

    pub(crate) fn invalidate_stale_provider_caches(&self) {
        for provider in self.proxy_providers.values() {
            provider.invalidate_stale_cache();
        }
        for node in self.registry.load().values() {
            if let Some(group) = node.as_group() {
                group.invalidate_stale_provider_caches();
            }
        }
    }

    pub(crate) fn prune_health_states(&self, capture: impl FnOnce() -> OutboundSnapshots) {
        self.proxy_manager.prune_health_states(capture);
    }

    pub fn collect_provider_route_changes(&self) -> Vec<RouteChange> {
        let mut raw: Vec<RouteChange> = self
            .proxy_providers
            .values()
            .filter_map(|provider| provider.route_changes())
            .collect();
        for node in self.registry.load().values() {
            if let Some(group) = node.as_group() {
                group.provider_route_changes(&mut raw);
            }
        }
        let mut seen = HashSet::with_capacity(raw.len());
        raw.retain(|change| seen.insert(change.identity()));
        raw
    }

    pub fn collect_group_route_changes(&self) -> Vec<RouteChange> {
        let mut raw = Vec::new();
        for node in self.registry.load().values() {
            if let Some(group) = node.as_group() {
                group.route_changes(&mut raw);
            }
        }
        let mut seen = HashSet::with_capacity(raw.len());
        raw.retain(|change| seen.insert(change.identity()));
        raw
    }

    /// Computes both the active protocol outbound IDs and the full protocol
    /// outbound set from a single fixed provider snapshot generation, using
    /// read-only group selection inspection so tracking never mutates sticky
    /// group state (such as `url-test` hysteresis).
    #[cfg(test)]
    pub(crate) fn snapshot_idle_keep_state(
        &self,
        root_targets: &[String],
    ) -> (HashSet<usize>, Vec<OutboundNode>) {
        let OutboundSnapshots { registry, providers: provider_snapshots } =
            self.capture_outbound_snapshots();

        let mut seen = HashSet::new();
        let mut all_protocols = Vec::new();
        let mut record_protocol = |node: &OutboundNode| {
            if node.as_protocol().is_some() && seen.insert(node.identity()) {
                all_protocols.push(node.clone());
            }
        };

        for node in registry.values() {
            record_protocol(node);
        }
        for snapshot in provider_snapshots.values() {
            for node in snapshot.iter() {
                record_protocol(node);
            }
        }

        let mut group_members: HashMap<usize, (Arc<Vec<OutboundNode>>, MemberUrls)> =
            HashMap::new();
        for node in registry.values() {
            if let Some(group) = node.as_group() {
                let (members, urls) =
                    group.members_from_snapshots(&provider_snapshots);
                for member in members.iter() {
                    record_protocol(member);
                }
                group_members.insert(node.identity(), (members, urls));
            }
        }

        let mut queue: Vec<OutboundNode> = root_targets
            .iter()
            .filter_map(|name| registry.get(name).cloned())
            .collect();
        let mut visited = HashSet::with_capacity(queue.len());
        let mut active_protocols = HashSet::new();

        while let Some(node) = queue.pop() {
            if !visited.insert(node.identity()) {
                continue;
            }
            match &node {
                OutboundNode::Protocol(_) => {
                    let id = node.identity();
                    active_protocols.insert(id);
                    record_protocol(&node);
                    if let Some(dep) = node.dialer_dependency().or_else(|| {
                        node.support_dialer()
                            .and_then(|name| registry.get(name).cloned())
                    }) {
                        queue.push(dep);
                    }
                }
                OutboundNode::Group(group) => {
                    let Some((members, urls)) = group_members.get(&node.identity())
                    else {
                        continue;
                    };
                    if group.stable_selection() {
                        if let Some(selected) =
                            group.peek_selected_from(members, urls)
                        {
                            queue.push(selected);
                        }
                    } else {
                        for member in members.iter() {
                            queue.push(member.clone());
                        }
                    }
                }
            }
        }

        (active_protocols, all_protocols)
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn direct_outbound_names(&self) -> HashSet<Arc<str>> {
        let registry = self.registry.load_full();
        let mut direct_outbounds = HashSet::new();
        for (name, node) in registry.iter() {
            if node.effective_outbound_type() == OutboundType::Direct {
                direct_outbounds.insert(Arc::from(name.as_str()));
            }
        }
        direct_outbounds
    }

    #[cfg(test)]
    pub fn new_for_test(handlers: HashMap<String, OutboundNode>) -> Self {
        let proxy_manager = ProxyManager::new(
            Arc::new(crate::app::dns::MockClashResolver::new()),
            None,
        );
        Self::new_for_test_with_proxy_manager(handlers, proxy_manager)
    }

    #[cfg(test)]
    pub(crate) fn new_for_test_with_proxy_manager(
        handlers: HashMap<String, OutboundNode>,
        proxy_manager: ProxyManager,
    ) -> Self {
        Self::new_for_test_with_providers(handlers, HashMap::new(), proxy_manager)
    }

    #[cfg(test)]
    pub(crate) fn new_for_test_with_providers(
        handlers: HashMap<String, OutboundNode>,
        proxy_providers: HashMap<String, ArcProxyProvider>,
        proxy_manager: ProxyManager,
    ) -> Self {
        let registry = Arc::new(ArcSwap::from_pointee(handlers));
        Self {
            registry,
            proxy_providers,
            proxy_manager,
            selector_control: HashMap::new(),
        }
    }

    // API handlers end

    fn load_single_plain_outbound(
        outbound: OutboundProxyProtocol,
        connector: Option<Arc<RemoteConnector>>,
    ) -> Option<OutboundNode> {
        match outbound {
            OutboundProxyProtocol::Direct(d) => {
                Some(OutboundNode::protocol(Arc::new(direct::Handler::new(&d.name))))
            }
            OutboundProxyProtocol::Reject(r) => {
                Some(OutboundNode::protocol(Arc::new(reject::Handler::new(&r.name))))
            }
            #[cfg(feature = "shadowsocks")]
            OutboundProxyProtocol::Ss(s) => {
                let name = s.common_opts.name.clone();
                crate::proxy::converters::shadowsocks::build_handler(&s, connector)
                    .map(|x: shadowsocks::outbound::Handler| {
                        OutboundNode::protocol(Arc::new(x))
                    })
                    .inspect_err(|e| {
                        error!(
                            "failed to load shadowsocks outbound {}: {}",
                            name, e
                        );
                    })
                    .ok()
            }
            OutboundProxyProtocol::Http(s) => {
                let name = s.common_opts.name.clone();
                build_http_handler(&s, connector)
                    .map(|x| OutboundNode::protocol(Arc::new(x)))
                    .inspect_err(|e| {
                        error!("failed to load http outbound {}: {}", name, e);
                    })
                    .ok()
            }
            OutboundProxyProtocol::Socks5(s) => {
                let name = s.common_opts.name.clone();
                crate::proxy::converters::socks5::build_handler(&s, connector)
                    .map(|x: socks::outbound::Handler| {
                        OutboundNode::protocol(Arc::new(x))
                    })
                    .inspect_err(|e| {
                        error!("failed to load socks5 outbound {}: {}", name, e);
                    })
                    .ok()
            }
            OutboundProxyProtocol::Anytls(v) => {
                let name = v.common_opts.name.clone();
                crate::proxy::converters::anytls::build_handler(&v, connector)
                    .map(|x: anytls::Handler| OutboundNode::protocol(Arc::new(x)))
                    .inspect_err(|e| {
                        error!("failed to load anytls outbound {}: {}", name, e);
                    })
                    .ok()
            }
            OutboundProxyProtocol::Vmess(v) => {
                let name = v.common_opts.name.clone();
                crate::proxy::converters::vmess::build_handler(&v, connector)
                    .map(|x: vmess::Handler| OutboundNode::protocol(Arc::new(x)))
                    .inspect_err(|e| {
                        error!("failed to load vmess outbound {}: {}", name, e);
                    })
                    .ok()
            }
            OutboundProxyProtocol::Vless(v) => {
                let name = v.common_opts.name.clone();
                crate::proxy::converters::vless::build_handler(&v, connector)
                    .map(|x: vless::Handler| OutboundNode::protocol(Arc::new(x)))
                    .inspect_err(|e| {
                        error!("failed to load vless outbound {}: {}", name, e);
                    })
                    .ok()
            }
            OutboundProxyProtocol::Trojan(v) => {
                let name = v.common_opts.name.clone();
                crate::proxy::converters::trojan::build_handler(&v, connector)
                    .map(|x: trojan::Handler| OutboundNode::protocol(Arc::new(x)))
                    .inspect_err(|e| {
                        error!("failed to load trojan outbound {}: {}", name, e);
                    })
                    .ok()
            }
            OutboundProxyProtocol::Hysteria2(h) => {
                let name = h.name.clone();
                h.try_into()
                    .map(|x: hysteria2::Handler| OutboundNode::protocol(Arc::new(x)))
                    .inspect_err(|e| {
                        error!("failed to load hysteria2 outbound {}: {}", name, e);
                    })
                    .ok()
            }
            #[cfg(feature = "wireguard")]
            OutboundProxyProtocol::Wireguard(wg) => {
                let name = wg.common_opts.name.clone();
                crate::proxy::converters::wireguard::build_handler(&wg, connector)
                    .map(|x: wg::Handler| OutboundNode::protocol(Arc::new(x)))
                    .inspect_err(|e| {
                        error!("failed to load wireguard outbound {}: {}", name, e);
                    })
                    .ok()
            }
            #[cfg(feature = "ssh")]
            OutboundProxyProtocol::Ssh(ssh) => {
                let name = ssh.common_opts.name.clone();
                crate::proxy::converters::ssh::build_handler(&ssh, connector)
                    .map(|x: ssh::Handler| OutboundNode::protocol(Arc::new(x)))
                    .inspect_err(|e| {
                        error!("failed to load ssh outbound {}: {}", name, e);
                    })
                    .ok()
            }
            #[cfg(feature = "onion")]
            OutboundProxyProtocol::Tor(tor) => {
                let name = tor.name.clone();
                tor.try_into()
                    .map(|x: tor::Handler| OutboundNode::protocol(Arc::new(x)))
                    .inspect_err(|e| {
                        error!("failed to load tor outbound {}: {}", name, e);
                    })
                    .ok()
            }
            #[cfg(feature = "tuic")]
            OutboundProxyProtocol::Tuic(tuic) => {
                let name = tuic.common_opts.name.clone();
                tuic.try_into()
                    .map(|x: tuic::Handler| OutboundNode::protocol(Arc::new(x)))
                    .inspect_err(|e| {
                        error!("failed to load tuic outbound {}: {}", name, e);
                    })
                    .ok()
            }
            #[cfg(feature = "shadowquic")]
            OutboundProxyProtocol::ShadowQuic(sqcfg) => {
                let name = sqcfg.common_opts.name.clone();
                sqcfg
                    .try_into()
                    .map(|x: shadowquic::Handler| OutboundNode::protocol(Arc::new(x)))
                    .inspect_err(|e| {
                        error!("failed to load shadowquic outbound {}: {}", name, e);
                    })
                    .ok()
            }
            #[cfg(feature = "tailscale")]
            OutboundProxyProtocol::Tailscale(tscfg) => {
                let name = tscfg.name.clone();
                tscfg
                    .try_into()
                    .map(|x: tailscale::Handler| OutboundNode::protocol(Arc::new(x)))
                    .inspect_err(|e| {
                        error!("failed to load tailscale outbound {}: {}", name, e);
                    })
                    .ok()
            }
        }
    }

    pub fn load_plain_outbounds(
        outbounds: Vec<OutboundProxyProtocol>,
        registry: &OutboundNodeRegistry,
    ) -> Result<Vec<OutboundNode>, Error> {
        Self::load_provider_outbounds(outbounds, registry, None)
    }

    pub(crate) fn load_provider_outbounds(
        outbounds: Vec<OutboundProxyProtocol>,
        registry: &OutboundNodeRegistry,
        local: Option<&ProviderRegistry>,
    ) -> Result<Vec<OutboundNode>, Error> {
        validate_plain(&outbounds)?;
        let mut handlers = Vec::with_capacity(outbounds.len());
        let mut names = HashSet::new();
        for outbound in outbounds {
            let name = outbound.name().to_owned();
            if !names.insert(name.clone()) {
                return Err(Error::InvalidConfig(format!("duplicate proxy name: {name}")));
            }
            let dialer = outbound.dialer_proxy().map(str::to_owned);
            let connector = dialer.as_ref().map(|name| {
                let connector = DialerProxyConnector::new(name.clone(), registry);
                let connector = match local {
                    Some(local) => connector.with_local(local),
                    None => connector,
                };
                Arc::new(RemoteConnector::DialerProxy(connector))
            });
            let handler = Self::load_single_plain_outbound(outbound, connector)
                .ok_or_else(|| Error::InvalidConfig(format!("failed to construct outbound {name}")))?;
            if dialer.as_deref() != handler.support_dialer() {
                return Err(Error::InvalidConfig(format!("dialer-proxy is unsupported for {name}")));
            }
            handlers.push(handler);
        }
        Ok(handlers)
    }

}

impl OutboundManager {
    /// Load handlers from the provided outbound protocols and groups.
    /// handlers in proxy_providers are not loaded here as they are stored in
    /// the provider separately.
    async fn load_handlers(
        &mut self,
        handlers: &mut HashMap<String, OutboundNode>,
        outbounds: Vec<OutboundNode>,
        outbound_groups: Vec<OutboundGroupProtocol>,
        proxy_names: Vec<String>,
        cache_store: ThreadSafeCacheFile,
    ) -> Result<(), Error> {
        handlers.extend(outbounds.into_iter().map(|h| {
            let name = h.name().to_owned();
            (name, h)
        }));

        self.load_group_outbounds(
            handlers,
            outbound_groups,
            &proxy_names,
            cache_store.clone(),
        )
        .await?;

        // insert GLOBAL
        let mut g = vec![];
        let mut keys = handlers.keys().collect::<Vec<_>>();
        keys.sort_by(|a, b| {
            proxy_names
                .iter()
                .position(|x| &x == a)
                .cmp(&proxy_names.iter().position(|x| &x == b))
        });
        for name in keys {
            g.push(handlers.get(name).unwrap().clone());
        }
        let hc = HealthCheck::new(
            g.clone(),
            DEFAULT_LATENCY_TEST_URL.to_owned(),
            0, // this is a manual HC
            true,
            self.proxy_manager.clone(),
        );

        let pd: ArcProxyProvider =
            Arc::new(PlainProvider::new(PROXY_GLOBAL.to_owned(), g, hc)?);

        let stored_selection = cache_store.get_selected(PROXY_GLOBAL);
        let mut providers: Vec<ArcProxyProvider> = vec![pd.clone()];
        for p in self.proxy_providers.values() {
            let vehicle_type = p.vehicle_type();
            if matches!(
                vehicle_type,
                ProviderVehicleType::Http | ProviderVehicleType::File
            ) {
                providers.push(p.clone());
            }
        }

        let h = selector::Handler::new(
            selector::HandlerOptions {
                name: PROXY_GLOBAL.to_owned(),
                udp: true,
                common_opts: crate::proxy::HandlerCommonOptions {
                    icon: None,
                    ..Default::default()
                },
            },
            providers,
            stored_selection,
        )
        .await;

        self.proxy_providers
            .insert(RESERVED_PROVIDER_NAME.to_owned(), pd);
        handlers.insert(PROXY_GLOBAL.to_owned(), OutboundNode::group(Arc::new(h.clone())));
        self.selector_control
            .insert(PROXY_GLOBAL.to_owned(), Arc::new(h));

        Ok(())
    }

    /// Common boilerplate: build providers list from proxies and
    /// use_provider. Returns `Vec<ArcProxyProvider>`
    /// directly — the caller checks for emptiness.
    #[allow(clippy::too_many_arguments)]
    fn build_group_providers(
        group: &OutboundGroupProtocol,
        interval: u64,
        lazy: bool,
        handlers: &HashMap<String, OutboundNode>,
        proxy_names: &[String],
        proxy_manager: &ProxyManager,
        provider_registry: &mut HashMap<String, ArcProxyProvider>,
    ) -> Result<Vec<ArcProxyProvider>, Error> {
        let name = group.name();
        let url = group.url().unwrap_or(DEFAULT_LATENCY_TEST_URL);
        let mut providers: Vec<ArcProxyProvider> = vec![];
        let include_all = group.include_all().unwrap_or(false);

        let filter_re = if let Some(pattern) = group.filter() {
            Some(Arc::new(Regex::new(pattern).map_err(|e| {
                Error::InvalidConfig(format!(
                    "invalid filter regex `{pattern}` in proxy group `{name}`: {e}"
                ))
            })?))
        } else {
            None
        };

        let fallback_handler = if let Some(fb) = group.empty_fallback() {
            handlers
                .get(fb)
                .cloned()
                .or_else(|| {
                    if fb == PROXY_DIRECT || fb.eq_ignore_ascii_case("direct") {
                        Some(OutboundNode::protocol(Arc::new(direct::Handler::new(fb))))
                    } else if fb == PROXY_REJECT || fb.eq_ignore_ascii_case("reject") {
                        Some(OutboundNode::protocol(Arc::new(reject::Handler::new(fb))))
                    } else {
                        warn!(
                            "empty-fallback proxy `{}` not found for group `{}`, ignoring",
                            fb, name
                        );
                        None
                    }
                })
        } else {
            None
        };

        let mut group_proxies = group.proxies().cloned().unwrap_or_default();
        if include_all {
            for p_name in proxy_names {
                if p_name != name
                    && p_name != PROXY_DIRECT
                    && p_name != PROXY_REJECT
                    && !p_name.eq_ignore_ascii_case("reject")
                    && !group_proxies.contains(p_name)
                    && let Some(h) = handlers.get(p_name)
                    && h.as_group().is_none()
                    && !matches!(h.proto(), OutboundType::Reject)
                {
                    if let Some(re) = &filter_re {
                        if !re.is_match(p_name).unwrap_or(false) {
                            continue;
                        }
                    }
                    group_proxies.push(p_name.clone());
                }
            }
        }

        if !group_proxies.is_empty() {
            let pd = Self::make_provider_from_proxies(
                name,
                &group_proxies,
                url,
                interval,
                lazy,
                handlers,
                proxy_manager.clone(),
                provider_registry,
            )?;
            providers.push(pd);
        }

        let mut group_providers =
            group.use_provider().cloned().unwrap_or_default();
        if include_all {
            for (provider_name, provider) in provider_registry.iter() {
                if provider_name != RESERVED_PROVIDER_NAME
                    && provider_name != name
                    && !group_providers.contains(provider_name)
                    && matches!(
                        provider.vehicle_type(),
                        ProviderVehicleType::Http | ProviderVehicleType::File
                    )
                {
                    group_providers.push(provider_name.clone());
                }
            }
        }

        for provider_name in &group_providers {
            let provider = provider_registry
                .get(provider_name)
                .unwrap_or_else(|| {
                    print_and_exit!("provider {} not found", provider_name);
                })
                .clone();
            if let Some(re) = &filter_re {
                providers.push(Arc::new(FilteredProxyProvider::new(
                    provider,
                    re.clone(),
                    fallback_handler.clone(),
                )));
            } else {
                providers.push(provider);
            }
        }

        if providers.is_empty() {
            if let Some(fb_handler) = fallback_handler {
                let fallback_proxies = vec![fb_handler];
                let hc = HealthCheck::new(
                    fallback_proxies.clone(),
                    url.to_owned(),
                    interval,
                    lazy,
                    proxy_manager.clone(),
                );
                let pd: ArcProxyProvider = Arc::new(
                    PlainProvider::new(name.to_owned(), fallback_proxies, hc).map_err(|x| {
                        Error::InvalidConfig(format!("invalid provider config: {x}"))
                    })?,
                );
                provider_registry.insert(name.to_owned(), pd.clone());
                providers.push(pd);
            }
        }

        Ok(providers)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_provider_from_proxies(
        name: &str,
        proxies: &[String],
        url: &str,
        interval: u64,
        lazy: bool,
        handlers: &HashMap<String, OutboundNode>,
        proxy_manager: ProxyManager,
        provider_registry: &mut HashMap<String, ArcProxyProvider>,
    ) -> Result<ArcProxyProvider, Error> {
        if name == PROXY_DIRECT || name == PROXY_REJECT {
            return Err(Error::InvalidConfig(format!(
                "proxy group name `{name}` is reserved"
            )));
        }
        let proxies = proxies
            .iter()
            .map(|x| {
                handlers
                    .get(x)
                    .ok_or_else(|| {
                        Error::InvalidConfig(format!("proxy {x} not found"))
                    })
                    .cloned()
            })
            .collect::<Result<Vec<_>, _>>()?;

        let hc = HealthCheck::new(
            proxies.clone(),
            url.to_owned(),
            interval,
            lazy,
            proxy_manager,
        );

        let pd: ArcProxyProvider = Arc::new(
            PlainProvider::new(name.to_owned(), proxies, hc).map_err(|x| {
                Error::InvalidConfig(format!("invalid provider config: {x}"))
            })?,
        );

        provider_registry.insert(name.to_owned(), pd.clone());

        Ok(pd)
    }

    async fn load_group_outbounds(
        &mut self,
        handlers: &mut HashMap<String, OutboundNode>,
        outbound_groups: Vec<OutboundGroupProtocol>,
        proxy_names: &[String],
        cache_store: ThreadSafeCacheFile,
    ) -> Result<(), Error> {
        // Sort outbound groups to ensure dependencies are resolved
        let mut outbound_groups = outbound_groups;
        proxy_groups_dag_sort(&mut outbound_groups)?;

        let proxy_manager = &self.proxy_manager;
        let provider_registry = &mut self.proxy_providers;
        let selector_control = &mut self.selector_control;

        // Initialize handlers for each outbound group protocol
        for outbound_group in outbound_groups.iter() {
            match outbound_group {
                OutboundGroupProtocol::UrlTest(proto) => {
                    let providers = Self::build_group_providers(
                        outbound_group,
                        proto.interval,
                        proto.lazy.unwrap_or_default(),
                        handlers,
                        proxy_names,
                        proxy_manager,
                        provider_registry,
                    )?;
                    if providers.is_empty() {
                        return Err(Error::InvalidConfig(format!(
                            "proxy group {} has no proxies",
                            proto.name
                        )));
                    }

                    let url_test = urltest::Handler::new(
                        urltest::HandlerOptions {
                            name: proto.name.clone(),
                            common_opts: crate::proxy::HandlerCommonOptions {
                                icon: proto.icon.clone(),
                                url: Some(proto.url.clone()),
                                connector: None,
                                tfo: false,
                            },
                            ..Default::default()
                        },
                        proto.tolerance.unwrap_or_default(),
                        providers,
                        proxy_manager.clone(),
                    );

                    handlers.insert(proto.name.clone(), OutboundNode::group(Arc::new(url_test)));
                }
                OutboundGroupProtocol::Fallback(proto) => {
                    let providers = Self::build_group_providers(
                        outbound_group,
                        proto.interval,
                        proto.lazy.unwrap_or_default(),
                        handlers,
                        proxy_names,
                        proxy_manager,
                        provider_registry,
                    )?;
                    if providers.is_empty() {
                        return Err(Error::InvalidConfig(format!(
                            "proxy group {} has no proxies",
                            proto.name
                        )));
                    }

                    handlers.insert(
                        proto.name.clone(),
                        OutboundNode::group(Arc::new(fallback::Handler::new(
                            fallback::HandlerOptions {
                                name: proto.name.clone(),
                                common_opts: crate::proxy::HandlerCommonOptions {
                                    icon: proto.icon.clone(),
                                    url: Some(proto.url.clone()),
                                    connector: None,
                                    tfo: false,
                                },
                                ..Default::default()
                            },
                            providers,
                            proxy_manager.clone(),
                        ))),
                    );
                }
                OutboundGroupProtocol::LoadBalance(proto) => {
                    let providers = Self::build_group_providers(
                        outbound_group,
                        proto.interval,
                        proto.lazy.unwrap_or_default(),
                        handlers,
                        proxy_names,
                        proxy_manager,
                        provider_registry,
                    )?;
                    if providers.is_empty() {
                        return Err(Error::InvalidConfig(format!(
                            "proxy group {} has no proxies",
                            proto.name
                        )));
                    }

                    handlers.insert(
                        proto.name.clone(),
                        OutboundNode::group(Arc::new(loadbalance::Handler::new(
                            loadbalance::HandlerOptions {
                                name: proto.name.clone(),
                                common_opts: crate::proxy::HandlerCommonOptions {
                                    icon: proto.icon.clone(),
                                    url: Some(proto.url.clone()),
                                    connector: None,
                                    tfo: false,
                                },
                                ..Default::default()
                            },
                            providers,
                            proxy_manager.clone(),
                        ))),
                    );
                }
                OutboundGroupProtocol::Select(proto) => {
                    let providers = Self::build_group_providers(
                        outbound_group,
                        0,
                        true,
                        handlers,
                        proxy_names,
                        proxy_manager,
                        provider_registry,
                    )?;
                    if providers.is_empty() {
                        return Err(Error::InvalidConfig(format!(
                            "proxy group {} has no proxies",
                            proto.name
                        )));
                    }

                    let stored_selection =
                        cache_store.get_selected(&proto.name);

                    let selector = selector::Handler::new(
                        selector::HandlerOptions {
                            name: proto.name.clone(),
                            udp: proto.udp.unwrap_or(true),
                            common_opts: crate::proxy::HandlerCommonOptions {
                                icon: proto.icon.clone(),
                                url: proto.url.clone(),
                                connector: None,
                                tfo: false,
                            },
                        },
                        providers,
                        stored_selection,
                    )
                    .await;

                    handlers.insert(proto.name.clone(), OutboundNode::group(Arc::new(selector.clone())));
                    selector_control.insert(proto.name.clone(), Arc::new(selector));
                }
                OutboundGroupProtocol::Smart(proto) => {
                    let providers = Self::build_group_providers(
                        outbound_group,
                        0,
                        proto.lazy.unwrap_or_default(),
                        handlers,
                        proxy_names,
                        proxy_manager,
                        provider_registry,
                    )?;
                    if providers.is_empty() {
                        return Err(Error::InvalidConfig(format!(
                            "proxy group {} has no proxies",
                            proto.name
                        )));
                    }

                    handlers.insert(
                        proto.name.clone(),
                        OutboundNode::group(Arc::new(
                            smart::Handler::new_with_cache(
                                smart::HandlerOptions {
                                    name: proto.name.clone(),
                                    common_opts:
                                        crate::proxy::HandlerCommonOptions {
                                            icon: proto.icon.clone(),
                                            url: proto.url.clone(),
                                            connector: None,
                                            tfo: false,
                                        },
                                    udp: proto.udp.unwrap_or(true),
                                    max_retries: proto.max_retries,
                                    bandwidth_weight: proto.bandwidth_weight,
                                },
                                providers,
                                proxy_manager.clone(),
                                cache_store.clone(),
                            )
                            .await,
                        )),
                    );
                }
            }
        }

        Ok(())
    }

    async fn load_proxy_providers(
        &mut self,
        cwd: String,
        proxy_providers: HashMap<String, OutboundProxyProviderDef>,
        resolver: ThreadSafeDNSResolver,
        system_resolver: Option<ThreadSafeDNSResolver>,
    ) -> Result<(), Error> {
        let proxy_manager = &self.proxy_manager;
        let provider_registry = &mut self.proxy_providers;
        fn make_proxy_set_provider(
            name: &str,
            vehicle: ThreadSafeProviderVehicle,
            interval_secs: u64,
            hc: HealthCheck,
            registry: &OutboundNodeRegistry,
            cwd: PathBuf,
        ) -> Result<ArcProxyProvider, Error> {
            ProxySetProvider::new(
                name.to_owned(),
                Duration::from_secs(interval_secs),
                vehicle,
                hc,
                Some(registry.clone()),
                cwd,
            )
            .map(|p| Arc::new(p) as ArcProxyProvider)
            .map_err(|x| {
                Error::InvalidConfig(format!("invalid provider config: {x}"))
            })
        }

        for (name, provider) in proxy_providers.into_iter() {
            let (vehicle, interval_secs, health_check) = match provider {
                OutboundProxyProviderDef::Http(http) => {
                    let path = http
                        .path
                        .filter(|p| !p.trim().is_empty())
                        .unwrap_or_else(|| {
                            let md5 =
                                crate::common::utils::md5_str(http.url.as_bytes());
                            format!("proxy_providers/{md5}")
                        });
                    let resolver_to_use = if http.proxy.is_some() {
                        resolver.clone()
                    } else {
                        system_resolver.clone().unwrap_or_else(|| resolver.clone())
                    };
                    let vehicle = http_vehicle::Vehicle::new(
                        http.url.parse::<Uri>().unwrap_or_else(|_| {
                            print_and_exit!("invalid provider url: {}", http.url);
                        }),
                        path,
                        Some(cwd.clone()),
                        resolver_to_use,
                        http.proxy,
                        Some(self.registry.clone()),
                        http.header,
                    );
                    (
                        Arc::new(vehicle) as ThreadSafeProviderVehicle,
                        http.interval,
                        http.health_check,
                    )
                }
                OutboundProxyProviderDef::File(file) => {
                    let vehicle = file_vehicle::Vehicle::new(
                        PathBuf::from(cwd.clone())
                            .join(&file.path)
                            .to_str()
                            .unwrap(),
                    );
                    (
                        Arc::new(vehicle) as ThreadSafeProviderVehicle,
                        file.interval.unwrap_or_default(),
                        file.health_check,
                    )
                }
            };

            let hc = HealthCheck::new(
                vec![],
                health_check.url,
                health_check.interval,
                health_check.lazy.unwrap_or_default(),
                proxy_manager.clone(),
            );

            let provider = make_proxy_set_provider(
                &name,
                vehicle,
                interval_secs,
                hc,
                &self.registry,
                PathBuf::from(&cwd),
            )?;
            provider_registry.insert(name, provider);
        }

        let mut failed = Vec::new();
        for p in provider_registry.values() {
            let name = p.name().to_owned();
            info!("initializing provider {}", name);
            if let Err(err) = p.initialize().await {
                error!("failed to initialize proxy provider {}: {}", name, err);
                failed.push(name);
                continue;
            }
            info!("initialized provider {}", name);
        }
        for name in &failed {
            provider_registry.remove(name);
        }

        Ok(())
    }
}

#[cfg(test)]
#[allow(unused_imports)]
mod tests {
    use super::*;
    use crate::app::remote_content_manager::ProxyManager;
    use crate::config::internal::proxy::{
        CommonConfigOptions, OutboundGroupProtocol, OutboundProxyProtocol,
        OutboundShadowsocks, OutboundGroupUrlTest,
    };
    use crate::proxy::utils::test_utils::noop::NoopResolver;

    #[tokio::test]
    async fn prune_health_states_uses_current_registry_and_provider_snapshots() {
        use crate::proxy::mocks::MockDummyProxyProvider;

        let proxy_manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let old = OutboundNode::protocol(Arc::new(direct::Handler::new("old")));
        let new = OutboundNode::protocol(Arc::new(direct::Handler::new("new")));
        let static_node = OutboundNode::protocol(Arc::new(direct::Handler::new("static")));
        let snapshots = Arc::new(ArcSwap::from_pointee(vec![old.clone()]));
        let mut provider = MockDummyProxyProvider::new();
        provider.expect_proxies().returning({
            let snapshots = snapshots.clone();
            move || snapshots.load_full()
        });
        let provider: ArcProxyProvider = Arc::new(provider);
        let manager = OutboundManager::new_for_test_with_providers(
            HashMap::from([(static_node.name().to_owned(), static_node)]),
            HashMap::from([("provider".to_owned(), provider)]),
            proxy_manager.clone(),
        );

        for name in ["old", "new", "static"] {
            proxy_manager.report_alive(name, false, None).await;
        }
        snapshots.store(Arc::new(vec![new]));
        manager.prune_health_states(|| manager.capture_outbound_snapshots());

        assert!(proxy_manager.alive(old.name()));
        assert!(!proxy_manager.alive("new"));
        assert!(!proxy_manager.alive("static"));
    }

    #[test]
    fn test_drop_clears_registry_while_readers_keep_their_snapshot() {
        let handler: OutboundNode = OutboundNode::protocol(Arc::new(direct::Handler::new("node")));
        let weak = handler.downgrade();
        let manager = OutboundManager::new_for_test(
            HashMap::from([("node".to_owned(), handler)]),
        );
        let registry = manager.registry.clone();
        let snapshot = registry.load_full();

        drop(manager);
        assert!(registry.load().is_empty());
        assert!(snapshot.contains_key("node"));
        assert!(weak.upgrade().is_some());

        drop(snapshot);
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn test_unresolved_dialer_dependencies_are_rejected() {
        let make_proxy = |name: &str, dialer: &str| {
            let yaml = format!(
                "type: socks5\nname: {name}\nserver: 127.0.0.1\nport: 1080\ndialer-proxy: {dialer}\n"
            );
            yaml_serde::from_str::<OutboundProxyProtocol>(&yaml).unwrap()
        };
        for configs in [
            vec![make_proxy("a", "missing")],
            vec![make_proxy("a", "a")],
            vec![make_proxy("a", "b"), make_proxy("b", "a")],
        ] {
            let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
            if let Ok(handlers) = OutboundManager::load_plain_outbounds(configs, &registry) {
                let handlers = handlers.into_iter().map(|h| (h.name().to_owned(), h)).collect();
                assert!(validate(&handlers).await.is_err());
            }
        }
    }

    #[tokio::test]
    async fn test_group_healthcheck_uses_configured_url() {
        use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/probe", listener.local_addr().unwrap());
        let group = OutboundGroupProtocol::UrlTest(
            OutboundGroupUrlTest {
                name: "test".to_owned(),
                proxies: Some(vec![PROXY_DIRECT.to_owned()]),
                url,
                ..Default::default()
            },
        );
        let handlers = HashMap::from([(
            PROXY_DIRECT.to_owned(),
            OutboundNode::protocol(Arc::new(direct::Handler::new(PROXY_DIRECT))),
        )]);
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let mut registry = HashMap::new();
        let providers = OutboundManager::build_group_providers(
            &group, 0, true, &handlers, &[], &manager, &mut registry,
        ).unwrap();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let len = stream.read(&mut request).await.unwrap();
            assert!(String::from_utf8_lossy(&request[..len]).contains("/probe"));
            stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, providers[0].healthcheck());
        }).await.unwrap();
    }

    #[test]
    #[cfg(feature = "shadowsocks")]
    fn test_load_plain_outbounds_accepts_forward_dialer_reference() {
        let ss1 = OutboundProxyProtocol::Ss(OutboundShadowsocks {
            common_opts: CommonConfigOptions {
                name: "ss1".to_string(),
                server: "1.1.1.1".to_string(),
                port: 8388,
                connect_via: None,
                ..Default::default()
            },
            cipher: "aes-128-gcm".to_string(),
            password: "pass1".to_string(),
            plugin: None,
            plugin_opts: None,
            udp: true,
            udp_over_tcp: false,
            smux: None,
        });

        let ss2 = OutboundProxyProtocol::Ss(OutboundShadowsocks {
            common_opts: CommonConfigOptions {
                name: "ss2".to_string(),
                server: "2.2.2.2".to_string(),
                port: 8388,
                connect_via: Some("ss1".to_string()),
                ..Default::default()
            },
            cipher: "aes-128-gcm".to_string(),
            password: "pass2".to_string(),
            plugin: None,
            plugin_opts: None,
            udp: true,
            udp_over_tcp: false,
            smux: None,
        });

        // Forward references are resolved at dial time against the registry.
        let outbounds = vec![ss2, ss1];
        let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
        let handlers = OutboundManager::load_plain_outbounds(outbounds, &registry).unwrap();

        assert_eq!(handlers.len(), 2);
        let handler_map: HashMap<String, OutboundNode> = handlers
            .into_iter()
            .map(|h| (h.name().to_string(), h))
            .collect();

        assert!(handler_map.contains_key("ss1"));
        assert!(handler_map.contains_key("ss2"));
    }

    #[test]
    fn test_group_filter_and_empty_fallback() {
        let yaml = r#"
name: "HK-Group"
type: select
filter: "HK.*"
empty-fallback: "REJECT"
include-all: true
"#;
        let group: OutboundGroupProtocol = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(group.filter(), Some("HK.*"));
        assert_eq!(group.empty_fallback(), Some("REJECT"));

        let hk_node: OutboundNode = OutboundNode::protocol(Arc::new(direct::Handler::new("HK 01")));
        let us_node: OutboundNode = OutboundNode::protocol(Arc::new(direct::Handler::new("US 01")));
        let reject_node: OutboundNode = OutboundNode::protocol(Arc::new(reject::Handler::new(PROXY_REJECT)));

        let mut handlers = HashMap::new();
        handlers.insert("HK 01".to_string(), hk_node);
        handlers.insert("US 01".to_string(), us_node);
        handlers.insert(PROXY_REJECT.to_string(), reject_node);

        let proxy_names = vec!["HK 01".to_string(), "US 01".to_string()];
        let proxy_manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let mut provider_registry = HashMap::new();

        let providers = OutboundManager::build_group_providers(
            &group,
            0,
            false,
            &handlers,
            &proxy_names,
            &proxy_manager,
            &mut provider_registry,
        )
        .unwrap();

        assert_eq!(providers.len(), 1);
        let proxies = providers[0].proxies();
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[0].name(), "HK 01");
    }

    #[test]
    fn test_group_filter_lookaround() {
        // User's exact pattern: Positive lookahead for HK + Negative lookahead for excluded patterns
        let yaml = r#"
name: "香港"
type: select
filter: "^(?=.*(?i)(港|hk|HK|Hong|HKG))(?!.*(排除1|排除2|5x)).*$"
empty-fallback: "REJECT"
include-all: true
"#;
        let group: OutboundGroupProtocol = yaml_serde::from_str(yaml).unwrap();

        let hk_node: OutboundNode = OutboundNode::protocol(Arc::new(direct::Handler::new("香港 01 节点")));
        let hk_excluded: OutboundNode = OutboundNode::protocol(Arc::new(direct::Handler::new("香港 02 排除1")));
        let us_node: OutboundNode = OutboundNode::protocol(Arc::new(direct::Handler::new("US 01")));

        let mut handlers = HashMap::new();
        handlers.insert("香港 01 节点".to_string(), hk_node);
        handlers.insert("香港 02 排除1".to_string(), hk_excluded);
        handlers.insert("US 01".to_string(), us_node);

        let proxy_names = vec![
            "香港 01 节点".to_string(),
            "香港 02 排除1".to_string(),
            "US 01".to_string(),
        ];
        let proxy_manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let mut provider_registry = HashMap::new();

        let providers = OutboundManager::build_group_providers(
            &group,
            0,
            false,
            &handlers,
            &proxy_names,
            &proxy_manager,
            &mut provider_registry,
        )
        .unwrap();

        assert_eq!(providers.len(), 1);
        let proxies = providers[0].proxies();
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[0].name(), "香港 01 节点");
    }

    #[test]
    fn test_group_empty_fallback_when_no_match() {
        let yaml = r#"
name: "SG-Group"
type: select
filter: "SG.*"
empty-fallback: "REJECT"
include-all: true
"#;
        let group: OutboundGroupProtocol = yaml_serde::from_str(yaml).unwrap();

        let us_node: OutboundNode = OutboundNode::protocol(Arc::new(direct::Handler::new("US 01")));
        let reject_node: OutboundNode = OutboundNode::protocol(Arc::new(reject::Handler::new(PROXY_REJECT)));

        let mut handlers = HashMap::new();
        handlers.insert("US 01".to_string(), us_node);
        handlers.insert(PROXY_REJECT.to_string(), reject_node);

        let proxy_names = vec!["US 01".to_string()];
        let proxy_manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let mut provider_registry = HashMap::new();

        let providers = OutboundManager::build_group_providers(
            &group,
            0,
            false,
            &handlers,
            &proxy_names,
            &proxy_manager,
            &mut provider_registry,
        )
        .unwrap();

        assert_eq!(providers.len(), 1);
        let proxies = providers[0].proxies();
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[0].name(), PROXY_REJECT);
    }

    #[test]
    fn test_group_empty_fallback_not_found_ignored() {
        let yaml = r#"
name: "SG-Group"
type: select
filter: "SG.*"
empty-fallback: "NOT_FOUND_NODE"
include-all: true
"#;
        let group: OutboundGroupProtocol = yaml_serde::from_str(yaml).unwrap();

        let us_node: OutboundNode = OutboundNode::protocol(Arc::new(direct::Handler::new("US 01")));
        let mut handlers = HashMap::new();
        handlers.insert("US 01".to_string(), us_node);

        let proxy_names = vec!["US 01".to_string()];
        let proxy_manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let mut provider_registry = HashMap::new();

        let providers = OutboundManager::build_group_providers(
            &group,
            0,
            false,
            &handlers,
            &proxy_names,
            &proxy_manager,
            &mut provider_registry,
        )
        .unwrap();

        // Since fallback node does not exist, providers remains empty (warn log is issued)
        assert!(providers.is_empty());
    }
}
