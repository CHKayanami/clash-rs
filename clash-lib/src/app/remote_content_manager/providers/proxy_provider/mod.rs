use std::{collections::HashMap, sync::{Arc, atomic::{AtomicBool, Ordering}}};

use async_trait::async_trait;
#[cfg(test)]
use arc_swap::ArcSwap;
use tokio_util::sync::CancellationToken;

use crate::{
    app::remote_content_manager::providers::Provider,
    proxy::{OutboundNode, RouteChange, utils::ProviderRegistry},
};

pub mod filtered_provider;
pub mod plain_provider;
pub mod proxy_set_provider;

pub use filtered_provider::FilteredProviderView;
pub use plain_provider::PlainProvider;
pub use proxy_set_provider::ProxySetProvider;

pub type ArcProxyProvider = Arc<dyn ProxyProvider + Send + Sync>;

#[cfg(test)]
pub trait TestProviderSource: Send + Sync {
    fn proxies(&self) -> Arc<Vec<OutboundNode>>;

    fn is_snapshot_current(&self, snapshot: &Arc<Vec<OutboundNode>>) -> bool {
        Arc::ptr_eq(snapshot, &self.proxies())
    }

    fn touch(&self) {}
}

enum ProviderSource {
    Static(Arc<Vec<OutboundNode>>),
    Dynamic(ProviderRegistry),
    #[cfg(test)]
    Custom(Arc<dyn TestProviderSource>),
}

/// Shared data-plane state produced by a `ProxyProvider` and consumed by proxy
/// groups. Holds no reference to `ProxyProvider`, `HealthCheck`, `Fetcher`,
/// `HttpClient`, `ProxyManager`, or `DNSResolver`.
pub struct ProviderState {
    source: ProviderSource,
    changes: Option<RouteChange>,
    healthcheck_url: Option<Arc<str>>,
    activity: Option<Arc<AtomicBool>>,
}

impl ProviderState {
    pub fn new_static(
        proxies: Arc<Vec<OutboundNode>>,
        healthcheck_url: Option<Arc<str>>,
        activity: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            source: ProviderSource::Static(proxies),
            changes: None,
            healthcheck_url,
            activity,
        }
    }

    pub fn new_dynamic(
        registry: ProviderRegistry,
        changes: RouteChange,
        healthcheck_url: Option<Arc<str>>,
        activity: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            source: ProviderSource::Dynamic(registry),
            changes: Some(changes),
            healthcheck_url,
            activity,
        }
    }

    #[cfg(test)]
    pub fn from_static(proxies: Vec<OutboundNode>) -> Arc<Self> {
        Arc::new(Self::new_static(Arc::new(proxies), None, None))
    }

    #[cfg(test)]
    pub fn from_dynamic(
        registry: ProviderRegistry,
        changes: Option<RouteChange>,
    ) -> Arc<Self> {
        Arc::new(Self {
            source: ProviderSource::Dynamic(registry),
            changes,
            healthcheck_url: None,
            activity: None,
        })
    }

    #[cfg(test)]
    pub fn from_custom(
        source: Arc<dyn TestProviderSource>,
        changes: Option<RouteChange>,
        healthcheck_url: Option<Arc<str>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            source: ProviderSource::Custom(source),
            changes,
            healthcheck_url,
            activity: None,
        })
    }

    #[cfg(test)]
    pub fn from_swap(
        slot: Arc<ArcSwap<Vec<OutboundNode>>>,
        changes: Option<RouteChange>,
    ) -> Arc<Self> {
        struct SwapSource(Arc<ArcSwap<Vec<OutboundNode>>>);
        impl TestProviderSource for SwapSource {
            fn proxies(&self) -> Arc<Vec<OutboundNode>> {
                self.0.load_full()
            }
        }
        Self::from_custom(Arc::new(SwapSource(slot)), changes, None)
    }

    /// Stable identity for matching fixed snapshot tables. For dynamic
    /// providers this matches `Arc::as_ptr(registry) as usize` used by
    /// `dependencies::validate`.
    pub(crate) fn identity(&self) -> usize {
        match &self.source {
            ProviderSource::Dynamic(registry) => Arc::as_ptr(registry) as usize,
            ProviderSource::Static(_) => self as *const Self as usize,
            #[cfg(test)]
            ProviderSource::Custom(_) => self as *const Self as usize,
        }
    }

    pub fn proxies(&self) -> Arc<Vec<OutboundNode>> {
        match &self.source {
            ProviderSource::Static(proxies) => proxies.clone(),
            ProviderSource::Dynamic(registry) => registry.load().proxies.clone(),
            #[cfg(test)]
            ProviderSource::Custom(src) => src.proxies(),
        }
    }

    pub fn touch(&self) {
        if let Some(activity) = &self.activity {
            activity.store(true, Ordering::Relaxed);
        }
        #[cfg(test)]
        if let ProviderSource::Custom(src) = &self.source {
            src.touch();
        }
    }

    pub fn route_changes(&self) -> Option<RouteChange> {
        self.changes.clone()
    }

    pub fn healthcheck_url(&self) -> Option<Arc<str>> {
        self.healthcheck_url.clone()
    }

    pub(crate) fn raw_snapshot_from_snapshots(
        &self,
        snapshots: &HashMap<usize, Arc<Vec<OutboundNode>>>,
    ) -> Arc<Vec<OutboundNode>> {
        snapshots
            .get(&self.identity())
            .cloned()
            .unwrap_or_else(|| self.proxies())
    }

    pub(crate) fn is_snapshot_current(
        &self,
        snapshot: &Arc<Vec<OutboundNode>>,
    ) -> bool {
        match &self.source {
            ProviderSource::Static(proxies) => Arc::ptr_eq(snapshot, proxies),
            ProviderSource::Dynamic(registry) => {
                Arc::ptr_eq(snapshot, &registry.load().proxies)
            }
            #[cfg(test)]
            ProviderSource::Custom(src) => src.is_snapshot_current(snapshot),
        }
    }
}

#[derive(Clone)]
pub enum GroupProvider {
    Direct(Arc<ProviderState>),
    Filtered(Arc<FilteredProviderView>),
}

impl From<Arc<ProviderState>> for GroupProvider {
    fn from(state: Arc<ProviderState>) -> Self {
        Self::Direct(state)
    }
}

impl From<Arc<FilteredProviderView>> for GroupProvider {
    fn from(view: Arc<FilteredProviderView>) -> Self {
        Self::Filtered(view)
    }
}

impl GroupProvider {
    fn state(&self) -> &ProviderState {
        match self {
            Self::Direct(state) => state,
            Self::Filtered(view) => view.state(),
        }
    }

    #[cfg(test)]
    pub fn from_proxies(proxies: Vec<OutboundNode>) -> Self {
        Self::Direct(ProviderState::from_static(proxies))
    }

    pub fn proxies(&self) -> Arc<Vec<OutboundNode>> {
        match self {
            Self::Direct(state) => state.proxies(),
            Self::Filtered(view) => view.proxies(),
        }
    }

    pub fn touch(&self) {
        self.state().touch()
    }

    pub fn route_changes(&self) -> Option<RouteChange> {
        self.state().route_changes()
    }

    pub fn healthcheck_url(&self) -> Option<Arc<str>> {
        self.state().healthcheck_url()
    }

    pub(crate) fn raw_snapshot_from_snapshots(
        &self,
        snapshots: &HashMap<usize, Arc<Vec<OutboundNode>>>,
    ) -> Arc<Vec<OutboundNode>> {
        self.state().raw_snapshot_from_snapshots(snapshots)
    }

    pub(crate) fn resolve_from_raw_snapshot(
        &self,
        raw: Arc<Vec<OutboundNode>>,
    ) -> Arc<Vec<OutboundNode>> {
        match self {
            Self::Direct(_) => raw,
            Self::Filtered(view) => view.resolve_from_raw_snapshot(raw),
        }
    }

    pub(crate) fn is_snapshot_current(
        &self,
        snapshot: &Arc<Vec<OutboundNode>>,
    ) -> bool {
        match self {
            Self::Direct(state) => state.is_snapshot_current(snapshot),
            Self::Filtered(view) => view.is_snapshot_current(snapshot),
        }
    }

    pub(crate) fn invalidate_stale_cache(&self) {
        if let Self::Filtered(view) = self {
            view.invalidate_stale_cache();
        }
    }
}

#[async_trait]
pub trait ProxyProvider: Provider {
    fn state(&self) -> Arc<ProviderState>;

    fn proxies(&self) -> Arc<Vec<OutboundNode>> {
        self.state().proxies()
    }

    /// The healthcheck URL actually used to probe members of this provider,
    /// when applicable.
    fn healthcheck_url(&self) -> Option<&str> {
        None
    }

    /// Whether `run()` has ongoing background polling or periodic healthchecks.
    fn has_background_work(&self) -> bool {
        false
    }

    /// Runs background polling and/or periodic healthchecks until `cancel` is
    /// triggered. Returns immediately when the provider has no background work.
    async fn run(&self, _cancel: CancellationToken) {}

    /// Runs an on-demand healthcheck pass for this provider's members.
    async fn healthcheck(&self);
}

#[cfg(test)]
pub struct TestProxyProvider {
    name: String,
    state: Arc<ProviderState>,
}

#[cfg(test)]
impl TestProxyProvider {
    pub fn new(name: impl Into<String>, state: Arc<ProviderState>) -> Arc<Self> {
        Arc::new(Self {
            name: name.into(),
            state,
        })
    }
}

#[cfg(test)]
#[async_trait]
impl Provider for TestProxyProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn vehicle_type(&self) -> crate::app::remote_content_manager::providers::ProviderVehicleType {
        crate::app::remote_content_manager::providers::ProviderVehicleType::Compatible
    }

    fn typ(&self) -> crate::app::remote_content_manager::providers::ProviderType {
        crate::app::remote_content_manager::providers::ProviderType::Proxy
    }

    async fn initialize(&self) -> std::io::Result<()> {
        Ok(())
    }

    async fn update(&self, _cancel: &CancellationToken) -> std::io::Result<bool> {
        Ok(true)
    }

    async fn as_map(
        &self,
    ) -> HashMap<String, Box<dyn erased_serde::Serialize + Send>> {
        HashMap::new()
    }
}

#[cfg(test)]
#[async_trait]
impl ProxyProvider for TestProxyProvider {
    fn state(&self) -> Arc<ProviderState> {
        Arc::clone(&self.state)
    }

    async fn healthcheck(&self) {}
}
