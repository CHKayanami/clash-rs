//! Per-upstream DNS query management with connection reuse and graceful shutdown.

mod admission;
mod bindings;
mod entries;
mod query;
mod routing;
mod routes;
mod selection;
mod transports;
mod udp;

use std::{
    collections::HashMap,
    sync::{Arc, OnceLock, atomic::AtomicUsize},
    time::Duration,
};
use routes::RouteCache;
use selection::SelectionCache;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

pub(super) use admission::AdmissionGate;
pub(crate) use entries::UpstreamEntry;
#[cfg(test)]
use entries::UpstreamState;
#[cfg(test)]
use udp::UdpUpstream;

use crate::{
    app::{
        dns::{ClashResolver, query::QueryContext},
        net::{OutboundInterface, get_default_outbound_interface},
        outbound::route_state::{RouteStateHub, run_registry_publication_tracker},
    },
    proxy::utils::OutboundNodeRegistry,
};

pub struct UpstreamPool {
    selections: Arc<RouteCache<SelectionCache>>,
    route_state: Option<Arc<RouteStateHub>>,
    local_route_state: OnceLock<(Arc<RouteStateHub>, CancellationToken)>,
    pub entries: HashMap<String, UpstreamEntry>,
    pub admission: AdmissionGate,
    refreshes: TaskTracker,
    stop_refresh: CancellationToken,
    pub outbounds: OutboundNodeRegistry,
    pub bootstrap_resolver: Option<Arc<dyn ClashResolver>>,
    pub active_transport_tasks: Arc<AtomicUsize>,
    pub dns_query_timeout: Duration,
    pub dns_dial_timeout: Duration,
    pub fw_mark: Option<u32>,
    pub default_interface: Option<Arc<OutboundInterface>>,
    pub rule_dispatch: Option<Arc<crate::app::dns::RuleDispatch>>,
}

impl Drop for UpstreamPool {
    fn drop(&mut self) {
        if let Some((_, cancel)) = self.local_route_state.get() {
            cancel.cancel();
        }
    }
}

impl UpstreamPool {
    fn outbound_interface(&self, entry: &UpstreamEntry) -> Option<Arc<OutboundInterface>> {
        entry.interface.clone().or_else(|| self.default_interface.clone())
            .or_else(get_default_outbound_interface)
    }

    pub(super) fn route_state_hub(&self) -> &Arc<RouteStateHub> {
        if let Some(hub) = &self.route_state {
            return hub;
        }
        &self
            .local_route_state
            .get_or_init(|| {
                let hub = Arc::new(RouteStateHub::new());
                let cancel = CancellationToken::new();
                tokio::spawn(run_registry_publication_tracker(
                    self.outbounds.clone(),
                    Arc::clone(&hub),
                    cancel.clone(),
                ));
                (hub, cancel)
            })
            .0
    }

    #[cfg(test)]
    pub fn new(
        entries: HashMap<String, UpstreamEntry>,
        outbounds: OutboundNodeRegistry,
        bootstrap_resolver: Option<Arc<dyn ClashResolver>>,
        fw_mark: Option<u32>,
        default_interface: Option<Arc<OutboundInterface>>,
        rule_dispatch: Option<Arc<crate::app::dns::RuleDispatch>>,
    ) -> Arc<Self> {
        Self::new_with_route_state(
            entries,
            outbounds,
            bootstrap_resolver,
            fw_mark,
            default_interface,
            rule_dispatch,
            None,
        )
    }

    pub fn new_with_route_state(
        entries: HashMap<String, UpstreamEntry>,
        outbounds: OutboundNodeRegistry,
        bootstrap_resolver: Option<Arc<dyn ClashResolver>>,
        fw_mark: Option<u32>,
        default_interface: Option<Arc<OutboundInterface>>,
        rule_dispatch: Option<Arc<crate::app::dns::RuleDispatch>>,
        route_state: Option<Arc<RouteStateHub>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            refreshes: TaskTracker::new(),
            stop_refresh: CancellationToken::new(),
            entries,
            selections: Arc::new(RouteCache::default()),
            route_state,
            local_route_state: OnceLock::new(),
            admission: AdmissionGate::new(),
            outbounds,
            bootstrap_resolver,
            active_transport_tasks: Arc::new(AtomicUsize::new(0)),
            dns_query_timeout: Duration::from_secs(2),
            dns_dial_timeout: Duration::from_secs(2),
            fw_mark,
            default_interface,
            rule_dispatch,
        })
    }

    pub async fn query(
        &self,
        upstream_name: &str,
        query: &QueryContext,
        outbound: Option<&str>,
    ) -> anyhow::Result<Vec<u8>> {
        let entry = self
            .entries
            .get(upstream_name)
            .ok_or_else(|| anyhow::anyhow!("unknown upstream '{upstream_name}'"))?;
        self.query_entry(entry, query, outbound).await
    }

    pub(super) fn spawn_refresh(&self, refresh: impl Future<Output = ()> + Send + 'static) {
        // Register before close can finish waiting for admitted work.
        let Some(_permit) = self.admission.admit() else { return };
        let cancel = self.stop_refresh.clone();
        self.refreshes.spawn(async move {
            cancel.run_until_cancelled(refresh).await;
        });
    }

    pub(crate) async fn close(&self) {
        if let Some(close_permit) = self.admission.acquire_close().await {
            self.stop_refresh.cancel();
            self.admission.wait_for_idle().await;
            self.refreshes.close();
            self.refreshes.wait().await;
            drop(self.selections.take());
            if let Some((_, cancel)) = self.local_route_state.get() {
                cancel.cancel();
            }
            for entry in self.entries.values() {
                entry.state.close().await;
            }
            close_permit.complete();
        }
    }
}

#[cfg(test)]
mod routing_tests;
