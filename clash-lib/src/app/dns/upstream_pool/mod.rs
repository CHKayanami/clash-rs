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

use std::{collections::HashMap, sync::Arc, time::Duration};
#[cfg(test)]
use std::sync::Once;
use tokio::time::{Instant, timeout_at};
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
        dns::{query::QueryContext, transport::TaskCounter},
        net::{OutboundInterface, get_default_outbound_interface},
        outbound::route_state::RouteStateHub,
    },
    proxy::utils::OutboundNodeRegistry,
};

pub struct UpstreamPool {
    selections: RouteCache<SelectionCache>,
    route_state: Arc<RouteStateHub>,
    #[cfg(test)]
    tracker: Option<Once>,
    pub entries: HashMap<String, UpstreamEntry>,
    pub admission: AdmissionGate,
    refreshes: TaskTracker,
    stop_refresh: CancellationToken,
    pub outbounds: OutboundNodeRegistry,
    active_transport_tasks: TaskCounter,
    bootstrap: bool,
    pub dns_query_timeout: Duration,
    pub dns_dial_timeout: Duration,
    pub fw_mark: Option<u32>,
    pub default_interface: Option<Arc<OutboundInterface>>,
    pub rule_dispatch: Option<Arc<crate::app::dns::RuleDispatch>>,
}

#[cfg(test)]
impl Drop for UpstreamPool {
    fn drop(&mut self) {
        self.stop_refresh.cancel();
    }
}

impl UpstreamPool {
    fn outbound_interface(&self, entry: &UpstreamEntry) -> Option<Arc<OutboundInterface>> {
        entry.interface.clone().or_else(|| self.default_interface.clone())
            .or_else(get_default_outbound_interface)
    }

    pub(super) fn route_state_hub(&self) -> &Arc<RouteStateHub> {
        #[cfg(test)]
        if let Some(tracker) = &self.tracker {
            use crate::app::outbound::route_state::run_registry_publication_tracker;
            tracker.call_once(|| {
                self.refreshes.spawn(run_registry_publication_tracker(
                    self.outbounds.clone(),
                    self.route_state.clone(),
                    self.stop_refresh.clone(),
                ));
            });
        }
        &self.route_state
    }

    #[cfg(test)]
    pub fn new(
        entries: HashMap<String, UpstreamEntry>,
        outbounds: OutboundNodeRegistry,
        fw_mark: Option<u32>,
        default_interface: Option<Arc<OutboundInterface>>,
        rule_dispatch: Option<Arc<crate::app::dns::RuleDispatch>>,
    ) -> Arc<Self> {
        let mut pool = Self::new_with_route_state(
            entries,
            outbounds,
            fw_mark,
            default_interface,
            rule_dispatch,
            Arc::new(RouteStateHub::new()),
        );
        pool.tracker = Some(Once::new());
        Arc::new(pool)
    }

    pub(super) fn new_bootstrap(
        entries: HashMap<String, UpstreamEntry>,
        outbounds: OutboundNodeRegistry,
        fw_mark: Option<u32>,
        route_state: Arc<RouteStateHub>,
    ) -> Self {
        let mut pool = Self::new_with_route_state(
            entries, outbounds, fw_mark, None, None, route_state,
        );
        pool.bootstrap = true;
        pool
    }

    pub fn new_with_route_state(
        entries: HashMap<String, UpstreamEntry>,
        outbounds: OutboundNodeRegistry,
        fw_mark: Option<u32>,
        default_interface: Option<Arc<OutboundInterface>>,
        rule_dispatch: Option<Arc<crate::app::dns::RuleDispatch>>,
        route_state: Arc<RouteStateHub>,
    ) -> Self {
        Self {
            refreshes: TaskTracker::new(),
            stop_refresh: CancellationToken::new(),
            entries,
            selections: RouteCache::default(),
            route_state,
            #[cfg(test)]
            tracker: None,
            admission: AdmissionGate::new(),
            outbounds,
            active_transport_tasks: TaskCounter::default(),
            bootstrap: false,
            dns_query_timeout: Duration::from_secs(3),
            dns_dial_timeout: Duration::from_secs(5),
            fw_mark,
            default_interface,
            rule_dispatch,
        }
    }

    pub(super) fn query_budget(&self) -> Duration {
        if self.bootstrap {
            // Leave half the dial deadline for connecting to the resolved host.
            self.dns_dial_timeout / 2
        } else {
            self.dns_query_timeout + self.dns_dial_timeout
        }
    }

    pub async fn query(
        &self,
        upstream_name: &str,
        query: &QueryContext,
        deadline: Option<Instant>,
    ) -> anyhow::Result<Vec<u8>> {
        let entry = self
            .entries
            .get(upstream_name)
            .ok_or_else(|| anyhow::anyhow!("unknown upstream '{upstream_name}'"))?;
        self.query_entry(entry, query, None, deadline.map(|end| (upstream_name, end))).await
    }

    // One timer covers route selection, resolution, dialing and all retries.
    async fn query_entry(
        &self,
        entry: &UpstreamEntry,
        query: &QueryContext,
        outbound: Option<&str>,
        attempt: Option<(&str, Instant)>,
    ) -> anyhow::Result<Vec<u8>> {
        let limit = Instant::now() + self.query_budget();
        let until = attempt.map_or(limit, |(_, end)| end.min(limit));
        timeout_at(until, self.query_routed(entry, query, outbound))
            .await
            .map_err(|_| match attempt {
                Some((name, _)) => anyhow::anyhow!("DNS server '{name}' attempt timed out"),
                None => anyhow::anyhow!("DNS upstream '{}' query budget exhausted", entry.name),
            })?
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
            for entry in self.entries.values() {
                entry.state.close().await;
            }
            close_permit.complete();
        }
    }
}

#[cfg(test)]
mod routing_tests;
