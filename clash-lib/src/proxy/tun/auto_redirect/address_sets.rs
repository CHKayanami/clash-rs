use std::{collections::HashMap, future::pending, io, sync::Arc, time::Duration};

use tokio::{sync::watch::{self, Receiver, Sender}, time::{Instant, sleep_until}};
use tracing::warn;

use crate::{
    Error,
    app::remote_content_manager::providers::rule_provider::{
        ThreadSafeRuleProvider,
    },
    config::internal::config::TunConfig,
};
use super::{AutoRedirect, dns, local_sources, nft};

#[derive(Clone)]
pub(in crate::proxy::tun) struct RouteAddressSets {
    include: Vec<ThreadSafeRuleProvider>,
    exclude: Vec<ThreadSafeRuleProvider>,
    updates: Arc<Sender<u64>>,
}

impl RouteAddressSets {
    pub fn new(cfg: &TunConfig, registry: &HashMap<String, ThreadSafeRuleProvider>) -> Result<Self, Error> {
        fn resolve(names: &[String], field: &str, registry: &HashMap<String, ThreadSafeRuleProvider>)
            -> Result<Vec<ThreadSafeRuleProvider>, Error>
        {
            names.iter().map(|name| {
                let provider = registry.get(name).ok_or_else(|| Error::InvalidConfig(
                    format!("tun.{field}: rule-provider '{name}' does not exist"),
                ))?;
                Ok(provider.clone())
            }).collect()
        }
        let include = resolve(&cfg.route_address_set, "route-address-set", registry)?;
        let exclude = resolve(&cfg.route_exclude_address_set, "route-exclude-address-set", registry)?;
        let updates = Arc::new(watch::channel(0u64).0);
        for provider in include.iter().chain(&exclude) {
            // Providers retain callbacks. A weak sender prevents stopped TUN
            // tasks and their provider snapshots from being retained.
            let weak = Arc::downgrade(&updates);
            provider.on_change(Arc::new(move || {
                if let Some(updates) = weak.upgrade() {
                    updates.send_modify(|generation| *generation = generation.wrapping_add(1));
                }
            }));
        }
        Ok(Self { include, exclude, updates })
    }

    pub fn subscribe(&self) -> Receiver<u64> { self.updates.subscribe() }

    pub fn snapshot(&self, cfg: &TunConfig) -> TunConfig {
        let mut cfg = cfg.clone();
        for provider in &self.include { cfg.routes.extend(provider.get_ip_cidrs()); }
        for provider in &self.exclude { cfg.route_exclude_address.extend(provider.get_ip_cidrs()); }
        cfg
    }

    pub async fn run(self, cfg: TunConfig, guard: Arc<AutoRedirect>, mut updates: Receiver<u64>)
        -> Result<(), Error>
    {
        let mut sources = guard.local_sources.clone();
        let mut monitor = if cfg.dns_hijack.is_enabled() {
            match local_sources::SourceMonitor::new() {
                Ok(monitor) => Some(monitor),
                Err(error) => {
                    warn!(
                        "failed to start netlink local source monitor, falling back to polling: {error}"
                    );
                    None
                }
            }
        } else {
            None
        };
        let mut fallback = tokio::time::interval(Duration::from_secs(10));
        fallback.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        fallback.tick().await;
        let cfg = Arc::new(cfg);
        let mut sets_retry = None;
        let mut sources_retry = None;
        loop {
            let sources_only = tokio::select! {
                changed = updates.changed(), if sets_retry.is_none() => {
                    changed.map_err(|error| Error::Operation(
                        format!("TUN address set notifications stopped: {error}"),
                    ))?;
                    false
                }
                ready = async {
                    match monitor.as_mut() {
                        Some(monitor) => monitor.changed().await,
                        None => pending().await,
                    }
                }, if monitor.is_some() && sources_retry.is_none() => {
                    if !ready {
                        warn!("netlink local source monitor stopped, falling back to polling");
                        monitor = None;
                    }
                    true
                }
                _ = fallback.tick(), if cfg.dns_hijack.is_enabled() && monitor.is_none() && sources_retry.is_none() => true,
                _ = sleep_until(sets_retry.unwrap_or_else(Instant::now)), if sets_retry.is_some() => {
                    drop(updates.borrow_and_update());
                    false
                },
                _ = sleep_until(sources_retry.unwrap_or_else(Instant::now)), if sources_retry.is_some() => true,
            };
            let sets = self.clone();
            let cfg = cfg.clone();
            let table = guard.table.clone();
            let device = guard.device.clone();
            let previous_sources = sources.clone();
            // CIDR aggregation and nft execution may be expensive for large
            // providers. Keep both off Tokio's worker threads. Capture only the
            // name so cancellation can release the table immediately. Refresh
            // only flushes/adds elements; it cannot recreate a deleted table.
            let result = tokio::task::spawn_blocking(move || -> io::Result<_> {
                if sources_only {
                    let sources = local_sources::prefixes(&cfg, &device)?;
                    if sources != previous_sources {
                        let mut script = String::new();
                        dns::write_sources(&mut script, &table, &sources, false);
                        nft(&script)?;
                    }
                    Ok(Some(sources))
                } else {
                    AutoRedirect::update_sets(&table, &sets.snapshot(&cfg))?;
                    Ok(None)
                }
            }).await;
            let retry = if sources_only { &mut sources_retry } else { &mut sets_retry };
            match result {
                Ok(Ok(updated)) => {
                    if let Some(updated) = updated { sources = updated; }
                    *retry = None;
                    continue;
                }
                Ok(Err(error)) => warn!("TUN address set update failed: {error}"),
                Err(error) => warn!("TUN address set update task failed: {error}"),
            }
            *retry = Some(Instant::now() + Duration::from_secs(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::remote_content_manager::providers::rule_provider::{RuleProviderImpl, RuleSetBehavior, RuleSetFormat};

    #[tokio::test]
    async fn auto_redirect_address_sets_resolve_and_notify() {
        let provider: ThreadSafeRuleProvider = Arc::new(RuleProviderImpl::new(
            "networks".into(), RuleSetBehavior::Ipcidr, RuleSetFormat::Text,
            None, None, Default::default(), Some(vec!["10.0.0.0/8".into(), "fd00::/8".into()]),
        ));
        let registry = HashMap::from([("networks".into(), provider.clone())]);
        let cfg = TunConfig { route_address_set: vec!["networks".into()],
            route_exclude_address_set: vec!["networks".into()],
            routes: vec!["192.0.2.0/24".parse().unwrap()], ..Default::default() };
        let sets = RouteAddressSets::new(&cfg, &registry).unwrap();
        let mut updates = sets.subscribe();
        provider.initialize().await.unwrap();
        assert!(updates.has_changed().unwrap());
        updates.borrow_and_update();
        let snapshot = sets.snapshot(&cfg);
        assert_eq!(snapshot.routes.len(), 3);
        assert_eq!(snapshot.route_exclude_address.len(), 2);
        assert_eq!(cfg.routes.len(), 1);
        assert!(RouteAddressSets::new(&cfg, &HashMap::new()).is_err());

    }
}
