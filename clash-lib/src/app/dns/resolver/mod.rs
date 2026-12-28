mod bootstrap;
mod cache;
mod enhanced;
mod reverse_cache;
pub mod router;
mod system;

use std::sync::Arc;

pub(crate) use bootstrap::BootstrapResolver;
pub(crate) use cache::DnsCacheEntryDetail;
pub use cache::{CacheLookup, DnsCache, SERVE_STALE_WIRE_TTL};
pub use enhanced::EnhancedResolver;
pub use reverse_cache::ReverseLookupCache;
pub use router::RouterResolver;
pub(crate) use system::SystemResolver;

use super::{Config, FakeIpPersistWorker, ThreadSafeDNSResolver};
use crate::{
    Error,
    app::{outbound::route_state::RouteStateHub, profile::ThreadSafeCacheFile},
    dns::{RuleDispatch, filters::PendingMmdb},
    proxy::utils::OutboundNodeRegistry,
};

pub async fn new(
    mut cfg: Config,
    store: Option<ThreadSafeCacheFile>,
    mmdb: Option<PendingMmdb>,
    outbounds: OutboundNodeRegistry,
    rule_dispatch: Option<Arc<RuleDispatch>>,
    route_state: Option<Arc<RouteStateHub>>,
) -> Result<(ThreadSafeDNSResolver, Option<FakeIpPersistWorker>), Error> {
    if let Some(ref d2) = cfg.dns2 {
        if d2.enable {
            let dns2_cfg = cfg.dns2.take().unwrap();
            let store = store.filter(|_| cfg.store_fake_ip);
            let (resolver, worker) = RouterResolver::new_with_route_state(
                dns2_cfg,
                cfg.fw_mark,
                store,
                outbounds,
                route_state,
                true,
            )
            .await?;
            return Ok((Arc::new(resolver), worker));
        }
    }

    if cfg.enable {
        let store = store.ok_or_else(|| {
            Error::InvalidConfig("enhanced resolver requires cache store".into())
        })?;
        let (resolver, worker) = EnhancedResolver::new_with_route_state(
            cfg,
            store,
            mmdb,
            outbounds,
            rule_dispatch,
            route_state,
            true,
        )
        .await?;
        Ok((Arc::new(resolver), worker))
    } else {
        let resolver = SystemResolver::new(cfg.ipv6)
            .map_err(|error| Error::DNSError(error.to_string()))?;
        Ok((Arc::new(resolver), None))
    }
}

#[cfg(test)]
mod tests;
