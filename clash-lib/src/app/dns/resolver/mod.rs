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

use super::{Config, ThreadSafeDNSResolver};
use crate::{
    app::profile::ThreadSafeCacheFile,
    dns::{RuleDispatch, filters::PendingMmdb},
    Error,
    proxy::utils::OutboundNodeRegistry,
};

pub async fn new(
    mut cfg: Config,
    store: Option<ThreadSafeCacheFile>,
    mmdb: Option<PendingMmdb>,
    outbounds: OutboundNodeRegistry,
    rule_dispatch: Option<Arc<RuleDispatch>>,
) -> Result<ThreadSafeDNSResolver, Error> {
    if let Some(ref d2) = cfg.dns2 {
        if d2.enable {
            let dns2_cfg = cfg.dns2.take().unwrap();
            let store = store.filter(|_| cfg.store_fake_ip);
            return Ok(Arc::new(
                RouterResolver::new(
                    dns2_cfg,
                    cfg.fw_mark,
                    store,
                    outbounds,
                )
                .await?,
            ));
        }
    }

    if cfg.enable {
        let store = store.ok_or_else(|| Error::InvalidConfig(
            "enhanced resolver requires cache store".into(),
        ))?;
        Ok(Arc::new(EnhancedResolver::new(
            cfg, store, mmdb, outbounds, rule_dispatch,
        ).await))
    } else {
        let resolver = SystemResolver::new(cfg.ipv6)
            .map_err(|error| Error::DNSError(error.to_string()))?;
        Ok(Arc::new(resolver))
    }
}

#[cfg(test)]
mod tests;
