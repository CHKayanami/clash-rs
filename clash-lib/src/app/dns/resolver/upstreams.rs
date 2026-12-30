use std::borrow::Cow;
use std::collections::{HashMap, hash_map::Entry};
use std::mem::take;
use std::sync::{Arc, atomic::AtomicBool};

use super::BootstrapResolver;
use crate::Error;
use crate::app::dns::{
    ThreadSafeDNSResolver,
    config::{EdnsClientSubnet, NameServer},
    upstream_pool::{UpstreamEntry, UpstreamPool},
};
use crate::app::outbound::route_state::RouteStateHub;
use crate::proxy::utils::OutboundNodeRegistry;

pub(super) fn nameserver_with_proxy<'a>(
    ns: &'a NameServer,
    proxy: Option<&str>,
) -> Cow<'a, NameServer> {
    let mut effective = Cow::Borrowed(ns);
    if ns.proxy.is_none() && let Some(proxy) = proxy {
        effective.to_mut().proxy = Some(proxy.to_owned());
    }
    effective
}

#[derive(Default)]
pub(super) struct Upstreams {
    pub entries: HashMap<String, UpstreamEntry>,
    pub bootstrap: Option<ThreadSafeDNSResolver>,
    // Legacy DNS uses the same ECS for every server and exposes the plain key.
    global_ecs: Option<EdnsClientSubnet>,
}

impl Upstreams {
    pub fn new(
        defaults: &[NameServer],
        global_ecs: Option<EdnsClientSubnet>,
        outbounds: &OutboundNodeRegistry,
        fw_mark: Option<u32>,
        route_state: &Arc<RouteStateHub>,
        ipv6: Arc<AtomicBool>,
    ) -> Result<Self, Error> {
        let mut servers = Self { global_ecs, ..Self::default() };
        let upstreams = servers.register(defaults, None, None)?;
        if !upstreams.is_empty() {
            let pool = UpstreamPool::new_bootstrap(
                take(&mut servers.entries),
                outbounds.clone(),
                fw_mark,
                route_state.clone(),
            );
            servers.bootstrap = Some(Arc::new(BootstrapResolver { pool, upstreams, ipv6 }));
        }
        Ok(servers)
    }

    pub fn register(
        &mut self,
        servers: &[NameServer],
        proxy: Option<&str>,
        ecs: Option<&EdnsClientSubnet>,
    ) -> Result<Vec<String>, Error> {
        let mut keys = Vec::with_capacity(servers.len());
        for server in servers {
            let ns = nameserver_with_proxy(server, proxy);
            let mut key = ns.to_string();
            if let Some(ecs) = ecs {
                key.push_str(&format!("#ecs={:?},{:?}", ecs.ipv4, ecs.ipv6));
            }
            if let Entry::Vacant(slot) = self.entries.entry(key.clone()) {
                let mut entry = UpstreamEntry::from_nameserver(&ns, self.bootstrap.clone())
                    .map_err(|e| Error::InvalidConfig(format!("DNS upstream {ns}: {e}")))?;
                entry.ecs = ecs.or(self.global_ecs.as_ref()).cloned();
                slot.insert(entry);
            }
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        Ok(keys)
    }
}
