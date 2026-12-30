use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use tracing::info;

use crate::Error;
use crate::app::dns::domain::proxy_server_domain_matcher;
use crate::app::dns::fakeip::{FakeDns, FakeIpPersistWorker, Opts as FakeDnsOpts};
use crate::app::dns::resolver::{DnsCache, ReverseLookupCache, upstreams::Upstreams};
use crate::app::dns::singleflight::Singleflight;
use crate::app::dns::upstream_pool::UpstreamPool;
use crate::app::outbound::route_state::RouteStateHub;
use crate::app::profile::ThreadSafeCacheFile;
use crate::config::def::FakeIpFilterMode;
use crate::proxy::utils::OutboundNodeRegistry;

use super::config::{RouterConfig, UpstreamType};
use super::exchange::{ResponsePolicyState, Target};
use super::hosts::HostsSnapshot;
use super::routing::{DnsRouter, UpstreamId};
use super::transport::{
    CachedTransport, DnsCachePolicy, DnsResolvedNotifier, FakeIpTransport, Transport,
};
use super::{ProxyServerDns, RouterResolver};

impl RouterResolver {
    #[cfg(test)]
    pub async fn new(
        cfg: RouterConfig,
        fw_mark: Option<u32>,
        store: Option<ThreadSafeCacheFile>,
        outbounds: OutboundNodeRegistry,
    ) -> Result<Self, Error> {
        let (resolver, worker) = Self::new_with_route_state(
            cfg, fw_mark, store, outbounds, Arc::new(RouteStateHub::new()),
        ).await?;
        assert!(worker.is_none(), "use the factory for persistence tests");
        Ok(resolver)
    }

    pub async fn new_with_route_state(
        cfg: RouterConfig,
        fw_mark: Option<u32>,
        store: Option<ThreadSafeCacheFile>,
        outbounds: OutboundNodeRegistry,
        route_state: Arc<RouteStateHub>,
    ) -> Result<(Self, Option<FakeIpPersistWorker>), Error> {
        let mut worker = None;
        cfg.validate()?;
        let referenced_outbounds = cfg.referenced_outbounds();

        let ipv6 = Arc::new(AtomicBool::new(cfg.ipv6));
        let mut servers = Upstreams::new(
            &cfg.default_nameserver, None, &outbounds, fw_mark, &route_state, ipv6.clone(),
        )?;

        let capacity = cfg.cache_capacity.max(1);
        let cache_policy =
            DnsCachePolicy::new(cfg.optimistic_cache_ttl, cfg.stale_cache_retention);
        let reverse_lookup_cache = ReverseLookupCache::new(
            capacity.saturating_mul(4),
            cache_policy.stale_cache_retention,
        );
        let notifier = DnsResolvedNotifier::new(reverse_lookup_cache.clone());
        let cache = DnsCache::new(capacity);
        let singleflight = Singleflight::new();

        // Build shared upstream tags once for both DnsRouter and transports.
        let upstream_tags: Vec<Arc<str>> = cfg
            .upstreams
            .iter()
            .map(|u| Arc::from(u.tag.as_str()))
            .collect();

        let mut fake_dns: Option<Arc<FakeDns>> = None;
        let mut fake_ip_upstream: Option<UpstreamId> = None;
        let mut first_real_upstream: Option<UpstreamId> = None;

        enum PendingUpstream {
            Ready(Transport),
            Remote {
                tag: Arc<str>,
                ttl: Option<u32>,
                keys: Vec<String>,
            },
        }

        let mut pending = Vec::with_capacity(cfg.upstreams.len());

        for (index, (u, tag)) in cfg.upstreams.iter().zip(upstream_tags.iter()).enumerate() {
            if u.upstream_type != UpstreamType::FakeIp && first_real_upstream.is_none() {
                first_real_upstream = Some(UpstreamId(index));
            }
            match u.upstream_type {
                UpstreamType::Remote => {
                    let keys = servers.register(
                        &u.servers,
                        u.proxy.as_deref(),
                        u.client_subnet.as_ref(),
                    )?;
                    pending.push(PendingUpstream::Remote {
                        tag: Arc::clone(tag),
                        ttl: u.ttl,
                        keys,
                    });
                }
                UpstreamType::Local => {
                    let transport = Transport::Cached(CachedTransport::new_local(
                        Arc::clone(tag),
                        u.ttl,
                        cache.clone(),
                        singleflight.scoped(),
                        cache_policy,
                    ));
                    pending.push(PendingUpstream::Ready(transport));
                }
                UpstreamType::FakeIp => {
                    let (fake, persistence) = FakeDns::build(FakeDnsOpts {
                        ipnet: u.inet4_range,
                        ipnet6: u.inet6_range,
                        domain_filter: None,
                        filter_mode: FakeIpFilterMode::Blacklist,
                        cache_file: store.clone(),
                        store: None,
                    })?;
                    worker = persistence;
                    let fake = Arc::new(fake);
                    fake_dns = Some(Arc::clone(&fake));
                    fake_ip_upstream = Some(UpstreamId(index));
                    let transport = Transport::FakeIp(FakeIpTransport::new(
                        Arc::clone(tag),
                        fake,
                        u.ttl,
                    ));
                    pending.push(PendingUpstream::Ready(transport));
                }
            }
        }

        let router = Arc::new(DnsRouter::new_with_tags(
            &cfg,
            upstream_tags.into_boxed_slice(),
        ));

        let proxy_keys =
            servers.register(&cfg.proxy_server_nameserver, None, None)?;

        // Only register default_nameserver in the main pool when no non-FakeIP
        // upstream exists and we need a fallback for real (enhanced=false) resolution.
        let real_keys = if first_real_upstream.is_none() {
            servers.register(&cfg.default_nameserver, None, None)?
        } else {
            Vec::new()
        };

        let pool = Arc::new(UpstreamPool::new_with_route_state(
            servers.entries,
            outbounds.clone(),
            fw_mark,
            None,
            None,
            route_state,
        ));

        let upstreams: Box<[Transport]> = pending
            .into_iter()
            .map(|item| match item {
                PendingUpstream::Ready(transport) => transport,
                PendingUpstream::Remote { tag, ttl, keys } => {
                    Transport::Cached(CachedTransport::new_remote(
                        tag,
                        ttl,
                        keys,
                        Arc::clone(&pool),
                        cache.clone(),
                        singleflight.scoped(),
                        cache_policy,
                    ))
                }
            })
            .collect();

        // 3. 处理 proxy_server_nameserver
        let proxy_server_dns = (!proxy_keys.is_empty())
            .then(|| proxy_server_domain_matcher(&outbounds))
            .flatten()
            .map(|domains| ProxyServerDns {
                domains,
                transport: CachedTransport::new_remote(
                    "__proxy_server_dns",
                    None,
                    proxy_keys,
                    Arc::clone(&pool),
                    cache.clone(),
                    singleflight.scoped(),
                    cache_policy,
                ),
            });

        // Real connection addresses use the first non-Fake-IP upstream,
        // falling back to bootstrap nameservers when none is configured.
        let real_fallback = (!real_keys.is_empty()).then(|| {
            Transport::Cached(CachedTransport::new_remote(
                "__real_dns",
                None,
                real_keys,
                Arc::clone(&pool),
                cache.clone(),
                singleflight.scoped(),
                cache_policy,
            ))
        });
        let response_policy = ResponsePolicyState {
            fake_ip_upstream,
            real_target: match first_real_upstream {
                Some(id) => Target::Upstream(id),
                None if real_fallback.is_some() => Target::Fallback,
                None => Target::Missing,
            },
        };

        // 4. 仅在启用 use_hosts 且非空时初始化 Hosts 快照
        let hosts = cfg
            .use_hosts
            .then(|| HostsSnapshot::new(&cfg.hosts, &cfg.hosts_files))
            .filter(|snapshot| !snapshot.is_empty());

        info!(
            "RouterResolver initialized with {} upstreams",
            upstreams.len()
        );

        Ok((Self {
            pool,
            ipv6,
            bootstrap: servers.bootstrap,
            upstreams,
            referenced_outbounds,
            fake_dns,
            hosts,
            router,
            reverse_lookup_cache,
            cache,
            proxy_server_dns,
            notifier,
            real_fallback,
            response_policy,
        }, worker))
    }
}
