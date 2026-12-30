mod builder;
pub mod config;
mod exchange;
mod hosts;
mod matcher;
mod routing;
mod transport;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod regression_tests;

use std::collections::HashSet;
use std::net;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Instant;

use anyhow::anyhow;
use async_trait::async_trait;

use crate::app::dns::domain::DomainMatcher;
use crate::app::dns::fakeip::FakeDns;
use crate::app::dns::query::{DnsName, QType, QueryContext};
use crate::app::dns::resolver::{DnsCache, DnsCacheEntryDetail, ReverseLookupCache};
use crate::app::dns::upstream_pool::UpstreamPool;

#[cfg(test)]
use crate::app::dns::DnsCacheReport;
#[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
use crate::app::dns::{DnsResolutionHook, DnsResolutionHookWrapper};
use crate::app::dns::{
    ClashResolver, ThreadSafeDNSResolver, DnsCacheItem, DnsCacheUpstreamStat,
    DnsUpstreamInfo, ResolverKind, parse_ip_literal,
};
use crate::app::router::Router;

#[cfg(test)]
use super::upstreams::nameserver_with_proxy;
use self::config::UpstreamType;
use self::exchange::ResponsePolicyState;
use self::hosts::HostsSnapshot;
use self::routing::DnsRouter;
use self::transport::{CachedTransport, DnsResolvedNotifier, Transport};

const MAX_CACHE_RETURN_ITEMS: usize = 50;

pub(self) struct ProxyServerDns {
    domains: DomainMatcher,
    transport: CachedTransport,
}

pub struct RouterResolver {
    pool: Arc<UpstreamPool>,
    upstreams: Box<[Transport]>,
    referenced_outbounds: HashSet<String>,
    fake_dns: Option<Arc<FakeDns>>,
    hosts: Option<HostsSnapshot>,
    router: Arc<DnsRouter>,
    reverse_lookup_cache: ReverseLookupCache,
    cache: DnsCache,
    ipv6: Arc<AtomicBool>,
    bootstrap: Option<ThreadSafeDNSResolver>,
    proxy_server_dns: Option<ProxyServerDns>,
    notifier: DnsResolvedNotifier,
    real_fallback: Option<Transport>,
    response_policy: ResponsePolicyState,
}

fn upstream_type_str(upstream_type: UpstreamType) -> &'static str {
    match upstream_type {
        UpstreamType::FakeIp => "fakeip",
        UpstreamType::Remote => "remote",
        UpstreamType::Local => "local",
    }
}

fn cache_entries_to_items(entries: Vec<DnsCacheEntryDetail>) -> Vec<DnsCacheItem> {
    entries
        .into_iter()
        .map(|entry| DnsCacheItem {
            domain: entry.domain,
            qtype: entry.qtype,
            ip: None,
            ttl: Some(entry.ttl),
            is_stale: Some(entry.is_stale),
        })
        .collect()
}

fn build_fakeip_stat(
    fake: Option<&Arc<FakeDns>>,
    name: String,
    pattern: &str,
    ttl: Option<u32>,
) -> DnsCacheUpstreamStat {
    let (total_count, fake_items) = fake
        .map(|f| f.search_cache_limited(pattern, MAX_CACHE_RETURN_ITEMS))
        .unwrap_or_default();
    let items = fake_items
        .into_iter()
        .map(|(ip, host)| DnsCacheItem {
            domain: host,
            qtype: if ip.is_ipv6() { "AAAA" } else { "A" }.to_string(),
            ip: Some(ip.to_string()),
            ttl,
            is_stale: Some(false),
        })
        .collect();
    DnsCacheUpstreamStat {
        name,
        count: total_count,
        upstream_type: Some("fakeip".to_string()),
        items,
    }
}

impl RouterResolver {
    #[cfg(test)]
    fn transport_by_tag(&self, tag: &str) -> &Transport {
        self.upstreams
            .iter()
            .find(|u| u.tag() == tag)
            .unwrap_or_else(|| panic!("upstream '{tag}' not found"))
    }
}

#[async_trait]
impl ClashResolver for RouterResolver {
    fn referenced_outbounds(&self) -> HashSet<String> {
        self.referenced_outbounds.clone()
    }

    #[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
    fn register_resolution_hook(&self, hook: DnsResolutionHook) {
        self.notifier
            .resolution_hook
            .store(Some(Arc::new(DnsResolutionHookWrapper(hook))));
    }

    #[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
    fn clear_resolution_hook(&self) {
        self.notifier.resolution_hook.store(None);
    }

    async fn resolve(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<net::IpAddr>> {
        if host.is_empty() {
            return Ok(None);
        }
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(Some(ip));
        }
        if let Some(v4) = self.resolve_v4(host, enhanced).await? {
            return Ok(Some(net::IpAddr::V4(v4)));
        }
        if self.ipv6()
            && let Some(v6) = self.resolve_v6(host, enhanced).await?
        {
            return Ok(Some(net::IpAddr::V6(v6)));
        }
        Ok(None)
    }

    async fn resolve_v4(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<net::Ipv4Addr>> {
        if host.is_empty() {
            return Ok(None);
        }
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(match ip {
                net::IpAddr::V4(v4) => Some(v4),
                net::IpAddr::V6(_) => None,
            });
        }

        let name = DnsName::from_domain(host)
            .ok_or_else(|| anyhow!("invalid domain name: {host}"))?;
        let query = QueryContext::for_lookup(name, QType::A);
        let resp = self.exchange_query(&query, None, enhanced).await?;
        Ok(resp.answer_ips.iter().copied().find_map(|ip| match ip {
            net::IpAddr::V4(v4) => Some(v4),
            net::IpAddr::V6(_) => None,
        }))
    }

    async fn resolve_v6(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<net::Ipv6Addr>> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(match ip {
                net::IpAddr::V6(v6) => Some(v6),
                net::IpAddr::V4(_) => None,
            });
        }
        if host.is_empty() || !self.ipv6() {
            return Ok(None);
        }

        let name = DnsName::from_domain(host)
            .ok_or_else(|| anyhow!("invalid domain name: {host}"))?;
        let query = QueryContext::for_lookup(name, QType::AAAA);
        let resp = self.exchange_query(&query, None, enhanced).await?;
        Ok(resp.answer_ips.iter().copied().find_map(|ip| match ip {
            net::IpAddr::V6(v6) => Some(v6),
            net::IpAddr::V4(_) => None,
        }))
    }

    fn cached_for(&self, ip: net::IpAddr) -> Option<String> {
        if let Some(fake) = &self.fake_dns
            && fake.is_in_pool(ip)
        {
            return None;
        }
        self.reverse_lookup_cache.lookup(&ip)
    }

    async fn exchange(
        &self,
        query: &QueryContext,
        source_ip: Option<net::IpAddr>,
    ) -> anyhow::Result<Vec<u8>> {
        debug_assert!(!query.addresses_only(), "DNS exchange requires a wire response");
        self.exchange_query(query, source_ip, true)
            .await
            .map(|response| response.wire)
    }

    fn reverse_lookup(&self, ip: net::IpAddr) -> Option<String> {
        if let Some(fake) = &self.fake_dns
            && fake.is_in_pool(ip)
        {
            return fake.reverse_lookup(ip);
        }
        self.reverse_lookup_cache.lookup(&ip)
    }

    fn is_fake_ip(&self, ip: net::IpAddr) -> bool {
        self.fake_dns.as_ref().is_some_and(|fake| fake.is_fake_ip(ip))
    }

    fn fake_ip_enabled(&self) -> bool {
        self.fake_dns.is_some()
    }

    async fn after_router_inited(&self, r: Arc<Router>) {
        let providers = r.get_rule_providers();
        self.router.bind_rule_providers(&providers);
    }

    fn ipv6(&self) -> bool {
        self.ipv6.load(Relaxed)
    }

    fn set_ipv6(&self, enable: bool) {
        self.ipv6.store(enable, Relaxed);
    }

    fn kind(&self) -> ResolverKind {
        ResolverKind::Clash
    }

    async fn close(&self) {
        self.pool.close().await;
        if let Some(bs) = &self.bootstrap {
            bs.close().await;
        }
    }

    fn list_upstreams(&self) -> Vec<DnsUpstreamInfo> {
        self.upstreams
            .iter()
            .map(|u| DnsUpstreamInfo {
                tag: u.tag().to_string(),
                r#type: upstream_type_str(u.upstream_type()).to_string(),
            })
            .collect()
    }

    fn search_cache_by_upstream(
        &self,
        pattern: &str,
        upstream: &str,
    ) -> Option<DnsCacheUpstreamStat> {
        let now = Instant::now();
        if let Some(u) = self.upstreams.iter().find(|u| u.tag() == upstream) {
            if u.upstream_type() == UpstreamType::FakeIp {
                return Some(build_fakeip_stat(
                    self.fake_dns.as_ref(),
                    u.tag().to_string(),
                    pattern,
                    u.fake_ip_ttl(),
                ));
            }
            let (count, entries) = self.cache.search_scoped_limited(
                pattern,
                Some(u.tag()),
                MAX_CACHE_RETURN_ITEMS,
                now,
            );
            Some(DnsCacheUpstreamStat {
                name: u.tag().to_string(),
                count,
                upstream_type: Some(upstream_type_str(u.upstream_type()).to_string()),
                items: cache_entries_to_items(entries),
            })
        } else if upstream == "fakeip" && self.fake_dns.is_some() {
            Some(build_fakeip_stat(
                self.fake_dns.as_ref(),
                "fakeip".to_string(),
                pattern,
                None,
            ))
        } else {
            let (count, entries) = self.cache.search_scoped_limited(
                pattern,
                Some(upstream),
                MAX_CACHE_RETURN_ITEMS,
                now,
            );
            (count > 0).then(|| DnsCacheUpstreamStat {
                name: upstream.to_string(),
                count,
                upstream_type: Some("extra".to_string()),
                items: cache_entries_to_items(entries),
            })
        }
    }

    fn clear_cache_by_upstream(&self, pattern: &str, upstream: &str) -> usize {
        let is_fakeip = match self.upstreams.iter().find(|u| u.tag() == upstream) {
            Some(u) => u.upstream_type() == UpstreamType::FakeIp,
            None => upstream == "fakeip",
        };

        if is_fakeip {
            self.fake_dns
                .as_ref()
                .map_or(0, |fake| fake.delete_cache(pattern))
        } else {
            let deleted = self.cache.delete_scoped(pattern, Some(upstream));
            if deleted > 0 {
                self.reverse_lookup_cache.invalidate_matching(pattern);
            }
            deleted
        }
    }

    #[cfg(test)]
    fn search_cache(&self, pattern: &str) -> DnsCacheReport {
        let mut groups = self.cache.search_grouped_limited(
            pattern,
            MAX_CACHE_RETURN_ITEMS,
            Instant::now(),
        );
        let mut upstreams = Vec::new();
        for upstream in &self.upstreams {
            if upstream.upstream_type() == UpstreamType::FakeIp {
                if let Some(stat) = self.search_cache_by_upstream(pattern, upstream.tag()) {
                    upstreams.push(stat);
                }
                continue;
            }
            let (count, entries) = groups.remove(upstream.tag()).unwrap_or_default();
            upstreams.push(DnsCacheUpstreamStat {
                name: upstream.tag().to_string(),
                count,
                upstream_type: Some(upstream_type_str(upstream.upstream_type()).to_string()),
                items: cache_entries_to_items(entries),
            });
        }
        for (scope, (count, entries)) in groups {
            if scope.is_empty() {
                continue;
            }
            upstreams.push(DnsCacheUpstreamStat {
                name: scope.to_string(),
                count,
                upstream_type: Some("extra".to_string()),
                items: cache_entries_to_items(entries),
            });
        }
        let total = upstreams.iter().map(|upstream| upstream.count).sum();
        DnsCacheReport { upstreams, total }
    }
}
