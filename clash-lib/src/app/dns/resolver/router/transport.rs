mod remote;
pub use remote::RemoteEndpoint;

#[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
use arc_swap::ArcSwapOption;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::debug;

use crate::app::dns::fakeip::FakeDns;
use crate::app::dns::query::{IngressProfile, QType, QueryContext};
use crate::app::dns::resolver::{
    CacheLookup, DnsCache, ReverseLookupCache,
};
use crate::app::dns::response::{
    RenderedResponse, ResponseMetadata, ResponseTemplate, build_dns_ip_response,
    build_dns_nodata, build_dns_nxdomain,
};
use crate::app::dns::singleflight::{
    FlightLeader, FlightRole, Singleflight,
};
use crate::app::dns::upstream_pool::UpstreamPool;

#[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
use crate::app::dns::DnsResolutionHookWrapper;

use super::config::UpstreamType;
use super::exchange::RefreshInterest;

const STALE_RESPONSE_TTL: u32 = 60;
const ZERO_NEGATIVE_CACHE_TTL: u32 = 5;
const MAX_NEGATIVE_CACHE_TTL: u32 = 1800;

#[derive(Clone, Copy, Debug)]
pub struct DnsCachePolicy {
    pub optimistic_cache_ttl: u32,
    pub stale_cache_retention: Duration,
}

impl Default for DnsCachePolicy {
    fn default() -> Self {
        Self {
            optimistic_cache_ttl: 0,
            stale_cache_retention: Duration::from_secs(3600),
        }
    }
}

impl DnsCachePolicy {
    pub fn new(optimistic_cache_ttl: u32, stale_cache_retention_secs: u32) -> Self {
        Self {
            optimistic_cache_ttl,
            stale_cache_retention: Duration::from_secs(
                stale_cache_retention_secs as u64,
            ),
        }
    }

    fn effective_ttl(&self, override_ttl: Option<u32>, metadata: &ResponseMetadata) -> u32 {
        let Some(ttl) = metadata.cache_ttl else { return 0; };
        if override_ttl == Some(0) { return 0; }
        if metadata.negative {
            // Briefly retain zero-TTL negatives to absorb repeated queries.
            return if ttl == 0 { ZERO_NEGATIVE_CACHE_TTL } else { ttl.min(MAX_NEGATIVE_CACHE_TTL) };
        }
        override_ttl.unwrap_or_else(|| ttl.max(self.optimistic_cache_ttl))
    }
}

#[derive(Clone)]
pub struct DnsResolvedNotifier {
    reverse_lookup_cache: ReverseLookupCache,
    #[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
    pub(super) resolution_hook: Arc<ArcSwapOption<DnsResolutionHookWrapper>>,
}

impl DnsResolvedNotifier {
    pub fn new(reverse_lookup_cache: ReverseLookupCache) -> Self {
        Self {
            reverse_lookup_cache,
            #[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
            resolution_hook: Arc::default(),
        }
    }

    pub fn on_fresh_response(&self, qname: &str, ips: &[IpAddr], effective_ttl: u32) {

        // 1. 保存反向 IP 缓存（供后续连接管理反查域名）
        if effective_ttl > 0 {
            for ip in ips {
                if !ip.is_unspecified() {
                    self.reverse_lookup_cache.insert(*ip, qname, effective_ttl);
                }
            }
        }

        // 2. 触发 Resolution Hook (例如 eBPF offload)
        #[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
        if let Some(hook) = self.resolution_hook.load().as_ref()
            && !ips.is_empty()
        {
            (hook.0)(qname, ips, Duration::from_secs(effective_ttl as u64));
        }
    }

    pub(super) fn notify_template(
        &self,
        domain: &str,
        template: &ResponseTemplate,
        ttl: u32,
    ) {
        let ips = template.answer_ips_slice();
        if !ips.is_empty() && template.claim_notification() {
            self.on_fresh_response(domain, ips, ttl);
        }
    }
}

pub(super) struct RefreshResult {
    pub(super) template: Arc<ResponseTemplate>,
    pub(super) ttl: u32,
    pub(super) interest: RefreshInterest,
}

pub struct RefreshTicket {
    transport: CachedTransport,
    leader: FlightLeader,
    query: QueryContext,
}

impl RefreshTicket {
    pub fn query(&self) -> &QueryContext {
        &self.query
    }

    pub(super) async fn run(self) -> anyhow::Result<RefreshResult> {
        // A previous refresh may have completed between the stale lookup and
        // registration. Reuse its template, including its notification state.
        let Self { transport, leader, query } = self;
        let fetched = match transport.cache.lookup_scoped(
            &transport.tag, &query, Instant::now(),
        ) {
            CacheLookup::Hit(template, ttl) => Ok((template, ttl)),
            _ => transport.fetch_template(&query).await.map(|(template, _, ttl)| (template, ttl)),
        };
        let interest = RefreshInterest::from_flags(leader.finish_refresh());
        let (template, ttl) = fetched?;
        Ok(RefreshResult { template, ttl, interest })
    }
}

pub struct ExchangeResult {
    pub wire: Vec<u8>,
    pub rcode: u16,
    #[cfg(test)]
    pub is_fresh: bool,
    pub refresh_ticket: Option<RefreshTicket>,
    pub answer_ips: Arc<[IpAddr]>,
    // Keep the full answer for policy even when the UDP wire is truncated.
    // Stale answers still need policy checks but cannot trigger notifications.
    template: Option<Arc<ResponseTemplate>>,
    notify_ttl: Option<u32>,
}

impl ExchangeResult {
    pub(super) fn policy_ips(&self) -> &[IpAddr] {
        self.template.as_deref()
            .map_or(&self.answer_ips, ResponseTemplate::answer_ips_slice)
    }

    pub fn notify_if_accepted(&self, notifier: &DnsResolvedNotifier, domain: &str) {
        if let (Some(template), Some(ttl)) = (&self.template, self.notify_ttl) {
            notifier.notify_template(domain, template, ttl);
        }
    }

    fn synthetic(wire: Vec<u8>, answer_ips: Arc<[IpAddr]>) -> Self {
        Self {
            wire, rcode: 0, answer_ips,
            #[cfg(test)]
            is_fresh: false,
            refresh_ticket: None,
            template: None,
            notify_ttl: None,
        }
    }

    fn from_template(
        template: Arc<ResponseTemplate>,
        query: &QueryContext,
        ttl: u32,
    ) -> anyhow::Result<Self> {
        Self::render(template, query, Some(ttl))
    }

    fn coalesced(
        template: Arc<ResponseTemplate>,
        query: &QueryContext,
    ) -> anyhow::Result<Self> {
        Self::render(template, query, None)
    }

    fn render(
        template: Arc<ResponseTemplate>,
        query: &QueryContext,
        cached_ttl: Option<u32>,
    ) -> anyhow::Result<Self> {
        let rendered = if query.addresses_only() {
            RenderedResponse { wire: Vec::new(), answer_ips: template.answer_ips() }
        } else if let Some(ttl) = cached_ttl {
            template.render_cached(query, ttl)?
        } else {
            template.render_with_ips(query)?
        };
        let notify_ttl = cached_ttl.unwrap_or_else(|| template.cache_ttl().unwrap_or(0));
        Ok(Self {
            wire: rendered.wire,
            rcode: template.rcode(),
            answer_ips: rendered.answer_ips,
            #[cfg(test)]
            is_fresh: false,
            refresh_ticket: None,
            template: Some(template),
            notify_ttl: Some(notify_ttl),
        })
    }
}

impl From<ExchangeResult> for RenderedResponse {
    fn from(result: ExchangeResult) -> Self {
        Self { wire: result.wire, answer_ips: result.answer_ips }
    }
}

#[derive(Clone, Copy)]
pub struct LocalEndpoint;

impl LocalEndpoint {
    pub async fn fetch(
        &self,
        tag: &str,
        query: &QueryContext,
    ) -> anyhow::Result<Vec<u8>> {
        let domain = query.qdomain().unwrap_or_default();
        let raw_query = query.wire();
        let qtype = query.qtype().unwrap_or(QType::A);
        if qtype != QType::A && qtype != QType::AAAA {
            return Ok(build_dns_nodata(raw_query));
        }

        let matching: Vec<IpAddr> = match tokio::net::lookup_host((domain, 0)).await {
            Ok(iter) => iter
                .map(|addr| addr.ip())
                .filter(|ip| match qtype {
                    QType::A => ip.is_ipv4(),
                    QType::AAAA => ip.is_ipv6(),
                    _ => false,
                })
                .collect(),
            Err(err) => {
                debug!(upstream = %tag, domain, "local dns lookup failed: {err}");
                return Ok(build_dns_nxdomain(raw_query));
            }
        };

        if matching.is_empty() {
            Ok(build_dns_nodata(raw_query))
        } else if let Some(resp) = build_dns_ip_response(query, &matching, 60) {
            Ok(resp)
        } else {
            Ok(build_dns_nodata(raw_query))
        }
    }
}

#[derive(Clone)]
pub enum Endpoint {
    Remote(RemoteEndpoint),
    Local(LocalEndpoint),
}

impl Endpoint {
    pub fn upstream_type(&self) -> UpstreamType {
        match self {
            Self::Remote(_) => UpstreamType::Remote,
            Self::Local(_) => UpstreamType::Local,
        }
    }

    pub async fn fetch(
        &self,
        tag: &str,
        query: &QueryContext,
    ) -> anyhow::Result<Vec<u8>> {
        match self {
            Self::Remote(endpoint) => endpoint.fetch(tag, query).await,
            Self::Local(endpoint) => endpoint.fetch(tag, query).await,
        }
    }
}

#[derive(Clone)]
pub struct CachedTransport {
    tag: Arc<str>,
    override_ttl: Option<u32>,
    endpoint: Endpoint,
    cache: DnsCache,
    singleflight: Singleflight,
    policy: DnsCachePolicy,
}

impl CachedTransport {
    pub fn new(
        tag: Arc<str>,
        override_ttl: Option<u32>,
        endpoint: Endpoint,
        cache: DnsCache,
        singleflight: Singleflight,
        policy: DnsCachePolicy,
    ) -> Self {
        Self {
            tag,
            override_ttl,
            endpoint,
            cache,
            singleflight,
            policy,
        }
    }

    async fn fetch_template(
        &self,
        query: &QueryContext,
    ) -> anyhow::Result<(Arc<ResponseTemplate>, Vec<u8>, u32)> {
        let domain = query.qdomain().unwrap_or_default();
        let qtype = query.qtype().unwrap_or(QType::A);
        let mut wire = self.endpoint.fetch(&self.tag, query).await?;
        let (template, negative, ttl) = ResponseTemplate::validate_with_ttl(query, &mut wire,
            |metadata| self.policy.effective_ttl(self.override_ttl, metadata))?;
        let is_acme = qtype == QType::TXT && domain.starts_with("_acme-challenge.");
        let answer_ips = template.answer_ips_slice();
        let is_unspecified = !answer_ips.is_empty()
            && answer_ips.iter().all(|ip| ip.is_unspecified());
        let template = Arc::new(template);
        if !is_acme && !is_unspecified && ttl > 0 {
            let retention = if negative {
                Duration::ZERO
            } else {
                self.policy.stale_cache_retention
            };
            self.cache.insert_scoped(&self.tag, query, Arc::clone(&template), ttl, retention);
        }
        Ok((template, wire, ttl))
    }

    async fn fetch_response(
        &self,
        query: &QueryContext,
        leader: &mut FlightLeader,
    ) -> anyhow::Result<ExchangeResult> {
        let (template, wire, notify_ttl) = self.fetch_template(query).await?;
        let (wire, answer_ips) = match query.ingress() {
            IngressProfile::Udp { advertised_size }
                if wire.len() > usize::from(advertised_size) =>
            {
                let rendered = template.render_with_ips(query)?;
                (rendered.wire, rendered.answer_ips)
            }
            _ => (wire, template.answer_ips()),
        };
        leader.publish(Arc::clone(&template));
        Ok(ExchangeResult {
            wire,
            rcode: template.rcode(),
            answer_ips,
            #[cfg(test)]
            is_fresh: true,
            refresh_ticket: None,
            template: Some(template),
            notify_ttl: Some(notify_ttl),
        })
    }

    pub fn new_remote(
        tag: impl Into<Arc<str>>,
        override_ttl: Option<u32>,
        upstream_keys: Vec<String>,
        pool: Arc<UpstreamPool>,
        cache: DnsCache,
        singleflight: Singleflight,
        policy: DnsCachePolicy,
    ) -> Self {
        let endpoint = Endpoint::Remote(RemoteEndpoint::new(upstream_keys, pool));
        Self::new(
            tag.into(),
            override_ttl,
            endpoint,
            cache,
            singleflight,
            policy,
        )
    }

    pub fn new_local(
        tag: impl Into<Arc<str>>,
        override_ttl: Option<u32>,
        cache: DnsCache,
        singleflight: Singleflight,
        policy: DnsCachePolicy,
    ) -> Self {
        Self::new(
            tag.into(),
            override_ttl,
            Endpoint::Local(LocalEndpoint),
            cache,
            singleflight,
            policy,
        )
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn upstream_type(&self) -> UpstreamType {
        self.endpoint.upstream_type()
    }

    pub(super) async fn exchange(
        &self,
        query: &QueryContext,
        interest: RefreshInterest,
    ) -> anyhow::Result<ExchangeResult> {
        let domain = query.qdomain().unwrap_or_default();
        let qtype = query.qtype().unwrap_or(QType::A);

        // 1. 检查专属 LRU 缓存 (以 tag 隔离作用域，共享全局容量上限)
        let now = Instant::now();
        match self.cache.lookup_scoped(&self.tag, query, now) {
            CacheLookup::Hit(template, remaining_ttl) => {
                debug!(
                    upstream = %self.tag,
                    domain,
                    ?qtype,
                    remaining_ttl,
                    "cache hit"
                );
                return ExchangeResult::from_template(template, query, remaining_ttl);
            }
            CacheLookup::Stale(template) => {
                debug!(
                    upstream = %self.tag,
                    domain,
                    ?qtype,
                    "stale cache hit, serving stale"
                );
                let refresh_ticket = self.singleflight
                    .try_acquire_refresh_with_flags(query.canonical_wire_arc(), interest.flags())
                    .map(|leader| RefreshTicket {
                        transport: self.clone(),
                        leader,
                        query: query.for_refresh(),
                    });

                let mut result = ExchangeResult::from_template(
                    template, query, STALE_RESPONSE_TTL,
                )?;
                result.notify_ttl = None;
                result.refresh_ticket = refresh_ticket;
                return Ok(result);
            }
            CacheLookup::Miss => {}
        }

        // 2. 并发抑制 (Singleflight)
        let wire_key = query.canonical_wire_arc();
        // A cancelled leader permits one coalesced retry. Endpoint failures are
        // published to all waiters instead of making each waiter query upstream.
        for _ in 0..2 {
            match self.singleflight.acquire(Arc::clone(&wire_key)) {
                FlightRole::Ready(template) => {
                    return ExchangeResult::coalesced(template, query);
                }
                FlightRole::Failed(error) => anyhow::bail!("{error}"),
                FlightRole::Waiter(waiter) => {
                    match waiter.receive_result().await {
                        Some(Ok(template)) => {
                            return ExchangeResult::coalesced(template, query);
                        }
                        Some(Err(error)) => anyhow::bail!("{error}"),
                        None => continue,
                    }
                }
                FlightRole::Leader(mut leader) => {
                    let result = self.fetch_response(query, &mut leader).await;
                    if let Err(error) = &result {
                        leader.publish_error(Arc::from(format!("{error:#}")));
                    }
                    return result;
                }
                FlightRole::Rejected => anyhow::bail!("DNS singleflight capacity exhausted"),
            }
        }
        anyhow::bail!("DNS singleflight leader repeatedly cancelled")
    }
}

#[derive(Clone)]
pub struct FakeIpTransport {
    tag: Arc<str>,
    fake_dns: Arc<FakeDns>,
    configured_ttl: Option<u32>,
}

impl FakeIpTransport {
    pub fn new(tag: impl Into<Arc<str>>, fake_dns: Arc<FakeDns>, ttl: Option<u32>) -> Self {
        Self { tag: tag.into(), fake_dns, configured_ttl: ttl }
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn configured_ttl(&self) -> Option<u32> {
        self.configured_ttl
    }

    pub fn upstream_type(&self) -> UpstreamType {
        UpstreamType::FakeIp
    }

    pub async fn exchange(
        &self,
        query: &QueryContext,
    ) -> anyhow::Result<ExchangeResult> {
        let raw_query = query.wire();
        let domain = query.qdomain().unwrap_or_default();
        if domain.is_empty() {
            return Ok(ExchangeResult::synthetic(build_dns_nodata(raw_query), Arc::from([])));
        }
        let qtype = query.qtype().unwrap_or(QType::A);
        let ip = match qtype {
            QType::A => {
                let ip = self.fake_dns.lookup(domain);
                debug!(upstream = %self.tag, domain, ?qtype, fake_ip = %ip, "assigned fake-ip");
                Some(ip)
            }
            QType::AAAA => {
                let ip = self.fake_dns.lookupv6(domain);
                debug!(upstream = %self.tag, domain, ?qtype, fake_ip = %ip, "assigned fake-ip");
                Some(ip)
            }
            _ => None,
        };
        if let Some(ip) = ip {
            let wire = if query.addresses_only() {
                Vec::new()
            } else {
                build_dns_ip_response(query, &[ip], self.configured_ttl.unwrap_or(1))
                    .ok_or_else(|| anyhow::anyhow!("failed to construct fakeip response"))?
            };
            Ok(ExchangeResult::synthetic(wire, Arc::from([ip])))
        } else {
            Ok(ExchangeResult::synthetic(build_dns_nodata(raw_query), Arc::from([])))
        }
    }
}

#[derive(Clone)]
pub enum Transport {
    Cached(CachedTransport),
    FakeIp(FakeIpTransport),
}

impl Transport {
    #[cfg(test)]
    pub(super) fn singleflight(&self) -> Option<&Singleflight> {
        match self {
            Self::Cached(transport) => Some(&transport.singleflight),
            Self::FakeIp(_) => None,
        }
    }

    pub fn tag(&self) -> &str {
        match self {
            Self::Cached(transport) => transport.tag(),
            Self::FakeIp(transport) => transport.tag(),
        }
    }

    pub fn fake_ip_ttl(&self) -> Option<u32> {
        match self {
            Self::FakeIp(transport) => transport.configured_ttl(),
            Self::Cached(_) => None,
        }
    }

    pub fn upstream_type(&self) -> UpstreamType {
        match self {
            Self::Cached(transport) => transport.upstream_type(),
            Self::FakeIp(transport) => transport.upstream_type(),
        }
    }

    pub fn is_fake_ip(&self) -> bool {
        matches!(self, Self::FakeIp(_))
    }

    pub(super) async fn exchange(
        &self,
        query: &QueryContext,
        interest: RefreshInterest,
    ) -> anyhow::Result<ExchangeResult> {
        match self {
            Self::Cached(transport) => transport.exchange(query, interest).await,
            Self::FakeIp(transport) => transport.exchange(query).await,
        }
    }
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
