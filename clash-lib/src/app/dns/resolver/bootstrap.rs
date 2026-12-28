use std::net;
use std::sync::Arc;

use anyhow::anyhow;
use async_trait::async_trait;

use crate::app::dns::query::{DnsName, QType, QueryContext};
use crate::app::dns::upstream_pool::UpstreamPool;
use crate::app::dns::wire::extract_ips_from_dns_response;
use crate::app::dns::{ClashResolver, ResolverKind, parse_ip_literal};
use crate::app::router::Router;

pub(crate) struct BootstrapResolver {
    pub(crate) pool: Arc<UpstreamPool>,
    pub(crate) upstreams: Vec<String>,
}

#[async_trait]
impl ClashResolver for BootstrapResolver {
    async fn resolve(
        &self,
        host: &str,
        _enhanced: bool,
    ) -> anyhow::Result<Option<net::IpAddr>> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(Some(ip));
        }
        if let Some(v4) = self.resolve_v4(host, false).await? {
            return Ok(Some(net::IpAddr::V4(v4)));
        }
        if let Some(v6) = self.resolve_v6(host, false).await? {
            return Ok(Some(net::IpAddr::V6(v6)));
        }
        Ok(None)
    }

    async fn resolve_v4(
        &self,
        host: &str,
        _enhanced: bool,
    ) -> anyhow::Result<Option<net::Ipv4Addr>> {
        if let Some(ip) = parse_ip_literal(host) {
            match ip {
                net::IpAddr::V4(v4) => return Ok(Some(v4)),
                _ => return Ok(None),
            }
        }
        let name = DnsName::from_domain(host)
            .ok_or_else(|| anyhow!("invalid domain name: {host}"))?;
        let query = QueryContext::new(name, QType::A);
        let queries = self
            .upstreams
            .iter()
            .map(|ns| Box::pin(self.pool.query(ns, &query, None)));
        let (resp, _) = futures::future::select_ok(queries).await?;
        let ips = extract_ips_from_dns_response(&resp);
        for ip in ips {
            if let net::IpAddr::V4(v4) = ip {
                return Ok(Some(v4));
            }
        }
        Ok(None)
    }

    async fn resolve_v6(
        &self,
        host: &str,
        _enhanced: bool,
    ) -> anyhow::Result<Option<net::Ipv6Addr>> {
        if let Some(ip) = parse_ip_literal(host) {
            match ip {
                net::IpAddr::V6(v6) => return Ok(Some(v6)),
                _ => return Ok(None),
            }
        }
        let name = DnsName::from_domain(host)
            .ok_or_else(|| anyhow!("invalid domain name: {host}"))?;
        let query = QueryContext::new(name, QType::AAAA);
        let queries = self
            .upstreams
            .iter()
            .map(|ns| Box::pin(self.pool.query(ns, &query, None)));
        let (resp, _) = futures::future::select_ok(queries).await?;
        let ips = extract_ips_from_dns_response(&resp);
        for ip in ips {
            if let net::IpAddr::V6(v6) = ip {
                return Ok(Some(v6));
            }
        }
        Ok(None)
    }

    fn cached_for(&self, _ip: net::IpAddr) -> Option<String> {
        None
    }

    async fn exchange(
        &self,
        query: &QueryContext,
        _source_ip: Option<net::IpAddr>,
    ) -> anyhow::Result<Vec<u8>> {
        let queries = self
            .upstreams
            .iter()
            .map(|ns| Box::pin(self.pool.query(ns, query, None)));
        let (resp, _) = futures::future::select_ok(queries).await?;
        Ok(resp)
    }

    fn reverse_lookup(&self, _ip: net::IpAddr) -> Option<String> {
        None
    }

    fn is_fake_ip(&self, _ip: net::IpAddr) -> bool {
        false
    }

    fn fake_ip_enabled(&self) -> bool {
        false
    }

    async fn after_router_inited(&self, _r: Arc<Router>) {}

    fn ipv6(&self) -> bool {
        true
    }

    fn set_ipv6(&self, _enable: bool) {}

    fn kind(&self) -> ResolverKind {
        ResolverKind::Clash
    }

    async fn close(&self) {
        self.pool.close().await;
    }
}
