use crate::app::dns::query::QueryContext;
use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use async_trait::async_trait;
use rand::seq::IteratorRandom;
use tracing::{debug, warn};

use crate::app::dns::{ClashResolver, ResolverKind, parse_ip_literal};
use crate::app::router::Router;

pub(crate) struct SystemResolver {
    ipv6: AtomicBool,
}

/// SystemResolver is a resolver that uses libc getaddrinfo to resolve
/// hostnames.
impl SystemResolver {
    pub(crate) fn new(ipv6: bool) -> anyhow::Result<Self> {
        debug!("creating system resolver with ipv6={}", ipv6);
        Ok(Self {
            ipv6: AtomicBool::new(ipv6),
        })
    }
}

#[async_trait]
impl ClashResolver for SystemResolver {
    async fn resolve(
        &self,
        host: &str,
        _: bool,
    ) -> anyhow::Result<Option<std::net::IpAddr>> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(Some(ip));
        }

        let response = tokio::net::lookup_host(format!("{host}:0"))
            .await?
            .filter_map(|x| {
                if self.ipv6() || x.is_ipv4() {
                    Some(x.ip())
                } else {
                    warn!(
                        "resolved v6 address {} for {} but ipv6 is disabled",
                        x.ip(),
                        host
                    );
                    None
                }
            })
            .collect::<Vec<_>>();
        Ok(response.into_iter().choose(&mut rand::rng()))
    }

    async fn resolve_v4(
        &self,
        host: &str,
        _: bool,
    ) -> anyhow::Result<Option<std::net::Ipv4Addr>> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(match ip {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(_) => None,
            });
        }
        let response = tokio::net::lookup_host(format!("{host}:0"))
            .await?
            .filter_map(|ip| match ip.ip() {
                std::net::IpAddr::V4(ip) => Some(ip),
                _ => None,
            })
            .collect::<Vec<_>>();
        Ok(response.into_iter().choose(&mut rand::rng()))
    }

    async fn resolve_v6(
        &self,
        host: &str,
        _: bool,
    ) -> anyhow::Result<Option<std::net::Ipv6Addr>> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(match ip {
                IpAddr::V6(ip) => Some(ip),
                IpAddr::V4(_) => None,
            });
        }
        if host.is_empty() || !self.ipv6() {
            return Ok(None);
        }
        let response = tokio::net::lookup_host(format!("{host}:0"))
            .await?
            .filter_map(|x| match x.ip() {
                std::net::IpAddr::V6(ip) => Some(ip),
                _ => None,
            })
            .collect::<Vec<_>>();
        Ok(response.into_iter().choose(&mut rand::rng()))
    }

    fn cached_for(&self, _: std::net::IpAddr) -> Option<String> {
        None
    }

    async fn exchange(
        &self,
        _: &QueryContext,
        _: Option<std::net::IpAddr>,
    ) -> anyhow::Result<Vec<u8>> {
        Err(anyhow::anyhow!(
            "system resolver does not support advanced dns features, please enable \
             the dns server in your config"
        ))
    }

    fn ipv6(&self) -> bool {
        self.ipv6.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn set_ipv6(&self, enable: bool) {
        self.ipv6.store(enable, std::sync::atomic::Ordering::Relaxed);
    }

    fn kind(&self) -> ResolverKind {
        ResolverKind::System
    }

    fn reverse_lookup(&self, _: std::net::IpAddr) -> Option<String> {
        None
    }

    fn is_fake_ip(&self, _: std::net::IpAddr) -> bool {
        false
    }

    fn fake_ip_enabled(&self) -> bool {
        false
    }

    async fn after_router_inited(&self, _: Arc<Router>) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_ipv6_skips_aaaa_but_accepts_literals() {
        let resolver = SystemResolver::new(false).unwrap();
        let ip = "::1".parse().unwrap();
        assert_eq!(resolver.resolve_v6("example.test", false).await.unwrap(), None);
        assert_eq!(resolver.resolve_v6("::1", false).await.unwrap(), Some(ip));
        assert_eq!(
            resolver.resolve("::1", false).await.unwrap(),
            Some(IpAddr::V6(ip)),
        );
        assert_eq!(resolver.resolve_v4("::1", false).await.unwrap(), None);
        assert_eq!(resolver.resolve_v6("127.0.0.1", false).await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_system_resolver_default_config() {
        let resolver = SystemResolver::new(false).unwrap();
        let response = resolver.resolve("127.0.0.1", false).await.unwrap();
        assert_eq!(response, Some(std::net::IpAddr::V4("127.0.0.1".parse().unwrap())));
    }
}
