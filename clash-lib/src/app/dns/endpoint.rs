//! Endpoint configuration and bootstrap resolution.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::lookup_host;
use tokio::time::timeout;
#[cfg(test)]
use std::net::Ipv6Addr;

use url::Host;
use crate::app::dns::{ClashResolver, config::NameServer};
pub use crate::app::dns::config::DNSNetMode as DnsProtocol;

// Preserve dual-stack candidates without holding a usable address until dial timeout.
const FAMILY_GRACE: Duration = Duration::from_millis(100);

mod addresses;
use addresses::AddressCache;

/// Default DoH / DoH3 request path (RFC 8484).
pub const DEFAULT_DOH_PATH: &str = "/dns-query";

/// Parsed upstream endpoint used by the DNS transports.
#[derive(Clone)]
pub struct DnsEndpoint {
    host: String,
    pub port: u16,
    /// HTTP path for DoH/DoH3 (always starts with `/`).
    pub path: String,
    /// TLS/QUIC server name (SNI). Falls back to `host` when host is not an IP.
    pub sni: String,
    bootstrap_resolver: Option<Arc<dyn ClashResolver>>,
    addresses: Arc<AddressCache>,
}

impl DnsEndpoint {
    pub fn from_nameserver(
        ns: &NameServer,
        bootstrap_resolver: Option<Arc<dyn ClashResolver>>,
    ) -> anyhow::Result<Self> {
        let host = match &ns.host {
            Host::Domain(name) if name.is_empty() => anyhow::bail!("empty DNS upstream host"),
            Host::Domain(name) => name.clone(),
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
        };
        let port = if ns.port == 0 { ns.net.default_port() } else { ns.port };
        let path = match ns.net {
            DnsProtocol::Https | DnsProtocol::H3 => match ns.path.as_deref() {
                None | Some("") => DEFAULT_DOH_PATH.to_owned(),
                Some(path) if path.starts_with('/') => path.to_owned(),
                Some(path) => format!("/{path}"),
            },
            _ => String::new(),
        };
        Ok(Self {
            sni: host.clone(),
            host,
            port,
            path,
            bootstrap_resolver,
            addresses: Arc::new(AddressCache::default()),
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn bootstrap_resolver(&self) -> Option<&Arc<dyn ClashResolver>> {
        self.bootstrap_resolver.as_ref()
    }

    #[cfg(test)]
    pub fn parse(
        address: &str,
        protocol: DnsProtocol,
        tls_server_name: Option<&str>,
        bootstrap_resolver: Option<Arc<dyn ClashResolver>>,
    ) -> anyhow::Result<Self> {
        use super::Config;
        let address = address.trim();
        let url = if address.parse::<Ipv6Addr>().is_ok() {
            format!("{protocol}://[{address}]")
        } else {
            format!("{protocol}://{address}")
        };
        let servers = Config::parse_nameserver(&[url])?;
        let mut endpoint = Self::from_nameserver(&servers[0], bootstrap_resolver)?;
        if let Some(sni) = tls_server_name.map(str::trim).filter(|s| !s.is_empty()) {
            endpoint.sni = sni.to_owned();
        }
        Ok(endpoint)
    }

    pub async fn resolve_addrs(&self) -> anyhow::Result<Vec<SocketAddr>> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, self.port)]);
        }
        let ips = self.addresses.ips(self).await?;
        Ok(ips.iter().map(|&ip| SocketAddr::new(ip, self.port)).collect())
    }

    pub(crate) fn invalidate_addresses(&self) {
        self.addresses.invalidate();
    }

    async fn resolve_ips(&self, ipv6: bool) -> anyhow::Result<Vec<IpAddr>> {
        if let Some(resolver) = &self.bootstrap_resolver {
            let mut a = resolver.resolve_v4(&self.host, false);
            if !ipv6 {
                let ip = a.await?.ok_or_else(|| {
                    anyhow::anyhow!("bootstrap resolve '{}' returned no IPv4 address", self.host)
                })?;
                return Ok(vec![IpAddr::V4(ip)]);
            }
            let mut aaaa = resolver.resolve_v6(&self.host, false);
            let (v4, v6) = tokio::select! {
                v4 = &mut a => {
                    let v6 = finish_family(v4.as_ref().is_ok_and(Option::is_some), aaaa).await;
                    (v4, v6)
                }
                v6 = &mut aaaa => {
                    let v4 = finish_family(v6.as_ref().is_ok_and(Option::is_some), a).await;
                    (v4, v6)
                }
            };
            let mut ips = Vec::with_capacity(2);
            if let Ok(Some(ip)) = v4 {
                ips.push(IpAddr::V4(ip));
            }
            if let Ok(Some(ip)) = v6 {
                ips.push(IpAddr::V6(ip));
            }
            if ips.is_empty() {
                anyhow::bail!(
                    "bootstrap resolve '{}' returned no addresses (A: {v4:?}, AAAA: {v6:?})",
                    self.host
                );
            }
            return Ok(ips);
        }
        let addresses = lookup_host((self.host.as_str(), self.port))
            .await
            .map_err(|e| anyhow::anyhow!("std resolve '{}': {}", self.host, e))?
            .map(|sa| sa.ip());
        let mut ips = Vec::new();
        for ip in addresses {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        if ips.is_empty() {
            anyhow::bail!("no addresses for DNS upstream '{}'", self.host);
        }
        ips.sort_by_key(IpAddr::is_ipv6);
        Ok(ips)
    }
}

async fn finish_family<T>(
    have_address: bool,
    pending: impl Future<Output = anyhow::Result<Option<T>>>,
) -> anyhow::Result<Option<T>> {
    if have_address {
        timeout(FAMILY_GRACE, pending).await.unwrap_or(Ok(None))
    } else {
        pending.await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::MockClashResolver;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn bare_ipv6_and_blank_sni_use_the_host() {
        let endpoint = DnsEndpoint::parse(
            "::1", DnsProtocol::Tls, Some("  "), None,
        ).unwrap();
        assert_eq!(endpoint.host(), "::1");
        assert_eq!(endpoint.sni, "::1");
        assert_eq!(endpoint.port, 853);
    }

    #[tokio::test]
    async fn cloned_endpoints_share_ips_but_apply_their_own_port() {
        let mut bootstrap = MockClashResolver::new();
        bootstrap.expect_ipv6().return_const(true);
        bootstrap
            .expect_resolve_v4()
            .times(1)
            .returning(|_, _| Ok(Some("192.0.2.1".parse().unwrap())));
        bootstrap
            .expect_resolve_v6()
            .times(1)
            .returning(|_, _| Ok(Some("2001:db8::1".parse().unwrap())));
        let endpoint = DnsEndpoint::parse(
            "dns.example:853",
            DnsProtocol::Tls,
            None,
            Some(Arc::new(bootstrap)),
        )
        .unwrap();
        assert_eq!(
            endpoint.resolve_addrs().await.unwrap(),
            vec![
                "192.0.2.1:853".parse::<SocketAddr>().unwrap(),
                "[2001:db8::1]:853".parse().unwrap()
            ]
        );
        let mut doh = endpoint.clone();
        doh.port = 443;
        assert_eq!(
            doh.resolve_addrs().await.unwrap(),
            vec!["192.0.2.1:443".parse::<SocketAddr>().unwrap(),
                 "[2001:db8::1]:443".parse().unwrap()]
        );
        let tcp = endpoint.clone();
        assert_eq!(
            tcp.resolve_addrs().await.unwrap(),
            endpoint.resolve_addrs().await.unwrap()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn bootstrap_cache_expires_and_invalidation_is_shared() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let mut bootstrap = MockClashResolver::new();
        bootstrap.expect_ipv6().return_const(true);
        bootstrap
            .expect_resolve_v4()
            .times(3)
            .returning(move |_, _| {
                let index = count.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(Some(std::net::Ipv4Addr::new(192, 0, 2, index as u8)))
            });
        bootstrap
            .expect_resolve_v6()
            .times(3)
            .returning(|_, _| Ok(None));
        let endpoint = DnsEndpoint::parse(
            "dns.example",
            DnsProtocol::Udp,
            None,
            Some(Arc::new(bootstrap)),
        )
        .unwrap();
        let cloned = endpoint.clone();
        assert_eq!(
            endpoint.resolve_addrs().await.unwrap()[0].ip().to_string(),
            "192.0.2.1"
        );
        assert_eq!(
            cloned.resolve_addrs().await.unwrap()[0].ip().to_string(),
            "192.0.2.1"
        );
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(
            cloned.resolve_addrs().await.unwrap()[0].ip().to_string(),
            "192.0.2.2"
        );
        endpoint.invalidate_addresses();
        assert_eq!(
            cloned.resolve_addrs().await.unwrap()[0].ip().to_string(),
            "192.0.2.3"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn failed_bootstrap_is_not_cached() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let mut bootstrap = MockClashResolver::new();
        bootstrap.expect_ipv6().return_const(true);
        bootstrap
            .expect_resolve_v4()
            .times(2)
            .returning(move |_, _| {
                if count.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(anyhow::anyhow!("temporary bootstrap failure"))
                } else {
                    Ok(Some(std::net::Ipv4Addr::LOCALHOST))
                }
            });
        bootstrap
            .expect_resolve_v6()
            .times(2)
            .returning(|_, _| Ok(None));
        let endpoint = DnsEndpoint::parse(
            "dns.example",
            DnsProtocol::Udp,
            None,
            Some(Arc::new(bootstrap)),
        )
        .unwrap();
        assert!(endpoint.resolve_addrs().await.is_err());
        assert_eq!(
            endpoint.resolve_addrs().await.unwrap(),
            vec!["127.0.0.1:53".parse::<SocketAddr>().unwrap()]
        );
    }
}
