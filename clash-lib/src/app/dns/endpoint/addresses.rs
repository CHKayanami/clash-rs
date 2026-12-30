//! Bootstrap resolution shared by endpoint clones and all DNS transports.

#[cfg(test)]
use crate::app::dns::query::QueryContext;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use tokio::time::Instant;

use super::DnsEndpoint;
#[cfg(test)]
use crate::app::dns::ClashResolver;

// The resolver API exposes IPs without TTLs. Reuse them for at most one minute;
// failed candidate dials invalidate the cache before the next attempt.
const CACHE_LIFETIME: Duration = Duration::from_secs(60);

struct ResolvedAddresses {
    ips: Arc<[IpAddr]>,
    ipv6: bool,
    expires: Instant,
}

#[derive(Default)]
pub(super) struct AddressCache {
    active: ArcSwapOption<ResolvedAddresses>,
    resolve: tokio::sync::Mutex<()>,
}

impl AddressCache {
    fn cached(&self, ipv6: bool) -> Option<Arc<[IpAddr]>> {
        self.active
            .load()
            .as_ref()
            .filter(|cached| cached.ipv6 == ipv6 && cached.expires > Instant::now())
            .map(|cached| Arc::clone(&cached.ips))
    }

    pub(super) async fn ips(
        &self,
        endpoint: &DnsEndpoint,
    ) -> anyhow::Result<Arc<[IpAddr]>> {
        let ipv6 = endpoint.bootstrap_resolver().is_none_or(|r| r.ipv6());
        if let Some(ips) = self.cached(ipv6) {
            return Ok(ips);
        }
        let _resolve = self.resolve.lock().await;
        if let Some(ips) = self.cached(ipv6) {
            return Ok(ips);
        }
        let ips: Arc<[IpAddr]> = endpoint.resolve_ips(ipv6).await?.into();
        self.active.store(Some(Arc::new(ResolvedAddresses {
            ips: Arc::clone(&ips),
            ipv6,
            expires: Instant::now() + CACHE_LIFETIME,
        })));
        Ok(ips)
    }

    pub(super) fn invalidate(&self) {
        self.active.store(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::{
        ResolverKind,
        endpoint::DnsProtocol,
    };
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::{Notify, Semaphore};

    struct BlockingResolver {
        calls: AtomicUsize,
        started: Notify,
        release: Semaphore,
        v6: Option<Ipv6Addr>,
    }

    #[async_trait::async_trait]
    impl ClashResolver for BlockingResolver {
        async fn resolve_v4(
            &self,
            _: &str,
            _: bool,
        ) -> anyhow::Result<Option<Ipv4Addr>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            self.release.acquire().await.unwrap().forget();
            Ok(Some(Ipv4Addr::LOCALHOST))
        }
        async fn resolve_v6(
            &self,
            _: &str,
            _: bool,
        ) -> anyhow::Result<Option<Ipv6Addr>> {
            Ok(self.v6)
        }
        async fn resolve(&self, _: &str, _: bool) -> anyhow::Result<Option<IpAddr>> {
            unreachable!()
        }
        async fn exchange(&self, _: &QueryContext, _: Option<IpAddr>) -> anyhow::Result<Vec<u8>> {
            unreachable!()
        }
        fn cached_for(&self, _: IpAddr) -> Option<String> {
            None
        }
        fn reverse_lookup(&self, _: IpAddr) -> Option<String> {
            None
        }
        fn is_fake_ip(&self, _: IpAddr) -> bool {
            false
        }
        fn fake_ip_enabled(&self) -> bool {
            false
        }
        async fn after_router_inited(&self, _: Arc<crate::app::router::Router>) {}
        fn ipv6(&self) -> bool {
            true
        }
        fn set_ipv6(&self, _: bool) {}
        fn kind(&self) -> ResolverKind {
            ResolverKind::System
        }
    }

    #[tokio::test(start_paused = true)]
    async fn usable_aaaa_is_cached_when_a_stalls() {
        use tokio::time::timeout;
        let bootstrap = Arc::new(BlockingResolver {
            calls: AtomicUsize::new(0),
            started: Notify::new(),
            release: Semaphore::new(0),
            v6: Some(Ipv6Addr::LOCALHOST),
        });
        let endpoint = DnsEndpoint::parse(
            "dns.example", DnsProtocol::Tls, None, Some(bootstrap.clone()),
        ).unwrap();
        for _ in 0..2 {
            let addresses = timeout(Duration::from_millis(200), endpoint.resolve_addrs())
                .await.unwrap().unwrap();
            assert_eq!(addresses, [SocketAddr::from((Ipv6Addr::LOCALHOST, 853))]);
        }
        assert_eq!(bootstrap.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_endpoint_clones_share_in_flight_bootstrap() {
        let bootstrap = Arc::new(BlockingResolver {
            calls: AtomicUsize::new(0),
            started: Notify::new(),
            release: Semaphore::new(0),
            v6: None,
        });
        let endpoint = DnsEndpoint::parse(
            "dns.example",
            DnsProtocol::Udp,
            None,
            Some(bootstrap.clone()),
        )
        .unwrap();
        let mut lookups = tokio::task::JoinSet::new();
        let first = endpoint.clone();
        lookups.spawn(async move { first.resolve_addrs().await.unwrap() });
        bootstrap.started.notified().await;
        for _ in 0..9 {
            let endpoint = endpoint.clone();
            lookups.spawn(async move { endpoint.resolve_addrs().await.unwrap() });
        }
        tokio::task::yield_now().await;
        assert_eq!(bootstrap.calls.load(Ordering::SeqCst), 1);
        bootstrap.release.add_permits(10);
        tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(result) = lookups.join_next().await {
                assert_eq!(
                    result.unwrap(),
                    vec!["127.0.0.1:53".parse::<std::net::SocketAddr>().unwrap()]
                );
            }
        })
        .await
        .unwrap();
        assert_eq!(bootstrap.calls.load(Ordering::SeqCst), 1);
    }
}
