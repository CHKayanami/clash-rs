use std::collections::VecDeque;
use std::iter::from_fn;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use parking_lot::Mutex;
use tokio::time::{Instant, timeout_at};
use tracing::debug;

use crate::app::dns::query::{QType, QueryContext};
use crate::app::dns::upstream_pool::UpstreamPool;

const COOLDOWN: Duration = Duration::from_secs(10);

enum Health {
    Ready,
    FailedOnce,
    Cooling(Instant),
}

struct Server {
    key: String,
    health: Mutex<Health>,
}

impl Server {
    fn cooling(&self, now: Instant) -> bool {
        matches!(*self.health.lock(), Health::Cooling(until) if now < until)
    }

    fn record(&self, success: bool, now: Instant) {
        let mut health = self.health.lock();
        *health = match (&*health, success) {
            (_, true) => Health::Ready,
            (Health::Ready, false) => Health::FailedOnce,
            (_, false) => Health::Cooling(now + COOLDOWN),
        };
    }
}

#[derive(Clone)]
pub struct RemoteEndpoint {
    tag: String,
    servers: Arc<[Server]>,
    pool: Arc<UpstreamPool>,
}

impl RemoteEndpoint {
    pub fn new(
        tag: String,
        upstream_keys: Vec<String>,
        pool: Arc<UpstreamPool>,
    ) -> Self {
        Self {
            tag,
            servers: upstream_keys.into_iter().map(|key| Server {
                key,
                health: Mutex::new(Health::Ready),
            }).collect(),
            pool,
        }
    }

    // Only allocate a deferred list when a server is cooling down. Each
    // server is tried at most once, even if its state changes during I/O.
    fn ordered_servers(&self, mut now: impl FnMut() -> Instant) -> impl Iterator<Item = &Server> {
        let mut remaining = self.servers.iter();
        let mut deferred = VecDeque::new();
        from_fn(move || {
            for server in remaining.by_ref() {
                if self.servers.len() == 1 || !server.cooling(now()) {
                    return Some(server);
                }
                deferred.push_back(server);
            }
            deferred.pop_front()
        })
    }

    pub async fn fetch(&self, query: &QueryContext) -> Result<Vec<u8>> {
        let domain = query.qdomain().unwrap_or_default();
        let qtype = query.qtype().unwrap_or(QType::A);
        if self.servers.is_empty() {
            bail!("upstream '{}' has no servers configured", self.tag);
        }

        let budget = self.pool.dns_query_timeout + self.pool.dns_dial_timeout;
        let deadline = Instant::now() + budget;
        let mut last_err = None;
        for (index, server) in self.ordered_servers(Instant::now).enumerate() {
            let key = &server.key;
            let now = Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            if remaining.is_zero() {
                bail!("DNS upstream '{}' failover budget exhausted", self.tag);
            }
            // One timer per attempt so the last timeout also updates health.
            let servers_left = (self.servers.len() - index) as u32;
            let attempt_deadline = if servers_left == 1 {
                deadline
            } else {
                now + remaining / servers_left
            };
            let attempt = timeout_at(attempt_deadline, self.pool.query(key, query, None))
                .await
                .unwrap_or_else(|_| {
                    Err(anyhow!("DNS server '{key}' failover attempt timed out"))
                });
            if self.servers.len() > 1 {
                server.record(attempt.is_ok(), Instant::now());
            }
            match attempt {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    debug!(
                        upstream = %self.tag,
                        server = %key,
                        domain,
                        qtype = %qtype,
                        "upstream query failed: {err}"
                    );
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow!("all servers in '{}' failed", self.tag)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arc_swap::ArcSwap;
    use std::collections::HashMap;
    use tokio::net::UdpSocket;
    use url::Host;

    use crate::app::dns::config::{DNSNetMode, NameServer};
    use crate::app::dns::query::DnsName;
    use crate::app::dns::upstream_pool::UpstreamEntry;

    #[tokio::test]
    async fn fetch_records_last_server_timeout_and_cools_both_servers() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut entries = HashMap::new();
        for (key, socket) in [("a", &a), ("b", &b)] {
            let ns = NameServer {
                net: DNSNetMode::Udp,
                host: Host::Ipv4("127.0.0.1".parse().unwrap()),
                port: socket.local_addr().unwrap().port(),
                path: None,
                proxy: None,
                interface: None,
            };
            entries.insert(key.into(), UpstreamEntry::from_nameserver(&ns, None).unwrap());
        }
        let mut pool = UpstreamPool::new(
            entries, Arc::new(ArcSwap::from_pointee(HashMap::new())),
            None, None, None, None,
        );
        let inner = Arc::get_mut(&mut pool).unwrap();
        inner.dns_query_timeout = Duration::from_millis(180);
        inner.dns_dial_timeout = Duration::from_millis(20);
        let endpoint = RemoteEndpoint::new(
            "test".into(), vec!["a".into(), "b".into()], pool.clone(),
        );
        for name in ["one.test", "two.test"] {
            let query = QueryContext::new(DnsName::from_domain(name).unwrap(), QType::A);
            let error = endpoint.fetch(&query).await.unwrap_err();
            assert!(
                error.to_string().contains("'b' failover attempt timed out"),
                "{error}",
            );
            for socket in [&a, &b] {
                timeout_at(Instant::now() + Duration::from_secs(1),
                    socket.recv_from(&mut [0; 512]),
                ).await.unwrap().unwrap();
            }
        }
        assert!(endpoint.servers.iter().all(|s| s.cooling(Instant::now())));
        pool.close().await;
    }

    #[tokio::test]
    async fn cooldown_preserves_fallback_and_recovers_in_order() {
        let pool = UpstreamPool::new(
            HashMap::new(), Arc::new(ArcSwap::from_pointee(HashMap::new())),
            None, None, None, None,
        );
        let endpoint = RemoteEndpoint::new(
            "test".into(), vec!["a".into(), "b".into()], pool.clone(),
        );
        let order = |now| endpoint.ordered_servers(|| now)
            .map(|server| server.key.as_str()).collect::<Vec<_>>();
        let now = Instant::now();
        let clone = endpoint.clone();
        let first = &clone.servers[0];
        first.record(false, now);
        assert_eq!(order(now), ["a", "b"]);
        first.record(false, now);
        assert_eq!(order(now), ["b", "a"]);
        assert_eq!(order(now + COOLDOWN), ["a", "b"]);
        let second = &endpoint.servers[1];
        second.record(false, now);
        second.record(false, now);
        let mut times = [now, now + COOLDOWN].into_iter();
        let mut pending = endpoint.ordered_servers(|| times.next().unwrap());
        assert_eq!(pending.next().unwrap().key, "b");
        second.record(true, now);
        first.record(true, now);
        assert_eq!(order(now), ["a", "b"]);
        for server in endpoint.servers.iter() {
            server.record(false, now);
            server.record(false, now);
        }
        assert_eq!(order(now), ["a", "b"]);
        pool.close().await;
    }
}
