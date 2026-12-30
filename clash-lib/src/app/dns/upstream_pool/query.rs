#[cfg(test)]
use arc_swap::ArcSwap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use tracing::{debug, trace, warn};
use ipnet::IpNet;

use super::UpstreamPool;
use super::admission::AdmissionPermit;
use super::entries::{UpstreamEntry, UpstreamState};
use super::udp::UdpUpstream;
use super::routes::ResolvedOutbound;
use anyhow::Context;
use crate::app::dns::transport::{UdpPool, retry_udp_over_tcp};
use crate::app::dns::ecs::EcsQuery;
use crate::app::dns::query::QueryContext;
use crate::app::dns::response::is_truncated_response;

impl UpstreamPool {
    #[cfg(test)]
    pub(super) async fn udp_pool_selected(
        &self,
        entry: &UpstreamEntry,
        address: SocketAddr,
        outbound: &ResolvedOutbound,
    ) -> anyhow::Result<Arc<UdpPool>> {
        let udp = entry.udp_state()?;
        if udp.fixed_address(&entry.endpoint, &outbound.key) == Some(address) {
            return udp
                .acquire_fixed(address, || {
                    self.build_udp_pool(entry, address, outbound)
                })
                .await;
        }
        udp.snapshot(&[address], &outbound.key, outbound.managed)?
            .acquire(address, || self.build_udp_pool(entry, address, outbound))
            .await
    }

    async fn query_udp(
        &self,
        entry: &UpstreamEntry,
        udp: &UdpUpstream,
        outbound: &ResolvedOutbound,
        query: &QueryContext,
    ) -> anyhow::Result<Vec<u8>> {
        let (addresses, snapshot) = match udp.fixed_address(&entry.endpoint, &outbound.key) {
            Some(address) => ([address; 2], None),
            None => {
                let addresses = entry.endpoint.resolve_addrs().await?;
                let route = udp.snapshot(&addresses, &outbound.key, outbound.managed)?;
                (route.addresses, Some(route))
            }
        };
        let exchange = async |address| {
            let build = || self.build_udp_pool(entry, address, outbound);
            let pool = match &snapshot {
                Some(route) => route.acquire(address, build).await?,
                None => udp.acquire_fixed(address, build).await?,
            };
            pool.exchange(query).await
        };
        let [first, retry] = addresses;
        let result = match exchange(first).await {
            Ok(response) => {
                let completed = self.complete_udp_query(
                    entry, first, outbound, query, response,
                ).await;
                // Fixed IPs retry UDP failures only, never a failed TCP fallback.
                if snapshot.is_none() {
                    return completed;
                }
                completed
            }
            Err(error) => Err(error),
        };
        let (address, response) = match result {
            Ok(response) => (first, response),
            Err(error) => {
                warn!(
                    upstream = %entry.name,
                    address = %first,
                    outbound = ?outbound.name(),
                    domain = %query.qdomain().unwrap_or("<unknown>"),
                    qtype = %query.logged_qtype(),
                    "retrying UDP DNS query after failure: {error:#}"
                );
                let response = async {
                    let wire = exchange(retry).await?;
                    self.complete_udp_query(entry, retry, outbound, query, wire).await
                }.await.inspect_err(|_| {
                    if snapshot.is_some() {
                        entry.endpoint.invalidate_addresses();
                    }
                })?;
                (retry, response)
            }
        };
        if let Some(route) = snapshot && route.current != Some(address) {
            route.mark_current(address);
        }
        Ok(response)
    }

    async fn complete_udp_query(
        &self,
        entry: &UpstreamEntry,
        address: SocketAddr,
        outbound: &ResolvedOutbound,
        query: &QueryContext,
        response: Vec<u8>,
    ) -> anyhow::Result<Vec<u8>> {
        if !is_truncated_response(&response) {
            return Ok(response);
        }
        debug!(
            upstream = %entry.name,
            %address,
            outbound = ?outbound.name(),
            domain = %query.qdomain().unwrap_or("<unknown>"),
            qtype = %query.logged_qtype(),
            "UDP DNS response truncated, retrying with TCP"
        );
        let dial = self.dial_context(entry, outbound.handler().cloned());
        retry_udp_over_tcp(&dial, address, query)
            .await
            .with_context(|| format!("retry UDP DNS query to {address} over TCP"))
    }

    async fn build_udp_pool(
        &self,
        entry: &UpstreamEntry,
        address: SocketAddr,
        outbound: &ResolvedOutbound,
    ) -> anyhow::Result<Arc<UdpPool>> {
        let effective_outbound = outbound.name();
        let mut dial = self.dial_context(entry, outbound.handler().cloned());
        if self.bootstrap {
            // Split the bootstrap budget between the first packet and one retry.
            dial.query_timeout = self.dns_query_timeout.min(self.query_budget() / 2);
        }
        if dial.outbound.is_some() {
            debug!(
                upstream = %entry.name,
                %address,
                outbound = ?effective_outbound,
                "creating proxied UDP DNS pool"
            );
            tokio::time::timeout(
                dial.dial_timeout,
                UdpPool::new_proxied(
                    &dial,
                    address,
                    self.active_transport_tasks.clone(),
                ),
            )
            .await
            .map_err(|_| anyhow::anyhow!("proxied UDP DNS dial timed out"))?
        } else {
            trace!(
                upstream = %entry.name,
                %address,
                "creating direct UDP DNS pool"
            );
            UdpPool::new_direct(
                address,
                dial.so_mark,
                dial.iface.as_deref(),
                dial.query_timeout,
                self.active_transport_tasks.clone(),
            )
            .await
        }
    }

    pub(super) fn admit_query(&self) -> anyhow::Result<AdmissionPermit<'_>> {
        self.admission
            .admit()
            .ok_or_else(|| anyhow::anyhow!("DNS upstream pool is closed"))
    }

    pub(super) async fn query_selected(
        &self,
        entry: &UpstreamEntry,
        query: &QueryContext,
        outbound: &ResolvedOutbound,
    ) -> anyhow::Result<Vec<u8>> {
        let start = Instant::now();
        let effective_outbound = outbound.name();

        let ecs_query = if let Some(ref ecs) = entry.ecs
            && let Some(subnet) = ecs.ipv4.map(IpNet::V4).or_else(|| ecs.ipv6.map(IpNet::V6))
        {
            EcsQuery::prepare(query, subnet)?
        } else {
            None
        };

        let outgoing_query = if let Some(ref eq) = ecs_query {
            eq.query()
        } else {
            query
        };

        let domain_str = query.qdomain().unwrap_or("<unknown>");
        let qtype = query.logged_qtype();

        debug!(
            upstream = %entry.name,
            protocol = ?entry.protocol,
            outbound = ?effective_outbound,
            domain = %domain_str,
            qtype = %qtype,
            ecs = ecs_query.is_some(),
            "querying DNS upstream"
        );

        let result = match entry.state.as_ref() {
            UpstreamState::Udp(udp) => {
                self.query_udp(entry, udp, outbound, outgoing_query).await
            }
            UpstreamState::Transport(_) => {
                let transport = self.get_pooled_transport(entry, outbound).await?;
                transport.exchange(outgoing_query).await
            }
        };
        let response = result.inspect_err(|error| {
            warn!(
                upstream = %entry.name,
                protocol = ?entry.protocol,
                outbound = ?effective_outbound,
                domain = %domain_str,
                qtype = %qtype,
                "DNS upstream query failed: {error:#}"
            );
        })?;
        debug!(
            upstream = %entry.name,
            protocol = ?entry.protocol,
            outbound = ?effective_outbound,
            domain = %domain_str,
            qtype = %qtype,
            elapsed_ms = start.elapsed().as_millis(),
            "DNS upstream query succeeded"
        );

        if let Some(eq) = ecs_query {
            match eq.restore_response(response) {
                Ok(restored) => Ok(restored),
                Err(error) => {
                    warn!(
                        upstream = %entry.name,
                        domain = %domain_str,
                        qtype = %qtype,
                        "failed to restore ECS response: {error}"
                    );
                    Err(anyhow::anyhow!("failed to restore ECS response: {error}"))
                }
            }
        } else {
            Ok(response)
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use crate::app::dns::query::{IngressProfile, QueryContext};
    use super::*;
    use crate::app::dns::MockClashResolver;
    use crate::app::dns::config::{DNSNetMode, NameServer};
    use crate::app::dns::query::{DnsName, QType, build_dns_query_wire};
    use crate::app::dns::response::{ResponseTemplate, build_dns_ip_response};
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    fn pool() -> Arc<UpstreamPool> {
        UpstreamPool::new(
            HashMap::new(),
            Arc::new(ArcSwap::from_pointee(HashMap::new())),
            None,
            None,
            None,
        )
    }

    #[tokio::test]
    async fn bootstrap_udp_retries_after_first_packet_is_lost() {
        use crate::app::outbound::route_state::RouteStateHub;
        use tokio::time::timeout;

        let main = pool();
        assert_eq!(main.dns_query_timeout, Duration::from_secs(3));
        assert_eq!(main.dns_dial_timeout, Duration::from_secs(5));
        assert_eq!(main.query_budget(), Duration::from_secs(8));

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns = NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4(Ipv4Addr::LOCALHOST),
            port: socket.local_addr().unwrap().port(),
            path: None,
            proxy: None,
            interface: None,
        };
        let entry = UpstreamEntry::from_nameserver(&ns, None).unwrap();
        let bootstrap = UpstreamPool::new_bootstrap(
            HashMap::from([("default".into(), entry)]),
            main.outbounds.clone(), None, Arc::new(RouteStateHub::new()),
        );
        assert_eq!(bootstrap.query_budget(), Duration::from_millis(2500));
        let query = QueryContext::new(DnsName::from_domain("retry.test").unwrap(), QType::A);
        let server = async {
            let mut buffer = [0; 512];
            socket.recv_from(&mut buffer).await.unwrap();
            let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
            buffer[2] |= 0x80;
            socket.send_to(&buffer[..len], peer).await.unwrap();
        };
        let (result, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(bootstrap.query("default", &query, None), server)
        }).await.unwrap();
        assert_eq!(&result.unwrap()[..2], &query.wire()[..2]);
        bootstrap.close().await;
    }

    #[tokio::test(start_paused = true)]
    async fn direct_entry_retries_share_the_query_budget() {
        use tokio::time::Instant;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns = NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4(Ipv4Addr::LOCALHOST),
            port: socket.local_addr().unwrap().port(),
            path: None,
            proxy: None,
            interface: None,
        };
        let entry = UpstreamEntry::from_nameserver(&ns, None).unwrap();
        let mut pool = pool();
        let inner = Arc::get_mut(&mut pool).unwrap();
        inner.dns_query_timeout = Duration::from_secs(2);
        inner.dns_dial_timeout = Duration::from_secs(1);
        let query = QueryContext::new(DnsName::from_domain("silent.test").unwrap(), QType::A);
        let start = Instant::now();
        let error = pool.query_entry(&entry, &query, None, None).await.unwrap_err();
        assert!(error.to_string().contains("query budget exhausted"), "{error:#}");
        assert_eq!(start.elapsed(), Duration::from_secs(3));
        entry.state.close().await;
        pool.close().await;
    }

    #[tokio::test]
    async fn truncated_udp_upstream_retries_over_tcp() {
        for host in [
            url::Host::Ipv4(Ipv4Addr::LOCALHOST),
            url::Host::Domain("dns.example".into()),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let socket = UdpSocket::bind(address).await.unwrap();
            let mut bootstrap = MockClashResolver::new();
            bootstrap.expect_ipv6().return_const(true);
            bootstrap.expect_resolve_v4()
                .returning(|_, _| Ok(Some(Ipv4Addr::LOCALHOST)));
            bootstrap.expect_resolve_v6().returning(|_, _| Ok(None));
            let ns = NameServer {
                net: DNSNetMode::Udp,
                host,
                port: address.port(),
                path: None,
                proxy: None,
                interface: None,
            };
            let entry = UpstreamEntry::from_nameserver(&ns, Some(Arc::new(bootstrap)))
                .unwrap();
            let pool = pool();
            let query = QueryContext::parse(
                Bytes::from(build_dns_query_wire(
                    &DnsName::from_domain("truncated.test").unwrap(),
                    QType::A,
                )),
                IngressProfile::Tcp,
            )
            .unwrap();
            let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let server = async {
                let mut buffer = [0; 512];
                let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                buffer[2] |= 0x82;
                socket.send_to(&buffer[..len], peer).await.unwrap();

                let (mut stream, _) = listener.accept().await.unwrap();
                let len = usize::from(stream.read_u16().await.unwrap());
                let mut wire = vec![0; len];
                stream.read_exact(&mut wire).await.unwrap();
                assert_eq!(wire, query.wire());
                let request = QueryContext::parse(Bytes::from(wire), IngressProfile::Tcp)
                    .unwrap();
                let response = build_dns_ip_response(&request, &[ip], 60).unwrap();
                stream.write_u16(response.len() as u16).await.unwrap();
                stream.write_all(&response).await.unwrap();
            };
            let (response, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(pool.query_entry(&entry, &query, None, None), server)
            })
            .await
            .unwrap();
            let response = response.unwrap();
            assert_eq!(response[..2], query.wire()[..2]);
            assert_eq!(
                ResponseTemplate::validate(&query, &response)
                    .unwrap()
                    .answer_ips()
                    .as_ref(),
                &[ip],
            );
            entry.udp_state().unwrap().close().await;
        }
    }

    #[tokio::test]
    async fn fixed_ip_retries_and_reuses_its_dedicated_pool() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let ns = NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            port: address.port(),
            path: None,
            proxy: None,
            interface: None,
        };
        let entry = UpstreamEntry::from_nameserver(&ns, None).unwrap();
        let mut pool = pool();
        let inner = Arc::get_mut(&mut pool).unwrap();
        inner.dns_query_timeout = Duration::from_millis(100);
        inner.dns_dial_timeout = Duration::from_secs(1);
        let server = tokio::spawn(async move {
            let mut buffer = [0; 512];
            for index in 0..3 {
                let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                if index != 0 {
                    buffer[2] |= 0x80;
                    socket.send_to(&buffer[..len], peer).await.unwrap();
                }
            }
        });
        let query = build_dns_query_wire(
            &DnsName::from_domain("fixed.test").unwrap(),
            QType::A,
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            for _ in 0..2 {
                assert_eq!(
                    pool.query_entry(&entry, &QueryContext::parse(Bytes::copy_from_slice(&query), IngressProfile::Internal).unwrap(), None, None).await.unwrap()[..2],
                    query[..2]
                );
            }
            server.await.unwrap();
        })
        .await
        .unwrap();
        let fixed = entry
            .udp_state()
            .unwrap()
            .acquire_fixed(address, || async {
                panic!("query must populate dedicated slot")
            })
            .await
            .unwrap();
        let public = pool.udp_pool(&entry, address, None).await.unwrap();
        assert!(Arc::ptr_eq(&fixed, &public));
        assert_eq!(
            pool.active_transport_tasks
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let inner = Arc::get_mut(&mut pool).unwrap();
        inner.rule_dispatch = Some(crate::app::dns::RuleDispatch::new());
        let resolved = pool.resolve_outbound(&entry, None).await.unwrap();
        assert_eq!(
            entry
                .udp_state()
                .unwrap()
                .fixed_address(&entry.endpoint, &resolved.key),
            Some(address)
        );
        let routed = pool.udp_pool(&entry, address, None).await.unwrap();
        assert!(Arc::ptr_eq(&fixed, &routed));
        entry.udp_state().unwrap().close().await;
        assert!(fixed.is_closed());
        assert_eq!(
            pool.active_transport_tasks
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn concurrent_queries_share_bootstrap_and_udp_pool() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut bootstrap = MockClashResolver::new();
        bootstrap.expect_ipv6().return_const(true);
        bootstrap
            .expect_resolve_v4()
            .times(1)
            .returning(|_, _| Ok(Some(std::net::Ipv4Addr::LOCALHOST)));
        bootstrap
            .expect_resolve_v6()
            .times(1)
            .returning(|_, _| Ok(None));
        let ns = NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Domain("dns.example".into()),
            port: socket.local_addr().unwrap().port(),
            path: None,
            proxy: None,
            interface: None,
        };
        let entry = Arc::new(
            UpstreamEntry::from_nameserver(&ns, Some(Arc::new(bootstrap))).unwrap(),
        );
        let pool = pool();
        let server = tokio::spawn(async move {
            let mut buffer = [0; 512];
            for _ in 0..10 {
                let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                buffer[2] |= 0x80;
                socket.send_to(&buffer[..len], peer).await.unwrap();
            }
        });
        let mut queries = tokio::task::JoinSet::new();
        for _ in 0..10 {
            let pool = pool.clone();
            let entry = entry.clone();
            queries.spawn(async move {
                let query = build_dns_query_wire(
                    &DnsName::from_domain("query.test").unwrap(),
                    QType::A,
                );
                pool.query_entry(&entry, &QueryContext::parse(Bytes::copy_from_slice(&query), IngressProfile::Internal).unwrap(), None, None).await.unwrap()
            });
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(result) = queries.join_next().await {
                assert!(result.unwrap().len() >= 12);
            }
            server.await.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(
            pool.active_transport_tasks
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        entry.udp_state().unwrap().close().await;
    }

    #[tokio::test]
    async fn address_refresh_does_not_cancel_old_pool_queries() {
        let old_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let new_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns = NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            port: old_server.local_addr().unwrap().port(),
            path: None,
            proxy: None,
            interface: None,
        };
        let entry = UpstreamEntry::from_nameserver(&ns, None).unwrap();
        let pool = pool();
        let old = pool
            .udp_pool(&entry, old_server.local_addr().unwrap(), None)
            .await
            .unwrap();
        let exchange_pool = old.clone();
        let exchange = tokio::spawn(async move {
            let query = build_dns_query_wire(
                &DnsName::from_domain("refresh.test").unwrap(),
                QType::A,
            );
            exchange_pool.exchange(&QueryContext::parse(Bytes::copy_from_slice(&query), IngressProfile::Internal).unwrap()).await
        });
        let mut response = [0; 512];
        let (len, peer) = old_server.recv_from(&mut response).await.unwrap();
        let new = pool
            .udp_pool(&entry, new_server.local_addr().unwrap(), None)
            .await
            .unwrap();
        response[2] |= 0x80;
        old_server.send_to(&response[..len], peer).await.unwrap();
        assert!(exchange.await.unwrap().is_ok());
        old.close().await;
        new.close().await;
    }
}
