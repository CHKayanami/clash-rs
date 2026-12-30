use bytes::Bytes;
use crate::app::dns::query::QueryContext;
use crate::app::dns::query::IngressProfile;
use std::collections::HashSet;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use arc_swap::{ArcSwap, ArcSwapOption};

use crate::app::dns::{ClashResolver, EnhancedResolver};
use crate::app::dns::resolver::enhanced::EnhancedResolverInner;
use crate::app::dns::singleflight::Singleflight;
use crate::app::dns::upstream_pool::UpstreamPool;

impl EnhancedResolver {
    pub async fn new_default() -> Self {
        Self {
            inner: Arc::new(EnhancedResolverInner {
                ipv6: Arc::new(AtomicBool::new(false)),
                bootstrap: None,
                hosts: None,
                pool: UpstreamPool::new(
                    std::collections::HashMap::new(),
                    Arc::new(ArcSwap::from_pointee(std::collections::HashMap::new())),
                    None,
                    None,
                    None,
                ),
                main_upstreams: vec![],
                fallback_upstreams: None,
                fallback_filter: None,
                lru_cache: None,
                policy: None,
                proxy_upstreams: None,
                proxy_server_domains: None,
                fake_dns: None,
                fake_ip_ttl: 1,
                reverse_lookup_cache: None,
                black_domain_filter: None,
                singleflight: Singleflight::new(),
                optimistic_cache_ttl: 0,
                stale_cache_retention: Duration::from_secs(3600),
                fixed_domain_ttl: None,
                resolution_hook: ArcSwapOption::new(None),
                qtype_filter: HashSet::new(),
                referenced_outbounds: HashSet::new(),
            }),
        }
    }
}

/// IPv6 literal addresses must be returned directly even when dns.ipv6 is disabled.
#[tokio::test]
async fn test_resolve_ipv6_literal_when_ipv6_disabled() {
    let resolver = EnhancedResolver::new_default().await;
    resolver.set_ipv6(false);
    assert!(!resolver.ipv6(), "ipv6 should be disabled");

    let result = resolver
        .resolve("::1", false)
        .await
        .expect("resolve should not error for IPv6 literal");
    assert_eq!(
        result,
        Some(std::net::IpAddr::V6("::1".parse().unwrap())),
        "IPv6 literal should be returned as-is"
    );
}

/// Resolving a plain IPv4 literal must still work when ipv6 is disabled.
#[tokio::test]
async fn test_resolve_ipv4_literal_when_ipv6_disabled() {
    let resolver = EnhancedResolver::new_default().await;
    resolver.set_ipv6(false);

    let result = resolver
        .resolve("127.0.0.1", false)
        .await
        .expect("resolve should not error for IPv4 literal");
    assert_eq!(
        result,
        Some(std::net::IpAddr::V4("127.0.0.1".parse().unwrap())),
        "IPv4 literal should be returned as-is"
    );
}

#[tokio::test]
async fn test_dns_resolution_hook_triggered() {
    use std::sync::Mutex;
    use crate::app::dns::ClashResolver;
    use crate::app::dns::query::{DnsName, QType};
    use crate::app::dns::response::build_dns_ip_response;

    let resolver = EnhancedResolver::new_default().await;
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = recorded.clone();

    resolver.register_resolution_hook(Arc::new(move |domain, ips, ttl| {
        recorded_clone.lock().unwrap().push((domain.to_string(), ips.to_vec(), ttl));
    }));

    let name = DnsName::from_domain("hook-test.com").unwrap();
    let query_wire = crate::app::dns::query::build_dns_query_wire_with_id(0x1234, &name, QType::A);

    // Build mock response and test hook
    if let Some(hook) = resolver.inner.resolution_hook.load().as_ref() {
        let resp = build_dns_ip_response(&QueryContext::parse(Bytes::copy_from_slice(&query_wire), IngressProfile::Internal).unwrap(), &["93.184.216.34".parse().unwrap()], 120).unwrap();
        let ips = crate::app::dns::wire::extract_ips_from_dns_response(&resp);
        (hook.0)("hook-test.com", &ips, Duration::from_secs(120));
    }

    let records = recorded.lock().unwrap().clone();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0, "hook-test.com");
    assert_eq!(records[0].1, vec!["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]);
    assert_eq!(records[0].2, Duration::from_secs(120));
}

#[tokio::test]
async fn clearing_dns_hook_removes_registered_hook() {
    use crate::app::dns::DnsResolutionHook;

    let resolver = EnhancedResolver::new_default().await;
    let hook: DnsResolutionHook = Arc::new(|_, _, _| {});

    resolver.register_resolution_hook(hook.clone());
    let active = resolver.inner.resolution_hook.load_full().unwrap();
    assert!(Arc::ptr_eq(&active.0, &hook));

    resolver.clear_resolution_hook();
    assert!(resolver.inner.resolution_hook.load_full().is_none());
}

#[tokio::test]
async fn test_dns_resolution_hook_end_to_end_on_exchange() {
    use std::sync::Mutex;
    use tokio::net::UdpSocket;
    use crate::app::dns::config::{DNSNetMode, NameServer};
    use crate::app::dns::query::{DnsName, QType, build_dns_query_wire_with_id};
    use crate::app::dns::response::build_dns_ip_response;
    use crate::app::dns::resolver::DnsCache;
    use crate::app::dns::upstream_pool::UpstreamEntry;

    let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_sock.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 512];
        if let Ok((len, src)) = server_sock.recv_from(&mut buf).await {
            let req = &buf[..len];
            let resp = build_dns_ip_response(&QueryContext::parse(Bytes::copy_from_slice(req), IngressProfile::Internal).unwrap(), &["93.184.216.34".parse().unwrap()], 120).unwrap();
            let _ = server_sock.send_to(&resp, src).await;
        }
    });

    let ns = NameServer {
        net: DNSNetMode::Udp,
        host: url::Host::Ipv4(match server_addr.ip() {
            std::net::IpAddr::V4(v4) => v4,
            _ => unreachable!(),
        }),
        port: server_addr.port(),
        path: None,
        interface: None,
        proxy: None,
    };
    let entry = UpstreamEntry::from_nameserver(&ns, None).unwrap();
    let ns_key = ns.to_string();
    let mut entries = std::collections::HashMap::new();
    entries.insert(ns_key.clone(), entry);

    let pool = UpstreamPool::new(
        entries,
        Arc::new(ArcSwap::from_pointee(std::collections::HashMap::new())),
        None,
        None,
        None,
    );

    let resolver = EnhancedResolver {
        inner: Arc::new(EnhancedResolverInner {
            ipv6: Arc::new(AtomicBool::new(false)),
            bootstrap: None,
            hosts: None,
            pool,
            main_upstreams: vec![ns_key],
            fallback_upstreams: None,
            fallback_filter: None,
            lru_cache: Some(DnsCache::new(100)),
            policy: None,
            proxy_upstreams: None,
            proxy_server_domains: None,
            fake_dns: None,
            fake_ip_ttl: 1,
            reverse_lookup_cache: None,
            black_domain_filter: None,
            singleflight: Singleflight::new(),
            optimistic_cache_ttl: 0,
            stale_cache_retention: Duration::from_secs(3600),
            fixed_domain_ttl: None,
            resolution_hook: ArcSwapOption::new(None),
            qtype_filter: HashSet::new(),
            referenced_outbounds: HashSet::new(),
        }),
    };

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = recorded.clone();
    resolver.register_resolution_hook(Arc::new(move |domain, ips, ttl| {
        recorded_clone.lock().unwrap().push((domain.to_string(), ips.to_vec(), ttl));
    }));

    let name = DnsName::from_domain("hook-e2e.com").unwrap();
    let query_wire = build_dns_query_wire_with_id(0x5678, &name, QType::A);

    let resp = resolver.exchange(&QueryContext::parse(Bytes::copy_from_slice(&query_wire), IngressProfile::Internal).unwrap(), None).await.expect("query exchange should succeed");
    let ips = crate::app::dns::wire::extract_ips_from_dns_response(&resp);
    assert_eq!(ips, vec!["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]);

    let _ = server_task.await;

    let records = recorded.lock().unwrap().clone();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0, "hook-e2e.com");
    assert_eq!(records[0].1, vec!["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]);
    assert_eq!(records[0].2, Duration::from_secs(120));
}

#[tokio::test]
async fn test_fake_ip_exchange() {
    use crate::app::dns::fakeip::{FakeDns, Opts};
    use crate::app::dns::query::{DnsName, QType, build_dns_query_wire_with_id};

    let fake_dns = Arc::new(
        FakeDns::new(Opts::new(
            "198.18.0.1/16".parse().unwrap(),
            "fc00::/18".parse().unwrap(),
        ))
        .unwrap(),
    );

    let resolver = EnhancedResolver {
        inner: Arc::new(EnhancedResolverInner {
            ipv6: Arc::new(AtomicBool::new(false)),
            bootstrap: None,
            hosts: None,
            pool: UpstreamPool::new(
                std::collections::HashMap::new(),
                Arc::new(ArcSwap::from_pointee(std::collections::HashMap::new())),
                None,
                None,
                None,
            ),
            main_upstreams: vec![],
            fallback_upstreams: None,
            fallback_filter: None,
            lru_cache: None,
            policy: None,
            proxy_upstreams: None,
            proxy_server_domains: None,
            fake_dns: Some(Arc::clone(&fake_dns)),
            fake_ip_ttl: 1,
            reverse_lookup_cache: None,
            black_domain_filter: None,
            singleflight: Singleflight::new(),
            optimistic_cache_ttl: 0,
            stale_cache_retention: Duration::from_secs(3600),
            fixed_domain_ttl: None,
            resolution_hook: ArcSwapOption::new(None),
            qtype_filter: HashSet::new(),
            referenced_outbounds: HashSet::new(),
        }),
    };

    let name = DnsName::from_domain("example.com").unwrap();
    let query_wire = build_dns_query_wire_with_id(0x1122, &name, QType::A);

    let resp = resolver.exchange(&QueryContext::parse(Bytes::copy_from_slice(&query_wire), IngressProfile::Internal).unwrap(), None).await.expect("fake ip exchange should succeed");
    let ips = crate::app::dns::wire::extract_ips_from_dns_response(&resp);
    assert_eq!(ips.len(), 1);
    assert!(resolver.is_fake_ip(ips[0]));
    let mappings_before_root = fake_dns.search_cache("*").len();
    assert_eq!(mappings_before_root, 1);

    // Root/empty domain must not allocate Fake-IP and must return NODATA directly
    let root_name = DnsName::from_domain(".").unwrap();
    let root_query_wire = build_dns_query_wire_with_id(0x3344, &root_name, QType::A);
    let root_resp = resolver.exchange(&QueryContext::parse(Bytes::copy_from_slice(&root_query_wire), IngressProfile::Internal).unwrap(), None).await.expect("root query should return NODATA response");
    let root_ips = crate::app::dns::wire::extract_ips_from_dns_response(&root_resp);
    assert_eq!(root_ips.len(), 0);
    assert_eq!(fake_dns.search_cache("*").len(), mappings_before_root);
}

#[tokio::test]
async fn test_udp_pool_outbound_resolution() {
    use crate::app::dns::config::{DNSNetMode, NameServer};
    use crate::app::dns::upstream_pool::UpstreamEntry;

    let ns = NameServer {
        host: url::Host::Ipv4("1.1.1.1".parse().unwrap()),
        port: 53,
        path: None,
        net: DNSNetMode::Udp,
        interface: None,
        proxy: Some("test_proxy".to_string()),
    };

    let entry = UpstreamEntry::from_nameserver(&ns, None).unwrap();
    let pool = UpstreamPool::new(
        std::collections::HashMap::new(),
        Arc::new(ArcSwap::from_pointee(std::collections::HashMap::new())),
        None,
        None,
        None,
    );

    // An unknown explicit outbound must not silently bypass the configured route.
    let addr = "1.1.1.1:53".parse().unwrap();
    let res = pool.udp_pool(&entry, addr, None).await;
    assert!(res.err().unwrap().to_string().contains("unknown DNS outbound"));
}

#[tokio::test]
async fn test_respect_rules_upstream_routing() {
    use crate::app::dns::config::{DNSNetMode, NameServer};
    use crate::app::dns::upstream_pool::UpstreamEntry;
    use crate::app::dns::RuleDispatch;

    let ns = NameServer {
        host: url::Host::Ipv4("8.8.8.8".parse().unwrap()),
        port: 53,
        path: None,
        net: DNSNetMode::Udp,
        interface: None,
        proxy: None,
    };

    let entry = UpstreamEntry::from_nameserver(&ns, None).unwrap();
    let rd = RuleDispatch::new();

    let pool = UpstreamPool::new(
        std::collections::HashMap::new(),
        Arc::new(ArcSwap::from_pointee(std::collections::HashMap::new())),
        None,
        None,
        Some(rd),
    );

    // Before router & outbound_manager are populated in OnceLock, falls back gracefully to direct
    let addr = "8.8.8.8:53".parse().unwrap();
    let res = pool.udp_pool(&entry, addr, None).await;
    assert!(res.is_ok(), "udp_pool with uninitialized RuleDispatch should fallback to direct");
}

#[test]
fn test_custom_doh_path_parsing() {
    use crate::app::dns::config::Config;
    use crate::app::dns::upstream_pool::UpstreamEntry;

    let servers = vec![
        "https://dns.nextdns.io/abcdef".to_string(),
        "h3://dns.adguard-dns.com/dns-query".to_string(),
    ];
    let nss = Config::parse_nameserver(&servers).unwrap();
    assert_eq!(nss[0].path.as_deref(), Some("/abcdef"));
    assert_eq!(nss[1].path.as_deref(), Some("/dns-query"));

    let entry0 = UpstreamEntry::from_nameserver(&nss[0], None).unwrap();
    assert_eq!(entry0.endpoint.path, "/abcdef");

    let entry1 = UpstreamEntry::from_nameserver(&nss[1], None).unwrap();
    assert_eq!(entry1.endpoint.path, "/dns-query");
}

#[tokio::test]
async fn test_optimistic_cache_ttl_and_never_cache() {
    use crate::app::dns::config::Config;
    use crate::app::dns::resolver::enhanced::EnhancedResolver;
    use crate::app::profile::ThreadSafeCacheFile;
    use std::collections::HashMap;

    let mut fixed_ttl = HashMap::new();
    fixed_ttl.insert("never-cache.com".to_string(), 0);

    let cfg = Config {
        enable: true,
        nameserver: Config::parse_nameserver(&["114.114.114.114".to_string()]).unwrap(),
        default_nameserver: Config::parse_nameserver(&["114.114.114.114".to_string()]).unwrap(),
        optimistic_cache_ttl: 300,
        fixed_domain_ttl: fixed_ttl,
        stale_cache_retention: 7200,
        ..Default::default()
    };

    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("cache.db");
    let store = ThreadSafeCacheFile::new(cache_path.to_str().unwrap(), true).unwrap();
    let resolver = EnhancedResolver::new(
        cfg,
        store,
        None,
        Arc::new(ArcSwap::from_pointee(HashMap::new())),
        None,
    )
    .await;

    assert_eq!(resolver.optimistic_cache_ttl, 300);
    assert_eq!(resolver.stale_cache_retention, Duration::from_secs(7200));

    // fixed_domain_ttl == Some(0) returns 0 for never-cache.com
    assert_eq!(resolver.match_fixed_domain_ttl("never-cache.com"), Some(0));
}

#[tokio::test]
async fn test_reverse_lookup_cache_integration_and_conflict() {
    use crate::app::dns::ClashResolver;
    use crate::app::dns::config::Config;
    use crate::app::dns::query::{build_dns_query_wire_with_id, DnsName, QType, QueryContext};
    use crate::app::dns::response::build_dns_ip_response;
    use crate::app::profile::ThreadSafeCacheFile;
    use crate::config::def::DNSMode;
    use std::collections::HashMap;

    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("cache.db");
    let store = ThreadSafeCacheFile::new(cache_path.to_str().unwrap(), true).unwrap();

    let cfg = Config {
        enable: true,
        enhance_mode: DNSMode::FakeIp,
        fake_ip_range: "198.18.0.1/16".parse().unwrap(),
        fake_ip_range6: "fc00::/18".parse().unwrap(),
        nameserver: Config::parse_nameserver(&["114.114.114.114".to_string()]).unwrap(),
        default_nameserver: Config::parse_nameserver(&["114.114.114.114".to_string()]).unwrap(),
        ..Default::default()
    };

    let resolver = EnhancedResolver::new(
        cfg,
        store,
        None,
        Arc::new(ArcSwap::from_pointee(HashMap::new())),
        None,
    )
    .await;

    // 1. Process fresh real DNS response for domain-a.com -> 1.2.3.4 (TTL 120)
    let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
    let name_a = DnsName::from_domain("domain-a.com").unwrap();
    let query_wire_a = build_dns_query_wire_with_id(0x1234, &name_a, QType::A);
    let resp_a = build_dns_ip_response(&QueryContext::parse(Bytes::copy_from_slice(&query_wire_a), IngressProfile::Internal).unwrap(), &[ip], 120).unwrap();
    let query_a = QueryContext::parse(Bytes::copy_from_slice(&query_wire_a), IngressProfile::Internal).unwrap();

    resolver.process_fresh_response(&query_a, "domain-a.com", &resp_a, None).await;

    // Reverse lookup in Fake-IP mode for non-fake IP should hit reverse cache
    assert_eq!(resolver.reverse_lookup(ip), Some("domain-a.com".to_string()));

    // 2. Now process another real DNS response for domain-b.com -> 1.2.3.4 (same IP, different domain)
    let name_b = DnsName::from_domain("domain-b.com").unwrap();
    let query_wire_b = build_dns_query_wire_with_id(0x5678, &name_b, QType::A);
    let resp_b = build_dns_ip_response(&QueryContext::parse(Bytes::copy_from_slice(&query_wire_b), IngressProfile::Internal).unwrap(), &[ip], 120).unwrap();
    let query_b = QueryContext::parse(Bytes::copy_from_slice(&query_wire_b), IngressProfile::Internal).unwrap();

    resolver.process_fresh_response(&query_b, "domain-b.com", &resp_b, None).await;

    // Since domain-b.com and domain-a.com share 1.2.3.4, it should be marked as ambiguous -> None
    assert_eq!(resolver.reverse_lookup(ip), None);

    let other_ip: std::net::IpAddr = "5.6.7.8".parse().unwrap();
    let name_c = DnsName::from_domain("domain-c.com").unwrap();
    let query_wire_c = build_dns_query_wire_with_id(0x9abc, &name_c, QType::A);
    let resp_c = build_dns_ip_response(&QueryContext::parse(Bytes::copy_from_slice(&query_wire_c), IngressProfile::Internal).unwrap(), &[other_ip], 120).unwrap();
    let query_c = QueryContext::parse(Bytes::copy_from_slice(&query_wire_c), IngressProfile::Internal).unwrap();
    let template_c = Arc::new(crate::app::dns::response::ResponseTemplate::validate(&query_c, &resp_c).unwrap());
    resolver.process_fresh_response(&query_c, "domain-c.com", &resp_c, Some(template_c)).await;
    assert_eq!(resolver.reverse_lookup(other_ip).as_deref(), Some("domain-c.com"));
    assert_eq!(resolver.clear_cache_by_upstream("DOMAIN-C.COM", "default"), 1);
    assert_eq!(resolver.reverse_lookup(other_ip), None);
}

#[tokio::test]
async fn test_qtype_filter_exchange() {
    use crate::app::dns::query::{build_dns_query_wire_with_id, DnsName, QType};

    let mut filter_set = HashSet::new();
    filter_set.insert(QType::HTTPS);
    filter_set.insert(QType::TXT);

    let resolver = EnhancedResolver {
        inner: Arc::new(EnhancedResolverInner {
            ipv6: Arc::new(AtomicBool::new(false)),
            bootstrap: None,
            hosts: None,
            pool: UpstreamPool::new(
                std::collections::HashMap::new(),
                Arc::new(ArcSwap::from_pointee(std::collections::HashMap::new())),
                None,
                None,
                None,
            ),
            main_upstreams: vec![],
            fallback_upstreams: None,
            fallback_filter: None,
            lru_cache: None,
            policy: None,
            proxy_upstreams: None,
            proxy_server_domains: None,
            fake_dns: None,
            fake_ip_ttl: 1,
            reverse_lookup_cache: None,
            black_domain_filter: None,
            singleflight: Singleflight::new(),
            optimistic_cache_ttl: 0,
            stale_cache_retention: Duration::from_secs(3600),
            fixed_domain_ttl: None,
            resolution_hook: ArcSwapOption::new(None),
            qtype_filter: filter_set,
            referenced_outbounds: HashSet::new(),
        }),
    };

    let name = DnsName::from_domain("example.com").unwrap();

    // 1. Query HTTPS (Type 65) -> filtered -> returns NODATA
    let https_query = build_dns_query_wire_with_id(0x1001, &name, QType::HTTPS);
    let resp = resolver.exchange(&QueryContext::parse(Bytes::copy_from_slice(&https_query), IngressProfile::Internal).unwrap(), None).await.expect("exchange should succeed");
    // Verify response header: QR=1, RCODE=0 (NoError), ANCOUNT=0
    assert!(resp.len() >= 12);
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let rcode = flags & 0x000F;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    assert_eq!(rcode, 0, "filtered qtype should return RCODE NoError (NODATA)");
    assert_eq!(ancount, 0, "filtered qtype should have 0 answers");

    // 2. Query TXT (Type 16) -> filtered -> returns NODATA
    let txt_query = build_dns_query_wire_with_id(0x1002, &name, QType::TXT);
    let resp = resolver.exchange(&QueryContext::parse(Bytes::copy_from_slice(&txt_query), IngressProfile::Internal).unwrap(), None).await.expect("exchange should succeed");
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let rcode = flags & 0x000F;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    assert_eq!(rcode, 0);
    assert_eq!(ancount, 0);
}

#[tokio::test]
async fn real_resolution_bypasses_fake_ip_and_preserves_policy_and_cache() {
    use std::{collections::HashMap, net::{IpAddr, Ipv4Addr}, sync::{Arc, atomic::{AtomicUsize, Ordering}}, time::Duration};

    use arc_swap::ArcSwap;
    use bytes::Bytes;
    use tokio::{net::UdpSocket, time::timeout};
    use url::Host;

    use super::{DnsCache, NameServerPolicyContainer, ReverseLookupCache};
    use crate::app::dns::{
        config::{DNSNetMode, NameServer},
        fakeip::{FakeDns, Opts},
        query::{DnsName, IngressProfile, QType, QueryContext},
        response::build_dns_ip_response,
        upstream_pool::{UpstreamEntry, UpstreamPool},
        wire::extract_ips_from_dns_response,
    };

    for use_policy in [false, true] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let received = requests.clone();
        let server = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            loop {
                let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let query = QueryContext::parse(Bytes::copy_from_slice(&buffer[..length]), IngressProfile::Internal).unwrap();
                let ip: IpAddr = if query.qtype() == Some(QType::AAAA) {
                    "2001:db8::2".parse().unwrap()
                } else { "203.0.113.2".parse().unwrap() };
                received.fetch_add(1, Ordering::SeqCst);
                let response = build_dns_ip_response(&query, &[ip], 120).unwrap();
                socket.send_to(&response, peer).await.unwrap();
            }
        });
        let ns = NameServer { net: DNSNetMode::Udp, host: Host::Ipv4(Ipv4Addr::LOCALHOST),
            port: address.port(), path: None, interface: None, proxy: None };
        let key = ns.to_string();
        let mut resolver = EnhancedResolver::new_default().await;
        let inner = Arc::get_mut(&mut resolver.inner).unwrap();
        inner.ipv6.store(true, Ordering::Relaxed);
        inner.fake_dns = Some(Arc::new(FakeDns::new(Opts::new(
            "198.18.0.1/16".parse().unwrap(), "fc00::/18".parse().unwrap(),
        )).unwrap()));
        inner.lru_cache = Some(DnsCache::new(16));
        inner.reverse_lookup_cache = Some(ReverseLookupCache::new(16, Duration::from_secs(3600)));
        inner.pool = UpstreamPool::new(
            HashMap::from([(key.clone(), UpstreamEntry::from_nameserver(&ns, None).unwrap())]),
            Arc::new(ArcSwap::from_pointee(HashMap::new())), None, None, None,
        );
        if use_policy {
            let mut policy = NameServerPolicyContainer::new();
            policy.insert("e2e.invalid", vec![key]);
            inner.policy = Some(policy);
        } else { inner.main_upstreams = vec![key]; }

        let host = "e2e.invalid";
        let query = QueryContext::new(DnsName::from_domain(host).unwrap(), QType::A);
        let external = resolver.exchange(&query, None).await.unwrap();
        let fake = extract_ips_from_dns_response(&external)[0];
        assert!(resolver.is_fake_ip(fake));
        assert_eq!(resolver.reverse_lookup(fake).as_deref(), Some(host));
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        assert_eq!(timeout(Duration::from_secs(2), resolver.resolve_v4(host, false)).await.unwrap().unwrap(),
            Some("203.0.113.2".parse().unwrap()));
        assert_eq!(timeout(Duration::from_secs(2), resolver.resolve_v6(host, false)).await.unwrap().unwrap(),
            Some("2001:db8::2".parse().unwrap()));
        // Cached real answers remain available to internal callers while DNS
        // clients continue receiving fake addresses for the very same domain.
        assert_eq!(resolver.resolve(host, false).await.unwrap(), Some("2001:db8::2".parse().unwrap()));
        assert_eq!(resolver.resolve_v4(host, false).await.unwrap(), Some("203.0.113.2".parse().unwrap()));
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        assert_eq!(resolver.cached_for("203.0.113.2".parse().unwrap()).as_deref(), Some(host));
        let external = resolver.exchange(&query, None).await.unwrap();
        assert_eq!(extract_ips_from_dns_response(&external), vec![fake]);
        let fake_v6 = resolver.resolve_v6(host, true).await.unwrap().unwrap();
        assert!(resolver.is_fake_ip(IpAddr::V6(fake_v6)));
        assert_eq!(resolver.resolve(host, true).await.unwrap(), Some(IpAddr::V6(fake_v6)));
        resolver.set_ipv6(false);
        assert_eq!(resolver.resolve(host, true).await.unwrap(), Some(fake));
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        server.abort();
    }
}

#[tokio::test]
async fn hosts_family_mismatch_returns_none_without_upstream_or_fake_ip() {
    use std::{net::IpAddr, sync::atomic::Ordering};
    use super::{DnsCache, ResponseTemplate};
    use crate::{app::dns::{
        fakeip::{FakeDns, Opts},
        query::{DnsName, QType},
        response::build_dns_ip_response,
        wire::extract_ips_from_dns_response,
    }, common::trie::StringTrie};

    let mut resolver = EnhancedResolver::new_default().await;
    let inner = Arc::get_mut(&mut resolver.inner).unwrap();
    inner.ipv6.store(true, Ordering::Relaxed);
    let mut hosts = StringTrie::new();
    hosts.insert("v4.invalid", Arc::new("203.0.113.4".parse::<IpAddr>().unwrap()));
    hosts.insert("v6.invalid", Arc::new("2001:db8::4".parse::<IpAddr>().unwrap()));
    inner.hosts = Some(hosts);
    inner.fake_dns = Some(Arc::new(FakeDns::new(Opts::new(
        "198.18.0.1/16".parse().unwrap(), "fc00::/18".parse().unwrap(),
    )).unwrap()));
    inner.lru_cache = Some(DnsCache::new(16));
    // Even a cached address for the other family must not override hosts.
    for (host, qtype, ip) in [("v4.invalid", QType::AAAA, "2001:db8::9"),
        ("v6.invalid", QType::A, "203.0.113.9")] {
        let query = QueryContext::new(DnsName::from_domain(host).unwrap(), qtype);
        let response = build_dns_ip_response(&query, &[ip.parse().unwrap()], 120).unwrap();
        let template = Arc::new(ResponseTemplate::validate(&query, &response).unwrap());
        resolver.process_fresh_response(&query, host, &response, Some(template)).await;
    }
    for enhanced in [false, true] {
        assert_eq!(resolver.resolve_v4("v4.invalid", enhanced).await.unwrap(), Some("203.0.113.4".parse().unwrap()));
        assert_eq!(resolver.resolve_v6("v4.invalid", enhanced).await.unwrap(), None);
        assert_eq!(resolver.resolve_v4("v6.invalid", enhanced).await.unwrap(), None);
        assert_eq!(resolver.resolve_v6("v6.invalid", enhanced).await.unwrap(), Some("2001:db8::4".parse().unwrap()));
    }
    for (host, qtype) in [("v4.invalid", QType::AAAA), ("v6.invalid", QType::A)] {
        let query = QueryContext::new(DnsName::from_domain(host).unwrap(), qtype);
        let response = resolver.exchange(&query, None).await.unwrap();
        assert!(extract_ips_from_dns_response(&response).is_empty());
        assert_eq!(response[3] & 15, 0); // NODATA, not NXDOMAIN.
    }
}

#[tokio::test]
async fn address_resolution_uses_shared_filters_and_ipv6_switch() {
    use super::BlackDomainFilter;
    use crate::app::dns::query::QType;

    let mut resolver = EnhancedResolver::new_default().await;
    let inner = Arc::get_mut(&mut resolver.inner).unwrap();
    inner.black_domain_filter = Some(BlackDomainFilter::new(["blocked.invalid"]));
    inner.qtype_filter.insert(QType::A);
    assert_eq!(resolver.resolve("blocked.invalid", false).await.unwrap(), None);
    assert_eq!(resolver.resolve_v4("blocked.invalid", false).await.unwrap(), None);
    assert_eq!(resolver.resolve_v6("blocked.invalid", false).await.unwrap(), None);
    assert_eq!(resolver.resolve_v4("filtered.invalid", false).await.unwrap(), None);
    assert_eq!(resolver.resolve_v6("disabled.invalid", false).await.unwrap(), None);
    // Literals never enter DNS filtering or require a DNS transport.
    assert_eq!(resolver.resolve_v4("127.0.0.1", false).await.unwrap(), Some("127.0.0.1".parse().unwrap()));
    assert_eq!(resolver.resolve_v6("::1", false).await.unwrap(), Some("::1".parse().unwrap()));
}
