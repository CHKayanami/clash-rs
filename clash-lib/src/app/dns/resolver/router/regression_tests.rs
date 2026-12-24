use arc_swap::ArcSwap;
use crate::proxy::OutboundNode;
use bytes::Bytes;
use crate::app::dns::query::IngressProfile;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::exchange::RefreshInterest;
use super::{RouterResolver, nameserver_with_proxy};
use super::config::{
    RejectCode, RequestAction, RequestRule, ResponseAction, ResponseRule,
    RouterConfig, UpstreamConfig, UpstreamType,
};
use crate::app::dns::ClashResolver;
use crate::app::dns::config::{DNSNetMode, NameServer};
use crate::app::dns::query::{DnsName, QType, QueryContext, build_dns_query_wire};
use crate::app::dns::response::{
    ResponseTemplate, build_dns_ip_response, build_dns_nxdomain,
};
use crate::app::dns::wire::{extract_ips_from_dns_response, skip_dns_name};
use crate::config::def::{Dns2Config, Dns2UpstreamDef, StringOrList};
use crate::proxy::socks::outbound::{Handler, HandlerOptions};
use crate::app::dns::upstream_pool::UpstreamEntry;
use crate::proxy::utils::OutboundNodeRegistry;

struct TestServer {
    ns: NameServer,
    requests: mpsc::UnboundedReceiver<()>,
    task: JoinHandle<()>,
}

#[tokio::test]
async fn configured_proxy_is_used_and_server_proxy_takes_precedence() {
    for (server, expected) in [
        ("udp://127.0.0.1:53", "bf-de-at"),
        ("udp://127.0.0.1:53#proxy=server-proxy", "server-proxy"),
    ] {
        let mut def = Dns2Config::default();
        def.upstreams.push(Dns2UpstreamDef {
            tag: "proxy-dns".into(), r#type: "remote".into(),
            servers: Some(StringOrList::Single(server.to_string())),
            proxy: Some("bf-de-at".into()), ..Default::default()
        });
        let mut cfg = RouterConfig::from_def(&def, true).unwrap();
        cfg.request_fallback = RequestAction::Route("proxy-dns".into());
        let resolver = resolver(cfg).await;
        let wire = query(QType::A);
        let query = QueryContext::parse(
            Bytes::copy_from_slice(&wire), IngressProfile::Internal,
        ).unwrap();
        // An absent named outbound must fail, rather than silently dial directly.
        let error = resolver.exchange(&query, None).await.unwrap_err();
        assert!(error.to_string().contains(&format!(
            "unknown DNS outbound '{expected}'",
        )), "{error:#}");
    }
}

#[test]
fn configured_proxy_is_reported_in_upstream_name() {
    let mut def = Dns2Config::default();
    def.upstreams.push(Dns2UpstreamDef {
        tag: "proxy-dns".into(), r#type: "remote".into(),
        servers: Some(StringOrList::Single("udp://127.0.0.1:53".into())),
        proxy: Some("bf-de-at".into()), ..Default::default()
    });
    let cfg = RouterConfig::from_def(&def, true).unwrap();
    let upstream = &cfg.upstreams[0];
    let ns = nameserver_with_proxy(&upstream.servers[0], upstream.proxy.as_deref());
    let entry = UpstreamEntry::from_nameserver(&ns, None).unwrap();
    assert_eq!(entry.outbound.as_deref(), Some("bf-de-at"));
    assert_eq!(entry.name, ns.to_string());
    assert!(entry.name.contains("#proxy=Some(\"bf-de-at\")"));
}

#[tokio::test]
async fn configured_client_subnet_reaches_upstream_without_crossing_scopes() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = format!("udp://{}", socket.local_addr().unwrap());
    let (tx, mut requests) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let mut buf = [0; 4096];
        for _ in 0..4 {
            let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
            let request = &buf[..len];
            let mut end = 12;
            assert!(skip_dns_name(request, &mut end));
            end += 4;
            let opt = &request[end..];
            tx.send(opt.to_vec()).unwrap();
            let ip: IpAddr = if request[end - 4..end - 2] == 28u16.to_be_bytes() {
                "2001:db8::1".parse().unwrap()
            } else {
                "192.0.2.1".parse().unwrap()
            };
            let mut response = build_dns_ip_response(&QueryContext::parse(Bytes::copy_from_slice(request), IngressProfile::Internal).unwrap(), &[ip], 60).unwrap();
            // Echo ECS so the resolver must validate and strip the injected OPT.
            response[10..12].copy_from_slice(&u16::from(!opt.is_empty()).to_be_bytes());
            response.extend_from_slice(opt);
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    let mut def = Dns2Config::default();
    def.ipv6 = true;
    for (tag, subnet) in [("v4", Some("192.0.2.129/25")),
        ("v6", Some("2001:db8:abcd:ffff::/57")), ("plain", None)] {
        def.upstreams.push(Dns2UpstreamDef {
            tag: tag.into(), r#type: "remote".into(),
            servers: Some(StringOrList::Single(server.clone())),
            client_subnet: subnet.map(str::to_string), ..Default::default()
        });
    }
    let mut cfg = RouterConfig::from_def(&def, true).unwrap();
    cfg.request_fallback = RequestAction::Route("v4".into());
    for tag in ["v6", "plain"] {
        cfg.request_rules.push(RequestRule {
            domain: vec![format!("{tag}.test")], rule_set: vec![],
            query_type: HashSet::new(), source_ip_cidr: vec![],
            action: RequestAction::Route(tag.into()), invert: false,
        });
    }
    let resolver = resolver(cfg).await;
    for (domain, qtype, expected) in [
        ("v4.test", QType::A, vec![0, 1, 25, 0, 192, 0, 2, 128]),
        ("v6.test", QType::A, vec![0, 2, 57, 0, 0x20, 1, 0x0d, 0xb8, 0xab, 0xcd, 0xff, 0x80]),
        ("v6.test", QType::AAAA, vec![0, 2, 57, 0, 0x20, 1, 0x0d, 0xb8, 0xab, 0xcd, 0xff, 0x80]),
        ("plain.test", QType::A, vec![]),
    ] {
        let query = build_dns_query_wire(&DnsName::from_domain(domain).unwrap(), qtype);
        let response = resolver.exchange(&QueryContext::parse(Bytes::copy_from_slice(&query), IngressProfile::Internal).unwrap(), None).await.unwrap();
        assert_eq!(&response[10..12], &[0, 0]);
        let opt = tokio::time::timeout(Duration::from_secs(2), requests.recv())
            .await.unwrap().unwrap();
        if expected.is_empty() {
            assert!(opt.is_empty());
        } else {
            assert_eq!(&opt[11..13], &8u16.to_be_bytes());
            assert_eq!(&opt[15..], expected.as_slice());
        }
    }
    task.await.unwrap();
}

impl TestServer {
    async fn new(ips: Vec<IpAddr>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let (tx, requests) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut buf = [0; 4096];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                let query = QueryContext::parse(Bytes::copy_from_slice(&buf[..len]), IngressProfile::Internal).unwrap();
                let matching: Vec<_> = ips.iter().copied().filter(|ip| {
                    match query.qtype() {
                        Some(QType::A) => ip.is_ipv4(),
                        Some(QType::AAAA) => ip.is_ipv6(),
                        _ => false,
                    }
                }).collect();
                let response = if matching.is_empty() {
                    build_dns_nxdomain(&buf[..len])
                } else {
                    build_dns_ip_response(&QueryContext::parse(Bytes::copy_from_slice(&buf[..len]), IngressProfile::Internal).unwrap(), &matching, 60).unwrap()
                };
                socket.send_to(&response, peer).await.unwrap();
                let _ = tx.send(());
            }
        });
        Self {
            ns: NameServer {
                net: DNSNetMode::Udp,
                host: url::Host::Ipv4("127.0.0.1".parse().unwrap()),
                port: addr.port(),
                path: None,
                interface: None,
                proxy: None,
            },
            requests,
            task,
        }
    }

    async fn received(&mut self) {
        tokio::time::timeout(Duration::from_secs(2), self.requests.recv())
            .await.unwrap().unwrap();
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn upstream(tag: &str, ns: Option<NameServer>) -> UpstreamConfig {
    UpstreamConfig {
        tag: tag.to_string(),
        upstream_type: if ns.is_some() { UpstreamType::Remote } else { UpstreamType::FakeIp },
        servers: ns.into_iter().collect(),
        proxy: None,
        client_subnet: None,
        inet4_range: "198.18.0.0/16".parse().unwrap(),
        inet6_range: "fc00::/64".parse().unwrap(),
        ttl: None,
    }
}

fn response_rule(from: &str, action: ResponseAction) -> ResponseRule {
    ResponseRule {
        from_upstream: Some(from.to_string()),
        domain: vec![],
        rule_set: vec![],
        query_type: HashSet::new(),
        rcode: HashSet::new(),
        ip_cidr: vec![],
        action,
        invert: false,
    }
}

async fn resolver(cfg: RouterConfig) -> RouterResolver {
    RouterResolver::new(cfg, None, None, Arc::new(ArcSwap::from_pointee(HashMap::new()))).await.unwrap()
}

#[tokio::test]
async fn disabled_ipv6_skips_aaaa_but_accepts_literals() {
    let mut cfg = RouterConfig::default();
    cfg.ipv6 = false;
    cfg.upstreams.push(upstream("fake", None));
    cfg.request_fallback = RequestAction::Route("fake".into());
    let resolver = resolver(cfg).await;
    let ip = "::1".parse().unwrap();
    for enhanced in [false, true] {
        let result = resolver.resolve_v6("example.test", enhanced).await.unwrap();
        assert_eq!(result, None);
        assert_eq!(resolver.resolve_v6("::1", enhanced).await.unwrap(), Some(ip));
        assert_eq!(
            resolver.resolve("::1", enhanced).await.unwrap(),
            Some(IpAddr::V6(ip)),
        );
        assert_eq!(resolver.resolve_v4("::1", enhanced).await.unwrap(), None);
    }
}

#[tokio::test]
async fn response_rcode_requeries_after_empty_nxdomain() {
    let mut primary = TestServer::new(vec![]).await;
    let ip = "192.0.2.9".parse().unwrap();
    let mut backup = TestServer::new(vec![ip]).await;
    let mut cfg = RouterConfig::default();
    cfg.upstreams.push(upstream("primary", Some(primary.ns.clone())));
    cfg.upstreams.push(upstream("backup", Some(backup.ns.clone())));
    cfg.request_fallback = RequestAction::Route("primary".into());
    let mut rule = response_rule("primary", ResponseAction::Requery("backup".into()));
    rule.rcode.insert(3);
    cfg.response_rules.push(rule);

    let resolver = resolver(cfg).await;
    let query = QueryContext::parse(Bytes::from(query(QType::A)), IngressProfile::Internal)
        .unwrap();
    let wire = resolver.exchange(&query, None).await.unwrap();
    assert_eq!(extract_ips_from_dns_response(&wire), vec![ip]);
    primary.received().await;
    backup.received().await;
}

fn query(qtype: QType) -> Vec<u8> {
    build_dns_query_wire(&DnsName::from_domain("example.test").unwrap(), qtype)
}

#[tokio::test]
async fn real_resolution_bypasses_fakeip_for_both_families() {
    let server = TestServer::new(vec![
        "192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap(),
    ]).await;
    for bootstrap_only in [false, true] {
        let mut cfg = RouterConfig::default();
        cfg.upstreams.push(upstream("fake", None));
        if bootstrap_only {
            cfg.default_nameserver.push(server.ns.clone());
        } else {
            cfg.upstreams.push(upstream("real", Some(server.ns.clone())));
        }
        cfg.request_fallback = RequestAction::Route("fake".into());
        let resolver = resolver(cfg).await;
        assert_eq!(resolver.resolve_v4("example.test", false).await.unwrap(), Some("192.0.2.1".parse().unwrap()));
        assert_eq!(resolver.resolve_v6("example.test", false).await.unwrap(), Some("2001:db8::1".parse().unwrap()));
        assert_eq!(resolver.resolve("example.test", false).await.unwrap(), Some("192.0.2.1".parse().unwrap()));
        let fake_ip = resolver.resolve("example.test", true).await.unwrap().unwrap();
        assert!(resolver.is_fake_ip(fake_ip));
        let wire = resolver.exchange(&QueryContext::parse(Bytes::copy_from_slice(&query(QType::A)), IngressProfile::Internal).unwrap(), None).await.unwrap();
        assert!(resolver.is_fake_ip(extract_ips_from_dns_response(&wire)[0]));
    }
}

#[tokio::test]
async fn independent_proxy_nameserver_resolves_node_domain() {
    let mut server = TestServer::new(vec!["192.0.2.2".parse().unwrap()]).await;
    let mut cfg = RouterConfig::default();
    cfg.proxy_server_nameserver.push(server.ns.clone());
    // No remote upstream contains this nameserver; fallback rejects everything.
    let outbounds: OutboundNodeRegistry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let mut handlers: HashMap<String, OutboundNode> = HashMap::new();
    handlers.insert("node".into(), OutboundNode::protocol(Arc::new(Handler::new(HandlerOptions {
        name: "node".into(), server: "example.test".into(), port: 1080,
        ..Default::default()
    }, None))));
    outbounds.store(Arc::new(handlers));
    let resolver = RouterResolver::new(cfg, None, None, outbounds).await.unwrap();
    assert_eq!(resolver.resolve("example.test", false).await.unwrap(), Some("192.0.2.2".parse().unwrap()));
    server.received().await;
}

#[tokio::test]
async fn proxy_nameserver_failure_falls_back_to_request_routing_and_skips_when_no_node_domains() {
    let mut fallback_server = TestServer::new(vec!["192.0.2.9".parse().unwrap()]).await;
    let mut cfg = RouterConfig::default();
    cfg.proxy_server_nameserver.push(NameServer {
        net: DNSNetMode::Udp,
        host: url::Host::Ipv4("127.0.0.1".parse().unwrap()),
        port: 53,
        path: None,
        interface: None,
        proxy: Some("missing-proxy".into()),
    });
    cfg.upstreams.push(upstream("fallback", Some(fallback_server.ns.clone())));
    cfg.request_fallback = RequestAction::Route("fallback".into());

    let empty_outbounds: OutboundNodeRegistry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let without_domains = RouterResolver::new(cfg.clone(), None, None, empty_outbounds).await.unwrap();
    assert!(without_domains.proxy_server_dns.is_none());

    let outbounds: OutboundNodeRegistry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let mut handlers: HashMap<String, OutboundNode> = HashMap::new();
    handlers.insert("node".into(), OutboundNode::protocol(Arc::new(Handler::new(HandlerOptions {
        name: "node".into(), server: "example.test".into(), port: 1080,
        ..Default::default()
    }, None))));
    outbounds.store(Arc::new(handlers));
    let resolver = RouterResolver::new(cfg, None, None, outbounds).await.unwrap();
    assert!(resolver.proxy_server_dns.is_some());
    assert_eq!(resolver.resolve("example.test", false).await.unwrap(), Some("192.0.2.9".parse().unwrap()));
    fallback_server.received().await;
}

#[tokio::test]
async fn source_ip_selects_request_rule() {
    let mut cfg = RouterConfig::default();
    cfg.request_rules.push(RequestRule {
        domain: vec![], rule_set: vec![], query_type: HashSet::new(),
        source_ip_cidr: vec!["192.0.2.0/24".parse().unwrap()],
        action: RequestAction::Reject(RejectCode::Refused), invert: false,
    });
    cfg.request_fallback = RequestAction::Reject(RejectCode::Nxdomain);
    let resolver = resolver(cfg).await;
    let query = query(QType::A);
    for (source, code) in [(Some("192.0.2.1".parse().unwrap()), 5), (Some("198.51.100.1".parse().unwrap()), 3), (None, 3)] {
        let wire = resolver.exchange(&QueryContext::parse(Bytes::copy_from_slice(&query), IngressProfile::Internal).unwrap(), source).await.unwrap();
        assert_eq!(wire[3] & 0xf, code);
    }
}

#[tokio::test]
async fn responses_without_ips_obey_response_rules_and_fallback() {
    let server = TestServer::new(vec![]).await;
    let replacement = TestServer::new(vec!["192.0.2.3".parse().unwrap()]).await;
    for qtype in [QType::A, QType::TXT, QType::MX] {
        for use_rule in [false, true] {
            let mut cfg = RouterConfig::default();
            cfg.upstreams.push(upstream("empty", Some(server.ns.clone())));
            cfg.request_fallback = RequestAction::Route("empty".into());
            if use_rule {
                let mut rule = response_rule("empty", ResponseAction::Reject);
                rule.query_type.insert(qtype);
                rule.domain.push("example.test".into());
                cfg.response_rules.push(rule);
            } else {
                cfg.response_fallback = ResponseAction::Reject;
            }
            let resolver = resolver(cfg).await;
            let wire = resolver.exchange(&QueryContext::parse(Bytes::copy_from_slice(&query(qtype)), IngressProfile::Internal).unwrap(), None).await.unwrap();
            assert_eq!(wire[3] & 0xf, 0); // Reject produces NODATA, not upstream NXDOMAIN.
        }
    }
    let mut cfg = RouterConfig::default();
    cfg.upstreams = vec![upstream("empty", Some(server.ns.clone())), upstream("real", Some(replacement.ns.clone()))];
    cfg.request_fallback = RequestAction::Route("empty".into());
    cfg.response_rules.push(response_rule("empty", ResponseAction::Requery("real".into())));
    let resolver = resolver(cfg).await;
    assert_eq!(extract_ips_from_dns_response(&resolver.exchange(&QueryContext::parse(Bytes::copy_from_slice(&query(QType::A)), IngressProfile::Internal).unwrap(), None).await.unwrap()), vec!["192.0.2.3".parse::<IpAddr>().unwrap()]);
}

#[tokio::test]
async fn requery_schedules_stale_target_refresh() {
    let initial = TestServer::new(vec!["198.51.100.1".parse().unwrap()]).await;
    let mut replacement = TestServer::new(vec!["192.0.2.4".parse().unwrap()]).await;
    let mut cfg = RouterConfig::default();
    cfg.upstreams = vec![upstream("initial", Some(initial.ns.clone())), upstream("replacement", Some(replacement.ns.clone()))];
    cfg.request_fallback = RequestAction::Route("initial".into());
    cfg.response_rules.push(response_rule("initial", ResponseAction::Requery("replacement".into())));
    let resolver = resolver(cfg).await;
    let wire = query(QType::A);
    let context = QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap();
    let old = build_dns_ip_response(&QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap(), &["192.0.2.5".parse().unwrap()], 1).unwrap();
    resolver.cache.insert_scoped(&Arc::from("replacement"), &context,
        Arc::new(ResponseTemplate::validate(&context, &old).unwrap()), 1, Duration::from_secs(60));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let response = resolver.exchange(&QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap(), None).await.unwrap();
    assert_eq!(extract_ips_from_dns_response(&response), vec!["192.0.2.5".parse::<IpAddr>().unwrap()]);
    replacement.received().await;
    // Wait for response processing, then confirm subsequent requery uses refreshed data.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let response = resolver.exchange(&QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap(), None).await.unwrap();
            if extract_ips_from_dns_response(&response) == vec!["192.0.2.4".parse::<IpAddr>().unwrap()] { break; }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    assert_eq!(resolver.cached_for("192.0.2.4".parse().unwrap()).as_deref(), Some("example.test"));
}

#[tokio::test]
async fn real_requery_to_fakeip_keeps_current_real_result_and_notification() {
    let server = TestServer::new(vec!["192.0.2.6".parse().unwrap()]).await;
    let mut cfg = RouterConfig::default();
    cfg.upstreams = vec![upstream("real", Some(server.ns.clone())), upstream("fake", None)];
    cfg.request_fallback = RequestAction::Route("real".into());
    cfg.response_rules.push(response_rule("real", ResponseAction::Requery("fake".into())));
    let resolver = resolver(cfg).await;
    assert_eq!(resolver.resolve("example.test", false).await.unwrap(), Some("192.0.2.6".parse().unwrap()));
    assert_eq!(resolver.cached_for("192.0.2.6".parse().unwrap()).as_deref(), Some("example.test"));
}

#[tokio::test]
async fn real_resolution_preserves_reject_and_errors_without_real_upstream() {
    let mut cfg = RouterConfig::default();
    cfg.upstreams.push(upstream("fake", None));
    cfg.request_fallback = RequestAction::Route("fake".into());
    let fake_only = resolver(cfg.clone()).await;
    assert!(fake_only.resolve("example.test", false).await.is_err());
    cfg.request_fallback = RequestAction::Reject(RejectCode::Nodata);
    let rejected = resolver(cfg).await;
    assert_eq!(rejected.resolve("example.test", false).await.unwrap(), None);
}

#[test]
fn configuration_rejects_multiple_fakeip_and_small_ranges() {
    use crate::config::def::{Dns2Config, Dns2UpstreamDef};
    let fake = Dns2UpstreamDef {
        tag: "first".into(), r#type: "fakeip".into(), ..Default::default()
    };
    let mut def = Dns2Config::default();
    def.upstreams = vec![fake.clone(), Dns2UpstreamDef {
        tag: "second".into(), ..fake.clone()
    }];
    let error = RouterConfig::from_def(&def, true).unwrap_err().to_string();
    assert!(error.contains("only one fakeip"));
    assert!(error.contains("first") && error.contains("second"));
    for (v4, v6, field) in [
        ("198.18.0.1/32", "fc00::/64", "inet4-range"),
        ("198.18.0.0/16", "fc00::1/128", "inet6-range"),
    ] {
        def.upstreams = vec![Dns2UpstreamDef {
            inet4_range: v4.into(), inet6_range: v6.into(), ..fake.clone()
        }];
        let error = RouterConfig::from_def(&def, true).unwrap_err().to_string();
        assert!(error.contains("first") && error.contains(field));
    }
    def.upstreams = vec![fake];
    def.stale_cache_retention = 0;
    assert_eq!(RouterConfig::from_def(&def, true).unwrap().stale_cache_retention, 0);
}

#[tokio::test]
async fn constructor_returns_error_for_invalid_fakeip_configuration() {
    let mut cfg = RouterConfig::default();
    cfg.upstreams = vec![upstream("first", None), upstream("second", None)];
    assert!(RouterResolver::new(cfg.clone(), None, None,
        Arc::new(ArcSwap::from_pointee(HashMap::new()))).await.is_err());
    cfg.upstreams.pop();
    cfg.upstreams[0].inet4_range = "198.18.0.1/32".parse().unwrap();
    assert!(RouterResolver::new(cfg, None, None,
        Arc::new(ArcSwap::from_pointee(HashMap::new()))).await.is_err());
}

#[tokio::test]
async fn stale_response_ttl_is_sixty_even_with_override() {
    use crate::app::dns::wire::extract_min_ttl_from_dns_response;
    let server = TestServer::new(vec!["192.0.2.10".parse().unwrap()]).await;
    for override_ttl in [None, Some(300)] {
        let mut cfg = RouterConfig::default();
        let mut real = upstream("real", Some(server.ns.clone()));
        real.ttl = override_ttl;
        cfg.upstreams.push(real);
        let resolver = resolver(cfg).await;
        let wire = query(QType::A);
        let context = QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap();
        let old = build_dns_ip_response(&QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap(), &["192.0.2.11".parse().unwrap()], 1).unwrap();
        resolver.cache.insert_scoped(&Arc::from("real"), &context,
            Arc::new(ResponseTemplate::validate(&context, &old).unwrap()), 1, Duration::from_secs(60));
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let result = resolver.transport_by_tag("real").exchange(&context, RefreshInterest::DIRECT).await.unwrap();
        assert!(!result.is_fresh && result.refresh_ticket.is_some());
        assert_eq!(extract_min_ttl_from_dns_response(&result.wire), Some(60));
    }
}

#[tokio::test]
async fn fresh_cache_hit_uses_remaining_ttl_even_with_override() {
    use crate::app::dns::wire::extract_min_ttl_from_dns_response;
    let server = TestServer::new(vec!["192.0.2.10".parse().unwrap()]).await;
    let mut cfg = RouterConfig::default();
    let mut real = upstream("real", Some(server.ns.clone()));
    real.ttl = Some(300);
    cfg.upstreams.push(real);
    let resolver = resolver(cfg).await;
    let wire = query(QType::A);
    let context = QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap();
    let old = build_dns_ip_response(&QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap(), &["192.0.2.11".parse().unwrap()], 60).unwrap();
    resolver.cache.insert_scoped(&Arc::from("real"), &context,
        Arc::new(ResponseTemplate::validate(&context, &old).unwrap()), 60, Duration::from_secs(60));
    let result = resolver.transport_by_tag("real").exchange(&context, RefreshInterest::DIRECT).await.unwrap();
    assert!(!result.is_fresh);
    assert!(extract_min_ttl_from_dns_response(&result.wire).unwrap() <= 60);
}

#[tokio::test]
async fn grouped_cache_report_keeps_counts_and_caps_every_scope() {
    let mut cfg = RouterConfig::default();
    cfg.upstreams.push(upstream("configured", Some(TestServer::new(vec![]).await.ns.clone())));
    let resolver = resolver(cfg).await;
    for scope in ["configured", "__extra"] {
        for index in 0..55 {
            let wire = build_dns_query_wire(
                &DnsName::from_domain(&format!("{index}.example.test")).unwrap(), QType::A,
            );
            let context = QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap();
            let response = build_dns_ip_response(&QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap(), &["192.0.2.1".parse().unwrap()], 60).unwrap();
            resolver.cache.insert_scoped(&Arc::from(scope), &context,
                Arc::new(ResponseTemplate::validate(&context, &response).unwrap()), 60, Duration::ZERO);
        }
    }
    let report = resolver.search_cache("*");
    assert_eq!(report.total, 110);
    assert_eq!(report.upstreams.len(), 2);
    for scope in report.upstreams {
        assert_eq!(scope.count, 55);
        assert_eq!(scope.items.len(), 50);
    }
    assert_eq!(resolver.search_cache("7.example.test").total, 2);
    assert_eq!(resolver.search_cache("missing.test").total, 0);
}

#[tokio::test]
async fn internal_queries_reuse_cached_addresses_for_both_families() {
    let mut server = TestServer::new(vec!["192.0.2.1".parse().unwrap(),
        "2001:db8::1".parse().unwrap()]).await;
    let mut cfg = RouterConfig::default();
    cfg.ipv6 = true;
    cfg.use_hosts = false;
    cfg.upstreams = vec![upstream("remote", Some(server.ns.clone()))];
    cfg.request_fallback = RequestAction::Route("remote".into());
    let resolver = resolver(cfg).await;
    for qtype in [QType::A, QType::AAAA] {
        let wire = query(qtype);
        let fresh = resolver.exchange_query(&QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap(), None, true).await.unwrap();
        server.received().await;
        let cached = resolver.exchange_query(&QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap(), None, true).await.unwrap();
        assert!(Arc::ptr_eq(&fresh.answer_ips, &cached.answer_ips));
        assert_eq!(cached.answer_ips.as_ref(), extract_ips_from_dns_response(&cached.wire));
        let lookup = QueryContext::for_lookup(DnsName::from_domain("example.test").unwrap(), qtype);
        let ips = resolver.exchange_query(&lookup, None, true).await.unwrap();
        assert!(ips.wire.is_empty());
        assert!(Arc::ptr_eq(&cached.answer_ips, &ips.answer_ips));
    }
    assert_eq!(resolver.resolve_v4("example.test", true).await.unwrap(),
        Some("192.0.2.1".parse().unwrap()));
    assert_eq!(resolver.resolve_v6("example.test", true).await.unwrap(),
        Some("2001:db8::1".parse().unwrap()));
    assert!(server.requests.try_recv().is_err());
}

#[tokio::test]
async fn disabled_hosts_skips_loading_and_fakeip_pool_reverse_lookup_does_not_leak() {
    use std::net::SocketAddr;
    use crate::app::dispatcher::reverse_lookup_destination;
    use crate::session::SocksAddr;

    let mut cfg = RouterConfig::default();
    cfg.use_hosts = false;
    cfg.hosts.insert("blocked.test".into(), vec!["192.0.2.99".parse().unwrap()]);
    cfg.upstreams.push(upstream("fake", None));
    cfg.request_fallback = RequestAction::Route("fake".into());
    let resolver = Arc::new(resolver(cfg).await);
    assert!(resolver.hosts.is_none());

    // An IP inside the fake-ip pool with no fake-ip mapping must not fall back
    // to reverse_lookup_cache, even when force-dns-mapping is enabled in dispatcher.
    let in_pool_ip: IpAddr = "198.18.0.55".parse().unwrap();
    resolver.reverse_lookup_cache.insert(in_pool_ip, "stale.test", 60);
    assert_eq!(resolver.reverse_lookup(in_pool_ip), None);
    assert_eq!(resolver.cached_for(in_pool_ip), None);

    let resolver_trait: Arc<dyn ClashResolver> = resolver;
    let dst = SocksAddr::Ip(SocketAddr::new(in_pool_ip, 443));
    assert_eq!(reverse_lookup_destination(&resolver_trait, &dst, true), Some(dst));
}

#[tokio::test]
async fn saturated_upstream_singleflight_does_not_block_other_upstreams_or_proxy_dns() {
    use crate::app::dns::singleflight::{FlightRole, MAX_ACTIVE_FLIGHTS};

    let slow_server = TestServer::new(vec!["192.0.2.1".parse().unwrap()]).await;
    let mut healthy_server = TestServer::new(vec!["192.0.2.2".parse().unwrap()]).await;
    let mut proxy_server = TestServer::new(vec!["192.0.2.3".parse().unwrap()]).await;

    let mut cfg = RouterConfig::default();
    cfg.use_hosts = false;
    cfg.proxy_server_nameserver.push(proxy_server.ns.clone());
    cfg.upstreams = vec![
        upstream("slow", Some(slow_server.ns.clone())),
        upstream("healthy", Some(healthy_server.ns.clone())),
    ];
    cfg.request_rules.push(RequestRule {
        domain: vec!["healthy.test".into()],
        rule_set: vec![],
        query_type: HashSet::new(),
        source_ip_cidr: vec![],
        action: RequestAction::Route("healthy".into()),
        invert: false,
    });
    cfg.request_fallback = RequestAction::Route("slow".into());

    let outbounds: OutboundNodeRegistry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let mut handlers: HashMap<String, OutboundNode> = HashMap::new();
    handlers.insert("node".into(), OutboundNode::protocol(Arc::new(Handler::new(HandlerOptions {
        name: "node".into(), server: "node.proxy.test".into(), port: 1080,
        ..Default::default()
    }, None))));
    outbounds.store(Arc::new(handlers));

    let resolver = RouterResolver::new(cfg, None, None, outbounds).await.unwrap();
    let slow_sf = resolver.transport_by_tag("slow").singleflight().unwrap();

    // Saturate the slow upstream's active singleflight quota.
    let mut leaders = Vec::with_capacity(MAX_ACTIVE_FLIGHTS);
    for i in 0..MAX_ACTIVE_FLIGHTS {
        let wire: Arc<[u8]> = Arc::from(format!("saturated-{i}.test").into_bytes());
        match slow_sf.acquire(wire) {
            FlightRole::Leader(leader) => leaders.push(leader),
            _ => panic!("expected leader while saturating slow upstream"),
        }
    }

    // New queries to the saturated slow upstream must be rejected.
    let slow_err = resolver.resolve("other.test", true).await.unwrap_err();
    assert!(slow_err.to_string().contains("capacity"), "{slow_err}");

    // Healthy upstream and proxy-server-nameserver must remain unaffected.
    assert_eq!(
        resolver.resolve("healthy.test", true).await.unwrap(),
        Some("192.0.2.2".parse().unwrap()),
    );
    healthy_server.received().await;

    assert_eq!(
        resolver.resolve("node.proxy.test", false).await.unwrap(),
        Some("192.0.2.3".parse().unwrap()),
    );
    proxy_server.received().await;

    drop(leaders);
}

#[tokio::test]
async fn stale_refresh_notifies_when_real_requery_to_fakeip_resolves_to_same_upstream() {
    check_real_notification(&[false], true).await;
}

#[tokio::test]
async fn mixed_refresh_enhanced_first_notifies_once() {
    check_real_notification(&[true, false, false], true).await;
}

#[tokio::test]
async fn mixed_refresh_real_first_notifies_once() {
    check_real_notification(&[false, true], true).await;
}

#[tokio::test]
async fn enhanced_only_refresh_skips_real_notification() {
    check_real_notification(&[true, true], true).await;
}

#[tokio::test]
async fn mixed_miss_notifies_once_even_when_leader_requeries() {
    check_real_notification(&[true, false], false).await;
}

async fn check_real_notification(modes: &[bool], stale: bool) {
    use tokio::time::{sleep, timeout};
    use tokio::task::yield_now;

    let old_ip: IpAddr = "192.0.2.10".parse().unwrap();
    let new_ip: IpAddr = "192.0.2.11".parse().unwrap();
    let mut real_server = TestServer::new(vec![new_ip]).await;

    let mut cfg = RouterConfig::default();
    cfg.use_hosts = false;
    cfg.upstreams = vec![
        upstream("real", Some(real_server.ns.clone())),
        upstream("fake", None),
    ];
    cfg.request_fallback = RequestAction::Route("real".into());
    cfg.response_rules.push(response_rule("real", ResponseAction::Requery("fake".into())));

    let resolver = resolver(cfg).await;
    let hooked = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let hooked_clone = Arc::clone(&hooked);
    resolver.register_resolution_hook(Arc::new(move |_domain, ips, _ttl| {
        hooked_clone.lock().extend_from_slice(ips);
    }));

    let sf = resolver.transport_by_tag("real").singleflight().unwrap();
    if stale {
        let context = QueryContext::new(
            DnsName::from_domain("example.test").unwrap(), QType::A,
        );
        let response = build_dns_ip_response(&context, &[old_ip], 1).unwrap();
        resolver.cache.insert_scoped(
            &Arc::from("real"),
            &context,
            Arc::new(ResponseTemplate::validate(&context, &response).unwrap()),
            1,
            Duration::from_secs(60),
        );
        sleep(Duration::from_millis(1100)).await;

        // Stale lookups complete without yielding on the current-thread runtime.
        for &enhanced in modes {
            let ip = resolver.resolve("example.test", enhanced).await.unwrap().unwrap();
            if enhanced {
                assert!(resolver.is_fake_ip(ip));
            } else {
                assert_eq!(ip, old_ip);
            }
        }
        assert_eq!(sf.counters().refreshes, 1);
    } else {
        let (first, second) = tokio::join!(
            biased;
            resolver.resolve("example.test", modes[0]),
            resolver.resolve("example.test", modes[1]),
        );
        assert!(resolver.is_fake_ip(first.unwrap().unwrap()));
        assert_eq!(second.unwrap(), Some(new_ip));
        assert_eq!(sf.counters().waiters, 1);
    }
    real_server.received().await;
    timeout(Duration::from_secs(2), async {
        while sf.active_len() != 0 {
            yield_now().await;
        }
    }).await.unwrap();

    if modes.contains(&false) {
        assert_eq!(resolver.cached_for(new_ip).as_deref(), Some("example.test"));
        assert_eq!(hooked.lock().as_slice(), &[new_ip]);
    } else {
        assert_eq!(resolver.cached_for(new_ip), None);
        assert!(hooked.lock().is_empty());
    }
    // An accepted cache hit may claim a previously skipped notification only once.
    for _ in 0..2 {
        assert_eq!(resolver.resolve("example.test", false).await.unwrap(), Some(new_ip));
    }
    assert_eq!(hooked.lock().as_slice(), &[new_ip]);
    assert!(real_server.requests.try_recv().is_err());
}

#[tokio::test]
async fn stale_refresh_notifies_for_requery_target_even_when_target_matches_reject_rule() {
    let initial_ip: IpAddr = "198.51.100.1".parse().unwrap();
    let old_ip: IpAddr = "192.0.2.20".parse().unwrap();
    let new_ip: IpAddr = "192.0.2.21".parse().unwrap();
    let initial_server = TestServer::new(vec![initial_ip]).await;
    let mut target_server = TestServer::new(vec![new_ip]).await;

    let mut cfg = RouterConfig::default();
    cfg.use_hosts = false;
    cfg.upstreams = vec![
        upstream("initial", Some(initial_server.ns.clone())),
        upstream("target", Some(target_server.ns.clone())),
    ];
    cfg.request_fallback = RequestAction::Route("initial".into());
    cfg.response_rules = vec![
        response_rule("initial", ResponseAction::Requery("target".into())),
        response_rule("target", ResponseAction::Reject),
    ];

    let resolver = resolver(cfg).await;
    let hooked = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let hooked_clone = Arc::clone(&hooked);
    resolver.register_resolution_hook(Arc::new(move |_domain, ips, _ttl| {
        hooked_clone.lock().extend_from_slice(ips);
    }));

    let wire = query(QType::A);
    let context = QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Internal).unwrap();
    let stale_resp = build_dns_ip_response(&context, &[old_ip], 1).unwrap();
    resolver.cache.insert_scoped(
        &Arc::from("target"),
        &context,
        Arc::new(ResponseTemplate::validate(&context, &stale_resp).unwrap()),
        1,
        Duration::from_secs(60),
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let resp = resolver.exchange(&context, None).await.unwrap();
    assert_eq!(extract_ips_from_dns_response(&resp), vec![old_ip]);
    target_server.received().await;

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if resolver.cached_for(new_ip).as_deref() == Some("example.test")
                && hooked.lock().contains(&new_ip)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hosts_snapshot_is_empty_when_all_domains_fail_trie_insert() {
    let mut cfg = RouterConfig::default();
    cfg.use_hosts = true;
    cfg.hosts.insert("a..b".into(), vec!["192.0.2.1".parse().unwrap()]);
    cfg.hosts.insert("..invalid.test".into(), vec!["192.0.2.2".parse().unwrap()]);
    let resolver = resolver(cfg).await;
    assert!(resolver.hosts.is_none());
}

#[tokio::test]
async fn udp_hidden_ip_rejects_complete_answer_without_notification() {
    check_udp_hidden_ip(false).await;
}

#[tokio::test]
async fn udp_hidden_ip_requeries_and_only_notifies_for_replacement() {
    check_udp_hidden_ip(true).await;
}

async fn check_udp_hidden_ip(requery: bool) {
    use parking_lot::Mutex;
    use tokio::task::yield_now;
    use tokio::time::{sleep, timeout};

    let ips: Vec<IpAddr> = (1..=80).map(|n| IpAddr::from([192, 0, 2, n])).collect();
    let replacement = IpAddr::from([198, 51, 100, 1]);
    let mut primary = TestServer::new(ips.clone()).await;
    let backup = TestServer::new(vec![replacement]).await;
    let mut cfg = RouterConfig::default();
    cfg.use_hosts = false;
    cfg.upstreams.push(upstream("primary", Some(primary.ns.clone())));
    cfg.request_fallback = RequestAction::Route("primary".into());
    let action = if requery {
        cfg.upstreams.push(upstream("backup", Some(backup.ns.clone())));
        ResponseAction::Requery("backup".into())
    } else {
        ResponseAction::Reject
    };
    let mut rule = response_rule("primary", action);
    // Only the last record matches, well beyond the 512-byte UDP limit.
    rule.ip_cidr.push("192.0.2.80/32".parse().unwrap());
    cfg.response_rules.push(rule);
    let resolver = resolver(cfg).await;
    let hooks = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&hooks);
    resolver.register_resolution_hook(Arc::new(move |_, ips, _| {
        recorded.lock().extend_from_slice(ips);
    }));

    let wire = Bytes::from(query(QType::A));
    let udp = QueryContext::parse(
        wire.clone(), IngressProfile::Udp { advertised_size: 512 },
    ).unwrap();
    let tcp = QueryContext::parse(wire, IngressProfile::Tcp).unwrap();
    let expected = if requery { vec![replacement] } else { Vec::new() };
    // Check the leader, a coalesced caller, then both cached wire profiles.
    let (first, second) = tokio::join!(
        resolver.exchange(&udp, None), resolver.exchange(&udp, None),
    );
    primary.received().await;
    for response in [
        first,
        second,
        resolver.exchange(&udp, None).await,
        resolver.exchange(&tcp, None).await,
    ] {
        let response = response.unwrap();
        assert_eq!(response[2] & 2, 0);
        assert_eq!(extract_ips_from_dns_response(&response), expected);
    }
    assert!(primary.requests.try_recv().is_err());

    // A stale template must retain the full policy view without notifying.
    let old = build_dns_ip_response(&tcp, &ips, 1).unwrap();
    resolver.cache.insert_scoped(
        &Arc::from("primary"), &tcp,
        Arc::new(ResponseTemplate::validate(&tcp, &old).unwrap()),
        1, Duration::from_secs(60),
    );
    sleep(Duration::from_millis(1100)).await;
    let stale = resolver.exchange(&udp, None).await.unwrap();
    assert_eq!(extract_ips_from_dns_response(&stale), expected);
    primary.received().await;
    let sf = resolver.transport_by_tag("primary").singleflight().unwrap();
    timeout(Duration::from_secs(2), async {
        while sf.active_len() != 0 {
            yield_now().await;
        }
    }).await.unwrap();
    assert!(ips.iter().all(|ip| resolver.cached_for(*ip).is_none()));
    assert_eq!(*hooks.lock(), expected);
}

#[tokio::test]
async fn udp_truncated_response_notifies_complete_ips_and_ttl_once() {
    let ips: Vec<IpAddr> = (1..=80)
        .map(|octet| IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, octet)))
        .collect();
    let mut server = TestServer::new(ips.clone()).await;
    let mut cfg = RouterConfig::default();
    cfg.use_hosts = false;
    cfg.upstreams.push(upstream("real", Some(server.ns.clone())));
    cfg.request_fallback = RequestAction::Route("real".into());
    let resolver = resolver(cfg).await;

    let hooks = Arc::new(parking_lot::Mutex::new(Vec::<(Vec<IpAddr>, Duration)>::new()));
    let hooks_clone = Arc::clone(&hooks);
    resolver.register_resolution_hook(Arc::new(move |_domain, notified, ttl| {
        hooks_clone.lock().push((notified.to_vec(), ttl));
    }));

    let wire = query(QType::A);
    let udp = QueryContext::parse(
        Bytes::copy_from_slice(&wire),
        IngressProfile::Udp { advertised_size: 512 },
    ).unwrap();
    let udp_resp = resolver.exchange(&udp, None).await.unwrap();
    server.received().await;
    assert_ne!(udp_resp[2] & 2, 0, "UDP response must be truncated");
    assert!(extract_ips_from_dns_response(&udp_resp).len() < ips.len());

    // Even before any TCP retry, all 80 IPs must be in reverse cache with full TTL.
    assert_eq!(resolver.cached_for(ips[0]).as_deref(), Some("example.test"));
    assert_eq!(resolver.cached_for(ips[79]).as_deref(), Some("example.test"));
    {
        let recorded = hooks.lock();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, ips);
        assert_eq!(recorded[0].1, Duration::from_secs(60));
    }

    // Subsequent TCP retry hits cache with all 80 IPs without re-triggering hook.
    let tcp = QueryContext::parse(Bytes::copy_from_slice(&wire), IngressProfile::Tcp).unwrap();
    let tcp_resp = resolver.exchange(&tcp, None).await.unwrap();
    assert_eq!(tcp_resp[2] & 2, 0);
    assert_eq!(extract_ips_from_dns_response(&tcp_resp), ips);
    assert_eq!(hooks.lock().len(), 1);
    assert!(server.requests.try_recv().is_err());
}

#[tokio::test]
async fn udp_stale_refresh_notifies_complete_ips_and_ttl_without_truncation() {
    let old_ip: IpAddr = "198.51.100.10".parse().unwrap();
    let new_ips: Vec<IpAddr> = (1..=80)
        .map(|octet| IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, octet)))
        .collect();
    let mut server = TestServer::new(new_ips.clone()).await;
    let mut cfg = RouterConfig::default();
    cfg.use_hosts = false;
    cfg.upstreams.push(upstream("real", Some(server.ns.clone())));
    cfg.request_fallback = RequestAction::Route("real".into());
    let resolver = resolver(cfg).await;

    let hooks = Arc::new(parking_lot::Mutex::new(Vec::<(Vec<IpAddr>, Duration)>::new()));
    let hooks_clone = Arc::clone(&hooks);
    resolver.register_resolution_hook(Arc::new(move |_domain, notified, ttl| {
        hooks_clone.lock().push((notified.to_vec(), ttl));
    }));

    let wire = query(QType::A);
    let internal = QueryContext::parse(
        Bytes::copy_from_slice(&wire),
        IngressProfile::Internal,
    ).unwrap();
    let stale = build_dns_ip_response(&internal, &[old_ip], 1).unwrap();
    resolver.cache.insert_scoped(
        &Arc::from("real"),
        &internal,
        Arc::new(ResponseTemplate::validate(&internal, &stale).unwrap()),
        1,
        Duration::from_secs(60),
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // Trigger stale background refresh via a 512-byte UDP client query.
    let udp = QueryContext::parse(
        Bytes::copy_from_slice(&wire),
        IngressProfile::Udp { advertised_size: 512 },
    ).unwrap();
    let stale_resp = resolver.exchange(&udp, None).await.unwrap();
    assert_eq!(extract_ips_from_dns_response(&stale_resp), vec![old_ip]);
    server.received().await;

    let sf = resolver.transport_by_tag("real").singleflight().unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while sf.active_len() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    assert_eq!(resolver.cached_for(new_ips[0]).as_deref(), Some("example.test"));
    assert_eq!(resolver.cached_for(new_ips[79]).as_deref(), Some("example.test"));
    let recorded = hooks.lock();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, new_ips);
    assert_eq!(recorded[0].1, Duration::from_secs(60));
}
