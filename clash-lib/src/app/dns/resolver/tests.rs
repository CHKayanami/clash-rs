use super::*;
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::net::IpAddr;
use tokio_util::sync::CancellationToken;
use crate::app::profile::FakeIpOperation;
use crate::config::def::Config as DefConfig;
use super::router::config::RequestAction;

fn fake_config(persist: bool) -> Config {
    let def: DefConfig = yaml_serde::from_str(&format!(r#"
profile:
  store-fake-ip: {persist}
dns2:
  enable: true
  upstreams:
    - {{tag: fake, type: fakeip}}
  routing:
    request:
      - {{fallback: fake}}
"#)).unwrap();
    Config::try_from(&def).unwrap()
}

#[tokio::test]
async fn dns2_factory_propagates_initialization_errors() {
    let mut cfg = fake_config(false);
    cfg.dns2.as_mut().unwrap().request_fallback = RequestAction::Route("missing".into());
    let error = new(cfg, None, None,
        Arc::new(ArcSwap::from_pointee(HashMap::new())), None, Arc::new(RouteStateHub::new()),
    ).await.err().unwrap();
    assert!(error.to_string().contains("unknown dns2 upstream 'missing'"));
}

#[tokio::test]
async fn dns2_honors_fakeip_persistence_for_restore_and_new_mappings() {
    for persist in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = ThreadSafeCacheFile::new(
            dir.path().join("cache.db").to_str().unwrap(), false,
        ).unwrap();
        let retained: IpAddr = "198.18.0.42".parse().unwrap();
        store.apply_fake_ip_batch(&[FakeIpOperation::Put {
            ip: retained.to_string(), host: "retained.example".into(),
            host_key: "retained.example#v4".into(),
        }]).unwrap();
        let before = store.get_fake_ip_tables().unwrap();
        let (resolver, worker) = new(fake_config(persist), Some(store.clone()), None,
            Arc::new(ArcSwap::from_pointee(HashMap::new())), None, Arc::new(RouteStateHub::new()),
        ).await.unwrap();
        assert_eq!(resolver.reverse_lookup(retained),
            persist.then(|| "retained.example".to_string()));
        let allocated = resolver.resolve("new.example", true).await.unwrap().unwrap();
        assert_eq!(resolver.reverse_lookup(allocated), Some("new.example".into()));
        drop(resolver);
        assert_eq!(worker.is_some(), persist);
        if let Some(worker) = worker {
            worker.run(CancellationToken::new()).await.unwrap();
        }
        if persist {
            let (hosts, _) = store.get_fake_ip_tables().unwrap();
            assert_eq!(hosts.get("new.example#v4"), Some(&allocated.to_string()));
        } else {
            assert_eq!(store.get_fake_ip_tables().unwrap(), before);
        }
    }
}

#[tokio::test]
async fn domain_upstreams_use_configured_bootstrap_in_both_resolvers() {
    use bytes::Bytes;
    use std::io::ErrorKind;
    use tokio::{net::UdpSocket, time::{Duration, timeout}};
    use crate::app::dns::{
        query::{IngressProfile, QType, QueryContext},
        response::build_dns_ip_response,
    };

    async fn respond(socket: &UdpSocket, domain: &str, ip: IpAddr) -> QType {
        let mut buffer = [0; 512];
        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let query = QueryContext::parse(
            Bytes::copy_from_slice(&buffer[..len]), IngressProfile::Internal,
        ).unwrap();
        assert_eq!(query.qdomain(), Some(domain));
        let qtype = query.qtype().unwrap();
        // Simulate an upstream silently dropping AAAA packets.
        if qtype == QType::A {
            let wire = build_dns_ip_response(&query, &[ip], 60).unwrap();
            socket.send_to(&wire, peer).await.unwrap();
        }
        qtype
    }

    for dns2 in [false, true] {
        let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let default = bootstrap.local_addr().unwrap();
        let port = upstream.local_addr().unwrap().port();
        let yaml = if dns2 {
            format!(r#"
dns2:
  enable: true
  ipv6: false
  default-nameserver: ["udp://{default}"]
  upstreams:
    - {{tag: real, type: remote, server: ["udp://ns.invalid:{port}"]}}
  routing:
    request:
      - {{fallback: real}}
"#)
        } else {
            format!(r#"
dns:
  enable: true
  ipv6: false
  default-nameserver: ["udp://{default}"]
  nameserver: ["udp://ns.invalid:{port}"]
"#)
        };
        let def: DefConfig = yaml_serde::from_str(&yaml).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = ThreadSafeCacheFile::new(
            dir.path().join("cache.db").to_str().unwrap(), false,
        ).unwrap();
        let (resolver, _) = new(
            Config::try_from(&def).unwrap(), Some(store), None,
            Arc::new(ArcSwap::from_pointee(HashMap::new())), None,
            Arc::new(RouteStateHub::new()),
        ).await.unwrap();
        let answer = "192.0.2.42".parse().unwrap();
        assert!(!resolver.ipv6());
        for (name, ipv6, cached) in [
            ("first.test", false, false),
            ("second.test", true, false),
            ("third.test", true, true),
        ] {
            resolver.set_ipv6(ipv6);
            let server = async {
                let ip = upstream.local_addr().unwrap().ip();
                if !cached {
                    let first = respond(&bootstrap, "ns.invalid", ip).await;
                    if ipv6 {
                        let second = respond(&bootstrap, "ns.invalid", ip).await;
                        assert_ne!(first, second);
                        assert!([first, second].contains(&QType::AAAA));
                    } else {
                        assert_eq!(first, QType::A);
                    }
                }
                assert_eq!(respond(&upstream, name, answer).await, QType::A);
            };
            timeout(Duration::from_millis(800), async {
                let (result, ()) = tokio::join!(resolver.resolve_v4(name, false), server);
                assert_eq!(result.unwrap().map(IpAddr::V4), Some(answer));
            }).await.unwrap();
            assert_eq!(
                bootstrap.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
                ErrorKind::WouldBlock,
            );
        }
        resolver.close().await;
    }
}

#[test]
fn invalid_upstream_is_reported_during_registration() {
    use url::Host;
    use super::upstreams::Upstreams;

    let mut servers = Config::parse_nameserver(&["udp://ns.invalid".into()]).unwrap();
    servers[0].host = Host::Domain(String::new());
    let error = Upstreams::default().register(&servers, None, None).unwrap_err();
    assert!(error.to_string().contains("empty DNS upstream host"));
}
