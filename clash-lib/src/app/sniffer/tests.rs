use crate::proxy::AnyStream;
use std::task::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::session::Session;

fn domains(patterns: &[&str]) -> Arc<DomainMatcher> {
    let patterns = patterns.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    DomainMatcher::try_new("test", &patterns).unwrap()
}

pub(crate) fn build_tls_client_hello(server_name: &str) -> Vec<u8> {
    let name_bytes = server_name.as_bytes();
    let sni_ext_len = 2 + 1 + 2 + name_bytes.len();
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes()); // Ext Type: server_name
    sni_ext.extend_from_slice(&(sni_ext_len as u16).to_be_bytes()); // Ext Len
    sni_ext.extend_from_slice(&((name_bytes.len() + 3) as u16).to_be_bytes()); // ServerNameList Len
    sni_ext.push(0x00); // HostName Type
    sni_ext.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes()); // HostName Len
    sni_ext.extend_from_slice(name_bytes);

    let extensions_len = sni_ext.len();
    let mut client_hello = Vec::new();
    client_hello.push(0x01); // Handshake Type: ClientHello
    let handshake_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensions_len;
    client_hello.push((handshake_len >> 16) as u8);
    client_hello.push((handshake_len >> 8) as u8);
    client_hello.push(handshake_len as u8);
    client_hello.extend_from_slice(&[0x03, 0x03]); // Version TLS 1.2
    client_hello.extend_from_slice(&[0xaa; 32]); // Random 32 bytes
    client_hello.push(0x00); // Session ID len 0
    client_hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // Cipher suites (len 2)
    client_hello.extend_from_slice(&[0x01, 0x00]); // Compression methods (len 1)
    client_hello.extend_from_slice(&(extensions_len as u16).to_be_bytes());
    client_hello.extend_from_slice(&sni_ext);

    let mut record = Vec::new();
    record.push(0x16); // ContentType: Handshake
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
    record.extend_from_slice(&(client_hello.len() as u16).to_be_bytes());
    record.extend_from_slice(&client_hello);
    record
}

pub(crate) fn build_multi_record_tls_client_hello(
    server_name: &str,
    split_pos: usize,
) -> Vec<u8> {
    let single = build_tls_client_hello(server_name);
    let handshake_payload = &single[5..];
    assert!(split_pos < handshake_payload.len());

    let mut record = Vec::new();
    // Record 1
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(split_pos as u16).to_be_bytes());
    record.extend_from_slice(&handshake_payload[..split_pos]);

    // Record 2
    let rem = handshake_payload.len() - split_pos;
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(rem as u16).to_be_bytes());
    record.extend_from_slice(&handshake_payload[split_pos..]);

    record
}

#[test]
fn test_tls_sni_builder_and_parser() {
    let payload = build_tls_client_hello("www.rust-lang.org");
    let sni = tls::parse_tls_sni(&payload);
    assert_eq!(sni, Some("www.rust-lang.org".to_string()));

    let raw_handshake = &payload[5..];
    let handshake_sni = tls::parse_client_hello_handshake(raw_handshake);
    assert_eq!(handshake_sni, Some("www.rust-lang.org".to_string()));
}

#[test]
fn test_http_host_parser_various_methods() {
    let get_req =
        b"GET /index.html HTTP/1.1\r\nHost: example.org\r\nAccept: */*\r\n\r\n";
    assert_eq!(
        http::parse_http_host(get_req),
        Some("example.org".to_string())
    );

    let post_req = b"POST /submit HTTP/1.1\r\nHOST: sub.domain.com:8080\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(
        http::parse_http_host(post_req),
        Some("sub.domain.com".to_string())
    );

    let connect_req = b"CONNECT static.cloudflare.com:443 HTTP/1.1\r\nhost: static.cloudflare.com:443\r\n\r\n";
    assert_eq!(
        http::parse_http_host(connect_req),
        Some("static.cloudflare.com".to_string())
    );
}

#[tokio::test]
async fn test_sniffer_stream_tls() {
    let config = SnifferConfig {
        enable: true,
        override_destination: false,
        tls: Some(SniffProtocolConfig {
            ports: PortMatcher::new(vec![PortRange::Single(443)]),
            override_destination: None,
        }),
        ..Default::default()
    };
    let sniffer = Sniffer::new(config);

    let (client, mut server) = tokio::io::duplex(1024);
    let sample = build_tls_client_hello("crates.io");
    let sample_len = sample.len();

    tokio::spawn(async move {
        server.write_all(&sample).await.unwrap();
    });

    let sess = Session {
        destination: "1.1.1.1:443".parse().unwrap(),
        ..Default::default()
    };

    let (domain, mut stream, override_dest) =
        sniffer.sniff_stream(&sess, AnyStream::new(client)).await;
    assert_eq!(domain, Some("crates.io".to_string()));
    assert!(!override_dest);

    // Verify stream still has the initial bytes
    let mut buf = vec![0u8; 10];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(
        &buf[0..5],
        &[0x16, 0x03, 0x01, 0x00, (sample_len - 5) as u8]
    );
}

#[tokio::test]
async fn test_sniffer_stream_http_with_override() {
    let config = SnifferConfig {
        enable: true,
        override_destination: false,
        http: Some(SniffProtocolConfig {
            ports: PortMatcher::new(vec![PortRange::Single(80)]),
            override_destination: Some(true),
        }),
        ..Default::default()
    };
    let sniffer = Sniffer::new(config);

    let (client, mut server) = tokio::io::duplex(1024);
    let req = b"GET / HTTP/1.1\r\nHost: mydomain.test\r\n\r\n";

    tokio::spawn(async move {
        server.write_all(req).await.unwrap();
    });

    let sess = Session {
        destination: "10.0.0.1:80".parse().unwrap(),
        ..Default::default()
    };

    let (domain, _stream, override_dest) =
        sniffer.sniff_stream(&sess, AnyStream::new(client)).await;
    assert_eq!(domain, Some("mydomain.test".to_string()));
    assert!(override_dest);
}

#[tokio::test]
async fn test_sniffer_skip_domain() {
    let config = SnifferConfig {
        enable: true,
        skip_domains: domains(&["+.apple.com"]),
        tls: Some(SniffProtocolConfig {
            ports: PortMatcher::new(vec![PortRange::Single(443)]),
            override_destination: None,
        }),
        ..Default::default()
    };
    let sniffer = Sniffer::new(config);

    let (client, mut server) = tokio::io::duplex(1024);
    let sample = build_tls_client_hello("gateway.icloud.apple.com");

    tokio::spawn(async move {
        server.write_all(&sample).await.unwrap();
    });

    let sess = Session {
        destination: "17.0.0.1:443".parse().unwrap(),
        ..Default::default()
    };

    let (domain, _stream, _) =
        sniffer.sniff_stream(&sess, AnyStream::new(client)).await;
    assert_eq!(domain, None);
}

#[test]
fn test_domain_matcher() {
    let config = SnifferConfig {
        enable: true,
        skip_domains: domains(&["+.apple.com", "Mijia Cloud"]),
        force_domains: domains(&["+.google.com"]),
        ..Default::default()
    };
    let sniffer = Sniffer::new(config);

    assert!(sniffer.is_domain_skipped("gateway.icloud.apple.com"));
    assert!(sniffer.is_domain_skipped("apple.com"));
    assert!(!sniffer.is_domain_skipped("google.com"));

    assert!(
        sniffer.should_force_sniff(&"www.google.com:443".parse().unwrap())
    );
}

#[test]
fn test_port_matcher() {
    let matcher =
        PortMatcher::new(vec![PortRange::Single(80), PortRange::Range(8080, 8088)]);
    assert!(matcher.contains(80));
    assert!(matcher.contains(8080));
    assert!(matcher.contains(8085));
    assert!(matcher.contains(8088));
    assert!(!matcher.contains(443));
    assert!(!matcher.contains(8089));
}

#[tokio::test]
async fn test_sniffer_parse_pure_ip_disabled() {
    let config = SnifferConfig {
        enable: true,
        parse_pure_ip: false,
        tls: Some(SniffProtocolConfig {
            ports: PortMatcher::new(vec![PortRange::Single(443)]),
            override_destination: None,
        }),
        ..Default::default()
    };
    let sniffer = Sniffer::new(config);

    let (client, mut server) = tokio::io::duplex(1024);
    let sample = build_tls_client_hello("example.com");

    tokio::spawn(async move {
        server.write_all(&sample).await.unwrap();
    });

    let sess = Session {
        destination: "93.184.216.34:443".parse().unwrap(),
        ..Default::default()
    };

    let (domain, _stream, _) =
        sniffer.sniff_stream(&sess, AnyStream::new(client)).await;
    assert_eq!(domain, None);
}

#[tokio::test]
async fn test_sniffer_stream_tls_fragmented() {
    let config = SnifferConfig {
        enable: true,
        tls: Some(SniffProtocolConfig {
            ports: PortMatcher::new(vec![PortRange::Single(443)]),
            override_destination: None,
        }),
        ..Default::default()
    };
    let sniffer = Sniffer::new(config);

    let (client, mut server) = tokio::io::duplex(1024);
    let sample = build_tls_client_hello("fragmented.rust-lang.org");
    let sample_clone = sample.clone();

    tokio::spawn(async move {
        // Send in tiny chunks to test fragmented streaming reassembly
        for chunk in sample_clone.chunks(5) {
            server.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
    });

    let sess = Session {
        destination: "1.1.1.1:443".parse().unwrap(),
        ..Default::default()
    };

    let (domain, mut stream, _) =
        sniffer.sniff_stream(&sess, AnyStream::new(client)).await;
    assert_eq!(domain, Some("fragmented.rust-lang.org".to_string()));

    let mut all_bytes = Vec::new();
    stream.read_to_end(&mut all_bytes).await.unwrap();
    assert_eq!(all_bytes, sample);
}

#[tokio::test]
async fn test_sniffer_stream_tls_multi_record() {
    let config = SnifferConfig {
        enable: true,
        tls: Some(SniffProtocolConfig {
            ports: PortMatcher::new(vec![PortRange::Single(443)]),
            override_destination: None,
        }),
        ..Default::default()
    };
    let sniffer = Sniffer::new(config);

    let (client, mut server) = tokio::io::duplex(1024);
    // Split the handshake across 2 TLS records at byte 20
    let sample = build_multi_record_tls_client_hello("multi-record.rust-lang.org", 20);
    let sample_clone = sample.clone();

    tokio::spawn(async move {
        // Send in chunks
        for chunk in sample_clone.chunks(10) {
            server.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
    });

    let sess = Session {
        destination: "1.1.1.1:443".parse().unwrap(),
        ..Default::default()
    };

    let (domain, mut stream, _) =
        sniffer.sniff_stream(&sess, AnyStream::new(client)).await;
    assert_eq!(domain, Some("multi-record.rust-lang.org".to_string()));

    let mut all_bytes = Vec::new();
    stream.read_to_end(&mut all_bytes).await.unwrap();
    assert_eq!(all_bytes, sample);
}

#[tokio::test]
async fn test_sniffer_stream_tls_handshake_header_split() {
    let config = SnifferConfig {
        enable: true,
        tls: Some(SniffProtocolConfig {
            ports: PortMatcher::new(vec![PortRange::Single(443)]),
            override_destination: None,
        }),
        ..Default::default()
    };
    let sniffer = Sniffer::new(config);

    // Test first record having only 1 byte (only 0x01 HandshakeType)
    // and 3 bytes (HandshakeType + 2 bytes of length, missing 1 byte length)
    for split_pos in [1, 2, 3] {
        let domain_name = format!("split-{}.rust-lang.org", split_pos);
        let sample = build_multi_record_tls_client_hello(&domain_name, split_pos);
        let sample_clone = sample.clone();

        let (client, mut server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            // Send in small chunks, yielding to force incremental stream reads
            for chunk in sample_clone.chunks(3) {
                server.write_all(chunk).await.unwrap();
                tokio::task::yield_now().await;
            }
        });

        let sess = Session {
            destination: "1.1.1.1:443".parse().unwrap(),
            ..Default::default()
        };

        let (domain, mut stream, _) =
            sniffer.sniff_stream(&sess, AnyStream::new(client)).await;
        assert_eq!(domain, Some(domain_name));

        let mut all_bytes = Vec::new();
        stream.read_to_end(&mut all_bytes).await.unwrap();
        assert_eq!(all_bytes, sample);
    }
}

#[tokio::test]
async fn test_sniffer_stream_http_fragmented() {
    let config = SnifferConfig {
        enable: true,
        http: Some(SniffProtocolConfig {
            ports: PortMatcher::new(vec![PortRange::Single(80)]),
            override_destination: None,
        }),
        ..Default::default()
    };
    let sniffer = Sniffer::new(config);

    let (client, mut server) = tokio::io::duplex(1024);
    let req = b"GET /index.html HTTP/1.1\r\nHost: fragmented-http.org\r\nUser-Agent: test\r\n\r\n";

    tokio::spawn(async move {
        for chunk in req.chunks(4) {
            server.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
    });

    let sess = Session {
        destination: "1.2.3.4:80".parse().unwrap(),
        ..Default::default()
    };

    let (domain, mut stream, _) =
        sniffer.sniff_stream(&sess, AnyStream::new(client)).await;
    assert_eq!(domain, Some("fragmented-http.org".to_string()));

    let mut all_bytes = Vec::new();
    stream.read_to_end(&mut all_bytes).await.unwrap();
    assert_eq!(all_bytes, req);
}

#[tokio::test]
async fn test_sniffer_tcp_negative_cache() {
    let config = SnifferConfig {
        enable: true,
        tls: Some(SniffProtocolConfig {
            ports: PortMatcher::new(vec![PortRange::Single(443)]),
            override_destination: None,
        }),
        ..Default::default()
    };
    let sniffer = Sniffer::new(config.clone());
    let target_addr: std::net::SocketAddr = "192.168.1.100:443".parse().unwrap();
    let sess = Session {
        destination: SocksAddr::Ip(target_addr),
        ..Default::default()
    };

    // 1. Fail 3 times with garbage non-TLS data
    for _ in 0..3 {
        let (client, mut server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            server.write_all(b"SSH-2.0-OpenSSH_8.9\r\n").await.unwrap();
        });
        let (domain, _, _) =
            sniffer.sniff_stream(&sess, AnyStream::new(client)).await;
        assert_eq!(domain, None);
    }

    // 2. 4th attempt should hit negative cache and skip sniffing
    assert!(
        sniffer
            .tcp_neg_cache
            .should_skip(&target_addr, std::time::Instant::now())
    );

    // 3. Now send valid TLS with force sniff (or after clear) to restore success
    let (client, mut server) = tokio::io::duplex(1024);
    let sample = build_tls_client_hello("recovered.org");
    tokio::spawn(async move {
        server.write_all(&sample).await.unwrap();
    });

    let force_sess = Session {
        destination: SocksAddr::Domain("recovered.org".into(), 443),
        ..Default::default()
    };
    // Force sniffing ignores negative cache
    let mut config_with_force = config.clone();
    config_with_force.force_domains = domains(&["recovered.org"]);
    let sniffer_force = Sniffer::new(config_with_force);
    let (domain, _, _) = sniffer_force
        .sniff_stream(&force_sess, AnyStream::new(client))
        .await;
    assert_eq!(domain, Some("recovered.org".to_string()));
}

#[test]
fn test_hostname_validation() {
    assert!(tls::is_valid_hostname("example.com"));
    assert!(tls::is_valid_hostname("sub.domain.co.uk"));
    assert!(tls::is_valid_hostname("my-domain_123.org"));
    assert!(!tls::is_valid_hostname(""));
    assert!(!tls::is_valid_hostname("-bad.com"));
    assert!(!tls::is_valid_hostname("bad-.com"));
    assert!(!tls::is_valid_hostname(".dot.at.start"));
    assert!(!tls::is_valid_hostname("space in.com"));
}

#[test]
fn test_tcp_neg_cache_capacity_limit_and_batch_eviction() {
    let cache = TcpSniffNegCache::new();
    let now = std::time::Instant::now();

    for i in 0..4100 {
        let port = (1024 + (i % 60000)) as u16;
        let ip_last = (i / 60000) as u8;
        let addr: std::net::SocketAddr =
            format!("10.0.{}.1:{}", ip_last, port).parse().unwrap();
        cache.note_failure(addr, now);
    }

    // Hard capacity guaranteed <= 4096 (evicted to 3071 + 4 = 3075)
    assert!(cache.len() <= 4096);
    assert_eq!(cache.len(), 3075);
}

#[test]
fn test_tcp_neg_cache_existing_key_does_not_evict() {
    let cache = TcpSniffNegCache::new();
    let now = std::time::Instant::now();

    // 1. Fill exactly to 4096 (full capacity)
    for i in 0..4096 {
        let addr: std::net::SocketAddr =
            format!("10.0.{}.1:{}", (i / 60000) as u8, (1024 + (i % 60000)) as u16)
                .parse()
                .unwrap();
        cache.note_failure(addr, now);
    }
    assert_eq!(cache.len(), 4096);

    // 2. Accessing existing keys must NOT trigger batch eviction
    let existing_addr: std::net::SocketAddr = "10.0.0.1:1024".parse().unwrap();
    for _ in 0..10 {
        cache.note_failure(existing_addr, now);
        assert_eq!(cache.len(), 4096);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_tcp_neg_cache_concurrent_hard_capacity_limit() {
    let cache = std::sync::Arc::new(TcpSniffNegCache::new());
    let now = std::time::Instant::now();

    // Spawn 10 concurrent tasks inserting 500 distinct new IPs each (total 5000 new IPs)
    let mut handles = Vec::new();
    for t in 0..10 {
        let cache_clone = cache.clone();
        handles.push(tokio::spawn(async move {
            for i in 0..500 {
                let addr: std::net::SocketAddr =
                    format!("10.{}.{}.{}:{}", t, (i / 256) as u8, (i % 256) as u8, 1024 + i)
                        .parse()
                        .unwrap();
                cache_clone.note_failure(addr, now);
                assert!(cache_clone.len() <= 4096);
            }
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    // Must never exceed 4096 under multi-threaded concurrency
    assert!(cache.len() <= 4096);
}

#[tokio::test(start_paused = true)]
async fn empty_prefetch_keeps_stream_and_updates_negative_cache() {
    let sniffer = Sniffer::new(SnifferConfig { enable: true, ..Default::default() });
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let sess = Session { destination: target.into(), ..Default::default() };
    for eof in [true, false, true] {
        let (client, server) = tokio::io::duplex(64);
        let server = if eof { drop(server); None } else { Some(server) };
        let (domain, stream, override_dest) = sniffer.sniff_stream(&sess, client.into()).await;
        assert!(domain.is_none());
        assert!(!override_dest);
        assert!(matches!(stream, AnyStream::Duplex(_)));
        drop(server);
    }
    assert!(sniffer.tcp_neg_cache.should_skip(&target, Instant::now()));
}

#[tokio::test(start_paused = true)]
async fn shared_sniff_deadline_preserves_partial_prefetch() {
    let sniffer = Sniffer::new(SnifferConfig { enable: true, ..Default::default() });
    let sess = Session { destination: "192.0.2.2:443".parse().unwrap(), ..Default::default() };
    let (client, mut server) = tokio::io::duplex(64);
    server.write_all(&[0x16]).await.unwrap();
    let started = tokio::time::Instant::now();
    let (domain, mut stream, _) = sniffer.sniff_stream(&sess, client.into()).await;
    assert!(domain.is_none());
    let elapsed = tokio::time::Instant::now() - started;
    assert!(elapsed >= DEFAULT_SNIFF_TIMEOUT);
    assert!(elapsed <= DEFAULT_SNIFF_TIMEOUT + Duration::from_millis(1));
    let mut byte = [0];
    stream.read_exact(&mut byte).await.unwrap();
    assert_eq!(byte, [0x16]);
    server.write_all(b"x").await.unwrap();
    stream.read_exact(&mut byte).await.unwrap();
    assert_eq!(byte, *b"x");
}

#[tokio::test]
async fn deadline_keeps_read_ready_priority() {
    let (mut client, mut server) = tokio::io::duplex(64);
    server.write_all(b"x").await.unwrap();
    let timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(timer);
    timer.as_mut().await;
    let mut byte = [0];
    assert_eq!(read_until_deadline(&mut client, &mut byte, timer.as_mut()).await.unwrap().unwrap(), 1);
    assert_eq!(byte, *b"x");
}

struct BudgetExhaustingReader { polls: u8 }
impl AsyncRead for BudgetExhaustingReader {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, _buf: &mut ReadBuf<'_>)
        -> Poll<io::Result<()>>
    {
        self.polls += 1;
        if self.polls > 2 {
            // Fail deterministically rather than hang if the timeout is starved.
            return Poll::Ready(Err(io::Error::other("deadline was not polled")));
        }
        loop {
            match tokio::task::coop::poll_proceed(cx) {
                Poll::Ready(permit) => permit.made_progress(),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

#[tokio::test]
async fn exhausted_read_budget_does_not_starve_deadline() {
    tokio::spawn(async {
        let timer = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(timer);
        timer.as_mut().await;
        let mut reader = BudgetExhaustingReader { polls: 0 };
        let mut byte = [0];
        assert!(read_until_deadline(&mut reader, &mut byte, timer.as_mut()).await.is_none());
        assert_eq!(reader.polls, 1);
    }).await.unwrap();
}

#[tokio::test]
async fn skipped_domains_do_not_suppress_other_hosts_on_same_target() {
    let sniffer = Sniffer::new(SnifferConfig {
        enable: true,
        skip_domains: domains(&["skip.example"]),
        ..Default::default()
    });
    for port in [80, 443] {
        let target = SocketAddr::from(([192, 0, 2, 1], port));
        let sess = Session {
            destination: target.into(),
            ..Default::default()
        };
        // An identified but skipped host should also clear earlier failures.
        sniffer.tcp_neg_cache.note_failure(target, Instant::now());
        for host in [
            "skip.example", "skip.example", "skip.example", "other.example",
        ] {
            let sample = if port == 443 {
                build_tls_client_hello(host)
            } else {
                format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
            };
            let (client, mut server) = tokio::io::duplex(1024);
            server.write_all(&sample).await.unwrap();
            let (domain, mut stream, _) =
                sniffer.sniff_stream(&sess, client.into()).await;
            let expected = (host == "other.example").then(|| host.to_string());
            assert_eq!(domain, expected);
            assert!(sniffer.tcp_neg_cache.is_empty());
            let mut forwarded = vec![0; sample.len()];
            stream.read_exact(&mut forwarded).await.unwrap();
            assert_eq!(forwarded, sample);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn unsupported_prefixes_do_not_wait_for_sniff_timeout() {
    for (tls, http, sample) in [
        (true, true, b"SSH-2.0-example".as_slice()),
        (true, false, b"GET / HTTP/1.1\r\n".as_slice()),
        (false, true, b"\x16\x03\x01\x00\x10".as_slice()),
    ] {
        let protocol = SniffProtocolConfig::default();
        let sniffer = Sniffer::new(SnifferConfig {
            enable: true,
            tls: tls.then_some(protocol.clone()),
            http: http.then_some(protocol),
            quic: None,
            ..Default::default()
        });
        let sess = Session {
            destination: "192.0.2.10:443".parse().unwrap(),
            ..Default::default()
        };
        let (client, mut server) = tokio::io::duplex(128);
        server.write_all(sample).await.unwrap();
        let start = tokio::time::Instant::now();
        let (domain, mut stream, _) = sniffer.sniff_stream(&sess, client.into()).await;
        assert!(domain.is_none());
        assert_eq!(tokio::time::Instant::now(), start);
        let mut forwarded = vec![0; sample.len()];
        stream.read_exact(&mut forwarded).await.unwrap();
        assert_eq!(forwarded, sample);
    }
}

#[tokio::test(start_paused = true)]
async fn lf_terminated_http_headers_do_not_wait_for_sniff_timeout() {
    let sniffer = Sniffer::new(SnifferConfig { enable: true, ..Default::default() });
    let sess = Session {
        destination: "192.0.2.10:80".parse().unwrap(),
        ..Default::default()
    };
    let sample = b"GET / HTTP/1.1\nHost: example.com\n\n";
    let (client, mut server) = tokio::io::duplex(128);
    server.write_all(sample).await.unwrap();
    let start = tokio::time::Instant::now();
    let (domain, mut stream, _) = sniffer.sniff_stream(&sess, client.into()).await;
    assert_eq!(domain.as_deref(), Some("example.com"));
    assert_eq!(tokio::time::Instant::now(), start);
    let mut forwarded = vec![0; sample.len()];
    stream.read_exact(&mut forwarded).await.unwrap();
    assert_eq!(forwarded, sample);
}
