use super::*;
use socket2::SockRef;
use std::{process::Command, thread};
use tokio::{net::TcpStream, time::timeout};

// Run with unshare -Urn to grant namespace-local CAP_SYS_ADMIN.
#[test]
#[ignore = "requires nftables and an isolated network namespace"]
fn transparent_listeners_preserve_destination_and_reply_source() {
    // Never change the harness thread's namespace, even with --test-threads=1.
    thread::spawn(check_transparent_listeners).join().unwrap();
}

#[tokio::main(flavor = "current_thread")]
async fn check_transparent_listeners() {
    // SAFETY: unshare takes only a flag. The current-thread test and its
    // child commands stay in a private network namespace even if run as root.
    if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
        panic!("cannot isolate nftables test: {}", io::Error::last_os_error());
    }
    assert!(Command::new("ip").args(["link", "set", "lo", "up"])
        .status().unwrap().success());
    let addr = "[::]:18080".parse().unwrap();
    let tcp = bind_tcp(addr).unwrap();
    let udp = bind_udp(addr).unwrap();
    for rule in [
        "add table inet tproxy_test",
        "add chain inet tproxy_test pre { type filter hook prerouting priority mangle; }",
        "add rule inet tproxy_test pre tcp dport 18081 tproxy to :18080 accept",
        "add rule inet tproxy_test pre udp dport 18081 tproxy to :18080 accept",
    ] {
        assert!(Command::new("nft").arg(rule).status().unwrap().success());
    }
    let mut receiver = BatchReceiver::default();
    let mut packets = Vec::new();
    for host in ["127.0.0.1", "::1"] {
        let ip: IpAddr = host.parse().unwrap();
        let dst = SocketAddr::new(ip, 18081);
        timeout(Duration::from_secs(3), async {
            let _client = TcpStream::connect(dst).await.unwrap();
            let (accepted, _) = accept_with_backoff(&tcp, "test").await;
            assert_eq!(accepted.local_addr().unwrap().to_canonical(), dst);
            assert!(accepted.nodelay().unwrap());
            assert!(SockRef::from(&accepted).keepalive().unwrap());

            let client = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
            client.send_to(b"request", dst).await.unwrap();
            receiver.recv_batch(&udp, &mut packets, MAX_BATCH).await.unwrap();
            let (data, src, original) = packets.pop().unwrap();
            assert_eq!(data, &b"request"[..]);
            assert_eq!(src.to_canonical(), client.local_addr().unwrap());
            assert_eq!(original.to_canonical(), dst);
            let reply = create_transparent_reply_socket(original, Some(42)).unwrap();
            let options = SockRef::from(&reply);
            assert_eq!(options.mark().unwrap(), 42);
            assert!(if ip.is_ipv4() {
                options.ip_transparent_v4().unwrap()
            } else {
                options.ip_transparent_v6().unwrap()
            });
            reply.send_to(b"reply", src.to_canonical()).await.unwrap();
            let mut buf = [0; 16];
            let (len, from) = client.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, dst);
            assert_eq!(&buf[..len], b"reply");
        }).await.unwrap();
    }
}

#[test]
fn receive_errors_distinguish_broken_sockets_and_transient_icmp() {
    let mut backoff = Duration::ZERO;
    for code in [libc::EINVAL, libc::EBADF, libc::ENOTSOCK] {
        assert_eq!(recv_delay(&io::Error::from_raw_os_error(code), &mut backoff), None);
    }
    let refused = io::Error::from_raw_os_error(libc::ECONNREFUSED);
    assert_eq!(recv_delay(&refused, &mut backoff), Some(Duration::ZERO));
    assert_eq!(recv_delay(&refused, &mut backoff), Some(Duration::from_millis(50)));
    for _ in 0..10 {
        assert!(recv_delay(&refused, &mut backoff).unwrap() <= Duration::from_secs(1));
    }
    assert_eq!(backoff, Duration::from_secs(1));
}
