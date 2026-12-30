use std::{
    net::{TcpStream, UdpSocket},
    panic::resume_unwind,
    thread,
    time::Duration,
};
use serial_test::serial;
use tempfile::tempdir;

use crate::{Config, start};
use tokio::{runtime::Builder, sync::broadcast};
use tokio_util::sync::CancellationToken;

fn run_tun(conf: &str, exercise: impl FnOnce()) {
    let dir = tempdir().unwrap();
    let config = Config::Str(conf.to_owned()).try_parse().unwrap();
    let cwd = dir.path().display().to_string();
    thread::scope(|scope| {
        let token = CancellationToken::new();
        let cancel = token.clone();
        let handle = scope.spawn(move || {
            let (tx, _) = broadcast::channel(100);
            Builder::new_multi_thread().enable_all().build().unwrap()
                .block_on(start(config, cwd, false, tx, cancel)).unwrap()
        });
        let _shutdown = token.drop_guard();
        for _ in 0..300 {
            if handle.is_finished() {
                match handle.join() {
                    Err(panic) => resume_unwind(panic),
                    Ok(_) => panic!("TUN exited before the SOCKS listener was ready"),
                }
            }
            if TcpStream::connect(("127.0.0.1", 7891)).is_ok() {
                return exercise();
            }
            thread::sleep(Duration::from_millis(100));
        }
        panic!("timed out waiting for the SOCKS listener");
    });
}

fn udp_socket(addr: &str) -> UdpSocket {
    let socket = UdpSocket::bind(addr).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    socket
}

#[cfg(target_os = "linux")]
fn udp_roundtrip() {
    use std::process::Command;

    // The peer has only a default route on our side, so route-all cannot
    // bypass TUN via a more specific connected prefix.
    let ip = |args: &[&str]| {
        let output = Command::new("ip").args(args).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    };
    let target = "203.0.113.53";
    assert!(ip(&["route", "get", target]).contains("dev utun1989"));
    assert!(ip(&["route", "get", target, "mark", "3389"]).contains("dev wan-test"));
    let socket = udp_socket("0.0.0.0:0");
    socket.connect((target, 53)).unwrap();
    socket.send(b"hello").unwrap();
    let mut buf = [0u8; 64];
    let n = socket.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello");
}

#[cfg(target_os = "linux")]
fn check_routes(conf: &str) {
    use std::{
        io::{BufRead, BufReader, Write},
        process::{Child, Command, Stdio},
    };

    struct Peer(Child);
    impl Drop for Peer {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let peer = r#"
import socket, subprocess, sys
print('ready')
sys.stdin.readline()
for args in ['link set lo up', 'link set peer-test up',
         'addr add 192.0.2.2/24 dev peer-test', 'addr add 203.0.113.53/32 dev lo']:
    subprocess.run(['ip'] + args.split(), check=True)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(('203.0.113.53', 53))
    print('listening')
    sock.settimeout(35)
    data, source = sock.recvfrom(64)
    assert source[0] == '192.0.2.1', source
    sock.sendto(data, source)
"#;
    let mut peer = Peer(Command::new("unshare").args(["-n", "python3", "-u", "-c", peer])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap());
    let child = &mut peer.0;
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    assert_eq!(lines.next().unwrap().unwrap(), "ready");
    let pid = child.id().to_string();
    for args in [
        "link set lo up", "link add wan-test type veth peer name peer-test",
        &format!("link set peer-test netns {pid}"),
        "addr add 192.0.2.1/24 dev wan-test", "link set wan-test up",
        "route add default via 192.0.2.2",
    ] {
        assert!(Command::new("ip").args(args.split_whitespace()).status().unwrap().success());
    }
    writeln!(child.stdin.as_mut().unwrap()).unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "listening");
    run_tun(conf, udp_roundtrip);
    assert!(child.wait().unwrap().success());
}

#[cfg(not(target_os = "linux"))]
use self::check_proxy_routes as check_routes;

fn check_proxy_routes(conf: &str) {
    use std::{io::{ErrorKind, Read, Write}, net::TcpListener, time::Instant};

    // Echo the SOCKS5 UDP frame, including the original destination. A client
    // bypassing TUN cannot reach the relay by sending to the test address.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = format!("{conf}
proxies:
  - {{ name: echo, type: socks5, server: 127.0.0.1, port: {port}, udp: true }}
rules: [ 'MATCH,echo' ]
");
    run_tun(&config, || {
        let client = udp_socket("0.0.0.0:0");
        client.connect("203.0.113.53:5300").unwrap();
        client.send(b"hello").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut control = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("no SOCKS5 connection through TUN: {e}"),
            }
        };
        control.set_nonblocking(false).unwrap();
        control.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 64];
        control.read_exact(&mut buf[..3]).unwrap();
        assert_eq!(&buf[..3], &[5, 1, 0]);
        control.write_all(&[5, 0]).unwrap();
        control.read_exact(&mut buf[..10]).unwrap();
        assert_eq!(&buf[..4], &[5, 3, 0, 1]);
        let relay = udp_socket("127.0.0.1:0");
        let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
        control.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo]).unwrap();
        let (n, src) = relay.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"\0\0\0\x01\xcb\x00\x71\x35\x14\xb4hello");
        relay.send_to(&buf[..n], src).unwrap();
        let n = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello");
    });
}

#[cfg(target_os = "linux")]
#[test]
#[serial]
#[ignore = "requires TUN and an isolated network namespace with loopback up"]
fn tun_forwards_to_socks_relay() {
    check_proxy_routes(r#"
socks-port: 7891
bind-address: 127.0.0.1
tun:
  enable: true
  device-id: dev://utun1989
  routes: [203.0.113.53/32]
  gateway: 198.19.0.1/32
"#);
}

#[test]
#[serial]
#[ignore = "requires TUN and isolated routing, plus iproute2 and python3 on Linux"]
fn test_individual_routes() {
    check_routes(r#"
socks-port: 7891
bind-address: 127.0.0.1
tun:
  enable: true
  device-id: dev://utun1989
  route-all: false
  routes: [203.0.113.53/32]
  gateway: 198.19.0.1/32
  so-mark: 3389
"#);
}

#[test]
#[serial]
#[ignore = "requires TUN and isolated routing, plus iproute2 and python3 on Linux"]
fn test_route_all() {
    check_routes(r#"
socks-port: 7891
bind-address: 127.0.0.1
tun:
  enable: true
  device-id: dev://utun1989
  route-all: true
  gateway: 198.19.0.1/32
  so-mark: 3389
"#);
}
