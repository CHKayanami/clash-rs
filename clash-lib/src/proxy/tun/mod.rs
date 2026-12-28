#[cfg(any(target_os = "linux", test))]
mod auto_redirect;
#[cfg(any(target_os = "android", test))]
mod mobile;
#[cfg(any(target_os = "android", target_os = "linux", all(test, unix)))]
mod icmp;
mod datagram;
pub(crate) use datagram::{TunDatagram, submit_udp_replies};
mod device_io;
mod device_loop;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(any(target_os = "macos", target_os = "android")))]
mod routes;
pub mod runner;
pub use runner::TunRunner;
mod stream;
mod packet_queue;
mod pipeline;
mod packet;
mod tcp;

#[cfg(test)]
mod tests {
    use std::{
        fs::read_to_string,
        net::{TcpStream, UdpSocket},
        panic::{UnwindSafe, catch_unwind, resume_unwind},
        thread,
        time::Duration,
    };
    use serial_test::serial;
    use tempfile::tempdir;

    use crate::{Config, app::logging::{EventCollector, setup_logging}, start};
    use tokio::{runtime::Builder, sync::broadcast};
    use tokio_util::sync::CancellationToken;

    fn run_tun(conf: &str, exercise: impl FnOnce() + UnwindSafe) -> String {
        let dir = tempdir().unwrap();
        let config = Config::Str(conf.to_owned()).try_parse().unwrap();
        let cwd = dir.path().display().to_string();
        let token = CancellationToken::new();
        let cancel = token.clone();
        let handle = thread::spawn(move || {
            let (tx, _) = broadcast::channel(100);
            let _logging = setup_logging(
                config.general.log_level, EventCollector::new(vec![tx.clone()]),
                &cwd, Some("tun.log".into()),
            ).unwrap();
            Builder::new_multi_thread().enable_all().build().unwrap()
                .block_on(start(config, cwd, false, tx, cancel)).unwrap()
        });
        let ready = (0..300).any(|_| {
            if handle.is_finished() || TcpStream::connect(("127.0.0.1", 7891)).is_ok() {
                return true;
            }
            thread::sleep(Duration::from_millis(100));
            false
        });
        if handle.is_finished() {
            handle.join().unwrap();
            panic!("TUN exited before the SOCKS listener was ready");
        }

        let result = catch_unwind(|| {
            assert!(ready, "timed out waiting for the SOCKS listener");
            exercise();
        });
        token.cancel();
        let joined = handle.join();
        if let Err(panic) = result {
            resume_unwind(panic);
        }
        joined.unwrap();
        read_to_string(dir.path().join("tun.log")).unwrap()
    }

    fn udp_socket(addr: &str) -> UdpSocket {
        let socket = UdpSocket::bind(addr).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        socket
    }

    #[test]
    #[serial]
    #[ignore = "only run this test locally, to not deal with the tun device \
                permission"]
    fn test_individual_routes() {
        let conf = r#"
    socks-port: 7891
    bind-address: 127.0.0.1
    mmdb: "Country.mmdb"
    log-level: trace
    tun:
      enable: true
      device-id: "dev://utun1989"
      route-all: false
      routes:
        - 1.1.1.1/32
      gateway: "198.19.0.1/32"
      so-mark: 3389
    "#;

        let logs = run_tun(conf, || {
            let socket = udp_socket("0.0.0.0:0");
            let req = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05\x62\x61\x69\x64\x75\x03\x63\x6f\x6d\x00\x00\x01\x00\x01";
            socket.send_to(req, "1.1.1.1:53").unwrap();
            let mut buf = [0u8; 1024];
            socket.recv_from(&mut buf).unwrap();
            assert_eq!(buf[0], req[0]);
        });
        assert!(logs.contains("1.1.1.1:53 to MATCH"));
    }

    #[test]
    #[serial]
    #[ignore = "it's hard to test as altering the routing table can cause ssh \
                connection lost"]
    fn test_route_all() {
        let conf = r#"
        socks-port: 7891
        bind-address: 127.0.0.1
        mmdb: "Country.mmdb"
        log-level: trace
        tun:
          enable: true
          device-id: "dev://utun1989"
          route-all: true
          gateway: "198.19.0.1/32"
          so-mark: 3389
        "#;

        let echo = udp_socket("127.0.0.1:0");
        let echo_addr = echo.local_addr().unwrap();
        let logs = run_tun(conf, || {
            let client = udp_socket("127.0.0.1:0");
            client.send_to(b"hello", echo_addr).unwrap();
            let mut buf = [0u8; 1024];
            let (n, src) = echo.recv_from(&mut buf).unwrap();
            echo.send_to(&buf[..n], src).unwrap();
            let (n, _) = client.recv_from(&mut buf).unwrap();
            assert_eq!(b"hello", &buf[..n]);
        });
        assert!(logs.contains("route_all is enabled"));
        assert!(logs.contains(&format!("{echo_addr} to MATCH")));
    }
}
