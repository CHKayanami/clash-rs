use super::*;
use crate::proxy::{
    transport::mux::h2mux::protocol::{PROTOCOL_H2MUX, VERSION_0, carrier_destination},
    utils::test_utils::noop::NoopResolver,
};
use h2::server::handshake;
use tokio::{
    io::AsyncReadExt,
    net::TcpListener,
    time::{Duration, timeout},
};

#[test]
fn request_matches_wire_format() {
    let auth = authentication("abc");
    let mut buf = [0; MAX_HEADER_LEN];
    let ip = SocksAddr::try_from(("127.0.0.1", 443)).unwrap();
    let len = encode_request(&mut buf, &auth, &ip, false).unwrap();
    assert_eq!(
        &buf[..len],
        b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7\r\n\
          \x01\x01\x7f\0\0\x01\x01\xbb\r\n",
    );

    let domain = SocksAddr::Domain("x".repeat(255).into(), 53);
    let len = encode_request(&mut buf, &auth, &domain, true).unwrap();
    assert_eq!(len, 320);
    assert_eq!(&buf[AUTH_LEN..AUTH_LEN + 3], b"\x03\x03\xff");
    assert_eq!(&buf[len - 4..], b"\0\x35\r\n");
}

#[test]
fn invalid_domain_is_rejected_before_encoding() {
    for len in [0, 256] {
        let addr = SocksAddr::Domain("x".repeat(len).into(), 53);
        let mut buf = [0; MAX_HEADER_LEN];
        let error = encode_request(&mut buf, &authentication("abc"), &addr, false)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(buf, [0; MAX_HEADER_LEN]);
    }
}

fn local_handler(port: u16, enable: bool, only_tcp: bool) -> Handler {
    Handler::new(HandlerOptions {
        name: "local".into(),
        common_opts: HandlerCommonOptions::default(),
        server: "127.0.0.1".into(),
        port,
        password: "test-only".into(),
        udp: true,
        tls: None,
        transport: None,
        smux: Some(MuxOption { enable, only_tcp, ..Default::default() }),
    }, None)
}

#[tokio::test]
async fn mux_uses_carrier_target_and_only_tcp_preserves_native_udp() {
    for (enable, only_tcp, udp) in [
        (false, false, false),
        (true, true, true),
        (true, true, false),
        (true, false, true),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handler = local_handler(port, enable, only_tcp);
        let sess = Session {
            destination: SocksAddr::Domain("target.test".into(), 443),
            ..Session::default()
        };
        let mux = enable && !(only_tcp && udp);
        let server = async {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut auth = [0; AUTH_LEN];
            peer.read_exact(&mut auth).await.unwrap();
            assert_eq!(auth, handler.auth);
            let command = peer.read_u8().await.unwrap();
            assert_eq!(command, if udp && !mux { 3 } else { 1 });
            let addr = SocksAddr::read_from(&mut peer).await.unwrap();
            let target = if mux { carrier_destination() } else { &sess.destination };
            assert_eq!(&addr, target);
            assert_eq!(peer.read_u16().await.unwrap(), 0x0d0a);
            if mux {
                assert_eq!(peer.read_u8().await.unwrap(), VERSION_0);
                assert_eq!(peer.read_u8().await.unwrap(), PROTOCOL_H2MUX);
                let mut h2 = handshake(peer).await.unwrap();
                let _request = h2.accept().await.unwrap().unwrap();
            }
        };
        let client = async {
            let resolver = Arc::new(NoopResolver);
            if udp {
                let socket = handler.connect_datagram(&sess, resolver).await.unwrap();
                (None, Some(socket))
            } else {
                let stream = handler.connect_stream(&sess, resolver).await.unwrap();
                (Some(stream), None)
            }
        };
        timeout(Duration::from_secs(5), async {
            let (_connection, _) = tokio::join!(client, server);
        }).await.unwrap();
        assert_eq!(sess.proxy_chain.snapshot(), ["local"]);
        assert_eq!(sess.destination, SocksAddr::Domain("target.test".into(), 443));
    }
}

#[tokio::test]
async fn invalid_domain_is_rejected_before_dial_without_updating_chain() {
    let handler = local_handler(9, false, false);
    for len in [0, 256] {
        let sess = Session {
            destination: SocksAddr::Domain("x".repeat(len).into(), 443),
            ..Session::default()
        };
        let result = handler.connect_stream(&sess, Arc::new(NoopResolver)).await;
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidInput));
        assert!(sess.proxy_chain.is_empty());

        let result = handler.connect_datagram(&sess, Arc::new(NoopResolver)).await;
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidInput));
        assert!(sess.proxy_chain.is_empty());
    }
}
