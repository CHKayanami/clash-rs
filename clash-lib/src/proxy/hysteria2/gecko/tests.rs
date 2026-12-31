use std::{
    io::ErrorKind,
    net::{SocketAddrV6, UdpSocket},
    task::Waker,
    time::Duration,
};

use bytes::Bytes;
use tokio::time::timeout;

use super::*;
use super::super::{Handler, Obfs, salamander::Salamander};
use crate::{
    app::dns::transport::quic_test_support,
    config::internal::proxy::{Hysteria2Obfs, OutboundHysteria2},
    proxy::PlainProxyAPIResponse,
    setup_default_crypto_provider,
};

fn config() -> GeckoObfs {
    GeckoObfs::new(b"test-only".to_vec(), None, None).unwrap()
}

fn tx(contents: &[u8]) -> Transmit<'_> {
    Transmit {
        destination: "127.0.0.1:443".parse().unwrap(),
        ecn: None, contents, segment_size: None, src_ip: None,
    }
}

#[tokio::test]
async fn configuration_and_uri() {
    setup_default_crypto_provider();
    let opts: OutboundHysteria2 = yaml_serde::from_str(
        "name: local\nserver: localhost\nport: 443\npassword: test\nobfs: gecko\n\
         obfs-password: test-only\nobfs-min-packet-size: 700\nobfs-max-packet-size: 900",
    ).unwrap();
    let handler = Handler::try_from(opts).unwrap();
    assert_eq!(handler.ep_config.get_max_udp_payload_size(), 1464);
    let map = handler.as_map().await;
    assert_eq!(serde_json::to_value(&map["obfs"]).unwrap(), "gecko");
    let Some(Obfs::Gecko(cfg)) = handler.opts.obfs else {
        panic!("expected Gecko");
    };
    assert_eq!((cfg.min, cfg.max), (700, 900));
    let url = "hy2://test@localhost?obfs=gecko&obfs-password=test-only";
    let opts: OutboundHysteria2 = url.parse().unwrap();
    assert!(matches!(opts.obfs, Some(Hysteria2Obfs::Gecko)));
    Handler::try_from(opts).unwrap();
    let uri = format!("{url}&obfs_min_packet_size=700&obfs_max_packet_size=900");
    let opts: OutboundHysteria2 = uri.parse().unwrap();
    assert_eq!(opts.obfs_min_packet_size, Some(700));
    assert_eq!(opts.obfs_max_packet_size, Some(900));
    let zero = GeckoObfs::new(b"test".to_vec(), Some(0), Some(0)).unwrap();
    assert_eq!((zero.min, zero.max), (512, 1200));
    for bad in [
        "hy2://test@localhost?obfs-min-packet-size=100",
        "hy2://test@localhost?obfs=salamander&obfs_password=test&obfs_max_packet_size=900",
        "hy2://test@localhost?obfs=gecko",
        "hy2://test@localhost?obfs=gecko&obfs-password=abc",
        "hy2://test@localhost?obfs=unknown",
        &format!("{url}&obfs-max-packet-size=2049"),
        &format!("{url}&obfs-min-packet-size=901&obfs-max-packet-size=900"),
        &format!("{url}&obfs-min-packet-size=-1"),
    ] {
        assert!(Handler::try_from_url(bad).is_err());
    }
}

#[tokio::test]
async fn handshake_with_port_hopping_and_data() {
    setup_default_crypto_provider();
    let (server, _) = quic_test_support::server(b"h3");
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let cfg = config();
    let inner = Salamander::new(socket, cfg.key.clone()).unwrap();
    let gecko = Gecko::new(Arc::new(inner), client.local_addr().unwrap(), &cfg).unwrap();
    server.rebind_abstract(Arc::new(gecko)).unwrap();
    // Force the outer socket to use a different port from Quinn's logical peer.
    let logical = SocketAddr::new(addr.ip(), 443);
    let handler = Handler::try_from(OutboundHysteria2 {
        name: "local".into(), server: "localhost".into(), port: logical.port(),
        ports: Some(addr.port().to_string()), password: "test".into(),
        skip_cert_verify: true, obfs: Some(Hysteria2Obfs::Gecko),
        obfs_password: Some("test-only".into()), ..Default::default()
    }).unwrap();
    timeout(Duration::from_secs(5), async {
        let (result, peer) = tokio::join!(
            handler.connect_quic(client.into(), logical),
            async { server.accept().await.unwrap().await.unwrap() },
        );
        let (_guard, conn) = result.unwrap();
        conn.send_datagram(Bytes::from_static(b"request")).unwrap();
        assert_eq!(peer.read_datagram().await.unwrap(), &b"request"[..]);
        peer.send_datagram(Bytes::from_static(b"reply")).unwrap();
        assert_eq!(conn.read_datagram().await.unwrap(), &b"reply"[..]);
    }).await.unwrap();
}

#[derive(Debug, Default)]
struct Wire {
    sent: Mutex<Vec<(Vec<u8>, Option<usize>)>>,
    block_at: Mutex<Option<usize>>,
    inbound: Mutex<Option<(Vec<u8>, usize, SocketAddr)>>,
}

impl AsyncUdpSocket for Wire {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unreachable!()
    }

    fn try_send(&self, tx: &Transmit) -> io::Result<()> {
        let mut sent = self.sent.lock();
        if self.block_at.lock().take_if(|at| *at == sent.len()).is_some() {
            return Err(ErrorKind::WouldBlock.into());
        }
        sent.push((tx.contents.to_vec(), tx.segment_size));
        Ok(())
    }

    fn poll_recv(
        &self, _: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some((data, stride, addr)) = self.inbound.lock().take() else {
            return Poll::Pending;
        };
        bufs[0][..data.len()].copy_from_slice(&data);
        meta[0] = RecvMeta {
            addr, len: data.len(), stride, ..Default::default()
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(tx(&[]).destination)
    }
}

#[test]
fn mixed_gso_resumes_after_partial_write() {
    let wire = Arc::new(Wire::default());
    let gecko = Gecko::new(wire.clone(), tx(&[]).destination, &config()).unwrap();
    let mut data = vec![0x41; 3600];
    fn batch(contents: &[u8]) -> Transmit<'_> {
        Transmit { segment_size: Some(1200), ..tx(contents) }
    }
    gecko.try_send(&batch(&data)).unwrap();
    assert_eq!(wire.sent.lock().pop().unwrap(), (data.clone(), Some(1200)));
    data[1200] = 0xc0;
    *wire.block_at.lock() = Some(2);
    let transmit = batch(&data);
    assert_eq!(gecko.try_send(&transmit).unwrap_err().kind(), ErrorKind::WouldBlock);
    gecko.try_send(&transmit).unwrap();
    let sent = wire.sent.lock();
    assert_eq!(sent.first().unwrap().0, &data[..1200]);
    assert_eq!(sent.last().unwrap().0, &data[2400..]);
    let frames = &sent[1..sent.len() - 1];
    assert!((2..=8).contains(&frames.len()));
    let mut restored = Vec::new();
    for (i, (frame, segment)) in frames.iter().enumerate() {
        assert!(segment.is_none());
        assert!((512..=1200).contains(&(frame.len() + 8)));
        assert_eq!(frame[0], 0x80);
        assert_eq!(frame[1], frames[0].0[1]);
        assert_eq!(frame[2] as usize, (i << 4) | frames.len());
        let pad = u16::from_be_bytes([frame[3], frame[4]]) as usize;
        restored.extend_from_slice(&frame[5 + pad..]);
    }
    assert_eq!(restored, &data[1200..2400]);
}

#[test]
fn mixed_gro_preserves_order_and_drains_overflow() {
    let wire = Arc::new(Wire::default());
    let gecko = Gecko::new(wire.clone(), tx(&[]).destination, &config()).unwrap();
    let last = [128, 1, 0x12, 0, 1, 0, 3, 4];
    let first = [128, 1, 0x02, 0, 0, 192, 1, 2];
    let short = [64; 8];
    let data = [last, last, short, first, short].concat();
    *wire.inbound.lock() = Some((data, 8, tx(&[]).destination));
    let mut buf = [0; 128];
    let mut meta = [RecvMeta::default()];
    let mut cx = Context::from_waker(Waker::noop());
    for expected in [&short[..], &[192, 1, 2, 3, 4], &short[..]] {
        let result = gecko.poll_recv(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut meta);
        assert!(matches!(result, Poll::Ready(Ok(1))));
        assert_eq!(meta[0].stride, expected.len());
        assert_eq!(&buf[..meta[0].len], expected);
    }
}

#[test]
fn fixed_padding_and_oversized_chunks() {
    let data = [0xc0; 1200];
    for size in [100, 2048] {
        let wire = Arc::new(Wire::default());
        let cfg = GeckoObfs::new(b"test".to_vec(), Some(size), Some(size)).unwrap();
        let gecko = Gecko::new(wire.clone(), tx(&[]).destination, &cfg).unwrap();
        assert!(gecko.max_receive_segments() >= 2);
        gecko.try_send(&tx(&data)).unwrap();
        let mut restored = Vec::new();
        for (frame, _) in wire.sent.lock().iter() {
            let pad = u16::from_be_bytes([frame[3], frame[4]]) as usize;
            if size == 100 {
                assert_eq!(pad, 0);
            } else {
                assert_eq!(frame.len() + 8, size as usize);
            }
            restored.extend_from_slice(&frame[HEADER + pad..]);
        }
        assert_eq!(restored, data);
    }
}

#[test]
fn checks_peer_and_restores_quinn_address() {
    let v4 = tx(&[]).destination;
    let mapped = "[::ffff:127.0.0.1]:443".parse().unwrap();
    let v6 = "[fe80::1]:443".parse().unwrap();
    let scoped = SocketAddr::V6(SocketAddrV6::new(
        "fe80::1".parse().unwrap(), 443, 12, 3,
    ));
    for (peer, source) in [(v4, mapped), (mapped, v4), (v6, scoped)] {
        let wire = Arc::new(Wire::default());
        let gecko = Gecko::new(wire.clone(), peer, &config()).unwrap();
        let mut buf = [0; 64];
        let mut meta = [RecvMeta::default()];
        let mut cx = Context::from_waker(Waker::noop());
        let mut wrong_port = source;
        wrong_port.set_port(444);
        for addr in ["127.0.0.2:443".parse().unwrap(), wrong_port, source] {
            let frames = vec![128, 1, 2, 0, 0, 192, 128, 1, 0x12, 0, 0, 1];
            *wire.inbound.lock() = Some((frames, 6, addr));
            let result = gecko.poll_recv(
                &mut cx, &mut [IoSliceMut::new(&mut buf)], &mut meta,
            );
            if addr == source {
                assert!(matches!(result, Poll::Ready(Ok(1))));
                assert_eq!(meta[0].addr, peer);
                assert_eq!(&buf[..meta[0].len], &[192, 1]);
            } else {
                assert!(result.is_pending());
            }
        }
    }
}

#[test]
fn empty_slots_and_oversized_queued_packet() {
    let wire = Arc::new(Wire::default());
    let peer = tx(&[]).destination;
    let gecko = Gecko::new(wire.clone(), peer, &config()).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let mut meta = [RecvMeta::default()];
    let mut buf = [0; 64];
    let mut slots = [IoSliceMut::new(&mut buf)];
    assert!(matches!(gecko.poll_recv(&mut cx, &mut [], &mut meta), Poll::Ready(Ok(0))));
    assert!(matches!(gecko.poll_recv(&mut cx, &mut slots, &mut []), Poll::Ready(Ok(0))));
    // One incomplete fragment forces the two short packets into separate slots.
    let data = [[128, 1, 2, 0, 0, 192], [64; 6], [65; 6]].concat();
    *wire.inbound.lock() = Some((data, 6, peer));
    assert!(matches!(
        gecko.poll_recv(&mut cx, &mut slots, &mut meta), Poll::Ready(Ok(1))
    ));
    let mut tiny = [0; 3];
    let mut slots = [IoSliceMut::new(&mut tiny)];
    assert!(gecko.poll_recv(&mut cx, &mut slots, &mut meta).is_pending());
}
