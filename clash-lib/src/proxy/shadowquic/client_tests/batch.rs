use std::{pin::pin, task::Poll};
use super::*;
use futures::{SinkExt, future::poll_fn};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::proxy::{
    AnyOutboundDatagram,
    datagram::batch::{DatagramBatch, PacketBatch},
    shadowquic::{UdpSessionWrapper, compat::UploadSender},
};

#[tokio::test]
async fn batch_submission_keeps_prefix_and_payload_ownership() {
    let (sender, mut outgoing) = mpsc::channel(2);
    let (_incoming, receiver) = mpsc::channel(2);
    let mut wrapper = UdpSessionWrapper::new(
        UploadSender::stream(sender), receiver, "127.0.0.1:1000".parse().unwrap(), CancellationToken::new(),
    );
    let mut batch = PacketBatch::default();
    let data = Bytes::from_static(b"payload");
    let original = data.as_ptr();
    for port in 1..=3 {
        batch.push(UdpPacket {
            data: data.clone(),
            dst_addr: SocksAddr::from((Ipv4Addr::LOCALHOST, port)),
            ..Default::default()
        }).unwrap();
    }
    let result = poll_fn(|cx| wrapper.poll_send_batch(cx, &mut batch)).await;
    assert_eq!(result.sent, 2);
    assert!(result.error.is_none());
    for port in 1..=2 {
        batch.complete();
        let packet = outgoing.recv().await.unwrap();
        assert_eq!(packet.dst_addr.port(), port);
        assert_eq!(packet.data.as_ptr(), original);
    }
    let result = poll_fn(|cx| wrapper.poll_send_batch(cx, &mut batch)).await;
    assert_eq!(result.sent, 1);
    assert_eq!(outgoing.recv().await.unwrap().dst_addr.port(), 3);
    assert!(AnyOutboundDatagram::new(wrapper).supports_multi_target());
}

#[tokio::test]
async fn invalid_packet_fails_without_closing_a_valid_association() {
    let (sender, mut outgoing) = mpsc::channel(2);
    let (_incoming, receiver) = mpsc::channel(2);
    let mut wrapper = UdpSessionWrapper::new(
        UploadSender::stream(sender), receiver, "127.0.0.1:1000".parse().unwrap(), CancellationToken::new(),
    );
    for packet in [
        UdpPacket { data: Bytes::from(vec![0; 65536]), ..Default::default() },
        UdpPacket { dst_addr: SocksAddr::Domain("a".repeat(256).into(), 53),
            ..Default::default() },
    ] {
        assert_eq!(wrapper.send(packet).await.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert!(outgoing.try_recv().is_err());
    }
    wrapper.send(UdpPacket::default()).await.unwrap();
    assert!(outgoing.recv().await.unwrap().data.is_empty());
}

#[tokio::test]
async fn batch_receive_preserves_source_and_local_addresses() {
    let (sender, _outgoing) = mpsc::channel(2);
    let (incoming, receiver) = mpsc::channel(2);
    let local: SocksAddr = "127.0.0.1:1000".parse().unwrap();
    let mut wrapper = UdpSessionWrapper::new(
        UploadSender::stream(sender), receiver, local.clone(), CancellationToken::new(),
    );
    let remote = [SocksAddr::Domain("batch.test".into(), 53), local.clone()];
    for addr in &remote {
        incoming.try_send((Bytes::from_static(b"reply"), addr.clone())).unwrap();
    }
    drop(incoming);

    let mut packets = Vec::new();
    assert_eq!(poll_fn(|cx| wrapper.poll_recv_batch(cx, &mut packets)).await, Some(()));
    assert_eq!(packets.len(), remote.len());
    for (packet, addr) in packets.drain(..).zip(remote) {
        assert_eq!(packet.src_addr, addr);
        assert_eq!(packet.dst_addr, local);
        assert_eq!(packet.data.as_ref(), b"reply");
    }
    assert_eq!(poll_fn(|cx| wrapper.poll_recv_batch(cx, &mut packets)).await, None);
}

#[tokio::test]
async fn direct_batch_resumes_registration_and_retains_suffix_after_mtu_error() {
    timeout(DEADLINE, async {
        let server = server_with_transport(true, |transport| {
            transport.stream_receive_window(16u32.into());
        });
        let (_endpoint, conn, peer) = connect(&server).await;
        let client = ClientConnection::new(conn);
        let local: SocksAddr = "0.0.0.0:0".parse().unwrap();
        let (sender, receiver) = client.associate(local.clone(), false).await.unwrap();
        assert!(matches!(sender, UploadSender::Direct(_)));
        assert_eq!(receiver.max_capacity(), 256);
        let mut wrapper = UdpSessionWrapper::new(
            sender, receiver, local.clone(), CancellationToken::new(),
        );
        let target = SocksAddr::Domain("registration-needs-more-credit.test".into(), 53);
        let mut batch = PacketBatch::default();
        for len in [1, 2, 3, 4096, 4] {
            batch.push(UdpPacket {
                dst_addr: target.clone(), data: Bytes::from(vec![0; len]),
                ..Default::default()
            }).unwrap();
        }
        // The request and registration cannot both fit until the peer reads.
        poll_fn(|cx| {
            assert!(wrapper.poll_send_batch(cx, &mut batch).is_pending());
            Poll::Ready(())
        }).await;
        let (_control, mut recv) = peer.accept_bi().await.unwrap();
        let (first, id) = tokio::join!(
            poll_fn(|cx| wrapper.poll_send_batch(cx, &mut batch)),
            async {
                assert_eq!(recv.read_u8().await.unwrap(), 0x03);
                assert_eq!(SocksAddr::read_from(&mut recv).await.unwrap(), local);
                assert_eq!(SocksAddr::read_from(&mut recv).await.unwrap(), target);
                recv.read_u16().await.unwrap()
            },
        );
        assert_eq!(first.sent, 1);
        batch.complete();
        let result = poll_fn(|cx| wrapper.poll_send_batch(cx, &mut batch)).await;
        assert_eq!(result.sent, 2);
        assert!(!result.fatal);
        assert_eq!(result.error.unwrap().kind(), io::ErrorKind::InvalidInput);
        for _ in 0..=result.sent { batch.complete(); }
        let result = poll_fn(|cx| wrapper.poll_send_batch(cx, &mut batch)).await;
        assert_eq!(result.sent, 1);
        let mut lengths = [0; 4];
        for len in &mut lengths {
            let data = peer.read_datagram().await.unwrap();
            assert_eq!(&data[..2], &id.to_be_bytes());
            *len = data.len() - 2;
        }
        lengths.sort_unstable();
        assert_eq!(lengths, [1, 2, 3, 4]);
        wrapper.close().await.unwrap();
        assert!(recv.read_to_end(0).await.unwrap().is_empty());
        assert!(wrapper.send(UdpPacket::default()).await.is_err());
    }).await.unwrap();
}

#[tokio::test]
async fn peer_close_wakes_blocked_registration() {
    blocked_registration(true).await;
}

#[tokio::test]
async fn receiver_close_wakes_blocked_registration() {
    blocked_registration(false).await;
}

async fn blocked_registration(close_peer: bool) {
    timeout(DEADLINE, async {
        let server = server_with_transport(true, |transport| {
            transport.stream_receive_window(16u32.into());
        });
        let (_endpoint, conn, peer) = connect(&server).await;
        let client = ClientConnection::new(conn);
        let (mut sender, mut receiver) = client.associate(
            "0.0.0.0:0".parse().unwrap(), false,
        ).await.unwrap();
        let (mut control, _recv) = peer.accept_bi().await.unwrap();
        let data = Bytes::from(vec![42; 256]);
        sender.feed(UdpPacket {
            dst_addr: SocksAddr::Domain("blocked-registration.test".into(), 53),
            data: data.clone(),
            ..Default::default()
        }).await.unwrap();
        let mut first_poll = true;
        let mut flush = pin!(sender.flush());
        // Trigger close on the first Pending poll and wait for a real wakeup.
        let result = poll_fn(|cx| {
            let result = flush.as_mut().poll(cx);
            if first_poll {
                assert!(result.is_pending());
                if close_peer { control.finish().unwrap(); } else { receiver.close(); }
                first_poll = false;
            }
            result
        }).await;
        assert!(result.is_err());
        assert!(data.is_unique());
        assert!(peer.close_reason().is_none());
    }).await.unwrap();
}
