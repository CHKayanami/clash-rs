use super::*;
use bytes::Bytes;
use futures::{StreamExt, future::poll_fn, task::noop_waker_ref};
use tokio::{io::{AsyncReadExt, duplex}, time::{Duration, timeout}};

fn packet(host: &str, data: &'static [u8]) -> UdpPacket {
    UdpPacket::new(Bytes::from_static(data), SocksAddr::any_ipv4(),
        SocksAddr::try_from((host, 53)).unwrap())
}

#[tokio::test]
async fn batch_preserves_addresses_and_empty_packets_under_backpressure() {
    timeout(Duration::from_secs(3), async {
        let (writer, reader) = duplex(3);
        let mut sender = OutboundDatagramTrojan::new(AnyStream::new(writer));
        let mut receiver = OutboundDatagramTrojan::new(AnyStream::new(reader));
        let expected = [packet("1.1.1.1", b"one"), packet("example.org", b""),
            packet("::1", b"three")];
        let mut batch = PacketBatch::default();
        for packet in &expected { batch.push(packet.clone()).unwrap(); }
        let send = poll_fn(|cx| sender.poll_send_batch(cx, &mut batch));
        let receive = async {
            for expected in &expected {
                let received = receiver.next().await.unwrap();
                assert_eq!(received.data, expected.data);
                assert_eq!(received.src_addr, expected.dst_addr);
            }
        };
        let (result, ()) = tokio::join!(send, receive);
        assert_eq!(result.sent, 3);
        assert!(result.error.is_none());
    }).await.unwrap();
}

#[tokio::test]
async fn invalid_packet_commits_prefix_and_preserves_suffix() {
    for host in ["".to_owned(), "x".repeat(256)] {
        let (writer, mut reader) = duplex(128);
        let mut sender = OutboundDatagramTrojan::new(AnyStream::new(writer));
        let mut batch = PacketBatch::default();
        batch.push(packet("1.1.1.1", b"one")).unwrap();
        batch.push(UdpPacket { dst_addr: SocksAddr::Domain(host.into(), 53), ..Default::default() }).unwrap();
        batch.push(packet("1.1.1.1", b"end")).unwrap();
        let result = poll_fn(|cx| sender.poll_send_batch(cx, &mut batch)).await;
        assert_eq!(result.sent, 1);
        assert_eq!(result.error.unwrap().kind(), io::ErrorKind::InvalidInput);
        batch.complete();
        batch.complete();
        let result = poll_fn(|cx| sender.poll_send_batch(cx, &mut batch)).await;
        assert_eq!(result.sent, 1);
        assert!(result.error.is_none());
        let mut wire = [0; 28];
        reader.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire, b"\x01\x01\x01\x01\x01\x00\x35\x00\x03\r\none\x01\x01\x01\x01\x01\x00\x35\x00\x03\r\nend");
    }
}

#[tokio::test]
async fn single_batch_resumes_after_append_without_resubmitting_packet() {
    timeout(Duration::from_secs(3), async {
        let (writer, reader) = duplex(1);
        let mut sender = OutboundDatagramTrojan::new(AnyStream::new(writer));
        let mut receiver = OutboundDatagramTrojan::new(AnyStream::new(reader));
        let mut batch = PacketBatch::default();
        batch.push(packet("1.1.1.1", b"one")).unwrap();
        let mut cx = Context::from_waker(noop_waker_ref());
        assert!(sender.poll_send_batch(&mut cx, &mut batch).is_pending());
        assert!(sender.poll_send_batch(&mut cx, &mut batch).is_pending());
        assert!(batch.is_flushing());
        batch.push(packet("example.org", b"two")).unwrap();
        for expected in [b"one", b"two"] {
            let send = poll_fn(|cx| sender.poll_send_batch(cx, &mut batch));
            let (result, received) = tokio::join!(send, receiver.next());
            assert_eq!(result.sent, 1);
            assert!(result.error.is_none());
            assert_eq!(received.unwrap().data, expected[..]);
            batch.complete();
        }
        assert!(batch.is_empty());
    }).await.unwrap();
}

#[tokio::test]
async fn oversized_single_batch_is_rejected_before_writing() {
    let (writer, mut reader) = duplex(128);
    let mut sender = OutboundDatagramTrojan::new(AnyStream::new(writer));
    let mut batch = PacketBatch::default();
    let mut oversized = packet("1.1.1.1", b"");
    oversized.data = Bytes::from(vec![0; u16::MAX as usize + 1]);
    batch.push(oversized).unwrap();
    let result = poll_fn(|cx| sender.poll_send_batch(cx, &mut batch)).await;
    assert_eq!(result.sent, 0);
    assert_eq!(result.error.unwrap().kind(), io::ErrorKind::InvalidInput);
    drop(sender);
    let mut wire = Vec::new();
    reader.read_to_end(&mut wire).await.unwrap();
    assert!(wire.is_empty());
}

#[tokio::test]
async fn batch_receive_drains_complete_frames_with_independent_payloads() {
    let (writer, reader) = duplex(1024);
    let mut sender = OutboundDatagramTrojan::new(AnyStream::new(writer));
    let mut receiver = OutboundDatagramTrojan::new(AnyStream::new(reader));
    let expected = [packet("1.1.1.1", b"one"), packet("example.org", b""),
        packet("::1", b"three")];
    let mut batch = PacketBatch::default();
    for packet in &expected { batch.push(packet.clone()).unwrap(); }
    let result = poll_fn(|cx| sender.poll_send_batch(cx, &mut batch)).await;
    assert_eq!(result.sent, 3);
    assert!(result.error.is_none());
    let mut received = Vec::new();
    assert!(poll_fn(|cx| receiver.poll_recv_batch(cx, &mut received)).await.is_some());
    assert_eq!(received.len(), expected.len());
    for (received, expected) in received.iter().zip(&expected) {
        assert_eq!(received.data, expected.data);
        assert_eq!(received.src_addr, expected.dst_addr);
    }
}

#[tokio::test]
async fn maximum_single_packet_does_not_pin_large_buffer_for_next_packet() {
    use futures::SinkExt;

    timeout(Duration::from_secs(3), async {
        let (writer, reader) = duplex(997);
        let mut sender = OutboundDatagramTrojan::new(AnyStream::new(writer));
        let mut receiver = OutboundDatagramTrojan::new(AnyStream::new(reader));
        let mut large = packet("example.org", b"");
        large.data = Bytes::from(vec![0x5a; u16::MAX as usize]);
        let send = async {
            sender.send(large.clone()).await.unwrap();
            sender.send(packet("::1", b"tail")).await.unwrap();
        };
        let receive = async {
            let first = receiver.next().await.unwrap();
            assert_eq!(first.src_addr, large.dst_addr);
            assert_eq!(receiver.window, INITIAL_BUFFER_SIZE);
            assert_eq!(receiver.read_buf.capacity(), 0);
            assert_eq!(receiver.next().await.unwrap().data, b"tail"[..]);
            assert_eq!(first.data, large.data);
        };
        tokio::join!(send, receive);
    }).await.unwrap();
}

#[tokio::test]
async fn invalid_headers_fail_before_waiting_for_large_payload() {
    use tokio::io::AsyncWriteExt;

    for header in [
        &b"\x03\x00\x00\x35\xff\xff\r\n"[..],
        &b"\x03\x01\xff\0\x35\xff\xff\r\n"[..],
        &b"\x01\x01\x01\x01\x01\0\x35\xff\xffxx"[..],
    ] {
        assert!(matches!(
            parse_packet(header),
            Err(err) if err.kind() == io::ErrorKind::InvalidData
        ));
        let (mut writer, reader) = duplex(64);
        let mut receiver = OutboundDatagramTrojan::new(AnyStream::new(reader));
        writer.write_all(header).await.unwrap();
        assert!(timeout(Duration::from_secs(1), receiver.next()).await.unwrap().is_none());
        assert_eq!(receiver.read_buf.capacity(), 0);
    }
}

#[tokio::test]
async fn truncated_large_frame_releases_read_buffer_at_eof() {
    use futures::poll;
    use tokio::io::AsyncWriteExt;

    let (mut writer, reader) = duplex(64);
    let mut receiver = OutboundDatagramTrojan::new(AnyStream::new(reader));
    writer.write_all(b"\x01\x7f\0\0\x01\0\x35\xff\xff\r\nx").await.unwrap();
    assert!(poll!(receiver.next()).is_pending());
    assert!(receiver.read_buf.capacity() > MAX_WINDOW);
    drop(writer);
    assert!(receiver.next().await.is_none());
    assert_eq!(receiver.read_buf.capacity(), 0);
    assert!(receiver.next().await.is_none());
}
