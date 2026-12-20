use super::*;
use super::super::super::frame::{SessionStatus, decode_xudp_frame_from_buf};
use bytes::{Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    sync::Notify,
    time::{Duration, timeout},
};

#[tokio::test]
async fn test_xudp_session_ids_skip_zero_and_live_ids_after_wrap() {
    let (client, _server) = duplex(32);
    let carrier = XudpCarrier::new(AnyStream::new(client), 1, 4);
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let first = carrier.open_child(target.clone()).unwrap();
    assert_eq!(first.session_id, 1);

    carrier.sessions.write().next_id = u16::MAX;
    let last = carrier.open_child(target.clone()).unwrap();
    let wrapped = carrier.open_child(target).unwrap();
    assert_eq!(last.session_id, u16::MAX);
    assert_eq!(wrapped.session_id, 2);
    assert_eq!(carrier.sessions.read().children.len(), 3);
}

#[tokio::test]
async fn test_xudp_reads_while_carrier_write_is_blocked() {
    timeout(Duration::from_secs(2), async {
        let (client, mut server) = duplex(32);
        let carrier = XudpCarrier::new(AnyStream::new(client), 1, 4);
        let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
        let mut child = carrier.open_child(target.clone()).unwrap();
        child
            .send(UdpPacket {
                data: Bytes::from(vec![0; 512]),
                dst_addr: target,
                ..Default::default()
            })
            .await
            .unwrap();

        // Read one byte to confirm the writer started, then leave it blocked.
        server.read_u8().await.unwrap();
        let reply =
            XudpFrame::encode_data_frame(child.session_id, false, None, b"reply")
                .unwrap();
        server.write_all(&reply).await.unwrap();
        assert_eq!(child.next().await.unwrap().data, b"reply"[..]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn writer_failure_closes_children_and_releases_transport() {
    let dropped = Arc::new(Notify::new());
    let stream = AnyStream::Dynamic(Box::new(FailedWriter(dropped.clone())));
    let carrier = XudpCarrier::new(stream, 1, 8);
    let target: SocksAddr = "1.1.1.1:443".parse().unwrap();
    let mut child = carrier.open_child(target.clone()).unwrap();
    child
        .send(UdpPacket {
            data: Bytes::from_static(b"query"),
            src_addr: SocksAddr::any_ipv4(),
            dst_addr: target.clone(),
            inbound_user: None,
        })
        .await
        .unwrap();
    let packet = timeout(Duration::from_secs(1), child.next()).await.unwrap();
    assert!(packet.is_none());
    timeout(Duration::from_secs(1), dropped.notified())
        .await
        .unwrap();
    assert!(carrier.is_closed());
    assert!(carrier.open_child(target).is_err());
}

#[tokio::test]
async fn reader_eof_cancels_waiting_writer() {
    let (client, mut server) = duplex(1024);
    let carrier = XudpCarrier::new(AnyStream::new(client), 1, 8);
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let mut child = carrier.open_child(target).unwrap();
    server.shutdown().await.unwrap();
    let packet = timeout(Duration::from_secs(1), child.next()).await.unwrap();
    assert!(packet.is_none());
    let mut buf = [0; 1];
    let read = timeout(Duration::from_secs(1), server.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0);
    assert!(carrier.is_closed());
}

#[tokio::test]
async fn test_xudp_pool_multiplexing_and_graceful_end() {
    let (client_stream, mut server_stream) = duplex(64 * 1024);
    let pool = XudpPool::new(2, 64);

    let target1: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let target2: SocksAddr = "8.8.8.8:53".parse().unwrap();

    let client_holder =
        Arc::new(tokio::sync::Mutex::new(Some(AnyStream::new(client_stream))));
    let client_holder_clone = client_holder.clone();

    // 1. Open child 1
    let mut dgram1 = pool
        .open_stream(&target1, move || {
            let holder = client_holder_clone.clone();
            async move {
                let mut guard = holder.lock().await;
                guard
                    .take()
                    .ok_or_else(|| io::Error::other("stream already used"))
            }
        })
        .await
        .expect("open child 1");

    // 2. Open child 2 (should reuse the carrier)
    let mut dgram2 = pool
        .open_stream(&target2, || async {
            panic!("should not dial new carrier")
        })
        .await
        .expect("open child 2");

    // 3. Child 1 sends a packet
    let pkt1 = UdpPacket {
        data: Bytes::from_static(b"dns query 1"),
        src_addr: SocksAddr::any_ipv4(),
        dst_addr: target1.clone(),
        inbound_user: None,
    };
    dgram1.send(pkt1).await.expect("send pkt1");

    // Server reads frame 1
    let mut s_buf = BytesMut::with_capacity(4096);
    let mut frame1 = None;
    while frame1.is_none() {
        server_stream.read_buf(&mut s_buf).await.expect("read");
        frame1 = decode_xudp_frame_from_buf(&mut s_buf).expect("decode");
    }
    let frame1 = frame1.unwrap();
    assert_eq!(frame1.status, SessionStatus::New);
    assert_eq!(frame1.payload.unwrap().as_ref(), b"dns query 1");
    let session_id_1 = frame1.session_id;

    // 4. Child 2 sends a packet
    let pkt2 = UdpPacket {
        data: Bytes::from_static(b"dns query 2"),
        src_addr: SocksAddr::any_ipv4(),
        dst_addr: target2.clone(),
        inbound_user: None,
    };
    dgram2.send(pkt2).await.expect("send pkt2");

    // Server reads frame 2
    let mut frame2 = None;
    while frame2.is_none() {
        server_stream.read_buf(&mut s_buf).await.expect("read");
        frame2 = decode_xudp_frame_from_buf(&mut s_buf).expect("decode");
    }
    let frame2 = frame2.unwrap();
    assert_eq!(frame2.status, SessionStatus::New);
    assert_eq!(frame2.payload.unwrap().as_ref(), b"dns query 2");
    let session_id_2 = frame2.session_id;
    assert_ne!(
        session_id_1, session_id_2,
        "sessions must have different IDs"
    );

    // 5. Server replies to child 1
    let reply1 = XudpFrame::encode_data_frame(
        session_id_1,
        false,
        None,
        b"dns response 1",
    )
    .unwrap();
    server_stream.write_all(&reply1).await.unwrap();

    let resp_pkt1 = dgram1.next().await.expect("dgram1 recv reply");
    assert_eq!(resp_pkt1.data.as_ref(), b"dns response 1");

    // 6. Drop child 1 -> Server should receive END frame for session 1
    drop(dgram1);
    let mut end_frame = None;
    while end_frame.is_none() {
        server_stream.read_buf(&mut s_buf).await.expect("read");
        end_frame = decode_xudp_frame_from_buf(&mut s_buf).expect("decode");
    }
    let end_frame = end_frame.unwrap();
    assert_eq!(end_frame.session_id, session_id_1);
    assert_eq!(end_frame.status, SessionStatus::End);

    // 7. Child 2 should still be able to communicate
    let reply2 = XudpFrame::encode_data_frame(
        session_id_2,
        false,
        None,
        b"dns response 2",
    )
    .unwrap();
    server_stream.write_all(&reply2).await.unwrap();

    let resp_pkt2 = dgram2.next().await.expect("dgram2 recv reply");
    assert_eq!(resp_pkt2.data.as_ref(), b"dns response 2");
}

#[tokio::test]
async fn test_xudp_poll_close_and_drop_send_end_frame_under_pressure() {
    let (client_stream, mut server_stream) = duplex(64 * 1024);
    let carrier = XudpCarrier::new(AnyStream::new(client_stream), 1, 10);
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();

    // 1. Test poll_close sends End frame
    let mut dgram1 = carrier.open_child(target.clone()).unwrap();
    let sid1 = dgram1.session_id;
    dgram1.close().await.unwrap();

    // Server should receive End frame for sid1
    let mut buf = vec![0u8; 1024];
    let n = server_stream.read(&mut buf).await.unwrap();
    let frame = decode_xudp_frame_from_buf(&mut BytesMut::from(&buf[..n]))
        .unwrap()
        .unwrap();
    assert_eq!(frame.session_id, sid1);
    assert_eq!(frame.status, SessionStatus::End);

    // 2. Test Drop sends End frame even if writer queue was temporarily full
    let dgram2 = carrier.open_child(target.clone()).unwrap();
    let sid2 = dgram2.session_id;

    // Fill writer_tx capacity (WRITER_QUEUE_CAPACITY is 256)
    let tx = carrier.writer_tx.clone();
    while tx.try_send(OutgoingFrame::End(999)).is_ok() {}

    // Dropping dgram2 while channel is full: must spawn background send and eventually deliver
    drop(dgram2);

    let mut received_sid2_end = false;
    let mut read_buf = BytesMut::new();
    let mut temp = [0u8; 4096];

    let start = tokio::time::Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        if let Ok(Ok(n)) =
            timeout(Duration::from_millis(100), server_stream.read(&mut temp)).await
            && n > 0
        {
            read_buf.extend_from_slice(&temp[..n]);
            while let Ok(Some(f)) = decode_xudp_frame_from_buf(&mut read_buf) {
                if f.session_id == sid2 && f.status == SessionStatus::End {
                    received_sid2_end = true;
                    break;
                }
            }
            if received_sid2_end {
                break;
            }
        }
    }

    assert!(
        received_sid2_end,
        "End frame for sid2 must be delivered even when dropped under queue pressure"
    );
}

#[tokio::test]
async fn test_xudp_drop_with_pending_data_sends_both_data_and_end_frame() {
    let (client_stream, mut server_stream) = duplex(64 * 1024);
    let carrier = XudpCarrier::new(AnyStream::new(client_stream), 1, 10);
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();

    let mut dgram = carrier.open_child(target.clone()).unwrap();
    let sid = dgram.session_id;

    // Queue a packet via start_send without flushing
    let pkt = UdpPacket {
        data: Bytes::from_static(b"hello-before-drop"),
        src_addr: SocksAddr::any_ipv4(),
        dst_addr: target.clone(),
        inbound_user: None,
    };
    Pin::new(&mut dgram).start_send(pkt).unwrap();

    // Dropping dgram must send both the pending data frame AND the End frame
    drop(dgram);

    let mut read_buf = BytesMut::new();
    let mut temp = [0u8; 1024];

    let mut received_data = false;
    let mut received_end = false;

    let start = tokio::time::Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        if let Ok(Ok(n)) =
            timeout(Duration::from_millis(100), server_stream.read(&mut temp)).await
            && n > 0
        {
            read_buf.extend_from_slice(&temp[..n]);
            while let Ok(Some(f)) = decode_xudp_frame_from_buf(&mut read_buf) {
                if f.session_id == sid {
                    if matches!(f.status, SessionStatus::New | SessionStatus::Keep)
                        && f.payload.as_deref() == Some(&b"hello-before-drop"[..])
                    {
                        received_data = true;
                    } else if f.status == SessionStatus::End {
                        received_end = true;
                    }
                }
            }
            if received_data && received_end {
                break;
            }
        }
    }

    assert!(received_data, "pending data frame must be delivered on drop");
    assert!(received_end, "End frame must be delivered on drop");
}

#[tokio::test]
async fn test_xudp_send_after_close_rejected() {
    let (client_stream, _server_stream) = duplex(64 * 1024);
    let carrier = XudpCarrier::new(AnyStream::new(client_stream), 1, 10);
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();

    let mut dgram = carrier.open_child(target.clone()).unwrap();
    dgram.close().await.unwrap();

    // After close, start_send and poll_ready must return BrokenPipe
    let waker = futures::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(Pin::new(&mut dgram).poll_ready(&mut cx).is_ready());
    match Pin::new(&mut dgram).poll_ready(&mut cx) {
        Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::BrokenPipe),
        other => panic!("expected BrokenPipe, got {:?}", other),
    }

    let pkt = UdpPacket {
        data: Bytes::from_static(b"fail"),
        src_addr: SocksAddr::any_ipv4(),
        dst_addr: target,
        inbound_user: None,
    };
    let send_res = Pin::new(&mut dgram).start_send(pkt);
    assert!(send_res.is_err());
    assert_eq!(send_res.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
}
