use super::*;

#[tokio::test]
async fn zero_limit_does_not_consume_an_empty_datagram() {
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender
        .send_to(b"", receiver.local_addr().unwrap())
        .await
        .unwrap();
    assert_eq!(
        recv_batch(&receiver, 0, |_, _| panic!("unexpected packet")).unwrap(),
        0
    );
    loop {
        receiver.readable().await.unwrap();
        match recv_batch(&receiver, MAX_RECV_BATCH + 1, |data, address| {
            assert!(data.is_empty());
            assert_eq!(address, sender.local_addr().unwrap());
        }) {
            Ok(count) => {
                assert_eq!(count, 1);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => panic!("receive failed: {err}"),
        }
    }
}

#[tokio::test]
async fn receive_batch_preserves_boundaries_senders_and_empty_packets() {
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = receiver.local_addr().unwrap();
    let first_addr = first.local_addr().unwrap();
    let second_addr = second.local_addr().unwrap();
    for (sender, data) in [
        (&first, &b"one"[..]),
        (&second, &b"three"[..]),
        (&first, &b""[..]),
    ] {
        sender.send_to(data, destination).await.unwrap();
    }
    let mut packets = Vec::new();
    while packets.len() < 3 {
        receiver.readable().await.unwrap();
        match recv_batch(&receiver, 2, |data, addr| {
            packets.push((data, addr))
        }) {
            Ok(count) => assert!(count <= 2),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => panic!("receive failed: {err}"),
        }
    }
    assert_eq!(
        packets,
        vec![
            (Bytes::from_static(b"one"), first_addr),
            (Bytes::from_static(b"three"), second_addr),
            (Bytes::new(), first_addr),
        ]
    );
    // Reusing scratch for another batch must not overwrite queued packets.
    second.send_to(b"replacement", destination).await.unwrap();
    loop {
        receiver.readable().await.unwrap();
        match recv_batch(&receiver, 1, |_, _| {}) {
            Ok(1) => break,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => (),
            other => panic!("unexpected receive result: {other:?}"),
        }
    }
    assert_eq!(packets[0].0.as_ref(), b"one");
    assert_eq!(packets[1].0.as_ref(), b"three");
    assert!(packets[2].0.is_empty());
}

#[test]
fn pack_mixed_packets_preserves_order_and_bounds_retained_storage() {
    let addr = SocketAddr::from(([127, 0, 0, 1], 53));
    let small = INDEPENDENT_PACKET_THRESHOLD;
    let lengths = [small, small + 1, 0, small, small, small, small, small, small, small, 1];
    let input: Vec<_> = lengths.iter().enumerate().map(|(i, &n)| vec![i as u8; n]).collect();
    let packets: Vec<_> = lengths.iter().enumerate()
        .map(|(i, &n)| Some((i, n, addr, None))).collect();
    let mut received = Vec::new();
    pack_payloads(&packets, small * 8 + 1, |i, len| &input[i][..len], |i, data, src| {
        assert_eq!(i, received.len());
        assert_eq!(src, addr);
        assert_eq!(data.as_ref(), input[i]);
        received.push(data);
    });
    assert_eq!(received.len(), input.len());
    assert_eq!(received[0].as_ptr().wrapping_add(small), received[3].as_ptr());
    // The large packet and the second slab each have a sole owner even
    // while all the first slab's slices are still alive.
    assert!(received.pop().unwrap().try_into_mut().is_ok());
    assert!(received.remove(1).try_into_mut().is_ok());
    assert!(received.remove(0).try_into_mut().is_err());
}
