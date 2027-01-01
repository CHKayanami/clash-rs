use super::*;
use crate::proxy::datagram::ChannelDatagram;
use tokio::{sync::mpsc, task::yield_now, time::timeout};

const RESERVED: [u8; 3] = [5, 6, 7];

fn clear_reserved(packet: UdpPacket) -> Bytes {
    let mut data = BytesMut::from(packet.data);
    assert_eq!(data[1..4], RESERVED);
    data[1..4].fill(0);
    data.freeze()
}

fn ipv4_packet(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
    let mut packet = vec![0; 28];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet[24..26].copy_from_slice(&8_u16.to_be_bytes());
    packet
}

#[tokio::test]
async fn handshake_drains_queued_packets_and_backpressure_is_bidirectional() {
    timeout(Duration::from_secs(3), exercise_tunnel(Exit::Sender)).await.unwrap();
}

#[tokio::test]
async fn closed_device_stops_new_and_pending_deliveries() {
    for exit in [Exit::Device, Exit::BlockedDevice] {
        timeout(Duration::from_secs(3), exercise_tunnel(exit)).await.unwrap();
    }
}

enum Exit { Sender, Device, BlockedDevice }

async fn exercise_tunnel(exit: Exit) {
    let (state, mut remote, packet_sender, mut stack) = peers();
    let endpoint = state.endpoint;
    let (outbound, mut sent) = mpsc::channel(1);
    let (incoming, received) = mpsc::channel(1);
    let udp = AnyOutboundDatagram::dynamic(ChannelDatagram::new(outbound.clone(), received));
    let tunnel = WireguardTunnel { udp, state };
    let task = tokio::spawn(tunnel.start_polling());
    let packet = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2]);
    let mut buffer = vec![0; 65535];
    packet_sender.send(Bytes::copy_from_slice(&packet)).await.unwrap();
    let initiation = clear_reserved(sent.recv().await.unwrap());
    // Hold the handshake response until both packets are queued in the peer.
    let queued = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 5]);
    packet_sender.send(Bytes::copy_from_slice(&queued)).await.unwrap();
    while packet_sender.capacity() == 0 { yield_now().await; }
    let TunnResult::WriteToNetwork(response) =
        remote.decapsulate(None, &initiation, &mut buffer)
    else {
        panic!("missing handshake response");
    };
    response[1..4].copy_from_slice(&RESERVED);
    incoming.send(UdpPacket {
        data: Bytes::copy_from_slice(response),
        src_addr: endpoint.into(),
        dst_addr: SocksAddr::any_ipv4(),
        inbound_user: None,
    }).await.unwrap();
    let receive = async |sent: &mut Receiver<UdpPacket>, remote: &mut Tunn| {
        let mut buffer = vec![0; 65535];
        loop {
            let output = clear_reserved(sent.recv().await.unwrap());
            if let TunnResult::WriteToTunnelV4(decoded, _) =
                remote.decapsulate(None, &output, &mut buffer)
            {
                return decoded.to_vec();
            }
        }
    };
    assert_eq!(receive(&mut sent, &mut remote).await, packet);
    assert_eq!(receive(&mut sent, &mut remote).await, queued);

    // A full device queue must not prevent outbound encryption and delivery.
    let reply = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1]);
    let send_reply = async |remote: &mut Tunn| {
        let mut buffer = vec![0; 65535];
        let TunnResult::WriteToNetwork(encrypted) = remote.encapsulate(&reply, &mut buffer)
        else {
            panic!("missing encrypted reply");
        };
        incoming.send(UdpPacket {
            data: Bytes::copy_from_slice(encrypted),
            src_addr: endpoint.into(),
            ..Default::default()
        }).await.unwrap();
    };
    if matches!(exit, Exit::Device) {
        drop(stack);
        send_reply(&mut remote).await;
        task.await.unwrap();
        return;
    }
    send_reply(&mut remote).await;
    while stack.is_empty() { yield_now().await; }
    send_reply(&mut remote).await;
    while incoming.capacity() == 0 { yield_now().await; }
    if matches!(exit, Exit::BlockedDevice) {
        drop(stack);
        task.await.unwrap();
        return;
    }
    let next = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 3]);
    packet_sender.send(Bytes::copy_from_slice(&next)).await.unwrap();
    assert_eq!(receive(&mut sent, &mut remote).await, next);
    assert_eq!(stack.recv().await.unwrap().1.as_ref(), reply);
    assert_eq!(stack.recv().await.unwrap().1.as_ref(), reply);

    // Hold the only UDP send slot. Inbound traffic must still reach the
    // device and the blocked datagram must survive reuse of the scratch.
    let blocked = outbound.reserve().await.unwrap();
    let last = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 4]);
    packet_sender.send(Bytes::copy_from_slice(&last)).await.unwrap();
    while packet_sender.capacity() == 0 { yield_now().await; }
    // Queue a rekey response behind the blocked packet. Traffic on the
    // established session must still reach the device before either flushes.
    let TunnResult::WriteToNetwork(init) =
        remote.format_handshake_initiation(&mut buffer, false)
    else { panic!("missing rekey initiation") };
    incoming.send(UdpPacket {
        data: Bytes::copy_from_slice(init),
        src_addr: endpoint.into(),
        ..Default::default()
    }).await.unwrap();
    send_reply(&mut remote).await;
    assert_eq!(stack.recv().await.unwrap().1.as_ref(), reply);
    drop(blocked);
    assert_eq!(receive(&mut sent, &mut remote).await, last);
    let response = clear_reserved(sent.recv().await.unwrap());
    assert!(matches!(
        remote.decapsulate(None, &response, &mut buffer),
        TunnResult::WriteToNetwork(_)
    ));
    drop(packet_sender);
    task.await.unwrap();
}

fn peers() -> (TunnelState, Tunn, Sender<Bytes>, Receiver<DevicePacket>) {
    let local_key = StaticSecret::from([1; 32]);
    let remote_key = StaticSecret::from([2; 32]);
    let local_public = PublicKey::from(&local_key);
    let remote_public = PublicKey::from(&remote_key);
    let remote = Tunn::new(remote_key, local_public, None, None, 1, None);
    let (packet_writer, stack) = mpsc::channel(1);
    let (packet_sender, packet_reader) = mpsc::channel(1);
    let endpoint = "127.0.0.1:51820".parse().unwrap();
    let config = Config {
        private_key: local_key,
        endpoint_public_key: remote_public,
        pre_shared_key: None,
        keepalive_seconds: Some(10),
        source_peer_ip: Ipv4Addr::new(10, 0, 0, 1),
        source_peer_ipv6: None,
        allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
        reserved_bits: RESERVED,
        remote_endpoint: endpoint,
    };
    (TunnelState::new(config, packet_writer, packet_reader), remote, packet_sender, stack)
}

#[path = "wireguard_io_tests.rs"]
mod io_tests;
