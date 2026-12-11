use super::*;
use crate::tcp::replies::MAX_PENDING_REPLIES;
use smoltcp::wire::{Icmpv4Message, Icmpv4Packet, Ipv4Address};

#[test]
fn blocked_output_defers_syn_ack_without_blocking_socket_state() {
    for ipv6 in [false, true] {
        let mut device = NetstackDevice::new(1);
        device.split().1.send(Packet::new(&b"busy"[..])).unwrap();
        let mut driver = Driver::new(1500);
        let (mut sockets, handle) = listener(ipv6);
        device.inject(syn(ipv6));
        assert_eq!(driver.ingress(Instant::ZERO, &mut device, &mut sockets), IngressStatus::Drained);
        assert!(device.is_empty());
        assert_eq!(sockets.get_mut(handle).state(), State::SynReceived);
        assert_eq!(driver.replies.len(), 1);
        assert_eq!(device.pop_output().unwrap().data(), b"busy");
        driver.poll_egress(Instant::ZERO, &mut device, &mut sockets);
        let packet = device.pop_output().unwrap();
        let (ip, payload) = parse_ip(packet.data()).unwrap();
        let tcp = TcpPacket::new_checked(payload).unwrap();
        assert!(tcp.syn() && tcp.ack());
        assert!(TcpRepr::parse(&tcp, &ip.src_addr(), &ip.dst_addr(),
            &ChecksumCapabilities::default()).is_ok());
        assert!(driver.replies.is_empty());
        assert!(device.pop_output().is_none());
    }
}

#[test]
fn ack_frees_transmit_storage_while_output_is_full() {
    let mut device = NetstackDevice::new(1);
    let mut driver = Driver::new(1500);
    let mut sockets = SocketTable::new();
    let (handle, _) = established(&mut driver, &mut sockets, 49152);
    driver.poll_egress(Instant::ZERO, &mut device, &mut sockets);
    let packet = device.pop_output().unwrap();
    let (_, payload) = parse_ip(packet.data()).unwrap();
    let tcp = TcpPacket::new_checked(payload).unwrap();
    let received = tcp.payload().len();
    assert!(received > 0);
    let acknowledged = tcp.seq_number() + received;
    let before = sockets.get_mut(handle).send_queue();
    device.split().1.send(Packet::new(&b"busy"[..])).unwrap();
    device.inject(client_packet(49152, Some(acknowledged)));
    assert_eq!(driver.ingress(Instant::ZERO, &mut device, &mut sockets), IngressStatus::Drained);
    assert_eq!(sockets.get_mut(handle).send_queue(), before - received);
    assert!(driver.replies.is_empty());
    assert_eq!(device.pop_output().unwrap().data(), b"busy");
    assert!(device.pop_output().is_none());
}

#[test]
fn immediate_reply_limit_preserves_remaining_input_and_fifo() {
    let mut device = NetstackDevice::new(1);
    device.split().1.send(Packet::new(&b"busy"[..])).unwrap();
    let mut driver = Driver::new(1500);
    let mut sockets = SocketTable::new();
    for i in 0..=MAX_PENDING_REPLIES {
        device.inject(client_packet(49152 + i as u16, Some(TcpSeqNumber(10))));
    }
    assert_eq!(driver.ingress(Instant::ZERO, &mut device, &mut sockets), IngressStatus::RepliesFull);
    assert_eq!(driver.replies.len(), MAX_PENDING_REPLIES);
    assert_eq!(device.queue_len(), 1);
    assert!(!driver.reply_capacity_available());
    assert_eq!(device.pop_output().unwrap().data(), b"busy");
    driver.poll_egress(Instant::ZERO, &mut device, &mut sockets);
    assert!(driver.reply_capacity_available());
    assert!(!device.output_available());
    // A flush freed local reply capacity but filled the single output slot.
    // The remaining input must still be processable, without losing its RST.
    assert_eq!(driver.ingress(Instant::ZERO, &mut device, &mut sockets), IngressStatus::Drained);
    assert!(device.is_empty());
    assert_eq!(driver.replies.len(), MAX_PENDING_REPLIES);
    for i in 0..=MAX_PENDING_REPLIES {
        let packet = device.pop_output().unwrap();
        let (_, payload) = parse_ip(packet.data()).unwrap();
        let tcp = TcpPacket::new_checked(payload).unwrap();
        assert!(tcp.rst());
        assert_eq!(tcp.dst_port(), 49152 + i as u16);
        driver.poll_egress(Instant::ZERO, &mut device, &mut sockets);
    }
    assert!(driver.replies.is_empty());
    assert!(device.pop_output().is_none());
}

#[test]
fn deferred_syn_ack_precedes_abort_reset() {
    let mut device = NetstackDevice::new(1);
    device.split().1.send(Packet::new(&b"busy"[..])).unwrap();
    let mut driver = Driver::new(1500);
    let (mut sockets, handle) = listener(false);
    device.inject(syn(false));
    driver.ingress(Instant::ZERO, &mut device, &mut sockets);
    sockets.get_mut(handle).abort();
    driver.refresh(Instant::ZERO, handle, &mut sockets);
    device.pop_output().unwrap();
    driver.poll_egress(Instant::ZERO, &mut device, &mut sockets);
    let packet = device.pop_output().unwrap();
    let (_, payload) = parse_ip(packet.data()).unwrap();
    assert!(TcpPacket::new_checked(payload).unwrap().syn());
    driver.poll_egress(Instant::ZERO, &mut device, &mut sockets);
    let packet = device.pop_output().unwrap();
    let (_, payload) = parse_ip(packet.data()).unwrap();
    assert!(TcpPacket::new_checked(payload).unwrap().rst());
    assert!(driver.replies.is_empty());
}

#[test]
fn deferred_reply_precedes_other_connections_data() {
    let mut device = NetstackDevice::new(1);
    let mut driver = Driver::new(1500);
    let (mut sockets, _) = listener(false);
    established(&mut driver, &mut sockets, 49153);
    device.split().1.send(Packet::new(&b"busy"[..])).unwrap();
    device.inject(syn(false));
    driver.ingress(Instant::ZERO, &mut device, &mut sockets);
    device.pop_output().unwrap();
    driver.poll_egress(Instant::ZERO, &mut device, &mut sockets);
    let packet = device.pop_output().unwrap();
    let (_, payload) = parse_ip(packet.data()).unwrap();
    let tcp = TcpPacket::new_checked(payload).unwrap();
    assert_eq!(tcp.dst_port(), 49152);
    assert!(tcp.syn());
    driver.poll_egress(Instant::ZERO, &mut device, &mut sockets);
    let packet = device.pop_output().unwrap();
    let (_, payload) = parse_ip(packet.data()).unwrap();
    let tcp = TcpPacket::new_checked(payload).unwrap();
    assert_eq!(tcp.dst_port(), 49153);
    assert!(!tcp.payload().is_empty());
}

#[test]
fn icmp_preserves_input_until_output_capacity_returns() {
    let mut bytes = vec![0; 28];
    let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
    ip.set_version(4);
    ip.set_header_len(20);
    ip.set_total_len(28);
    ip.set_next_header(IpProtocol::Icmp);
    ip.set_hop_limit(64);
    ip.set_src_addr(Ipv4Address::new(192, 0, 2, 2));
    ip.set_dst_addr(Ipv4Address::new(198, 51, 100, 2));
    ip.fill_checksum();
    let mut icmp = Icmpv4Packet::new_unchecked(ip.payload_mut());
    icmp.set_msg_type(Icmpv4Message::EchoRequest);
    icmp.set_msg_code(0);
    icmp.set_echo_ident(1);
    icmp.set_echo_seq_no(2);
    icmp.fill_checksum();
    let mut device = NetstackDevice::new(1);
    device.split().1.send(Packet::new(&b"busy"[..])).unwrap();
    let mut driver = Driver::new(1500);
    let mut sockets = SocketTable::new();
    device.inject(Packet::new(bytes));
    assert_eq!(driver.ingress(Instant::ZERO, &mut device, &mut sockets), IngressStatus::OutputFull);
    assert_eq!(device.queue_len(), 1);
    device.pop_output().unwrap();
    assert_eq!(driver.ingress(Instant::ZERO, &mut device, &mut sockets), IngressStatus::Drained);
    let packet = device.pop_output().unwrap();
    let ip = Ipv4Packet::new_checked(packet.data()).unwrap();
    assert_eq!(Icmpv4Packet::new_checked(ip.payload()).unwrap().msg_type(), Icmpv4Message::EchoReply);
}

#[test]
fn deferred_reset_remains_ready_when_output_opens_after_egress() {
    let mut device = NetstackDevice::new(1);
    device.split().1.send(Packet::new(&b"busy"[..])).unwrap();
    let mut driver = Driver::new(1500);
    let mut sockets = SocketTable::new();
    device.inject(client_packet(49152, Some(TcpSeqNumber(10))));
    assert_eq!(driver.ingress(Instant::ZERO, &mut device, &mut sockets), IngressStatus::Drained);
    driver.poll_egress(Instant::ZERO, &mut device, &mut sockets);
    assert_eq!(driver.replies.len(), 1);
    assert!(device.is_empty());
    assert!(!driver.schedule.has_ready());
    assert_eq!(driver.poll_delay(Instant::ZERO), None);

    // The writer frees output after the failed egress pass, before Engine's
    // capacity check. No socket timer or application wake can flush this RST.
    assert_eq!(device.pop_output().unwrap().data(), b"busy");
    assert!(device.output_available());
    assert!(driver.has_ready());
    driver.poll_egress(Instant::ZERO, &mut device, &mut sockets);
    let packet = device.pop_output().unwrap();
    let (_, payload) = parse_ip(packet.data()).unwrap();
    let tcp = TcpPacket::new_checked(payload).unwrap();
    assert!(tcp.rst());
    assert_eq!(tcp.dst_port(), 49152);
    assert!(driver.replies.is_empty());
    assert!(!driver.has_ready());
}

#[test]
fn immediate_control_replies_transmit_inline_and_fall_back_preserving_order() {
    for offload in [false, true] {
        let mut device = NetstackDevice::new(8);
        let mut driver = Driver::new(1500);
        if offload { driver.enable_tcp_gso(); }
        else { driver.enable_plain_tcp_output(); }
        let (mut sockets, handle) = listener(false);

        // Unknown flow triggers immediate RST via inline transmit;
        // listener SYN triggers SYN-ACK; established FIN triggers immediate ACK.
        device.inject(client_packet(49999, Some(TcpSeqNumber(10))));
        device.inject(syn(false));
        let mut direct = Vec::new();
        assert_eq!(driver.ingress_with(Instant::ZERO, &mut device, &mut sockets,
            &mut |header, payload, tail, size| {
                assert!(payload.is_empty() && tail.is_empty());
                assert_eq!(size, None);
                direct.push(header.to_vec());
                true
            }), IngressStatus::Drained);
        assert_eq!(direct.len(), 2);
        assert!(device.pop_output().is_none());

        let (ip_rst, rst_payload) = parse_ip(&direct[0]).unwrap();
        let rst = TcpPacket::new_checked(rst_payload).unwrap();
        assert!(rst.rst());
        if offload {
            assert_eq!(rst.checksum(), checksum::pseudo_header(&ip_rst.src_addr(),
                &ip_rst.dst_addr(), IpProtocol::Tcp, rst_payload.len() as u32));
        } else {
            assert!(rst.verify_checksum(&ip_rst.src_addr(), &ip_rst.dst_addr()));
        }

        let (_, synack_payload) = parse_ip(&direct[1]).unwrap();
        let synack = TcpPacket::new_checked(synack_payload).unwrap();
        assert!(synack.syn() && synack.ack());

        // Complete handshake then inject an out-of-window packet to trigger immediate ACK.
        let ack = client_packet(49152, Some(synack.seq_number() + 1));
        device.inject(ack);
        driver.ingress_with(Instant::ZERO, &mut device, &mut sockets, &mut |_, _, _, _| true);
        assert_eq!(sockets.get_mut(handle).state(), State::Established);

        let ack_template = client_packet(49152, Some(synack.seq_number() + 1));
        let (mut ip, payload) = parse_ip(ack_template.data()).unwrap();
        let tcp = TcpPacket::new_checked(payload).unwrap();
        let mut oow_repr = TcpRepr::parse(&tcp, &ip.src_addr(), &ip.dst_addr(),
            &ChecksumCapabilities::default()).unwrap();
        oow_repr.seq_number = TcpSeqNumber(99);
        oow_repr.payload = b"x";
        ip.set_payload_len(oow_repr.buffer_len());
        device.inject(build_packet(ip, oow_repr, None));
        direct.clear();
        driver.ingress_with(Instant::ZERO, &mut device, &mut sockets,
            &mut |header, payload, tail, size| {
                assert!(payload.is_empty() && tail.is_empty());
                assert_eq!(size, None);
                direct.push(header.to_vec());
                true
            });
        assert_eq!(direct.len(), 1);
        assert!(device.pop_output().is_none());
        let (ip_ack, ack_payload) = parse_ip(&direct[0]).unwrap();
        let ack_pkt = TcpPacket::new_checked(ack_payload).unwrap();
        assert!(ack_pkt.ack() && !ack_pkt.syn() && !ack_pkt.rst());
        if !offload {
            assert!(ack_pkt.verify_checksum(&ip_ack.src_addr(), &ip_ack.dst_addr()));
        } else {
            assert_eq!(ack_pkt.checksum(), checksum::pseudo_header(&ip_ack.src_addr(),
                &ip_ack.dst_addr(), IpProtocol::Tcp, ack_payload.len() as u32));
        }

        // Backpressure on the first reply queues it with a complete checksum, and
        // subsequent replies must not bypass queued output.
        let mut attempts = 0;
        device.inject(client_packet(50001, Some(TcpSeqNumber(10))));
        device.inject(client_packet(50002, Some(TcpSeqNumber(10))));
        driver.ingress_with(Instant::ZERO, &mut device, &mut sockets,
            &mut |_, _, _, _| { attempts += 1; false });
        assert_eq!(attempts, 1);
        for port in [50001, 50002] {
            let queued = device.pop_output().unwrap();
            let (ip, payload) = parse_ip(queued.data()).unwrap();
            let tcp = TcpPacket::new_checked(payload).unwrap();
            assert!(tcp.rst());
            assert_eq!(tcp.dst_port(), port);
            assert!(tcp.verify_checksum(&ip.src_addr(), &ip.dst_addr()));
        }
    }
}
