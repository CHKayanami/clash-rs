use super::*;
use bytes::Bytes;
use crate::TcpDriver;
use futures::task::noop_waker;
use smoltcp::wire::{Icmpv4Message, Icmpv4Packet, Icmpv6Message, Icmpv6Packet,
    IpProtocol, Ipv4Address, Ipv4Packet, Ipv6Address, Ipv6Packet};

#[tokio::test]
async fn udp_ingress_batch_keeps_fifo_and_drops_only_the_unadmitted_suffix() {
    let (inbound, mut receiver) = mpsc::channel(3);
    let (_, outbound) = mpsc::channel(1);
    let device = UdpDevice { inbound, outbound };
    let source = "192.0.2.2:12345".parse().unwrap();
    let target = "198.51.100.2:53".parse().unwrap();
    let packet = |value| UdpPacket::from((Bytes::from(vec![value]), source, target));

    device.send_payloads([packet(0)].into_iter());
    device.send_payloads((1..5).map(packet));
    device.send_payloads((5..7).map(packet));
    for value in 0..3 {
        assert_eq!(receiver.try_recv().unwrap().data(), &[value]);
    }
    assert!(matches!(receiver.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    device.send_payloads((7..9).map(packet));
    for value in 7..9 {
        assert_eq!(receiver.try_recv().unwrap().data(), &[value]);
    }
    drop(receiver);
    device.send_payloads((9..11).map(packet));
}

#[tokio::test]
async fn tcp_driver_replies_to_ipv4_and_ipv6_echo_requests() {
    let (mut driver, _listener) = TcpDriver::new(1500, 1).unwrap();
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    for ipv6 in [false, true] {
        assert!(driver.receive(Packet::new(echo_request(ipv6))).unwrap().is_none());
        assert!(!matches!(driver.poll(&mut cx), Poll::Ready(Err(_))));
        let reply = driver.take_output().expect("expected ICMP echo reply");
        if ipv6 {
            let ip = Ipv6Packet::new_checked(reply.data()).unwrap();
            assert_eq!(Icmpv6Packet::new_checked(ip.payload()).unwrap().msg_type(), Icmpv6Message::EchoReply);
        } else {
            let ip = Ipv4Packet::new_checked(reply.data()).unwrap();
            assert_eq!(Icmpv4Packet::new_checked(ip.payload()).unwrap().msg_type(), Icmpv4Message::EchoReply);
        }
    }
}

fn echo_request(ipv6: bool) -> Vec<u8> {
    if ipv6 {
        let source = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let target = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3);
        let mut data = vec![0; 48];
        let mut ip = Ipv6Packet::new_unchecked(&mut data[..]);
        ip.set_version(6);
        ip.set_payload_len(8);
        ip.set_next_header(IpProtocol::Icmpv6);
        ip.set_hop_limit(64);
        ip.set_src_addr(source);
        ip.set_dst_addr(target);
        let mut icmp = Icmpv6Packet::new_unchecked(ip.payload_mut());
        icmp.set_msg_type(Icmpv6Message::EchoRequest);
        icmp.set_msg_code(0);
        icmp.set_echo_ident(1);
        icmp.set_echo_seq_no(2);
        icmp.fill_checksum(&source, &target);
        data
    } else {
        let mut data = vec![0; 28];
        let mut ip = Ipv4Packet::new_unchecked(&mut data[..]);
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
        data
    }
}
