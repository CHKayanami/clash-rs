use super::*;
use clash_ebpf_common::tracking::{ACTIVE, CLOSING, DIRECT, FIN_REV, gate::bucket, incarnation};
use std::sync::Barrier;

fn load(capacity: u32) -> Ebpf {
    let mut loader = EbpfLoader::new();
    loader.map_max_entries("FLOW_TRACK", capacity);
    loader.map_max_entries("UDP_REPLY_TRACK", 1);
    let mut bpf = loader.load(BYTECODE).unwrap();
    for name in ["lan_ingress_l2", "dae0peer_ingress"] {
        let program: &mut SchedClassifier = bpf.program_mut(name).unwrap().try_into().unwrap();
        program.load().unwrap();
    }
    Array::try_from(bpf.map_mut("DAE_PARAM").unwrap()).unwrap()
        .set(0, &DaeParam { dae0_ifindex: 1, tproxy_port: 12345,
            direct_offload_enabled: 1, ..DaeParam::default() }, 0).unwrap();
    bpf
}

fn proxy_burst(bpf: &mut Ebpf) {
    let gate = Barrier::new(8);
    let program: &mut SchedClassifier = bpf.program_mut("lan_ingress_l2").unwrap().try_into().unwrap();
    let program: &SchedClassifier = program;
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8).map(|_| {
            let gate = &gate;
            scope.spawn(move || {
                let data = packet(10);
                gate.wait();
                let verdict = program.test_run(TestRunOptions {
                    data_in: Some(&data), ..TestRunOptions::new()
                }).unwrap().return_value;
                assert!(verdict == 7 || verdict == 2,
                    "contended lifecycle changes may drop, never bypass the proxy");
            })
        }).collect();
        for worker in workers { worker.join().unwrap(); }
    });
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn concurrent_first_udp_packets_share_the_winning_decision() {
    let mut bpf = load(1);
    proxy_burst(&mut bpf);
    let (_, winner) = state(&bpf);
    for _ in 0..32 {
        assert_eq!(run(&mut bpf, &packet(10)), 7);
        assert_eq!(state(&bpf).1 >> 32, winner >> 32, "reuse the NOEXIST winner");
    }
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn expired_udp_direct_decision_is_reclassified_by_a_concurrent_burst() {
    let mut bpf = load(1);
    let ip = u32::from_ne_bytes([198, 51, 100, 9]);
    HashMap::<_, u32, u8>::try_from(bpf.map_mut("DYNAMIC_BYPASS_DST_IPS").unwrap())
        .unwrap().insert(&ip, &1, 0).unwrap();
    assert_eq!(run(&mut bpf, &packet(10)), 0);
    let (key, old) = state(&bpf);
    HashMap::<_, u32, u8>::try_from(bpf.map_mut("DYNAMIC_BYPASS_DST_IPS").unwrap())
        .unwrap().remove(&ip).unwrap();
    let mut clock = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) }, 0);
    let mut states = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
    let mut entry = states.get(&key, 0).unwrap();
    entry.last_seen_seconds = (clock.tv_sec as u32).wrapping_sub(123);
    states.insert(&key, &entry, 0).unwrap();
    proxy_burst(&mut bpf);
    let (_, current) = state(&bpf);
    assert_eq!((current >> 32) as u32 & DIRECT, 0);
    assert_ne!(incarnation(current), incarnation(old));
    assert_eq!(run(&mut bpf, &packet(10)), 7);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn direct_tcp_fin_keeps_its_decision_until_a_new_syn() {
    let mut bpf = load(1);
    let ip = u32::from_ne_bytes([198, 51, 100, 9]);
    HashMap::<_, u32, u8>::try_from(bpf.map_mut("DYNAMIC_BYPASS_DST_IPS").unwrap())
        .unwrap().insert(&ip, &1, 0).unwrap();
    assert_eq!(run(&mut bpf, &tcp_packet(2)), 0);
    let (_, first) = state(&bpf);
    assert_ne!((first >> 32) as u32 & DIRECT, 0);
    HashMap::<_, u32, u8>::try_from(bpf.map_mut("DYNAMIC_BYPASS_DST_IPS").unwrap())
        .unwrap().remove(&ip).unwrap();
    assert_eq!(run(&mut bpf, &tcp_packet(17)), 0);
    let (_, closing) = state(&bpf);
    assert_eq!(incarnation(closing), incarnation(first));
    assert_eq!(token(closing) & TCP_PHASE, FIN_FWD);
    assert_eq!(run(&mut bpf, &tcp_packet(16)), 0, "final ACK must remain direct");
    assert_eq!(run(&mut bpf, &tcp_packet(17)), 0, "retransmitted FIN must remain direct");
    assert_eq!(run(&mut bpf, &tcp_packet(2)), 7, "new connection uses current policy");
    let (_, next) = state(&bpf);
    assert_eq!((next >> 32) as u32 & (DIRECT | CLOSING), 0);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn full_flow_table_drops_new_proxy_packets_without_overwriting_existing_flow() {
    let mut bpf = load(1);
    let mut states = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
    let key = RedirectTuple { src_port: 1, proto: 6, ip_version: 4,
        ..RedirectTuple::default() };
    let active = FlowTrackEntry { state: 1 | DIRECT, ..FlowTrackEntry::default() };
    states.insert(&key, &active, 0).unwrap();
    for data in [packet(10), tcp_packet(2)] {
        assert_eq!(run(&mut bpf, &data), 2, "allocation failure cannot bypass the proxy");
    }
    let states = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map("FLOW_TRACK").unwrap()).unwrap();
    assert_eq!(states.get(&key, 0).unwrap(), active);
    assert_eq!(states.keys().count(), 1);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn full_client_reply_table_drops_packets_without_a_return_route() {
    let mut bpf = load(1);
    let key = UdpReplyKey { client_port: 1 as u16, ..UdpReplyKey::default() };
    HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map_mut("UDP_REPLY_TRACK").unwrap())
        .unwrap().insert(&key, &UdpReplyEntry::default(), 0).unwrap();
    assert_eq!(run(&mut bpf, &packet(10)), 2, "missing return state cannot be ignored");
    let routes = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map("UDP_REPLY_TRACK").unwrap()).unwrap();
    assert_eq!(routes.keys().count(), 1);
    assert_eq!(routes.get(&key, 0).unwrap(), UdpReplyEntry::default());
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn private_peer_rejects_packets_without_a_proxy_handoff() {
    let mut bpf = load(1);
    let program: &mut SchedClassifier = bpf.program_mut("dae0peer_ingress").unwrap().try_into().unwrap();
    let data = packet(10);
    assert_eq!(program.test_run(TestRunOptions {
        data_in: Some(&data), ..TestRunOptions::new()
    }).unwrap().return_value, 2);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn live_udp_reads_defer_refreshes_without_contending_with_a_bucket_writer() {
    use clash_ebpf_common::tracking::gate::{bucket, reply_bucket};

    let mut bpf = load(1);
    let program: &mut SchedClassifier = bpf.program_mut("dae0_ingress_l2").unwrap().try_into().unwrap();
    program.load().unwrap();
    assert_eq!(run(&mut bpf, &packet(10)), 7);
    let (tuple, _) = state(&bpf);
    let key = UdpReplyKey::from_request(&tuple);
    let mut clock = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) }, 0);
    // Fixtures change only while BPF execution is stopped. Activity is due
    // for refresh but still live; odd gates model unrelated bucket writers.
    let mut flows = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
    let mut flow = flows.get(&tuple, 0).unwrap();
    flow.last_seen_seconds = (clock.tv_sec as u32).wrapping_sub(2);
    flows.insert(&tuple, &flow, 0).unwrap();
    let mut clients = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map_mut("UDP_REPLY_TRACK").unwrap()).unwrap();
    let mut client = clients.get(&key, 0).unwrap();
    client.last_seen_ns = (clock.tv_sec as u64 - 2) * 1_000_000_000;
    clients.insert(&key, &client, 0).unwrap();
    for index in [bucket(&tuple), reply_bucket(&key)] {
        HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map_mut("FLOW_TRACK").unwrap()).unwrap()
            .insert(&tuple, &flow, 0).unwrap();
        HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map_mut("UDP_REPLY_TRACK").unwrap()).unwrap()
            .insert(&key, &client, 0).unwrap();
        let mut gates = Array::<_, u64>::try_from(bpf.map_mut("TRACKING_GATES").unwrap()).unwrap();
        let version = gates.get(&index, 0).unwrap();
        gates.set(index, &(version + 1), 0).unwrap();
        assert_eq!(run(&mut bpf, &packet(10)), 7,
            "stable flow lookup and same-route publication ignore writer gates");
        let mut gates = Array::<_, u64>::try_from(bpf.map_mut("TRACKING_GATES").unwrap()).unwrap();
        assert_eq!(gates.get(&index, 0).unwrap(), version + 1);
        gates.set(index, &version, 0).unwrap();
        if index == bucket(&tuple) {
            let flows = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map("FLOW_TRACK").unwrap()).unwrap();
            assert_eq!(flows.get(&tuple, 0).unwrap().activity(), flow.activity(),
                "deferred flow refresh must not write through a busy gate");
        }
        if index == reply_bucket(&key) {
            let clients = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map("UDP_REPLY_TRACK").unwrap()).unwrap();
            assert_eq!(clients.get(&key, 0).unwrap().last_seen_ns, client.last_seen_ns,
                "deferred client refresh must not write through a busy gate");
        }
    }
    HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map_mut("FLOW_TRACK").unwrap()).unwrap()
        .remove(&tuple).unwrap();
    let index = reply_bucket(&key);
    let mut gates = Array::<_, u64>::try_from(bpf.map_mut("TRACKING_GATES").unwrap()).unwrap();
    let version = gates.get(&index, 0).unwrap();
    gates.set(index, &(version + 1), 0).unwrap();
    let reply = reply_packet([198, 51, 100, 9], 9999);
    let program: &mut SchedClassifier = bpf.program_mut("dae0_ingress_l2").unwrap().try_into().unwrap();
    assert_eq!(program.test_run(TestRunOptions { data_in: Some(&reply), ..TestRunOptions::new() })
        .unwrap().return_value, 7, "stable IP-pair lookup ignores writer gates");
    let mut gates = Array::<_, u64>::try_from(bpf.map_mut("TRACKING_GATES").unwrap()).unwrap();
    assert_eq!(gates.get(&index, 0).unwrap(), version + 1);
    gates.set(index, &version, 0).unwrap();
}

fn reverse_tcp(flags: u8) -> [u8; 60] {
    let mut data = tcp_packet(flags);
    data[26..34].rotate_left(4);
    data[34..38].rotate_left(2);
    data
}

fn run_reply(bpf: &mut Ebpf, name: &str, data: &[u8]) -> u32 {
    let program: &mut SchedClassifier = bpf.program_mut(name).unwrap().try_into().unwrap();
    program.test_run(TestRunOptions { data_in: Some(data), ..TestRunOptions::new() })
        .unwrap().return_value
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn busy_proxy_closes_keep_forwarding_without_activity_marks() {
    let mut bpf = load(1);
    let proxy = "dae0_ingress_l2";
    let program: &mut SchedClassifier = bpf.program_mut(proxy).unwrap().try_into().unwrap();
    program.load().unwrap();
    assert_eq!(run(&mut bpf, &tcp_packet(2)), 7);
    assert_eq!(run(&mut bpf, &tcp_packet(16)), 7);
    let (key, _) = state(&bpf);
    let mut flows = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(
        bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
    let mut entry = flows.get(&key, 0).unwrap();
    entry.state &= !ACTIVE;
    flows.insert(&key, &entry, 0).unwrap();
    let index = bucket(&key);
    let mut gates = Array::<_, u64>::try_from(bpf.map_mut("TRACKING_GATES").unwrap()).unwrap();
    let version = gates.get(&index, 0).unwrap();
    gates.set(index, &(version + 1), 0).unwrap();
    for flags in [0x11, 0x14, 0x10] {
        assert_eq!(run_reply(&mut bpf, proxy, &reverse_tcp(flags)), 7);
        assert_eq!(state(&bpf).1, entry.activity());
    }
    assert_eq!(run(&mut bpf, &tcp_packet(4)), 2);
    let mut gates = Array::<_, u64>::try_from(bpf.map_mut("TRACKING_GATES").unwrap()).unwrap();
    assert_eq!(gates.get(&index, 0).unwrap(), version + 1);
    gates.set(index, &(version + 2), 0).unwrap();
    assert_eq!(run_reply(&mut bpf, proxy, &reverse_tcp(16)), 7);
    assert_eq!(state(&bpf).1, entry.activity());
    assert_eq!(run_reply(&mut bpf, proxy, &reverse_tcp(4)), 7);
    assert_eq!(token(state(&bpf).1) & TCP_PHASE, CLOSING);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn only_the_owning_reply_hook_closes_tcp_and_keeps_the_route() {
    let lan = "lan_egress_l2";
    let proxy = "dae0_ingress_l2";
    for direct in [false, true] {
        let mut bpf = load(1);
        for name in [lan, proxy] {
            let program: &mut SchedClassifier = bpf.program_mut(name).unwrap().try_into().unwrap();
            program.load().unwrap();
        }
        if direct {
            HashMap::<_, u16, u8>::try_from(bpf.map_mut("BYPASS_DST_PORTS").unwrap())
                .unwrap().insert(&8443, &1, 0).unwrap();
        }
        let (owner, other, forward, reply) = if direct {
            (lan, proxy, 0, u32::MAX)
        } else {
            (proxy, lan, 7, 7)
        };
        assert_eq!(run_reply(&mut bpf, lan, &reverse_tcp(4)), u32::MAX);
        assert_eq!(run(&mut bpf, &tcp_packet(2)), forward);
        let (_, pending) = state(&bpf);
        assert_eq!(token(pending) & TCP_PHASE, PENDING);
        assert_eq!(run_reply(&mut bpf, owner, &reverse_tcp(0x12)), reply);
        assert_eq!(state(&bpf).1, pending);
        assert_eq!(run(&mut bpf, &tcp_packet(16)), forward);
        let (_, active) = state(&bpf);
        assert_eq!(token(active) & TCP_PHASE, 0);
        assert_eq!(incarnation(active), incarnation(pending));
        assert_eq!(run_reply(&mut bpf, other, &reverse_tcp(4)),
            if direct { 0 } else { u32::MAX });
        assert_eq!(state(&bpf).1, active);
        let mut options = reverse_tcp(17).to_vec();
        options.splice(34..34, [1, 1, 1, 1]);
        options[14] = 0x46;
        options[16..18].copy_from_slice(&44u16.to_be_bytes());
        assert_eq!(run_reply(&mut bpf, owner, &options), reply);
        assert_eq!(token(state(&bpf).1) & TCP_PHASE, FIN_REV);
        assert_eq!(run(&mut bpf, &tcp_packet(16)), forward);
        assert_eq!(token(state(&bpf).1) & TCP_PHASE, FIN_REV);
        assert_eq!(run(&mut bpf, &tcp_packet(17)), forward);
        assert_eq!(token(state(&bpf).1) & TCP_PHASE, CLOSING);
        assert_eq!(run_reply(&mut bpf, owner, &reverse_tcp(16)), reply);
        assert_eq!(run(&mut bpf, &tcp_packet(2)), forward);
        assert_eq!(run_reply(&mut bpf, owner, &reverse_tcp(4)), reply);
        assert_eq!(token(state(&bpf).1) & TCP_PHASE, CLOSING);
    }
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn ipv6_extension_reply_closes_only_the_direct_flow_on_lan_egress() {
    let mut bpf = load(1);
    let name = "lan_egress_l2";
    let program: &mut SchedClassifier = bpf.program_mut(name).unwrap().try_into().unwrap();
    program.load().unwrap();
    HashMap::<_, u16, u8>::try_from(bpf.map_mut("BYPASS_DST_PORTS").unwrap())
        .unwrap().insert(&8443, &1, 0).unwrap();
    let mut data = [0u8; 82];
    data[..12].copy_from_slice(&packet(10)[..12]);
    data[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    data[14] = 0x60;
    data[18..20].copy_from_slice(&28u16.to_be_bytes());
    data[20] = 60; // Destination options followed by TCP.
    data[21] = 64;
    data[22..26].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
    data[38..42].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
    data[37] = 2;
    data[53] = 9;
    data[54] = 6;
    data[62..].copy_from_slice(&tcp_packet(2)[34..54]);
    assert_eq!(run(&mut bpf, &data), 0);
    assert_eq!(token(state(&bpf).1) & TCP_PHASE, PENDING);
    data[22..54].rotate_left(16);
    data[62..].copy_from_slice(&reverse_tcp(0x14)[34..54]);
    assert_eq!(run_reply(&mut bpf, name, &data), u32::MAX);
    assert_eq!(token(state(&bpf).1) & TCP_PHASE, CLOSING);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn late_tcp_packets_do_not_recreate_a_retired_flow() {
    let mut bpf = load(1);
    assert_eq!(run(&mut bpf, &tcp_packet(2)), 7);
    assert_eq!(run(&mut bpf, &tcp_packet(16)), 7);
    let (key, _) = state(&bpf);
    let mut map = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(
        bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
    map.remove(&key).unwrap();
    for flags in [0x10, 0x18, 0x01, 0x11, 0x04, 0x12, 0x03, 0x06] {
        let mut data = tcp_packet(flags).to_vec();
        assert_eq!(run(&mut bpf, &data), 0);
        data.splice(34..34, [1, 1, 1, 1]);
        data[14] = 0x46;
        data[16..18].copy_from_slice(&44u16.to_be_bytes());
        assert_eq!(run(&mut bpf, &data), 0);
    }
    let map = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(
        bpf.map("FLOW_TRACK").unwrap()).unwrap();
    assert_eq!(map.keys().count(), 0);
    assert_eq!(run(&mut bpf, &tcp_packet(2)), 7);
    assert_eq!(token(state(&bpf).1) & TCP_PHASE, PENDING);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn only_direct_tcp_sets_activity_without_rewriting_the_clock() {
    for direct in [false, true] {
        let mut bpf = load(1);
        if direct {
            HashMap::<_, u16, u8>::try_from(bpf.map_mut("BYPASS_DST_PORTS").unwrap())
                .unwrap().insert(&8443, &1, 0).unwrap();
        }
        let verdict = if direct { 0 } else { 7 };
        assert_eq!(run(&mut bpf, &tcp_packet(2)), verdict);
        assert_eq!(run(&mut bpf, &tcp_packet(16)), verdict);
        let (key, _) = state(&bpf);
        let mut map = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(
            bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
        let mut entry = map.get(&key, 0).unwrap();
        entry.state &= !ACTIVE;
        entry.last_seen_seconds = 1;
        map.insert(&key, &entry, 0).unwrap();
        for flags in [0x10, 0x18] {
            assert_eq!(run(&mut bpf, &tcp_packet(flags)), verdict);
            let map = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(
                bpf.map("FLOW_TRACK").unwrap()).unwrap();
            assert_eq!(map.get(&key, 0).unwrap(),
                FlowTrackEntry { state: entry.state | if direct { ACTIVE } else { 0 }, ..entry });
        }
    }
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn contested_direct_mark_cannot_return_an_unmarked_candidate() {
    let mut bpf = load(1);
    HashMap::<_, u16, u8>::try_from(bpf.map_mut("BYPASS_DST_PORTS").unwrap())
        .unwrap().insert(&8443, &1, 0).unwrap();
    assert_eq!(run(&mut bpf, &tcp_packet(2)), 0);
    assert_eq!(run(&mut bpf, &tcp_packet(16)), 0);
    let (key, _) = state(&bpf);
    let mut map = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(
        bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
    let mut entry = map.get(&key, 0).unwrap();
    entry.state &= !ACTIVE;
    map.insert(&key, &entry, 0).unwrap();
    let index = bucket(&key);
    let mut gates = Array::<_, u64>::try_from(bpf.map_mut("TRACKING_GATES").unwrap()).unwrap();
    let version = gates.get(&index, 0).unwrap();
    gates.set(index, &(version + 1), 0).unwrap();
    assert_eq!(run(&mut bpf, &tcp_packet(16)), 2);
    assert_eq!(state(&bpf).1, entry.activity());
    let mut gates = Array::<_, u64>::try_from(bpf.map_mut("TRACKING_GATES").unwrap()).unwrap();
    gates.set(index, &(version + 2), 0).unwrap();
    assert_eq!(run(&mut bpf, &tcp_packet(16)), 0);
    assert_ne!(token(state(&bpf).1) & ACTIVE, 0);
}
