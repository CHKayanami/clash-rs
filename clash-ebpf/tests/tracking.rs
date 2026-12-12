//! Real kernel execution of the unified tracking path; no hooks are attached.
#![cfg(target_os = "linux")]
use aya::{Ebpf, EbpfLoader, maps::{Array, HashMap},
    programs::{SchedClassifier, TestRun, TestRunOptions}};
use clash_ebpf_common::{DaeParam, FlowTrackEntry, RedirectTuple, UdpReplyEntry, UdpReplyKey,
    tracking::{FIN_FWD, PENDING, TCP_PHASE, token, gate::reply_bucket}};

const BYTECODE: &[u8] = include_bytes!(env!("CLASH_EBPF_OBJECT"));

#[path = "tracking/cache.rs"]
mod cache;

#[path = "tracking/lifecycle.rs"]
mod lifecycle;

fn packet(source_mac: u8) -> [u8; 60] {
    let mut data = [0u8; 60];
    data[..6].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    data[6..12].copy_from_slice(&[2, 6, 7, 8, 9, source_mac]);
    data[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    data[14] = 0x45;
    data[16..18].copy_from_slice(&28u16.to_be_bytes());
    data[22] = 64;
    data[23] = 17;
    data[26..30].copy_from_slice(&[192, 0, 2, 2]);
    data[30..34].copy_from_slice(&[198, 51, 100, 9]);
    let sum: u32 = data[14..34].chunks_exact(2)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]) as u32).sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    data[24..26].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    data[34..36].copy_from_slice(&40000u16.to_be_bytes());
    data[36..38].copy_from_slice(&3478u16.to_be_bytes());
    data[38..40].copy_from_slice(&8u16.to_be_bytes());
    data
}

fn reply_packet(peer: [u8; 4], port: u16) -> [u8; 60] {
    let mut reply = packet(10);
    reply[26..30].copy_from_slice(&peer);
    reply[30..34].copy_from_slice(&[192, 0, 2, 2]);
    reply[34..36].copy_from_slice(&port.to_be_bytes());
    reply[36..38].copy_from_slice(&40000u16.to_be_bytes());
    reply[24..26].fill(0);
    let sum: u32 = reply[14..34].chunks_exact(2)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]) as u32).sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    reply[24..26].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    reply
}

fn run(bpf: &mut Ebpf, data: &[u8]) -> u32 {
    let program: &mut SchedClassifier = bpf.program_mut("lan_ingress_l2").unwrap().try_into().unwrap();
    program.test_run(TestRunOptions { data_in: Some(data), ..TestRunOptions::new() })
        .unwrap().return_value
}

fn state(bpf: &Ebpf) -> (RedirectTuple, u64) {
    let states = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map("FLOW_TRACK").unwrap()).unwrap();
    let entries: Vec<_> = states.iter().collect::<Result<_, _>>().unwrap();
    assert_eq!(entries.len(), 1, "one exclusive decision per tuple");
    (entries[0].0, entries[0].1.activity())
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root"]
fn direct_decision_expiration_and_redirect_metadata_are_consistent() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let program: &mut SchedClassifier = bpf.program_mut("lan_ingress_l2").unwrap().try_into().unwrap();
    program.load().unwrap();
    let mut params = Array::try_from(bpf.map_mut("DAE_PARAM").unwrap()).unwrap();
    params.set(0, &DaeParam { dae0_ifindex: 1, tproxy_port: 12345,
        direct_offload_enabled: 1, ..DaeParam::default() }, 0).unwrap();
    let ip = u32::from_ne_bytes([198, 51, 100, 9]);
    HashMap::<_, u32, u8>::try_from(bpf.map_mut("DYNAMIC_BYPASS_DST_IPS").unwrap())
        .unwrap().insert(&ip, &1, 0).unwrap();
    assert_eq!(run(&mut bpf, &packet(10)), 0);
    let (key, direct) = state(&bpf);
    assert_ne!(direct >> 63, 0);
    HashMap::<_, u32, u8>::try_from(bpf.map_mut("DYNAMIC_BYPASS_DST_IPS").unwrap())
        .unwrap().remove(&ip).unwrap();
    assert_eq!(run(&mut bpf, &packet(10)), 0, "active direct decision survives policy removal");
    assert_eq!(state(&bpf).1 >> 32, direct >> 32);

    let mut clock = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) }, 0);
    let expired = (direct & !0xffffffff) | (clock.tv_sec as u32).wrapping_sub(123) as u64;
    // No BPF execution runs concurrently with this deterministic fixture edit.
    let mut states = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
    let mut entry = states.get(&key, 0).unwrap();
    entry.set_activity(expired);
    states.insert(&key, &entry, 0).unwrap();
    assert_ne!(run(&mut bpf, &packet(10)), 2, "reclassification must not drop the datagram");
    let (_, redirected) = state(&bpf);
    assert_eq!(redirected >> 63, 0);
    assert_ne!(redirected >> 32, direct >> 32);
    assert_eq!(run(&mut bpf, &packet(11)), 2, "active reply publisher cannot be replaced");
    let (_, changed) = state(&bpf);
    assert_ne!(changed >> 32, redirected >> 32, "changed MAC replaces the complete record");
    let states = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map("FLOW_TRACK").unwrap()).unwrap();
    assert_eq!(states.get(&key, 0).unwrap().route.smac[5], 11, "replacement contains the new source MAC");
}

fn tcp_packet(flags: u8) -> [u8; 60] {
    let mut data = packet(10);
    data[16..18].copy_from_slice(&40u16.to_be_bytes());
    data[23] = 6;
    data[24..26].fill(0);
    let sum: u32 = data[14..34].chunks_exact(2)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]) as u32).sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    data[24..26].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    data[34..54].fill(0);
    data[34..36].copy_from_slice(&40001u16.to_be_bytes());
    data[36..38].copy_from_slice(&8443u16.to_be_bytes());
    data[46] = 0x50;
    data[47] = flags;
    data
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root"]
fn tcp_syn_resets_identity_and_fin_retains_reply_route_until_close_timeout() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let program: &mut SchedClassifier = bpf.program_mut("lan_ingress_l2").unwrap().try_into().unwrap();
    program.load().unwrap();
    Array::try_from(bpf.map_mut("DAE_PARAM").unwrap()).unwrap()
        .set(0, &DaeParam { dae0_ifindex: 1, tproxy_port: 12345, ..DaeParam::default() }, 0).unwrap();
    assert_ne!(run(&mut bpf, &tcp_packet(2)), 2);
    let (_, syn) = state(&bpf);
    assert_eq!(token(syn) & TCP_PHASE, PENDING);
    assert_eq!(run(&mut bpf, &tcp_packet(16)), 7);
    let (key, initial) = state(&bpf);
    assert_eq!(token(initial) & TCP_PHASE, 0);
    let mut states = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
    let mut entry = states.get(&key, 0).unwrap();
    entry.set_activity((initial & !0xffffffff) | 1);
    let first = entry.activity();
    states.insert(&key, &entry, 0).unwrap();
    assert_ne!(run(&mut bpf, &tcp_packet(16)), 2);
    assert_eq!(state(&bpf).1, first, "active TCP does not refresh its timestamp");
    let mut fin = tcp_packet(17).to_vec();
    fin.splice(34..34, [1, 1, 1, 1]);
    fin[14] = 0x46;
    fin[16..18].copy_from_slice(&44u16.to_be_bytes());
    assert_ne!(run(&mut bpf, &fin), 2, "FIN with IPv4 options uses the full parser");
    let (_, closing) = state(&bpf);
    assert_eq!(token(closing) & TCP_PHASE, FIN_FWD);
    let (key, _) = state(&bpf);
    let states = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map("FLOW_TRACK").unwrap()).unwrap();
    assert_eq!(states.get(&key, 0).unwrap().route.smac[5], 10, "FIN keeps the final reply route");
    assert_ne!(run(&mut bpf, &tcp_packet(2)), 2);
    let (_, replacement) = state(&bpf);
    assert_eq!(token(replacement) & TCP_PHASE, PENDING);
    assert_ne!(replacement >> 32, first >> 32);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root"]
fn concurrent_metadata_publication_keeps_one_complete_route() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    Array::try_from(bpf.map_mut("DAE_PARAM").unwrap()).unwrap()
        .set(0, &DaeParam { dae0_ifindex: 1, tproxy_port: 12345, ..DaeParam::default() }, 0).unwrap();
    let program: &mut SchedClassifier = bpf.program_mut("lan_ingress_l2").unwrap().try_into().unwrap();
    program.load().unwrap();
    let program: &SchedClassifier = program;
    std::thread::scope(|scope| {
        let workers: Vec<_> = (10..14).map(|mac| {
            scope.spawn(move || {
                let data = packet(mac);
                for _ in 0..1000 {
                    program.test_run(TestRunOptions { data_in: Some(&data), ..TestRunOptions::new() }).unwrap();
                }
            })
        }).collect();
        for worker in workers { worker.join().unwrap(); }
    });
    let (key, current) = state(&bpf);
    assert_eq!(current >> 63, 0);
    let states = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map("FLOW_TRACK").unwrap()).unwrap();
    let route = states.get(&key, 0).unwrap().route;
    assert_eq!(&route.smac[..5], &[2, 6, 7, 8, 9]);
    assert!((10..14).contains(&route.smac[5]));
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root"]
fn client_socket_reply_route_refreshes_without_a_flow_and_expires() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    for name in ["lan_ingress_l2", "dae0_ingress_l2"] {
        let program: &mut SchedClassifier = bpf.program_mut(name).unwrap().try_into().unwrap();
        program.load().unwrap();
    }
    Array::try_from(bpf.map_mut("DAE_PARAM").unwrap()).unwrap()
        .set(0, &DaeParam { dae0_ifindex: 1, tproxy_port: 12345, ..DaeParam::default() }, 0).unwrap();
    assert_ne!(run(&mut bpf, &packet(10)), 2);
    let (tuple, _) = state(&bpf);
    let key = UdpReplyKey::from_request(&tuple);
    let mut clock = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) }, 0);
    let now = clock.tv_sec as u64 * 1_000_000_000 + clock.tv_nsec as u64;
    let mut routes = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map_mut("UDP_REPLY_TRACK").unwrap()).unwrap();
    let mut entry = routes.get(&key, 0).unwrap();
    entry.last_seen_ns = now - 2_000_000_000;
    let old_stamp = entry.last_seen_ns;
    routes.insert(&key, &entry, 0).unwrap();
    HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map_mut("FLOW_TRACK").unwrap()).unwrap()
        .remove(&tuple).unwrap();

    let reply = reply_packet([198, 51, 100, 9], 9999);
    let program: &mut SchedClassifier = bpf.program_mut("dae0_ingress_l2").unwrap().try_into().unwrap();
    assert_eq!(program.test_run(TestRunOptions { data_in: Some(&reply), ..TestRunOptions::new() })
        .unwrap().return_value, 7, "client-socket binding redirects the reply");
    let routes = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map_mut("UDP_REPLY_TRACK").unwrap()).unwrap();
    entry = routes.get(&key, 0).unwrap();
    assert!(entry.last_seen_ns > old_stamp, "reply keeps the client record alive");
    let bucket = reply_bucket(&key);
    let gates = Array::<_, u64>::try_from(bpf.map("TRACKING_GATES").unwrap()).unwrap();
    let version = gates.get(&bucket, 0).unwrap();
    let program: &mut SchedClassifier = bpf.program_mut("dae0_ingress_l2").unwrap().try_into().unwrap();
    assert_eq!(program.test_run(TestRunOptions { data_in: Some(&reply), ..TestRunOptions::new() })
        .unwrap().return_value, 7);
    let gates = Array::<_, u64>::try_from(bpf.map("TRACKING_GATES").unwrap()).unwrap();
    assert_eq!(gates.get(&bucket, 0).unwrap(), version,
        "fresh client-socket reads do not acquire the writer gate");
    let mut routes = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map_mut("UDP_REPLY_TRACK").unwrap()).unwrap();
    entry.last_seen_ns = now.saturating_sub(123_000_000_000);
    routes.insert(&key, &entry, 0).unwrap();
    let program: &mut SchedClassifier = bpf.program_mut("dae0_ingress_l2").unwrap().try_into().unwrap();
    assert_eq!(program.test_run(TestRunOptions { data_in: Some(&reply), ..TestRunOptions::new() })
        .unwrap().return_value, 0, "expired client socket cannot restore the reply");
    let routes = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map("UDP_REPLY_TRACK").unwrap()).unwrap();
    assert_eq!(routes.get(&key, 0).unwrap(), entry);

    // Keep the expired entry in the map and publish a different route for its key.
    assert_eq!(run(&mut bpf, &packet(11)), 7);
    let routes = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map("UDP_REPLY_TRACK").unwrap()).unwrap();
    let replacement = routes.get(&key, 0).unwrap();
    let mut expected_route = entry.route;
    expected_route.smac[5] = 11;
    assert_eq!(replacement.route, expected_route);
    assert_ne!(replacement.generation, entry.generation);
    assert!(replacement.last_seen_ns >= now);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root"]
fn udp_replies_use_client_socket_without_touching_flow_state() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    for name in ["lan_ingress_l2", "dae0_ingress_l2"] {
        let program: &mut SchedClassifier = bpf.program_mut(name).unwrap().try_into().unwrap();
        program.load().unwrap();
    }
    Array::try_from(bpf.map_mut("DAE_PARAM").unwrap()).unwrap()
        .set(0, &DaeParam { dae0_ifindex: 1, tproxy_port: 12345, ..DaeParam::default() }, 0).unwrap();
    assert_ne!(run(&mut bpf, &packet(10)), 2);
    let (tuple, _) = state(&bpf);
    let key = UdpReplyKey::from_request(&tuple);
    let mut clock = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) }, 0);
    let now = clock.tv_sec as u64 * 1_000_000_000 + clock.tv_nsec as u64;
    let mut states = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
    let mut flow = states.get(&tuple, 0).unwrap();
    flow.last_seen_seconds = clock.tv_sec as u32 + 2;
    states.insert(&tuple, &flow, 0).unwrap();
    let mut routes = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map_mut("UDP_REPLY_TRACK").unwrap()).unwrap();
    let mut client = routes.get(&key, 0).unwrap();
    client.last_seen_ns = now - 2_000_000_000;
    let old_stamp = client.last_seen_ns;
    routes.insert(&key, &client, 0).unwrap();
    let reply = reply_packet([198, 51, 100, 9], 3478);
    let program: &mut SchedClassifier = bpf.program_mut("dae0_ingress_l2").unwrap().try_into().unwrap();
    assert_eq!(program.test_run(TestRunOptions { data_in: Some(&reply), ..TestRunOptions::new() })
        .unwrap().return_value, 7);
    let routes = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map("UDP_REPLY_TRACK").unwrap()).unwrap();
    assert!(routes.get(&key, 0).unwrap().last_seen_ns > old_stamp,
        "reply refreshes the client socket independently of flow activity");
    let mut states = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
    flow.last_seen_seconds = (clock.tv_sec as u32).wrapping_sub(2);
    states.insert(&tuple, &flow, 0).unwrap();
    let program: &mut SchedClassifier = bpf.program_mut("dae0_ingress_l2").unwrap().try_into().unwrap();
    assert_eq!(program.test_run(TestRunOptions { data_in: Some(&reply), ..TestRunOptions::new() })
        .unwrap().return_value, 7);
    let routes = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map("UDP_REPLY_TRACK").unwrap()).unwrap();
    let refreshed = routes.get(&key, 0).unwrap();
    assert!(refreshed.last_seen_ns > old_stamp);
    assert_eq!(refreshed.route, client.route, "timestamp refresh preserves all route fields");
    let states = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map("FLOW_TRACK").unwrap()).unwrap();
    assert_eq!(states.get(&tuple, 0).unwrap(), flow, "reply does not query or refresh flow state");
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn full_cone_reply_routes_ignore_remote_and_isolate_client_ports() {
    for ipv6 in [false, true] {
        let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
        for name in ["lan_ingress_l2", "dae0_ingress_l2"] {
            let program: &mut SchedClassifier = bpf.program_mut(name).unwrap().try_into().unwrap();
            program.load().unwrap();
        }
        Array::try_from(bpf.map_mut("DAE_PARAM").unwrap()).unwrap()
            .set(0, &DaeParam { dae0_ifindex: 1, tproxy_port: 12345, ..DaeParam::default() }, 0).unwrap();
        let mut request = if ipv6 {
            let mut data = vec![0u8; 62];
            data[..12].copy_from_slice(&packet(10)[..12]);
            data[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
            data[14] = 0x60;
            data[18..20].copy_from_slice(&8u16.to_be_bytes());
            data[20] = 17; data[21] = 64;
            data[22..26].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
            data[37] = 2;
            data[38..42].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
            data[53] = 9;
            data[54..62].copy_from_slice(&packet(10)[34..42]);
            data
        } else { packet(10).to_vec() };
        let ports = if ipv6 { 54 } else { 34 };
        assert_eq!(run(&mut bpf, &request), 7);
        let (tuple, _) = state(&bpf);
        let key = UdpReplyKey::from_request(&tuple);
        request[if ipv6 { 53 } else { 33 }] = 10;
        request[ports + 2..ports + 4].copy_from_slice(&9999u16.to_be_bytes());
        assert_eq!(run(&mut bpf, &request), 7);
        let routes = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map("UDP_REPLY_TRACK").unwrap()).unwrap();
        assert_eq!(routes.keys().count(), 1, "remote IPs and ports share one client socket binding");
        let binding = routes.get(&key, 0).unwrap();
        let flows = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map("FLOW_TRACK").unwrap()).unwrap();
        assert_eq!(flows.keys().count(), 2, "connection decisions retain five-tuples");
        let keys: Vec<_> = flows.keys().collect::<Result<_, _>>().unwrap();
        let mut flows = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
        for flow in keys { flows.remove(&flow).unwrap(); }
        let mut reply = request.clone();
        if ipv6 {
            reply[22..38].copy_from_slice(&request[38..54]);
            reply[38..54].copy_from_slice(&request[22..38]);
        } else { reply = reply_packet([198, 51, 100, 9], 7777).to_vec(); }
        reply[ports..ports + 2].copy_from_slice(&7777u16.to_be_bytes());
        reply[ports + 2..ports + 4].copy_from_slice(&40000u16.to_be_bytes());
        let program: &mut SchedClassifier = bpf.program_mut("dae0_ingress_l2").unwrap().try_into().unwrap();
        assert_eq!(program.test_run(TestRunOptions { data_in: Some(&reply), ..TestRunOptions::new() })
            .unwrap().return_value, 7, "flow retirement does not affect the client route");
        reply[if ipv6 { 37 } else { 29 }] = 8;
        let program: &mut SchedClassifier = bpf.program_mut("dae0_ingress_l2").unwrap().try_into().unwrap();
        assert_eq!(program.test_run(TestRunOptions { data_in: Some(&reply), ..TestRunOptions::new() })
            .unwrap().return_value, 7, "unsolicited Full-Cone peer needs no forward flow");
        reply[ports + 2..ports + 4].copy_from_slice(&40002u16.to_be_bytes());
        let program: &mut SchedClassifier = bpf.program_mut("dae0_ingress_l2").unwrap().try_into().unwrap();
        assert_eq!(program.test_run(TestRunOptions { data_in: Some(&reply), ..TestRunOptions::new() })
            .unwrap().return_value, 0, "unpublished client port cannot borrow another socket route");
        request[ports..ports + 2].copy_from_slice(&40002u16.to_be_bytes());
        request[11] = 11;
        assert_eq!(run(&mut bpf, &request), 7, "another client port may own a different route");
        let other = UdpReplyKey { client_port: 40002, ..key };
        let routes = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map("UDP_REPLY_TRACK").unwrap()).unwrap();
        assert_eq!(routes.keys().count(), 2);
        assert_eq!(routes.get(&other, 0).unwrap().route.smac[5], 11);
        request[ports..ports + 2].copy_from_slice(&40000u16.to_be_bytes());
        assert_eq!(run(&mut bpf, &request), 2, "conflicting publisher is rejected");
        let routes = HashMap::<_, UdpReplyKey, UdpReplyEntry>::try_from(bpf.map("UDP_REPLY_TRACK").unwrap()).unwrap();
        assert_eq!(routes.get(&key, 0).unwrap(), binding, "conflict does not replace or renew the binding");
    }
}
