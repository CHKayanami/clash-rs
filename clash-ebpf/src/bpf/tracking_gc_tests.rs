use super::*;
use std::net::{Ipv4Addr, SocketAddr};
use aya::{EbpfLoader, maps::Array};
use clash_ebpf_common::{RedirectEntry, tracking::{
    TCP_ACTIVITY_INTERVAL, TCP_DIRECT_IDLE, UDP_TIMEOUT_NS, ACTIVE, CLOSING, DIRECT, PENDING, FIN_REV,
    gate::{bucket, reply_bucket},
}};

const BYTECODE: &[u8] = include_bytes!(env!("CLASH_EBPF_OBJECT"));

fn seconds(ns: u64) -> u32 { (ns / 1_000_000_000) as u32 }

// The kernel rechecks expiry on its own clock. Backdate even on a fresh boot
// using the same wrapping seconds representation as the datapath.
fn old_stamp() -> u32 { seconds(monotonic_ns().unwrap()).wrapping_sub(86_400) }

fn tuple(index: u16, proto: u8) -> RedirectTuple {
    RedirectTuple { src_port: index, proto, ip_version: 4, ..RedirectTuple::default() }
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn full_batch_returns_the_number_of_deletions() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let mut gc = Collector::new(&mut bpf).unwrap();
    let entry = FlowTrackEntry {
        last_seen_seconds: old_stamp(), state: 1, ..FlowTrackEntry::default()
    };
    let mut requests = Vec::with_capacity(GC_BATCH_SIZE);
    for port in 0..GC_BATCH_SIZE {
        let key = tuple(port as u16, 17);
        gc.flows.map.insert(&key, &entry, 0).unwrap();
        requests.push(entry.request(&key));
    }
    assert_eq!(gc.program.run(&requests).unwrap(), GC_BATCH_SIZE as u32);
    assert_eq!(gc.program.run(&requests).unwrap(), 0);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn bounded_batches_reclaim_expired_records_and_preserve_active_tcp() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let mut collector = Collector::new(&mut bpf).unwrap();
    let now = monotonic_ns().unwrap();
    let stale = old_stamp();
    for index in 0..(CHUNK * 2 + 17) as u16 {
        let entry = FlowTrackEntry { last_seen_seconds: stale, state: index as u32 + 1, ..FlowTrackEntry::default() };
        collector.flows.map.insert(&tuple(index, 17), &entry, 0).unwrap();
    }
    for (port, phase) in [(1, PENDING), (2, FIN_REV), (3, CLOSING)] {
        collector.flows.map.insert(&tuple(port, 6), &FlowTrackEntry {
            last_seen_seconds: stale, state: 1 | phase, ..FlowTrackEntry::default()
        }, 0).unwrap();
    }
    let tcp = tuple(u16::MAX, 6);
    collector.flows.map.insert(&tcp, &FlowTrackEntry { last_seen_seconds: seconds(now).wrapping_sub(100), state: 1 | DIRECT,
        ..FlowTrackEntry::default() }, 0).unwrap();
    let live_udp = tuple(u16::MAX, 17);
    collector.flows.map.insert(&live_udp, &FlowTrackEntry { last_seen_seconds: seconds(now), state: 2,
        ..FlowTrackEntry::default() }, 0).unwrap();
    let expired_reply = UdpReplyKey { client_port: 1 as u16, ..UdpReplyKey::default() };
    let live_reply = UdpReplyKey { client_port: 2 as u16, ..UdpReplyKey::default() };
    collector.replies.map.insert(&expired_reply, &UdpReplyEntry { last_seen_ns: 1,
        ..UdpReplyEntry::default() }, 0).unwrap();
    collector.replies.map.insert(&live_reply, &UdpReplyEntry { last_seen_ns: now,
        ..UdpReplyEntry::default() }, 0).unwrap();
    assert_eq!(collector.step(now, Duration::MAX), Duration::from_secs(5));
    assert!(collector.flows.cursor.is_none(), "multiple batches finish in one budget");
    assert_eq!(collector.flows.map.keys().count(), 2);
    assert!(collector.flows.map.get(&tcp, 0).is_ok());
    assert!(collector.flows.map.get(&live_udp, 0).is_ok());
    // A boot-relative timestamp cannot predate boot on a fresh kernel.
    assert_eq!(collector.replies.map.get(&expired_reply, 0).is_err(),
        now > UDP_TIMEOUT_NS + 1);
    assert!(collector.replies.map.get(&live_reply, 0).is_ok());
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn recheck_preserves_records_refreshed_after_the_batch_snapshot() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let mut scanner = Scanner::<RedirectTuple, FlowTrackEntry>::new(&bpf, "FLOW_TRACK").unwrap();
    let mut writer = Scanner::<RedirectTuple, FlowTrackEntry>::new(&bpf, "FLOW_TRACK").unwrap();
    let key = tuple(1, 17);
    let old = FlowTrackEntry { last_seen_seconds: old_stamp(), state: 1, ..FlowTrackEntry::default() };
    let fresh = FlowTrackEntry { last_seen_seconds: 1000, state: 1,
        route: RedirectEntry { ifindex: 9, ..RedirectEntry::default() }, ..FlowTrackEntry::default() };
    writer.map.insert(&key, &old, 0).unwrap();
    let mut gc = GcProgram::new(&mut bpf).unwrap();
    scanner.step(&mut gc, |key, observed| {
        if observed.activity() == old.activity() {
            writer.map.insert(key, &fresh, 0).unwrap();
            true
        } else { false }
    }).unwrap();
    assert_eq!(scanner.map.get(&key, 0).unwrap(), fresh);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn recheck_preserves_a_new_incarnation_even_with_the_same_expired_timestamp() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let mut scanner = Scanner::<RedirectTuple, FlowTrackEntry>::new(&bpf, "FLOW_TRACK").unwrap();
    let mut writer = Scanner::<RedirectTuple, FlowTrackEntry>::new(&bpf, "FLOW_TRACK").unwrap();
    let key = tuple(1, 6);
    let old = FlowTrackEntry { last_seen_seconds: old_stamp(),
        state: 1 | CLOSING, generation: 1, ..FlowTrackEntry::default() };
    let replacement = FlowTrackEntry { generation: 2, ..old };
    writer.map.insert(&key, &old, 0).unwrap();
    let mut gc = GcProgram::new(&mut bpf).unwrap();
    scanner.step(&mut gc, |key, observed| {
        if *observed == old {
            // Model a SYN/re-close replacing the scanned incarnation before
            // the collector rechecks it. Age alone cannot distinguish these.
            writer.map.insert(key, &replacement, 0).unwrap();
        }
        true
    }).unwrap();
    assert_eq!(scanner.map.get(&key, 0).unwrap(), replacement);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn collector_defers_to_a_writer_and_cannot_delete_its_replacement() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let mut gc = GcProgram::new(&mut bpf).unwrap();
    let mut states = Scanner::<RedirectTuple, FlowTrackEntry>::new(&bpf, "FLOW_TRACK").unwrap();
    let key = tuple(7, 17);
    let old = FlowTrackEntry { state: 1, generation: 2, last_seen_seconds: old_stamp(),
        ..FlowTrackEntry::default() };
    states.map.insert(&key, &old, 0).unwrap();
    let request = old.request(&key);
    let mut gates = Array::<_, u64>::try_from(bpf.map_mut("TRACKING_GATES").unwrap()).unwrap();
    // Pause a simulated writer inside its critical section. The real BPF
    // collector must defer rather than using its previously scanned record.
    gates.set(bucket(&key), &3, 0).unwrap();
    assert_eq!(gc.run(&[request]).unwrap(), 0);
    assert_eq!(states.map.get(&key, 0).unwrap(), old);
    let replacement = FlowTrackEntry { generation: 4, ..old };
    states.map.insert(&key, &replacement, 0).unwrap();
    gates.set(bucket(&key), &4, 0).unwrap();
    assert_eq!(gc.run(&[request]).unwrap(), 0, "old candidate cannot delete a reused tuple");
    assert_eq!(states.map.get(&key, 0).unwrap(), replacement);
    assert_eq!(gc.run(&[replacement.request(&key)]).unwrap(), 1);
    assert!(states.map.get(&key, 0).is_err());
}

// Lifecycle fixtures vary the packet clock independently of scheduling.
fn finish_sweep(collector: &mut Collector, now: u64) {
    collector.flows.next_at = now;
    collector.replies.next_at = now;
    collector.step(now, Duration::MAX);
    assert!(collector.flows.cursor.is_none() && collector.replies.cursor.is_none());
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn budget_preserves_cursor_while_pressured_peer_starts_new_sweeps() {
    let mut loader = EbpfLoader::new();
    loader.map_max_entries("FLOW_TRACK", 4096);
    loader.map_max_entries("UDP_REPLY_TRACK", 8);
    let mut bpf = loader.load(BYTECODE).unwrap();
    let mut collector = Collector::new(&mut bpf).unwrap();
    let now = 1_000_000_000_000;
    for index in 0..1025 {
        collector.flows.map.insert(&tuple(index, 6), &FlowTrackEntry {
            state: 1, last_seen_seconds: 1000, ..FlowTrackEntry::default()
        }, 0).unwrap();
    }
    for peer in 0..6 {
        collector.replies.map.insert(&UdpReplyKey { client_port: peer as u16, ..UdpReplyKey::default() },
            &UdpReplyEntry { last_seen_ns: now, ..UdpReplyEntry::default() }, 0).unwrap();
    }
    let second = 1_000_000_000;
    // Zero budget deterministically stops after one batch per due map.
    assert_eq!(collector.step(now, Duration::ZERO), Duration::from_secs(1));
    let cursor = collector.flows.cursor.unwrap();
    assert_eq!(collector.flows.schedule.pause(), Duration::from_secs(5));
    assert_eq!(collector.replies.entries, 6);
    assert_eq!(collector.replies.schedule.pause(), Duration::from_secs(1));
    for peer in 0..6 {
        collector.replies.map.remove(&UdpReplyKey { client_port: peer as u16,
            ..UdpReplyKey::default() }).unwrap();
    }
    collector.step(now + second, Duration::ZERO);
    assert_ne!(collector.flows.cursor.unwrap(), cursor);
    assert_eq!(collector.replies.entries, 0, "peer rescanned before flows finished");
    collector.step(now + 2 * second, Duration::MAX);
    assert!(collector.flows.cursor.is_none());
    assert_eq!(collector.flows.entries, 1025, "resume without double counting");
    assert_eq!(collector.flows.next_at, now + 7 * second);
    // The first low sweep exits pressure at t+1. Only replies back off.
    assert_eq!(collector.replies.next_at, now + 6 * second);
    assert_eq!(collector.step(now + 6 * second, Duration::MAX), Duration::from_secs(1));
    assert_eq!(collector.replies.next_at, now + 16 * second);
    assert_eq!(collector.flows.next_at, now + 7 * second);
    collector.step(now + 7 * second, Duration::MAX);
    assert_eq!(collector.replies.next_at, now + 16 * second, "independent idle backoff");
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn batch_results_distinguish_deleted_refreshed_replaced_and_busy_candidates() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let mut gc = GcProgram::new(&mut bpf).unwrap();
    let mut flows = Scanner::<RedirectTuple, FlowTrackEntry>::new(&bpf, "FLOW_TRACK").unwrap();
    let mut replies = Scanner::<UdpReplyKey, UdpReplyEntry>::new(&bpf, "UDP_REPLY_TRACK").unwrap();
    let now = monotonic_ns().unwrap();
    let old = FlowTrackEntry { state: 1, generation: 2, last_seen_seconds: old_stamp(),
        ..FlowTrackEntry::default() };
    for index in 1..=4 { flows.map.insert(&tuple(index, 17), &old, 0).unwrap(); }
    let fresh = FlowTrackEntry { last_seen_seconds: seconds(now), ..old };
    flows.map.insert(&tuple(2, 17), &fresh, 0).unwrap();
    let replacement = FlowTrackEntry { generation: 4, ..old };
    flows.map.insert(&tuple(3, 17), &replacement, 0).unwrap();
    let expired_key = UdpReplyKey { client_port: 5 as u16, ip_version: 4, ..UdpReplyKey::default() };
    let fresh_key = UdpReplyKey { client_port: 6 as u16, ..expired_key };
    let expired_stamp = now.checked_sub(UDP_TIMEOUT_NS + 1);
    let reply = UdpReplyEntry { last_seen_ns: expired_stamp.unwrap_or(now),
        generation: 2, ..UdpReplyEntry::default() };
    replies.map.insert(&expired_key, &reply, 0).unwrap();
    let live = UdpReplyEntry { last_seen_ns: now, ..reply };
    replies.map.insert(&fresh_key, &live, 0).unwrap();
    let mut requests = [TrackingGcRequest::default(); GC_BATCH_SIZE];
    for index in 0..4 { requests[index] = old.request(&tuple(index as u16 + 1, 17)); }
    requests[4] = reply.request(&expired_key);
    requests[5] = live.request(&fresh_key);
    let busy = bucket(&tuple(4, 17));
    assert_ne!(busy, bucket(&tuple(1, 17)));
    assert_ne!(busy, reply_bucket(&expired_key));
    let mut gates = Array::<_, u64>::try_from(bpf.map_mut("TRACKING_GATES").unwrap()).unwrap();
    gates.set(busy, &3, 0).unwrap();
    assert_eq!(gc.run(&requests).unwrap(), 1 + u32::from(expired_stamp.is_some()));
    assert!(flows.map.get(&tuple(1, 17), 0).is_err());
    assert_eq!(flows.map.get(&tuple(2, 17), 0).unwrap(), fresh);
    assert_eq!(flows.map.get(&tuple(3, 17), 0).unwrap(), replacement);
    assert_eq!(flows.map.get(&tuple(4, 17), 0).unwrap(), old);
    assert_eq!(replies.map.get(&expired_key, 0).is_err(), expired_stamp.is_some());
    assert!(replies.map.get(&fresh_key, 0).is_ok());
    assert_eq!(gc.run(&requests[..6]).unwrap(), 0, "partial batch cannot reuse stale requests");
    gates.set(busy, &4, 0).unwrap();
    assert_eq!(gc.run(&requests[3..4]).unwrap(), 1, "only one deletion in this batch");
    assert!(gc.run(&[TrackingGcRequest::default(); GC_BATCH_SIZE + 1]).is_err());
    assert_eq!(gc.run(&[]).unwrap(), 0);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn tcp_gc_folds_activity_and_rechecks_stale_idle_candidates() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let mut collector = Collector::new(&mut bpf).unwrap();
    let key = tuple(1, 6);
    let before = monotonic_ns().unwrap();
    let marked = FlowTrackEntry { state: 1 | DIRECT | ACTIVE, generation: 4,
        last_seen_seconds: seconds(before).wrapping_sub(TCP_ACTIVITY_INTERVAL),
        ..FlowTrackEntry::default() };
    collector.flows.map.insert(&key, &marked, 0).unwrap();
    finish_sweep(&mut collector, before);
    let clean = collector.flows.map.get(&key, 0).unwrap();
    assert_eq!(clean.state, 1 | DIRECT);
    assert!((seconds(before)..=seconds(monotonic_ns().unwrap())).contains(&clean.last_seen_seconds));
    assert_eq!(collector.flows.entries, 1, "mark clearing is not deletion");

    // Even a userspace clock far ahead cannot retire a fresh matching entry.
    finish_sweep(&mut collector, before + 1_000_000_000 * u64::from(TCP_DIRECT_IDLE + 2));
    assert_eq!(collector.flows.map.get(&key, 0).unwrap(), clean);
    let stale = FlowTrackEntry { last_seen_seconds: old_stamp(), ..clean };
    let renewed = FlowTrackEntry { state: stale.state | ACTIVE, ..stale };
    collector.flows.map.insert(&key, &renewed, 0).unwrap();
    assert_eq!(collector.program.run(&[stale.request(&key)]).unwrap(), 0);
    assert_eq!(collector.flows.map.get(&key, 0).unwrap(), renewed);
    collector.flows.map.insert(&key, &stale, 0).unwrap();
    finish_sweep(&mut collector, monotonic_ns().unwrap());
    assert_eq!(collector.flows.map.keys().count(), 0);
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn failed_batches_back_off_independently_and_preserve_peer_progress() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let mut gc = Collector::new(&mut bpf).unwrap();
    let now = monotonic_ns().unwrap();
    let stale = old_stamp();
    for i in 0..(CHUNK * 2 + 1) as u16 {
        gc.flows.map.insert(&tuple(i, 17), &FlowTrackEntry {
            last_seen_seconds: stale, state: 1, ..FlowTrackEntry::default()
        }, 0).unwrap();
    }
    // An oversized request makes GcProgram::run fail even on an empty map.
    gc.replies.requests.resize(GC_BATCH_SIZE + 1, TrackingGcRequest::default());
    let second = 1_000_000_000;
    assert_eq!(gc.step(now, Duration::ZERO), Duration::from_secs(1));
    assert!(gc.replies.requests.is_empty() && gc.replies.cursor.is_none());
    assert_eq!(gc.replies.next_at, now + second);
    assert!(gc.flows.cursor.is_some());
    gc.replies.requests.resize(GC_BATCH_SIZE + 1, TrackingGcRequest::default());
    assert_eq!(gc.step(now + second, Duration::MAX), Duration::from_secs(2));
    assert_eq!(gc.flows.map.keys().count(), 0);
    assert_eq!(gc.flows.next_at, now + 6 * second);
    assert_eq!(gc.replies.next_at, now + 3 * second);
    let key = UdpReplyKey::default();
    gc.replies.map.insert(&key, &UdpReplyEntry { last_seen_ns: now,
        ..UdpReplyEntry::default() }, 0).unwrap();
    gc.step(now + 3 * second, Duration::MAX);
    assert_eq!(gc.replies.entries, 1, "successful retry scanned the live reply");
    assert_eq!(gc.flows.next_at, now + 6 * second);
    assert_eq!(gc.replies.next_at, now + 8 * second);
    gc.flows.requests.resize(GC_BATCH_SIZE + 1, TrackingGcRequest::default());
    gc.step(now + 6 * second, Duration::MAX);
    assert_eq!(gc.flows.next_at, now + 7 * second);
    assert_eq!(gc.replies.next_at, now + 8 * second);
}

#[tokio::test]
#[ignore = "requires root and freshly built BPF bytecode; uses isolated loopback"]
async fn proxy_ownership_survives_idle_route_replacement_and_half_close() {
    use std::sync::Arc;
    use crate::{EbpfListener, netlink::NlSock, netns::DaeNs};
    use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpSocket, time::timeout};

    let ns = Arc::new(DaeNs::new().unwrap());
    let client = ns.with_daens(|| {
        let mut nl = NlSock::new().unwrap();
        let (lo, _) = nl.get_link("lo").unwrap();
        nl.set_link_up(lo, true).unwrap();
        TcpSocket::new_v4().unwrap()
    }).unwrap();
    let listener = EbpfListener::bind(&ns, 12345, true).unwrap();
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 12345));
    let (mut client, (mut accepted, session)) = timeout(Duration::from_secs(3), async {
        tokio::try_join!(client.connect(target), listener.accept_tcp())
    }).await.unwrap().unwrap();

    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let mut gc = Collector::new(&mut bpf).unwrap();
    gc.flows.owners = listener.owners.clone();
    let ip = Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets();
    let key = RedirectTuple {
        src_ip: ip, dst_ip: ip, dst_port: target.port(),
        ..tuple(client.local_addr().unwrap().port(), 6)
    };
    let now = monotonic_ns().unwrap();
    for (generation, phase) in [(2, 0), (4, FIN_REV)] {
        let entry = FlowTrackEntry { state: 1 | phase, generation,
            last_seen_seconds: old_stamp(), ..FlowTrackEntry::default() };
        gc.flows.map.insert(&key, &entry, 0).unwrap();
        let orphan = RedirectTuple { src_port: key.src_port ^ 1, ..key };
        gc.flows.map.insert(&orphan, &entry, 0).unwrap();
        finish_sweep(&mut gc, now);
        assert_eq!(gc.flows.map.get(&key, 0).unwrap(), entry);
        assert_eq!(gc.flows.entries, 1);
        assert!(gc.flows.map.get(&orphan, 0).is_err());
    }
    client.write_all(b"x").await.unwrap();
    assert_eq!(accepted.read_u8().await.unwrap(), b'x');
    drop(accepted);
    drop(session);
    finish_sweep(&mut gc, now);
    assert_eq!(gc.flows.entries, 1, "keep the route for final ACKs");
    gc.flows.owners.expire_grace();
    // Neither map is due. A maintenance wake must still reap the last burst.
    gc.step(now, SCAN_BUDGET);
    assert!(!gc.flows.owners.is_owned(&gc.flows.map.get(&key, 0).unwrap().request(&key)));
    finish_sweep(&mut gc, now);
    assert_eq!(gc.flows.map.keys().count(), 0);
}

#[test]
#[ignore = "requires root and freshly built BPF bytecode; fills an isolated flow map"]
fn full_sweep_preserves_live_tcp_during_owner_churn() {
    full_sweep_with_churn(6, 2);
}

#[test]
#[ignore = "requires root and freshly built BPF bytecode; fills an isolated flow map"]
fn mixed_sweep_batches_udp_among_live_tcp() {
    let runs = full_sweep_with_churn(17, 10);
    // 9,831 UDP candidates need 154 runs plus at most one tail per
    // lookup chunk. Leave room for partially filled kernel hash batches.
    assert!(runs < 400, "live TCP fragmented the UDP batches: {runs} runs");
}

fn full_sweep_with_churn(expired_proto: u8, expire_every: u32) -> usize {
    use std::{sync::Barrier, thread};

    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let mut gc = Collector::new(&mut bpf).unwrap();
    let owners = gc.flows.owners.clone();
    let mut live = Vec::new();
    let ip = Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets();
    let entry = FlowTrackEntry { state: 1, generation: 2, last_seen_seconds: old_stamp(),
        ..FlowTrackEntry::default() };
    for index in 0..gc.flows.capacity {
        let port = (index % 60000 + 1) as u16;
        let dst = 443 + (index / 60000) as u16;
        let owned = index % expire_every != 0;
        let proto = if owned { 6 } else { expired_proto };
        let key = RedirectTuple { src_ip: ip, dst_ip: ip, dst_port: dst, ..tuple(port, proto) };
        gc.flows.map.insert(&key, &entry, 0).unwrap();
        if owned {
            live.push(owners.acquire((Ipv4Addr::LOCALHOST, port).into(),
                (Ipv4Addr::LOCALHOST, dst).into()));
        }
    }

    let before = gc.program.runs;
    let barrier = Barrier::new(2);
    thread::scope(|scope| {
        let churn = scope.spawn(|| {
            let mut latencies = Vec::with_capacity(10000);
            barrier.wait();
            for port in 1..=10000 {
                let start = Instant::now();
                drop(owners.acquire((Ipv4Addr::LOCALHOST, port).into(),
                    (Ipv4Addr::LOCALHOST, 8443).into()));
                latencies.push(start.elapsed());
            }
            latencies.sort_unstable();
            latencies[9900]
        });
        barrier.wait();
        let mut now = monotonic_ns().unwrap();
        let mut work = Duration::ZERO;
        for rounds in 1..=gc.flows.capacity {
            let start = Instant::now();
            let delay = gc.step(now, SCAN_BUDGET);
            work += start.elapsed();
            if gc.flows.cursor.is_none() {
                assert_eq!(gc.flows.entries, live.len());
                eprintln!("full sweep: {rounds} slices, {work:?} work, {} runs, owner p99 {:?}",
                    gc.program.runs - before, churn.join().unwrap());
                return;
            }
            now += delay.as_nanos() as u64;
        }
        panic!("scan did not finish");
    });
    assert_eq!(gc.flows.map.keys().count(), live.len());
    gc.program.runs - before
}

#[test]
#[ignore = "requires freshly built BPF bytecode and root; attaches no hooks"]
fn worker_shutdown_interrupts_idle_sleep() {
    let mut bpf = EbpfLoader::new().load(BYTECODE).unwrap();
    let worker = start(Collector::new(&mut bpf).unwrap(), TcpOwners::default()).unwrap();
    let before = Instant::now();
    drop(worker);
    assert!(before.elapsed() < Duration::from_secs(2));
}
