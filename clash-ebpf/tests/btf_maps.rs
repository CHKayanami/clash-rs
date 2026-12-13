//! Validate the actual embedded object, including BTF-derived map sizes.
//! Build clash-ebpf-bpf first, then run these ignored tests explicitly.
#![cfg(target_os = "linux")]

use aya::programs::Program;
use aya_obj::{Map, Object, generated::bpf_map_type::*};
use clash_ebpf_common::{
    DaeEvent, DaeParam, PIDName, ParseTransportCtx, TcpSocketPolicy,
    RedirectTuple, FlowTrackEntry, UdpReplyEntry, TrackingGcBatch, tracking::gate::BUCKETS,
};
use std::mem::size_of;

const BYTECODE: &[u8] = include_bytes!(env!("CLASH_EBPF_OBJECT"));

#[test]
#[ignore = "requires freshly built eBPF bytecode"]
fn btf_map_definitions_match_userspace_abi() {
    assert!(!BYTECODE.is_empty(), "build clash-ebpf-bpf first");
    let obj = Object::parse(BYTECODE).expect("parse embedded eBPF object");
    assert!(
        obj.btf.is_some(),
        "BTF must be emitted for BTF map definitions"
    );
    // Names and metadata are the ABI used by the userspace loader. The parsed
    // packet scratch value is private to the BPF binary (None below).
    let expected = [
        (
            "DAE_PARAM",
            BPF_MAP_TYPE_ARRAY,
            1,
            4,
            Some(size_of::<DaeParam>()),
        ),
        (
            "BYPASS_SRC_PORTS",
            BPF_MAP_TYPE_HASH,
            1,
            2,
            Some(1),
        ),
        (
            "BYPASS_DST_PORTS",
            BPF_MAP_TYPE_HASH,
            1,
            2,
            Some(1),
        ),
        (
            "BYPASS_SRC_IPS",
            BPF_MAP_TYPE_LPM_TRIE,
            1,
            8,
            Some(1),
        ),
        (
            "BYPASS_SRC_IP6S",
            BPF_MAP_TYPE_LPM_TRIE,
            1,
            20,
            Some(1),
        ),
        (
            "BYPASS_DST_IPS",
            BPF_MAP_TYPE_LPM_TRIE,
            1,
            8,
            Some(1),
        ),
        (
            "BYPASS_DST_IP6S",
            BPF_MAP_TYPE_LPM_TRIE,
            1,
            20,
            Some(1),
        ),
        ("PROXY_SRC_PORTS", BPF_MAP_TYPE_HASH, 256, 2, Some(1)),
        ("PROXY_DST_PORTS", BPF_MAP_TYPE_HASH, 256, 2, Some(1)),
        ("PROXY_SRC_IPS", BPF_MAP_TYPE_LPM_TRIE, 1024, 8, Some(1)),
        ("PROXY_SRC_IP6S", BPF_MAP_TYPE_LPM_TRIE, 1024, 20, Some(1)),
        ("PROXY_DST_IPS", BPF_MAP_TYPE_LPM_TRIE, 1024, 8, Some(1)),
        ("PROXY_DST_IP6S", BPF_MAP_TYPE_LPM_TRIE, 1024, 20, Some(1)),
        ("PROXY_SRC_MACS", BPF_MAP_TYPE_HASH, 1024, 6, Some(1)),
        (
            "DYNAMIC_BYPASS_DST_IPS",
            BPF_MAP_TYPE_LRU_HASH,
            16384,
            4,
            Some(1),
        ),
        (
            "DYNAMIC_BYPASS_DST_IP6S",
            BPF_MAP_TYPE_LRU_HASH,
            16384,
            16,
            Some(1),
        ),
        ("FLOW_TRACK", BPF_MAP_TYPE_HASH, 98304, size_of::<RedirectTuple>(), Some(size_of::<FlowTrackEntry>())),
        ("FLOW_SCRATCH", BPF_MAP_TYPE_PERCPU_ARRAY, 1, 4, Some(88)),
        ("UDP_REPLY_TRACK", BPF_MAP_TYPE_HASH, 32768, 24, Some(size_of::<UdpReplyEntry>())),
        ("TRACKING_GATES", BPF_MAP_TYPE_ARRAY, BUCKETS, 4, Some(8)),
        ("TRACKING_GC_REQUEST", BPF_MAP_TYPE_ARRAY, 1, 4, Some(size_of::<TrackingGcBatch>())),
        ("TCP_SOCKET_POLICY", BPF_MAP_TYPE_SK_STORAGE, 0, 4, Some(4)),
        ("LISTEN_SOCKET_MAP", BPF_MAP_TYPE_SOCKMAP, 4, 4, Some(4)),
        (
            "PARSE_CTX_MAP",
            BPF_MAP_TYPE_PERCPU_ARRAY,
            1,
            4,
            Some(size_of::<ParseTransportCtx>()),
        ),
        (
            "COOKIE_PID_MAP",
            BPF_MAP_TYPE_HASH,
            65536,
            8,
            Some(size_of::<PIDName>()),
        ),
        ("PROXY_PROCESSES", BPF_MAP_TYPE_HASH, 256, 16, Some(1)),
        ("BYPASS_PROCESSES", BPF_MAP_TYPE_HASH, 256, 16, Some(1)),
        ("BYPASS_DSCPS", BPF_MAP_TYPE_HASH, 64, 1, Some(1)),
        ("BYPASS_FWMARKS", BPF_MAP_TYPE_HASH, 256, 4, Some(1)),
        // Aya now records the event type in BTF; the loader clears the ring
        // buffer's value size before creating the kernel map.
        ("EVENT_RINGBUF", BPF_MAP_TYPE_RINGBUF, 262144, 0, Some(size_of::<DaeEvent>())),
        ("PARSED_PKT_MAP", BPF_MAP_TYPE_PERCPU_ARRAY, 1, 4, Some(56)),
    ];
    assert_eq!(
        obj.maps
            .values()
            .filter(|map| matches!(map, Map::Btf(_)))
            .count(),
        expected.len()
    );
    for (name, map_type, capacity, key_size, value_size) in expected {
        let map = obj
            .maps
            .get(name)
            .unwrap_or_else(|| panic!("missing map {name}"));
        let Map::Btf(btf_map) = map else {
            panic!("{name} still uses a legacy definition")
        };
        assert_eq!(map.map_type(), map_type as u32, "{name}: type");
        assert_eq!(map.max_entries(), capacity, "{name}: capacity");
        assert_eq!(map.key_size() as usize, key_size, "{name}: key ABI");
        if let Some(value_size) = value_size {
            assert_eq!(map.value_size() as usize, value_size, "{name}: value ABI");
        } else {
            assert!(map.value_size() > 0, "{name}: empty scratch value");
        }
        let flags = if map_type == BPF_MAP_TYPE_LPM_TRIE
            || map_type == BPF_MAP_TYPE_SK_STORAGE
            || matches!(name, "FLOW_TRACK" | "UDP_REPLY_TRACK")
        {
            1
        } else {
            0
        }; // BPF_F_NO_PREALLOC
        assert_eq!(map.map_flags(), flags, "{name}: flags");
        if map_type != BPF_MAP_TYPE_RINGBUF {
            assert_ne!(btf_map.def.btf_key_type_id, 0, "{name}: missing key type");
            assert_ne!(
                btf_map.def.btf_value_type_id, 0,
                "{name}: missing value type"
            );
        }
    }
}

#[test]
#[ignore = "requires freshly built eBPF bytecode and privileges to load BPF"]
fn btf_maps_and_programs_load_without_attaching() {
    assert!(!BYTECODE.is_empty(), "build clash-ebpf-bpf first");
    // Loading allocates temporary maps/programs. No hooks are attached and all
    // FDs are released when the test finishes, so live traffic is unaffected.
    let mut bpf = aya::EbpfLoader::new()
        .load(BYTECODE)
        .expect("create BTF maps");
    for (name, program) in bpf.programs_mut() {
        let result = match program {
            Program::SchedClassifier(program) => program.load(),
            Program::SkLookup(program) => program.load(),
            Program::CgroupSock(program) => program.load(),
            Program::CgroupSockAddr(program) => program.load(),
            _ => panic!("unexpected program type for {name}"),
        };
        result.unwrap_or_else(|error| panic!("load {name}: {error}"));
    }
}

#[test]
#[ignore = "requires root, writable cgroup2 and iproute2; run with --test-threads=1"]
fn cgroup_socket_identity_and_active_open_are_preserved() {
    use aya::{
        maps::{HashMap, SkStorage},
        programs::CgroupAttachMode,
    };
    use std::{
        fs,
        net::{TcpListener, TcpStream, UdpSocket},
        os::fd::AsRawFd,
        path::PathBuf,
    };

    // Attach only to a new, temporary cgroup containing this test process.
    // Restore membership before deleting the cgroup, including on panic.
    struct Membership {
        original: PathBuf,
        temporary: PathBuf,
        pid: String,
    }
    impl Drop for Membership {
        fn drop(&mut self) {
            fs::write(self.original.join("cgroup.procs"), &self.pid)
                .expect("restore test cgroup");
            fs::remove_dir(&self.temporary).expect("remove test cgroup");
        }
    }
    let current = fs::read_to_string("/proc/self/cgroup").unwrap();
    let relative = current
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .unwrap();
    let original =
        PathBuf::from("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
    let temporary = PathBuf::from(format!(
        "/sys/fs/cgroup/clash-ebpf-opt-test-{}",
        std::process::id()
    ));
    fs::create_dir(&temporary).expect("create isolated cgroup");
    let membership = Membership {
        original,
        temporary,
        pid: std::process::id().to_string(),
    };
    let mut bpf = aya::EbpfLoader::new().map_max_entries("FLOW_TRACK", 1)
        .load(BYTECODE).unwrap();
    let cgroup = fs::File::open(&membership.temporary).unwrap();
    for name in [
        "tproxy_wan_cg_sock_create",
        "tproxy_wan_cg_sock_release",
        "tproxy_wan_cg_connect4",
        "tproxy_wan_cg_connect6",
        "tproxy_wan_cg_sendmsg4",
    ] {
        match bpf.program_mut(name).unwrap() {
            Program::CgroupSock(p) => {
                p.load().unwrap();
                p.attach(&cgroup, CgroupAttachMode::Single).unwrap();
            }
            Program::CgroupSockAddr(p) => {
                p.load().unwrap();
                p.attach(&cgroup, CgroupAttachMode::Single).unwrap();
            }
            _ => panic!("wrong program type"),
        }
    }
    fs::write(membership.temporary.join("cgroup.procs"), &membership.pid).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let policy =
        SkStorage::<_, TcpSocketPolicy>::try_from(bpf.map("TCP_SOCKET_POLICY").unwrap())
            .unwrap();
    assert_eq!(policy.get(&client, 0).unwrap(), TcpSocketPolicy {
        decision: TcpSocketPolicy::ACTIVE, control: 0, _pad: [0; 2],
    });
    assert!(matches!(
        policy.get(&listener, 0),
        Err(aya::maps::MapError::KeyNotFound)
    ));
    assert!(matches!(
        policy.get(&server, 0),
        Err(aya::maps::MapError::KeyNotFound)
    ));

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.connect(listener.local_addr().unwrap()).unwrap();
    assert!(matches!(
        policy.get(&udp, 0),
        Err(aya::maps::MapError::KeyNotFound)
    ));
    let mut cookie = 0u64;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    assert_eq!(
        unsafe {
            libc::getsockopt(
                udp.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_COOKIE,
                (&mut cookie as *mut u64).cast(),
                &mut len,
            )
        },
        0
    );
    let identities =
        HashMap::<_, u64, PIDName>::try_from(bpf.map("COOKIE_PID_MAP").unwrap())
            .unwrap();
    let before = identities.get(&cookie, 0).unwrap();
    struct Comm([u8; 16]);
    impl Drop for Comm {
        fn drop(&mut self) {
            unsafe {
                libc::prctl(libc::PR_SET_NAME, self.0.as_ptr());
            }
        }
    }
    let mut comm = Comm([0; 16]);
    assert_eq!(
        unsafe { libc::prctl(libc::PR_GET_NAME, comm.0.as_mut_ptr()) },
        0
    );
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_NAME, c"ebpf-refresh".as_ptr()) },
        0
    );
    udp.send_to(b"refresh", listener.local_addr().unwrap())
        .unwrap();
    let refreshed = identities.get(&cookie, 0).unwrap();
    assert_eq!(refreshed.pid, before.pid);
    assert_eq!(&refreshed.pname[..12], b"ebpf-refresh");
    assert_ne!(refreshed.pname, before.pname);

    std::thread::spawn(move || check_wan_tcp_policy(&mut bpf)).join().unwrap();
}

fn monotonic_seconds() -> u32 {
    let mut clock = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) }, 0);
    clock.tv_sec as u32
}

fn check_wan_tcp_policy(bpf: &mut aya::Ebpf) {
    use aya::{maps::{Array, HashMap, SkStorage}, programs::{SchedClassifier, TcAttachType, tc}};
    use clash_ebpf_common::tracking::{ACTIVE, DIRECT, PENDING, TCP_PHASE};
    use socket2::{Domain, SockRef, Socket, Type};
    use std::{io::{self, Write}, net::{IpAddr, TcpListener, TcpStream}, process::{Command, id}, time::Duration};

    // This worker's private namespace disappears with the thread and its sockets.
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "{}", io::Error::last_os_error());
    for args in [
        &["link", "set", "lo", "up"][..],
        &["addr", "add", "192.0.2.1/32", "dev", "lo"][..],
        &["-6", "addr", "add", "2001:db8::1/128", "dev", "lo", "nodad"][..],
    ] {
        let output = Command::new("ip").args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
    }

    let listener = TcpListener::bind("192.0.2.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    Array::try_from(bpf.map_mut("DAE_PARAM").unwrap()).unwrap()
        .set(0, &DaeParam { dae0_ifindex: 1, proxy_local: 1, ..DaeParam::default() }, 0).unwrap();
    HashMap::<_, u16, u8>::try_from(bpf.map_mut("BYPASS_DST_PORTS").unwrap()).unwrap()
        .insert(&addr.port(), &1, 0).unwrap();
    tc::qdisc_add_clsact(c"lo").unwrap();
    // A shared LAN/WAN device must continue into the WAN classifier.
    let observer: &mut SchedClassifier = bpf.program_mut("lan_egress_l2")
        .unwrap().try_into().unwrap();
    observer.load().unwrap();
    observer.attach(c"lo", TcAttachType::Egress).unwrap();
    // Loopback emits an Ethernet header at TC egress.
    let program: &mut SchedClassifier = bpf.program_mut("wan_egress_l2").unwrap().try_into().unwrap();
    program.load().unwrap();
    program.attach(c"lo", TcAttachType::Egress).unwrap();

    check_proxy_identity_refresh(bpf);

    let other_flow = RedirectTuple { src_port: 1, proto: 17, ip_version: 4, ..RedirectTuple::default() };
    let mut flows = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(bpf.take_map("FLOW_TRACK").unwrap()).unwrap();
    let mut policy = SkStorage::<_, TcpSocketPolicy>::try_from(
        bpf.take_map("TCP_SOCKET_POLICY").unwrap()).unwrap();
    let connect = || {
        let client = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        assert_eq!(policy.get(&client, 0).unwrap().decision, TcpSocketPolicy::DIRECT, "socket caches the direct verdict");
        let _server = listener.accept().unwrap();
    };

    connect();
    assert_eq!(flows.keys().count(), 0, "local TCP direct leaves no flow record");
    let entry = FlowTrackEntry::default();
    flows.insert(&other_flow, &entry, 0).unwrap();
    connect();
    assert_eq!(flows.get(&other_flow, 0).unwrap(), entry, "full table still permits local TCP direct");
    flows.remove(&other_flow).unwrap();

    // Create both sockets before enabling the PID guard to avoid the
    // sock_create bypass mark. Seed an existing decision as on reconnect.
    let control = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    let mut client = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    let (_server, _) = listener.accept().unwrap();
    let proxy = TcpSocketPolicy { decision: TcpSocketPolicy::PROXY,
        control: 0, _pad: [0; 2] };
    policy.insert(&control, &proxy, 0).unwrap();
    policy.insert(&client, &proxy, 0).unwrap();
    // Redirect to a nonexistent device in this isolated namespace.
    let param = DaeParam { dae0_ifindex: 9999, proxy_local: 1,
        control_plane_pid: id(), ..DaeParam::default() };
    let mut params = Array::try_from(bpf.take_map("DAE_PARAM").unwrap()).unwrap();
    params.set(0, &param, 0).unwrap();
    control.connect_timeout(&addr.into(), Duration::from_secs(2)).unwrap();
    let (_peer, _) = listener.accept().unwrap();
    assert_eq!(policy.get(&control, 0).unwrap(), TcpSocketPolicy {
        control: 1, ..proxy
    });
    assert_eq!(flows.keys().count(), 0);

    // The cookie map now matches the control PID, but the earlier connection
    // cached a non-control identity. Its proxy hit must still finish the handshake.
    let cookie = SockRef::from(&client).cookie().unwrap();
    let identities = HashMap::<_, u64, PIDName>::try_from(
        bpf.map("COOKIE_PID_MAP").unwrap()).unwrap();
    assert_eq!(identities.get(&cookie, 0).unwrap().pid, id());
    let ip = match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        _ => unreachable!(),
    };
    let key = RedirectTuple { src_ip: ip, dst_ip: ip,
        src_port: client.local_addr().unwrap().port(), dst_port: addr.port(),
        proto: 6, ip_version: 4, ..RedirectTuple::default() };
    flows.insert(&key, &FlowTrackEntry { state: 1 | PENDING, generation: 2,
        last_seen_seconds: monotonic_seconds(),
        ..FlowTrackEntry::default() }, 0).unwrap();
    client.write_all(b"proxy").unwrap();
    let established = flows.get(&key, 0).unwrap();
    assert_eq!(established.state & (DIRECT | TCP_PHASE | ACTIVE), 0);
    assert_eq!(established.route.from_wan, 1);
    assert_eq!(policy.get(&client, 0).unwrap(), proxy);
}

fn check_proxy_identity_refresh(bpf: &mut aya::Ebpf) {
    use aya::maps::{Array, HashMap, RingBuf, SkStorage};
    use clash_ebpf_common::DaeEventType;
    use socket2::{Domain, Socket, Type};
    use std::{mem::offset_of, net::SocketAddr, process::id};

    let mut params = Array::try_from(bpf.map_mut("DAE_PARAM").unwrap()).unwrap();
    let original: DaeParam = params.get(&0, 0).unwrap();
    // Keep SYNs in the test namespace, without needing a listening proxy.
    params.set(0, &DaeParam { dae0_ifindex: 9999, log_events: 1, ..original }, 0).unwrap();
    let mut events = RingBuf::try_from(bpf.take_map("EVENT_RINGBUF").unwrap()).unwrap();
    let proxy = TcpSocketPolicy { decision: TcpSocketPolicy::PROXY,
        control: 0, _pad: [0; 2] };
    for (domain, dst, version) in [
        (Domain::IPV4, "192.0.2.1:19002", 4),
        (Domain::IPV6, "[2001:db8::1]:19002", 6),
    ] {
        let addr: SocketAddr = dst.parse().unwrap();
        let socket = Socket::new(domain, Type::STREAM, None).unwrap();
        socket.set_nonblocking(true).unwrap();
        // Seed a former control caller. The real connect hook must clear
        // only its identity byte and keep the previously cached decision.
        let mut policies = SkStorage::try_from(
            bpf.map_mut("TCP_SOCKET_POLICY").unwrap()).unwrap();
        policies.insert(&socket, &TcpSocketPolicy { control: 1, ..proxy }, 0).unwrap();
        let err = socket.connect(&addr.into()).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINPROGRESS));
        assert_eq!(policies.get(&socket, 0).unwrap(), proxy);

        let mut flows = HashMap::<_, RedirectTuple, FlowTrackEntry>::try_from(
            bpf.map_mut("FLOW_TRACK").unwrap()).unwrap();
        let key = flows.keys().next().unwrap().unwrap();
        assert_eq!((key.ip_version, key.dst_port), (version, addr.port()));
        assert_eq!(flows.get(&key, 0).unwrap().route.from_wan, 1);
        let event = events.next().expect("cached proxy SYN emits a redirect event");
        let kind = offset_of!(DaeEvent, type_);
        let pid = offset_of!(DaeEvent, pid);
        assert_eq!(&event[kind..kind + 4], &(DaeEventType::Redirected as u32).to_ne_bytes());
        assert_eq!(&event[pid..pid + 4], &id().to_ne_bytes());
        drop(socket);
        flows.remove(&key).unwrap();
    }
    Array::try_from(bpf.map_mut("DAE_PARAM").unwrap()).unwrap()
        .set(0, &original, 0).unwrap();
}
