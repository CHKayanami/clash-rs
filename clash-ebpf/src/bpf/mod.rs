//! eBPF program management and TC/cgroup attachment using Aya.

use crate::{
    EbpfListener, StaticRules, interfaces::Interfaces,
    netlink::{self, NlSock}, netns::DaeNs,
};
use clash_ebpf_common::{DaeEvent, DaeEventType, DaeParam};

pub const EMBEDDED_BPF_OBJECT: &[u8] = include_bytes!(env!("CLASH_EBPF_OBJECT"));

use aya::maps::{Array, MapData, RingBuf, SockMap};
use aya::programs::cgroup_sock::CgroupSockLink;
use aya::programs::cgroup_sock_addr::CgroupSockAddrLink;
use aya::programs::sk_lookup::{SkLookup, SkLookupLink};
use aya::programs::tc::{SchedClassifierLink, TcError, qdisc_add_clsact};
use aya::programs::{
    CgroupAttachMode, CgroupSock, CgroupSockAddr, SchedClassifier, TcAttachType,
};
use aya::{Ebpf, EbpfLoader};

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{File, read_to_string};
use std::io;
use std::mem::{size_of, take};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{BorrowedFd, RawFd};
use std::ptr::read_unaligned;
use std::time::Instant;
use tokio::io::{Interest, unix::AsyncFd};
use tokio::task::AbortHandle;
use tracing::{debug, error, info, trace, warn};

mod dynamic;
mod event_log;
mod static_bypass;
mod static_maps;
mod tracking_gc;
mod tracking_gc_program;
use static_maps::StaticMaps;
use dynamic::DynamicBypass;
use event_log::EventLogLimits;

/// Keep inactive maps minimal; their BPF references still
/// require a real map, so zero capacity is not valid for a hash map.
fn load_object(
    obj_bytes: &[u8], param: &DaeParam, maps: &StaticMaps,
) -> Result<Ebpf, String> {
    if obj_bytes.is_empty() {
        return Err(
            "eBPF ELF bytecode is empty; build clash-ebpf-bpf before enabling eBPF"
                .to_string(),
        );
    }

    let mut loader = EbpfLoader::new();
    for (name, capacity) in maps.capacities()? {
        loader.map_max_entries(name, capacity);
    }
    if param.proxy_local == 0 {
        loader.map_max_entries("COOKIE_PID_MAP", 1);
    }
    if param.direct_offload_enabled == 0 {
        loader.map_max_entries("DYNAMIC_BYPASS_DST_IPS", 1);
        loader.map_max_entries("DYNAMIC_BYPASS_DST_IP6S", 1);
    }
    loader
        .load(obj_bytes)
        .map_err(|e| format!("Failed to load eBPF object: {e}"))
}

#[repr(C)]
#[derive(Default)]
struct BpfBatchAttr {
    in_batch: u64,
    out_batch: u64,
    keys: u64,
    values: u64,
    count: u32,
    map_fd: u32,
    elem_flags: u64,
    flags: u64,
}

unsafe fn bpf_batch_syscall(
    cmd: libc::c_long,
    attr: &mut BpfBatchAttr,
) -> Result<(), i64> {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *mut BpfBatchAttr as *mut libc::c_void,
            size_of::<BpfBatchAttr>(),
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO) as i64)
    } else {
        Ok(())
    }
}

pub struct BpfProgramManager {
    tc_links: Vec<SchedClassifierLink>,
    daens_tc_links: Vec<SchedClassifierLink>,
    prepared_qdiscs: HashSet<(bool, String)>,
    created_qdiscs: HashSet<(String, u32)>,
    cgroup_sock_links: Vec<CgroupSockLink>,
    cgroup_sock_addr_links: Vec<CgroupSockAddrLink>,
    sk_lookup_link: Option<SkLookupLink>,
    event_abort: Option<AbortHandle>,
    tracking_worker: Option<tracking_gc::Worker>,
    dynamic: DynamicBypass,
    // Keep last so natural drop order releases links/workers before maps/programs.
    bpf: Option<Ebpf>,
}

impl Drop for BpfProgramManager {
    fn drop(&mut self) {
        if self.bpf.is_some()
            || self.event_abort.is_some()
            || self.tracking_worker.is_some()
            || !self.created_qdiscs.is_empty()
            || !self.tc_links.is_empty()
            || !self.daens_tc_links.is_empty()
        {
            self.unload(None);
        }
    }
}

impl BpfProgramManager {
    pub fn new() -> Self {
        Self {
            tc_links: Vec::new(),
            daens_tc_links: Vec::new(),
            prepared_qdiscs: HashSet::new(),
            created_qdiscs: HashSet::new(),
            cgroup_sock_links: Vec::new(),
            cgroup_sock_addr_links: Vec::new(),
            sk_lookup_link: None,
            event_abort: None,
            tracking_worker: None,
            dynamic: DynamicBypass::default(),
            bpf: None,
        }
    }

    /// Detect the root cgroup2 mount point from /proc/mounts.
    fn detect_cgroup_path() -> Option<String> {
        let mounts = read_to_string("/proc/mounts").ok()?;
        for line in mounts.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 3 && fields[2] == "cgroup2" {
                return Some(fields[1].to_string());
            }
        }
        None
    }

    /// Load eBPF programs and attach TC and cgroup hooks.
    pub fn load_and_attach(
        &mut self,
        mut param: DaeParam,
        interfaces: &Interfaces,
        rules: StaticRules,
        ns: &DaeNs,
        listener: &EbpfListener,
    ) -> Result<(), String> {
        let maps = StaticMaps::new(rules, param.tproxy_port as u16);
        maps.configure(&mut param);
        let mut bpf = load_object(EMBEDDED_BPF_OBJECT, &param, &maps)?;
        maps.populate(&mut bpf)?;
        Self::initialize_param(&mut bpf, &param)?;
        let collector = tracking_gc::Collector::new(&mut bpf)?;
        self.start_events(&mut bpf)?;
        self.bpf = Some(bpf);
        if param.proxy_local != 0 { self.attach_cgroup()?; }
        self.attach_listeners(ns, listener)?;
        self.attach_interfaces(interfaces, param.proxy_local != 0)?;
        self.tracking_worker = Some(tracking_gc::start(collector, listener.owners.clone())?);
        info!("eBPF programs and TC/cgroup hooks successfully attached");
        Ok(())
    }

    fn initialize_param(bpf: &mut Ebpf, param: &DaeParam) -> Result<(), String> {
        // Initialize parameter map
        let map = bpf
            .map_mut("DAE_PARAM")
            .ok_or_else(|| "required map 'DAE_PARAM' not found".to_string())?;
        let mut param_map = Array::<_, DaeParam>::try_from(map)
            .map_err(|e| format!("map 'DAE_PARAM' has incompatible type: {e}"))?;
        param_map
            .set(0, param, 0)
            .map_err(|e| format!("failed to initialize DAE_PARAM: {e}"))?;
        debug!(
            "DAE_PARAM map initialized: tproxy_port={}, dae0_ifindex={}",
            param.tproxy_port, param.dae0_ifindex
        );

        Ok(())
    }

    fn start_events(&mut self, bpf: &mut Ebpf) -> Result<(), String> {
        let map = bpf.take_map("EVENT_RINGBUF").ok_or("missing EVENT_RINGBUF")?;
        let ring = RingBuf::try_from(map).map_err(|e| format!("EVENT_RINGBUF: {e}"))?;
        // RingBuf owns the registered FD until the consumer drops it.
        let fd = unsafe { AsyncFd::register_with_interest(ring, Interest::READABLE) }
            .map_err(|e| format!("register EVENT_RINGBUF: {e}"))?;
        self.event_abort = Some(tokio::spawn(consume_dae_events(fd)).abort_handle());
        Ok(())
    }

    fn attach_listeners(&mut self, ns: &DaeNs, listener: &EbpfListener) -> Result<(), String> {
        // Populate sockets and prepare the complete receive/reply path before
        // enabling any LAN/WAN hook that can redirect live traffic.
        self.publish_listener_sockets(
            listener.tcp_v4_raw_fd(),
            listener.tcp_v6_raw_fd(),
            listener.udp_v4_raw_fd(),
            listener.udp_v6_raw_fd(),
        )?;

        // Attach TC Ingress on dae0 for reply short-circuit and MAC restoration (in host netns)
        self.attach_tc_interface("dae0", true, "dae0_ingress", false)?;

        // Attach sk_lookup and TC Ingress on dae0peer inside daens
        self.attach_sk_lookup(ns)?;
        ns.with_daens(|| {
            self.attach_tc_interface("dae0peer", true, "dae0peer_ingress", true)
        })
        .map_err(|e| format!("failed to enter daens for TC attachment: {e}"))??;

        Ok(())
    }

    fn attach_interfaces(&mut self, interfaces: &Interfaces, proxy_local: bool) -> Result<(), String> {
        for lan in &interfaces.lan {
            let (ingress, egress) = if Self::iface_is_ethernet(lan) {
                ("lan_ingress_l2", "lan_egress_l2")
            } else {
                ("lan_ingress_l3", "lan_egress_l3")
            };
            self.attach_tc_interface(lan, true, ingress, false)?;
            self.attach_tc_interface(lan, false, egress, false)?;
            info!("Attached TC ingress ({ingress}) and egress ({egress}) on {lan}");
        }

        if proxy_local {
            let wan = interfaces.wan.as_deref().ok_or("missing WAN interface")?;
            let prog_name = if Self::iface_is_ethernet(wan) {
                "wan_egress_l2"
            } else {
                "wan_egress_l3"
            };
            self.attach_tc_interface(wan, false, prog_name, false)?;
            info!("Attached TC egress ({}) on {}", prog_name, wan);
        }

        Ok(())
    }

    pub fn update_dynamic_bypass_batch(
        &mut self,
        add_v4: &[Ipv4Addr], add_v6: &[Ipv6Addr],
        remove_v4: &[Ipv4Addr], remove_v6: &[Ipv6Addr],
    ) -> Result<(), String> {
        let bpf = self.bpf.as_mut().ok_or("eBPF not loaded")?;
        self.dynamic.update(bpf, add_v4, add_v6, remove_v4, remove_v6)
    }

    /// Publish listener socket fds into LISTEN_SOCKET_MAP for bpf_sk_assign.
    /// Keys: 0=TCP4, 1=TCP6, 2=UDP4, 3=UDP6
    pub fn publish_listener_sockets(
        &mut self,
        tcp4_fd: RawFd,
        tcp6_fd: Option<RawFd>,
        udp4_fd: RawFd,
        udp6_fd: Option<RawFd>,
    ) -> Result<(), String> {
        let Some(bpf) = self.bpf.as_mut() else {
            return Err("eBPF not loaded".to_string());
        };

        let map = bpf
            .map_mut("LISTEN_SOCKET_MAP")
            .ok_or_else(|| "map 'LISTEN_SOCKET_MAP' not found".to_string())?;
        let mut sockets = SockMap::try_from(map)
            .map_err(|e| format!("map 'LISTEN_SOCKET_MAP': {e}"))?;

        // TCP4 at key 0
        let tcp4_bfd = unsafe { BorrowedFd::borrow_raw(tcp4_fd) };
        sockets
            .set(0, &tcp4_bfd, 0)
            .map_err(|e| format!("LISTEN_SOCKET_MAP set[0/TCP4]: {e}"))?;
        info!(
            fd = tcp4_fd,
            key = 0,
            "Published TCP4 listener to LISTEN_SOCKET_MAP"
        );

        // TCP6 at key 1
        if let Some(fd6) = tcp6_fd {
            let tcp6_bfd = unsafe { BorrowedFd::borrow_raw(fd6) };
            sockets
                .set(1, &tcp6_bfd, 0)
                .map_err(|e| format!("LISTEN_SOCKET_MAP set[1/TCP6]: {e}"))?;
            info!(
                fd = fd6,
                key = 1,
                "Published TCP6 listener to LISTEN_SOCKET_MAP"
            );
        }

        // UDP4 at key 2
        let udp4_bfd = unsafe { BorrowedFd::borrow_raw(udp4_fd) };
        sockets
            .set(2, &udp4_bfd, 0)
            .map_err(|e| format!("LISTEN_SOCKET_MAP set[2/UDP4]: {e}"))?;
        info!(
            fd = udp4_fd,
            key = 2,
            "Published UDP4 listener to LISTEN_SOCKET_MAP"
        );

        // UDP6 at key 3
        if let Some(fd6) = udp6_fd {
            let udp6_bfd = unsafe { BorrowedFd::borrow_raw(fd6) };
            sockets
                .set(3, &udp6_bfd, 0)
                .map_err(|e| format!("LISTEN_SOCKET_MAP set[3/UDP6]: {e}"))?;
            info!(
                fd = fd6,
                key = 3,
                "Published UDP6 listener to LISTEN_SOCKET_MAP"
            );
        }

        Ok(())
    }

    /// Attach cgroup socket programs to root cgroup2 for process bypass and tracking.
    fn attach_cgroup(&mut self) -> Result<(), String> {
        let Some(bpf) = self.bpf.as_mut() else {
            return Err("eBPF not loaded".to_string());
        };

        let cgroup_path = Self::detect_cgroup_path().ok_or_else(|| {
            "cgroup2 not mounted; local-process proxying requires cgroup hooks"
                .to_string()
        })?;

        let cgroup_file = File::open(&cgroup_path)
            .map_err(|e| format!("Failed to open cgroup {}: {e}", cgroup_path))?;

        let mut attached_count = 0;

        for name in &["tproxy_wan_cg_sock_create", "tproxy_wan_cg_sock_release"] {
            let Some(prog) = bpf.program_mut(name) else {
                error!("Cgroup program '{}' not found in eBPF object", name);
                continue;
            };
            let p: &mut CgroupSock = match prog.try_into() {
                Ok(p) => p,
                Err(e) => {
                    error!(
                        "Failed to convert program '{}' to CgroupSock: {e}",
                        name
                    );
                    continue;
                }
            };
            if let Err(e) = p.load() {
                error!("Failed to load cgroup program '{}': {e}", name);
                continue;
            }
            let (link_id, mode_name) = match p
                .attach(&cgroup_file, CgroupAttachMode::AllowMultiple)
            {
                Ok(id) => (id, "AllowMultiple"),
                Err(e1) => match p.attach(&cgroup_file, CgroupAttachMode::Single) {
                    Ok(id) => (id, "Single"),
                    Err(e2) => {
                        error!(
                            "Failed to attach cgroup hook '{}' (AllowMultiple: {e1}, Single: {e2})",
                            name
                        );
                        continue;
                    }
                },
            };
            match p.take_link(link_id) {
                Ok(link) => {
                    self.cgroup_sock_links.push(link);
                    attached_count += 1;
                    info!("Attached cgroup hook '{}' (mode: {})", name, mode_name);
                }
                Err(e) => {
                    error!("Failed to take link for cgroup hook '{}': {e}", name);
                }
            }
        }

        for name in &[
            "tproxy_wan_cg_connect4",
            "tproxy_wan_cg_connect6",
            "tproxy_wan_cg_sendmsg4",
            "tproxy_wan_cg_sendmsg6",
        ] {
            let Some(prog) = bpf.program_mut(name) else {
                error!("Cgroup program '{}' not found in eBPF object", name);
                continue;
            };
            let p: &mut CgroupSockAddr = match prog.try_into() {
                Ok(p) => p,
                Err(e) => {
                    error!(
                        "Failed to convert program '{}' to CgroupSockAddr: {e}",
                        name
                    );
                    continue;
                }
            };
            if let Err(e) = p.load() {
                error!("Failed to load cgroup program '{}': {e}", name);
                continue;
            }
            let (link_id, mode_name) = match p
                .attach(&cgroup_file, CgroupAttachMode::AllowMultiple)
            {
                Ok(id) => (id, "AllowMultiple"),
                Err(e1) => match p.attach(&cgroup_file, CgroupAttachMode::Single) {
                    Ok(id) => (id, "Single"),
                    Err(e2) => {
                        error!(
                            "Failed to attach cgroup hook '{}' (AllowMultiple: {e1}, Single: {e2})",
                            name
                        );
                        continue;
                    }
                },
            };
            match p.take_link(link_id) {
                Ok(link) => {
                    self.cgroup_sock_addr_links.push(link);
                    attached_count += 1;
                    info!("Attached cgroup hook '{}' (mode: {})", name, mode_name);
                }
                Err(e) => {
                    error!("Failed to take link for cgroup hook '{}': {e}", name);
                }
            }
        }

        const REQUIRED_CGROUP_PROGRAMS: usize = 6;
        if attached_count != REQUIRED_CGROUP_PROGRAMS {
            return Err(format!(
                "attached only {attached_count}/{REQUIRED_CGROUP_PROGRAMS} required cgroup programs to {cgroup_path}"
            ));
        }

        info!(
            "Successfully attached {attached_count} cgroup programs to {}",
            cgroup_path
        );

        Ok(())
    }
    /// Check whether a network interface is an Ethernet device (ARPHRD_ETHER = 1).
    fn iface_is_ethernet(iface: &str) -> bool {
        read_to_string(format!("/sys/class/net/{iface}/type"))
            .ok()
            .and_then(|value| value.trim().parse::<u32>().ok())
            .map(|kind| kind == 1) // ARPHRD_ETHER
            .unwrap_or(false)
    }

    /// Attach TC ingress/egress filter to a network interface.
    fn attach_tc_interface(
        &mut self,
        iface: &str,
        is_ingress: bool,
        prog_name: &str,
        in_daens: bool,
    ) -> Result<(), String> {
        let iface_c = CString::new(iface)
            .map_err(|e| format!("Invalid interface name {iface:?}: {e}"))?;
        let Some(bpf) = self.bpf.as_mut() else {
            return Err("eBPF not loaded".to_string());
        };

        let owned_ifindex = if !in_daens && iface != "dae0" {
            Some(netlink::ifindex_of(iface).map_err(|e| {
                format!("Failed to resolve interface {iface} before creating clsact qdisc: {e}")
            })?)
        } else {
            None
        };

        if self.prepared_qdiscs.insert((in_daens, iface.to_string())) {
            match qdisc_add_clsact(iface_c.as_c_str()) {
                Ok(()) => {
                    info!("Added clsact qdisc to {}", iface);
                    if let Some(ifindex) = owned_ifindex {
                        self.created_qdiscs.insert((iface.to_string(), ifindex));
                    }
                }
                Err(TcError::AlreadyAttached) => {
                    trace!("clsact qdisc already attached to {}", iface);
                }
                Err(TcError::NetlinkError(e))
                    if e.raw_os_error() == Some(libc::EEXIST) =>
                {
                    trace!("clsact qdisc already exists on {}", iface);
                }
                Err(e) => {
                    debug!("qdisc_add_clsact on {}: {}", iface, e);
                }
            }
        }

        let attach_type = if is_ingress {
            TcAttachType::Ingress
        } else {
            TcAttachType::Egress
        };

        let Some(prog) = bpf.program_mut(prog_name) else {
            return Err(format!(
                "TC program '{prog_name}' not found in eBPF object"
            ));
        };

        let p: &mut SchedClassifier = prog.try_into().map_err(|e| {
            format!("Program '{prog_name}' is not a SchedClassifier: {e}")
        })?;

        // One loaded program can own independent links on multiple interfaces.
        // Aya's fd() returns NotLoaded until the first successful load.
        if p.fd().is_err() {
            p.load()
                .map_err(|e| format!("Failed to load TC program '{prog_name}': {e}"))?;
        }

        let link_id = p.attach(iface_c.as_c_str(), attach_type).map_err(|e| {
            format!("Failed to attach TC program '{prog_name}' to {iface}: {e}")
        })?;

        let link = p
            .take_link(link_id)
            .map_err(|e| format!("Failed to take TC link: {e}"))?;

        if in_daens {
            self.daens_tc_links.push(link);
        } else {
            self.tc_links.push(link);
        }

        info!(
            "Attached TC {} program '{}' on {}",
            if is_ingress { "ingress" } else { "egress" },
            prog_name,
            iface
        );
        Ok(())
    }

    /// Attach sk_lookup program to daens namespace for transparent listener routing.
    fn attach_sk_lookup(
        &mut self,
        netns: &DaeNs,
    ) -> Result<(), String> {
        let Some(bpf) = self.bpf.as_mut() else {
            return Err("eBPF not loaded".to_string());
        };

        let Some(prog) = bpf.program_mut("tproxy_sk_lookup") else {
            return Err(
                "Program 'tproxy_sk_lookup' not found in eBPF object".to_string()
            );
        };

        let p: &mut SkLookup = prog.try_into().map_err(|e| {
            format!("Program 'tproxy_sk_lookup' is not a SkLookup: {e}")
        })?;

        p.load()
            .map_err(|e| format!("Failed to load 'tproxy_sk_lookup': {e}"))?;

        let netns_file = netns
            .dae_file()
            .map_err(|e| format!("Failed to get daens fd: {e}"))?;

        let link_id = p
            .attach(&netns_file)
            .map_err(|e| format!("Failed to attach sk_lookup to daens: {e}"))?;

        let link = p
            .take_link(link_id)
            .map_err(|e| format!("Failed to take sk_lookup link: {e}"))?;

        self.sk_lookup_link = Some(link);
        info!("Attached sk_lookup program 'tproxy_sk_lookup' to daens namespace");
        Ok(())
    }

    /// Detach all active TC and cgroup links, delete created clsact qdiscs, and stop event consumer.
    pub fn unload(&mut self, netns: Option<&DaeNs>) {
        info!("Unloading all eBPF TC and cgroup links...");
        if let Some(handle) = self.event_abort.take() {
            handle.abort();
        }

        drop(self.tracking_worker.take());

        // 1. In kernels < 6.6, Aya detaches TC filters via netlink.
        // dae0peer's TC filter was attached inside daens, so it must be detached inside daens.
        let mut daens_tc_links = take(&mut self.daens_tc_links);
        if let Some(ns) = netns {
            let _ = ns.with_daens(move || {
                daens_tc_links.clear();
            });
        } else {
            daens_tc_links.clear();
        }

        // 2. Detach host TC links
        self.tc_links.clear();
        self.prepared_qdiscs.clear();

        // 3. Detach cgroup and sk_lookup links
        self.cgroup_sock_links.clear();
        self.cgroup_sock_addr_links.clear();
        self.sk_lookup_link = None;

        // 4. Remove clsact qdiscs created by us on physical/host interfaces
        for (iface, ifindex) in self.created_qdiscs.drain() {
            if netlink::ifindex_of(&iface).ok() != Some(ifindex) {
                continue;
            }
            match NlSock::new()
                .and_then(|mut nl| nl.del_qdisc_clsact(ifindex))
            {
                Ok(()) => info!("Removed clsact qdisc created by us on {}", iface),
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                Err(e) => {
                    debug!("Failed to remove clsact qdisc from {}: {}", iface, e)
                }
            }
        }

        // 5. Release aya Ebpf object (free maps and programs)
        self.bpf = None;

        info!("All eBPF links detached and resources cleaned successfully");
    }
}

/// Drain `EVENT_RINGBUF` into rate-limited structured logs.
async fn consume_dae_events(
    mut async_fd: AsyncFd<RingBuf<MapData>>,
) {
    let mut limits = EventLogLimits::new(Instant::now());

    loop {
        let mut guard = match async_fd.readable_mut().await {
            Ok(g) => g,
            Err(e) => {
                debug!("DaeEvent ringbuf AsyncFd wait failed: {e}");
                break;
            }
        };

        {
            let ring_buf = guard.get_inner_mut();
            while let Some(item) = ring_buf.next() {
                let bytes: &[u8] = &item;
                if bytes.len() < size_of::<DaeEvent>() {
                    continue;
                }
                let ev: DaeEvent = unsafe {
                    read_unaligned(bytes.as_ptr() as *const DaeEvent)
                };

                let normal = ev.type_ == DaeEventType::Redirected as u32;
                let decision = limits.check(normal, Instant::now());
                if decision.suppressed != 0 {
                    if normal {
                        debug!(
                            target: "clash-ebpf",
                            count = decision.suppressed,
                            "eBPF redirection events suppressed in previous window"
                        );
                    } else {
                        warn!(
                            target: "clash-ebpf",
                            count = decision.suppressed,
                            "eBPF exceptional events suppressed in previous window"
                        );
                    }
                }
                if !decision.allowed { continue; }

                let pname_end = ev
                    .pname
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(ev.pname.len());
                let pname = String::from_utf8_lossy(&ev.pname[..pname_end]);

                match ev.type_ {
                    t if t == DaeEventType::Redirected as u32 => {
                        let Some((sip, dip)) = event_log::endpoints(&ev) else {
                            warn!(
                                target: "clash-ebpf",
                                "invalid redirect event IP version {}",
                                ev.ip_version
                            );
                            continue;
                        };
                        let dir = if ev.outbound == 1 {
                            "WAN-Egress(Local)"
                        } else {
                            "LAN-Ingress(Forward)"
                        };
                        debug!(
                            target: "clash-ebpf",
                            dir = dir,
                            pid = ev.pid,
                            pname = %pname,
                            proto = ev.l4proto,
                            %sip,
                            sport = ev.sport,
                            %dip,
                            dport = ev.dport,
                            "eBPF packet redirected to tproxy"
                        );
                    }
                    t if t == DaeEventType::TcpConnOverflow as u32 => {
                        warn!(
                            target: "clash-ebpf",
                            pid = ev.pid,
                            pname = %pname,
                            "eBPF TCP conntrack overflow"
                        );
                    }
                    t if t == DaeEventType::UdpConnOverflow as u32 => {
                        warn!(
                            target: "clash-ebpf",
                            pid = ev.pid,
                            pname = %pname,
                            "eBPF UDP conntrack overflow"
                        );
                    }
                    _ => {
                        debug!(
                            target: "clash-ebpf",
                            type_ = ev.type_,
                            pid = ev.pid,
                            pname = %pname,
                            "eBPF datapath event"
                        );
                    }
                }
            }
        }
        guard.clear_ready();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aya::maps::{HashMap, LpmTrie, Map, lpm_trie::Key};
    use aya::programs::Program;

    #[tokio::test]
    #[ignore = "requires root, freshly built eBPF bytecode, and IPv6"]
    async fn tcp_sk_lookup_preserves_destination_and_nodelay() {
        use crate::netlink::NlSock;
        use std::{net::SocketAddr, time::Duration};
        use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpSocket, time::timeout};

        let ns = DaeNs::new().unwrap();
        ns.with_daens(|| {
            let mut nl = NlSock::new().unwrap();
            let (lo, _) = nl.get_link("lo").unwrap();
            nl.set_link_up(lo, true).unwrap();
        }).unwrap();
        let tproxy_port = 12345;
        let maps = StaticMaps::default();
        let listener = EbpfListener::bind(&ns, tproxy_port).unwrap();
        let mut manager = BpfProgramManager::new();
        manager.bpf = Some(load_object(EMBEDDED_BPF_OBJECT, &DaeParam::default(),
            &maps).unwrap());
        manager.publish_listener_sockets(
            listener.tcp_v4_raw_fd(),
            Some(listener.tcp_v6_raw_fd().expect("IPv6 listener")),
            listener.udp_v4_raw_fd(),
            listener.udp_v6_raw_fd(),
        ).unwrap();
        manager.attach_sk_lookup(&ns).unwrap();

        for target in ["127.0.0.1:8443", "[::1]:8443"] {
            let target: SocketAddr = target.parse().unwrap();
            let client = ns.with_daens(|| {
                if target.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }
            }).unwrap().unwrap();
            timeout(Duration::from_secs(3), async {
                let (mut client, (mut accepted, session)) =
                    tokio::try_join!(client.connect(target), listener.accept_tcp()).unwrap();
                assert_eq!(session.destination, target);
                assert_eq!(session.source, client.local_addr().unwrap());
                assert!(accepted.nodelay().unwrap());
                client.write_all(b"ping").await.unwrap();
                let mut request = [0; 4];
                accepted.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"ping");
                accepted.write_all(b"pong").await.unwrap();
                let mut response = [0; 4];
                client.read_exact(&mut response).await.unwrap();
                assert_eq!(&response, b"pong");
            }).await.unwrap();
        }
    }

    #[test]
    #[ignore = "requires root and freshly built eBPF bytecode"]
    fn map_capacities_follow_runtime_settings() {
        use ipnet::IpNet;
        use std::net::IpAddr;
        let mut ips: Vec<IpNet> = (0..5000u32)
            .map(|i| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i * 2)).into()).collect();
        ips.extend((0..5000u128)
            .map(|i| IpNet::from(IpAddr::V6(Ipv6Addr::from(0x20010db8u128 << 96 | i * 2)))));
        let ports: Vec<u16> = (1..=300).collect();
        let rules = StaticRules {
            bypass_src_ips: ips.clone(), bypass_dst_ips: ips.clone(),
            proxy_src_ips: ips.clone(), proxy_dst_ips: ips,
            bypass_src_ports: ports.clone(), bypass_dst_ports: ports.clone(),
            proxy_src_ports: ports.clone(), proxy_dst_ports: ports,
            proxy_src_macs: (0..1500u16)
                .map(|i| [2, 0, 0, 0, (i >> 8) as u8, i as u8]).collect(),
            ..StaticRules::default()
        };
        let maps = StaticMaps::new(rules, 12345);
        let bypass = &maps.bypass;
        for (proxy_local, direct_offload_enabled, process_capacity, offload_capacity) in
            [(0, 1, 1, 16384), (1, 0, 65536, 1)]
        {
            let param = DaeParam { proxy_local, direct_offload_enabled, ..DaeParam::default() };
            let mut bpf = load_object(EMBEDDED_BPF_OBJECT, &param, &maps).unwrap();
            maps.populate(&mut bpf).unwrap();
            let mac_map = HashMap::<_, [u8; 6], u8>::try_from(
                bpf.map("PROXY_SRC_MACS").unwrap()).unwrap();
            assert_eq!(mac_map.get(&[2, 0, 0, 0, 5, 219], 0).unwrap(), 1);
            for (name, capacity) in maps.capacities().unwrap() {
                let map = match bpf.map(name).unwrap() {
                    Map::HashMap(map) | Map::LpmTrie(map) => map,
                    _ => panic!("unexpected static bypass map type: {name}"),
                };
                assert_eq!(map.info().unwrap().max_entries(), capacity);
            }
            for (name, nets) in [
                ("BYPASS_SRC_IPS", &bypass.source_v4),
                ("BYPASS_DST_IPS", &bypass.dest_v4),
                ("PROXY_DST_IPS", &maps.dest_v4),
            ] {
                let map = LpmTrie::<_, u32, u8>::try_from(bpf.map_mut(name).unwrap())
                    .unwrap();
                for net in nets {
                    let key = Key::new(net.prefix_len() as u32,
                        u32::from_ne_bytes(net.network().octets()));
                    assert_eq!(map.get(&key, 0).unwrap(), 1);
                }
            }
            for (name, nets) in [
                ("BYPASS_SRC_IP6S", &bypass.source_v6),
                ("BYPASS_DST_IP6S", &bypass.dest_v6),
                ("PROXY_DST_IP6S", &maps.dest_v6),
            ] {
                let map = LpmTrie::<_, [u8; 16], u8>::try_from(bpf.map_mut(name).unwrap())
                    .unwrap();
                for net in nets {
                    let key = Key::new(net.prefix_len() as u32, net.network().octets());
                    assert_eq!(map.get(&key, 0).unwrap(), 1);
                }
            }
            for (name, ports) in [
                ("BYPASS_SRC_PORTS", &bypass.source_ports),
                ("BYPASS_DST_PORTS", &bypass.dest_ports),
                ("PROXY_DST_PORTS", &maps.dest_ports),
            ] {
                let map = HashMap::<_, u16, u8>::try_from(bpf.map_mut(name).unwrap())
                    .unwrap();
                for port in ports {
                    assert_eq!(map.get(port, 0).unwrap(), 1);
                }
            }
            let Map::HashMap(map) = bpf.map("COOKIE_PID_MAP").unwrap() else {
                panic!("COOKIE_PID_MAP must be a hash map");
            };
            assert_eq!(map.info().unwrap().max_entries(), process_capacity);
            for name in ["DYNAMIC_BYPASS_DST_IPS", "DYNAMIC_BYPASS_DST_IP6S"] {
                let Map::LruHashMap(map) = bpf.map(name).unwrap() else {
                    panic!("{name} must be an LRU hash map");
                };
                assert_eq!(map.info().unwrap().max_entries(), offload_capacity);
            }
            // The minimal maps must still be compatible with every program.
            for (name, program) in bpf.programs_mut() {
                let result = match program {
                    Program::SchedClassifier(p) => p.load(),
                    Program::SkLookup(p) => p.load(),
                    Program::CgroupSock(p) => p.load(),
                    Program::CgroupSockAddr(p) => p.load(),
                    _ => panic!("unexpected program {name}"),
                };
                result.unwrap_or_else(|error| panic!("load {name}: {error}"));
            }
        }
    }

    #[test]
    #[ignore = "requires root and freshly built eBPF bytecode"]
    fn static_map_errors_abort_population() {
        let mut bpf = load_object(EMBEDDED_BPF_OBJECT, &DaeParam::default(),
            &StaticMaps::default()).unwrap();
        let mut maps = StaticMaps::default();
        maps.dest_ports = vec![80, 443];
        assert!(maps.populate(&mut bpf).unwrap_err().contains("PROXY_DST_PORTS"));
        bpf.take_map("PROXY_SRC_PORTS").unwrap();
        assert!(maps.populate(&mut bpf).unwrap_err().contains("PROXY_SRC_PORTS"));
    }

    #[test]
    fn empty_object_is_a_startup_error() {
        let error = load_object(&[], &DaeParam::default(), &StaticMaps::default())
            .err().expect("an empty object must not load");
        assert!(error.contains("bytecode is empty"));
    }
}
