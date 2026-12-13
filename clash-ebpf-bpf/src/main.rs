#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

mod maps;
mod transport;
mod fast_path;
mod routing;
mod udp_reply;
mod tracking;
mod gate;

// Invoked only through BPF_PROG_TEST_RUN by the collector, never attached.
#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn tracking_gc(_ctx: *mut __sk_buff) -> i32 {
    let Some(batch) = TRACKING_GC_REQUEST.get(0) else { return 0; };
    let count = batch.count as usize;
    if count > GC_BATCH_SIZE { return -1; }
    let mut deleted = 0u32;
    for index in 0..GC_BATCH_SIZE {
        if index >= count { break; }
        // Borrow map storage, never copy the batch onto the BPF stack. Each
        // call releases its own gate before the next candidate is processed.
        let request = &batch.requests[index];
        let result = if request.kind == GC_FLOW { tracking::collect(request) }
            else if request.kind == GC_UDP_REPLY { udp_reply::collect(request) }
            else { 0 };
        if result == 1 { deleted |= 1 << index; }
    }
    deleted as i32
}

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::{__sk_buff, TC_ACT_OK, TC_ACT_SHOT, bpf_sk_lookup};
use aya_ebpf::btf_maps::lpm_trie::Key;
use aya_ebpf::helpers::{bpf_get_current_pid_tgid, bpf_redirect};
use aya_ebpf::macros::{cgroup_sock, cgroup_sock_addr};
use aya_ebpf::programs::{SkLookupContext, SockAddrContext, SockContext, TcContext};
use aya_ebpf_bindings::helpers::{
    bpf_get_current_comm, bpf_get_socket_cookie, bpf_ktime_get_ns, bpf_sk_fullsock,
    bpf_sk_storage_get, bpf_skb_change_head, bpf_skb_store_bytes,
};
use clash_ebpf_bpf::policy::{tcp_socket_policy_update, untracked_tcp_verdict};
use clash_ebpf_common::{
    DAE_BYPASS_MARK, DAE_TPROXY_MARK, DaeEvent, DaeEventType, DaeParam, GC_BATCH_SIZE,
    GC_FLOW, GC_UDP_REPLY, PIDName, RedirectEntry, RedirectTuple, TcpSocketPolicy,
};
use core::{mem, ptr::NonNull};
use maps::*;
use network_types::eth::EthHdr;
use transport::*;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

const SK_DROP: u32 = 0;
const SK_PASS: u32 = 1;

// ── SOCKMAP key constants ──
const SK_TCP4: u32 = 0;
const SK_TCP6: u32 = 1;
const SK_UDP4: u32 = 2;
const SK_UDP6: u32 = 3;

// ── Helper functions ──

#[inline(always)]
fn get_param() -> Option<&'static DaeParam> {
    DAE_PARAM.get(0)
}

#[inline(always)]
pub fn send_dae_event(
    type_: u32,
    pid: u32,
    pname: Option<&[u8; 16]>,
    outbound: u8,
    l4proto: u8,
    sip: Option<&[u32; 4]>,
    dip: Option<&[u32; 4]>,
    sport: u16,
    dport: u16,
) {
    let Some(mut event) = EVENT_RINGBUF.reserve(0) else {
        return;
    };
    let ptr = event.as_mut_ptr();
    macro_rules! write_fields {
        ($($field:ident: $value:expr),+ $(,)?) => {
            // Require a write for each field without constructing a stack value.
            const _: fn(DaeEvent) = |DaeEvent { $($field: _,)+ }| {};
            $((*ptr).$field = $value;)+
        };
    }

    // The reserved slot is writable, every field is plain data, and the
    // shared ABI assertions guarantee there are no implicit padding bytes.
    unsafe {
        write_fields!(
            timestamp: bpf_ktime_get_ns(),
            type_: type_,
            pid: pid,
            pname: pname.copied().unwrap_or([0; 16]),
            outbound: outbound,
            l4proto: l4proto,
            pad: [0; 2],
            sip: sip.copied().unwrap_or([0; 4]),
            dip: dip.copied().unwrap_or([0; 4]),
            sport: sport,
            dport: dport,
        );
    }
    event.submit(0);
}

#[inline(always)]
fn get_pid_pname(pid_pname: &mut PIDName) -> i32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    pid_pname.pid = (pid_tgid >> 32) as u32;

    let ret = unsafe {
        bpf_get_current_comm(
            pid_pname.pname.as_mut_ptr() as *mut aya_ebpf_cty::c_void,
            pid_pname.pname.len() as u32,
        )
    };
    if ret != 0 {
        pid_pname.pname[0] = 0;
    }
    0
}

#[inline(always)]
fn update_map_elem_by_cookie(cookie: u64) -> u32 {
    if cookie == 0 {
        return (bpf_get_current_pid_tgid() >> 32) as u32;
    }
    let mut val: PIDName = unsafe { mem::zeroed() };
    let _ = get_pid_pname(&mut val);
    if unsafe { COOKIE_PID_MAP.get(&cookie) } != Some(&val) {
        // Keep whole-value replacement atomic when shared sockets change owner.
        let _ = COOKIE_PID_MAP.insert(&cookie, &val, 0);
    }
    val.pid
}

#[inline(always)]
fn is_src_port_bypassed(port: u16, param: &DaeParam) -> bool {
    if port == 22
        || port == 53
        || port == 67
        || port == 68
        || port == 123
        || port == param.tproxy_port as u16
        || port == 5353
    {
        return true;
    }
    param.skip_bypass & DaeParam::SRC_PORTS == 0
        && unsafe { BYPASS_SRC_PORTS.get(&port).is_some() }
}

#[inline(always)]
fn is_dst_port_bypassed(port: u16, param: &DaeParam) -> bool {
    if port == 22 || port == 67 || port == 68 || port == 5353 || port == param.tproxy_port as u16
    {
        return true;
    }
    param.skip_bypass & DaeParam::DST_PORTS == 0
        && unsafe { BYPASS_DST_PORTS.get(&port).is_some() }
}

#[inline(always)]
fn is_src_ip4_bypassed(ip_be: [u8; 4]) -> bool {
    let ip_u32 = u32::from_ne_bytes(ip_be);
    let key = Key::new(32, ip_u32);
    BYPASS_SRC_IPS.get(&key).is_some()
}

#[inline(always)]
fn is_dst_ip4_bypassed(ip_be: [u8; 4]) -> bool {
    let ip_u32 = u32::from_ne_bytes(ip_be);
    let key = Key::new(32, ip_u32);
    BYPASS_DST_IPS.get(&key).is_some()
}

#[inline(always)]
fn is_src_ip4_proxied(ip_be: [u8; 4]) -> bool {
    let ip_u32 = u32::from_ne_bytes(ip_be);
    let key = Key::new(32, ip_u32);
    PROXY_SRC_IPS.get(&key).is_some()
}

#[inline(always)]
fn is_dst_ip4_proxied(ip_be: [u8; 4]) -> bool {
    let ip_u32 = u32::from_ne_bytes(ip_be);
    let key = Key::new(32, ip_u32);
    PROXY_DST_IPS.get(&key).is_some()
}

#[inline(always)]
fn is_dynamic_dst_ip4_bypassed(ip_be: [u8; 4]) -> bool {
    let ip_u32 = u32::from_ne_bytes(ip_be);
    unsafe { DYNAMIC_BYPASS_DST_IPS.get(&ip_u32).is_some() }
}

#[inline(always)]
fn is_src_ip6_bypassed(ip: &[u8; 16]) -> bool {
    let key = Key::new(128, *ip);
    BYPASS_SRC_IP6S.get(&key).is_some()
}

#[inline(always)]
fn is_dst_ip6_bypassed(ip: &[u8; 16]) -> bool {
    let key = Key::new(128, *ip);
    BYPASS_DST_IP6S.get(&key).is_some()
}

#[inline(always)]
fn is_dynamic_dst_ip6_bypassed(ip: &[u8; 16]) -> bool {
    unsafe { DYNAMIC_BYPASS_DST_IP6S.get(ip).is_some() }
}

#[inline(always)]
fn is_src_ip6_proxied(ip: &[u8; 16]) -> bool {
    let key = Key::new(128, *ip);
    PROXY_SRC_IP6S.get(&key).is_some()
}

#[inline(always)]
fn is_dst_ip6_proxied(ip: &[u8; 16]) -> bool {
    let key = Key::new(128, *ip);
    PROXY_DST_IP6S.get(&key).is_some()
}

// ── Redirect helper: sets cb[] and performs bpf_redirect ──

/// Perform the redirect to dae0 with cb[0]=TPROXY_MARK.
/// For L3-only packets (link_h_len == 0, typical on WAN egress), prepends a 14-byte Ethernet header.
#[inline(always)]
unsafe fn do_redirect(
    ctx: *mut __sk_buff,
    param: &DaeParam,
    link_h_len: usize,
    eth_proto: u16,
    from_wan: bool,
) -> i32 {
    unsafe {
        if link_h_len == 0 {
            // L3 skb (本机发出的出站裸包): 补齐 14 字节以太网头
            let ret = bpf_skb_change_head(ctx, EthHdr::LEN as u32, 0);
            if ret != 0 {
                return TC_ACT_SHOT;
            }

            let eth = EthHdr {
                dst_addr: param.dae0peer_mac,
                src_addr: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                ether_type: eth_proto.to_be(),
            };
            let ret = bpf_skb_store_bytes(
                ctx,
                0,
                &eth as *const EthHdr as *const _,
                EthHdr::LEN as u32,
                0,
            );
            if ret != 0 {
                return TC_ACT_SHOT;
            }
        } else {
            // L2 skb: 重写以太网目的 MAC 为 dae0peer_mac，确保跨 veth 到达 dae0peer 时目的 MAC 正确
            let ret = bpf_skb_store_bytes(
                ctx,
                0,
                param.dae0peer_mac.as_ptr() as *const _,
                6,
                0,
            );
            if ret != 0 { return TC_ACT_SHOT; }
        }

        // 同时设置 skb->mark 与 cb[]，确保跨 veth 转移时标记不丢失
        (*ctx).mark = DAE_TPROXY_MARK;
        (*ctx).cb[0] = DAE_TPROXY_MARK;

        if !from_wan && param.use_redirect_peer != 0 {
            aya_ebpf_bindings::helpers::bpf_redirect_peer(
                param.dae0_ifindex as u32,
                0,
            ) as i32
        } else {
            bpf_redirect(param.dae0_ifindex as u32, 0) as i32
        }
    }
}

// ─────────────────────────────────────────────────────────────
// 1. Shared Miss Classification & LAN Ingress (局域网转发流量处理)
// ─────────────────────────────────────────────────────────────

#[inline(always)]
fn handle_miss_flow(
    ctx: *mut __sk_buff,
    param: &DaeParam,
    link_h_len: usize,
    pkt: &ParsedPacket,
    wan: bool,
    process: &(Option<&PIDName>, bool, bool),
) -> i32 {
    let tuple = &pkt.tuple;
    let eth_proto = if tuple.ip_version == 4 { ETH_P_IP } else { ETH_P_IPV6 };
    let (pid_pname, socket_was_proxied, observed) = *process;
    let is_tcp = tuple.proto == IPPROTO_TCP;
    let is_udp = tuple.proto == IPPROTO_UDP;
    let event = forward_event(tuple.proto, pkt.tcp_flags);

    let Some(scratch) = FLOW_SCRATCH.get_ptr_mut(0) else {
        return TC_ACT_SHOT;
    };
    let scratch = unsafe { &mut *scratch };
    let packet_now = if !is_udp { 0 }
        else if observed { scratch.packet_now }
        else { unsafe { bpf_ktime_get_ns() } };
    if !observed
        && tracking::lookup_into(
            tuple,
            event,
            packet_now,
            &mut scratch.observed,
        ) & tracking::BUSY
            != 0
    {
        return TC_ACT_SHOT;
    }
    let tracked = &scratch.observed;
    if !event.can_create() && (tracked.activity == 0
        || (socket_was_proxied && tracked.is_direct()))
    {
        return untracked_tcp_verdict(socket_was_proxied);
    }
    let is_redirected = tracked.is_redirect() || socket_was_proxied;
    if !is_redirected && tracked.is_direct() {
        return TC_ACT_OK;
    }
    if !is_redirected && routing::direct(param, link_h_len, pkt, wan, pid_pname) {
        // WAN TCP caches the verdict in socket storage. Subsequent packets,
        // including FIN/RST, bypass FLOW_TRACK and cannot retire a direct entry.
        if wan && is_tcp {
            return TC_ACT_OK;
        }
        if !tracking::publish_into(tuple, tracked, None, event, &mut scratch.result) {
            return TC_ACT_SHOT;
        }
        if scratch.result.is_direct() {
            return TC_ACT_OK;
        }
    }

    let ifindex = unsafe { (*ctx).ifindex };
    let (smac, dmac) = if link_h_len >= EthHdr::LEN {
        (pkt.ethh.src_addr, pkt.ethh.dst_addr)
    } else {
        ([0u8; 6], [0u8; 6])
    };
    let entry = RedirectEntry {
        ifindex,
        from_wan: wan as u8,
        _pad0: [0; 3],
        smac,
        dmac,
    };
    unsafe {
        let is_new_flow = tracked.activity == 0;
        if !tracked.matches_route(&entry) {
            if !tracking::publish_into(tuple, tracked, Some(&entry), event, &mut scratch.result)
            {
                return TC_ACT_SHOT;
            }
            if scratch.result.is_direct() {
                return untracked_tcp_verdict(socket_was_proxied);
            }
        }
        if is_udp && !udp_reply::publish(tuple, &entry, packet_now) {
            return TC_ACT_SHOT;
        }
        if is_new_flow && param.log_events != 0 {
            // A cached proxy SYN can republish a flow. Only fetch its identity
            // here, after publication, when we actually have an event to emit.
            let pid_pname = if socket_was_proxied && pid_pname.is_none() {
                let cookie = bpf_get_socket_cookie(ctx.cast());
                if cookie == 0 { None } else { COOKIE_PID_MAP.get(&cookie) }
            } else { pid_pname };
            let pid = pid_pname.map(|p| p.pid).unwrap_or(0);
            let pname = pid_pname.map(|p| &p.pname);
            if tuple.ip_version == 4 {
                let sip_u32 = [
                    u32::from_be_bytes([
                        tuple.src_ip[12],
                        tuple.src_ip[13],
                        tuple.src_ip[14],
                        tuple.src_ip[15],
                    ]),
                    0,
                    0,
                    0,
                ];
                let dip_u32 = [
                    u32::from_be_bytes([
                        tuple.dst_ip[12],
                        tuple.dst_ip[13],
                        tuple.dst_ip[14],
                        tuple.dst_ip[15],
                    ]),
                    0,
                    0,
                    0,
                ];
                send_dae_event(
                    DaeEventType::Redirected as u32,
                    pid,
                    pname,
                    wan as u8,
                    tuple.proto,
                    Some(&sip_u32),
                    Some(&dip_u32),
                    tuple.src_port,
                    tuple.dst_port,
                );
            } else {
                const {
                    assert!(mem::align_of::<RedirectTuple>() >= mem::align_of::<u32>());
                    assert!(mem::offset_of!(RedirectTuple, src_ip) % mem::align_of::<u32>() == 0);
                    assert!(mem::offset_of!(RedirectTuple, dst_ip) % mem::align_of::<u32>() == 0);
                }
                // The event ABI views these same 16 network-order bytes as words.
                let sip = &*tuple.src_ip.as_ptr().cast::<[u32; 4]>();
                let dip = &*tuple.dst_ip.as_ptr().cast::<[u32; 4]>();
                send_dae_event(
                    DaeEventType::Redirected as u32,
                    pid,
                    pname,
                    wan as u8,
                    tuple.proto,
                    Some(sip),
                    Some(dip),
                    tuple.src_port,
                    tuple.dst_port,
                );
            }
        }

        do_redirect(ctx, param, link_h_len, eth_proto, wan)
    }
}

#[inline(never)]
fn handle_lan_ingress_impl<const LINK: usize>(tc_ctx: &TcContext) -> i32 {
    let ctx = tc_ctx.as_ptr().cast::<__sk_buff>();
    let mark = unsafe { (*ctx).mark };

    let Some(param) = get_param() else {
        return TC_ACT_OK;
    };
    if param.dae0_ifindex == 0 {
        return TC_ACT_OK;
    }

    if mark == DAE_BYPASS_MARK
        || (param.dae_socket_mark != 0 && mark == param.dae_socket_mark)
        || (param.has_bypass_fwmarks != 0
            && unsafe { BYPASS_FWMARKS.get(&mark).is_some() })
    {
        return TC_ACT_OK;
    }

    let verdict = fast_path::forward::<LINK, false>(tc_ctx, param, core::ptr::null_mut());
    if verdict >= 0 { return verdict; }
    let observed = verdict == fast_path::CACHE_MISS;

    handle_lan_miss(tc_ctx, param, LINK, observed)
}

// Cache misses reuse FLOW_SCRATCH.observed from the dedicated parser. No
// intervening parser writes that map, and lifecycle transitions run only once.
#[inline(always)]
fn parse_miss<'a>(
    tc_ctx: &TcContext, link_h_len: u32, observed: bool,
) -> Option<&'a ParsedPacket> {
    if observed {
        // The fast parser already excluded special destinations.
        PARSED_PKT_MAP.get_ptr(0).map(|ptr| unsafe { &*ptr })
    } else {
        let pkt = parse_packet(tc_ctx, link_h_len).ok()?;
        (!dst_is_special(pkt, link_h_len)).then_some(pkt)
    }
}

#[inline(never)]
fn handle_lan_miss(tc_ctx: &TcContext, param: &DaeParam, link_h_len: usize, observed: bool) -> i32 {
    let ctx = tc_ctx.as_ptr().cast::<__sk_buff>();
    let Some(pkt) = parse_miss(tc_ctx, link_h_len as u32, observed) else {
        return TC_ACT_OK;
    };

    handle_miss_flow(ctx, param, link_h_len, pkt, false, &(None, false, observed))
}

// ─────────────────────────────────────────────────────────────
// 2. WAN Egress (本机出站流量处理)
// ─────────────────────────────────────────────────────────────

#[inline(never)]
fn handle_wan_egress_impl<const LINK: usize>(tc_ctx: &TcContext) -> i32 {
    let ctx = tc_ctx.as_ptr().cast::<__sk_buff>();

    // WAN egress 只处理本机出站，转发包直接放行。
    if unsafe { (*ctx).ingress_ifindex } != 0 {
        return TC_ACT_OK;
    }

    let Some(param) = get_param() else {
        return TC_ACT_OK;
    };
    if param.dae0_ifindex == 0 {
        return TC_ACT_OK;
    }

    // Clash 自身及配置为绕过的出站流量直接放行，避免自环。
    let mark = unsafe { (*ctx).mark };
    if mark == DAE_BYPASS_MARK
        || (param.dae_socket_mark != 0 && mark == param.dae_socket_mark)
        || (param.has_bypass_fwmarks != 0
            && unsafe { BYPASS_FWMARKS.get(&mark).is_some() })
    {
        return TC_ACT_OK;
    }

    // 未开启本机代理时直接放行。
    if param.proxy_local == 0 {
        return TC_ACT_OK;
    }

    let mut tcp_policy = core::ptr::null_mut::<TcpSocketPolicy>();
    let mut cached_proxy = false;
    let sk = unsafe { (*ctx).__bindgen_anon_2.sk };
    if sk.is_null() {
        return TC_ACT_OK;
    }
    let full = unsafe { bpf_sk_fullsock(sk) };
    if !full.is_null() && unsafe { (*full).protocol } == IPPROTO_TCP as u32 {
        tcp_policy = unsafe {
            bpf_sk_storage_get(
                core::ptr::addr_of!(TCP_SOCKET_POLICY).cast_mut().cast(),
                full.cast(),
                core::ptr::null_mut(),
                0,
            )
        }
        .cast::<TcpSocketPolicy>();
        // Missing storage means passive or predating the connect hooks.
        if tcp_policy.is_null() { return TC_ACT_OK; }
        // Storage lives for this hook invocation. Each writer touches only
        // its own byte, so a concurrent connect cannot lose the TC decision.
        let decision = unsafe { (*tcp_policy).decision };
        if decision == TcpSocketPolicy::DIRECT || unsafe { (*tcp_policy).control != 0 } {
            return TC_ACT_OK;
        }
        cached_proxy = decision == TcpSocketPolicy::PROXY;
    }

    let mut pid_pname = None;
    if !cached_proxy {
        let cookie = unsafe { bpf_get_socket_cookie(ctx as *mut _) };
        if cookie == 0 { return TC_ACT_OK; }
        pid_pname = unsafe { COOKIE_PID_MAP.get(&cookie) };
        if let Some(pp) = pid_pname {
            if param.control_plane_pid != 0 && pp.pid == param.control_plane_pid {
                return TC_ACT_OK;
            }
        }
    }

    let verdict = fast_path::forward::<LINK, true>(tc_ctx, param, tcp_policy);
    if verdict >= 0 { return verdict; }
    let observed = verdict == fast_path::CACHE_MISS;

    handle_wan_miss(tc_ctx, param, LINK, &(pid_pname, tcp_policy, observed))
}

#[inline(never)]
fn handle_wan_miss(tc_ctx: &TcContext, param: &DaeParam, link_h_len: usize,
    state: &(Option<&PIDName>, *mut TcpSocketPolicy, bool),
) -> i32 {
    let ctx = tc_ctx.as_ptr().cast::<__sk_buff>();
    let (pid_pname, tcp_policy, observed) = *state;
    let Some(pkt) = parse_miss(tc_ctx, link_h_len as u32, observed) else {
        return TC_ACT_OK;
    };

    // Only connect hooks grant active-open identity; no flow-LRU dependency.
    let is_tcp = pkt.tuple.proto == IPPROTO_TCP;
    let socket_was_proxied = if is_tcp {
        if tcp_policy.is_null() {
            return TC_ACT_OK;
        }
        unsafe { (*tcp_policy).decision == TcpSocketPolicy::PROXY }
    } else {
        false
    };
    let verdict = handle_miss_flow(
        ctx,
        param,
        link_h_len,
        pkt,
        true,
        &(pid_pname, socket_was_proxied, observed),
    );
    if is_tcp && !socket_was_proxied
        && (verdict != TC_ACT_OK || forward_event(pkt.tuple.proto, pkt.tcp_flags).can_create())
    {
        if let Some(policy) = tcp_socket_policy_update(verdict) {
            unsafe { (*tcp_policy).decision = policy; }
        }
    }
    verdict
}

// ─────────────────────────────────────────────────────────────
// 3. TC Entrypoints
// The kernel supplies a live, non-null __sk_buff for each invocation.
// ─────────────────────────────────────────────────────────────

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn lan_ingress(ctx: NonNull<__sk_buff>) -> i32 {
    handle_lan_ingress_impl::<{ EthHdr::LEN }>(&TcContext::new(ctx))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn lan_ingress_l2(ctx: NonNull<__sk_buff>) -> i32 {
    handle_lan_ingress_impl::<{ EthHdr::LEN }>(&TcContext::new(ctx))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn lan_ingress_l3(ctx: NonNull<__sk_buff>) -> i32 {
    handle_lan_ingress_impl::<0>(&TcContext::new(ctx))
}

// TC_ACT_UNSPEC continues classification, including WAN egress on a shared
// interface. This observer never owns, redirects or drops the packet.
#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn lan_egress_l2(ctx: NonNull<__sk_buff>) -> i32 {
    fast_path::observe_direct::<{ EthHdr::LEN }>(&TcContext::new(ctx))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn lan_egress_l3(ctx: NonNull<__sk_buff>) -> i32 {
    fast_path::observe_direct::<0>(&TcContext::new(ctx))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn wan_egress(ctx: NonNull<__sk_buff>) -> i32 {
    handle_wan_egress_impl::<{ EthHdr::LEN }>(&TcContext::new(ctx))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn wan_egress_l2(ctx: NonNull<__sk_buff>) -> i32 {
    handle_wan_egress_impl::<{ EthHdr::LEN }>(&TcContext::new(ctx))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn wan_egress_l3(ctx: NonNull<__sk_buff>) -> i32 {
    handle_wan_egress_impl::<0>(&TcContext::new(ctx))
}

/// dae0peer ingress: runs inside daens namespace.
/// Sets PACKET_HOST + fwmark so the packet is accepted and routed locally (table 100).
#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn dae0peer_ingress(ctx: NonNull<__sk_buff>) -> i32 {
    let tc_ctx = TcContext::new(ctx);
    let ctx = ctx.as_ptr();

    let cb0 = unsafe { (*ctx).cb[0] };
    let mark = unsafe { (*ctx).mark };
    if cb0 != DAE_TPROXY_MARK && mark != DAE_TPROXY_MARK {
        return TC_ACT_SHOT;
    }

    // Set mark for policy routing (mark → table 100 → local route)
    unsafe {
        (*ctx).mark = DAE_TPROXY_MARK;
    }

    // Force PACKET_HOST so the IP stack accepts this packet
    if tc_ctx.change_type(0).is_err() { return TC_ACT_SHOT; }

    TC_ACT_OK
}

/// Socket-lookup program attached to the daens namespace.
/// When proxy-bound packets arrive in daens, normal socket lookup fails
/// because the destination port is the original remote endpoint port.
/// This program intercepts the lookup and directs the packet to the
/// corresponding transparent proxy listener in LISTEN_SOCKET_MAP.
#[unsafe(no_mangle)]
#[unsafe(link_section = "sk_lookup")]
pub fn tproxy_sk_lookup(ctx: *mut bpf_sk_lookup) -> u32 {
    let ctx = SkLookupContext::new(ctx);
    do_tproxy_sk_lookup(&ctx)
}

#[inline(always)]
fn do_tproxy_sk_lookup(ctx: &SkLookupContext) -> u32 {
    let lookup = unsafe { &*ctx.lookup };
    let protocol = lookup.protocol as u8;
    let family = lookup.family;

    let key = if family == AF_INET as u32 && protocol as u32 == IPPROTO_TCP as u32 {
        SK_TCP4
    } else if family == AF_INET6 as u32 && protocol as u32 == IPPROTO_TCP as u32 {
        SK_TCP6
    } else if protocol as u32 == IPPROTO_UDP as u32 {
        if family == AF_INET as u32 {
            SK_UDP4
        } else {
            SK_UDP6
        }
    } else {
        return SK_PASS;
    };

    match LISTEN_SOCKET_MAP.redirect_sk_lookup(ctx, key, 0) {
        Ok(_) => SK_PASS,
        Err(_) => SK_DROP,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn dae0_ingress(ctx: NonNull<__sk_buff>) -> i32 {
    handle_dae0_ingress_impl(&TcContext::new(ctx))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn dae0_ingress_l2(ctx: NonNull<__sk_buff>) -> i32 {
    handle_dae0_ingress_impl(&TcContext::new(ctx))
}

#[inline(never)]
fn handle_dae0_ingress_impl(tc_ctx: &TcContext) -> i32 {
    let ctx = tc_ctx.as_ptr().cast::<__sk_buff>();
    let mut entry = RedirectEntry::default();
    let status = fast_path::reply(tc_ctx, &mut entry);
    if status < 0 { return TC_ACT_SHOT; }
    if status == 0 { return TC_ACT_OK; }
    let dmac = entry.smac;
    let smac = entry.dmac;
    let from_wan = entry.from_wan;
    let ifindex = entry.ifindex;

    unsafe {
        if dmac != [0; 6] {
            // Ethernet destination and source addresses occupy the first 12 bytes.
            let mut macs = [0u8; 12];
            macs[..6].copy_from_slice(&dmac);
            macs[6..].copy_from_slice(&smac);
            if bpf_skb_store_bytes(ctx, 0, macs.as_ptr().cast(), 12, 0) != 0 {
                return TC_ACT_SHOT;
            }
        }

        let flags: u64 = if from_wan != 0 { 1 } else { 0 }; // 1 = BPF_F_INGRESS
        if from_wan != 0 {
            if tc_ctx.change_type(0).is_err() { return TC_ACT_SHOT; } // PACKET_HOST
        }
        bpf_redirect(ifindex, flags) as i32
    }
}

// ─────────────────────────────────────────────────────────────
// 4. Cgroup Socket Attachments (用于进程跟踪与自环避免)
// ─────────────────────────────────────────────────────────────

#[cgroup_sock(sock_create)]
pub fn tproxy_wan_cg_sock_create(ctx: SockContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.sock as *mut _) };
    let pid = update_map_elem_by_cookie(cookie);

    if let Some(param) = get_param() {
        if param.control_plane_pid != 0 && pid == param.control_plane_pid {
            unsafe {
                (*ctx.sock).mark = DAE_BYPASS_MARK;
            }
        }
    }

    1
}

#[cgroup_sock(sock_release)]
pub fn tproxy_wan_cg_sock_release(ctx: SockContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.sock as *mut _) };
    if cookie != 0 {
        let _ = COOKIE_PID_MAP.remove(&cookie);
    }
    1
}

#[inline(always)]
fn wan_connect(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.sock_addr as *mut _) };
    let pid = update_map_elem_by_cookie(cookie);
    if unsafe { (*ctx.sock_addr).protocol } == IPPROTO_TCP as u32 {
        // The loader sets control_plane_pid before attaching the hooks.
        let control = get_param().is_some_and(|p| {
            p.control_plane_pid != 0 && p.control_plane_pid == pid
        }) as u8;
        let mut initial = TcpSocketPolicy { decision: TcpSocketPolicy::ACTIVE,
            control, _pad: [0; 2] };
        let policy = TCP_SOCKET_POLICY.get_or_insert_ptr_mut(&ctx, Some(&mut initial));
        if !policy.is_null() {
            // Repeated connect on a shared socket may change the caller.
            // Never replace the decision byte owned by TC.
            unsafe { (*policy).control = control; }
        }
    }
    1
}

#[cgroup_sock_addr(connect4)]
pub fn tproxy_wan_cg_connect4(ctx: SockAddrContext) -> i32 {
    wan_connect(ctx)
}

#[cgroup_sock_addr(connect6)]
pub fn tproxy_wan_cg_connect6(ctx: SockAddrContext) -> i32 {
    wan_connect(ctx)
}

#[cgroup_sock_addr(sendmsg4)]
pub fn tproxy_wan_cg_sendmsg4(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.sock_addr as *mut _) };
    update_map_elem_by_cookie(cookie);
    1
}

#[cgroup_sock_addr(sendmsg6)]
pub fn tproxy_wan_cg_sendmsg6(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.sock_addr as *mut _) };
    update_map_elem_by_cookie(cookie);
    1
}
