//! Cached forwarding never re-evaluates routing rules. Lifecycle mutations keep
//! the same gates and generation checks as the full-parser fallback.
use core::ptr::null_mut;

use aya_ebpf::{EbpfContext, bindings::{__sk_buff, TC_ACT_OK, TC_ACT_SHOT, TC_ACT_UNSPEC}, programs::TcContext};
use aya_ebpf_bindings::helpers::bpf_ktime_get_ns;
use clash_ebpf_bpf::policy::untracked_tcp_verdict;
use clash_ebpf_common::{DaeParam, RedirectEntry, RedirectTuple, TcpSocketPolicy, UdpReplyKey, tracking::Event};
use network_types::eth::EthHdr;
use crate::{maps::FLOW_SCRATCH, tracking, udp_reply, do_redirect, store_tcp_policy,
    transport::{fast::{ForwardParseError, Packet, ReplyKey, parse_forward, parse_reply, read_macs, prepare_miss}, parse_packet, dst_ip_is_special, is_fin_or_rst, forward_event, ETH_P_IP, ETH_P_IPV6, IPPROTO_TCP, IPPROTO_UDP}};

pub const CACHE_MISS: i32 = -1;
pub const FULL_PARSE: i32 = -2;

#[inline(never)]
pub fn forward<const LINK: usize, const WAN: bool>(
    ctx: &TcContext, param: &DaeParam, tcp_policy: *mut TcpSocketPolicy,
) -> i32 {
    let mut packet = Packet::default();
    match parse_forward::<LINK>(ctx, &mut packet) {
        Ok(()) => {}
        Err(ForwardParseError::Pass) => return TC_ACT_OK,
        Err(ForwardParseError::Fallback) => return FULL_PARSE,
    }
    if (packet.tuple.ip_version == 6 && param.ipv4_only != 0)
        || dst_ip_is_special(&packet.tuple.dst_ip)
    {
        return TC_ACT_OK;
    }
    let tcp = packet.tuple.proto == IPPROTO_TCP;
    // Tie non-nullness directly to the pointer value so older BPF verifiers
    // (e.g. Linux 6.6) never explore a null dereference when `proto` is reloaded
    // from a stack spill at the post-redirect policy writeback.
    let tcp_policy = if WAN && tcp {
        if tcp_policy.is_null() { return TC_ACT_OK; }
        tcp_policy
    } else {
        null_mut()
    };
    let socket_proxied = !tcp_policy.is_null()
        && unsafe { (*tcp_policy).decision == TcpSocketPolicy::PROXY };
    let now = if tcp { 0 } else { unsafe { bpf_ktime_get_ns() } };
    let event = forward_event(packet.tuple.proto, packet.flags);
    let mut flags = 0;
    let ptr = tracking::lookup_ref(&packet.tuple, event, tracking::Path::Forward, now, &mut flags);
    if flags & tracking::BUSY != 0 { return TC_ACT_SHOT; }
    let direct = flags & tracking::DIRECT_HIT != 0;
    if ptr.is_null() || (direct && socket_proxied) {
        if !event.can_create() { return untracked_tcp_verdict(socket_proxied); }
        let Some(scratch) = FLOW_SCRATCH.get_ptr_mut(0) else { return TC_ACT_SHOT; };
        let scratch = unsafe { &mut *scratch };
        if !tcp { scratch.packet_now = now; }
        if ptr.is_null() { scratch.observed = tracking::Decision::default(); }
        else { unsafe { tracking::read_into(ptr, &mut scratch.observed); } }
        if !prepare_miss(ctx, LINK, &packet) { return TC_ACT_SHOT; }
        return CACHE_MISS;
    }
    let verdict = if direct { TC_ACT_OK } else {
        let Some((smac, dmac)) = read_macs(ctx, LINK) else { return TC_ACT_SHOT; };
        let route = RedirectEntry { ifindex: unsafe { (*ctx.as_ptr().cast::<__sk_buff>()).ifindex },
            from_wan: WAN as u8, _pad0: [0; 3], smac, dmac };
        if !unsafe { tracking::route_matches(ptr, &route) } {
            let Some(scratch) = FLOW_SCRATCH.get_ptr_mut(0) else { return TC_ACT_SHOT; };
            let scratch = unsafe { &mut *scratch };
            // Read identity from the same RCU allocation only when replacing.
            unsafe { tracking::read_into(ptr, &mut scratch.observed); }
            if !tracking::publish_into(&packet.tuple, &scratch.observed, Some(&route), event, &mut scratch.result) {
                return TC_ACT_SHOT;
            }
            // A concurrent publisher may have installed a direct route.
            if scratch.result.is_direct() {
                return untracked_tcp_verdict(socket_proxied);
            }
        }
        if !tcp && !udp_reply::publish(&packet.tuple, &route, now) {
            return TC_ACT_SHOT;
        }
        let protocol = if packet.tuple.ip_version == 4 { ETH_P_IP } else { ETH_P_IPV6 };
        unsafe { do_redirect(ctx.as_ptr().cast::<__sk_buff>(), param, LINK, protocol, WAN) }
    };
    if WAN && !socket_proxied {
        // SAFETY: Non-null `tcp_policy` came from `bpf_sk_storage_get` on the
        // live fullsock in `handle_wan_egress_impl` for this hook invocation.
        unsafe { store_tcp_policy(tcp_policy, verdict); }
    }
    verdict
}

#[inline(never)]
pub fn reply(ctx: &TcContext, out: &mut RedirectEntry) -> i32 {
    let (tuple, tcp_flags) = match parse_reply::<{ EthHdr::LEN }, false>(ctx) {
        Some(ReplyKey::Pass) => return 0,
        Some(ReplyKey::Tcp(tuple, flags)) => (tuple, flags),
        Some(ReplyKey::Udp(key)) => {
            return udp_reply::lookup_into(&key, unsafe { bpf_ktime_get_ns() }, out);
        }
        None => {
            let Some(pkt) = parse_packet(ctx, EthHdr::LEN as u32) else {
                return 0;
            };
            if pkt.tuple.proto == IPPROTO_UDP {
                let key = UdpReplyKey { client_ip: pkt.tuple.dst_ip,
                    client_port: pkt.tuple.dst_port, ip_version: pkt.tuple.ip_version,
                    _pad: [0; 5] };
                return udp_reply::lookup_into(&key, unsafe { bpf_ktime_get_ns() }, out);
            }
            let mut tuple = RedirectTuple::default();
            reverse_reply_tuple(&pkt.tuple, &mut tuple);
            (tuple, pkt.tcp_flags)
        }
    };
    let mut flags = 0;
    let ptr = tracking::lookup_ref(&tuple, Event::tcp(tcp_flags, true),
        tracking::Path::ProxyReply, 0, &mut flags);
    if flags & tracking::BUSY != 0 { return -1; }
    if ptr.is_null() || flags & tracking::DIRECT_HIT != 0 { return 0; }
    *out = unsafe { tracking::route(ptr) };
    1
}

#[inline(never)]
pub fn observe_direct<const LINK: usize>(ctx: &TcContext) -> i32 {
    let (tuple, flags) = match parse_reply::<LINK, true>(ctx) {
        Some(ReplyKey::Tcp(tuple, flags)) => (tuple, flags),
        Some(_) => return TC_ACT_UNSPEC,
        None => {
            let Some(pkt) = parse_packet(ctx, LINK as u32) else { return TC_ACT_UNSPEC; };
            if pkt.tuple.proto != IPPROTO_TCP || !is_fin_or_rst(pkt.tcp_flags) {
                return TC_ACT_UNSPEC;
            }
            let mut tuple = RedirectTuple::default();
            reverse_reply_tuple(&pkt.tuple, &mut tuple);
            (tuple, pkt.tcp_flags)
        }
    };
    let mut status = 0;
    // Missing, expired and busy entries never trigger classification on egress.
    tracking::lookup_ref(&tuple, Event::tcp(flags, true),
        tracking::Path::DirectReply, 0, &mut status);
    TC_ACT_UNSPEC
}

// Keep fallback key copies out of the linear reply parser's frame.
#[inline(never)]
fn reverse_reply_tuple(tuple: &RedirectTuple, out: &mut RedirectTuple) {
    *out = tuple.reverse();
}
