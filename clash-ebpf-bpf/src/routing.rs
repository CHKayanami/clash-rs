//! Rule evaluation happens only when no connection decision has been published.
use clash_ebpf_common::{DaeParam, PIDName};
use network_types::eth::EthHdr;
use crate::{maps::{BYPASS_DSCPS, BYPASS_PROCESSES, PROXY_PROCESSES, PROXY_SRC_MACS, PROXY_SRC_PORTS, PROXY_DST_PORTS},
    transport::ParsedPacket, is_src_port_bypassed, is_dst_port_bypassed,
    is_src_ip4_bypassed, is_src_ip4_proxied, is_src_ip6_bypassed, is_src_ip6_proxied,
    is_dst_ip4_bypassed, is_dst_ip4_proxied, is_dst_ip6_bypassed, is_dst_ip6_proxied,
    is_dynamic_dst_ip4_bypassed, is_dynamic_dst_ip6_bypassed};

#[inline(always)]
pub fn direct(param: &DaeParam, link: usize, pkt: &ParsedPacket, wan: bool, process: Option<&PIDName>) -> bool {
    if wan {
        if param.has_proxy_processes != 0 && process.is_none() { return true; }
        if let Some(process) = process {
            if param.has_bypass_processes != 0 && unsafe { BYPASS_PROCESSES.get(&process.pname).is_some() } { return true; }
            if param.has_proxy_processes != 0 && unsafe { PROXY_PROCESSES.get(&process.pname).is_none() } { return true; }
        }
    }
    if param.has_bypass_dscps != 0 && unsafe { BYPASS_DSCPS.get(&pkt.dscp).is_some() } {
        return true;
    }
    let src = &pkt.tuple.src_ip;
    let dst = &pkt.tuple.dst_ip;
    let src_port = pkt.tuple.src_port;
    let dst_port = pkt.tuple.dst_port;
    let ipv4 = pkt.tuple.ip_version == 4;
    let src4 = [src[12], src[13], src[14], src[15]];
    let dst4 = [dst[12], dst[13], dst[14], dst[15]];
    if !wan {
        if param.has_proxy_src_macs != 0 && (link < EthHdr::LEN
            || unsafe { PROXY_SRC_MACS.get(&pkt.ethh.src_addr).is_none() }) { return true; }
        let src_bypass = if ipv4 {
            param.skip_bypass & DaeParam::SRC_V4 == 0 && is_src_ip4_bypassed(src4)
        } else {
            param.skip_bypass & DaeParam::SRC_V6 == 0 && is_src_ip6_bypassed(src)
        };
        if src_bypass { return true; }
        let src_proxied = param.has_proxy_src_ips == 0 || if ipv4 { is_src_ip4_proxied(src4) }
            else { is_src_ip6_proxied(src) };
        if !src_proxied || is_src_port_bypassed(src_port, param)
            || (param.has_proxy_src_ports != 0 && unsafe { PROXY_SRC_PORTS.get(&src_port).is_none() }) {
            return true;
        }
    }
    // Source selection keeps its precedence; destination rules cannot bypass DNS.
    if dst_port == 53 { return false; }
    if ipv4 && param.local_ip != 0 && dst4 == param.local_ip.to_ne_bytes() { return true; }
    if is_dst_port_bypassed(dst_port, param) { return true; }
    let dynamic = param.direct_offload_enabled != 0;
    let bypass = if ipv4 {
        (param.skip_bypass & DaeParam::DST_V4 == 0 && is_dst_ip4_bypassed(dst4))
            || (dynamic && is_dynamic_dst_ip4_bypassed(dst4))
    } else {
        (param.skip_bypass & DaeParam::DST_V6 == 0 && is_dst_ip6_bypassed(dst))
            || (dynamic && is_dynamic_dst_ip6_bypassed(dst))
    };
    if bypass { return true; }
    let proxied = param.has_proxy_dst_ips == 0 || if ipv4 { is_dst_ip4_proxied(dst4) }
        else { is_dst_ip6_proxied(dst) };
    !proxied || (param.has_proxy_dst_ports != 0 && unsafe { PROXY_DST_PORTS.get(&dst_port).is_none() })
}
