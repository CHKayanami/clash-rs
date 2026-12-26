//! Rule evaluation happens only when no connection decision has been published.
use aya_ebpf::btf_maps::lpm_trie::Key;
use clash_ebpf_common::{DaeParam, PIDName, bypass};
use network_types::eth::EthHdr;
use crate::{maps::*, transport::ParsedPacket};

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
    let src4 = u32::from_ne_bytes([src[12], src[13], src[14], src[15]]);
    let dst4 = u32::from_ne_bytes([dst[12], dst[13], dst[14], dst[15]]);
    if !wan {
        if param.has_proxy_src_macs != 0 && (link < EthHdr::LEN
            || unsafe { PROXY_SRC_MACS.get(&pkt.ethh.src_addr).is_none() }) { return true; }
        let src_bypass = if ipv4 {
            param.skip_bypass & DaeParam::SRC_V4 == 0 && BYPASS_SRC_IPS.get(&Key::new(32, src4)).is_some()
        } else {
            param.skip_bypass & DaeParam::SRC_V6 == 0 && BYPASS_SRC_IP6S.get(&Key::new(128, *src)).is_some()
        };
        if src_bypass { return true; }
        let src_proxied = param.has_proxy_src_ips == 0 || if ipv4 { PROXY_SRC_IPS.get(&Key::new(32, src4)).is_some() }
            else { PROXY_SRC_IP6S.get(&Key::new(128, *src)).is_some() };
        if !src_proxied || bypass::src_port(src_port, param.tproxy_port as u16)
            || (param.skip_bypass & DaeParam::SRC_PORTS == 0
                && unsafe { BYPASS_SRC_PORTS.get(&src_port).is_some() })
            || (param.has_proxy_src_ports != 0 && unsafe { PROXY_SRC_PORTS.get(&src_port).is_none() }) {
            return true;
        }
    }
    // Source selection keeps its precedence; destination rules cannot bypass DNS.
    if dst_port == 53 { return false; }
    if bypass::dst_port(dst_port, param.tproxy_port as u16)
        || (param.skip_bypass & DaeParam::DST_PORTS == 0
            && unsafe { BYPASS_DST_PORTS.get(&dst_port).is_some() }) {
        return true;
    }
    let dynamic = param.direct_offload_enabled != 0;
    let bypass = if ipv4 {
        (param.skip_bypass & DaeParam::DST_V4 == 0 && BYPASS_DST_IPS.get(&Key::new(32, dst4)).is_some())
            || (dynamic && unsafe { DYNAMIC_BYPASS_DST_IPS.get(&dst4).is_some() })
    } else {
        (param.skip_bypass & DaeParam::DST_V6 == 0 && BYPASS_DST_IP6S.get(&Key::new(128, *dst)).is_some())
            || (dynamic && unsafe { DYNAMIC_BYPASS_DST_IP6S.get(dst).is_some() })
    };
    if bypass { return true; }
    let proxied = param.has_proxy_dst_ips == 0 || if ipv4 { PROXY_DST_IPS.get(&Key::new(32, dst4)).is_some() }
        else { PROXY_DST_IP6S.get(&Key::new(128, *dst)).is_some() };
    !proxied || (param.has_proxy_dst_ports != 0 && unsafe { PROXY_DST_PORTS.get(&dst_port).is_none() })
}
