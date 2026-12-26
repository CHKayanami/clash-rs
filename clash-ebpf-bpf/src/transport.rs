pub mod fast;

use crate::maps::PARSED_PKT_MAP;
use aya_ebpf::programs::TcContext;
use fast::ipv4_mapped;
use clash_ebpf_bpf::policy::ipv4_is_fragment;
use clash_ebpf_common::{bypass, tracking::Event, RedirectTuple};
use core::mem;
use network_types::{
    eth::EthHdr,
    ip::{Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

pub const ETH_HLEN: u32 = 14;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86DD;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_HOPOPTS: u8 = 0;
pub const IPPROTO_ROUTING: u8 = 43;
pub const IPPROTO_FRAGMENT: u8 = 44;
pub const IPPROTO_DSTOPTS: u8 = 60;
pub const IPV6_MAX_EXTENSIONS: usize = 8;
const TCP_FLAGS_OFFSET: usize = 13;

/// True for IPv6 extension headers (hop-by-hop, routing, fragment, destination options).
#[inline(always)]
pub fn is_extension_header(nexthdr: u8) -> bool {
    matches!(
        nexthdr,
        IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_FRAGMENT | IPPROTO_DSTOPTS
    )
}

#[inline(always)]
pub fn ipv6_optlen(hdr_ext_len: u8) -> u32 {
    (hdr_ext_len as u32 + 1) * 8
}

#[inline(always)]
pub fn forward_event(proto: u8, flags: u8) -> Event {
    if proto == IPPROTO_TCP { Event::tcp(flags, false) } else { Event::Udp }
}

#[inline(always)]
pub fn is_fin_or_rst(flags: u8) -> bool {
    flags & 0x05 != 0
}

#[inline(always)]
fn tcp_flags(header: &TcpHdr) -> u8 {
    const { assert!(TCP_FLAGS_OFFSET < mem::size_of::<TcpHdr>()); }
    // The parser has validated or copied the entire wire header.
    unsafe { *((header as *const TcpHdr).cast::<u8>().add(TCP_FLAGS_OFFSET)) }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ParsedPacket {
    pub tuple: RedirectTuple,
    pub ethh: EthHdr,
    pub dscp: u8,
    pub tcp_flags: u8,
}

const _: () = assert!(mem::size_of::<ParsedPacket>() == 56);

/// Destinations that must never enter proxy/conntrack: L2 broadcast/multicast,
/// IPv4 loopback (127.0.0.0/8), 0.0.0.0/8, link-local (169.254.0.0/16), multicast (224.0.0.0/4),
/// broadcast (255.255.255.255), IPv6 loopback (::1), unspecified (::), link-local (fe80::/10), multicast (ff00::/8).
#[inline(always)]
pub fn dst_is_special(pkt: &ParsedPacket, link_h_len: u32) -> bool {
    if link_h_len == ETH_HLEN && pkt.ethh.dst_addr[0] & 1 != 0 {
        return true;
    }
    dst_ip_is_special(&pkt.tuple.dst_ip)
}

#[inline(always)]
pub fn dst_ip_is_special(dst: &[u8; 16]) -> bool {
    if dst[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
        bypass::dst_v4([dst[12], dst[13], dst[14], dst[15]], 32)
    } else {
        bypass::dst_v6(dst, 128)
    }
}

// TcContext::load copies a fixed-size wire header via bpf_skb_load_bytes,
// including when the header is outside the linear part of the skb.
#[inline(always)]
fn ipv6_transport(
    ctx: &TcContext, mut offset: usize, mut proto: u8,
) -> Option<(usize, u8)> {
    for _ in 0..IPV6_MAX_EXTENSIONS {
        if proto == IPPROTO_FRAGMENT {
            let frag = ctx.load::<[u8; 8]>(offset).ok()?;
            // Only atomic fragments can be redirected without splitting a datagram.
            if u16::from_be_bytes([frag[2], frag[3]]) & 0xfff9 != 0 {
                return None;
            }
            proto = frag[0];
            offset += 8;
        } else if is_extension_header(proto) {
            let ext = ctx.load::<[u8; 2]>(offset).ok()?;
            proto = ext[0];
            offset += ipv6_optlen(ext[1]) as usize;
        } else {
            break;
        }
    }
    if is_extension_header(proto) { return None; }
    Some((offset, proto))
}

#[inline(always)]
pub fn parse_packet(ctx: &TcContext, link_h_len: u32) -> Option<&ParsedPacket> {
    let ptr = PARSED_PKT_MAP.get_ptr_mut(0)?;
    // One parser invocation per path owns this CPU's slot. Do not keep the
    // result across another parse. Every successful path fills the entire key.
    let out = unsafe { &mut *ptr };
    let link = link_h_len as usize;
    out.ethh = if link_h_len == ETH_HLEN {
        ctx.load::<EthHdr>(0).ok()?
    } else {
        EthHdr { src_addr: [0; 6], dst_addr: [0; 6],
            ether_type: ctx.skb.protocol() as u16 }
    };
    let tuple = &mut out.tuple;
    tuple._pad = [0; 2];
    let (offset, proto) = match u16::from_be(out.ethh.ether_type) {
        ETH_P_IP => {
            let ip = ctx.load::<Ipv4Hdr>(link).ok()?;
            if ip.version() != 4 || ip.ihl() < 20 { return None; }
            if ipv4_is_fragment(&ip) { return None; }
            tuple.ip_version = 4;
            tuple.src_ip = ipv4_mapped(&ip.src_addr);
            tuple.dst_ip = ipv4_mapped(&ip.dst_addr);
            out.dscp = ip.dscp();
            (link + ip.ihl() as usize, ip.proto)
        }
        ETH_P_IPV6 => {
            let ip = ctx.load::<Ipv6Hdr>(link).ok()?;
            if ip.version() != 6 { return None; }
            tuple.ip_version = 6;
            tuple.src_ip = ip.src_addr().octets();
            tuple.dst_ip = ip.dst_addr().octets();
            out.dscp = ip.dscp();
            ipv6_transport(ctx, link + mem::size_of::<Ipv6Hdr>(), ip.next_hdr)?
        }
        _ => return None,
    };
    tuple.proto = proto;
    match proto {
        IPPROTO_TCP => {
            let tcp = ctx.load::<TcpHdr>(offset).ok()?;
            tuple.src_port = u16::from_be_bytes(tcp.source);
            tuple.dst_port = u16::from_be_bytes(tcp.dest);
            out.tcp_flags = tcp_flags(&tcp);
        }
        IPPROTO_UDP => {
            let udp = ctx.load::<UdpHdr>(offset).ok()?;
            tuple.src_port = u16::from_be_bytes(udp.src);
            tuple.dst_port = u16::from_be_bytes(udp.dst);
            out.tcp_flags = 0;
        }
        _ => return None,
    }
    Some(out)
}
