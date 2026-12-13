pub mod fast;

use crate::maps::{PARSE_CTX_MAP, PARSED_PKT_MAP};
use aya_ebpf::{EbpfContext, programs::TcContext};
use aya_ebpf_bindings::helpers::bpf_skb_load_bytes;
use clash_ebpf_bpf::policy::ipv4_is_fragment;
use clash_ebpf_common::{tracking::Event, In6Addr, ParseTransportCtx, RedirectTuple};
use core::{ffi::c_long, mem, ptr};
use network_types::{
    eth::EthHdr,
    ip::{Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

pub const PARSE_FRAGMENT: i32 = 2;

pub const ETH_HLEN: u32 = 14;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86DD;
pub const IPPROTO_NONE: u8 = 59;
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
pub struct FragHdr {
    pub nexthdr: u8,
    pub reserved: u8,
    pub frag_off: u16,
    pub identification: u32,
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

/// Malformed packet: invalid header, bad length, too many extension headers.
pub const ERR_MALFORMED: c_long = -14;

/// Required header is not linear; fall back to skb_load_bytes.
pub const ERR_FALLBACK: c_long = -1;

/// Non-initial IP fragment that lacks L4 header; pass through for kernel reassembly.
#[allow(dead_code)]
pub const ERR_FRAGMENT: c_long = -2;

/// Unsupported L4 protocol; pass through to kernel stack.
#[allow(dead_code)]
pub const ERR_UNKNOWN_PROTO: c_long = -3;

/// Unsupported packet type (not IP); pass through.
pub const PASS_UNSUPPORTED: c_long = 1;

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
        let ip = u32::from_be_bytes([dst[12], dst[13], dst[14], dst[15]]);
        // 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255
        (ip & 0xFF000000) == 0
            || (ip & 0xFF000000) == 0x7F000000
            || (ip & 0xFFFF0000) == 0xA9FE0000
            || (ip & 0xF0000000) == 0xE0000000
            || ip == 0xFFFFFFFF
    } else {
        let ip_be = *dst;
        // Loopback (::1/128) & Unspecified (::/128)
        // Link-local unicast (fe80::/10) & Multicast (ff00::/8)
        ip_be == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
            || ip_be == [0; 16]
            || (ip_be[0] == 0xfe && (ip_be[1] & 0xc0) == 0x80)
            || ip_be[0] == 0xff
    }
}

/// 探测 UDP 载荷是否包含 QUIC Long Header（用于 QUIC Initial 握手与域名嗅探决策）。
#[allow(dead_code)]
#[inline(always)]
pub fn udp_has_quic_long_header(
    ctx: &TcContext,
    link_h_len: u32,
    pkt: &ParsedPacket,
) -> bool {
    if pkt.tuple.proto != IPPROTO_UDP {
        return false;
    }

    let skb = ctx.as_ptr();
    let mut offset = link_h_len;
    let mut nexthdr = IPPROTO_UDP;

    if pkt.ethh.ether_type == ETH_P_IP.to_be() {
        let mut version_ihl = 0u8;
        if unsafe {
            bpf_skb_load_bytes(skb, offset, &mut version_ihl as *mut u8 as *mut _, 1)
        } != 0
        {
            return false;
        }
        let ihl = ((version_ihl & 0x0f) as u32) * 4;
        if ihl < 20 {
            return false;
        }
        offset += ihl;
    } else if pkt.ethh.ether_type == ETH_P_IPV6.to_be() {
        if unsafe {
            bpf_skb_load_bytes(skb, offset + 6, &mut nexthdr as *mut u8 as *mut _, 1)
        } != 0
        {
            return false;
        }
        offset += mem::size_of::<Ipv6Hdr>() as u32;

        for _ in 0..IPV6_MAX_EXTENSIONS {
            if nexthdr == IPPROTO_UDP {
                break;
            }
            if nexthdr == IPPROTO_FRAGMENT {
                let mut fragment: FragHdr = unsafe { mem::zeroed() };
                if unsafe {
                    bpf_skb_load_bytes(
                        skb,
                        offset,
                        &mut fragment as *mut FragHdr as *mut _,
                        mem::size_of::<FragHdr>() as u32,
                    )
                } != 0
                {
                    return false;
                }
                nexthdr = fragment.nexthdr;
                offset += mem::size_of::<FragHdr>() as u32;
                continue;
            }
            if !is_extension_header(nexthdr) {
                return false;
            }
            let mut extension = [0u8; 2];
            if unsafe {
                bpf_skb_load_bytes(
                    skb,
                    offset,
                    extension.as_mut_ptr() as *mut _,
                    extension.len() as u32,
                )
            } != 0
            {
                return false;
            }
            nexthdr = extension[0];
            offset += ipv6_optlen(extension[1]);
        }
        if nexthdr != IPPROTO_UDP {
            return false;
        }
    } else {
        return false;
    }

    let mut first = 0u8;
    if unsafe {
        bpf_skb_load_bytes(
            skb,
            offset + mem::size_of::<UdpHdr>() as u32,
            &mut first as *mut u8 as *mut _,
            1,
        )
    } != 0
    {
        return false;
    }
    // QUIC Long Header 标志位 (bit 7 为 1)
    first & 0x80 != 0
}

pub trait ParseTransportExt {
    fn parse_slow(&mut self, ctx: &TcContext, link_h_len: u32)
    -> Result<(), c_long>;
    fn fill_packet(&self, out: &mut ParsedPacket);
}

impl ParseTransportExt for ParseTransportCtx {
    #[inline(always)]
    fn parse_slow(
        &mut self,
        ctx: &TcContext,
        link_h_len: u32,
    ) -> Result<(), c_long> {
        let skb_ptr = ctx.as_ptr();
        let mut offset = 0u32;

        if link_h_len == ETH_HLEN {
            let r = unsafe {
                bpf_skb_load_bytes(
                    skb_ptr,
                    offset,
                    &mut self.ethh as *mut _ as *mut _,
                    mem::size_of::<EthHdr>() as u32,
                )
            };
            if r != 0 {
                return Err(PASS_UNSUPPORTED);
            }
            offset += mem::size_of::<EthHdr>() as u32;
        } else {
            unsafe {
                ptr::write_bytes(
                    &mut self.ethh as *mut _ as *mut u8,
                    0,
                    mem::size_of::<EthHdr>(),
                )
            };
            self.ethh.ether_type = ctx.skb.protocol() as u16;
        }

        self.ihl = 0;
        self.l4proto = 0;
        if self.ethh.ether_type == ETH_P_IP.to_be() {
            let r = unsafe {
                bpf_skb_load_bytes(
                    skb_ptr,
                    offset,
                    &mut self.iph as *mut _ as *mut _,
                    mem::size_of::<Ipv4Hdr>() as u32,
                )
            };
            if r != 0 {
                return Err(ERR_MALFORMED);
            }
            if self.iph.version() != 4 || self.iph.ihl() < 20 {
                return Err(ERR_MALFORMED);
            }
            self.ihl = self.iph.ihl();
            self.l4proto = self.iph.proto;

            // Keep every fragment on the normal kernel path. Redirecting only the
            // first fragment would split one datagram across two network namespaces,
            // so neither side could reassemble it. DF is not a fragmentation bit.
            if ipv4_is_fragment(&self.iph) {
                return Err(PARSE_FRAGMENT as c_long);
            }

            offset += self.iph.ihl() as u32;

            match self.iph.proto {
                IPPROTO_TCP => {
                    let r = unsafe {
                        bpf_skb_load_bytes(
                            skb_ptr,
                            offset,
                            &mut self.tcph as *mut _ as *mut _,
                            mem::size_of::<TcpHdr>() as u32,
                        )
                    };
                    if r != 0 {
                        return Err(ERR_MALFORMED);
                    }
                }
                IPPROTO_UDP => {
                    let r = unsafe {
                        bpf_skb_load_bytes(
                            skb_ptr,
                            offset,
                            &mut self.udph as *mut _ as *mut _,
                            mem::size_of::<UdpHdr>() as u32,
                        )
                    };
                    if r != 0 {
                        return Err(ERR_MALFORMED);
                    }
                }
                _ => return Err(PASS_UNSUPPORTED),
            }
            return Ok(());
        }

        if self.ethh.ether_type == ETH_P_IPV6.to_be() {
            let r = unsafe {
                bpf_skb_load_bytes(
                    skb_ptr,
                    offset,
                    &mut self.ipv6h as *mut _ as *mut _,
                    mem::size_of::<Ipv6Hdr>() as u32,
                )
            };
            if r != 0 || self.ipv6h.version() != 6 {
                return Err(ERR_MALFORMED);
            }

            offset += mem::size_of::<Ipv6Hdr>() as u32;
            self.ihl = (mem::size_of::<Ipv6Hdr>() / 4) as u8;
            let mut nexthdr = self.ipv6h.next_hdr;

            for _ in 0..IPV6_MAX_EXTENSIONS {
                if nexthdr == IPPROTO_NONE {
                    return Err(ERR_MALFORMED);
                }
                if nexthdr == IPPROTO_FRAGMENT {
                    let mut fragh: FragHdr = unsafe { mem::zeroed() };
                    let r = unsafe {
                        bpf_skb_load_bytes(
                            skb_ptr,
                            offset,
                            &mut fragh as *mut _ as *mut _,
                            mem::size_of::<FragHdr>() as u32,
                        )
                    };
                    if r != 0 {
                        return Err(ERR_MALFORMED);
                    }
                    nexthdr = fragh.nexthdr;
                    self.l4proto = nexthdr;
                    offset += mem::size_of::<FragHdr>() as u32;
                    // Offset bits or M=1 indicate a real fragmented packet. Atomic
                    // fragments (offset=0, M=0) remain safe to parse normally.
                    if (u16::from_be(fragh.frag_off) & 0xFFF9) != 0 {
                        return Err(PARSE_FRAGMENT as c_long);
                    }
                    continue;
                }

                if !is_extension_header(nexthdr) {
                    break;
                }

                let mut extension = [0u8; 2];
                let r = unsafe {
                    bpf_skb_load_bytes(
                        skb_ptr, offset, extension.as_mut_ptr().cast(), extension.len() as u32,
                    )
                };
                if r != 0 {
                    return Err(ERR_MALFORMED);
                }
                nexthdr = extension[0];
                offset += ipv6_optlen(extension[1]);
                self.l4proto = nexthdr;
            }

            if is_extension_header(nexthdr) {
                return Err(ERR_MALFORMED);
            }

            self.l4proto = nexthdr;
            match nexthdr {
                IPPROTO_TCP => {
                    let r = unsafe {
                        bpf_skb_load_bytes(
                            skb_ptr,
                            offset,
                            &mut self.tcph as *mut _ as *mut _,
                            mem::size_of::<TcpHdr>() as u32,
                        )
                    };
                    if r != 0 {
                        return Err(ERR_MALFORMED);
                    }
                }
                IPPROTO_UDP => {
                    let r = unsafe {
                        bpf_skb_load_bytes(
                            skb_ptr,
                            offset,
                            &mut self.udph as *mut _ as *mut _,
                            mem::size_of::<UdpHdr>() as u32,
                        )
                    };
                    if r != 0 {
                        return Err(ERR_MALFORMED);
                    }
                }
                _ => return Err(PASS_UNSUPPORTED),
            }
            return Ok(());
        }

        Err(PASS_UNSUPPORTED)
    }

    #[inline(always)]
    fn fill_packet(&self, out: &mut ParsedPacket) {
        out.ethh = self.ethh;
        let tuple = &mut out.tuple;
        tuple.proto = self.l4proto;
        tuple._pad = [0; 2];
        if self.ethh.ether_type == ETH_P_IP.to_be() {
            tuple.ip_version = 4;
            tuple.src_ip = *In6Addr::from_ipv4_bytes(self.iph.src_addr).as_bytes();
            tuple.dst_ip = *In6Addr::from_ipv4_bytes(self.iph.dst_addr).as_bytes();
            out.dscp = self.iph.dscp();
        } else {
            tuple.ip_version = 6;
            tuple.src_ip = self.ipv6h.src_addr().octets();
            tuple.dst_ip = self.ipv6h.dst_addr().octets();
            out.dscp = self.ipv6h.dscp();
        }

        if self.l4proto == IPPROTO_TCP {
            tuple.src_port = u16::from_be_bytes(self.tcph.source);
            tuple.dst_port = u16::from_be_bytes(self.tcph.dest);
            out.tcp_flags = tcp_flags(&self.tcph);
        } else {
            tuple.src_port = u16::from_be_bytes(self.udph.src);
            tuple.dst_port = u16::from_be_bytes(self.udph.dst);
            out.tcp_flags = 0;
        }
    }
}

impl ParsedPacket {
    #[inline(always)]
    fn parse_fast(
        &mut self,
        ctx: &TcContext,
        link_h_len: u32,
    ) -> Result<(), c_long> {
        let data = ctx.data() as *const u8;
        let data_end = ctx.data_end() as *const u8;
        let mut offset = 0u32;

        if link_h_len == ETH_HLEN {
            let eth_ptr = data as *const EthHdr;
            if unsafe { data.add(mem::size_of::<EthHdr>()) } > data_end {
                return Err(ERR_FALLBACK);
            }
            let eth = unsafe { &*eth_ptr };
            self.ethh.ether_type = eth.ether_type;
            self.ethh.dst_addr.copy_from_slice(&eth.dst_addr);
            self.ethh.src_addr.copy_from_slice(&eth.src_addr);
            offset += mem::size_of::<EthHdr>() as u32;
        } else {
            self.ethh.dst_addr = [0; 6];
            self.ethh.src_addr = [0; 6];
            self.ethh.ether_type = ctx.skb.protocol() as u16;
        }
        // Successful branches initialize the entire key, including padding.
        self.tuple._pad = [0; 2];

        if self.ethh.ether_type == ETH_P_IP.to_be() {
            let iph_ptr = unsafe { data.add(offset as usize) as *const Ipv4Hdr };
            if unsafe { data.add(offset as usize + mem::size_of::<Ipv4Hdr>()) }
                > data_end
            {
                return Err(ERR_FALLBACK);
            }
            let iph = unsafe { &*iph_ptr };
            if iph.version() != 4 || iph.ihl() < 20 {
                return Err(ERR_MALFORMED);
            }

            self.tuple.src_ip = *In6Addr::from_ipv4_bytes(iph.src_addr).as_bytes();
            self.tuple.dst_ip = *In6Addr::from_ipv4_bytes(iph.dst_addr).as_bytes();
            self.dscp = iph.dscp();
            self.tuple.ip_version = 4;

            if ipv4_is_fragment(iph) {
                return Err(PARSE_FRAGMENT as c_long);
            }

            let l4_offset = (offset as usize) + iph.ihl() as usize;

            match iph.proto {
                IPPROTO_TCP => {
                    let tcph_ptr = unsafe { data.add(l4_offset) as *const TcpHdr };
                    if unsafe { data.add(l4_offset + mem::size_of::<TcpHdr>()) }
                        > data_end
                    {
                        return Err(ERR_FALLBACK);
                    }
                    let tcph = unsafe { &*tcph_ptr };
                    self.tcp_flags = tcp_flags(tcph);
                    self.tuple.src_port = u16::from_be_bytes(tcph.source);
                    self.tuple.dst_port = u16::from_be_bytes(tcph.dest);
                    self.tuple.proto = IPPROTO_TCP;
                    return Ok(());
                }
                IPPROTO_UDP => {
                    let udph_ptr = unsafe { data.add(l4_offset) as *const UdpHdr };
                    if unsafe { data.add(l4_offset + mem::size_of::<UdpHdr>()) }
                        > data_end
                    {
                        return Err(ERR_FALLBACK);
                    }
                    let udph = unsafe { &*udph_ptr };
                    self.tuple.src_port = u16::from_be_bytes(udph.src);
                    self.tuple.dst_port = u16::from_be_bytes(udph.dst);
                    self.tuple.proto = IPPROTO_UDP;
                    self.tcp_flags = 0;
                    return Ok(());
                }
                _ => return Err(PASS_UNSUPPORTED),
            }
        }

        if self.ethh.ether_type == ETH_P_IPV6.to_be() {
            let ipv6h_ptr = unsafe { data.add(offset as usize) as *const Ipv6Hdr };
            if unsafe { data.add(offset as usize + mem::size_of::<Ipv6Hdr>()) }
                > data_end
            {
                return Err(ERR_FALLBACK);
            }
            let ipv6h = unsafe { &*ipv6h_ptr };
            if ipv6h.version() != 6 {
                return Err(ERR_MALFORMED);
            }

            self.tuple.src_ip = ipv6h.src_addr().octets();
            self.tuple.dst_ip = ipv6h.dst_addr().octets();
            self.dscp = ipv6h.dscp();
            self.tuple.ip_version = 6;
            offset += mem::size_of::<Ipv6Hdr>() as u32;

            let mut nexthdr = ipv6h.next_hdr;

            for _ in 0..IPV6_MAX_EXTENSIONS {
                if nexthdr == IPPROTO_NONE {
                    return Err(ERR_MALFORMED);
                }
                if nexthdr == IPPROTO_FRAGMENT {
                    let fragh_ptr =
                        unsafe { data.add(offset as usize) as *const FragHdr };
                    if unsafe {
                        data.add(offset as usize + mem::size_of::<FragHdr>())
                    } > data_end
                    {
                        return Err(ERR_FALLBACK);
                    }
                    // The full header is in bounds, but L2 need not align it to u32.
                    let fragh = unsafe { ptr::read_unaligned(fragh_ptr) };
                    nexthdr = fragh.nexthdr;
                    offset += mem::size_of::<FragHdr>() as u32;
                    if (u16::from_be(fragh.frag_off) & 0xFFF9) != 0 {
                        return Err(PARSE_FRAGMENT as c_long);
                    }
                    continue;
                }
                if !is_extension_header(nexthdr) {
                    break;
                }
                let ext_hdr = unsafe { data.add(offset as usize) };
                if unsafe { data.add(offset as usize + 2) } > data_end {
                    return Err(ERR_FALLBACK);
                }
                nexthdr = unsafe { *ext_hdr };
                let hdr_ext_len = unsafe { *ext_hdr.add(1) };
                offset += ipv6_optlen(hdr_ext_len);
            }

            if is_extension_header(nexthdr) {
                return Err(ERR_MALFORMED);
            }

            match nexthdr {
                IPPROTO_TCP => {
                    let tcph_ptr =
                        unsafe { data.add(offset as usize) as *const TcpHdr };
                    if unsafe {
                        data.add(offset as usize + mem::size_of::<TcpHdr>())
                    } > data_end
                    {
                        return Err(ERR_FALLBACK);
                    }
                    let tcph = unsafe { &*tcph_ptr };
                    self.tcp_flags = tcp_flags(tcph);
                    self.tuple.src_port = u16::from_be_bytes(tcph.source);
                    self.tuple.dst_port = u16::from_be_bytes(tcph.dest);
                    self.tuple.proto = IPPROTO_TCP;
                    return Ok(());
                }
                IPPROTO_UDP => {
                    let udph_ptr =
                        unsafe { data.add(offset as usize) as *const UdpHdr };
                    if unsafe {
                        data.add(offset as usize + mem::size_of::<UdpHdr>())
                    } > data_end
                    {
                        return Err(ERR_FALLBACK);
                    }
                    let udph = unsafe { &*udph_ptr };
                    self.tuple.src_port = u16::from_be_bytes(udph.src);
                    self.tuple.dst_port = u16::from_be_bytes(udph.dst);
                    self.tuple.proto = IPPROTO_UDP;
                    self.tcp_flags = 0;
                    return Ok(());
                }
                _ => return Err(PASS_UNSUPPORTED),
            }
        }

        Err(PASS_UNSUPPORTED)
    }
}

/// Parse linear headers directly into the output; use scratch only for nonlinear data.
#[inline(always)]
pub fn parse_packet<'a>(
    ctx: &TcContext,
    link_h_len: u32,
) -> Result<&'a ParsedPacket, c_long> {
    let pkt_ptr = PARSED_PKT_MAP.get_ptr_mut(0).ok_or(ERR_MALFORMED)?;
    let out = unsafe { &mut *pkt_ptr };
    match out.parse_fast(ctx, link_h_len) {
        Ok(()) => return Ok(out),
        Err(ERR_FALLBACK) => {}
        Err(e) => return Err(e),
    }

    // skb_load_bytes handles nonlinear headers without making the skb writable.
    let scratch = PARSE_CTX_MAP.get_ptr_mut(0).ok_or(ERR_MALFORMED)?;
    let tctx = unsafe { &mut *scratch };
    tctx.parse_slow(ctx, link_h_len)?;
    tctx.fill_packet(out);
    Ok(out)
}
