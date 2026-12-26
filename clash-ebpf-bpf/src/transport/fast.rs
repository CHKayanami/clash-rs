//! Parse common linear headers and pass traffic that cannot be proxied.
//! Complex headers that may carry TCP or UDP go to the full parser.
use aya_ebpf::programs::TcContext;
use clash_ebpf_common::{RedirectTuple, UdpReplyKey};
use crate::maps::PARSED_PKT_MAP;
use super::{ETH_HLEN, ETH_P_IP, ETH_P_IPV6, IPPROTO_TCP, IPPROTO_UDP, TCP_FLAGS_OFFSET,
    is_extension_header, is_fin_or_rst};

#[derive(Default)]
pub struct Packet {
    pub tuple: RedirectTuple,
    /// Zero for UDP.
    pub flags: u8,
}

/// Bounds checks cover each direct packet access. Arrays have byte alignment;
/// no unaligned Rust header references or packet pointers escape this module.
#[inline(always)]
fn bytes<const N: usize>(ctx: &TcContext, offset: usize) -> Option<&[u8; N]> {
    let data = ctx.data();
    if data + offset + N > ctx.data_end() { return None; }
    Some(unsafe { &*((data + offset) as *const [u8; N]) })
}

pub enum ForwardParseError {
    Pass,
    Fallback,
}

#[inline(always)]
fn ipv4_has_fragment(ip: &[u8; 20]) -> bool {
    u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0
}

#[inline(always)]
pub(super) fn ipv4_mapped(ip: &[u8]) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, ip[0], ip[1], ip[2], ip[3]]
}

#[inline(always)]
pub fn parse_forward<const LINK: usize>(
    ctx: &TcContext, packet: &mut Packet,
) -> Result<(), ForwardParseError> {
    use ForwardParseError::{Fallback, Pass};

    let protocol = if LINK == ETH_HLEN as usize {
        let eth = bytes::<14>(ctx, 0).ok_or(Fallback)?;
        if eth[0] & 1 != 0 { return Err(Pass); }
        u16::from_be_bytes([eth[12], eth[13]])
    } else {
        u16::from_be(ctx.skb.protocol() as u16)
    };
    match protocol {
        ETH_P_IP => {
            let ip = bytes::<20>(ctx, LINK).ok_or(Fallback)?;
            let proto = ip[9];
            if ip[0] != 0x45 {
                if (0x46..=0x4f).contains(&ip[0])
                    && (ipv4_has_fragment(ip) || !matches!(proto, IPPROTO_TCP | IPPROTO_UDP))
                {
                    return Err(Pass);
                }
                return Err(Fallback);
            }
            if ipv4_has_fragment(ip) { return Err(Pass); }
            parse_ports::<false>(ctx, LINK + 20, proto, packet)?;
            packet.tuple.src_ip = ipv4_mapped(&ip[12..16]);
            packet.tuple.dst_ip = ipv4_mapped(&ip[16..20]);
            packet.tuple.ip_version = 4;
        }
        ETH_P_IPV6 => {
            let ip = bytes::<40>(ctx, LINK).ok_or(Fallback)?;
            if ip[0] >> 4 != 6 { return Err(Fallback); }
            parse_ports::<true>(ctx, LINK + 40, ip[6], packet)?;
            packet.tuple.src_ip.copy_from_slice(&ip[8..24]);
            packet.tuple.dst_ip.copy_from_slice(&ip[24..40]);
            packet.tuple.ip_version = 6;
        }
        _ => return Err(Pass),
    }
    Ok(())
}

#[inline(always)]
fn parse_ports<const IPV6: bool>(
    ctx: &TcContext, offset: usize, proto: u8, packet: &mut Packet,
) -> Result<(), ForwardParseError> {
    use ForwardParseError::{Fallback, Pass};

    let ports = match proto {
        IPPROTO_TCP => {
            let tcp = bytes::<20>(ctx, offset).ok_or(Fallback)?;
            packet.flags = tcp[TCP_FLAGS_OFFSET];
            [tcp[0], tcp[1], tcp[2], tcp[3]]
        }
        IPPROTO_UDP => {
            let udp = bytes::<8>(ctx, offset).ok_or(Fallback)?;
            [udp[0], udp[1], udp[2], udp[3]]
        }
        _ if IPV6 && is_extension_header(proto) => return Err(Fallback),
        _ => return Err(Pass),
    };
    packet.tuple.proto = proto;
    packet.tuple.src_port = u16::from_be_bytes([ports[0], ports[1]]);
    packet.tuple.dst_port = u16::from_be_bytes([ports[2], ports[3]]);
    Ok(())
}

pub enum ReplyKey {
    Pass,
    Tcp(RedirectTuple, u8),
    Udp(UdpReplyKey),
}

/// Parse straight into the lookup key: TCP fields are reversed and UDP only
/// needs the client endpoint.
#[inline(always)]
pub fn parse_reply<const LINK: usize, const CLOSE_ONLY: bool>(
    ctx: &TcContext,
) -> Option<ReplyKey> {
    let protocol = if LINK == 0 {
        u16::from_be(ctx.skb.protocol() as u16)
    } else {
        let eth = bytes::<14>(ctx, 0)?;
        u16::from_be_bytes([eth[12], eth[13]])
    };
    match protocol {
        ETH_P_IP => {
            let ip = bytes::<20>(ctx, LINK)?;
            if ipv4_has_fragment(ip) || !matches!(ip[9], IPPROTO_TCP | IPPROTO_UDP) {
                return Some(ReplyKey::Pass);
            }
            if CLOSE_ONLY && ip[9] != IPPROTO_TCP { return Some(ReplyKey::Pass); }
            if ip[0] != 0x45 { return None; }
            parse_reply_transport::<4, 4, CLOSE_ONLY>(ctx, LINK + 20, ip[9],
                ip[16..20].as_array().unwrap(), ip[12..16].as_array().unwrap())
        }
        ETH_P_IPV6 => {
            let ip = bytes::<40>(ctx, LINK)?;
            if ip[0] >> 4 != 6 { return None; }
            parse_reply_transport::<6, 16, CLOSE_ONLY>(ctx, LINK + 40, ip[6],
                ip[24..40].as_array().unwrap(), ip[8..24].as_array().unwrap())
        }
        _ => Some(ReplyKey::Pass),
    }
}

#[inline(always)]
fn parse_reply_transport<const VERSION: u8, const N: usize, const CLOSE_ONLY: bool>(
    ctx: &TcContext, offset: usize, proto: u8, client: &[u8; N], peer: &[u8; N],
) -> Option<ReplyKey> {
    match proto {
        IPPROTO_TCP => {
            let tcp = bytes::<20>(ctx, offset)?;
            let flags = tcp[TCP_FLAGS_OFFSET];
            if CLOSE_ONLY && !is_fin_or_rst(flags) { return Some(ReplyKey::Pass); }
            Some(ReplyKey::Tcp(RedirectTuple {
                src_ip: reply_address::<N>(client), dst_ip: reply_address::<N>(peer),
                src_port: u16::from_be_bytes([tcp[2], tcp[3]]),
                dst_port: u16::from_be_bytes([tcp[0], tcp[1]]),
                proto, ip_version: VERSION, _pad: [0; 2],
            }, flags))
        }
        IPPROTO_UDP if !CLOSE_ONLY => {
            let udp = bytes::<8>(ctx, offset)?;
            Some(ReplyKey::Udp(UdpReplyKey {
                client_ip: reply_address::<N>(client),
                client_port: u16::from_be_bytes([udp[2], udp[3]]),
                ip_version: VERSION, _pad: [0; 5],
            }))
        }
        _ if VERSION == 6 && is_extension_header(proto) => None,
        _ => Some(ReplyKey::Pass),
    }
}

#[inline(always)]
fn reply_address<const N: usize>(ip: &[u8; N]) -> [u8; 16] {
    if N == 4 {
        ipv4_mapped(ip)
    } else {
        *ip.as_slice().as_array().unwrap()
    }
}

#[inline(always)]
pub fn read_macs(ctx: &TcContext, link: usize) -> Option<([u8; 6], [u8; 6])> {
    if link == ETH_HLEN as usize {
        let eth = bytes::<14>(ctx, 0)?;
        Some((*eth[6..12].as_array().unwrap(), *eth[..6].as_array().unwrap()))
    } else {
        Some(([0; 6], [0; 6]))
    }
}

/// Materialize the cold-path input from already validated linear headers.
/// The per-CPU allocation is used only within this invocation, before redirect.
#[inline(never)]
pub fn prepare_miss(ctx: &TcContext, link: usize, packet: &Packet) -> bool {
    let Some((smac, dmac)) = read_macs(ctx, link) else { return false; };
    let Some(ip) = bytes::<2>(ctx, link) else { return false; };
    let Some(ptr) = PARSED_PKT_MAP.get_ptr_mut(0) else { return false; };
    let out = unsafe { &mut *ptr };
    // The key is fully initialized, including its explicit map-key padding.
    out.tuple = packet.tuple;
    out.ethh.src_addr = smac;
    out.ethh.dst_addr = dmac;
    out.ethh.ether_type = if packet.tuple.ip_version == 4 { ETH_P_IP } else { ETH_P_IPV6 }.to_be();
    out.dscp = if packet.tuple.ip_version == 4 { ip[1] >> 2 }
        else { ((ip[0] & 0x0f) << 2) | (ip[1] >> 6) };
    out.tcp_flags = packet.flags;
    true
}
