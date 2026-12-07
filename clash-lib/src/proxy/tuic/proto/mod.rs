pub mod addr;
pub mod cmd;
pub mod fragment;
pub mod header;

pub use addr::{Address, AddressRef};
pub use cmd::Command;
pub use header::{CmdType, Header};
use thiserror::Error;

use bytes::{BufMut, Bytes, BytesMut};
use uuid::Uuid;

pub const MAX_PACKET_FRAME_SIZE: usize = u16::MAX as usize + 10 + 259;
pub const MAX_CONNECT_PREFIX_SIZE: usize = 2 + 1 + 1 + u8::MAX as usize + 2;

#[derive(Error, Debug)]
pub enum ProtoError {
    #[error("incomplete TUIC frame data: {0}")]
    Incomplete(&'static str),
    #[error("invalid TUIC protocol version: {0}, expected 5")]
    InvalidVersion(u8),
    #[error("invalid TUIC command")]
    InvalidCommand,
    #[error("invalid TUIC address type")]
    InvalidAddressType,
    #[error("invalid domain in TUIC address")]
    InvalidDomain,
    #[error("empty TUIC address")]
    EmptyAddress,
    #[error("packet payload exceeds maximum size")]
    PayloadTooLarge,
    #[error("TUIC frame exceeds available datagram size")]
    DatagramTooSmall,
    #[error("TUIC packet requires more than 255 fragments")]
    TooManyFragments,
    #[error("TUIC packet payload size does not match frame")]
    InvalidPayloadSize,
}

/// Encode authentication frame: Header(Auth) + Command::Auth
pub fn encode_auth(uuid: Uuid, token: [u8; 32]) -> Bytes {
    let mut buf = BytesMut::with_capacity(2 + 16 + 32);
    Header::new(CmdType::Auth).encode(&mut buf);
    Command::Auth { uuid, token }.encode(&mut buf);
    buf.freeze()
}

/// Encode heartbeat frame: Header(Heartbeat) + Command::Heartbeat
pub fn encode_heartbeat() -> Bytes {
    let mut buf = BytesMut::with_capacity(2);
    Header::new(CmdType::Heartbeat).encode(&mut buf);
    Command::Heartbeat.encode(&mut buf);
    buf.freeze()
}

/// Encode dissociate frame: Header(Dissociate) + Command::Dissociate
pub fn encode_dissociate(assoc_id: u16) -> Bytes {
    let mut buf = BytesMut::with_capacity(2 + 2);
    Header::new(CmdType::Dissociate).encode(&mut buf);
    Command::Dissociate { assoc_id }.encode(&mut buf);
    buf.freeze()
}

/// Encode connect frame prefix for bidirectional stream: Header(Connect) + Command::Connect + Address
pub fn encode_connect_prefix_to<'a>(
    addr: impl Into<AddressRef<'a>>,
    out: &mut [u8; MAX_CONNECT_PREFIX_SIZE],
) -> usize {
    let mut cursor: &mut [u8] = &mut out[..];
    let start_rem = cursor.remaining_mut();
    Header::new(CmdType::Connect).encode(&mut cursor);
    Command::Connect.encode(&mut cursor);
    addr.into().encode(&mut cursor);
    start_rem - cursor.remaining_mut()
}

/// Encode a single UDP packet: Header(Packet) + Command::Packet + Address + Payload
pub fn encode_single_packet<'a>(
    assoc_id: u16,
    pkt_id: u16,
    addr: impl Into<AddressRef<'a>>,
    payload: &[u8],
) -> Result<Bytes, ProtoError> {
    encode_packet_fragment(assoc_id, pkt_id, 1, 0, addr.into(), payload)
}

fn encode_packet_fragment(
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: AddressRef<'_>,
    payload: &[u8],
) -> Result<Bytes, ProtoError> {
    if payload.len() > u16::MAX as usize {
        return Err(ProtoError::PayloadTooLarge);
    }
    let mut buf = BytesMut::with_capacity(10 + addr.encoded_len() + payload.len());
    Header::new(CmdType::Packet).encode(&mut buf);
    Command::Packet {
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        size: payload.len() as u16,
    }
    .encode(&mut buf);
    addr.encode(&mut buf);
    buf.put_slice(payload);
    Ok(buf.freeze())
}

/// Encode UDP fragments lazily so the sender holds only one frame at a time.
pub fn packet_fragments<'a>(
    assoc_id: u16,
    pkt_id: u16,
    addr: impl Into<AddressRef<'a>>,
    payload: &'a [u8],
    max_datagram_size: usize,
) -> Result<impl Iterator<Item = Result<Bytes, ProtoError>> + 'a, ProtoError> {
    if payload.len() > u16::MAX as usize {
        return Err(ProtoError::PayloadTooLarge);
    }
    let addr = addr.into();
    let first_capacity = max_datagram_size
        .checked_sub(10 + addr.encoded_len())
        .filter(|size| *size > 0)
        .ok_or(ProtoError::DatagramTooSmall)?;
    let later_capacity = max_datagram_size
        .checked_sub(11)
        .filter(|size| *size > 0)
        .ok_or(ProtoError::DatagramTooSmall)?;
    let remaining = payload.len().saturating_sub(first_capacity);
    let count = 1 + remaining.div_ceil(later_capacity);
    let total = u8::try_from(count).map_err(|_| ProtoError::TooManyFragments)?;
    let mut offset = 0;
    let mut frag_id = 0usize;
    Ok(std::iter::from_fn(move || {
        if frag_id == count {
            return None;
        }
        let capacity = if frag_id == 0 {
            first_capacity
        } else {
            later_capacity
        };
        let end = (offset + capacity).min(payload.len());
        let fragment_addr = if frag_id == 0 {
            addr
        } else {
            AddressRef::None
        };
        let frame = encode_packet_fragment(
            assoc_id,
            pkt_id,
            total,
            frag_id as u8,
            fragment_addr,
            &payload[offset..end],
        );
        offset = end;
        frag_id += 1;
        Some(frame)
    }))
}

/// Parse incoming packet frame: Header + Command::Packet + Address + Payload
#[allow(dead_code)]
pub struct ParsedPacket {
    pub assoc_id: u16,
    pub pkt_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub size: u16,
    pub addr: Address,
    pub payload: Bytes,
}

/// Heartbeats use QUIC datagrams regardless of the UDP relay mode.
/// `None` means a valid heartbeat; packet frames retain their full validation.
pub fn decode_relay_datagram(
    mut buf: Bytes,
) -> Result<Option<ParsedPacket>, ProtoError> {
    let header = Header::decode(&mut buf)?;
    match header.command {
        CmdType::Heartbeat => {
            if !buf.is_empty() {
                return Err(ProtoError::InvalidPayloadSize);
            }
            Ok(None)
        }
        CmdType::Packet => decode_packet_body(buf).map(Some),
        _ => Err(ProtoError::InvalidCommand),
    }
}

pub fn decode_packet_frame(mut buf: Bytes) -> Result<ParsedPacket, ProtoError> {
    let header = Header::decode(&mut buf)?;
    if header.command != CmdType::Packet {
        return Err(ProtoError::InvalidCommand);
    }
    decode_packet_body(buf)
}

fn decode_packet_body(mut buf: Bytes) -> Result<ParsedPacket, ProtoError> {
    let cmd = Command::decode(CmdType::Packet, &mut buf)?;
    let Command::Packet {
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        size,
    } = cmd
    else {
        return Err(ProtoError::InvalidCommand);
    };

    let addr = Address::decode(&mut buf)?;
    if buf.len() != size as usize {
        return Err(ProtoError::InvalidPayloadSize);
    }
    Ok(ParsedPacket {
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        size,
        addr,
        payload: buf,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SocksAddr;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn test_relay_datagram_accepts_heartbeat_and_packet() {
        // Independent TUIC v5 heartbeat wire fixture.
        assert!(decode_relay_datagram(Bytes::from_static(&[5, 4])).unwrap().is_none());
        let addr = Address::IPv4(Ipv4Addr::LOCALHOST, 53);
        let packet = encode_single_packet(1, 2, &addr, b"reply").unwrap();
        let parsed = decode_relay_datagram(packet).unwrap().unwrap();
        assert_eq!(parsed.assoc_id, 1);
        assert_eq!(parsed.addr, addr);
        assert_eq!(parsed.payload.as_ref(), b"reply");
    }

    #[test]
    fn test_relay_datagram_rejects_invalid_control_frames() {
        for wire in [&[5][..], &[4, 4], &[5, 255], &[5, 1], &[5, 4, 0]] {
            assert!(decode_relay_datagram(Bytes::copy_from_slice(wire)).is_err());
        }
        let addr = Address::IPv4(Ipv4Addr::LOCALHOST, 53);
        let mut packet = encode_single_packet(1, 2, &addr, b"reply").unwrap().to_vec();
        packet.pop();
        assert!(matches!(decode_relay_datagram(Bytes::from(packet)),
            Err(ProtoError::InvalidPayloadSize)));
    }

    #[test]
    fn test_header_codec() {
        let h = Header::new(CmdType::Connect);
        let mut buf = BytesMut::new();
        h.encode(&mut buf);
        assert_eq!(buf.len(), 2);
        assert_eq!(buf[0], 5);
        assert_eq!(buf[1], 1);

        let decoded = Header::decode(&mut buf).unwrap();
        assert_eq!(decoded.version, 5);
        assert_eq!(decoded.command, CmdType::Connect);
    }

    #[test]
    fn test_address_codec_ipv4() {
        let addr = Address::IPv4(Ipv4Addr::new(192, 168, 1, 1), 8080);
        let mut buf = BytesMut::new();
        addr.encode(&mut buf);
        assert_eq!(buf.len(), 1 + 4 + 2);

        let decoded = Address::decode(&mut buf).unwrap();
        assert_eq!(decoded, addr);

        let socks: SocksAddr = decoded.try_into().unwrap();
        assert_eq!(
            socks,
            SocksAddr::Ip(SocketAddr::new(
                Ipv4Addr::new(192, 168, 1, 1).into(),
                8080
            ))
        );
    }

    #[test]
    fn test_address_codec_ipv6() {
        let addr = Address::IPv6(Ipv6Addr::LOCALHOST, 9000);
        let mut buf = BytesMut::new();
        addr.encode(&mut buf);
        assert_eq!(buf.len(), 1 + 16 + 2);

        let decoded = Address::decode(&mut buf).unwrap();
        assert_eq!(decoded, addr);

        let socks: SocksAddr = decoded.try_into().unwrap();
        assert_eq!(
            socks,
            SocksAddr::Ip(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 9000))
        );
    }

    #[test]
    fn test_address_codec_domain() {
        let addr = Address::Domain("example.com".into(), 443);
        let mut buf = BytesMut::new();
        addr.encode(&mut buf);

        let decoded = Address::decode(&mut buf).unwrap();
        assert_eq!(decoded, addr);

        let socks: SocksAddr = decoded.try_into().unwrap();
        assert_eq!(socks, SocksAddr::Domain("example.com".into(), 443));
    }

    #[test]
    fn test_auth_frame() {
        let uuid = Uuid::new_v4();
        let token = [0x42u8; 32];
        let bytes = encode_auth(uuid, token);
        assert_eq!(bytes.len(), 2 + 16 + 32);

        let mut slice = bytes;
        let header = Header::decode(&mut slice).unwrap();
        assert_eq!(header.version, 5);
        assert_eq!(header.command, CmdType::Auth);

        let cmd = Command::decode(header.command, &mut slice).unwrap();
        match cmd {
            Command::Auth { uuid: u, token: t } => {
                assert_eq!(u, uuid);
                assert_eq!(t, token);
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn test_packet_frame() {
        let payload = b"hello tuic v5";
        let addr = Address::Domain("target.internal".into(), 53);
        let wire = encode_single_packet(0x1234, 1, &addr, payload).unwrap();

        let parsed = decode_packet_frame(wire).unwrap();
        assert_eq!(parsed.assoc_id, 0x1234);
        assert_eq!(parsed.pkt_id, 1);
        assert_eq!(parsed.frag_total, 1);
        assert_eq!(parsed.frag_id, 0);
        assert_eq!(parsed.size, payload.len() as u16);
        assert_eq!(parsed.addr, addr);
        assert_eq!(&parsed.payload[..], payload);
    }

    #[test]
    fn test_packet_payload_size_is_checked() {
        let addr = Address::IPv4(Ipv4Addr::LOCALHOST, 53);
        let mut wire = encode_single_packet(1, 2, &addr, b"abc").unwrap().to_vec();
        wire.pop();
        assert!(matches!(
            decode_packet_frame(Bytes::from(wire)),
            Err(ProtoError::InvalidPayloadSize)
        ));
    }

    #[test]
    fn test_largest_stream_packet_fits_read_limit() {
        let addr = Address::Domain("a".repeat(255).into(), 53);
        let payload = vec![0u8; u16::MAX as usize];
        let wire = encode_single_packet(1, 2, &addr, &payload).unwrap();
        assert_eq!(wire.len(), MAX_PACKET_FRAME_SIZE);
        assert_eq!(
            decode_packet_frame(wire).unwrap().payload.len(),
            payload.len()
        );
    }

    #[test]
    fn test_encode_connect_prefix_to_variants_and_truncation() {
        let mut buf = [0u8; MAX_CONNECT_PREFIX_SIZE];

        let ipv4: SocksAddr = "192.0.2.10:443".parse().unwrap();
        let len_v4 = encode_connect_prefix_to(&ipv4, &mut buf);
        assert_eq!(len_v4, 2 + 7);
        let mut wire_v4 = Bytes::copy_from_slice(&buf[..len_v4]);
        assert_eq!(Header::decode(&mut wire_v4).unwrap().command, CmdType::Connect);
        assert_eq!(
            Address::decode(&mut wire_v4).unwrap(),
            Address::IPv4(Ipv4Addr::new(192, 0, 2, 10), 443)
        );
        assert!(wire_v4.is_empty());

        let ipv6: SocksAddr = "[2001:db8::1]:8443".parse().unwrap();
        let len_v6 = encode_connect_prefix_to(&ipv6, &mut buf);
        assert_eq!(len_v6, 2 + 19);
        let mut wire_v6 = Bytes::copy_from_slice(&buf[..len_v6]);
        assert_eq!(Header::decode(&mut wire_v6).unwrap().command, CmdType::Connect);
        assert_eq!(
            Address::decode(&mut wire_v6).unwrap(),
            Address::IPv6("2001:db8::1".parse().unwrap(), 8443)
        );
        assert!(wire_v6.is_empty());

        let exact_255 = "b".repeat(255);
        let domain_255 = SocksAddr::Domain(exact_255.as_str().into(), 80);
        let len_255 = encode_connect_prefix_to(&domain_255, &mut buf);
        assert_eq!(len_255, MAX_CONNECT_PREFIX_SIZE);
        let mut wire_255 = Bytes::copy_from_slice(&buf[..len_255]);
        assert_eq!(Header::decode(&mut wire_255).unwrap().command, CmdType::Connect);
        assert_eq!(
            Address::decode(&mut wire_255).unwrap(),
            Address::Domain(exact_255.into(), 80)
        );
        assert!(wire_255.is_empty());

        let over_300 = "c".repeat(300);
        let domain_over = SocksAddr::Domain(over_300.into(), 8080);
        let len_over = encode_connect_prefix_to(&domain_over, &mut buf);
        assert_eq!(len_over, MAX_CONNECT_PREFIX_SIZE);
        let mut wire_over = Bytes::copy_from_slice(&buf[..len_over]);
        assert_eq!(Header::decode(&mut wire_over).unwrap().command, CmdType::Connect);
        assert_eq!(
            Address::decode(&mut wire_over).unwrap(),
            Address::Domain("c".repeat(255).into(), 8080)
        );
        assert!(wire_over.is_empty());
    }

    #[test]
    fn test_address_decode_chunked_invalid_and_arc_reuse() {
        use bytes::Buf;
        use std::sync::Arc;

        // Contiguous decode + Arc<str> zero-copy transfer into SocksAddr.
        let addr = Address::Domain("arc.example.com".into(), 443);
        let mut encoded = BytesMut::new();
        addr.encode(&mut encoded);
        let mut wire = encoded.freeze();
        let decoded = Address::decode(&mut wire).unwrap();
        let Address::Domain(ref decoded_arc, port) = decoded else {
            panic!("expected domain");
        };
        let ptr_before = Arc::as_ptr(decoded_arc);
        let socks: SocksAddr = decoded.try_into().unwrap();
        let SocksAddr::Domain(socks_arc, socks_port) = socks else {
            panic!("expected socks domain");
        };
        assert_eq!(socks_port, port);
        assert_eq!(Arc::as_ptr(&socks_arc), ptr_before);

        // Non-contiguous Buf::chain across the domain bytes.
        let mut full = BytesMut::new();
        Address::Domain("split-domain.example".into(), 5353).encode(&mut full);
        let full = full.freeze();
        let split_at = 6;
        let mut chained =
            full.slice(..split_at).chain(full.slice(split_at..));
        assert_eq!(
            Address::decode(&mut chained).unwrap(),
            Address::Domain("split-domain.example".into(), 5353)
        );
        assert_eq!(chained.remaining(), 0);

        // Invalid UTF-8 domain rejected.
        let mut invalid_utf8 = BytesMut::from(&[0u8, 2, 0xff, 0xfe, 0, 53][..]);
        assert!(matches!(
            Address::decode(&mut invalid_utf8),
            Err(ProtoError::InvalidDomain)
        ));

        // Truncated domain payload rejected.
        let mut truncated = BytesMut::from(&[0u8, 5, b'a', b'b', b'c', 0, 53][..]);
        assert!(matches!(
            Address::decode(&mut truncated),
            Err(ProtoError::Incomplete(_))
        ));
    }

    #[test]
    fn test_socks_addr_ref_packet_and_fragments_wire_format() {
        let domain_addr = SocksAddr::Domain("udp.example.internal".into(), 53);
        let single =
            encode_single_packet(0x0102, 0x0304, &domain_addr, b"ping").unwrap();
        let parsed = decode_packet_frame(single).unwrap();
        assert_eq!(parsed.assoc_id, 0x0102);
        assert_eq!(parsed.pkt_id, 0x0304);
        assert_eq!(
            parsed.addr,
            Address::Domain("udp.example.internal".into(), 53)
        );
        assert_eq!(parsed.payload.as_ref(), b"ping");

        let payload = vec![0xabu8; 160];
        let frames: Vec<_> =
            packet_fragments(7, 9, &domain_addr, &payload, 64)
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
        assert!(frames.len() > 2);
        for (idx, frame) in frames.iter().enumerate() {
            assert!(frame.len() <= 64);
            let parsed = decode_packet_frame(frame.clone()).unwrap();
            assert_eq!(parsed.frag_total as usize, frames.len());
            assert_eq!(parsed.frag_id as usize, idx);
            if idx == 0 {
                assert_eq!(
                    parsed.addr,
                    Address::Domain("udp.example.internal".into(), 53)
                );
            } else {
                assert_eq!(parsed.addr, Address::None);
            }
        }
    }
}
