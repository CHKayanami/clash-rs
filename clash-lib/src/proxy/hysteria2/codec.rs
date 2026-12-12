use crate::session::SocksAddr;
use anyhow::anyhow;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use quinn_proto::{VarInt, coding::Codec};
use rand::{
    distr::{Alphanumeric, Distribution},
    random_range, rng,
};
use std::{
    collections::{HashMap, hash_map::Entry},
    io::{self, ErrorKind},
    str::FromStr,
    time::{Duration, Instant},
};
#[cfg(test)]
use std::cell::Cell;
const TCP_REQ_ID: VarInt = VarInt::from_u32(0x401);
const TCP_REQ_PADDING_MIN: u32 = 64;
const TCP_REQ_PADDING_MAX: u32 = 512;

/// Ceiling on the server's status message. Lengths arrive as a QUIC varint, so
/// without a bound a server can name any size up to 2^62 and have us allocate
/// it sight unseen.
const MAX_RESP_MSG_LEN: usize = 8 * 1024;

/// Ceiling on the server's random padding, per the same reasoning. Hysteria
/// itself pads with a few hundred bytes.
const MAX_RESP_PADDING_LEN: u64 = 64 * 1024;

/// Longest address string we will accept in a UDP packet header. A `SocksAddr`
/// domain is at most 255 bytes plus `:65535`.
const MAX_ADDR_LEN: usize = 256 + 6;

/// ### format
///
/// ```text
/// [uint8] Status (0x00 = OK, 0x01 = Error)
/// [varint] Message length
/// [bytes] Message string
/// [varint] Padding length
/// [bytes] Random padding
/// ```
#[derive(Debug)]
pub struct Hy2TcpResp {
    pub status: u8,
    pub msg: String,
}

pub async fn read_hy2_resp<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Hy2TcpResp> {
    use tokio::io::AsyncReadExt;
    let status = reader.read_u8().await?;

    let msg_len = read_varint(reader).await?;
    if msg_len > MAX_RESP_MSG_LEN as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "hysteria2 response message too long: {} > {}",
                msg_len, MAX_RESP_MSG_LEN
            ),
        ));
    }
    let mut msg_buf = vec![0u8; msg_len as usize];
    if msg_len > 0 {
        reader.read_exact(&mut msg_buf).await?;
    }
    let msg = String::from_utf8(msg_buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    let padding_len = read_varint(reader).await?;
    if padding_len > MAX_RESP_PADDING_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "hysteria2 response padding too long: {} > {}",
                padding_len, MAX_RESP_PADDING_LEN
            ),
        ));
    }
    if padding_len > 0 {
        // discard in bounded chunks rather than allocating the whole run
        let mut remaining = padding_len;
        let mut pad_buf = [0u8; 1024];
        while remaining > 0 {
            let take = remaining.min(pad_buf.len() as u64) as usize;
            reader.read_exact(&mut pad_buf[..take]).await?;
            remaining -= take as u64;
        }
    }

    Ok(Hy2TcpResp { status, msg })
}

async fn read_varint<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<u64> {
    use tokio::io::AsyncReadExt;
    let b0 = reader.read_u8().await?;
    let tag = b0 >> 6;
    let first_byte_val = (b0 & 0x3f) as u64;
    match tag {
        0b00 => Ok(first_byte_val),
        0b01 => {
            let b1 = reader.read_u8().await? as u64;
            Ok((first_byte_val << 8) | b1)
        }
        0b10 => {
            let mut buf = [0u8; 3];
            reader.read_exact(&mut buf).await?;
            let val =
                ((buf[0] as u64) << 16) | ((buf[1] as u64) << 8) | (buf[2] as u64);
            Ok((first_byte_val << 24) | val)
        }
        0b11 => {
            let mut buf = [0u8; 7];
            reader.read_exact(&mut buf).await?;
            let mut val = 0u64;
            for b in buf {
                val = (val << 8) | (b as u64);
            }
            Ok((first_byte_val << 56) | val)
        }
        _ => unreachable!(),
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EncodedAddr {
    buf: [u8; MAX_ADDR_LEN],
    len: u16,
}

impl EncodedAddr {
    pub fn from_socksaddr(addr: &SocksAddr) -> io::Result<Self> {
        let mut encoded = Self { buf: [0; MAX_ADDR_LEN], len: 0 };
        encoded.write(addr)?;
        Ok(encoded)
    }

    // Validate before touching the buffer so a failed update keeps the cache valid.
    fn write(&mut self, addr: &SocksAddr) -> io::Result<()> {
        let buf = &mut self.buf;
        let len = match addr {
            SocksAddr::Domain(domain, port) => {
                let domain_bytes = domain.as_bytes();
                let d_len = domain_bytes.len();
                if d_len > 255 {
                    return Err(io::Error::new(ErrorKind::InvalidInput, "hysteria2 domain too long"));
                }
                buf[..d_len].copy_from_slice(domain_bytes);
                buf[d_len] = b':';
                let mut itoa_buf = itoa::Buffer::new();
                let port_str = itoa_buf.format(*port);
                let p_len = port_str.len();
                buf[d_len + 1..d_len + 1 + p_len].copy_from_slice(port_str.as_bytes());
                d_len + 1 + p_len
            }
            SocksAddr::Ip(socket_addr) => {
                let mut cursor = std::io::Cursor::new(&mut buf[..]);
                std::io::Write::write_fmt(&mut cursor, format_args!("{}", socket_addr))
                    .expect("SocketAddr Display should never exceed MAX_ADDR_LEN");
                cursor.position() as usize
            }
        };
        self.len = len as u16;
        Ok(())
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len as usize
    }
}

#[inline]
pub fn padding(range: std::ops::RangeInclusive<u32>) -> Vec<u8> {
    let len = rand::random_range(range) as usize;
    let mut vec = Vec::with_capacity(len);
    vec.extend(
        rand::distr::Alphanumeric
            .sample_iter(rand::rng())
            .take(len),
    );
    vec
}

pub const MAX_TCP_REQ_FRAME_LEN: usize = var_size_u64(TCP_REQ_ID.into_inner())
    + var_size_u64(MAX_ADDR_LEN as u64)
    + MAX_ADDR_LEN
    + var_size_u64(TCP_REQ_PADDING_MAX as u64)
    + TCP_REQ_PADDING_MAX as usize;

fn write_tcp_req_fields<B: BufMut>(
    encoded_addr: &EncodedAddr,
    addr_var: VarInt,
    pad_len: usize,
    padding_var: VarInt,
    buf: &mut B,
) {
    TCP_REQ_ID.encode(buf);

    addr_var.encode(buf);
    buf.put_slice(encoded_addr.as_slice());

    padding_var.encode(buf);
    for b in Alphanumeric.sample_iter(rng()).take(pad_len) {
        buf.put_u8(b);
    }
}

pub fn encode_tcp_request(
    item: &SocksAddr,
    out: &mut [u8; MAX_TCP_REQ_FRAME_LEN],
) -> io::Result<usize> {
    let encoded_addr = EncodedAddr::from_socksaddr(item)?;
    let addr_var = VarInt::from_u32(encoded_addr.len() as u32);

    let pad_len = random_range(TCP_REQ_PADDING_MIN..=TCP_REQ_PADDING_MAX) as usize;
    let padding_var = VarInt::from_u32(pad_len as u32);

    let mut cursor: &mut [u8] = &mut out[..];
    let start_rem = cursor.remaining_mut();
    write_tcp_req_fields(
        &encoded_addr,
        addr_var,
        pad_len,
        padding_var,
        &mut cursor,
    );
    Ok(start_rem - cursor.remaining_mut())
}

/// Compute the number of bytes needed to encode this value
pub const fn var_size_u64(x: u64) -> usize {
    if x < (1 << 6) {
        1
    } else if x < (1 << 14) {
        2
    } else if x < (1 << 30) {
        4
    } else if x < (1 << 62) {
        8
    } else {
        unreachable!()
    }
}

/// Compute the number of bytes needed to encode this value
pub fn var_size(var: VarInt) -> usize {
    var_size_u64(var.into_inner())
}

/// ```text
/// [uint32] Session ID
/// [uint16] Packet ID
/// [uint8] Fragment ID
/// [uint8] Fragment count
/// [varint] Address length
/// [bytes] Address string (host:port)
/// [bytes] Payload
/// ```
#[derive(Clone)]
pub struct HysUdpPacket {
    pub session_id: u32,
    pub pkt_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: SocksAddr,
    pub data: Bytes,
}

impl std::fmt::Debug for HysUdpPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HysUdpPacket")
            .field("session_id", &format_args!("{:#010x}", self.session_id))
            .field("pkt_id", &self.pkt_id)
            .field("frag_id", &self.frag_id)
            .field("frag_count", &self.frag_count)
            .field("addr", &self.addr)
            .field("data_size", &self.data.len())
            .finish()
    }
}

pub struct RawHysUdpPacket {
    pub session_id: u32,
    pkt_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr_len: usize,
    rest: Bytes,
}

impl RawHysUdpPacket {
    pub fn parse(mut buf: Bytes) -> anyhow::Result<Self> {
        if buf.len() < 4 + 2 + 1 + 1 {
            return Err(anyhow!("packet too short"));
        }
        let session_id = buf.get_u32();
        let pkt_id = buf.get_u16();
        let frag_id = buf.get_u8();
        let frag_count = buf.get_u8();
        let addr_len = VarInt::decode(&mut buf)
            .map_err(|_| anyhow!("malformed address length"))?
            .into_inner();
        // `advance` panics past the end, and the length is server-controlled.
        if addr_len > MAX_ADDR_LEN as u64 || addr_len > buf.remaining() as u64 {
            return Err(anyhow!(
                "invalid address length {} (remaining {})",
                addr_len,
                buf.remaining()
            ));
        }
        Ok(Self {
            session_id,
            pkt_id,
            frag_id,
            frag_count,
            addr_len: addr_len as usize,
            rest: buf,
        })
    }

    #[cfg(test)]
    pub fn into_packet(mut self) -> anyhow::Result<HysUdpPacket> {
        let addr = to_socksaddr(&self.rest[..self.addr_len])?;
        self.rest.advance(self.addr_len);
        Ok(HysUdpPacket {
            session_id: self.session_id,
            pkt_id: self.pkt_id,
            frag_id: self.frag_id,
            frag_count: self.frag_count,
            addr,
            data: self.rest,
        })
    }

    pub fn into_packet_detached(self) -> anyhow::Result<HysUdpPacket> {
        let addr = to_socksaddr(&self.rest[..self.addr_len])?;
        let data = Bytes::copy_from_slice(&self.rest[self.addr_len..]);
        Ok(HysUdpPacket {
            session_id: self.session_id,
            pkt_id: self.pkt_id,
            frag_id: self.frag_id,
            frag_count: self.frag_count,
            addr,
            data,
        })
    }
}

impl HysUdpPacket {
    /// `decode` method, `encode` has been moved to Fragments
    #[cfg(test)]
    pub fn decode(buf: Bytes) -> anyhow::Result<Self> {
        RawHysUdpPacket::parse(buf)?.into_packet()
    }
}

#[cfg(test)]
std::thread_local! {
    static TO_SOCKSADDR_CALLS: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
pub(super) fn take_to_socksaddr_calls() -> usize {
    TO_SOCKSADDR_CALLS.with(|c| c.replace(0))
}

fn to_socksaddr(bytes: &[u8]) -> std::io::Result<SocksAddr> {
    #[cfg(test)]
    TO_SOCKSADDR_CALLS.with(|c| c.set(c.get() + 1));

    let addr_str = std::str::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid UTF-8 in address",
        )
    })?;

    // Literal addresses (including the bracketed `[::1]:443` form) parse here.
    if let Ok(sock_addr) = std::net::SocketAddr::from_str(addr_str) {
        return Ok(SocksAddr::Ip(sock_addr));
    }

    // Split the string at ':' to get host and port
    let (host, port_str) = addr_str.rsplit_once(':').ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Address must be in host:port format",
        )
    })?;

    // Parse the port
    let port = port_str.parse::<u16>().map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid port number")
    })?;

    // A host still holding a colon is an unbracketed IPv6 literal that failed
    // to parse above; calling it a domain would silently produce nonsense.
    if host.is_empty() || host.contains(':') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Malformed address host",
        ));
    }

    Ok(SocksAddr::Domain(host.into(), port))
}

#[derive(Debug)]
pub struct UdpDestination {
    addr: SocksAddr,
    encoded: EncodedAddr,
    addr_len: VarInt,
    fixed_size: usize,
}

impl UdpDestination {
    fn header_size(encoded: &EncodedAddr) -> (VarInt, usize) {
        let addr_len = VarInt::from_u32(encoded.len() as u32);
        (addr_len, 8 + var_size(addr_len) + encoded.len())
    }

    pub fn new(addr: &SocksAddr) -> io::Result<Self> {
        let encoded = EncodedAddr::from_socksaddr(addr)?;
        let (addr_len, fixed_size) = Self::header_size(&encoded);
        Ok(Self {
            addr: addr.clone(),
            fixed_size,
            encoded,
            addr_len,
        })
    }

    pub fn cached<'a>(
        cache: &'a mut Option<Self>, addr: &SocksAddr,
    ) -> io::Result<&'a Self> {
        let Some(dest) = cache else {
            return Ok(cache.insert(Self::new(addr)?));
        };
        if dest.addr != *addr {
            dest.encoded.write(addr)?;
            dest.addr.clone_from(addr);
            (dest.addr_len, dest.fixed_size) = Self::header_size(&dest.encoded);
        }
        Ok(dest)
    }
}

/// Iterator over fragments of a packet
#[derive(Debug)]
pub struct Fragments<'a> {
    session_id: u32,
    pkt_id: u16,
    dest: &'a UdpDestination,
    frag_total: u8,
    next_frag_id: u8,
    payload: &'a [u8],
    max_data_size: usize,
}

impl<'a> Fragments<'a> {
    pub fn new(
        session_id: u32,
        pkt_id: u16,
        dest: &'a UdpDestination,
        max_pkt_size: usize,
        payload: &'a [u8],
    ) -> anyhow::Result<Self> {
        let fixed_size = dest.fixed_size;
        // A long destination plus a small configured `udp_mtu` made this
        // subtraction underflow.
        let Some(max_data_size) =
            max_pkt_size.checked_sub(fixed_size).filter(|n| *n > 0)
        else {
            return Err(anyhow!(
                "hysteria2 udp mtu {} too small for a {}-byte header",
                max_pkt_size,
                fixed_size
            ));
        };

        // `frag_total` is a single byte on the wire. Truncating it turned an
        // oversized packet into either silence (256 fragments -> 0) or, worse,
        // one fragment claiming to be the whole packet (257 -> 1), which the
        // peer's defragmenter accepted as complete but truncated data.
        // Empty UDP payloads still need one frame carrying the destination.
        let frag_total = payload.len().div_ceil(max_data_size).max(1);
        if frag_total > u8::MAX as usize {
            return Err(anyhow!(
                "hysteria2 udp packet needs {} fragments, exceeding the {} the \
                 protocol allows",
                frag_total,
                u8::MAX
            ));
        }
        let frag_total = frag_total as u8;

        Ok(Self {
            session_id,
            pkt_id,
            dest,
            frag_total,
            next_frag_id: 0,
            payload,
            max_data_size,
        })
    }
}

impl Iterator for Fragments<'_> {
    type Item = Bytes;

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = (self.frag_total - self.next_frag_id) as usize;
        (remaining, Some(remaining))
    }

    fn next(&mut self) -> Option<Self::Item> {
        if self.next_frag_id < self.frag_total {
            let len = self.max_data_size.min(self.payload.len());
            let (payload, rest) = self.payload.split_at(len);
            let mut buf = BytesMut::with_capacity(self.dest.fixed_size + len);

            buf.put_u32(self.session_id);
            buf.put_u16(self.pkt_id);
            buf.put_u8(self.next_frag_id);
            buf.put_u8(self.frag_total);
            self.dest.addr_len.encode(&mut buf);
            buf.put_slice(self.dest.encoded.as_slice());
            buf.put_slice(payload);
            let frag = buf.freeze();

            self.next_frag_id += 1;
            self.payload = rest;

            Some(frag)
        } else {
            None
        }
    }
}

impl ExactSizeIterator for Fragments<'_> {}

const DEFRAG_MAX_PENDING: usize = 64;
const DEFRAG_MAX_FRAGMENTS: usize = 64;
const DEFRAG_MAX_AGE: Duration = Duration::from_secs(5);

struct DefragEntry {
    addr: Option<SocksAddr>,
    frags: Vec<Option<Bytes>>,
    total_len: usize,
    count: usize,
    updated: Instant,
}

impl DefragEntry {
    fn new(frag_count: usize, updated: Instant) -> Self {
        Self {
            addr: None,
            frags: vec![None; frag_count],
            total_len: 0,
            count: 0,
            updated,
        }
    }
}

pub struct Defragger {
    pending: HashMap<u16, DefragEntry>,
}

impl Default for Defragger {
    fn default() -> Self {
        Self::new()
    }
}

impl Defragger {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
        }
    }

    pub fn feed(&mut self, pkt: HysUdpPacket) -> Option<HysUdpPacket> {
        if pkt.frag_count == 1 {
            return Some(pkt);
        }
        if pkt.frag_count == 0
            || pkt.frag_count <= pkt.frag_id
            || pkt.frag_count as usize > DEFRAG_MAX_FRAGMENTS
        {
            tracing::warn!(
                "invalid frag, id: {}, count: {}",
                pkt.frag_id,
                pkt.frag_count
            );
            return None;
        }

        let pkt_id = pkt.pkt_id;
        let frag_id = pkt.frag_id as usize;
        let frag_count = pkt.frag_count as usize;
        let now = Instant::now();

        // 容量超出时先淘汰过期条目；仍满则淘汰最旧条目，避免残包占满后饿死新包
        let is_full = self.pending.len() >= DEFRAG_MAX_PENDING;
        let mut entry = match self.pending.entry(pkt_id) {
            Entry::Occupied(occ) => occ,
            Entry::Vacant(vac) => {
                if !is_full {
                    vac.insert_entry(DefragEntry::new(frag_count, now))
                } else {
                    drop(vac);
                    self.pending.retain(|_, entry| {
                        now.saturating_duration_since(entry.updated)
                            < DEFRAG_MAX_AGE
                    });
                    if self.pending.len() >= DEFRAG_MAX_PENDING
                        && let Some(oldest) = self
                            .pending
                            .iter()
                            .min_by_key(|(_, entry)| entry.updated)
                            .map(|(key, _)| *key)
                    {
                        self.pending.remove(&oldest);
                    }
                    match self.pending.entry(pkt_id) {
                        Entry::Vacant(vac) => {
                            vac.insert_entry(DefragEntry::new(frag_count, now))
                        }
                        Entry::Occupied(occ) => occ,
                    }
                }
            }
        };

        let state = entry.get_mut();
        // 若旧分片已超时或分片总数不匹配，重置 entry
        if now.saturating_duration_since(state.updated) >= DEFRAG_MAX_AGE
            || state.frags.len() != frag_count
        {
            *state = DefragEntry::new(frag_count, now);
        }

        let slot = &mut state.frags[frag_id];
        if slot.is_some() {
            return None;
        }
        if frag_id == 0 {
            state.addr = Some(pkt.addr);
        }
        state.total_len += pkt.data.len();
        *slot = Some(pkt.data);
        state.count += 1;
        state.updated = now;

        if state.count != frag_count {
            return None;
        }
        let complete = entry.remove();
        let mut data = BytesMut::with_capacity(complete.total_len);
        for fragment in complete.frags {
            data.extend_from_slice(&fragment?);
        }
        Some(HysUdpPacket {
            session_id: pkt.session_id,
            pkt_id,
            frag_id: 0,
            frag_count: pkt.frag_count,
            addr: complete.addr?,
            data: data.freeze(),
        })
    }
}

#[tokio::test]
async fn hy2_resp_parse() {
    let mut src = &b"\x00\x03abc\x02xydata"[..];
    let msg = read_hy2_resp(&mut src).await.unwrap();
    assert_eq!(msg.status, 0);
    assert_eq!(msg.msg, "abc");
    assert_eq!(src, b"data");

    let mut src = &b"\x01\x00\x00"[..];
    let msg = read_hy2_resp(&mut src).await.unwrap();
    assert_eq!(msg.status, 1);
    assert!(msg.msg.is_empty());
}

#[test]
fn test_decode_addr() {
    let socket_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 80));
    let addr = SocksAddr::Ip(socket_addr);
    let addr_bytes = addr.to_string().into_bytes();
    let decoded_addr = to_socksaddr(&addr_bytes).unwrap();
    assert_eq!(addr, decoded_addr);

    let addr = SocksAddr::Domain("example.com".into(), 80);
    let addr_bytes = addr.to_string().into_bytes();
    let decoded_addr = to_socksaddr(&addr_bytes).unwrap();
    assert_eq!(addr, decoded_addr);
}

#[test]
fn test_encoded_addr() {
    let addr1 = SocksAddr::Ip("1.2.3.4:443".parse().unwrap());
    let encoded1 = EncodedAddr::from_socksaddr(&addr1).unwrap();
    assert_eq!(encoded1.as_slice(), b"1.2.3.4:443");

    let addr2 = SocksAddr::Domain("test.example.com".into(), 8443);
    let encoded2 = EncodedAddr::from_socksaddr(&addr2).unwrap();
    assert_eq!(encoded2.as_slice(), b"test.example.com:8443");

    let addr3 = SocksAddr::Ip("[2001:db8::1]:8443".parse().unwrap());
    let encoded3 = EncodedAddr::from_socksaddr(&addr3).unwrap();
    assert_eq!(encoded3.as_slice(), b"[2001:db8::1]:8443");
}

#[test]
fn cached_destination_tracks_address_port_and_header_size() {
    let mut cache = None;
    let ip = SocksAddr::Ip("192.0.2.1:53".parse().unwrap());
    let long = SocksAddr::Domain("a".repeat(64).into(), 443);
    let other_port = SocksAddr::Domain("a".repeat(64).into(), 8443);
    let invalid = SocksAddr::Domain("a".repeat(256).into(), 443);
    for addr in [&ip, &ip, &long, &other_port, &ip] {
        let dest = UdpDestination::cached(&mut cache, addr).unwrap();
        let mut frames = Fragments::new(1, 2, dest, 128, &[1; 128]).unwrap();
        let first = frames.next().unwrap();
        assert_eq!(first.len(), 128);
        assert_eq!(&HysUdpPacket::decode(first).unwrap().addr, addr);
        assert!(UdpDestination::cached(&mut cache, &invalid).is_err());
    }
}

#[test]
fn defrag_ignores_duplicates_and_uses_fragment_zero_address() {
    let mut defrag = Defragger::new();
    let mut packet = HysUdpPacket {
        session_id: 1,
        pkt_id: 2,
        frag_id: 1,
        frag_count: 2,
        addr: SocksAddr::any_ipv4(),
        data: Bytes::from_static(b"tail"),
    };
    assert!(defrag.feed(packet.clone()).is_none());
    assert!(defrag.feed(packet.clone()).is_none());
    assert_eq!(defrag.pending[&2].total_len, 4);
    packet.frag_id = 0;
    packet.addr = SocksAddr::Domain("example.test".into(), 443);
    packet.data = Bytes::from_static(b"head");
    let complete = defrag.feed(packet.clone()).unwrap();
    assert_eq!(complete.addr, packet.addr);
    assert_eq!(complete.data, b"headtail"[..]);
}

#[test]
fn test_udp_roundtrip() {
    let addr = SocksAddr::Domain("example.com".into(), 1234);
    let payload = Bytes::from_static(b"hello world hysteria2");
    let dest = UdpDestination::new(&addr).unwrap();
    let mut frags = Fragments::new(0x12345678, 42, &dest, 1500, &payload).unwrap();
    let encoded = frags.next().unwrap();
    let decoded = HysUdpPacket::decode(encoded).unwrap();
    assert_eq!(decoded.session_id, 0x12345678);
    assert_eq!(decoded.pkt_id, 42);
    assert_eq!(decoded.frag_id, 0);
    assert_eq!(decoded.frag_count, 1);
    assert_eq!(decoded.addr, addr);
    assert_eq!(decoded.data, payload);
}

#[test]
fn test_defragger_interleaved_packets() {
    let mut defrag = Defragger::new();
    let addr = SocksAddr::Ip("127.0.0.1:8080".parse().unwrap());

    // Packet 100 分 2 片：P100-F0, P100-F1
    let p100_0 = HysUdpPacket {
        session_id: 1,
        pkt_id: 100,
        frag_id: 0,
        frag_count: 2,
        addr: addr.clone(),
        data: Bytes::from_static(b"hello "),
    };
    let p100_1 = HysUdpPacket {
        session_id: 1,
        pkt_id: 100,
        frag_id: 1,
        frag_count: 2,
        addr: addr.clone(),
        data: Bytes::from_static(b"world"),
    };

    // Packet 200 分 2 片：P200-F0, P200-F1
    let p200_0 = HysUdpPacket {
        session_id: 2,
        pkt_id: 200,
        frag_id: 0,
        frag_count: 2,
        addr: addr.clone(),
        data: Bytes::from_static(b"foo "),
    };
    let p200_1 = HysUdpPacket {
        session_id: 2,
        pkt_id: 200,
        frag_id: 1,
        frag_count: 2,
        addr: addr.clone(),
        data: Bytes::from_static(b"bar"),
    };

    // 交错到达：P100-0 -> P200-0 -> P100-1 -> P200-1
    assert!(defrag.feed(p100_0).is_none());
    assert!(defrag.feed(p200_0).is_none());

    let res100 = defrag.feed(p100_1).expect("p100 should reassemble");
    assert_eq!(res100.pkt_id, 100);
    assert_eq!(res100.data.as_ref(), b"hello world");

    let res200 = defrag.feed(p200_1).expect("p200 should reassemble");
    assert_eq!(res200.pkt_id, 200);
    assert_eq!(res200.data.as_ref(), b"foo bar");
}

#[test]
fn oversized_destination_is_rejected_before_encoding() {
    let addr = SocksAddr::Domain("x".repeat(300).into(), 443);
    let error = UdpDestination::new(&addr).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

#[test]
fn fragment_iterator_reports_remaining_frames() {
    let dest = UdpDestination::new(&SocksAddr::any_ipv4()).unwrap();
    for size in [0, 4096] {
        let payload = vec![0; size];
        let mut fragments = Fragments::new(1, 0, &dest, 1200, &payload).unwrap();
        let mut remaining = fragments.len();
        assert!(remaining > 0);
        while fragments.next().is_some() {
            remaining -= 1;
            assert_eq!(fragments.len(), remaining);
            assert_eq!(fragments.size_hint(), (remaining, Some(remaining)));
        }
        assert_eq!(remaining, 0);
    }
}

#[test]
fn tcp_request_stack_encoding_matches_wire_format() {
    assert_eq!(MAX_TCP_REQ_FRAME_LEN, 780);

    let cases = [
        SocksAddr::Ip("1.2.3.4:443".parse().unwrap()),
        SocksAddr::Ip("[2001:db8::1]:8443".parse().unwrap()),
        SocksAddr::Domain("a".repeat(255).into(), 65535),
    ];

    let mut stack_buf = [0u8; MAX_TCP_REQ_FRAME_LEN];
    for addr in &cases {
        let len = encode_tcp_request(addr, &mut stack_buf).unwrap();
        let mut cursor = &stack_buf[..len];

        let req_id = VarInt::decode(&mut cursor).unwrap();
        assert_eq!(req_id, TCP_REQ_ID);

        let addr_len = VarInt::decode(&mut cursor).unwrap().into_inner() as usize;
        let decoded_addr = to_socksaddr(&cursor[..addr_len]).unwrap();
        assert_eq!(&decoded_addr, addr);
        cursor.advance(addr_len);

        let pad_len = VarInt::decode(&mut cursor).unwrap().into_inner() as usize;
        assert!((TCP_REQ_PADDING_MIN as usize..=TCP_REQ_PADDING_MAX as usize).contains(&pad_len));
        assert_eq!(cursor.len(), pad_len);
        assert!(cursor.iter().all(|b| b.is_ascii_alphanumeric()));
    }

    let oversized = SocksAddr::Domain("x".repeat(300).into(), 443);
    let err = encode_tcp_request(&oversized, &mut stack_buf).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}
