//! Socks5 address format definition (RFC1928)

use std::{
    convert::From,
    fmt::{self, Debug, Formatter},
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    slice, str,
};

use bytes::{Buf, BufMut};
use tokio::io::{AsyncRead, AsyncReadExt};

#[rustfmt::skip]
pub mod consts {
    pub const SOCKS5_ADDR_TYPE_IPV4:        u8 = 0x01;
    pub const SOCKS5_ADDR_TYPE_DOMAIN_NAME: u8 = 0x03;
    pub const SOCKS5_ADDR_TYPE_IPV6:        u8 = 0x04;
}

/// SOCKS5 protocol error
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    IoError(#[from] io::Error),
    #[error("address type {0:#x} not supported")]
    AddressTypeNotSupported(u8),
    #[error("address domain name must be UTF-8 encoding")]
    AddressDomainInvalidEncoding,
}

impl From<Error> for io::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::IoError(err) => err,
            e => Self::other(e),
        }
    }
}

/// Borrowed SOCKS5 address reference for zero-allocation encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressRef<'a> {
    /// Socket address (IP Address)
    SocketAddress(SocketAddr),
    /// Domain name address
    DomainNameAddress(&'a str, u16),
}

impl<'a> AddressRef<'a> {
    /// Parse a SOCKS5 address borrowing domain bytes from `buf`.
    pub fn parse(buf: &'a [u8]) -> Result<(Self, usize), Error> {
        if buf.len() < 2 {
            return Err(io::Error::other("invalid buf").into());
        }

        let atyp = buf[0];
        match atyp {
            consts::SOCKS5_ADDR_TYPE_IPV4 => {
                if buf.len() < 1 + 4 + 2 {
                    return Err(io::Error::other("invalid buf").into());
                }
                let addr = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::SocketAddress(SocketAddr::V4(SocketAddrV4::new(addr, port))), 7))
            }
            consts::SOCKS5_ADDR_TYPE_IPV6 => {
                if buf.len() < 1 + 16 + 2 {
                    return Err(io::Error::other("invalid buf").into());
                }
                let raw: [u8; 16] = buf[1..17].try_into().expect("16-byte IPv6 slice");
                let addr = Ipv6Addr::from(raw);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Self::SocketAddress(SocketAddr::V6(SocketAddrV6::new(addr, port, 0, 0))), 19))
            }
            consts::SOCKS5_ADDR_TYPE_DOMAIN_NAME => {
                let domain_len = usize::from(buf[1]);
                let total = 2 + domain_len + 2;
                if buf.len() < total {
                    return Err(io::Error::other("invalid buf").into());
                }
                let host = str::from_utf8(&buf[2..2 + domain_len])
                    .map_err(|_| Error::AddressDomainInvalidEncoding)?;
                let port = u16::from_be_bytes([buf[2 + domain_len], buf[2 + domain_len + 1]]);
                Ok((Self::DomainNameAddress(host, port), total))
            }
            _ => Err(Error::AddressTypeNotSupported(atyp)),
        }
    }

    /// Convert into an owned [`Address`].
    #[inline]
    pub fn to_owned(&self) -> Address {
        match *self {
            Self::SocketAddress(addr) => Address::SocketAddress(addr),
            Self::DomainNameAddress(host, port) => Address::DomainNameAddress(host.to_owned(), port),
        }
    }

    /// Writes to buffer
    #[inline]
    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) {
        match *self {
            Self::SocketAddress(ref addr) => write_socket_address(addr, buf),
            Self::DomainNameAddress(dnaddr, port) => write_domain_name_address(dnaddr, port, buf),
        }
    }

    /// Get required buffer size for serializing
    #[inline]
    pub fn serialized_len(&self) -> usize {
        match *self {
            Self::SocketAddress(SocketAddr::V4(..)) => 1 + 4 + 2,
            Self::SocketAddress(SocketAddr::V6(..)) => 1 + 8 * 2 + 2,
            Self::DomainNameAddress(dmname, _) => 1 + 1 + dmname.len() + 2,
        }
    }
}

impl<'a> From<&'a Address> for AddressRef<'a> {
    #[inline]
    fn from(addr: &'a Address) -> Self {
        match addr {
            Address::SocketAddress(sa) => Self::SocketAddress(*sa),
            Address::DomainNameAddress(dn, port) => Self::DomainNameAddress(dn.as_str(), *port),
        }
    }
}

impl From<SocketAddr> for AddressRef<'_> {
    #[inline]
    fn from(s: SocketAddr) -> Self {
        Self::SocketAddress(s)
    }
}

/// SOCKS5 address type
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Address {
    /// Socket address (IP Address)
    SocketAddress(SocketAddr),
    /// Domain name address
    DomainNameAddress(String, u16),
}

impl Address {
    /// read from a cursor
    pub fn read_cursor<T: AsRef<[u8]>>(cur: &mut io::Cursor<T>) -> Result<Self, Error> {
        let (addr, consumed) = AddressRef::parse(cur.chunk())?;
        let owned = addr.to_owned();
        cur.advance(consumed);
        Ok(owned)
    }

    /// Parse from a `AsyncRead`
    pub async fn read_from<R>(stream: &mut R) -> Result<Self, Error>
    where
        R: AsyncRead + Unpin,
    {
        let mut addr_type_buf = [0u8; 1];
        let _ = stream.read_exact(&mut addr_type_buf).await?;

        let addr_type = addr_type_buf[0];
        match addr_type {
            consts::SOCKS5_ADDR_TYPE_IPV4 => {
                let mut buf = [0u8; 6];
                let _ = stream.read_exact(&mut buf).await?;

                let v4addr = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
                let port = u16::from_be_bytes([buf[4], buf[5]]);
                Ok(Self::SocketAddress(SocketAddr::V4(SocketAddrV4::new(v4addr, port))))
            }
            consts::SOCKS5_ADDR_TYPE_IPV6 => {
                let mut buf = [0u16; 9];

                let bytes_buf = unsafe { slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut _, 18) };
                let _ = stream.read_exact(bytes_buf).await?;

                let v6addr = Ipv6Addr::new(
                    u16::from_be(buf[0]),
                    u16::from_be(buf[1]),
                    u16::from_be(buf[2]),
                    u16::from_be(buf[3]),
                    u16::from_be(buf[4]),
                    u16::from_be(buf[5]),
                    u16::from_be(buf[6]),
                    u16::from_be(buf[7]),
                );
                let port = u16::from_be(buf[8]);

                Ok(Self::SocketAddress(SocketAddr::V6(SocketAddrV6::new(
                    v6addr, port, 0, 0,
                ))))
            }
            consts::SOCKS5_ADDR_TYPE_DOMAIN_NAME => {
                let mut length_buf = [0u8; 1];
                let _ = stream.read_exact(&mut length_buf).await?;
                let length = length_buf[0] as usize;

                // Len(Domain) + Len(Port)
                let buf_length = length + 2;

                let mut raw_addr = vec![0u8; buf_length];
                let _ = stream.read_exact(&mut raw_addr).await?;

                let raw_port = &raw_addr[length..];
                let port = u16::from_be_bytes([raw_port[0], raw_port[1]]);

                raw_addr.truncate(length);

                let addr = match String::from_utf8(raw_addr) {
                    Ok(addr) => addr,
                    Err(..) => return Err(Error::AddressDomainInvalidEncoding),
                };

                Ok(Self::DomainNameAddress(addr, port))
            }
            _ => {
                // Wrong Address Type . Socks5 only supports ipv4, ipv6 and domain name
                Err(Error::AddressTypeNotSupported(addr_type))
            }
        }
    }

    /// Borrow as an [`AddressRef`] without cloning domain strings
    #[inline]
    pub fn as_ref(&self) -> AddressRef<'_> {
        AddressRef::from(self)
    }

    /// Writes to buffer
    #[inline]
    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) {
        self.as_ref().write_to_buf(buf)
    }

    /// Get required buffer size for serializing
    #[inline]
    pub fn serialized_len(&self) -> usize {
        self.as_ref().serialized_len()
    }

    /// Get associated port number
    pub fn port(&self) -> u16 {
        match *self {
            Self::SocketAddress(addr) => addr.port(),
            Self::DomainNameAddress(.., port) => port,
        }
    }

    /// Get host address string
    pub fn host(&self) -> String {
        match *self {
            Self::SocketAddress(ref addr) => addr.ip().to_string(),
            Self::DomainNameAddress(ref domain, ..) => domain.to_owned(),
        }
    }
}

impl Debug for Address {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            Self::SocketAddress(ref addr) => write!(f, "{addr}"),
            Self::DomainNameAddress(ref addr, ref port) => write!(f, "{addr}:{port}"),
        }
    }
}

impl fmt::Display for Address {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            Self::SocketAddress(ref addr) => write!(f, "{addr}"),
            Self::DomainNameAddress(ref addr, ref port) => write!(f, "{addr}:{port}"),
        }
    }
}

impl From<SocketAddr> for Address {
    fn from(s: SocketAddr) -> Self {
        Self::SocketAddress(s)
    }
}

impl From<(String, u16)> for Address {
    fn from((dn, port): (String, u16)) -> Self {
        Self::DomainNameAddress(dn, port)
    }
}

impl From<&Self> for Address {
    fn from(addr: &Self) -> Self {
        addr.clone()
    }
}

fn write_ipv4_address<B: BufMut>(addr: &SocketAddrV4, buf: &mut B) {
    buf.put_u8(consts::SOCKS5_ADDR_TYPE_IPV4); // Address type
    buf.put_slice(&addr.ip().octets()); // Ipv4 bytes
    buf.put_u16(addr.port()); // Port
}

fn write_ipv6_address<B: BufMut>(addr: &SocketAddrV6, buf: &mut B) {
    buf.put_u8(consts::SOCKS5_ADDR_TYPE_IPV6); // Address type
    for seg in &addr.ip().segments() {
        buf.put_u16(*seg); // Ipv6 bytes
    }
    buf.put_u16(addr.port()); // Port
}

fn write_domain_name_address<B: BufMut>(dnaddr: &str, port: u16, buf: &mut B) {
    assert!(dnaddr.len() <= u8::MAX as usize);

    buf.put_u8(consts::SOCKS5_ADDR_TYPE_DOMAIN_NAME);
    buf.put_u8(dnaddr.len() as u8);
    buf.put_slice(dnaddr.as_bytes());
    buf.put_u16(port);
}

fn write_socket_address<B: BufMut>(addr: &SocketAddr, buf: &mut B) {
    match *addr {
        SocketAddr::V4(ref addr) => write_ipv4_address(addr, buf),
        SocketAddr::V6(ref addr) => write_ipv6_address(addr, buf),
    }
}

#[cfg(test)]
mod tests {
    use super::{Address, AddressRef, Error};
    use std::io::Cursor;

    #[test]
    fn truncated_domain_port_returns_error() {
        let packet = [0x03, 0x01, b'a'];
        assert!(Address::read_cursor(&mut Cursor::new(packet)).is_err());
        assert!(AddressRef::parse(&packet).is_err());
    }

    #[test]
    fn read_cursor_past_end_returns_error_without_panicking() {
        let mut cursor = Cursor::new(&[0x01u8, 0x02][..]);
        cursor.set_position(3);
        assert!(Address::read_cursor(&mut cursor).is_err());
    }

    #[test]
    fn address_ref_parse_handles_ip_domain_and_invalid_inputs() {
        let v4 = [0x01, 127, 0, 0, 1, 0x00, 0x35, 0xff];
        let (addr, n) = AddressRef::parse(&v4).unwrap();
        assert_eq!(n, 7);
        assert_eq!(addr, AddressRef::SocketAddress("127.0.0.1:53".parse().unwrap()));

        let mut v6 = vec![0x04];
        v6.extend_from_slice(&[0; 15]);
        v6.extend_from_slice(&[1, 0x01, 0xbb, 0xaa]);
        let (addr, n) = AddressRef::parse(&v6).unwrap();
        assert_eq!(n, 19);
        assert_eq!(addr, AddressRef::SocketAddress("[::1]:443".parse().unwrap()));

        let mut domain = vec![0x03, 12];
        domain.extend_from_slice(b"example.test");
        domain.extend_from_slice(&[0x01, 0xbb, 0x00]);
        let (addr, n) = AddressRef::parse(&domain).unwrap();
        assert_eq!(n, 16);
        assert_eq!(addr, AddressRef::DomainNameAddress("example.test", 443));

        let invalid_utf8 = [0x03, 2, 0xff, 0xfe, 0x00, 0x50];
        assert!(matches!(AddressRef::parse(&invalid_utf8), Err(Error::AddressDomainInvalidEncoding)));
        assert!(matches!(AddressRef::parse(&[0x02, 0x00]), Err(Error::AddressTypeNotSupported(0x02))));
        assert!(AddressRef::parse(&[0x01, 1, 2]).is_err());
        assert!(AddressRef::parse(&[0x04, 1, 2]).is_err());
    }
}
