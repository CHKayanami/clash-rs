//! Shadowsocks AEAD 2022 header protocol

use std::io::{self, Cursor};

use bytes::{Buf, BufMut};

use crate::relay::{Address, write_aead_2022_padding};

/// Maximum padding length
pub const MAX_PADDING_SIZE: usize = 900;

/// Stream (Client & Server) timestamp max differences (ABS)
pub const SERVER_STREAM_TIMESTAMP_MAX_DIFF: u64 = 30;

/// TCP Request Header
///
/// +-------+-------+-------+-------+-------+-------+-------+-------+-------+
/// | ADDR (Variable ...)
/// +-------+-------+-------+-------+-------+-------+-------+-------+-------+
/// | PADDING SIZE  | PADDING (Variable ...)
/// +-------+-------+-------+-------+-------+-------+-------+-------+-------+
#[derive(Debug, Clone)]
pub struct Aead2022TcpRequestHeader {
    pub addr: Address,
    pub padding_size: u16,
}

impl Aead2022TcpRequestHeader {
    pub(crate) fn read_chunk(chunk: &[u8]) -> io::Result<(Self, usize)> {
        let mut cursor = Cursor::new(chunk);
        let addr = Address::read_cursor(&mut cursor)?;
        if cursor.remaining() < 2 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let padding_size = cursor.get_u16();
        Self::check_padding_size(padding_size)?;
        let remaining = cursor.remaining();
        let padding = usize::from(padding_size);
        if remaining < padding {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if remaining == 0 {
            return Err(io::Error::other("no payload in first data chunk, and padding is 0"));
        }
        Ok((Self { addr, padding_size }, cursor.position() as usize + padding))
    }

    fn check_padding_size(padding_size: u16) -> io::Result<()> {
        if usize::from(padding_size) > MAX_PADDING_SIZE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid AEAD-2022 TCP padding length"));
        }
        Ok(())
    }

    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) {
        Aead2022TcpRequestHeaderRef {
            addr: &self.addr,
            padding_size: self.padding_size,
        }
        .write_to_buf(buf)
    }

    pub fn serialized_len(&self) -> usize {
        Aead2022TcpRequestHeaderRef {
            addr: &self.addr,
            padding_size: self.padding_size,
        }
        .serialized_len()
    }
}

#[derive(Debug)]
pub struct Aead2022TcpRequestHeaderRef<'a> {
    pub addr: &'a Address,
    pub padding_size: u16,
}

impl Aead2022TcpRequestHeaderRef<'_> {
    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) {
        assert!(
            self.padding_size as usize <= MAX_PADDING_SIZE,
            "padding length must be in [0, {MAX_PADDING_SIZE}]"
        );

        self.addr.write_to_buf(buf);
        buf.put_u16(self.padding_size);
        write_aead_2022_padding(buf, self.padding_size as usize);
    }

    pub fn serialized_len(&self) -> usize {
        self.addr.serialized_len() + 2 + self.padding_size as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_header_roundtrip_initializes_padding() {
        let addr: Address = ("example.test".to_owned(), 443).into();
        for padding_size in [0, 1, MAX_PADDING_SIZE as u16] {
            let header = Aead2022TcpRequestHeader { addr: addr.clone(), padding_size };
            let mut storage = [0xff_u8; 1024];
            let mut output = &mut storage[..];
            header.write_to_buf(&mut output);
            let len = 1024 - output.len();
            assert_eq!(len, header.serialized_len());
            if padding_size as usize == MAX_PADDING_SIZE {
                assert!(storage[addr.serialized_len() + 2..len].iter().any(|&b| b != 0xff));
            }
            // A header without padding must share the chunk with payload.
            let payload = if padding_size == 0 { &b"payload"[..] } else { &[] };
            storage[len..len + payload.len()].copy_from_slice(payload);
            let chunk = &storage[..len + payload.len()];
            let (decoded, consumed) = Aead2022TcpRequestHeader::read_chunk(chunk).unwrap();
            assert_eq!(decoded.addr, addr);
            assert_eq!(decoded.padding_size, padding_size);
            assert_eq!(consumed, len);
            assert_eq!(&chunk[consumed..], payload);
        }
    }
}
