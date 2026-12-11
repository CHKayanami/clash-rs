//! Borrowed payloads never escape the synchronous writev call.
use std::{io::{self, IoSlice}, os::fd::RawFd};
use clash_netstack::encode_udp_header;
use crate::app::dispatcher::udp::association::direct::BorrowedUdpReply;
use super::{HEADER_LEN, udp::virtio_header};

const MAX_UDP_SEGMENTS: usize = 64;

pub(in crate::proxy::tun::device_io) enum Framing {
    Plain,
    Virtio,
    Offload(Option<u16>),
}

fn writev_all(fd: RawFd, vectors: &[IoSlice<'_>], expected: usize, partial_err: &'static str) -> io::Result<bool> {
    loop {
        // SAFETY: all slices and iovecs stay live and immutable throughout this
        // synchronous syscall. The caller keeps the nonblocking descriptor alive.
        let count = unsafe { libc::writev(fd, vectors.as_ptr().cast(), vectors.len() as _) };
        if count >= 0 {
            if count as usize != expected {
                return Err(io::Error::new(io::ErrorKind::WriteZero, partial_err));
            }
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted { continue; }
        if error.kind() == io::ErrorKind::WouldBlock { return Ok(false); }
        return Err(error);
    }
}

pub(in crate::proxy::tun::device_io) fn send(
    fd: RawFd,
    header: &[u8],
    payload: &[u8],
    tail: &[u8],
    framing: Framing,
) -> io::Result<bool> {
    let mut virtio = [0u8; HEADER_LEN];
    if let Framing::Offload(size) = framing {
        let ip = if header[0] >> 4 == 4 { usize::from(header[0] & 15) * 4 } else { 40 };
        virtio[0] = 1;
        virtio[1] = if size.is_some() { if header[0] >> 4 == 6 { 4 } else { 1 } } else { 0 };
        virtio[2..4].copy_from_slice(&(header.len() as u16).to_ne_bytes());
        virtio[4..6].copy_from_slice(&size.unwrap_or(0).to_ne_bytes());
        virtio[6..8].copy_from_slice(&(ip as u16).to_ne_bytes());
        virtio[8..10].copy_from_slice(&16u16.to_ne_bytes());
    }
    let vectors = [IoSlice::new(&virtio), IoSlice::new(header), IoSlice::new(payload), IoSlice::new(tail)];
    let start = usize::from(matches!(framing, Framing::Plain));
    let end = if tail.is_empty() { 3 } else { 4 };
    let expected = (1 - start) * HEADER_LEN + header.len() + payload.len() + tail.len();
    writev_all(fd, &vectors[start..end], expected, "partial borrowed TUN frame")
}

/// Write a prefix of borrowed UDP replies directly to the TUN fd, coalescing
/// consecutive same-flow packets via UDP GSO when enabled.
pub(in crate::proxy::tun::device_io) fn send_udp_batch(
    fd: RawFd,
    replies: &[BorrowedUdpReply<'_>],
    mtu: usize,
    offload: bool,
    udp_gso: bool,
) -> io::Result<usize> {
    let udp_gso = offload && udp_gso;
    let mut cursor = 0;
    while cursor < replies.len() {
        let first = &replies[cursor];
        if first.src.is_ipv4() != first.dst.is_ipv4() {
            cursor += 1;
            continue;
        }
        let ip_len = if first.src.is_ipv4() { 20 } else { 40 };
        let header_len = ip_len + 8;
        if header_len + first.payload.len() > usize::from(u16::MAX) {
            return Ok(cursor);
        }
        if let Some(size) = first.size {
            let seg = usize::from(size.get());
            if !udp_gso || seg == 0 || seg >= first.payload.len() || header_len + seg > mtu {
                return Ok(cursor);
            }
        }
        let segment = first.size.map_or(first.payload.len(), |s| usize::from(s.get()));
        let can_coalesce = udp_gso
            && segment > 0
            && header_len + segment <= mtu
            && first.payload.len() % segment == 0;
        let mut count = 1;
        let mut total_payload = first.payload.len();
        if can_coalesce && (first.size.is_some() || first.payload.len() == segment) {
            let mut segments = total_payload / segment;
            for next in &replies[cursor + 1..] {
                if count >= MAX_UDP_SEGMENTS
                    || next.src != first.src
                    || next.dst != first.dst
                    || next.payload.is_empty()
                {
                    break;
                }
                if let Some(next_size) = next.size {
                    if usize::from(next_size.get()) != segment { break; }
                } else if next.payload.len() > segment {
                    break;
                }
                let next_segments = next.payload.len().div_ceil(segment);
                if header_len + total_payload + next.payload.len() > usize::from(u16::MAX)
                    || segments + next_segments > MAX_UDP_SEGMENTS
                {
                    break;
                }
                count += 1;
                total_payload += next.payload.len();
                segments += next_segments;
                if next.payload.len() % segment != 0 {
                    break;
                }
            }
        }
        let seg_opt = (count > 1 || first.size.is_some()).then_some(segment as u16);
        let partial = offload;
        let Ok((ip_udp_header, encoded_len)) = encode_udp_header(
            first.src,
            first.dst,
            first.payload,
            total_payload,
            partial,
        ) else {
            cursor += 1;
            continue;
        };
        let virtio = virtio_header(ip_len, seg_opt, partial);
        let mut vectors = [IoSlice::new(&[]); MAX_UDP_SEGMENTS + 2];
        let mut vec_count = 0;
        if offload {
            vectors[vec_count] = IoSlice::new(&virtio);
            vec_count += 1;
        }
        vectors[vec_count] = IoSlice::new(&ip_udp_header[..encoded_len]);
        vec_count += 1;
        for reply in &replies[cursor..cursor + count] {
            if !reply.payload.is_empty() {
                vectors[vec_count] = IoSlice::new(reply.payload);
                vec_count += 1;
            }
        }
        let expected = usize::from(offload) * HEADER_LEN + encoded_len + total_payload;
        match writev_all(fd, &vectors[..vec_count], expected, "partial borrowed UDP TUN frame") {
            Ok(true) => cursor += count,
            Ok(false) => return Ok(cursor),
            Err(_) if cursor > 0 => return Ok(cursor),
            Err(error) => return Err(error),
        }
    }
    Ok(cursor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::SocketAddr, os::{fd::AsRawFd, unix::net::UnixDatagram}};

    #[test]
    fn borrowed_write_is_atomic_and_backpressure_does_not_replay_payload() {
        let (writer, reader) = UnixDatagram::pair().unwrap();
        writer.set_nonblocking(true).unwrap();
        reader.set_nonblocking(true).unwrap();
        let mut header = [0u8; 40];
        header[0] = 0x45;
        let payload = [0x5a; 512];
        assert!(send(writer.as_raw_fd(), &header, &payload, &[], Framing::Offload(Some(256))).unwrap());
        let mut received = [0u8; 4096];
        let count = reader.recv(&mut received).unwrap();
        assert_eq!(count, HEADER_LEN + header.len() + payload.len());
        assert_eq!(&received[HEADER_LEN..HEADER_LEN + header.len()], header);
        assert_eq!(&received[HEADER_LEN + header.len()..count], payload);
        assert_eq!(received[0], 1);
        assert_eq!(received[1], 1);
        assert_eq!(u16::from_ne_bytes([received[4], received[5]]), 256);

        let tail = [0xa5; 128];
        assert!(send(writer.as_raw_fd(), &header, &payload, &tail, Framing::Offload(Some(256))).unwrap());
        let count = reader.recv(&mut received).unwrap();
        assert_eq!(count, HEADER_LEN + header.len() + payload.len() + tail.len());
        assert_eq!(&received[HEADER_LEN..HEADER_LEN + header.len()], header);
        assert_eq!(&received[HEADER_LEN + header.len()..HEADER_LEN + header.len() + payload.len()], payload);
        assert_eq!(&received[HEADER_LEN + header.len() + payload.len()..count], tail);

        let mut count = 0;
        loop {
            match send(writer.as_raw_fd(), &header, &payload, &[], Framing::Plain) {
                Ok(true) => count += 1,
                Ok(false) => break,
                Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => break,
                result => panic!("unexpected nonblocking write result: {result:?}"),
            }
            assert!(count < 4096, "nonblocking socket must eventually backpressure");
        }
        for _ in 0..count { reader.recv(&mut received).unwrap(); }
        assert_eq!(reader.recv(&mut received).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert!(send(writer.as_raw_fd(), &header, &payload, &[], Framing::Offload(None)).unwrap());
        reader.recv(&mut received).unwrap();
        assert_eq!(received[1], 0, "ordinary TCP uses partial checksum without GSO");
        for (framing, prefix) in [(Framing::Plain, &[][..]), (Framing::Virtio, &[0; HEADER_LEN])] {
            assert!(send(writer.as_raw_fd(), &header, &payload, &[], framing).unwrap());
            let count = reader.recv(&mut received).unwrap();
            assert_eq!(&received[..count], &[prefix, &header, &payload].concat());
        }
    }

    #[test]
    fn send_udp_batch_coalesces_same_flow_and_splits_on_boundary_or_backpressure() {
        let (writer, reader) = UnixDatagram::pair().unwrap();
        writer.set_nonblocking(true).unwrap();
        reader.set_nonblocking(true).unwrap();
        let src: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let dst: SocketAddr = "198.51.100.1:5000".parse().unwrap();
        let other_dst: SocketAddr = "198.51.100.2:5000".parse().unwrap();
        let full = [0x11u8; 32];
        let short = [0x22u8; 12];
        let other = [0x33u8; 24];
        let replies = [
            BorrowedUdpReply { src, dst, payload: &full, size: None },
            BorrowedUdpReply { src, dst, payload: &full, size: None },
            BorrowedUdpReply { src, dst, payload: &short, size: None },
            BorrowedUdpReply { src, dst: other_dst, payload: &other, size: None },
        ];
        let sent = send_udp_batch(writer.as_raw_fd(), &replies, 1500, true, true).unwrap();
        assert_eq!(sent, 4);
        let mut buf = [0u8; 2048];
        let n1 = reader.recv(&mut buf).unwrap();
        assert_eq!(n1, HEADER_LEN + 28 + 32 + 32 + 12);
        assert_eq!(buf[0], 1);
        assert_eq!(buf[1], 5);
        assert_eq!(u16::from_ne_bytes([buf[4], buf[5]]), 32);
        assert_eq!(&buf[HEADER_LEN + 28..n1], &[&full[..], &full[..], &short[..]].concat()[..]);

        let n2 = reader.recv(&mut buf).unwrap();
        assert_eq!(n2, HEADER_LEN + 28 + 24);
        assert_eq!(buf[1], 0);
        assert_eq!(&buf[HEADER_LEN + 28..n2], &other[..]);

        let src6: SocketAddr = "[2001:db8::1]:4000".parse().unwrap();
        let dst6: SocketAddr = "[2001:db8::2]:5000".parse().unwrap();
        let plain = [BorrowedUdpReply { src: src6, dst: dst6, payload: &other, size: None }];
        assert_eq!(send_udp_batch(writer.as_raw_fd(), &plain, 1500, false, false).unwrap(), 1);
        let n3 = reader.recv(&mut buf).unwrap();
        assert_eq!(n3, 48 + 24);
        assert_eq!(&buf[48..n3], &other[..]);
    }
}
