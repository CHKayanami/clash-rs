//! VpnService uses plain IP frames with software checksums. Each write is
//! synchronous while borrowing packet storage, including wrapped TCP tails.
use std::io;
use clash_netstack::encode_udp_header;
use crate::app::dispatcher::udp::association::direct::BorrowedUdpReply;
use super::frame::Frame;

#[cfg(target_os = "android")]
pub(super) fn write(device: &tun_rs::AsyncDevice, header: &[u8], data: &[u8], tail: &[u8]) -> io::Result<bool> {
    use std::io::IoSlice;
    let expected = header.len() + data.len() + tail.len();
    loop {
        let result = if data.is_empty() && tail.is_empty() {
            device.try_send(header)
        } else {
            let parts = [IoSlice::new(header), IoSlice::new(data), IoSlice::new(tail)];
            device.try_send_vectored(&parts[..if tail.is_empty() { 2 } else { 3 }])
        };
        match result {
            Ok(n) if n == expected => return Ok(true),
            Ok(_) => return Err(io::Error::new(io::ErrorKind::WriteZero, "partial Android TUN write")),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e),
        }
    }
}

pub(super) fn send_prefix<P: Frame>(frames: &[P],
    mut send: impl FnMut(&[u8], &[u8]) -> io::Result<bool>) -> io::Result<usize> {
    for (index, frame) in frames.iter().enumerate() {
        let (header, payload) = frame.slices();
        if !super::valid_packet(header) { continue; }
        if frame.udp_partial() || frame.udp_segmentation().is_some() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "Android TUN requires complete frames"));
        }
        match send(header, payload.unwrap_or_default()) {
            Ok(true) => {}
            Ok(false) => return Ok(index),
            Err(error) if super::recoverable_write_error(&error) => return Ok(index),
            Err(error) => return Err(error),
        }
    }
    Ok(frames.len())
}

pub(super) fn send_udp(replies: &[BorrowedUdpReply<'_>],
    mut send: impl FnMut(&[u8], &[u8]) -> io::Result<bool>) -> io::Result<usize> {
    for (index, reply) in replies.iter().enumerate() {
        if reply.size.is_some() { return Ok(index); }
        let (header, len) = match encode_udp_header(reply.src, reply.dst, reply.payload, reply.payload.len(), false) {
            Ok(parts) => parts,
            Err(_) => return Ok(index),
        };
        // The engine queues the entire batch on Err. Always preserve a sent
        // prefix and let the owned writer handle errors on the first unsent IP.
        match send(&header[..len], reply.payload) {
            Ok(true) => {}
            Ok(false) => return Ok(index),
            Err(error) if index == 0 => return Err(error),
            Err(_) => return Ok(index),
        }
    }
    Ok(replies.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn blocked_suffix_resumes_without_replaying_prefix() {
        let frames = [Bytes::from_static(b"Ef"), Bytes::from_static(b"Eg"), Bytes::from_static(b"Eh")];
        let mut sent = Vec::new();
        let end = send_prefix(&frames, |header, _| {
            if header[1] == b'g' { return Ok(false); }
            sent.push(header[1]);
            Ok(true)
        }).unwrap();
        assert_eq!(end, 1);
        sent.extend(frames[end..].iter().map(|frame| frame[1]));
        assert_eq!(sent, b"fgh");
    }

    #[test]
    fn udp_preserves_prefix_on_error_and_matches_owned_encoding() {
        for (src, dst) in [("192.0.2.1:53", "192.0.2.2:1234"), ("[::1]:53", "[::2]:1234")] {
            let reply = BorrowedUdpReply {
                src: src.parse().unwrap(), dst: dst.parse().unwrap(), payload: b"odd", size: None,
            };
            let packet = clash_netstack::UdpPacket::from((Bytes::from_static(b"odd"), reply.src, reply.dst)).encode().unwrap();
            let mut calls = 0;
            let count = send_udp(&[reply; 3], |header, data| {
                calls += 1;
                assert_eq!([header, data].concat(), packet.data());
                if calls == 2 { return Err(io::ErrorKind::BrokenPipe.into()); }
                Ok(true)
            }).unwrap();
            assert_eq!((count, calls), (1, 2));
        }
    }
}
