//! Packet boundaries and payload ownership stay intact across batched syscalls.
use std::{net::{SocketAddr, SocketAddrV6}, task::{Context, Poll}};
#[cfg(all(feature = "shadowsocks", not(any(target_os = "linux", target_os = "android"))))]
use std::io::{self, IoSlice};
use futures::ready;
use tokio::net::UdpSocket;
#[cfg(any(
    all(feature = "shadowsocks", not(any(target_os = "linux", target_os = "android"))),
    target_os = "linux",
    target_os = "android"
))]
use tokio::io::Interest;
use crate::proxy::datagram::batch::{BatchResult, MAX_DIRECT_BATCH_PACKETS};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::{io, mem::zeroed, os::fd::AsRawFd};
#[cfg(any(target_os = "linux", target_os = "android"))]
use socket2::SockAddr;
#[cfg(all(feature = "shadowsocks", not(any(target_os = "linux", target_os = "android"))))]
use socket2::{SockAddr, SockRef};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use super::poll_send_to_vectored;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod send;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use send::SendWorkspace;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use send::poll_send as poll_send_with;
#[cfg(any(target_os = "linux", target_os = "android"))]
use send::poll_send_cached;
#[cfg(target_os = "linux")]
pub(crate) use send::with_send_workspace;
#[cfg(all(target_os = "linux", any(feature = "tproxy", feature = "ebpf")))]
pub(crate) use send::try_send_replies;

#[derive(Clone, Copy)]
pub(crate) struct DatagramSlice<'a> {
    pub header: &'a [u8],
    pub payload: &'a [u8],
    pub destination: SocketAddr,
}

pub(crate) fn poll_send_batch(
    socket: &UdpSocket, local_is_ipv6: bool, cx: &mut Context<'_>, packets: &[DatagramSlice<'_>],
) -> Poll<BatchResult> {
    assert!(!packets.is_empty() && packets.len() <= MAX_DIRECT_BATCH_PACKETS);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        poll_send_cached(socket, local_is_ipv6, cx, packets)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let packet = &packets[0];
        match ready!(poll_send_to_vectored(socket, cx, packet.header, packet.payload, map_destination(packet.destination, local_is_ipv6))) {
            Ok(()) => Poll::Ready(BatchResult::sent(1)),
            Err(error) => Poll::Ready(BatchResult::failed(error)),
        }
    }
}

#[cfg(feature = "shadowsocks")]
pub(crate) fn try_send_batch(
    socket: &UdpSocket, local_is_ipv6: bool, packets: &[DatagramSlice<'_>],
) -> io::Result<BatchResult> {
    assert!(!packets.is_empty() && packets.len() <= MAX_DIRECT_BATCH_PACKETS);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        send::try_send_batch(socket, local_is_ipv6, packets)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let mut sent = 0;
        for packet in packets {
            let destination = map_destination(packet.destination, local_is_ipv6);
            let result = loop {
                if packet.header.is_empty() {
                    match socket.try_send_to(packet.payload, destination) {
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        other => break other,
                    }
                }
                match socket.try_io(Interest::WRITABLE, || {
                    SockRef::from(socket).send_to_vectored(
                        &[IoSlice::new(packet.header), IoSlice::new(packet.payload)],
                        &SockAddr::from(destination),
                    )
                }) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    other => break other,
                }
            };
            match result {
                Ok(n) if n == packet.header.len() + packet.payload.len() => sent += 1,
                Ok(_) => {
                    return Ok(BatchResult {
                        sent,
                        error: Some(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "partial UDP datagram send",
                        )),
                        fatal: false,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return if sent > 0 {
                        Ok(BatchResult::sent(sent))
                    } else {
                        Err(error)
                    };
                }
                Err(error) => {
                    return Ok(BatchResult {
                        sent,
                        error: Some(error),
                        fatal: false,
                    });
                }
            }
        }
        Ok(BatchResult::sent(sent))
    }
}

pub(crate) fn map_destination(destination: SocketAddr, ipv6: bool) -> SocketAddr {
    if ipv6 && let SocketAddr::V4(address) = destination {
        SocketAddrV6::new(address.ip().to_ipv6_mapped(), address.port(), 0, 0).into()
    } else { destination }
}

#[cfg(test)]
#[path = "udp_batch_tests.rs"]
mod socket_tests;
