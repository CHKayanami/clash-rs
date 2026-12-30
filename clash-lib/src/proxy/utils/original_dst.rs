use std::{io, net::SocketAddr};

use socket2::SockRef;
use tokio::net::TcpStream;

pub(crate) fn get_original_destination_addr(s: &TcpStream) -> io::Result<SocketAddr> {
    let socket = SockRef::from(s);
    // A dual-stack listener can accept IPv4 connections on an IPv6 socket.
    let addr = match socket.original_dst_v6() {
        Ok(addr) => addr,
        Err(e) => match e.raw_os_error() {
            Some(libc::ENOPROTOOPT | libc::ENOENT | libc::EOPNOTSUPP) => {
                socket.original_dst_v4()?
            }
            _ => return Err(e),
        },
    };
    addr.as_socket().ok_or_else(|| io::Error::new(
        io::ErrorKind::InvalidData, "unexpected original destination address family",
    ))
}
