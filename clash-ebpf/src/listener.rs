use crate::netns::{DaeNs, NetNsError};
use crate::session::EbpfSession;
use crate::tcp_owners::TcpOwners;
use clash_common::udp::enable_gro;
use clash_ebpf_common::DAE_BYPASS_MARK;
use nix::sys::socket::{setsockopt, sockopt};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::sync::Arc;
use thiserror::Error;
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::debug;

#[derive(Error, Debug)]
pub enum ListenerError {
    #[error("Failed to bind transparent {protocol} listener on {addr}: {source}")]
    Bind {
        protocol: &'static str,
        addr: SocketAddr,
        source: io::Error,
    },
    #[error("NetNS error: {0}")]
    NetNs(#[from] NetNsError),
}

pub struct EbpfListener {
    pub(crate) owners: TcpOwners,
    tcp_listener_v4: TcpListener,
    tcp_listener_v6: Option<TcpListener>,
    udp_socket_v4: Arc<UdpSocket>,
    udp_socket_v6: Option<Arc<UdpSocket>>,
    dns_reply_socket_v4: Option<UdpSocket>,
    dns_reply_socket_v6: Option<UdpSocket>,
    ns: Arc<DaeNs>,
}

impl EbpfListener {
    /// Binds the transparent proxy TCP/UDP sockets inside the daens network namespace for IPv4 and IPv6.
    pub(crate) fn bind(
        ns: &Arc<DaeNs>, tproxy_port: u16, ipv6: bool,
    ) -> Result<Self, ListenerError> {
        let v4 = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), tproxy_port);
        let v6 = ipv6.then(|| SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), tproxy_port));
        ns.with_daens(|| {
            let tcp = |addr| Self::bind_tcp(addr).map_err(|source| ListenerError::Bind {
                protocol: "TCP", addr, source,
            });
            let udp = |addr| Self::bind_udp(addr).map(Arc::new)
                .map_err(|source| ListenerError::Bind { protocol: "UDP", addr, source });
            Ok(Self {
                owners: TcpOwners::default(),
                tcp_listener_v4: tcp(v4)?,
                tcp_listener_v6: v6.map(tcp).transpose()?,
                udp_socket_v4: udp(v4)?,
                udp_socket_v6: v6.map(udp).transpose()?,
                dns_reply_socket_v4: Self::dns_socket(Ipv4Addr::UNSPECIFIED.into()),
                dns_reply_socket_v6: v6.and_then(|addr| Self::dns_socket(addr.ip())),
                ns: ns.clone(),
            })
        })?
    }

    fn transparent_socket(addr: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
        let socket = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
        socket.set_nonblocking(true)?;
        socket.set_cloexec(true)?;
        socket.set_reuse_address(true)?;
        if addr.is_ipv4() {
            socket.set_ip_transparent_v4(true)?;
        } else {
            socket.set_only_v6(true)?;
            socket.set_ip_transparent_v6(true)?;
        }
        Ok(socket)
    }

    fn bind_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        let socket = Self::transparent_socket(addr, Type::STREAM, Protocol::TCP)?;
        socket.set_tcp_nodelay(true)?;
        let _ = setsockopt(&socket, sockopt::Mark, &DAE_BYPASS_MARK);
        socket.bind(&addr.into())?;
        socket.listen(1024)?;
        TcpListener::from_std(socket.into())
    }

    fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
        let socket = Self::transparent_socket(addr, Type::DGRAM, Protocol::UDP)?;
        let _ = socket.set_recv_buffer_size(8 << 20);
        let _ = socket.set_reuse_port(true);
        if addr.is_ipv4() {
            setsockopt(&socket, sockopt::Ipv4OrigDstAddr, &true)?;
            let _ = setsockopt(&socket, sockopt::Ipv4PacketInfo, &true);
        } else {
            setsockopt(&socket, sockopt::Ipv6OrigDstAddr, &true)?;
            let _ = setsockopt(&socket, sockopt::Ipv6RecvPacketInfo, &true);
        }
        let _ = setsockopt(&socket, sockopt::Mark, &DAE_BYPASS_MARK);
        socket.bind(&addr.into())?;
        let socket = UdpSocket::from_std(socket.into())?;
        if let Err(error) = enable_gro(&socket) {
            debug!("eBPF UDP GRO unavailable on {addr}: {error}");
        }
        Ok(socket)
    }

    // Called inside daens. A failed wildcard bind still permits per-address replies.
    fn dns_socket(ip: IpAddr) -> Option<UdpSocket> {
        Self::bind_reply_socket(SocketAddr::new(ip, 53)).map_err(|e| {
            debug!("DNS reply socket for {ip} unavailable, using per-address bind: {e}");
        }).ok()
    }

    /// Sends a DNS reply datagram to `dst` with `src` (the original destination DNS server) as the source address
    /// via pktinfo ancillary data on the cached transparent socket bound to port 53.
    pub async fn send_dns_reply(
        &self,
        data: &[u8],
        src: SocketAddr,
        dst: SocketAddr,
    ) -> io::Result<usize> {
        let cached = if src.is_ipv6() {
            &self.dns_reply_socket_v6
        } else {
            &self.dns_reply_socket_v4
        };
        if let Some(socket) = cached.as_ref().filter(|_| src.port() == 53) {
            match socket.async_io(Interest::WRITABLE, || {
                sendmsg_with_src(socket.as_raw_fd(), data, src.ip(), 0, dst)
            }).await {
                Ok(n) => return Ok(n),
                Err(e) => debug!("cached DNS reply failed, retrying with source bind: {e}"),
            }
        }

        let fallback_sock = self.create_reply_socket(src)?;
        fallback_sock.send_to(data, dst).await
    }

    /// Creates a transparent UDP socket inside daens bound to `original_dst` for replying to clients.
    /// This ensures DNS (port 53) and proxied UDP replies preserve the source address the client queried.
    pub fn create_reply_socket(&self, original_dst: SocketAddr) -> io::Result<UdpSocket> {
        self.ns.with_daens(|| Self::bind_reply_socket(original_dst))
            .map_err(io::Error::other)?
    }

    fn bind_reply_socket(original_dst: SocketAddr) -> io::Result<UdpSocket> {
        let socket = Self::transparent_socket(original_dst, Type::DGRAM, Protocol::UDP)?;
        let _ = socket.set_reuse_port(true);
        socket.bind(&original_dst.into())?;
        UdpSocket::from_std(socket.into())
    }

    /// Socket order matches LISTEN_SOCKET_MAP keys.
    pub(crate) fn socket_fds(&self) -> [Option<BorrowedFd<'_>>; 4] {
        [
            Some(self.tcp_listener_v4.as_fd()),
            self.tcp_listener_v6.as_ref().map(AsFd::as_fd),
            Some(self.udp_socket_v4.as_fd()),
            self.udp_socket_v6.as_ref().map(AsFd::as_fd),
        ]
    }

    /// Accepts the next incoming transparent TCP connection (IPv4 or IPv6) and extracts its session info.
    pub async fn accept_tcp(&self) -> io::Result<(TcpStream, EbpfSession)> {
        let (stream, src_addr) = if let Some(v6) = &self.tcp_listener_v6 {
            tokio::select! {
                res = self.tcp_listener_v4.accept() => res?,
                res = v6.accept() => res?,
            }
        } else {
            self.tcp_listener_v4.accept().await?
        };

        // Clear inherited SO_MARK on accepted socket (honk parity)
        let _ = setsockopt(&stream, sockopt::Mark, &0u32);
        // sk_lookup selects the listener without rewriting the destination
        // tuple. The accepted socket's local endpoint is the original target.
        let dst_addr = stream.local_addr()?;

        let session = EbpfSession {
            _lease: self.owners.acquire(src_addr, dst_addr),
            source: src_addr,
            destination: dst_addr,
        };

        debug!(
            "eBPF TCP transparent connection: {} -> {}",
            src_addr, dst_addr
        );
        Ok((stream, session))
    }

    pub fn udp_socket_v4(&self) -> Arc<UdpSocket> {
        self.udp_socket_v4.clone()
    }

    pub fn udp_socket_v6(&self) -> Option<Arc<UdpSocket>> {
        self.udp_socket_v6.clone()
    }
}

fn sendmsg_with_src(
    fd: RawFd,
    data: &[u8],
    src_ip: IpAddr,
    src_ifindex: u32,
    dst: SocketAddr,
) -> io::Result<usize> {
    let dst_addr = SockAddr::from(dst);
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };

    #[repr(C)]
    struct CmsgStorage {
        _alignment: [libc::cmsghdr; 0],
        bytes: [u8; 128],
    }

    let mut cmsg_buf = CmsgStorage {
        _alignment: [],
        bytes: [0u8; 128],
    };

    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = dst_addr.as_ptr() as *mut libc::c_void;
    msg.msg_namelen = dst_addr.len();
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.bytes.as_mut_ptr() as *mut libc::c_void;

    let payload_len = match src_ip {
        IpAddr::V4(_) => size_of::<libc::in_pktinfo>(),
        IpAddr::V6(_) => size_of::<libc::in6_pktinfo>(),
    };
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(payload_len as _) } as _;

    unsafe {
        let hdr = libc::CMSG_FIRSTHDR(&msg);
        if hdr.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pktinfo cmsg buffer too small",
            ));
        }
        match src_ip {
            IpAddr::V4(ip) => {
                (*hdr).cmsg_level = libc::IPPROTO_IP;
                (*hdr).cmsg_type = libc::IP_PKTINFO;
                (*hdr).cmsg_len = libc::CMSG_LEN(payload_len as _) as _;
                let pktinfo = libc::CMSG_DATA(hdr) as *mut libc::in_pktinfo;
                (*pktinfo).ipi_ifindex = src_ifindex as libc::c_int;
                (*pktinfo).ipi_spec_dst = libc::in_addr {
                    s_addr: u32::from(ip).to_be(),
                };
                (*pktinfo).ipi_addr = libc::in_addr { s_addr: 0 };
            }
            IpAddr::V6(ip) => {
                (*hdr).cmsg_level = libc::IPPROTO_IPV6;
                (*hdr).cmsg_type = libc::IPV6_PKTINFO;
                (*hdr).cmsg_len = libc::CMSG_LEN(payload_len as _) as _;
                let pktinfo = libc::CMSG_DATA(hdr) as *mut libc::in6_pktinfo;
                (*pktinfo).ipi6_addr = libc::in6_addr {
                    s6_addr: ip.octets(),
                };
                (*pktinfo).ipi6_ifindex = src_ifindex;
            }
        }
        let n = libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::NlSock;
    use std::time::Duration;
    use tokio::time::timeout;

    #[tokio::test]
    #[ignore = "requires root, network namespaces and IPv6"]
    async fn ipv6_bind_failure_reports_protocol_and_address() {
        let ns = Arc::new(DaeNs::new().unwrap());
        let addr = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 12345);
        let _occupied = ns.with_daens(|| EbpfListener::bind_tcp(addr)).unwrap().unwrap();
        let Err(error) = EbpfListener::bind(&ns, addr.port(), true) else {
            panic!("duplicate IPv6 listener succeeded");
        };
        assert!(matches!(error, ListenerError::Bind {
            protocol: "TCP", addr: failed, ..
        } if failed == addr));
        let v4 = EbpfListener::bind(&ns, addr.port(), false).unwrap();
        assert!(v4.socket_fds()[1].is_none());
        assert!(v4.udp_socket_v6().is_none());
    }

    #[tokio::test]
    #[ignore = "requires root, network namespaces and IPv6"]
    async fn dns_replies_preserve_source_with_and_without_cached_sockets() {
        let ns = Arc::new(DaeNs::new().unwrap());
        ns.with_daens(|| {
            let mut nl = NlSock::new().unwrap();
            let (lo, _) = nl.get_link("lo").unwrap();
            nl.set_link_up(lo, true).unwrap();
        }).unwrap();
        let mut listener = EbpfListener::bind(&ns, 12345, true).unwrap();
        assert!(listener.dns_reply_socket_v4.is_some());
        assert!(listener.dns_reply_socket_v6.is_some());
        for cached in [true, false] {
            if !cached {
                listener.dns_reply_socket_v4 = None;
                listener.dns_reply_socket_v6 = None;
            }
            for addr in ["127.0.0.1:53", "[::1]:53"] {
                let src: SocketAddr = addr.parse().unwrap();
                let client = ns.with_daens(|| {
                    EbpfListener::bind_reply_socket(SocketAddr::new(src.ip(), 0))
                }).unwrap().unwrap();
                let dst = client.local_addr().unwrap();
                listener.send_dns_reply(b"reply", src, dst).await.unwrap();
                let mut buf = [0; 16];
                let (n, peer) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                    .await.unwrap().unwrap();
                assert_eq!(peer, src);
                assert_eq!(&buf[..n], b"reply");
            }
        }
    }
}
