use crate::netns::{DaeNs, NetNsError};
use crate::session::EbpfSession;
use crate::tcp_owners::TcpOwners;
use clash_common::udp::enable_gro;
use clash_ebpf_common::DAE_BYPASS_MARK;
use nix::sys::socket::{setsockopt, sockopt};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use thiserror::Error;
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::{debug, info, warn};

#[derive(Error, Debug)]
pub enum ListenerError {
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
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
    pub(crate) fn bind(ns: &DaeNs, tproxy_port: u16) -> Result<Self, ListenerError> {
        let ns_clone = Arc::new(ns.try_clone()?);
        ns.with_daens(|| -> io::Result<Self> {
            // 1. TCP IPv4 Transparent Listener
            let tcp_sock_v4 = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            tcp_sock_v4.set_nonblocking(true)?;
            tcp_sock_v4.set_cloexec(true)?;
            tcp_sock_v4.set_reuse_address(true)?;
            tcp_sock_v4.set_tcp_nodelay(true)?;
            tcp_sock_v4.set_ip_transparent_v4(true)?;
            let _ = setsockopt(&tcp_sock_v4, sockopt::Mark, &DAE_BYPASS_MARK);
            let addr_v4 =
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, tproxy_port));
            tcp_sock_v4.bind(&addr_v4.into())?;
            tcp_sock_v4.listen(1024)?;
            let tcp_listener_v4 = TcpListener::from_std(tcp_sock_v4.into())?;

            // 2. TCP IPv6 Transparent Listener (Optional)
            let tcp_listener_v6 = match (|| -> io::Result<TcpListener> {
                let tcp_sock_v6 = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
                tcp_sock_v6.set_nonblocking(true)?;
                tcp_sock_v6.set_cloexec(true)?;
                tcp_sock_v6.set_reuse_address(true)?;
                tcp_sock_v6.set_only_v6(true)?;
                tcp_sock_v6.set_tcp_nodelay(true)?;
                tcp_sock_v6.set_ip_transparent_v6(true)?;
                let _ = setsockopt(&tcp_sock_v6, sockopt::Mark, &DAE_BYPASS_MARK);
                let addr_v6 = SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::UNSPECIFIED,
                    tproxy_port,
                    0,
                    0,
                ));
                tcp_sock_v6.bind(&addr_v6.into())?;
                tcp_sock_v6.listen(1024)?;
                TcpListener::from_std(tcp_sock_v6.into())
            })() {
                Ok(l) => {
                    info!(
                        "Bound TCP IPv6 transparent listener on port {}",
                        tproxy_port
                    );
                    Some(l)
                }
                Err(e) => {
                    warn!("Failed to bind TCP IPv6 transparent listener: {e}");
                    None
                }
            };

            // 3. UDP IPv4 Transparent Listener
            let udp_sock_v4 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            udp_sock_v4.set_nonblocking(true)?;
            udp_sock_v4.set_cloexec(true)?;
            udp_sock_v4.set_reuse_address(true)?;
            let _ = udp_sock_v4.set_recv_buffer_size(8 << 20);
            let _ = udp_sock_v4.set_reuse_port(true);
            udp_sock_v4.set_ip_transparent_v4(true)?;
            setsockopt(&udp_sock_v4, sockopt::Ipv4OrigDstAddr, &true)?;
            let _ = setsockopt(&udp_sock_v4, sockopt::Ipv4PacketInfo, &true);
            let _ = setsockopt(&udp_sock_v4, sockopt::Mark, &DAE_BYPASS_MARK);
            let udp_addr_v4 =
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, tproxy_port));
            udp_sock_v4.bind(&udp_addr_v4.into())?;
            let udp_socket_v4 = UdpSocket::from_std(udp_sock_v4.into())?;
            if let Err(error) = enable_gro(&udp_socket_v4) {
                debug!("eBPF IPv4 UDP GRO unavailable: {error}");
            }

            // 4. UDP IPv6 Transparent Listener (Optional)
            let udp_socket_v6 = match (|| -> io::Result<UdpSocket> {
                let udp_sock_v6 = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
                udp_sock_v6.set_nonblocking(true)?;
                udp_sock_v6.set_cloexec(true)?;
                udp_sock_v6.set_reuse_address(true)?;
                udp_sock_v6.set_only_v6(true)?;
                let _ = udp_sock_v6.set_recv_buffer_size(8 << 20);
                let _ = udp_sock_v6.set_reuse_port(true);
                udp_sock_v6.set_ip_transparent_v6(true)?;
                setsockopt(&udp_sock_v6, sockopt::Ipv6OrigDstAddr, &true)?;
                let _ = setsockopt(&udp_sock_v6, sockopt::Ipv6RecvPacketInfo, &true);
                let _ = setsockopt(&udp_sock_v6, sockopt::Mark, &DAE_BYPASS_MARK);
                let udp_addr_v6 = SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::UNSPECIFIED,
                    tproxy_port,
                    0,
                    0,
                ));
                udp_sock_v6.bind(&udp_addr_v6.into())?;
                let socket = UdpSocket::from_std(udp_sock_v6.into())?;
                if let Err(error) = enable_gro(&socket) {
                    debug!("eBPF IPv6 UDP GRO unavailable: {error}");
                }
                Ok(socket)
            })() {
                Ok(s) => {
                    info!(
                        "Bound UDP IPv6 transparent listener on port {}",
                        tproxy_port
                    );
                    Some(s)
                }
                Err(e) => {
                    warn!("Failed to bind UDP IPv6 transparent listener: {e}");
                    None
                }
            };

            Ok(Self {
                owners: TcpOwners::default(),
                tcp_listener_v4,
                tcp_listener_v6,
                udp_socket_v4: Arc::new(udp_socket_v4),
                udp_socket_v6: udp_socket_v6.map(Arc::new),
                dns_reply_socket_v4: Self::dns_socket(Ipv4Addr::UNSPECIFIED.into()),
                dns_reply_socket_v6: Self::dns_socket(Ipv6Addr::UNSPECIFIED.into()),
                ns: ns_clone,
            })
        })?
        .map_err(ListenerError::Io)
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
        let domain = if original_dst.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;
        socket.set_cloexec(true)?;
        socket.set_reuse_address(true)?;
        let _ = socket.set_reuse_port(true);
        if original_dst.is_ipv4() {
            socket.set_ip_transparent_v4(true)?;
        } else {
            socket.set_only_v6(true)?;
            socket.set_ip_transparent_v6(true)?;
        }
        socket.bind(&original_dst.into())?;

        let udp_std: std::net::UdpSocket = socket.into();
        UdpSocket::from_std(udp_std)
    }

    /// Returns the raw file descriptor of the TCP IPv4 listener socket.
    pub(crate) fn tcp_v4_raw_fd(&self) -> RawFd {
        self.tcp_listener_v4.as_raw_fd()
    }

    /// Returns the raw file descriptor of the TCP IPv6 listener socket.
    pub(crate) fn tcp_v6_raw_fd(&self) -> Option<RawFd> {
        self.tcp_listener_v6.as_ref().map(|l| l.as_raw_fd())
    }

    /// Returns the raw file descriptor of the UDP IPv4 socket.
    pub(crate) fn udp_v4_raw_fd(&self) -> RawFd {
        self.udp_socket_v4.as_raw_fd()
    }

    /// Returns the raw file descriptor of the UDP IPv6 socket.
    pub(crate) fn udp_v6_raw_fd(&self) -> Option<RawFd> {
        self.udp_socket_v6.as_ref().map(|s| s.as_raw_fd())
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
    async fn dns_replies_preserve_source_with_and_without_cached_sockets() {
        let ns = DaeNs::new().unwrap();
        ns.with_daens(|| {
            let mut nl = NlSock::new().unwrap();
            let (lo, _) = nl.get_link("lo").unwrap();
            nl.set_link_up(lo, true).unwrap();
        }).unwrap();
        let mut listener = EbpfListener::bind(&ns, 12345).unwrap();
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
