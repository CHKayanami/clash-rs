use crate::runner::ListenerReady;
use crate::proxy::AnyStream;
use super::{
    datagram::UdpPacket,
    inbound::{InboundHandlerTrait, accept_with_backoff, listener_backoff},
};
use crate::{
    app::dispatcher::Dispatcher,
    proxy::utils::{
        ToCanonical, apply_tcp_socket_options, try_create_dualstack_socket,
    },
    session::{Network, Session, Type},
};

use async_trait::async_trait;
use clash_common::udp::{BatchReceiver, MAX_BATCH, enable_gro};
use socket2::{Socket, Type as SocketType};
use std::{
    io,
    mem::size_of_val,
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    sync::Arc,
    time::Duration,
};
use tokio::{net::{TcpListener, UdpSocket}, task::consume_budget, time::sleep};
use tracing::{debug, trace, warn};

pub struct TproxyInbound {
    addr: SocketAddr,
    udp: bool,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<u32>,
}

impl TproxyInbound {
    pub fn new(
        addr: SocketAddr,
        allow_lan: bool,
        udp: bool,
        dispatcher: Arc<Dispatcher>,
        fw_mark: Option<u32>,
    ) -> Self {
        if !allow_lan {
            warn!("tproxy {addr} ignores allow-lan; restrict access with firewall rules");
        }
        Self {
            addr,
            udp,
            dispatcher,
            fw_mark,
        }
    }
}

#[async_trait]
impl InboundHandlerTrait for TproxyInbound {
    fn handle_tcp(&self) -> bool {
        true
    }

    fn handle_udp(&self) -> bool {
        self.udp
    }

    async fn listen_tcp(&self, ready: ListenerReady) -> io::Result<()> {
        let listener = bind_tcp(self.addr)?;
        ready.notify();

        loop {
            let (socket, peer_addr) = accept_with_backoff(&listener, "tproxy").await;
            let src_addr = peer_addr.to_canonical();

            let orig_dst = match socket.local_addr() {
                Ok(addr) => addr.to_canonical(),
                Err(e) => {
                    warn!("tproxy failed to get local address for {src_addr}: {e}");
                    continue;
                }
            };

            let sess = Session {
                network: Network::Tcp,
                typ: Type::Tproxy,
                source: src_addr,
                destination: orig_dst.into(),
                so_mark: self.fw_mark,
                ..Default::default()
            };

            trace!("tproxy new tcp conn {}", sess);

            let dispatcher = self.dispatcher.clone();
            self.dispatcher.connections.spawn_connection(async move {
                dispatcher
                    .dispatch_stream(sess, AnyStream::Tcp(socket))
                    .await;
            });
        }
    }

    async fn listen_udp(&self, ready: ListenerReady) -> io::Result<()> {
        let listener = bind_udp(self.addr)?;
        ready.notify();

        handle_inbound_datagram(
            self.fw_mark,
            listener,
            self.dispatcher.clone(),
        )
        .await
    }
}

fn bind_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let (socket, _) = transparent_socket(addr, SocketType::STREAM)?;
    socket.set_reuse_address(true)?;
    // Set keepalive & TCP_NODELAY on the listener so accepted sockets inherit them.
    apply_tcp_socket_options(&socket)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;

    TcpListener::from_std(socket.into())
}

fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let (socket, dual_stack) = transparent_socket(addr, SocketType::DGRAM)?;
    socket.set_reuse_port(true)?;
    if let Err(error) = socket.set_recv_buffer_size(UDP_RECV_BUFFER_SIZE) {
        debug!(
            "TProxy UDP failed to set SO_RCVBUF to {UDP_RECV_BUFFER_SIZE}: {error}"
        );
    }
    if addr.is_ipv4() || dual_stack {
        enable_original_dst(&socket, libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR)?;
    }
    if addr.is_ipv6() {
        enable_original_dst(&socket, libc::IPPROTO_IPV6, libc::IPV6_RECVORIGDSTADDR)?;
    }
    socket.bind(&addr.into())?;

    let listener = UdpSocket::from_std(socket.into())?;
    if let Err(error) = enable_gro(&listener) {
        debug!("TProxy UDP GRO unavailable; using ordinary datagrams: {error}");
    }
    Ok(listener)
}

fn transparent_socket(addr: SocketAddr, kind: SocketType) -> io::Result<(Socket, bool)> {
    let (socket, dual_stack) = try_create_dualstack_socket(addr, kind)?;
    if addr.is_ipv4() || dual_stack {
        socket.set_ip_transparent_v4(true)?;
    }
    if addr.is_ipv6() {
        socket.set_ip_transparent_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    Ok((socket, dual_stack))
}

/// Target receive socket buffer size for high-throughput UDP/QUIC traffic.
const UDP_RECV_BUFFER_SIZE: usize = 8 << 20;

/// Pre-allocated batch vector capacity accommodating GRO-expanded datagrams.
const UDP_RECV_VEC_CAPACITY: usize = MAX_BATCH * 4;

/// Create an `IP_TRANSPARENT` UDP socket bound to `src` so the kernel builds
/// headers, computes checksums, and handles Path-MTU / fragmentation.
fn create_transparent_reply_socket(
    src: SocketAddr,
    fw_mark: Option<u32>,
) -> io::Result<UdpSocket> {
    let src = src.to_canonical();
    let (socket, _) = transparent_socket(src, SocketType::DGRAM)?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;

    if let Some(mark) = fw_mark {
        socket.set_mark(mark)?;
    }

    socket.bind(&src.into())?;

    UdpSocket::from_std(socket.into())
}

// A single ICMP error belongs to a datagram. Repeated errors still need
// backoff so a broken socket cannot occupy a worker indefinitely.
fn recv_delay(error: &io::Error, backoff: &mut Duration) -> Option<Duration> {
    match error.raw_os_error() {
        Some(libc::EBADF | libc::ENOTSOCK | libc::EINVAL) => return None,
        Some(libc::EINTR) => return Some(Duration::ZERO),
        _ => {}
    }
    let previous = *backoff;
    *backoff = listener_backoff(previous);
    if matches!(error.kind(), io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable | io::ErrorKind::TimedOut)
    {
        Some(previous)
    } else {
        Some(*backoff)
    }
}

async fn handle_inbound_datagram(
    fw_mark: Option<u32>,
    socket: UdpSocket,
    dispatcher: Arc<Dispatcher>,
) -> io::Result<()> {
    let sess = Session {
        network: Network::Udp,
        typ: Type::Tproxy,
        so_mark: fw_mark,
        ..Default::default()
    };

    dispatcher.dispatch_transparent_udp(sess, move |ingress| async move {
        let mut receiver = BatchReceiver::default();
        let mut packets = Vec::with_capacity(UDP_RECV_VEC_CAPACITY);
        let mut backoff = Duration::ZERO;

        loop {
            match receiver.recv_batch(&socket, &mut packets, MAX_BATCH).await {
                Ok(_) => backoff = Duration::ZERO,
                Err(e) => {
                    let Some(delay) = recv_delay(&e, &mut backoff) else {
                        warn!("tproxy UDP socket unusable: {e}");
                        break;
                    };
                    if !delay.is_zero() {
                        if delay < Duration::from_secs(1) {
                            warn!("tproxy UDP receive error: {e}, retrying in {delay:?}");
                        }
                        sleep(delay).await;
                    }
                    continue;
                }
            }
            let incoming = packets.drain(..)
                .filter(|(_, _, destination)| {
                    !destination.ip().is_multicast()
                        && !matches!(destination.ip(), IpAddr::V4(ip) if ip.is_broadcast())
                })
                .map(|(data, source, destination)| {
                    UdpPacket::new(data, source.into(), destination.into())
                });
            if !ingress.send_batch(incoming) {
                warn!("tproxy udp route queue closed");
                break;
            }
            consume_budget().await;
        }
    }, move |source| create_transparent_reply_socket(source, fw_mark)).await;

    // Keep the sibling TCP listener alive if UDP routing shuts down.
    Ok(())
}

fn enable_original_dst(socket: &Socket, level: i32, opt: i32) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let enable: libc::c_int = 1;

    // SAFETY: `fd` belongs to a live `Socket`, and `enable` is a valid
    // initialized `libc::c_int` matching the passed option length.
    unsafe {
        let ret = libc::setsockopt(
            fd,
            level,
            opt,
            &enable as *const _ as *const _,
            size_of_val(&enable) as libc::socklen_t,
        );

        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests;
