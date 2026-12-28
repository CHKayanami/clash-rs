use super::{
    platform::must_bind_socket_on_interface,
    tcp_metrics::{HandshakeMetrics, read_tcp_handshake_metrics},
};
#[cfg(target_os = "android")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "android")]
use crate::android::protect_socket;
#[cfg(target_os = "linux")]
use crate::app::net::get_tun_somark;
use crate::{
    app::{
        dns::ThreadSafeDNSResolver,
        net::{OutboundInterface, tcp_keepalive_config},
    },
    proxy::AnyStream,
};

use crate::config::def::TcpKeepaliveConfig;
use futures::io;
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};

use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    time::timeout,
};
use tokio_tfo::TfoStream;
use tracing::{debug, error, instrument, trace};

/// Connection Attempt Delay for Happy Eyeballs.
/// Set to 1s to comfortably accommodate global cross-border proxy server RTTs
/// while still eliminating the 10s blackhole timeout.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_secs(1);

pub fn apply_tcp_socket_options(socket: &Socket) -> std::io::Result<()> {
    #[cfg(not(target_os = "windows"))]
    {
        socket.set_tcp_keepalive(
            &TcpKeepalive::new()
                .with_time(Duration::from_secs(10))
                .with_interval(Duration::from_secs(1))
                .with_retries(3),
        )?;
    }
    #[cfg(target_os = "windows")]
    {
        socket.set_tcp_keepalive(
            &TcpKeepalive::new()
                .with_time(Duration::from_secs(10))
                .with_interval(Duration::from_secs(1)),
        )?;
    }
    // Disable Nagle's algorithm so that small writes (e.g. HTTP response
    // headers arriving from the proxy side) are forwarded to the client
    // immediately without waiting for a full TCP segment.
    socket.set_tcp_nodelay(true)
}

pub fn apply_tcp_options(s: &TcpStream) -> std::io::Result<()> {
    let sock_ref = SockRef::from(s);
    apply_tcp_socket_options(&sock_ref)
}

#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn resolve_so_mark(so_mark: Option<u32>) -> Option<u32> {
    so_mark.or_else(get_tun_somark)
}

fn configure_tcp_keepalive(
    socket: &Socket,
    config: TcpKeepaliveConfig,
) -> io::Result<()> {
    if config.disable_keep_alive {
        return socket.set_keepalive(false);
    }
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(config.keep_alive_idle.get().into()))
        .with_interval(Duration::from_secs(config.keep_alive_interval.get().into()));
    #[cfg(not(target_os = "windows"))]
    let keepalive = keepalive.with_retries(3);
    socket.set_tcp_keepalive(&keepalive)
}

/// Returns true when binding a specific local port failed because the port or
/// local address is currently in use or unavailable.
pub fn is_local_bind_conflict(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::AddrNotAvailable
    )
}

/// Discover the OS-selected local source IP for reaching `endpoint` without
/// sending any network packets (UDP `connect()` route lookup).
pub fn resolve_local_ip_for_target(
    endpoint: SocketAddr,
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<IpAddr> {
    let domain = Domain::for_address(endpoint);
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    #[cfg(target_os = "android")]
    protect_socket(socket.as_raw_fd())?;
    if !cfg!(target_os = "android")
        && let Some(iface) = iface
        && !endpoint.ip().is_loopback()
    {
        must_bind_socket_on_interface(&socket, iface, domain)?;
    }
    #[cfg(not(target_os = "android"))]
    #[cfg(target_os = "linux")]
    if let Some(so_mark) = resolve_so_mark(so_mark) {
        socket.set_mark(so_mark)?;
    }
    socket.connect(&endpoint.into())?;
    let local = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| std::io::Error::other("non-IP local address"))?;
    Ok(local.ip())
}

/// Disable Linux automatic random IPv6 Flow Label generation on a socket so
/// backbone IPv6 ECMP routers hash deterministically on the 4-tuple.
#[cfg(target_os = "linux")]
fn disable_ipv6_autoflowlabel_on_socket(socket: &Socket) {
    use std::os::fd::AsRawFd;

    let val: libc::c_int = 0;
    // SAFETY: `socket.as_raw_fd()` is a live IPv6 socket fd for the duration
    // of this call and `val` points to a valid `c_int` with matching length.
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_AUTOFLOWLABEL,
            (&val as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        debug!("failed to set IPV6_AUTOFLOWLABEL=0 on ECMP IPv6 socket: {err}");
    }
}

/// Create and configure a `TcpSocket` with interface binding, optional local
/// source address/port binding, keepalive, nodelay, and optional Linux
/// `IPV6_AUTOFLOWLABEL=0`.
pub fn prepare_tcp_socket_with_local_addr(
    endpoint: SocketAddr,
    local_addr: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    disable_ipv6_autoflowlabel: bool,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<TcpSocket> {
    let (domain, protocol) = match endpoint {
        SocketAddr::V4(_) => (Domain::IPV4, Protocol::TCP),
        SocketAddr::V6(_) => (Domain::IPV6, Protocol::TCP),
    };

    let socket = Socket::new(domain, Type::STREAM, Some(protocol))?;
    #[cfg(target_os = "android")]
    protect_socket(socket.as_raw_fd())?;
    trace!("created tcp socket for {}", endpoint);

    // 接口绑定与策略路由
    if !cfg!(target_os = "android")
        && let Some(iface) = iface
        && !endpoint.ip().is_loopback()
    {
        must_bind_socket_on_interface(&socket, iface, domain)?;
    }

    #[cfg(not(target_os = "android"))]
    #[cfg(target_os = "linux")]
    if let Some(so_mark) = resolve_so_mark(so_mark) {
        socket.set_mark(so_mark)?;
    }

    #[cfg(target_os = "linux")]
    if disable_ipv6_autoflowlabel && endpoint.is_ipv6() {
        disable_ipv6_autoflowlabel_on_socket(&socket);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = disable_ipv6_autoflowlabel;

    if let Some(local) = local_addr {
        // Windows reports WSAEACCES instead of WSAEADDRINUSE on conflicts
        // with a listening socket when SO_REUSEADDR is enabled.
        #[cfg(not(windows))]
        socket.set_reuse_address(true)?;
        socket.bind(&local.into())?;
    }

    let config = tcp_keepalive_config();
    configure_tcp_keepalive(&socket, config)?;
    socket.set_tcp_nodelay(true)?;
    socket.set_nonblocking(true)?;

    Ok(TcpSocket::from_std_stream(socket.into()))
}

async fn connect_tcp_socket(
    tokio_socket: TcpSocket,
    endpoint: SocketAddr,
    tfo: bool,
    connect_timeout: Duration,
    collect_metrics: bool,
) -> std::io::Result<(AnyStream, Option<HandshakeMetrics>)> {
    if connect_timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "tcp connection timed out",
        ));
    }

    if tfo {
        trace!(
            "[TCP Outbound] Initiating TCP Fast Open (TFO) to {}",
            endpoint
        );

        match timeout(
            connect_timeout,
            TfoStream::connect_with_socket(tokio_socket, endpoint),
        )
        .await
        {
            Ok(Ok(tfo_stream)) => Ok((AnyStream::new(tfo_stream), None)),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TFO connection timed out",
            )),
        }
    } else {
        trace!(
            "[TCP Outbound] Initiating standard TCP connection to {}",
            endpoint
        );

        let started = collect_metrics.then(Instant::now);
        match timeout(connect_timeout, tokio_socket.connect(endpoint)).await {
            Ok(Ok(tcp_stream)) => {
                let metrics = started.map(|s| {
                    read_tcp_handshake_metrics(&tcp_stream, s.elapsed())
                });
                Ok((AnyStream::Tcp(tcp_stream), metrics))
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "standard tcp connection timed out",
            )),
        }
    }
}

/// Dial TCP with an optional local source address/port and collect TCP
/// handshake RTT / retransmission metrics for ECMP probing and business paths.
pub async fn new_tcp_stream_with_metrics(
    endpoint: SocketAddr,
    local_addr: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    tfo: bool,
    connect_timeout: Duration,
    disable_ipv6_autoflowlabel: bool,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<(AnyStream, Option<HandshakeMetrics>)> {
    let tokio_socket = prepare_tcp_socket_with_local_addr(
        endpoint,
        local_addr,
        iface,
        disable_ipv6_autoflowlabel,
        #[cfg(target_os = "linux")]
        so_mark,
    )?;

    connect_tcp_socket(tokio_socket, endpoint, tfo, connect_timeout, true).await
}

#[instrument(skip(so_mark))]
pub async fn new_tcp_stream(
    endpoint: SocketAddr,
    iface: Option<&OutboundInterface>,
    tfo: bool,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<AnyStream> {
    let tokio_socket = prepare_tcp_socket_with_local_addr(
        endpoint,
        None,
        iface,
        false,
        #[cfg(target_os = "linux")]
        so_mark,
    )?;

    let (stream, _) =
        connect_tcp_socket(tokio_socket, endpoint, tfo, Duration::from_secs(10), false)
            .await?;
    Ok(stream)
}

/// Generic Happy Eyeballs (RFC 8305) dual-stack racer returning an arbitrary
/// success/error payload so callers (such as ECMP) can commit terminal metrics
/// only once for the winning or final attempt.
pub async fn race_happy_eyeballs_result<T, E, F, Fut>(
    primary: SocketAddr,
    secondary: Option<SocketAddr>,
    mut dial_fn: F,
) -> Result<T, E>
where
    E: std::fmt::Display,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let Some(secondary) = secondary else {
        return dial_fn(primary).await;
    };

    let primary_dial = dial_fn(primary);
    tokio::pin!(primary_dial);

    tokio::select! {
        res = &mut primary_dial => {
            match res {
                Ok(stream) => return Ok(stream),
                Err(e) => {
                    debug!("primary connect to {primary} failed ({e}), falling back to {secondary}");
                    return dial_fn(secondary).await;
                }
            }
        }
        _ = tokio::time::sleep(HAPPY_EYEBALLS_DELAY) => {
            debug!("primary connect to {primary} delayed past {HAPPY_EYEBALLS_DELAY:?}, racing {secondary}");
        }
    }

    let secondary_dial = dial_fn(secondary);
    tokio::pin!(secondary_dial);

    tokio::select! {
        res_primary = &mut primary_dial => {
            match res_primary {
                Ok(stream) => Ok(stream),
                Err(err_primary) => {
                    debug!("primary connect to {primary} failed ({err_primary}), waiting for {secondary}");
                    secondary_dial.await
                }
            }
        }
        res_secondary = &mut secondary_dial => {
            match res_secondary {
                Ok(stream) => Ok(stream),
                Err(err_secondary) => {
                    debug!("secondary connect to {secondary} failed ({err_secondary}), waiting for {primary}");
                    primary_dial.await
                }
            }
        }
    }
}

/// Generic Happy Eyeballs (RFC 8305) dual-stack racer for `AnyStream`.
pub async fn race_happy_eyeballs<F, Fut>(
    primary: SocketAddr,
    secondary: Option<SocketAddr>,
    dial_fn: F,
) -> std::io::Result<AnyStream>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = std::io::Result<AnyStream>>,
{
    race_happy_eyeballs_result(primary, secondary, dial_fn).await
}

/// Dial TCP with Happy Eyeballs (RFC 8305) dual-stack fast fallback.
///
/// If `host` is an IP literal, dials directly.
/// If `host` is a domain name, resolves both IPv6 and IPv4 in parallel.
/// If both families are available, attempts IPv6 first with a Connection
/// Attempt Delay, then races IPv4 concurrently, eliminating the 10s timeout
/// stall when IPv6 has a routing black hole.
pub async fn dial_tcp_with_happy_eyeballs(
    host: &str,
    port: u16,
    resolver: &ThreadSafeDNSResolver,
    iface: Option<&OutboundInterface>,
    tfo: bool,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<AnyStream> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return new_tcp_stream(
            SocketAddr::new(ip, port),
            iface,
            tfo,
            #[cfg(target_os = "linux")]
            so_mark,
        )
        .await;
    }

    let (v6_res, v4_res) = tokio::join!(
        resolver.resolve_v6(host, false),
        resolver.resolve_v4(host, false),
    );

    let v6_ip = v6_res.ok().flatten().map(IpAddr::V6);
    let v4_ip = v4_res.ok().flatten().map(IpAddr::V4);

    let (primary, secondary) = match (v6_ip, v4_ip) {
        (Some(v6), Some(v4)) => {
            (SocketAddr::new(v6, port), Some(SocketAddr::new(v4, port)))
        }
        (Some(v6), None) => (SocketAddr::new(v6, port), None),
        (None, Some(v4)) => (SocketAddr::new(v4, port), None),
        (None, None) => {
            return Err(std::io::Error::other(format!("no dns result for {host}")));
        }
    };

    race_happy_eyeballs(primary, secondary, |addr| {
        new_tcp_stream(
            addr,
            iface,
            tfo,
            #[cfg(target_os = "linux")]
            so_mark,
        )
    })
    .await
}

#[instrument(skip(so_mark))]
pub async fn new_udp_socket(
    src: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
    // Optional family hint for the socket.
    // If not provided, the family will be determined based on the source
    // address or interface.
    family_hint: Option<std::net::SocketAddr>,
) -> std::io::Result<UdpSocket> {
    // Determine the socket family based on the source address or interface
    // logic:
    // - If family_hint is provided, use it.
    // - If src is provided and is IPv6, use IPv6.
    // - If iface is provided and is IPv6, use IPv6.
    // - Otherwise, default to IPv4.
    let (socket, family) = match (family_hint, src, iface) {
        (Some(family_hint), ..) => {
            let domain = socket2::Domain::for_address(family_hint);
            (
                socket2::Socket::new(domain, socket2::Type::DGRAM, None)?,
                domain,
            )
        }
        (None, Some(src), _) if src.is_ipv6() => (
            try_create_dualstack_socket(src, socket2::Type::DGRAM)?.0,
            socket2::Domain::IPV6,
        ),
        (None, _, Some(iface)) if iface.addr_v6.is_some() => (
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)?,
            socket2::Domain::IPV6,
        ),
        _ => (
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?,
            socket2::Domain::IPV4,
        ),
    };
    #[cfg(target_os = "android")]
    {
        protect_socket(socket.as_raw_fd())?;
        let bind_addr = src.unwrap_or_else(|| {
            if family == Domain::IPV6 {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            }
        });
        socket.bind(&bind_addr.into())?;
    }
    debug!("created udp socket");

    if !cfg!(target_os = "android") {
        // Skip interface binding for loopback destinations — binding a socket
        // to an outbound interface prevents reaching localhost addresses.
        let dst_is_loopback =
            family_hint.map(|a| a.ip().is_loopback()).unwrap_or(false);
        match (src, iface) {
            (_, Some(iface)) if !dst_is_loopback => {
                must_bind_socket_on_interface(&socket, iface, family).inspect_err(
                    |x| {
                        error!("failed to bind socket to interface: {}", x);
                    },
                )?;
                // binding is not necessary for linux but is required on windows
                // Without binding local_addr can't be obtained by system call
                // which is required on quinn.
                #[cfg(target_os = "windows")]
                if let Some(addr) = src {
                    socket.bind(&socket2::SockAddr::from(addr))?;
                }

                trace!(iface = ?iface, "udp socket bound: {socket:?}");
            }
            (Some(src), _) => {
                // Either no interface, or destination is loopback (skip iface
                // binding so localhost is reachable).
                socket.bind(&src.into())?;
                trace!(src = ?src, "udp socket bound: {socket:?}");
            }
            (None, _) => {
                // On Windows, UDP sockets must be bound to get a valid local_addr
                // which is required for some operations (e.g., quinn/QUIC)
                #[cfg(target_os = "windows")]
                {
                    let bind_addr = match family {
                        socket2::Domain::IPV4 => {
                            "0.0.0.0:0".parse::<SocketAddr>().unwrap()
                        }
                        socket2::Domain::IPV6 => {
                            "[::]:0".parse::<SocketAddr>().unwrap()
                        }
                        _ => "0.0.0.0:0".parse::<SocketAddr>().unwrap(),
                    };
                    socket.bind(&socket2::SockAddr::from(bind_addr))?;
                    trace!(addr = ?bind_addr, "udp socket bound to default address on Windows: {socket:?}");
                }
                #[cfg(not(target_os = "windows"))]
                trace!("udp socket not bound to any specific address: {socket:?}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    if let Some(so_mark) = resolve_so_mark(so_mark) {
        socket.set_mark(so_mark)?;
    }

    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;

    UdpSocket::from_std(socket.into())
}

/// Convert ipv6 mapped ipv4 address back to ipv4. Other address remain
/// unchanged. e.g. ::ffff:127.0.0.1 -> 127.0.0.1
pub trait ToCanonical {
    fn to_canonical(self) -> SocketAddr;
}

impl ToCanonical for SocketAddr {
    fn to_canonical(mut self) -> SocketAddr {
        self.set_ip(self.ip().to_canonical());
        self
    }
}

/// Create dualstack socket if it can
/// If failed, fallback to single stack silently
pub fn try_create_dualstack_socket(
    addr: SocketAddr,
    tcp_or_udp: socket2::Type,
) -> std::io::Result<(socket2::Socket, bool)> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let mut dualstack = false;
    let socket = socket2::Socket::new(domain, tcp_or_udp, None)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        if let Err(e) = socket.set_only_v6(false) {
            // If setting dualstack fails, fallback to single stack
            tracing::warn!(
                "dualstack not supported, falling back to ipv6 only: {e}"
            );
        } else {
            dualstack = true;
        }
    };
    Ok((socket, dualstack))
}

/// ECMP needs both an interface and an explicit source port on every platform.
pub(crate) fn bind_quic_socket(
    addr: SocketAddr,
    iface: Option<&OutboundInterface>,
    _disable_autoflowlabel: bool,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> io::Result<StdUdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
    #[cfg(target_os = "linux")]
    if addr.is_ipv6() && _disable_autoflowlabel {
        disable_ipv6_autoflowlabel_on_socket(&socket);
    }
    bind_std_udp_socket(
        socket, addr, iface,
        #[cfg(target_os = "linux")]
        so_mark,
    )
}

fn configure_and_bind_udp_socket(
    socket: Socket,
    bind_addr: SocketAddr,
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> io::Result<UdpSocket> {
    let socket = bind_std_udp_socket(
        socket, bind_addr, iface,
        #[cfg(target_os = "linux")]
        so_mark,
    )?;
    socket.set_broadcast(true)?;
    UdpSocket::from_std(socket)
}

fn bind_std_udp_socket(
    socket: Socket,
    bind_addr: SocketAddr,
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> io::Result<StdUdpSocket> {
    #[cfg(target_os = "android")]
    protect_socket(socket.as_raw_fd())?;

    if let Some(iface) = iface {
        let family = Domain::for_address(bind_addr);
        must_bind_socket_on_interface(&socket, iface, family).inspect_err(|x| {
            error!("failed to bind socket to interface: {}", x);
        })?;
    }
    // must_bind_socket_on_interface only sets a socket option (SO_BINDTODEVICE
    // / IP_BOUND_IF / IPV6_UNICAST_IF); it does not assign a local port.
    // Always bind explicitly so the socket has a valid local address on all
    // platforms — required on Windows to avoid WSAEINVAL (10022) from sendto.
    socket.bind(&bind_addr.into())?;

    #[cfg(target_os = "linux")]
    if let Some(so_mark) = resolve_so_mark(so_mark) {
        socket.set_mark(so_mark)?;
    }

    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Create an IPv4-only UDP socket bound to `0.0.0.0:0`.
pub fn new_ipv4_udp_socket(
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<UdpSocket> {
    let bind_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    configure_and_bind_udp_socket(
        socket,
        bind_addr,
        iface,
        #[cfg(target_os = "linux")]
        so_mark,
    )
}

/// Create a dual-stack UDP socket bound to `[::]`, falling back to an IPv4
/// socket bound to `0.0.0.0` if IPv6 is unavailable.  The resulting socket
/// can send to both IPv4 and IPv6 destinations without EAFNOSUPPORT, which
/// is required when one outbound socket is reused across destinations with
/// different address families (e.g. in the DIRECT handler).
pub fn new_dual_stack_udp_socket(
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<UdpSocket> {
    let dual_stack = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
    let ipv4_only = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));

    let (socket, bind_addr) =
        match try_create_dualstack_socket(dual_stack, Type::DGRAM) {
            Ok((s, true)) => (s, dual_stack),
            Ok((_, false)) | Err(_) => (
                Socket::new(Domain::IPV4, Type::DGRAM, None)?,
                ipv4_only,
            ),
        };

    configure_and_bind_udp_socket(
        socket,
        bind_addr,
        iface,
        #[cfg(target_os = "linux")]
        so_mark,
    )
}

pub fn try_create_dualstack_tcplistener(
    addr: SocketAddr,
) -> io::Result<TcpListener> {
    let (socket, _dualstack) =
        try_create_dualstack_socket(addr, socket2::Type::STREAM)?;

    socket.set_nonblocking(true)?;
    // For fast restart avoid Address In Use Error
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;

    let listener = TcpListener::from_std(socket.into())?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::SocketAddrV6, time::Duration};

    #[cfg(any(target_os = "linux", target_os = "android",
              target_os = "macos", target_os = "ios"))]
    #[test]
    fn test_outbound_tcp_keepalive_options() {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        let mut config = TcpKeepaliveConfig::default();
        configure_tcp_keepalive(&socket, config).unwrap();
        assert!(socket.keepalive().unwrap());
        assert_eq!(socket.tcp_keepalive_time().unwrap(), Duration::from_secs(180));
        config.keep_alive_idle = 60.try_into().unwrap();
        config.keep_alive_interval = 10.try_into().unwrap();
        configure_tcp_keepalive(&socket, config).unwrap();
        assert_eq!(socket.tcp_keepalive_time().unwrap(), Duration::from_secs(60));
        #[cfg(not(target_os = "windows"))]
        assert_eq!(socket.tcp_keepalive_interval().unwrap(), Duration::from_secs(10));
        config.disable_keep_alive = true;
        configure_tcp_keepalive(&socket, config).unwrap();
        assert!(!socket.keepalive().unwrap());
    }

    /// Locate the loopback network interface on the current host.
    /// Returns `None` if the interface cannot be found or enumeration fails.
    fn find_loopback_iface() -> Option<OutboundInterface> {
        use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
        let ifaces = NetworkInterface::show().ok()?;
        let lo = ifaces.into_iter().find(|iface| {
            iface.addr.iter().any(|a| match a {
                Addr::V4(v4) => v4.ip.is_loopback(),
                _ => false,
            })
        })?;
        Some(OutboundInterface {
            name: lo.name,
            addr_v4: Some(Ipv4Addr::LOCALHOST),
            addr_v6: Some(Ipv6Addr::LOCALHOST),
            index: lo.index,
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            mac_addr: None,
        })
    }

    // Regression test for https://github.com/Watfaq/clash-rs/issues/1399.
    //
    // new_dual_stack_udp_socket must call bind() even when `iface` is provided.
    // Before the fix, the iface branch skipped bind() so the socket was
    // "unbound"; sendto with an IPv4-mapped destination then returned
    // WSAEINVAL (os error 10022) on Windows.

    /// Without an iface: socket is bound and IPv4-mapped round-trip works.
    #[tokio::test]
    async fn test_dual_stack_no_iface_is_bound_and_sends_ipv4_mapped() {
        let sock = new_dual_stack_udp_socket(
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .expect("failed to create dual-stack socket");

        let local = sock.local_addr().expect("local_addr failed");
        assert_ne!(local.port(), 0, "socket must have a non-zero local port");

        // Only exercise IPv4-mapped sendto when we actually got a dual-stack
        // (IPv6) socket; on hosts without IPv6 the fallback is an IPv4 socket.
        if !local.is_ipv6() {
            return;
        }

        let echo = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind echo server");
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64];
            if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let dst = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            echo_port,
            0,
            0,
        ));
        sock.send_to(b"ping", dst).await.expect("send_to failed");

        let mut buf = vec![0u8; 64];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .expect("timed out")
                .expect("recv_from failed");
        assert_eq!(&buf[..n], b"ping");
    }

    /// With an iface (loopback): socket must still be bound after
    /// must_bind_socket_on_interface so that sendto does not return WSAEINVAL.
    ///
    /// Skipped on Linux when SO_BINDTODEVICE requires elevated privileges.
    #[tokio::test]
    async fn test_dual_stack_with_iface_is_bound() {
        let Some(iface) = find_loopback_iface() else {
            eprintln!("skipping: loopback interface not found");
            return;
        };

        let result = new_dual_stack_udp_socket(
            Some(&iface),
            #[cfg(target_os = "linux")]
            None,
        );

        // On Linux, SO_BINDTODEVICE requires CAP_NET_RAW; skip gracefully.
        #[cfg(target_os = "linux")]
        if result.is_err() {
            eprintln!("skipping: SO_BINDTODEVICE requires elevated privileges");
            return;
        }

        let sock = result.expect("failed to create dual-stack socket with iface");
        let local = sock.local_addr().expect("local_addr failed");
        assert_ne!(
            local.port(),
            0,
            "socket must have a non-zero local port even when iface is set"
        );
    }

    #[tokio::test]
    async fn test_dial_happy_eyeballs_ip_literal() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let mock_resolver = crate::app::dns::MockClashResolver::new();
        // Resolver should not be invoked for IP literal
        let resolver: ThreadSafeDNSResolver = std::sync::Arc::new(mock_resolver);

        let stream = dial_tcp_with_happy_eyeballs(
            "127.0.0.1",
            port,
            &resolver,
            None,
            false,
            #[cfg(target_os = "linux")]
            None,
        )
        .await;

        assert!(stream.is_ok(), "IP literal dial should succeed");
    }

    #[tokio::test]
    async fn test_dial_happy_eyeballs_fast_fallback_on_v6_blackhole() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let mut mock_resolver = crate::app::dns::MockClashResolver::new();
        // Return an unreachable documentation IPv6 address (2001:db8::1) that blackholes
        mock_resolver
            .expect_resolve_v6()
            .returning(|_, _| Ok(Some("2001:db8::1".parse::<Ipv6Addr>().unwrap())));
        // Return working localhost IPv4
        mock_resolver
            .expect_resolve_v4()
            .returning(|_, _| Ok(Some(Ipv4Addr::LOCALHOST)));

        let resolver: ThreadSafeDNSResolver = std::sync::Arc::new(mock_resolver);

        let start = std::time::Instant::now();
        let stream = dial_tcp_with_happy_eyeballs(
            "dualstack.test",
            port,
            &resolver,
            None,
            false,
            #[cfg(target_os = "linux")]
            None,
        )
        .await;

        let elapsed = start.elapsed();
        assert!(
            matches!(stream, Ok(AnyStream::Tcp(_))),
            "IPv4 fallback must retain a concrete TCP stream"
        );
        // Happy Eyeballs should connect within ~500ms instead of 10s timeout
        assert!(
            elapsed < Duration::from_secs(2),
            "Happy Eyeballs should fallback quickly, elapsed: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn test_new_ipv4_udp_socket_binds_ipv4_and_roundtrips() {
        let sock = new_ipv4_udp_socket(
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .expect("failed to create IPv4 UDP socket");
        let local = sock.local_addr().expect("local_addr failed");
        assert!(local.is_ipv4(), "expected IPv4 socket, got {local}");
        assert_ne!(local.port(), 0);

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let recv_task = tokio::spawn(async move {
            let mut buf = [0u8; 32];
            let (n, peer) = echo.recv_from(&mut buf).await.unwrap();
            assert!(peer.is_ipv4());
            echo.send_to(&buf[..n], peer).await.unwrap();
        });

        sock.send_to(b"v4-ping", echo_addr).await.unwrap();
        let mut buf = [0u8; 32];
        let (n, peer) = timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, echo_addr);
        assert_eq!(&buf[..n], b"v4-ping");
        recv_task.await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_resolve_so_mark_respects_runtime_configuration() {
        assert_eq!(resolve_so_mark(Some(0x1234)), Some(0x1234));
        assert_eq!(resolve_so_mark(None), get_tun_somark());
    }
}

