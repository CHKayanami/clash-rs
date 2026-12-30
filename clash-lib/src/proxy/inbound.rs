mod forward;

pub(crate) use forward::{Protocol, ProxyInbound};

use async_trait::async_trait;
use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use std::{
    collections::HashSet,
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::time::sleep;
use tokio::net::{TcpListener, TcpStream};
use tracing::warn;

use crate::{
    common::errors::new_io_error,
    proxy::utils::{ToCanonical, apply_tcp_options, try_create_dualstack_tcplistener},
    runner::{ListenerReady, ServiceContext},
};

#[async_trait]
pub trait InboundHandlerTrait: Sync + Send {
    /// support tcp or not
    fn handle_tcp(&self) -> bool;
    /// support udp or not
    fn handle_udp(&self) -> bool;
    async fn listen_tcp(&self, ready: ListenerReady) -> io::Result<()>;
    async fn listen_udp(&self, ready: ListenerReady) -> io::Result<()>;
}

pub(super) async fn serve_tcp<Fut>(
    addr: SocketAddr,
    allow_lan: bool,
    label: &'static str,
    ready: ListenerReady,
    connections: &ServiceContext,
    handle: impl Fn(TcpStream, SocketAddr) -> Fut,
) -> io::Result<()>
where
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    let listener = try_create_dualstack_tcplistener(addr)?;
    ready.notify();
    accept_loop(listener, allow_lan, label, connections, handle).await
}

async fn accept_loop<Fut>(
    listener: TcpListener,
    allow_lan: bool,
    label: &'static str,
    connections: &ServiceContext,
    handle: impl Fn(TcpStream, SocketAddr) -> Fut,
) -> io::Result<()>
where
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    loop {
        let (socket, peer) = accept_with_backoff(&listener, label).await;
        if let Some((src, _)) = accept_tcp(&socket, peer, allow_lan, label) {
            // Client reads (including mixed protocol detection) run off this loop.
            connections.spawn_connection(handle(socket, src));
        }
    }
}

pub(super) fn listener_backoff(previous: Duration) -> Duration {
    (previous * 2).clamp(Duration::from_millis(50), Duration::from_secs(1))
}

pub(super) async fn accept_with_backoff(
    listener: &TcpListener, label: &str,
) -> (TcpStream, SocketAddr) {
    let mut backoff = Duration::ZERO;
    loop {
        match listener.accept().await {
            Ok(pair) => return pair,
            Err(e) => {
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionAborted
                        | ErrorKind::ConnectionReset
                        | ErrorKind::Interrupted
                ) {
                    continue;
                }
                // Limit CPU and log usage during descriptor exhaustion.
                backoff = listener_backoff(backoff);
                warn!("{label} accept error: {e}, retrying in {backoff:?}");
                sleep(backoff).await;
            }
        }
    }
}

/// Accept-time gate for ordinary TCP listeners.
///
/// Canonicalizes the peer address, enforces `allow_lan`, and applies the
/// standard socket options. Returns the canonical peer and local addresses, or `None` if
/// the connection was rejected and should be dropped.
///
/// Note this rejects after `accept()` rather than by binding to loopback — the
/// listen address stays exactly what the config asked for.
pub(crate) fn accept_tcp(
    socket: &TcpStream,
    peer_addr: SocketAddr,
    allow_lan: bool,
    who: &str,
) -> Option<(SocketAddr, SocketAddr)> {
    let src_addr = peer_addr.to_canonical();

    let local = match socket.local_addr() {
        Ok(addr) => addr.to_canonical(),
        Err(e) => {
            warn!("{who} failed to get local address for {src_addr}: {e}");
            return None;
        }
    };

    if !allow_lan && src_addr.ip() != local.ip() {
        warn!("{who}: connection from {src_addr} is not allowed");
        return None;
    }

    if let Err(e) = apply_tcp_options(socket) {
        warn!("{who} failed to apply tcp options for {src_addr}: {e}");
        return None;
    }

    Some((src_addr, local))
}

pub(super) fn udp_allowed_sources(
    local: SocketAddr, allow_lan: bool,
) -> io::Result<Option<HashSet<IpAddr>>> {
    let local_ip = local.ip().to_canonical();
    Ok(if allow_lan {
        None
    } else if local_ip.is_unspecified() {
        // Wildcard UDP sockets have no per-packet local endpoint. Resolve
        // local interface addresses instead of allowing remote hosts.
        Some(local_udp_ips()?)
    } else {
        Some(HashSet::from([local_ip]))
    })
}

pub(super) fn local_udp_ips() -> io::Result<HashSet<IpAddr>> {
    Ok(NetworkInterface::show().map_err(new_io_error)?
        .into_iter()
        .flat_map(|iface| iface.addr)
        .map(|addr| addr.ip().to_canonical())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    #[tokio::test]
    async fn silent_peer_does_not_block_the_next_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = ServiceContext::default();
        let server = accept_loop(listener, false, "test", &ctx, |mut socket, src| async move {
            if let Ok(byte) = socket.read_u8().await {
                socket.write_u16(src.port()).await.unwrap();
                socket.write_u8(byte).await.unwrap();
            }
        });
        let clients = async {
            let _silent = TcpStream::connect(addr).await.unwrap();
            let mut next = TcpStream::connect(addr).await.unwrap();
            next.write_u8(5).await.unwrap();
            let port = next.local_addr().unwrap().port();
            assert_eq!(next.read_u16().await.unwrap(), port);
            assert_eq!(next.read_u8().await.unwrap(), 5);
        };
        tokio::select! {
            result = server => panic!("unexpected listener exit: {result:?}"),
            result = timeout(Duration::from_secs(2), clients) => result.unwrap(),
        }
    }
}
