mod forward;

pub(crate) use forward::{Protocol, ProxyInbound};

use async_trait::async_trait;
use std::{
    io::{self, ErrorKind},
    net::SocketAddr,
    time::Duration,
};
use tokio::time::sleep;
use tokio::net::{TcpListener, TcpStream};
use tracing::warn;

use crate::{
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
    let mut backoff = Duration::ZERO;
    loop {
        let (socket, peer) = match listener.accept().await {
            Ok(pair) => pair,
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
                backoff = (backoff * 2).clamp(
                    Duration::from_millis(50),
                    Duration::from_secs(1),
                );
                warn!("{label} accept error: {e}, retrying in {backoff:?}");
                sleep(backoff).await;
                continue;
            }
        };
        backoff = Duration::ZERO;
        if let Some(src) = accept_tcp(&socket, peer, allow_lan, label) {
            // Client reads (including mixed protocol detection) run off this loop.
            connections.spawn_connection(handle(socket, src));
        }
    }
}

/// Accept-time gate shared by every TCP inbound.
///
/// Canonicalizes the peer address, enforces `allow_lan`, and applies the
/// standard socket options. Returns the canonical source address, or `None` if
/// the connection was rejected and should be dropped.
///
/// Note this rejects after `accept()` rather than by binding to loopback — the
/// listen address stays exactly what the config asked for.
pub(crate) fn accept_tcp(
    socket: &TcpStream,
    peer_addr: SocketAddr,
    allow_lan: bool,
    who: &str,
) -> Option<SocketAddr> {
    let src_addr = peer_addr.to_canonical();

    let local_ip = match socket.local_addr() {
        Ok(addr) => addr.ip().to_canonical(),
        Err(e) => {
            warn!("{who} failed to get local address for {src_addr}: {e}");
            return None;
        }
    };

    if !allow_lan && src_addr.ip() != local_ip {
        warn!("{who}: connection from {src_addr} is not allowed");
        return None;
    }

    if let Err(e) = apply_tcp_options(socket) {
        warn!("{who} failed to apply tcp options for {src_addr}: {e}");
        return None;
    }

    Some(src_addr)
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
