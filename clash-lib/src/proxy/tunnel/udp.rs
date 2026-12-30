use crate::{
    proxy::{
        datagram::{
            UdpPacket,
            batch::{BatchResult, DatagramBatch, MAX_BATCH_PACKETS, PacketBatch},
        },
        direct::native::NativeDatagram,
        inbound::{listener_backoff, local_udp_ips, udp_allowed_sources},
        utils::try_create_dualstack_socket,
    },
    runner::ListenerReady,
    session::SocksAddr,
};
use arc_swap::ArcSwap;
use futures::{Sink, Stream, ready};
use socket2::Type as SocketType;
use std::{
    collections::HashSet,
    fmt, io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    net::UdpSocket, sync::oneshot, task::spawn_blocking,
    time::{Instant, sleep, timeout},
};
use tracing::{debug, warn};

const SOURCE_REFRESH: Duration = Duration::from_secs(30);

pub(super) async fn serve<F>(
    addr: SocketAddr, target: &SocksAddr, allow_lan: bool, ready: ListenerReady,
    dispatch: impl Fn(UdpSession) -> F,
) -> io::Result<()>
where
    F: Future<Output = oneshot::Sender<u8>>,
{
    // Only the initial bind belongs to startup. Losing a relay later must
    // neither terminate a UDP-only critical task nor leave TCP running alone.
    let mut inbound = UdpSession::bind(addr, target, allow_lan)?;
    let addr = inbound.socket.physical_socket().0.local_addr()?;
    let mut ready = Some(ready);
    let mut backoff = Duration::ZERO;
    loop {
        let sources = inbound.allowed_sources.clone();
        let mut closer = dispatch(inbound).await;
        if let Some(ready) = ready.take() {
            ready.notify();
        }
        let started = Instant::now();
        if addr.ip().to_canonical().is_unspecified() && let Some(sources) = sources {
            while timeout(SOURCE_REFRESH, closer.closed()).await.is_err() {
                match spawn_blocking(local_udp_ips).await {
                    Ok(Ok(ips)) => sources.store(Arc::new(ips)),
                    Ok(Err(e)) => warn!("tunnel UDP address refresh failed: {e}"),
                    Err(e) => warn!("tunnel UDP address refresh task failed: {e}"),
                }
            }
        } else {
            closer.closed().await;
        }
        if started.elapsed() >= Duration::from_secs(1) {
            backoff = Duration::ZERO;
        }
        loop {
            backoff = listener_backoff(backoff);
            sleep(backoff).await;
            match UdpSession::bind(addr, target, allow_lan) {
                Ok(next) => {
                    warn!("tunnel UDP relay on {addr} rebound after unexpected closure");
                    inbound = next;
                    break;
                }
                Err(e) => warn!("tunnel UDP rebind on {addr} failed: {e}"),
            }
        }
    }
}

pub(super) struct UdpSession {
    socket: NativeDatagram,
    target: SocksAddr,
    allowed_sources: Option<Arc<ArcSwap<HashSet<IpAddr>>>>,
}

impl fmt::Debug for UdpSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpSession").field("target", &self.target).finish_non_exhaustive()
    }
}

impl UdpSession {
    fn bind(addr: SocketAddr, target: &SocksAddr, allow_lan: bool) -> io::Result<Self> {
        let (socket, _) = try_create_dualstack_socket(addr, SocketType::DGRAM)?;
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        let socket = UdpSocket::from_std(socket.into())?;
        let allowed_sources = udp_allowed_sources(socket.local_addr()?, allow_lan)?
            .map(|ips| Arc::new(ArcSwap::from_pointee(ips)));
        Ok(Self {
            allowed_sources,
            socket: NativeDatagram::new(socket)?,
            target: target.clone(),
        })
    }

    fn prepare(&self, packet: &mut UdpPacket, allowed: Option<&HashSet<IpAddr>>) -> bool {
        let SocksAddr::Ip(src) = packet.src_addr else { unreachable!() };
        if allowed.is_some_and(|ips| !ips.contains(&src.ip())) {
            debug!("dropping non-local tunnel UDP source {src}");
            return false;
        }
        packet.dst_addr = self.target.clone();
        true
    }
}

impl Sink<UdpPacket> for UdpSession {
    type Error = io::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, packet: UdpPacket) -> io::Result<()> {
        Pin::new(&mut self.socket).start_send(packet)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_close(cx)
    }
}

impl Stream for UdpSession {
    type Item = UdpPacket;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<UdpPacket>> {
        let allowed = self.allowed_sources.as_ref().map(|ips| ips.load());
        for _ in 0..MAX_BATCH_PACKETS {
            let Some(mut packet) = ready!(Pin::new(&mut self.socket).poll_next(cx)) else {
                return Poll::Ready(None);
            };
            if self.prepare(&mut packet, allowed.as_ref().map(|ips| ips.as_ref())) {
                return Poll::Ready(Some(packet));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl DatagramBatch for UdpSession {
    fn poll_recv_batch(
        &mut self, cx: &mut Context<'_>, packets: &mut Vec<UdpPacket>,
    ) -> Poll<Option<()>> {
        let start = packets.len();
        if ready!(self.socket.poll_recv_batch(cx, packets)).is_none() {
            return Poll::Ready(None);
        }
        let allowed = self.allowed_sources.as_ref().map(|ips| ips.load());
        let ips = allowed.as_ref().map(|ips| ips.as_ref());
        packets.extract_if(start.., |packet| !self.prepare(packet, ips)).for_each(drop);
        if packets.len() == start {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(Some(()))
        }
    }

    fn poll_send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch)
        -> Poll<BatchResult>
    {
        self.socket.poll_send_batch(cx, batch)
    }
}

#[cfg(test)]
mod tests;
