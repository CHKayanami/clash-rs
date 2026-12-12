use std::{
    collections::VecDeque,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use futures::{Sink, Stream, ready};
use tailscale::netstack::UdpSocket;
use tokio_util::sync::ReusableBoxFuture;

use super::UdpPortReservation;
use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::errors::map_io_error,
    proxy::datagram::UdpPacket,
    session::SocksAddr,
};

const UDP_SEND_QUEUE_SIZE: usize = 32;

struct Endpoint {
    socket: UdpSocket,
    // Fields drop in declaration order, after both I/O futures release their Arc.
    _port: UdpPortReservation,
    resolver: ThreadSafeDNSResolver,
    destination: SocksAddr,
    ip: IpAddr,
}

impl Endpoint {
    async fn send(self: Arc<Self>, packet: UdpPacket) -> io::Result<()> {
        let dst = resolve_destination(
            &packet.dst_addr,
            &self.resolver,
            (&self.destination, self.ip),
        )
        .await?;
        self.socket.send_to(dst, &packet.data).await.map_err(|err| {
            io::Error::other(format!("tailscale udp send_to failed for {dst}: {err}"))
        })
    }

    async fn receive(self: Arc<Self>) -> Option<UdpPacket> {
        match self.socket.recv_from_bytes().await {
            Ok((remote, data)) => Some(UdpPacket {
                data: data.into(),
                src_addr: remote.into(),
                dst_addr: self.socket.local_addr().into(),
                inbound_user: None,
            }),
            Err(err) => {
                tracing::warn!("tailscale udp recv_from failed: {err}");
                None
            }
        }
    }
}

#[derive(Default)]
struct SendQueue {
    packets: VecDeque<UdpPacket>,
    sending: Option<ReusableBoxFuture<'static, io::Result<()>>>,
    active: bool,
}

impl SendQueue {
    fn poll_drain<F>(
        &mut self,
        cx: &mut Context<'_>,
        limit: usize,
        mut send: impl FnMut(UdpPacket) -> F,
    ) -> Poll<io::Result<()>>
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        while self.packets.len() + usize::from(self.active) > limit {
            if !self.active {
                let future = send(self.packets.pop_front().unwrap());
                match &mut self.sending {
                    Some(slot) => slot.set(future),
                    None => self.sending = Some(ReusableBoxFuture::new(future)),
                }
                self.active = true;
            }
            let result = ready!(self.sending.as_mut().unwrap().poll(cx));
            self.active = false;
            result?;
        }
        Poll::Ready(Ok(()))
    }
}

pub struct TailscaleDatagramOutbound {
    endpoint: Arc<Endpoint>,
    queue: SendQueue,
    receiving: Option<ReusableBoxFuture<'static, Option<UdpPacket>>>,
    closed: bool,
}

impl TailscaleDatagramOutbound {
    pub(super) fn new(
        socket: UdpSocket,
        resolver: ThreadSafeDNSResolver,
        port: UdpPortReservation,
        destination: SocksAddr,
        ip: IpAddr,
    ) -> Self {
        let endpoint = Arc::new(Endpoint {
            socket,
            resolver,
            _port: port,
            destination,
            ip,
        });
        Self {
            receiving: Some(ReusableBoxFuture::new(endpoint.clone().receive())),
            endpoint,
            queue: SendQueue::default(),
            closed: false,
        }
    }

    fn poll_drain(
        &mut self,
        cx: &mut Context<'_>,
        limit: usize,
    ) -> Poll<io::Result<()>> {
        self.queue.poll_drain(cx, limit, |p| self.endpoint.clone().send(p))
    }
}

impl Sink<UdpPacket> for TailscaleDatagramOutbound {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.poll_drain(cx, UDP_SEND_QUEUE_SIZE - 1)
    }

    fn start_send(mut self: Pin<&mut Self>, item: UdpPacket) -> io::Result<()> {
        self.queue.packets.push_back(item);
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_drain(cx, 0)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx, 0))?;
        self.closed = true;
        Poll::Ready(Ok(()))
    }
}

impl Stream for TailscaleDatagramOutbound {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let Some(receive) = &mut this.receiving else {
            return Poll::Ready(None);
        };
        let packet = ready!(receive.poll(cx));
        if packet.is_some() {
            receive.set(this.endpoint.clone().receive());
        } else {
            this.receiving = None;
        }
        Poll::Ready(packet)
    }
}

async fn resolve_destination(
    dst: &SocksAddr,
    resolver: &ThreadSafeDNSResolver,
    initial: (&SocksAddr, IpAddr),
) -> io::Result<SocketAddr> {
    let is_ipv6 = initial.1.is_ipv6();
    if dst == initial.0 && matches!(dst, SocksAddr::Domain(..)) {
        return Ok((initial.1, dst.port()).into());
    }
    let addr = match dst {
        SocksAddr::Ip(addr) => *addr,
        SocksAddr::Domain(domain, port) => {
            let ip = if is_ipv6 {
                resolver
                    .resolve_v6(domain, false)
                    .await
                    .map_err(map_io_error)?
                    .map(IpAddr::V6)
            } else {
                resolver
                    .resolve_v4(domain, false)
                    .await
                    .map_err(map_io_error)?
                    .map(IpAddr::V4)
            }
            .ok_or_else(|| {
                io::Error::other(format!("no matching DNS result for {domain}"))
            })?;
            (ip, *port).into()
        }
    };
    if addr.is_ipv6() != is_ipv6 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "tailscale UDP destination {addr} has a different address family than the socket"
            ),
        ));
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::{SendQueue, UDP_SEND_QUEUE_SIZE, resolve_destination};
    use crate::{
        app::dns::ThreadSafeDNSResolver,
        proxy::{datagram::UdpPacket, utils::test_utils::noop::NoopResolver},
        session::SocksAddr,
    };
    use std::{future::poll_fn, io, net::SocketAddr, sync::Arc};

    #[tokio::test]
    async fn tailscale_udp_buffers_multiple_sends_and_reports_errors_on_flush() {
        let mut queue = SendQueue::default();
        let mut count = 0;
        let mut send = |_: UdpPacket| {
            count += 1;
            let n = count;
            async move {
                tokio::task::yield_now().await;
                if n == 2 {
                    Err(io::Error::other("send failed"))
                } else {
                    Ok(())
                }
            }
        };
        for _ in 0..UDP_SEND_QUEUE_SIZE {
            queue.packets.push_back(UdpPacket::default());
        }
        poll_fn(|cx| queue.poll_drain(cx, UDP_SEND_QUEUE_SIZE - 1, &mut send))
            .await
            .unwrap();
        assert_eq!(queue.packets.len(), UDP_SEND_QUEUE_SIZE - 1);
        let err = poll_fn(|cx| queue.poll_drain(cx, 0, &mut send))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "send failed");
        poll_fn(|cx| queue.poll_drain(cx, 0, &mut send)).await.unwrap();
        assert_eq!(count, UDP_SEND_QUEUE_SIZE);
    }

    #[tokio::test]
    async fn tailscale_udp_reuses_only_initial_destination() {
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let dst = SocksAddr::Domain("example.test".into(), 53);
        let remote: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let initial = (&dst, remote.ip());
        assert_eq!(
            resolve_destination(&dst, &resolver, initial).await.unwrap(),
            remote
        );
        let other = SocksAddr::Domain("other.test".into(), 53);
        assert!(resolve_destination(&other, &resolver, initial).await.is_err());
        let ipv6 = SocksAddr::Ip("[fd7a:115c:a1e0::1]:53".parse().unwrap());
        let err = resolve_destination(&ipv6, &resolver, initial)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
