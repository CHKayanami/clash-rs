//! Gecko wraps Salamander. Only QUIC long-header datagrams carry Gecko frames.
mod receive;
mod send;
#[cfg(test)]
mod tests;

use std::{
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use parking_lot::Mutex;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};

use self::{receive::Receiver, send::Sender};
use crate::Error;

const HEADER: usize = 5;
const MAX_CHUNKS: usize = 8;
const MAX_PACKET: usize = 2048;

#[derive(Clone)]
pub struct GeckoObfs {
    pub(super) key: Vec<u8>,
    min: usize,
    max: usize,
}

impl GeckoObfs {
    pub(crate) fn new(
        key: Vec<u8>, min: Option<u16>, max: Option<u16>,
    ) -> Result<Self, Error> {
        let min = min.filter(|&v| v != 0).unwrap_or(512) as usize;
        let max = max.filter(|&v| v != 0).unwrap_or(1200) as usize;
        if key.len() < 4 {
            return Err(Error::InvalidConfig(
                "hysteria2 Gecko password must be at least 4 bytes".into(),
            ));
        }
        if min > max || max > MAX_PACKET {
            return Err(Error::InvalidConfig(
                "hysteria2 Gecko requires min packet size <= max <= 2048".into(),
            ));
        }
        Ok(Self { key, min, max })
    }
}

fn long_header(packet: &[u8]) -> bool {
    packet.first().is_some_and(|b| b & 0x80 != 0)
}

pub(super) struct Gecko {
    inner: Arc<dyn AsyncUdpSocket>,
    sender: Mutex<Sender>,
    receiver: Mutex<Receiver>,
}

impl Gecko {
    pub(super) fn new(
        inner: Arc<dyn AsyncUdpSocket>, peer: SocketAddr, config: &GeckoObfs,
    ) -> io::Result<Self> {
        // Match Quinn's address family on dual-stack sockets.
        let peer = match peer {
            SocketAddr::V4(v4) if inner.local_addr()?.is_ipv6() => {
                SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
            }
            _ => peer,
        };
        Ok(Self {
            inner,
            sender: Mutex::new(Sender::new(config)),
            receiver: Mutex::new(Receiver::new(peer)),
        })
    }
}

impl fmt::Debug for Gecko {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gecko").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Gecko {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, tx: &Transmit) -> io::Result<()> {
        let stride = tx.segment_size.filter(|&n| n > 0)
            .unwrap_or(tx.contents.len().max(1));
        if !tx.contents.chunks(stride).any(long_header) {
            return self.inner.try_send(tx);
        }
        self.sender.lock().send(self.inner.as_ref(), tx, stride)
    }

    fn poll_recv(
        &self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.receiver.lock().poll(self.inner.as_ref(), cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        // Quinn sizes each slot in units of its UDP payload limit (>= 1200).
        // Both a padded frame and a reassembled packet can reach 2048 bytes.
        self.inner.max_receive_segments().max(MAX_PACKET.div_ceil(1200))
    }
}
