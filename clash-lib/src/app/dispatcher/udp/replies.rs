//! Batch ownership crosses tasks once; credits include queued and pending writes.
use std::{
    collections::VecDeque,
    io::{self, ErrorKind},
    mem,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};
#[cfg(test)]
use futures::future::poll_fn;
use tracing::debug;
use parking_lot::Mutex;
use tokio::sync::mpsc::{self, error::TrySendError};
#[cfg(test)]
use tokio::task::yield_now;
use crate::proxy::datagram::{UdpPacket, batch::{PacketBatch, MAX_BATCH_PACKETS}};
#[cfg(all(target_os = "linux", any(feature = "tproxy", feature = "ebpf")))]
use crate::proxy::utils::transparent_reply::ReplySockets;
#[cfg(feature = "tun")]
use clash_netstack::SplitWrite;
#[cfg(any(feature = "tun", all(target_os = "linux", any(feature = "tproxy", feature = "ebpf"))))]
use tokio_util::sync::CancellationToken;

const MAX_PACKET_BYTES: usize = 65535;

#[derive(Clone)]
pub(crate) enum ReplyTarget {
    Queued(Sender),
    #[cfg(feature = "tun")]
    Tun { writer: SplitWrite, closed: CancellationToken },
    #[cfg(all(target_os = "linux", any(feature = "tproxy", feature = "ebpf")))]
    Transparent { sockets: Arc<ReplySockets>, closed: CancellationToken },
}

impl From<Sender> for ReplyTarget {
    fn from(sender: Sender) -> Self { Self::Queued(sender) }
}

impl ReplyTarget {
    pub async fn closed(&self) {
        match self {
            Self::Queued(sender) => sender.closed().await,
            #[cfg(feature = "tun")]
            Self::Tun { closed, .. } => closed.cancelled().await,
            #[cfg(all(target_os = "linux", any(feature = "tproxy", feature = "ebpf")))]
            Self::Transparent { closed, .. } => closed.cancelled().await,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Sender {
    channel: mpsc::Sender<Batch>,
    queue: Arc<Queue>,
}

pub(crate) struct Receiver {
    channel: mpsc::Receiver<Batch>,
    #[cfg(all(test, feature = "tun"))]
    queue: Arc<Queue>,
    #[cfg(test)]
    pending: Option<Batch>,
}

const MAX_CACHED_BATCHES: usize = 8;

struct Queue {
    credits: AtomicUsize,
    buffers: Mutex<Vec<Vec<UdpPacket>>>,
}

enum Packets {
    Single(Option<UdpPacket>),
    Multiple(VecDeque<UdpPacket>),
}

impl Packets {
    fn pop_front(&mut self) -> Option<UdpPacket> {
        match self {
            Self::Single(slot) => slot.take(),
            Self::Multiple(packets) => packets.pop_front(),
        }
    }
}

pub(crate) struct Batch {
    packets: Packets,
    reserved: usize,
    queue: Arc<Queue>,
}

pub(crate) fn channel(capacity: usize) -> (Sender, Receiver) {
    assert!(capacity > 0);
    let queue = Arc::new(Queue {
        credits: AtomicUsize::new(capacity),
        buffers: Mutex::new(Vec::new()),
    });
    let (sender, receiver) = mpsc::channel(capacity);
    (Sender { channel: sender, queue: queue.clone() },
        Receiver {
            channel: receiver,
            #[cfg(all(test, feature = "tun"))]
            queue,
            #[cfg(test)]
            pending: None,
        })
}

impl Sender {
    pub fn is_closed(&self) -> bool { self.channel.is_closed() }
    pub async fn closed(&self) { self.channel.closed().await; }

    #[cfg(test)]
    pub async fn send(&self, packet: UdpPacket) -> io::Result<()> {
        loop {
            if self.is_closed() {
                return Err(ErrorKind::BrokenPipe.into());
            }
            if self
                .queue.credits
                .try_update(Ordering::AcqRel, Ordering::Acquire, |free| {
                    free.checked_sub(1)
                })
                .is_ok()
            {
                return self.publish(Packets::Single(Some(packet)), 1);
            }
            yield_now().await;
        }
    }

    pub fn send_batch(&self, packets: &mut Vec<UdpPacket>) -> io::Result<()> {
        if packets.is_empty() { return Ok(()); }
        // Logical UDP payload lengths are bounded; Bytes may share storage.
        if packets.len() > MAX_BATCH_PACKETS || packets.iter().any(|p| p.data.len() > MAX_PACKET_BYTES) {
            return Err(io::Error::new(ErrorKind::InvalidData, "UDP receive batch exceeds bounds"));
        }
        let len = packets.len();
        let Ok(previous) = self.queue.credits.try_update(Ordering::AcqRel, Ordering::Acquire, |free| {
            (free != 0).then(|| free - len.min(free))
        }) else {
            if self.is_closed() { return Err(ErrorKind::BrokenPipe.into()); }
            packets.clear();
            debug!(dropped = len, "UDP inbound reply queue full");
            return Ok(());
        };
        let admitted = previous.min(len);
        let dropped = len - admitted;
        if dropped > 0 { debug!(dropped, "UDP inbound reply queue full"); }
        packets.truncate(admitted);
        let payload = if admitted == 1 {
            Packets::Single(packets.pop())
        } else {
            // Never wait for another worker to return a buffer.
            let spare = self.queue.buffers.try_lock().and_then(|mut pool| pool.pop())
                .unwrap_or_default();
            Packets::Multiple(mem::replace(packets, spare).into())
        };
        self.publish(payload, admitted)
    }

    fn publish(&self, packets: Packets, reserved: usize) -> io::Result<()> {
        let batch = Batch { packets, reserved, queue: self.queue.clone() };
        match self.channel.try_send(batch) {
            Ok(()) => Ok(()),
            Err(TrySendError::Closed(_)) => Err(ErrorKind::BrokenPipe.into()),
            // Each nonempty batch owns at least one credit, including ours.
            Err(TrySendError::Full(_)) => unreachable!("reserved UDP reply slot"),
        }
    }
}

impl Batch {
    pub fn fill(&mut self, sending: &mut PacketBatch) {
        while !sending.is_full() {
            let Some(packet) = self.packets.pop_front() else { break; };
            if let Err(packet) = sending.push(packet) {
                match &mut self.packets {
                    Packets::Single(slot) => *slot = Some(packet),
                    Packets::Multiple(packets) => packets.push_front(packet),
                }
                break;
            }
        }
    }

    /// Release `count` packet credits once their inbound writes finish.
    pub fn release(&mut self, count: usize) {
        let returned = count.min(self.reserved);
        if returned > 0 {
            self.reserved -= returned;
            self.queue.credits.fetch_add(returned, Ordering::Release);
        }
    }

    pub fn is_empty(&self) -> bool {
        match &self.packets {
            Packets::Single(slot) => slot.is_none(),
            Packets::Multiple(packets) => packets.is_empty(),
        }
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        if let Packets::Multiple(packets) = &mut self.packets
            && packets.is_empty() && packets.capacity() <= MAX_BATCH_PACKETS
            && let Some(mut pool) = self.queue.buffers.try_lock()
            && pool.len() < MAX_CACHED_BATCHES
        {
            pool.push(mem::take(packets).into());
        }
        if self.reserved > 0 {
            self.queue.credits.fetch_add(self.reserved, Ordering::Release);
        }
    }
}

impl Receiver {
    #[cfg(all(test, feature = "tun"))]
    pub fn available_credits(&self) -> usize { self.queue.credits.load(Ordering::Acquire) }
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Batch>> { self.channel.poll_recv(cx) }
    pub fn close(&mut self) { self.channel.close(); }

    #[cfg(test)]
    pub async fn recv(&mut self) -> Option<UdpPacket> {
        loop {
            if let Some(batch) = &mut self.pending && let Some(packet) = batch.packets.pop_front() {
                batch.release(1);
                if batch.is_empty() { self.pending = None; }
                return Some(packet);
            }
            self.pending = Some(poll_fn(|cx| self.poll_recv(cx)).await?);
        }
    }
}

#[cfg(test)]
mod tests;
