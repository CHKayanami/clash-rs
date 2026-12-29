//! ICMP replies share one byte budget through prefetch and device writes.
use super::device_io::DEVICE_BATCH;
use std::{sync::Arc, task::Context};
#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::io;
use clash_netstack::Packet as IpPacket;
#[cfg(any(target_os = "linux", target_os = "android", test))]
use bytes::BytesMut;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

#[cfg(any(target_os = "linux", target_os = "android", test))]
const BYTE_BUDGET: usize = 4 * 1024 * 1024;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const PACKET_BUDGET: usize = 512;

pub(super) struct Packet {
    pub bytes: IpPacket,
    budget: OwnedSemaphorePermit,
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
#[derive(Clone)]
pub(super) struct Sender {
    channel: mpsc::Sender<Packet>,
    budget: Arc<Semaphore>,
}

pub(super) struct Receiver {
    buffered: Vec<Packet>,
    in_flight: Vec<OwnedSemaphorePermit>,
    channel: mpsc::Receiver<Packet>,
    budget: Arc<Semaphore>,
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(super) fn channel() -> (Sender, Receiver) {
    let (channel, receiver) = mpsc::channel(PACKET_BUDGET);
    let budget = Arc::new(Semaphore::new(BYTE_BUDGET));
    (Sender { channel, budget: budget.clone() }, Receiver {
        channel: receiver, budget,
        buffered: Vec::with_capacity(DEVICE_BATCH),
        in_flight: Vec::with_capacity(DEVICE_BATCH),
    })
}
impl Receiver {
    pub fn prefetch(&mut self, cx: &mut Context<'_>) {
        if self.buffered.is_empty()
            && self.channel.poll_recv_many(cx, &mut self.buffered, DEVICE_BATCH).is_ready()
        {
            // Reverse once so pop preserves FIFO across partially drained batches.
            self.buffered.reverse();
        }
    }

    pub fn has_pending(&self) -> bool {
        !self.buffered.is_empty() || !self.channel.is_empty()
    }

    pub fn take_reply(&mut self) -> Option<IpPacket> {
        let packet = self.buffered.pop()?;
        self.in_flight.push(packet.budget);
        Some(packet.bytes)
    }

    pub fn finish_write(&mut self) {
        self.in_flight.clear();
    }

    #[cfg(test)]
    pub async fn recv(&mut self) -> Option<Packet> { self.channel.recv().await }
    #[cfg(test)]
    pub fn try_recv(&mut self) -> Result<Packet, mpsc::error::TryRecvError> { self.channel.try_recv() }
}
impl Drop for Receiver {
    fn drop(&mut self) { self.budget.close(); }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
impl Sender {
    async fn acquire(&self, charge: usize) -> io::Result<OwnedSemaphorePermit> {
        if charge > BYTE_BUDGET {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "ICMP reply exceeds byte budget"));
        }
        self.budget.clone().acquire_many_owned(charge as u32).await
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    pub async fn send(&self, packet: BytesMut) -> io::Result<()> {
        let budget = self.acquire(packet.capacity().max(1)).await?;
        self.channel.send(Packet { bytes: IpPacket::from(packet), budget }).await
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

#[cfg(test)]
#[path = "packet_queue_tests.rs"]
mod tests;
