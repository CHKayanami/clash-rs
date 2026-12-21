//! One task owns protocol state and polls both directions without a shared lock.
use std::{mem::take, task::{Context, Poll}};
use super::{replies::{Batch, Receiver}, routes::RouteInput};
use crate::session::SocksAddr;
use tracing::error;
use crate::proxy::datagram::{UdpPacket,
    batch::{DatagramBatch, PacketBatch, MAX_BATCH_PACKETS}};

pub(super) struct InboundIo<D> {
    datagram: D,
    closed: bool,
    replies: Receiver,
    sending: PacketBatch,
    deferred: Option<Batch>,
    packets: Vec<UdpPacket>,
}

impl<D: DatagramBatch> InboundIo<D> {
    pub(super) fn new(datagram: D, replies: Receiver) -> Self {
        Self { datagram, closed: false, replies, sending: PacketBatch::default(),
            deferred: None, packets: Vec::new() }
    }

    // Make at most one bounded send attempt per poll, then give reads and the
    // caller's control events a turn. Pending writes never suspend reads.
    fn poll_replies(&mut self, cx: &mut Context<'_>) -> Option<bool> {
        if self.closed { return None; }
        if self.sending.is_empty() {
            if self.deferred.is_none() {
                self.deferred = match self.replies.poll_recv(cx) {
                    Poll::Ready(Some(batch)) => Some(batch),
                    Poll::Ready(None) => return None,
                    Poll::Pending => return Some(false),
                };
            }
            self.deferred.as_mut().unwrap().fill(&mut self.sending);
        }

        if let Poll::Ready(result) = self.datagram.poll_send_batch(cx, &mut self.sending) {
            assert!(result.sent > 0 || result.error.is_some(), "batch send made no progress");
            for _ in 0..result.sent { self.sending.complete(); }
            let mut completed = result.sent;
            if let Some(error) = result.error {
                self.sending.complete();
                completed += 1;
                error!("failed to send UDP packet to local: {error}");
                if result.fatal { self.closed = true; self.replies.close(); return None; }
            }
            if let Some(batch) = &mut self.deferred {
                batch.release(completed);
                if self.sending.is_empty() && !batch.is_empty() {
                    return Some(true);
                }
            }
            if !self.sending.is_empty() { return Some(true); }
            self.deferred = None;
            // Register the receiver's waker even after the last ready reply.
            // try_recv does not subscribe us to the next arrival.
            return match self.replies.poll_recv(cx) {
                Poll::Ready(Some(packet)) => { self.deferred = Some(packet); Some(true) }
                Poll::Ready(None) => None,
                Poll::Pending => Some(false),
            };
        }
        Some(false)
    }

    pub(super) fn poll_recv_batch(&mut self, cx: &mut Context<'_>, packets: &mut Vec<UdpPacket>) -> Poll<Option<()>> {
        let Some(more) = self.poll_replies(cx) else { return Poll::Ready(None); };
        let result = self.datagram.poll_recv_batch(cx, packets);
        if more && result.is_pending() { cx.waker().wake_by_ref(); }
        result
    }
}

impl<D: DatagramBatch> RouteInput for InboundIo<D> {
    fn poll_batch(&mut self, cx: &mut Context<'_>) -> Poll<Option<()>> {
        if !self.packets.is_empty() {
            // Resume the unread suffix, but still give replies one write turn.
            return Poll::Ready(self.poll_replies(cx).map(|_| ()));
        }
        let mut packets = take(&mut self.packets);
        packets.reserve(MAX_BATCH_PACKETS);
        let result = self.poll_recv_batch(cx, &mut packets);
        self.packets = packets;
        result
    }

    fn packets(&mut self) -> impl Iterator<Item = UdpPacket> {
        self.packets.extract_if(.., |_| true).map(|mut packet| {
            if let SocksAddr::Ip(addr) = &mut packet.src_addr {
                addr.set_ip(addr.ip().to_canonical());
            }
            packet
        })
    }
}

#[cfg(test)]
#[path = "inbound_tests.rs"]
mod tests;
