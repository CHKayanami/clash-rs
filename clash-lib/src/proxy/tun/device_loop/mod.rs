//! Single-queue reader and TCP owner with bounded device output.
use std::{collections::VecDeque, future::Future, io, pin::pin, task::{Context, Poll}};
#[cfg(test)]
use bytes::{Bytes, BytesMut};
use futures::future::poll_fn;
use smoltcp::wire::IpProtocol;
use tokio::{sync::OwnedSemaphorePermit, task::{consume_budget, yield_now}, time::Instant};
use tracing::warn;
use clash_netstack::{Packet, PacketHeaders, TcpDriver, UdpDevice, UdpFrame, UdpPacket,
    UdpPayloadSegments};
use crate::{Error, app::dispatcher::udp::association::direct::{BorrowedUdpReply, engine::Engine as UdpEngine},
    proxy::datagram::batch::{MAX_BATCH_PACKETS, MAX_BATCH_BYTES}};
use super::{device_io::{DEVICE_BATCH, frame::OutboundFrame, recoverable_write_error}, packet::{Dispatch, UdpIngress}, packet_queue};

const MIXED_TCP_DIRECT_LIMIT: usize = 1;

pub(super) trait PacketIo {
    /// Synchronous only; false means no bytes were sent.
    fn try_send_tcp(&mut self, _header: &[u8], _payload: &[u8], _tail: &[u8], _size: Option<u16>) -> io::Result<bool> { Ok(false) }
    fn supports_borrowed_udp(&self) -> bool { false }
    /// Synchronous only; returns the number of leading replies sent.
    fn try_send_udp(&mut self, _replies: &[BorrowedUdpReply<'_>]) -> io::Result<usize> { Ok(0) }
    fn poll_receive(&mut self, cx: &mut Context<'_>, packets: &mut VecDeque<Packet>) -> Poll<io::Result<usize>>;
    /// Pending retains ownership of the operation, including byte credits.
    /// Ready either completes the device write or transfers ownership to the
    /// independent writer; credits remain held through the actual write.
    fn poll_send(&mut self, cx: &mut Context<'_>, packets: &mut Vec<OutboundFrame>, credits: &mut Vec<OwnedSemaphorePermit>) -> Poll<io::Result<()>>;
}

pub(super) struct Protocols {
    pub tcp: Option<TcpDriver>,
    pub udp: UdpDevice,
}

pub(super) struct DeviceLoop<I, F> {
    io: I,
    direct: UdpEngine,
    protocols: Protocols,
    packets: UdpIngress,
    replies: Option<packet_queue::Receiver>,
    intercept: F,
    input: VecDeque<Packet>,
    udp_input: Option<UdpPayloadSegments>,
    udp_uploads: Vec<UdpPacket>,
    external: Vec<packet_queue::Packet>,
    output: Vec<OutboundFrame>,
    udp_output: VecDeque<UdpFrame>,
    credits: Vec<OwnedSemaphorePermit>,
    writing: bool,
    source: usize,
    udp_burst: usize,
    udp_bytes: usize,
}

impl<I: PacketIo, F: Fn(&[u8]) -> bool> DeviceLoop<I, F> {
    pub fn new(io: I, protocols: Protocols, packets: UdpIngress, direct: UdpEngine,
        replies: Option<packet_queue::Receiver>, intercept: F) -> Self {
        let external = Vec::with_capacity(if replies.is_some() { DEVICE_BATCH } else { 0 });
        Self { io, direct, protocols, packets, replies, intercept,
            input: VecDeque::with_capacity(DEVICE_BATCH), udp_input: None,
            udp_uploads: Vec::with_capacity(DEVICE_BATCH),
            external,
            output: Vec::with_capacity(DEVICE_BATCH), udp_output: VecDeque::new(),
            credits: Vec::with_capacity(DEVICE_BATCH), writing: false, source: 0, udp_burst: 0, udp_bytes: 0 }
    }

    pub async fn run(mut self) -> Result<(), Error> {
        loop {
            poll_fn(|cx| self.poll(cx)).await?;
            // A hot UDP socket can keep the owner ready while other sockets
            // wait for the current-thread runtime to deliver I/O notifications.
            if self.direct.received_in_pass() {
                self.prepare_wait();
                yield_now().await;
                continue;
            }
            let mut budget = pin!(consume_budget());
            poll_fn(|cx| {
                let result = budget.as_mut().poll(cx);
                // Compact only when the budget future actually yields, including
                // yield paths other than an exhausted cooperative budget.
                if result.is_pending() { self.prepare_wait(); }
                result
            }).await;
        }
    }

    fn prepare_wait(&mut self) {
        self.direct.compact_pending();
        for packet in &mut self.udp_output { packet.compact_payload(); }
    }

    fn has_relay_output(&self) -> bool {
        !self.external.is_empty()
            || self.replies.as_ref().is_some_and(packet_queue::Receiver::has_pending)
    }

    fn has_direct_output(&self) -> bool {
        !self.udp_output.is_empty() || self.direct.has_reply()
    }

    fn last_other_output_source(&self) -> Option<usize> {
        if self.protocols.udp.has_output() {
            Some(3)
        } else if self.has_direct_output() {
            Some(2)
        } else if self.has_relay_output() {
            Some(1)
        } else {
            None
        }
    }
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let now = Instant::now();
        let mut progress = false;
        if self.writing && self.finish_write(cx)? { progress = true; }
        if self.input.is_empty() && self.udp_input.is_none() {
            let receive = self.io.poll_receive(cx, &mut self.input);
            match receive {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof).into())),
                Poll::Ready(Ok(_)) => progress = true,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Pending => {},
            }
        }
        progress |= self.collect_input(now).inspect_err(|_| self.udp_uploads.clear())?;
        if !self.udp_uploads.is_empty() {
            self.protocols.udp.send_payloads(self.udp_uploads.drain(..));
        }
        self.direct.flush_ingress(cx, now);
        let uncontended_udp = self.io.supports_borrowed_udp()
            && !self.protocols.udp.has_output()
            && !self.has_relay_output()
            && !self.protocols.tcp.as_ref().is_some_and(|tcp| tcp.has_pending_work(now));
        let queued_direct = self.has_direct_output();
        // Let a queued suffix drain before receiving more on the owned path.
        self.direct.set_output_blocked(self.writing || (uncontended_udp && queued_direct));
        progress |= if uncontended_udp && !queued_direct && !self.writing && self.output.is_empty() {
            let io = &mut self.io;
            let mut wrote = false;
            let progress = self.direct.poll_with_output(cx, now, &mut |replies| {
                let sent = io.try_send_udp(replies)?;
                wrote |= sent > 0;
                Ok(sent)
            });
            if wrote {
                self.source = 3;
                self.udp_burst = 0;
                self.udp_bytes = 0;
            }
            progress
        } else {
            self.direct.poll(cx, now)
        };
        let inline = !self.writing && self.output.is_empty();
        let other_source = if inline && self.protocols.tcp.is_some() {
            self.last_other_output_source()
        } else {
            None
        };
        if let Some(tcp) = &mut self.protocols.tcp {
            let direct_limit = match other_source {
                // Sources from the cursor through the end of the rotation
                // get their turn before it wraps back to TCP (source 0).
                Some(last) if self.source != 0 && self.source <= last => 0,
                Some(_) => MIXED_TCP_DIRECT_LIMIT,
                None => DEVICE_BATCH,
            };
            let io = &mut self.io;
            let mut failure = None;
            let mut direct_packets = 0;
            let result = tcp.poll_with_output_at(cx, now, &mut |header, payload, tail, size| {
                if !inline || failure.is_some() || direct_packets >= direct_limit { return false; }
                match io.try_send_tcp(header, payload, tail, size) {
                    Ok(sent) => { direct_packets += usize::from(sent); sent },
                    Err(error) if recoverable_write_error(&error) => false,
                    Err(error) => { failure = Some(error); true },
                }
            });
            if direct_packets > 0 && other_source.is_some() {
                // Give pending UDP/relay queues the next turn in fill_output.
                self.source = 1;
                self.udp_burst = 0;
                self.udp_bytes = 0;
            }
            if let Some(error) = failure { return Poll::Ready(Err(error.into())); }
            match result {
                Poll::Ready(Ok(())) => progress = true,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Pending => {},
            }
        }
        if !self.writing {
            self.fill_output(cx);
            if !self.output.is_empty() {
                self.writing = true;
                if self.finish_write(cx)? { progress = true; }
            }
        }
        // Every pass visits input, timers and output even with a blocked writer.
        // Park only after every event source has been armed.
        progress |= self.direct.needs_poll();
        if progress { Poll::Ready(Ok(())) } else { self.prepare_wait(); Poll::Pending }
    }

    // Release the aggregate on its last segment, even at the exact batch
    // boundary. The next poll must arm the device before it can park.
    fn take_udp_segment(&mut self) -> Option<UdpPacket> {
        let segments = self.udp_input.as_mut()?;
        let packet = segments.next();
        if segments.is_exhausted() { self.udp_input = None; }
        packet
    }

    fn collect_input(&mut self, now: Instant) -> io::Result<bool> {
        let mut progress = false;
        for _ in 0..DEVICE_BATCH {
            if let Some(packet) = self.take_udp_segment() {
                self.udp_uploads.push(packet); progress = true; continue;
            }
            let Some(packet) = self.input.pop_front() else { break; };
            progress = true;
            match PacketHeaders::peek_protocol(packet.data()) {
                Some(IpProtocol::Udp) => {},
                Some(protocol @ (IpProtocol::Tcp | IpProtocol::Icmp | IpProtocol::Icmpv6)) => {
                    if let Some(tcp) = &mut self.protocols.tcp
                        && (protocol == IpProtocol::Tcp || !(self.intercept)(&packet))
                    {
                        tcp.receive_classified(packet, protocol)?;
                    }
                    continue;
                },
                _ => continue,
            }
            match self.packets.prepare_udp(packet, now) {
                Dispatch::Drop => {},
                Dispatch::Split(packet, parsed) => {
                    self.udp_input = Some(UdpPayloadSegments::from_parsed(packet, parsed)?);
                    if let Some(packet) = self.take_udp_segment() {
                        self.udp_uploads.push(packet);
                    }
                },
                Dispatch::Direct(upload) => self.direct.queue_upload(upload),
                Dispatch::Udp(packet) => self.udp_uploads.push(packet),
            }
        }
        Ok(progress)
    }

    fn finish_write(&mut self, cx: &mut Context<'_>) -> Result<bool, Error> {
        let result = self.io.poll_send(cx, &mut self.output, &mut self.credits);
        match result {
            Poll::Pending => Ok(false),
            Poll::Ready(result) => {
                self.output.clear();
                self.credits.clear();
                self.writing = false;
                if let Err(error) = result {
                    if !recoverable_write_error(&error) {
                        return Err(error.into());
                    }
                    warn!("failed to write TUN batch, dropping unsent packets: {error}");
                }
                Ok(true)
            }
        }
    }

    fn fill_output(&mut self, cx: &mut Context<'_>) {
        if self.external.is_empty()
            && let Some(replies) = &mut self.replies
            && replies.poll_recv_many(cx, &mut self.external, DEVICE_BATCH).is_ready() {
            // Reverse metadata once so pop() preserves FIFO without shifting or
            // allocating. Unsent entries keep their original byte credits.
            self.external.reverse();
        }
        // Rotate TCP, ICMP relay replies, DIRECT UDP and proxied UDP.
        // No producer can monopolize a perpetually writable device.
        let mut udp_groups = 0;
        let mut empty_mask = 0u8;
        for _ in 0..DEVICE_BATCH {
            let mut found = false;
            for offset in 0..4 {
                let source = (self.source + offset) % 4;
                let bit = 1 << source;
                if empty_mask & bit != 0 { continue; }
                let packet = match source {
                    0 => self.protocols.tcp.as_mut().and_then(TcpDriver::take_output).map(OutboundFrame::from),
                    1 => self.external.pop().map(|packet| {
                        self.credits.push(packet.budget);
                        OutboundFrame::from(packet.bytes)
                    }),
                    2 => {
                        while self.udp_output.is_empty() && udp_groups < DEVICE_BATCH {
                            let Some(group) = self.direct.take_reply() else { break; };
                            udp_groups += 1;
                            super::datagram::encode_direct_reply(group, self.direct.mtu(), &mut self.udp_output);
                        }
                        self.udp_output.pop_front().map(OutboundFrame::from)
                    },
                    _ => match self.protocols.udp.poll_output(cx) {
                        Poll::Ready(packet) => packet.map(OutboundFrame::from),
                        _ => None,
                    },
                };
                if let Some(packet) = packet {
                    if source >= 2 {
                        if source != self.source { self.udp_burst = 0; self.udp_bytes = 0; }
                        self.udp_burst += 1; self.udp_bytes += packet.len();
                    } else { self.udp_burst = 0; self.udp_bytes = 0; }
                    self.output.push(packet);
                    if source >= 2 && self.udp_burst < MAX_BATCH_PACKETS && self.udp_bytes < MAX_BATCH_BYTES {
                        self.source = source;
                    } else {
                        self.source = (source + 1) % 4;
                        self.udp_burst = 0; self.udp_bytes = 0;
                    }
                    found = true;
                    break;
                }
                empty_mask |= bit;
            }
            if !found { break; }
        }
        // Invalid replies must not strand a valid suffix, but a malformed
        // flood must still return control after one bounded scan.
        if self.output.is_empty() && udp_groups == DEVICE_BATCH { cx.waker().wake_by_ref(); }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod forward_tests;
