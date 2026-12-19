use std::{
    io,
    iter::once,
    pin::Pin,
    task::{Context, Poll},
};

use futures::{Sink, ready};
use tokio::time::Instant;

use crate::proxy::{
    datagram::{
        UdpPacket,
        batch::{BatchResult, DatagramBatch, MAX_BATCH_PACKETS, PacketBatch},
    },
    direct::recv::recv_batch_map,
    shadowsocks::batch::{
        FreshSendOutcome, MAX_EMPTY_RECV_BATCHES_PER_POLL, SliceBuild,
        collect_datagram_slices, empty_datagram_slices, mtu_exceeded_error,
        send_fresh_in_scratch,
    },
    utils::udp_batch,
};

use super::datagram::{
    InboundShadowsocksDatagram, decode_inbound_packet, encode_inbound_response,
};

impl InboundShadowsocksDatagram {
    fn poll_drain_encrypted(&mut self, cx: &mut Context<'_>) -> Poll<BatchResult> {
        loop {
            if self.pending_queue.packets.is_empty() {
                if self.pending_queue.promote_deferred() {
                    continue;
                }
                let result = match self.pending_queue.preparation_error.take() {
                    Some(error) => BatchResult::failed(error),
                    None => BatchResult::sent(0),
                };
                return Poll::Ready(result);
            }

            let mut dropped = 0usize;
            let mut first_destination = None;
            while let Some(front) = self.pending_queue.packets.front() {
                if let Some(destination) = self.sessions.live_addr(&front.meta) {
                    first_destination = Some(destination);
                    break;
                }
                self.pending_queue.packets.pop_front();
                dropped += 1;
            }
            // Report any dropped expired prefix immediately so the outer batch
            // stays aligned even if the next live packet hits Pending or deferred
            // promotion needs another pass.
            if dropped > 0 {
                return Poll::Ready(BatchResult::sent(dropped));
            }

            let first_destination =
                first_destination.expect("non-empty pending queue had live front");
            let mut pending_iter = self.pending_queue.packets.iter();
            let first_packet = pending_iter.next().expect("non-empty pending queue");
            let (io, _) = self.socket.split_mut();
            let mtu = io.mtu();
            let mut slices = empty_datagram_slices();
            let live_items = once((first_packet.data.as_ref(), first_destination)).chain(
                pending_iter.map_while(|pending| {
                    self.sessions
                        .live_addr(&pending.meta)
                        .map(|destination| (pending.data.as_ref(), destination))
                }),
            );
            let count = match collect_datagram_slices(&mut slices, mtu, live_items) {
                SliceBuild::Ready(count) => count,
                SliceBuild::Oversized => {
                    self.pending_queue.packets.pop_front();
                    return Poll::Ready(BatchResult::failed(mtu_exceeded_error()));
                }
            };
            let ipv6 = match io.local_is_ipv6() {
                Ok(ipv6) => ipv6,
                Err(error) => {
                    self.pending_queue.packets.pop_front();
                    return Poll::Ready(BatchResult::failed(error));
                }
            };
            let result = ready!(udp_batch::poll_send_batch(io, ipv6, cx, &slices[..count]));
            let now = Instant::now();
            for _ in 0..result.sent {
                let pending = self
                    .pending_queue
                    .packets
                    .pop_front()
                    .expect("spilled session");
                self.sessions.touch(&pending.meta, now);
            }
            if result.error.is_some() {
                self.pending_queue.packets.pop_front();
            }
            let error = if result.error.is_some() {
                result.error
            } else {
                self.pending_queue.take_error_if_drained()
            };
            return Poll::Ready(BatchResult {
                sent: result.sent,
                error,
                fatal: result.fatal,
            });
        }
    }
}

impl DatagramBatch for InboundShadowsocksDatagram {
    fn poll_send_batch(
        &mut self,
        cx: &mut Context<'_>,
        batch: &mut PacketBatch,
    ) -> Poll<BatchResult> {
        if self.pending_send.is_some()
            && let Err(error) = ready!(Pin::new(&mut *self).poll_flush(cx))
        {
            return Poll::Ready(BatchResult::failed(error));
        }
        if self.pending_queue.has_pending() {
            return self.poll_drain_encrypted(cx);
        }

        let (io, codec) = self.socket.split_mut();
        match io.poll_send_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(BatchResult::failed(error)),
            Poll::Ready(Ok(())) => {}
        }
        let ipv6 = match io.local_is_ipv6() {
            Ok(ipv6) => ipv6,
            Err(error) => return Poll::Ready(BatchResult::failed(error)),
        };
        let mtu = io.mtu();
        let now_secs = codec.current_timestamp();
        let now = Instant::now();
        let sessions = &mut self.sessions;

        let outcome = send_fresh_in_scratch(
            sessions,
            batch,
            mtu,
            MAX_BATCH_PACKETS,
            &mut self.pending_queue,
            |sessions, packet, scratch| {
                encode_inbound_response(sessions, codec, packet, scratch, now_secs)
            },
            |slices| udp_batch::try_send_batch(io, ipv6, slices),
            |sessions, pending| sessions.touch(pending, now),
        );

        match outcome {
            FreshSendOutcome::Ready(result) => Poll::Ready(result),
            FreshSendOutcome::WouldBlock => self.poll_drain_encrypted(cx),
        }
    }

    fn poll_recv_batch(
        &mut self,
        cx: &mut Context<'_>,
        packets: &mut Vec<UdpPacket>,
    ) -> Poll<Option<()>> {
        self.sessions.poll_expirations(cx);

        let mut empty_batches = 0usize;
        while empty_batches < MAX_EMPTY_RECV_BATCHES_PER_POLL {
            let (io, codec) = self.socket.split_mut();
            if let Err(error) = ready!(io.poll_recv_ready(cx)) {
                if self.recv_errors.record("shadowsocks inbound udp recv", &error) {
                    return Poll::Ready(None);
                }
                continue;
            }
            let mtu = io.mtu();
            let now_secs = codec.current_timestamp();
            let now = Instant::now();
            let allowed_sources = self.allowed_sources.as_ref();
            let sessions = &mut self.sessions;

            let result = recv_batch_map(
                io,
                MAX_BATCH_PACKETS,
                |data, raw_src| {
                    decode_inbound_packet(
                        codec,
                        allowed_sources,
                        sessions,
                        mtu,
                        now_secs,
                        now,
                        data,
                        raw_src,
                    )
                    .map(|(range, src_addr, dst_addr, inbound_user)| {
                        (range, (src_addr, dst_addr, inbound_user))
                    })
                },
                |data, _, (src_addr, dst_addr, inbound_user)| {
                    packets.push(UdpPacket {
                        data,
                        src_addr,
                        dst_addr,
                        inbound_user,
                    });
                },
            );
            match result {
                Ok(_) => self.recv_errors.reset(),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    if self.recv_errors.record("shadowsocks inbound udp recv", &error) {
                        return Poll::Ready(None);
                    }
                    continue;
                }
            }
            if !packets.is_empty() {
                return Poll::Ready(Some(()));
            }
            empty_batches += 1;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
