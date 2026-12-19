use std::{
    array::from_fn,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use futures::{Sink, ready};
use shadowsocks::relay::AddressRef;
use tokio::time::Instant;
use tracing::{debug, error};

use crate::{
    proxy::{
        datagram::{
            UdpPacket,
            batch::{BatchResult, DatagramBatch, MAX_BATCH_PACKETS, PacketBatch},
        },
        direct::recv::recv_batch_map,
        shadowsocks::batch::{
            FreshEncode, FreshSendOutcome, MAX_CONSECUTIVE_RECV_ERRORS,
            MAX_EMPTY_RECV_BATCHES_PER_POLL, send_fresh_in_scratch,
        },
        utils::{
            ToCanonical,
            udp_batch::{self, DatagramSlice},
        },
    },
    session::SocksAddr,
};

use super::{datagram::InboundShadowsocksDatagram, session::PendingResponse};

impl InboundShadowsocksDatagram {
    fn poll_drain_encrypted(&mut self, cx: &mut Context<'_>) -> Poll<BatchResult> {
        let mut dropped = 0usize;
        while let Some(front) = self.pending_queue.front() {
            if self.sessions.live_addr(&front.meta).is_some() {
                break;
            }
            self.pending_queue.pop_front();
            dropped += 1;
        }
        // Report any dropped expired prefix immediately so the outer batch
        // stays aligned even if the next live packet hits Pending or deferred
        // promotion needs another pass.
        if dropped > 0 {
            return Poll::Ready(BatchResult::sent(dropped));
        }

        if self.pending_queue.packets.is_empty() {
            if self.pending_queue.promote_deferred() {
                return self.poll_drain_encrypted(cx);
            }
            let result = match self.pending_queue.preparation_error.take() {
                Some(error) => BatchResult::failed(error),
                None => BatchResult::sent(0),
            };
            return Poll::Ready(result);
        }

        let (io, _) = self.socket.split_mut();
        let mtu = io.mtu();
        let mut slices = from_fn::<_, MAX_BATCH_PACKETS, _>(|_| DatagramSlice {
            header: &[],
            payload: &[],
            destination: SocketAddr::from(([0, 0, 0, 0], 0)),
        });
        let mut count = 0usize;
        let mut oversized = false;
        for pending in &self.pending_queue.packets {
            let Some(destination) = self.sessions.live_addr(&pending.meta) else {
                break;
            };
            if mtu.is_some_and(|mtu| pending.data.len() > mtu) {
                oversized = count == 0;
                break;
            }
            slices[count] = DatagramSlice {
                header: &[],
                payload: &pending.data,
                destination,
            };
            count += 1;
        }
        if oversized {
            self.pending_queue.pop_front();
            return Poll::Ready(BatchResult::failed(io::Error::new(
                io::ErrorKind::InvalidInput,
                "encrypted UDP packet exceeds MTU",
            )));
        }
        let ipv6 = match io.local_is_ipv6() {
            Ok(ipv6) => ipv6,
            Err(error) => {
                self.pending_queue.pop_front();
                return Poll::Ready(BatchResult::failed(error));
            }
        };
        let result = ready!(udp_batch::poll_send_batch(io, ipv6, cx, &slices[..count]));
        let now = Instant::now();
        for _ in 0..result.sent {
            let pending = self.pending_queue.pop_front().expect("spilled session");
            self.sessions.touch(&pending.meta, now);
        }
        if result.error.is_some() {
            self.pending_queue.pop_front();
        }
        let error = if result.error.is_some() {
            result.error
        } else {
            self.pending_queue.take_error_if_drained()
        };
        Poll::Ready(BatchResult {
            sent: result.sent,
            error,
            fatal: result.fatal,
        })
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
                let SocksAddr::Ip(logical_addr) = packet.dst_addr else {
                    debug!(
                        "dropping Shadowsocks UDP response to non-IP destination {}",
                        packet.dst_addr
                    );
                    return FreshEncode::Skip;
                };
                let Some((session, client)) = sessions.resolve_by_logical_mut(logical_addr) else {
                    debug!(
                        "dropping Shadowsocks UDP response to expired session {logical_addr}"
                    );
                    return FreshEncode::Skip;
                };
                let addr = AddressRef::from(&packet.src_addr);
                match codec.encode_next_packet_into_at(
                    addr,
                    &mut client.ctrl,
                    &packet.data,
                    scratch,
                    now_secs,
                ) {
                    Ok(()) => FreshEncode::Encoded {
                        dst_addr: client.client_addr,
                        meta: PendingResponse {
                            session,
                            server_session_id: client.ctrl.server_session_id,
                        },
                    },
                    Err(error) => FreshEncode::Error(error.into()),
                }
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
                self.consecutive_recv_errors += 1;
                if self.consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                    error!(
                        "shadowsocks inbound udp recv failed {} times in a \
                         row, ending stream: {}",
                        self.consecutive_recv_errors, error
                    );
                    return Poll::Ready(None);
                }
                error!("failed to receive udp packet from socket: {}", error);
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
                    if mtu.is_some_and(|mtu| data.len() > mtu) {
                        return None;
                    }
                    let src = raw_src.to_canonical();
                    if allowed_sources.is_some_and(|ips| !ips.contains(&src.ip())) {
                        debug!("dropping non-local shadowsocks UDP source {}", src);
                        return None;
                    }
                    let (range, target, ctrl) =
                        match codec.decode_packet_range_ref_at(data, now_secs) {
                            Ok(decoded) => decoded,
                            Err(error) => {
                                debug!("dropping invalid shadowsocks udp packet: {}", error);
                                return None;
                            }
                        };
                    let client = sessions.accept_packet(src, ctrl, now)?;
                    let dst_addr = SocksAddr::from(target);
                    let src_addr = client.logical_addr.into();
                    let inbound_user = client.inbound_user.clone();
                    Some((range, (src_addr, dst_addr, inbound_user)))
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
                Ok(_) => self.consecutive_recv_errors = 0,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    self.consecutive_recv_errors += 1;
                    if self.consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                        error!(
                            "shadowsocks inbound udp recv failed {} times in a \
                             row, ending stream: {}",
                            self.consecutive_recv_errors, error
                        );
                        return Poll::Ready(None);
                    }
                    error!("failed to receive udp packet from socket: {}", error);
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
