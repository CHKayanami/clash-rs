use std::ops::Range;

use super::*;
use crate::proxy::{
    direct::recv::recv_batch_map,
    shadowsocks::batch::{
        FreshEncode, FreshSendOutcome, MAX_EMPTY_RECV_BATCHES_PER_POLL, OutboundPacketBatch,
        PacketQueue, SliceBuild, SpillQueue, collect_datagram_slices, empty_datagram_slices,
        encode_outbound_batch_to_queue, mtu_exceeded_error,
        send_fresh_in_scratch as shared_send_fresh_in_scratch,
    },
    utils::udp_batch::{self, DatagramSlice},
};
use shadowsocks::relay::udprelay::{current_unix_timestamp, proxy_socket::UdpPacketCodec};
use tokio::net::UdpSocket;

fn poll_recv_decoded(
    socket: &UdpSocket,
    mtu: Option<usize>,
    needs_timestamp: bool,
    cx: &mut Context<'_>,
    packets: &mut Vec<UdpPacket>,
    decode: &mut impl FnMut(&mut [u8], u64, Option<Instant>) -> Option<(Range<usize>, SocksAddr)>,
) -> Poll<io::Result<()>> {
    loop {
        ready!(socket.poll_recv_ready(cx))?;
        let now_secs = if needs_timestamp {
            current_unix_timestamp()
        } else {
            0
        };
        let now = needs_timestamp.then(Instant::now);
        let result = recv_batch_map(
            socket,
            MAX_BATCH_PACKETS,
            |data, _| {
                if mtu.is_some_and(|mtu| data.len() > mtu) {
                    None
                } else {
                    decode(data, now_secs, now)
                }
            },
            |data, _, source| {
                packets.push(UdpPacket {
                    data,
                    src_addr: source,
                    ..Default::default()
                })
            },
        );
        match result {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            result => return Poll::Ready(result.map(|_| ())),
        }
    }
}

fn encode_outbound_packet(
    codec: &mut UdpPacketCodec,
    ss_control: &mut UdpSocketControlData,
    now_secs: u64,
    packet: &UdpPacket,
    dst: &mut BytesMut,
) -> io::Result<()> {
    let address = AddressRef::from(&packet.dst_addr);
    codec
        .encode_next_packet_into_at(address, ss_control, &packet.data, dst, now_secs)
        .map_err(Into::into)
}

pub(in crate::proxy::shadowsocks::outbound) fn send_fresh_in_scratch(
    codec: &mut UdpPacketCodec,
    ss_control: &mut UdpSocketControlData,
    mtu: Option<usize>,
    max_packets: usize,
    batch: &PacketBatch,
    queue: &mut SpillQueue<(), OutboundPacketBatch>,
    try_send: impl FnOnce(&[DatagramSlice<'_>]) -> io::Result<BatchResult>,
) -> FreshSendOutcome {
    let remote_addr = queue.packets.remote_addr;
    let now_secs = codec.current_timestamp();
    shared_send_fresh_in_scratch(
        ss_control,
        batch,
        mtu,
        max_packets,
        queue,
        |ss_control, packet, scratch| {
            match encode_outbound_packet(codec, ss_control, now_secs, packet, scratch) {
                Ok(()) => FreshEncode::Encoded {
                    dst_addr: remote_addr,
                    meta: (),
                },
                Err(error) => FreshEncode::Error(error),
            }
        },
        try_send,
        |_, _| {},
    )
}

pub(crate) enum FreshSend {
    Unsupported,
    Done(Poll<BatchResult>),
    Spilled,
}

pub(crate) trait EncryptedTransport: DatagramSend + DatagramReceive + Unpin {
    fn send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch) -> Poll<BatchResult>;
    fn send_fresh_batch(
        &mut self,
        _cx: &mut Context<'_>,
        _codec: &mut UdpPacketCodec,
        _ss_control: &mut UdpSocketControlData,
        _batch: &PacketBatch,
        _queue: &mut SpillQueue<(), OutboundPacketBatch>,
    ) -> FreshSend {
        FreshSend::Unsupported
    }
    fn recv_batch(
        &mut self,
        cx: &mut Context<'_>,
        encrypted: &mut Vec<UdpPacket>,
        packets: &mut Vec<UdpPacket>,
        needs_timestamp: bool,
        decode: &mut impl FnMut(&mut [u8], u64, Option<Instant>) -> Option<(Range<usize>, SocksAddr)>,
    ) -> Poll<io::Result<()>>;
}

impl EncryptedTransport for ShadowsocksUdpIo {
    fn send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch) -> Poll<BatchResult> {
        self.state.get_mut().inner.poll_send_batch(cx, batch)
    }

    fn recv_batch(
        &mut self,
        cx: &mut Context<'_>,
        encrypted: &mut Vec<UdpPacket>,
        packets: &mut Vec<UdpPacket>,
        needs_timestamp: bool,
        decode: &mut impl FnMut(&mut [u8], u64, Option<Instant>) -> Option<(Range<usize>, SocksAddr)>,
    ) -> Poll<io::Result<()>> {
        let state = self.state.get_mut();
        if let Some(socket) = state.inner.physical_recv_socket() {
            return poll_recv_decoded(socket, None, needs_timestamp, cx, packets, decode);
        }
        if ready!(state.inner.poll_recv_batch(cx, encrypted)).is_none() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "shadowsocks transport closed",
            )));
        }
        // Protocol chains and buffered reads own their packet storage. Keep
        // that ownership boundary; physical sockets decrypt in scratch above.
        let now_secs = if needs_timestamp {
            current_unix_timestamp()
        } else {
            0
        };
        let now = needs_timestamp.then(Instant::now);
        for packet in encrypted.drain(..) {
            let mut data = packet
                .data
                .try_into_mut()
                .unwrap_or_else(|data| BytesMut::from(data.as_ref()));
            let Some((range, source)) = decode(&mut data, now_secs, now) else {
                continue;
            };
            packets.push(UdpPacket {
                data: data.freeze().slice(range),
                src_addr: source,
                ..Default::default()
            });
        }
        Poll::Ready(Ok(()))
    }
}

impl EncryptedTransport for ShadowsocksUdpSocket {
    fn send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch) -> Poll<BatchResult> {
        let mut slices = empty_datagram_slices();
        let count = match collect_datagram_slices(
            &mut slices,
            self.mtu(),
            batch.packets().map(|packet| {
                let SocksAddr::Ip(destination) = packet.dst_addr else {
                    unreachable!("encrypted packet destination")
                };
                (packet.data.as_ref(), destination)
            }),
        ) {
            SliceBuild::Ready(count) => count,
            SliceBuild::Oversized => return Poll::Ready(BatchResult::failed(mtu_exceeded_error())),
        };
        let ipv6 = match self.local_is_ipv6() {
            Ok(ipv6) => ipv6,
            Err(error) => return Poll::Ready(BatchResult::failed(error)),
        };
        udp_batch::poll_send_batch(self, ipv6, cx, &slices[..count])
    }

    fn send_fresh_batch(
        &mut self,
        cx: &mut Context<'_>,
        codec: &mut UdpPacketCodec,
        ss_control: &mut UdpSocketControlData,
        batch: &PacketBatch,
        queue: &mut SpillQueue<(), OutboundPacketBatch>,
    ) -> FreshSend {
        match self.poll_send_ready(cx) {
            Poll::Pending => return FreshSend::Done(Poll::Pending),
            Poll::Ready(Err(error)) => {
                return FreshSend::Done(Poll::Ready(BatchResult::failed(error)));
            }
            Poll::Ready(Ok(())) => {}
        }
        let ipv6 = match self.local_is_ipv6() {
            Ok(ipv6) => ipv6,
            Err(error) => return FreshSend::Done(Poll::Ready(BatchResult::failed(error))),
        };
        match send_fresh_in_scratch(
            codec,
            ss_control,
            self.mtu(),
            MAX_BATCH_PACKETS,
            batch,
            queue,
            |slices| udp_batch::try_send_batch(self, ipv6, slices),
        ) {
            FreshSendOutcome::Ready(result) => FreshSend::Done(Poll::Ready(result)),
            // The suffix is already encoded. Re-poll to arm writable readiness.
            FreshSendOutcome::WouldBlock => FreshSend::Spilled,
        }
    }

    fn recv_batch(
        &mut self,
        cx: &mut Context<'_>,
        _: &mut Vec<UdpPacket>,
        packets: &mut Vec<UdpPacket>,
        needs_timestamp: bool,
        decode: &mut impl FnMut(&mut [u8], u64, Option<Instant>) -> Option<(Range<usize>, SocksAddr)>,
    ) -> Poll<io::Result<()>> {
        poll_recv_decoded(self, self.mtu(), needs_timestamp, cx, packets, decode)
    }
}

impl<S: EncryptedTransport> DatagramBatch for OutboundDatagramShadowsocks<S> {
    fn poll_send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch) -> Poll<BatchResult> {
        if self.pending_queue.packets.is_empty() && self.pending_queue.preparation_error.is_none() {
            if let Err(error) = ready!(Pin::new(&mut *self).poll_flush(cx)) {
                return Poll::Ready(BatchResult::failed(error));
            }
            let fresh = if self.pending_queue.deferred.is_none() {
                let (transport, codec) = self.inner.split_mut();
                transport.send_fresh_batch(
                    cx,
                    codec,
                    &mut self.ss_control,
                    batch,
                    &mut self.pending_queue,
                )
            } else {
                FreshSend::Unsupported
            };
            match fresh {
                FreshSend::Done(poll) => return poll,
                FreshSend::Spilled => {}
                FreshSend::Unsupported => {
                    let (_, codec) = self.inner.split_mut();
                    let now_secs = codec.current_timestamp();
                    encode_outbound_batch_to_queue(
                        &mut self.ss_control,
                        batch,
                        MAX_BATCH_PACKETS,
                        &mut self.pending_queue,
                        |ss_control, packet, dst| {
                            encode_outbound_packet(codec, ss_control, now_secs, packet, dst)
                        },
                    );
                }
            }
        }
        if self.pending_queue.packets.is_empty() {
            return Poll::Ready(BatchResult::failed(
                self.pending_queue
                    .preparation_error
                    .take()
                    .expect("preparation error"),
            ));
        }
        let (transport, _) = self.inner.split_mut();
        let result = ready!(transport.send_batch(cx, &mut self.pending_queue.packets.batch));
        for _ in 0..result.sent {
            self.pending_queue.packets.batch.complete();
        }
        if result.error.is_some() {
            self.pending_queue.packets.batch.complete();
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

    fn poll_recv_batch(&mut self, cx: &mut Context<'_>, packets: &mut Vec<UdpPacket>) -> Poll<Option<()>> {
        // Decouple invalid-packet work from consecutive socket errors so an
        // invalid flood yields promptly to other tasks on the same worker.
        let mut empty_batches = 0usize;
        while empty_batches < MAX_EMPTY_RECV_BATCHES_PER_POLL {
            let (transport, codec) = self.inner.split_mut();
            let needs_timestamp = codec.needs_timestamp();
            let result = ready!(transport.recv_batch(
                cx,
                &mut self.encrypted_recv,
                packets,
                needs_timestamp,
                &mut |data, now_secs, now| {
                    decode_response(
                        codec,
                        self.ss_control.client_session_id,
                        &mut self.server_sessions,
                        data,
                        now_secs,
                        now,
                    )
                },
            ));
            match result {
                Ok(()) => self.recv_errors.reset(),
                Err(error) => {
                    if self.recv_errors.record("shadowsocks batch receive", &error) {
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

fn decode_response(
    codec: &mut UdpPacketCodec,
    client_session_id: u64,
    sessions: &mut ServerSessions,
    data: &mut [u8],
    now_secs: u64,
    now: Option<Instant>,
) -> Option<(Range<usize>, SocksAddr)> {
    let (range, address, control) = match codec.decode_packet_range_ref_at(data, now_secs) {
        Ok(decoded) => decoded,
        Err(error) => {
            debug!(%error, "dropping invalid shadowsocks UDP packet");
            return None;
        }
    };
    if !accept_response(control, client_session_id, sessions, now) {
        return None;
    }
    Some((range, SocksAddr::from(address)))
}
