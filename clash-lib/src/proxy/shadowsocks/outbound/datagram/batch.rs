use std::{array::from_fn, ops::Range};

use bytes::Bytes;

use super::*;
use crate::proxy::{
    datagram::batch::MAX_BATCH_BYTES,
    direct::recv::recv_batch_map,
    shadowsocks::batch::{
        FreshEncode, FreshSendOutcome, MAX_EMPTY_RECV_BATCHES_PER_POLL, PendingPacket, SpillTarget,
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

struct OutboundSpill<'a> {
    remote: SocketAddr,
    encrypted: &'a mut PacketBatch,
    deferred: &'a mut Option<UdpPacket>,
    error: &'a mut Option<io::Error>,
}

impl OutboundSpill<'_> {
    fn packet(&self, data: Bytes) -> UdpPacket {
        UdpPacket { data, dst_addr: self.remote.into(), ..Default::default() }
    }
}

impl SpillTarget<()> for OutboundSpill<'_> {
    fn retain(&mut self, packet: PendingPacket<()>) {
        self.encrypted.push(self.packet(packet.data))
            .expect("suffix fits encrypted packet batch");
    }

    fn finish(&mut self, deferred: Option<PendingPacket<()>>, error: Option<io::Error>) {
        *self.deferred = deferred.map(|p| self.packet(p.data));
        *self.error = error;
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::proxy::shadowsocks::outbound) fn send_fresh_in_scratch(
    codec: &mut UdpPacketCodec,
    ss_control: &mut UdpSocketControlData,
    remote_addr: SocketAddr,
    mtu: Option<usize>,
    max_packets: usize,
    batch: &PacketBatch,
    encrypted: &mut PacketBatch,
    deferred_encrypted: &mut Option<UdpPacket>,
    preparation_error: &mut Option<io::Error>,
    try_send: impl FnOnce(&[DatagramSlice<'_>]) -> io::Result<BatchResult>,
) -> io::Result<BatchResult> {
    let mut queue = OutboundSpill {
        remote: remote_addr,
        encrypted,
        deferred: deferred_encrypted,
        error: preparation_error,
    };
    let now_secs = codec.current_timestamp();
    let outcome = shared_send_fresh_in_scratch(
        &mut (),
        batch,
        mtu,
        max_packets,
        &mut queue,
        |(), packet, scratch| {
            let address = AddressRef::from(&packet.dst_addr);
            match codec.encode_next_packet_into_at(address, ss_control, &packet.data, scratch, now_secs) {
                Ok(()) => FreshEncode::Encoded {
                    dst_addr: remote_addr,
                    meta: (),
                },
                Err(error) => FreshEncode::Error(error.into()),
            }
        },
        try_send,
        |(), _| {},
    );
    match outcome {
        FreshSendOutcome::Ready(result) => Ok(result),
        FreshSendOutcome::WouldBlock => Err(io::Error::from(io::ErrorKind::WouldBlock)),
    }
}

pub(crate) enum FreshSend {
    Unsupported,
    Done(Poll<BatchResult>),
    Spilled,
}

pub(crate) trait EncryptedTransport: DatagramSend + DatagramReceive + Unpin {
    fn send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch) -> Poll<BatchResult>;
    #[allow(clippy::too_many_arguments)]
    fn send_fresh_batch(
        &mut self,
        _cx: &mut Context<'_>,
        _codec: &mut UdpPacketCodec,
        _ss_control: &mut UdpSocketControlData,
        _remote_addr: SocketAddr,
        _batch: &PacketBatch,
        _encrypted: &mut PacketBatch,
        _deferred_encrypted: &mut Option<UdpPacket>,
        _preparation_error: &mut Option<io::Error>,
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
        let mut slices = from_fn::<_, MAX_BATCH_PACKETS, _>(|_| DatagramSlice {
            header: &[],
            payload: &[],
            destination: SocketAddr::from(([0, 0, 0, 0], 0)),
        });
        let mut count = 0;
        for packet in batch.packets() {
            if self.mtu().is_some_and(|mtu| packet.data.len() > mtu) {
                if count == 0 {
                    return Poll::Ready(BatchResult::failed(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "encrypted UDP packet exceeds MTU",
                    )));
                }
                break;
            }
            let SocksAddr::Ip(destination) = packet.dst_addr else {
                unreachable!("encrypted packet destination")
            };
            slices[count] = DatagramSlice {
                header: &[],
                payload: &packet.data,
                destination,
            };
            count += 1;
        }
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
        remote_addr: SocketAddr,
        batch: &PacketBatch,
        encrypted: &mut PacketBatch,
        deferred_encrypted: &mut Option<UdpPacket>,
        preparation_error: &mut Option<io::Error>,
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
            codec, ss_control, remote_addr, self.mtu(), MAX_BATCH_PACKETS, batch,
            encrypted, deferred_encrypted, preparation_error,
            |slices| udp_batch::try_send_batch(self, ipv6, slices),
        ) {
            Ok(result) => FreshSend::Done(Poll::Ready(result)),
            // The suffix is already encoded. Re-poll to arm writable readiness.
            Err(_) => FreshSend::Spilled,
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
        if self.encrypted.is_empty() && self.preparation_error.is_none() {
            if let Err(error) = ready!(Pin::new(&mut *self).poll_flush(cx)) {
                return Poll::Ready(BatchResult::failed(error));
            }
            let fresh = if self.deferred_encrypted.is_none() {
                let (transport, codec) = self.inner.split_mut();
                transport.send_fresh_batch(
                    cx,
                    codec,
                    &mut self.ss_control,
                    self.remote_addr,
                    batch,
                    &mut self.encrypted,
                    &mut self.deferred_encrypted,
                    &mut self.preparation_error,
                )
            } else {
                FreshSend::Unsupported
            };
            match fresh {
                FreshSend::Done(poll) => return poll,
                FreshSend::Spilled => {}
                FreshSend::Unsupported => {
                    let mut packets = batch.packets();
                    let mut existing_bytes = 0usize;
                    if let Some(packet) = self.deferred_encrypted.take() {
                        existing_bytes = packet.data.len();
                        self.encrypted.push(packet).unwrap();
                        packets
                            .next()
                            .expect("deferred ciphertext belongs to the first pending packet");
                    }
                    let (_, codec) = self.inner.split_mut();
                    let now_secs = codec.current_timestamp();
                    let reserve_hint = batch
                        .bytes()
                        .saturating_add(batch.len() * 128)
                        .min(MAX_BATCH_BYTES);
                    let mut packed = BytesMut::with_capacity(reserve_hint);
                    let mut ranges: [Range<usize>; MAX_BATCH_PACKETS] = from_fn(|_| 0..0);
                    let mut packed_count = 0usize;
                    for packet in packets {
                        let address = AddressRef::from(&packet.dst_addr);
                        let start = packed.len();
                        // Reserve once, including for packets subsequently rejected by
                        // the byte budget or the transport. Pending retains ciphertext.
                        match codec.encode_next_packet_into_at(
                            address,
                            &mut self.ss_control,
                            &packet.data,
                            &mut packed,
                            now_secs,
                        ) {
                            Ok(()) => {
                                let end = packed.len();
                                if (self.encrypted.len() + packed_count > 0
                                    && existing_bytes + end > MAX_BATCH_BYTES)
                                    || self.encrypted.len() + packed_count >= MAX_BATCH_PACKETS
                                {
                                    self.deferred_encrypted = Some(UdpPacket {
                                        data: Bytes::copy_from_slice(&packed[start..end]),
                                        dst_addr: self.remote_addr.into(),
                                        ..Default::default()
                                    });
                                    packed.truncate(start);
                                    break;
                                }
                                ranges[packed_count] = start..end;
                                packed_count += 1;
                            }
                            Err(error) => {
                                packed.truncate(start);
                                self.preparation_error = Some(error.into());
                                break;
                            }
                        }
                    }
                    if packed_count > 0 {
                        let packed = packed.freeze();
                        for range in &ranges[..packed_count] {
                            let data = packed.slice(range.clone());
                            self.encrypted
                                .push(UdpPacket {
                                    data,
                                    dst_addr: self.remote_addr.into(),
                                    ..Default::default()
                                })
                                .expect("packed ciphertext fits encrypted packet batch");
                        }
                    }
                }
            }
        }
        if self.encrypted.is_empty() {
            return Poll::Ready(BatchResult::failed(
                self.preparation_error.take().expect("preparation error"),
            ));
        }
        let (transport, _) = self.inner.split_mut();
        let result = ready!(transport.send_batch(cx, &mut self.encrypted));
        for _ in 0..result.sent {
            self.encrypted.complete();
        }
        if result.error.is_some() {
            self.encrypted.complete();
        }
        let error = if result.error.is_some() {
            result.error
        } else if self.encrypted.is_empty() {
            self.preparation_error.take()
        } else {
            None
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
                Ok(()) => self.consecutive_recv_errors = 0,
                Err(error) => {
                    self.consecutive_recv_errors += 1;
                    if self.consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                        debug!(%error, "shadowsocks batch receive failed");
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
