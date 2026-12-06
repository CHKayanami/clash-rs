use std::{array::from_fn, cell::RefCell, ops::Range};
use super::*;
use shadowsocks::relay::udprelay::proxy_socket::UdpPacketCodec;
use tokio::net::UdpSocket;
use crate::proxy::{
    datagram::batch::MAX_BATCH_BYTES,
    direct::recv::recv_batch_map,
    utils::udp_batch::{self, DatagramSlice},
};

const MAX_SEND_SCRATCH_CAPACITY: usize = 128 * 1024;
const DIRECT_SEND_BATCH_LIMIT: usize = if cfg!(any(target_os = "linux", target_os = "android")) {
    MAX_BATCH_PACKETS
} else {
    1
};

thread_local! {
    static UDP_SEND_SCRATCH: RefCell<BytesMut> = RefCell::new(BytesMut::new());
}

struct ScratchSlice {
    range: Range<usize>,
    dst_addr: SocketAddr,
}

fn poll_recv_decoded(socket: &UdpSocket, mtu: Option<usize>, cx: &mut Context<'_>,
    packets: &mut Vec<UdpPacket>,
    decode: &mut impl FnMut(&mut [u8]) -> Option<(Range<usize>, SocksAddr)>,
) -> Poll<io::Result<()>> {
    loop {
        ready!(socket.poll_recv_ready(cx))?;
        let result = recv_batch_map(socket, MAX_BATCH_PACKETS, |data, _| {
            if mtu.is_some_and(|mtu| data.len() > mtu) { None } else { decode(data) }
        }, |data, _, source| packets.push(UdpPacket { data, src_addr: source, ..Default::default() }));
        match result {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            result => return Poll::Ready(result.map(|_| ())),
        }
    }
}

fn spill_scratch_suffix(
    scratch: &BytesMut,
    slices: &[Option<ScratchSlice>],
    encrypted: &mut PacketBatch,
) {
    let total: usize = slices
        .iter()
        .map(|slot| slot.as_ref().expect("encoded suffix").range.len())
        .sum();
    let mut packed = BytesMut::with_capacity(total);
    for slot in slices {
        let slot = slot.as_ref().expect("encoded suffix");
        packed.extend_from_slice(&scratch[slot.range.clone()]);
    }
    let packed = packed.freeze();
    let mut offset = 0;
    for slot in slices {
        let slot = slot.as_ref().expect("encoded suffix");
        let len = slot.range.len();
        encrypted
            .push(UdpPacket {
                data: packed.slice(offset..offset + len),
                dst_addr: slot.dst_addr.into(),
                ..Default::default()
            })
            .expect("suffix fits encrypted packet batch");
        offset += len;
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
    UDP_SEND_SCRATCH.with_borrow_mut(|scratch| {
        scratch.clear();
        let mut encoded = [const { None::<ScratchSlice> }; MAX_BATCH_PACKETS];
        let mut encoded_count = 0usize;
        let mut send_count = 0usize;
        let mut mtu_error: Option<io::Error> = None;
        let mut prep_error: Option<io::Error> = None;

        for packet in batch.packets().take(max_packets.min(MAX_BATCH_PACKETS)) {
            let start = scratch.len();
            let address = AddressRef::from(&packet.dst_addr);
            match codec.encode_next_packet_into(address, ss_control, &packet.data, scratch) {
                Ok(()) => {
                    let end = scratch.len();
                    if encoded_count > 0 && end > MAX_BATCH_BYTES {
                        let deferred_data = Bytes::copy_from_slice(&scratch[start..end]);
                        scratch.truncate(start);
                        *deferred_encrypted = Some(UdpPacket {
                            data: deferred_data,
                            dst_addr: remote_addr.into(),
                            ..Default::default()
                        });
                        break;
                    }
                    let pkt_len = end - start;
                    encoded[encoded_count] = Some(ScratchSlice {
                        range: start..end,
                        dst_addr: remote_addr,
                    });
                    encoded_count += 1;
                    if mtu.is_some_and(|mtu| pkt_len > mtu) {
                        if send_count == 0 {
                            mtu_error = Some(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "encrypted UDP packet exceeds MTU",
                            ));
                        }
                        break;
                    }
                    send_count += 1;
                }
                Err(error) => {
                    scratch.truncate(start);
                    prep_error = Some(error.into());
                    break;
                }
            }
        }

        let outcome = if send_count == 0 {
            let error = mtu_error
                .or(prep_error)
                .expect("empty fresh batch without error");
            Ok(BatchResult::failed(error))
        } else {
            let mut slices = from_fn::<_, MAX_BATCH_PACKETS, _>(|_| DatagramSlice {
                header: &[],
                payload: &[],
                destination: remote_addr,
            });
            for i in 0..send_count {
                let slot = encoded[i].as_ref().expect("encoded slice");
                slices[i] = DatagramSlice {
                    header: &[],
                    payload: &scratch[slot.range.clone()],
                    destination: slot.dst_addr,
                };
            }
            match try_send(&slices[..send_count]) {
                Ok(result) => {
                    let retain_start = result.sent + usize::from(result.error.is_some());
                    if retain_start < encoded_count {
                        spill_scratch_suffix(
                            scratch,
                            &encoded[retain_start..encoded_count],
                            encrypted,
                        );
                        *preparation_error = prep_error;
                        Ok(BatchResult {
                            sent: result.sent,
                            error: result.error,
                            fatal: result.fatal,
                        })
                    } else if let Some(error) = result.error {
                        *preparation_error = prep_error;
                        Ok(BatchResult {
                            sent: result.sent,
                            error: Some(error),
                            fatal: result.fatal,
                        })
                    } else {
                        Ok(BatchResult {
                            sent: result.sent,
                            error: prep_error,
                            fatal: false,
                        })
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    spill_scratch_suffix(scratch, &encoded[..encoded_count], encrypted);
                    *preparation_error = prep_error;
                    Err(error)
                }
                Err(error) => {
                    if 1 < encoded_count {
                        spill_scratch_suffix(scratch, &encoded[1..encoded_count], encrypted);
                    }
                    *preparation_error = prep_error;
                    Ok(BatchResult::failed(error))
                }
            }
        };

        if scratch.capacity() > MAX_SEND_SCRATCH_CAPACITY {
            *scratch = BytesMut::new();
        } else {
            scratch.clear();
        }
        outcome
    })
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
    fn recv_batch(&mut self, cx: &mut Context<'_>, encrypted: &mut Vec<UdpPacket>,
        packets: &mut Vec<UdpPacket>,
        decode: &mut impl FnMut(&mut [u8]) -> Option<(Range<usize>, SocksAddr)>,
    ) -> Poll<io::Result<()>>;

}

impl EncryptedTransport for ShadowsocksUdpIo {
    fn send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch) -> Poll<BatchResult> {
        self.state.get_mut().inner.poll_send_batch(cx, batch)
    }
    fn recv_batch(&mut self, cx: &mut Context<'_>, encrypted: &mut Vec<UdpPacket>,
        packets: &mut Vec<UdpPacket>,
        decode: &mut impl FnMut(&mut [u8]) -> Option<(Range<usize>, SocksAddr)>,
    ) -> Poll<io::Result<()>> {
        let state = self.state.get_mut();
        if let Some(socket) = state.inner.physical_recv_socket() {
            return poll_recv_decoded(socket, None, cx, packets, decode);
        }
        if ready!(state.inner.poll_recv_batch(cx, encrypted)).is_none() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "shadowsocks transport closed")));
        }
        // Protocol chains and buffered reads own their packet storage. Keep
        // that ownership boundary; physical sockets decrypt in scratch above.
        for packet in encrypted.drain(..) {
            let mut data = packet.data.try_into_mut()
                .unwrap_or_else(|data| BytesMut::from(data.as_ref()));
            let Some((range, source)) = decode(&mut data) else { continue; };
            packets.push(UdpPacket { data: data.freeze().slice(range), src_addr: source, ..Default::default() });
        }
        Poll::Ready(Ok(()))
    }

}

impl EncryptedTransport for ShadowsocksUdpSocket {
    fn send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch) -> Poll<BatchResult> {
        let mut slices = from_fn::<_, MAX_BATCH_PACKETS, _>(|_| DatagramSlice {
            header: &[], payload: &[], destination: SocketAddr::from(([0, 0, 0, 0], 0)),
        });
        let mut count = 0;
        for packet in batch.packets() {
            if self.mtu().is_some_and(|mtu| packet.data.len() > mtu) {
                if count == 0 {
                    return Poll::Ready(BatchResult::failed(io::Error::new(io::ErrorKind::InvalidInput, "encrypted UDP packet exceeds MTU")));
                }
                break;
            }
            let SocksAddr::Ip(destination) = packet.dst_addr else { unreachable!("encrypted packet destination") };
            slices[count] = DatagramSlice { header: &[], payload: &packet.data, destination };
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
        let mtu = self.mtu();
        match send_fresh_in_scratch(
            codec,
            ss_control,
            remote_addr,
            mtu,
            DIRECT_SEND_BATCH_LIMIT,
            batch,
            encrypted,
            deferred_encrypted,
            preparation_error,
            |slices| udp_batch::try_send_batch(self, ipv6, slices),
        ) {
            Ok(result) => FreshSend::Done(Poll::Ready(result)),
            // Spilled into `encrypted`; fall through to `send_batch` to arm readiness.
            Err(_) => FreshSend::Spilled,
        }
    }

    fn recv_batch(&mut self, cx: &mut Context<'_>, _: &mut Vec<UdpPacket>,
        packets: &mut Vec<UdpPacket>,
        decode: &mut impl FnMut(&mut [u8]) -> Option<(Range<usize>, SocksAddr)>,
    ) -> Poll<io::Result<()>> {
        poll_recv_decoded(self, self.mtu(), cx, packets, decode)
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
                    if let Some(packet) = self.deferred_encrypted.take() {
                        self.encrypted.push(packet).unwrap();
                        packets.next().expect("deferred ciphertext belongs to the first pending packet");
                    }
                    let (_, codec) = self.inner.split_mut();
                    for packet in packets {
                        let address = AddressRef::from(&packet.dst_addr);
                        // Reserve once, including for packets subsequently rejected by
                        // the byte budget or the transport. Pending retains ciphertext.
                        let encoded = codec.encode_next_packet_ref(address, &mut self.ss_control, &packet.data);
                        match encoded {
                            Ok(data) => {
                                if let Err(packet) = self.encrypted.push(UdpPacket { data, dst_addr: self.remote_addr.into(),
                                    ..Default::default() }) {
                                    self.deferred_encrypted = Some(packet);
                                    break;
                                }
                            }
                            Err(error) => { self.preparation_error = Some(error.into()); break; }
                        }
                    }
                }
            }
        }
        if self.encrypted.is_empty() {
            return Poll::Ready(BatchResult::failed(self.preparation_error.take().expect("preparation error")));
        }
        let (transport, _) = self.inner.split_mut();
        let result = ready!(transport.send_batch(cx, &mut self.encrypted));
        for _ in 0..result.sent { self.encrypted.complete(); }
        if result.error.is_some() { self.encrypted.complete(); }
        let error = if result.error.is_some() { result.error }
            else if self.encrypted.is_empty() { self.preparation_error.take() } else { None };
        Poll::Ready(BatchResult { sent: result.sent, error, fatal: result.fatal })
    }

    fn poll_recv_batch(&mut self, cx: &mut Context<'_>, packets: &mut Vec<UdpPacket>) -> Poll<Option<()>> {
        // Bound invalid-packet work too, so an invalid flood cannot monopolize
        // the executor. Successful packets retain independent datagram bounds.
        for _ in 0..MAX_CONSECUTIVE_RECV_ERRORS {
            let (transport, codec) = self.inner.split_mut();
            let result = ready!(transport.recv_batch(cx, &mut self.encrypted_recv,
                packets, &mut |data| decode_response(codec, self.ss_control.client_session_id,
                    &mut self.server_sessions, data)));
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
            if !packets.is_empty() { return Poll::Ready(Some(())); }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

fn decode_response(codec: &mut UdpPacketCodec, client_session_id: u64,
    sessions: &mut ServerSessions, data: &mut [u8]) -> Option<(Range<usize>, SocksAddr)> {
    let (range, address, control) = match codec.decode_packet_range(data) {
        Ok(decoded) => decoded,
        Err(error) => { debug!(%error, "dropping invalid shadowsocks UDP packet"); return None; }
    };
    if !accept_response(control, client_session_id, sessions) { return None; }
    let source = match address {
        Address::SocketAddress(address) => address.into(),
        Address::DomainNameAddress(host, port) => SocksAddr::Domain(host.into(), port),
    };
    Some((range, source))
}
