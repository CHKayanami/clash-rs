//! Indexed L3 delivery and bounded round-robin protocol output.
use smoltcp::{phy::{Checksum, ChecksumCapabilities}, time::{Duration, Instant}, wire::{
    IpProtocol, IpRepr, IpVersion, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr,
    TcpControl, TcpPacket, TcpRepr, checksum,
}};
use crate::link::{output::{Output, Permit}, packet::IpPacket};
use crate::{Packet, link::{device::NetstackDevice, icmp::IcmpResponder}};
use super::{buffers::Buffers, protocol::{Context, Socket, State}, connections::{SocketHandle, SocketTable},
    schedule::Schedule, replies::Replies};
use std::{convert::Infallible, net::SocketAddr};

pub(crate) const OUTPUT_PACKETS: usize = 128;
pub(crate) const OUTPUT_BYTES: usize = 512 * 1024;
pub(crate) const OUTPUT_BURST: usize = 4;
pub(crate) const SOLO_OUTPUT_BURST: usize = 12;

pub(crate) struct Egress {
    pub packets: usize,
    pub bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IngressStatus {
    Drained,
    RepliesFull,
    OutputFull,
}

pub(crate) struct Driver {
    context: Context,
    icmp: Option<IcmpResponder>,
    mtu: usize,
    schedule: Schedule,
    replies: Replies,
    ingress_dirty: Vec<SocketHandle>,
    plain_borrowed_output: bool,
}

impl Driver {
    pub fn new(mtu: usize) -> Self {
        Self { context: Context::new(mtu), icmp: None, mtu, schedule: Schedule::default(), replies: Replies::default(),
            ingress_dirty: Vec::with_capacity(32), plain_borrowed_output: false }
    }

    pub fn enable_tcp_gso(&mut self) { self.context.enable_tcp_gso(); }

    pub fn enable_plain_tcp_output(&mut self) { self.plain_borrowed_output = true; }

    #[cfg(test)]
    pub fn ingress(&mut self, now: Instant, device: &mut NetstackDevice,
        sockets: &mut SocketTable) -> IngressStatus {
        self.ingress_with(now, device, sockets, &mut |_, _, _, _| false)
    }

    pub fn ingress_with(&mut self, now: Instant, device: &mut NetstackDevice,
        sockets: &mut SocketTable,
        transmit: &mut dyn FnMut(&[u8], &[u8], &[u8], Option<u16>) -> bool) -> IngressStatus {
        self.context.set_now(now);
        let partial = self.context.tcp_gso();
        let (input, output) = device.split();
        self.replies.flush(output);
        let mut needs_output = false;
        // One processed TCP input produces at most one immediate reply. Local
        // reply capacity is guaranteed before process() commits socket state.
        while self.replies.has_capacity() {
            let Some(packet) = input.pop_front() else { break; };
            let data = packet.data();
            let parsed = parse_ip(data);
            let Some((ip, payload)) = parsed else { continue; };
            if matches!(ip.next_header(), IpProtocol::Icmp | IpProtocol::Icmpv6) {
                // Preserve ICMP's existing paired receive/transmit reservation.
                if output.capacity() == 0 {
                    input.push_front(packet);
                    needs_output = true;
                    break;
                }
                self.icmp.get_or_insert_with(|| IcmpResponder::new(output, self.mtu))
                    .respond(packet, output);
                continue;
            }
            if ip.next_header() != IpProtocol::Tcp
                || !ip.src_addr().is_unicast() || !ip.dst_addr().is_unicast() { continue; }
            let Ok(tcp) = TcpPacket::new_checked(payload) else { continue; };
            let Some(repr) = parse_tcp(&tcp, &ip, packet.rx_checksum_verified()) else { continue; };
            let flow = (SocketAddr::new(ip.src_addr().into(), repr.src_port),
                SocketAddr::new(ip.dst_addr().into(), repr.dst_port));
            let handle = sockets.find(&flow);
            let mut reply = None;
            if let Some(handle) = handle {
                let entry = sockets.entry_mut(handle);
                if entry.socket.accepts(&mut self.context, &ip, &repr) {
                    reply = entry.socket.process(&mut self.context, &ip, &repr);
                } else if repr.control != TcpControl::Rst {
                    reply = Some(Socket::rst_reply(&ip, &repr));
                }
                let syn_received = entry.socket.state() == State::SynReceived;
                if syn_received {
                    entry.mark_started();
                }
                if let Some((ip, tcp)) = reply {
                    send_reply(&mut self.replies, output, partial, self.plain_borrowed_output, ip, tcp, transmit);
                } else if repr.control == TcpControl::Syn && syn_received {
                    // Commit SYN transmission into the reserved local reply space.
                    // Deferred SYN|ACK must precede application close/data output.
                    let result: Result<(), Infallible> = entry.socket
                        .dispatch(&mut self.context, |_, _, (ip, tcp)| {
                            send_reply(&mut self.replies, output, partial, self.plain_borrowed_output, ip, tcp, transmit);
                            Ok(())
                        });
                    result.expect("reserved SYN response capacity");
                }
                if !self.ingress_dirty.contains(&handle) {
                    self.ingress_dirty.push(handle);
                }
            } else if repr.control != TcpControl::Rst {
                let (ip, tcp) = Socket::rst_reply(&ip, &repr);
                send_reply(&mut self.replies, output, partial, self.plain_borrowed_output, ip, tcp, transmit);
            }
        }
        // Preserve first-seen order, including when output backpressure stops
        // ingress early. Retain the scratch allocation for the next batch.
        for index in 0..self.ingress_dirty.len() {
            self.refresh(now, self.ingress_dirty[index], sockets);
        }
        self.ingress_dirty.clear();
        if input.is_empty() { IngressStatus::Drained }
        else if needs_output { IngressStatus::OutputFull }
        else {
            IngressStatus::RepliesFull
        }
    }

    pub fn reply_capacity_available(&self) -> bool { self.replies.has_capacity() }

    /// Admission reuses checked headers; only new SYNs need full validation.
    pub fn valid_syn_parsed(packet: &IpPacket<&[u8]>,
        tcp: &TcpPacket<&[u8]>, verified: bool) -> bool {
        let ip = match packet {
            IpPacket::Ipv4(packet) => {
                if packet.more_frags() || packet.frag_offset() != 0 { return false; }
                let Ok(repr) = Ipv4Repr::parse(packet, &ChecksumCapabilities::default()) else { return false; };
                IpRepr::Ipv4(repr)
            },
            IpPacket::Ipv6(packet) => {
                let Ok(repr) = Ipv6Repr::parse(packet) else { return false; };
                IpRepr::Ipv6(repr)
            },
        };
        if !ip.src_addr().is_unicast() || !ip.dst_addr().is_unicast() { return false; }
        parse_tcp(tcp, &ip, verified)
            .is_some_and(|repr| repr.control == TcpControl::Syn && repr.ack_number.is_none())
    }

    #[cfg(test)]
    fn valid_syn(packet: &Packet) -> bool {
        let Ok(ip) = IpPacket::new_checked(packet.data()) else { return false; };
        if ip.protocol() != IpProtocol::Tcp { return false; }
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else { return false; };
        Self::valid_syn_parsed(&ip, &tcp, packet.rx_checksum_verified())
    }

    pub fn refresh(&mut self, now: Instant, handle: SocketHandle, sockets: &mut SocketTable) {
        self.context.set_now(now);
        let entry = sockets.entry_mut(handle);
        let started = entry.started();
        let socket = &mut entry.socket;
        if !socket.is_active() && socket.remote_endpoint().is_none()
            && (started || socket.state() != State::Listen) {
            self.schedule.complete(handle);
        } else {
            self.schedule.update(handle, socket.poll_at(&mut self.context));
        }
    }

    pub fn remove(&mut self, handle: SocketHandle, sockets: &mut SocketTable) {
        self.schedule.remove(handle);
        sockets.remove(handle);
    }

    /// A small burst per ready connection, then rotate to the tail. Keep both
    /// packet and byte budgets independent of MTU and active connection count.
    #[cfg(test)]
    pub fn poll_egress(&mut self, now: Instant, device: &mut NetstackDevice, sockets: &mut SocketTable) {
        self.poll_egress_with(now, device, sockets, &mut |_, _, _, _| false);
    }

    #[cfg(test)]
    pub fn poll_egress_with(&mut self, now: Instant, device: &mut NetstackDevice, sockets: &mut SocketTable,
        transmit: &mut dyn FnMut(&[u8], &[u8], &[u8], Option<u16>) -> bool) {
        let mut egress = self.begin_egress(now, device);
        self.poll_egress_from(now, device, sockets, &mut egress, transmit);
    }

    pub fn begin_egress(&mut self, now: Instant, device: &mut NetstackDevice) -> Egress {
        self.context.set_now(now);
        self.schedule.expire(now, OUTPUT_PACKETS);
        let (_, output) = device.split();
        // Previously committed immediate replies precede all protocol data,
        // FINs and RSTs. Timer expiry above still advances while output is full.
        let (packets, bytes) = self.replies.flush(output);
        Egress { packets, bytes }
    }

    pub fn flush_socket(&mut self, now: Instant, device: &mut NetstackDevice, handle: SocketHandle,
        socket: &mut Socket<'_>, max_packets: usize, egress: &mut Egress,
        transmit: &mut dyn FnMut(&[u8], &[u8], &[u8], Option<u16>) -> bool) -> usize {
        // Inline application work shares the protocol FIFO: it must not spend
        // the round's output budget ahead of an older ready connection.
        if !self.replies.is_empty() || max_packets == 0 || !self.schedule.can_dispatch(handle)
            || egress.packets >= OUTPUT_PACKETS || egress.bytes >= OUTPUT_BYTES {
            return 0;
        }
        if !device.output_available() { return 0; }
        self.context.set_now(now);
        let (_, output) = device.split();
        let peer_mss = socket.peer_mss();
        let mut sent = 0;
        for _ in 0..max_packets {
            match Self::dispatch_one(&mut self.context, self.mtu, peer_mss, output, egress, socket,
                transmit, self.plain_borrowed_output) {
                Ok(true) => sent += 1,
                Ok(false) | Err(()) => break,
            }
        }
        // The caller refreshes protocol readiness after its local mutations.
        // Preserve timers and completion bookkeeping until that refresh.
        if sent > 0 { self.schedule.remove_ready(handle); }
        sent
    }

    pub fn poll_egress_from(&mut self, now: Instant, device: &mut NetstackDevice, sockets: &mut SocketTable,
        egress: &mut Egress, transmit: &mut dyn FnMut(&[u8], &[u8], &[u8], Option<u16>) -> bool) {
        self.context.set_now(now);
        if !self.replies.is_empty() {
            return;
        }
        let (_, output) = device.split();
        // Also bound visits that produce no packets (for example a timer that
        // changes state), independently of the emitted-packet budget.
        for _ in 0..OUTPUT_PACKETS {
            if egress.packets >= OUTPUT_PACKETS || egress.bytes >= OUTPUT_BYTES
                || output.capacity() == 0 { break; }
            let Some(handle) = self.schedule.pop_ready() else { break; };
            let socket = sockets.get_mut(handle);
            let reader_blocked = Buffers::read_budget(socket) == 0;
            let peer_mss = socket.peer_mss();
            // Preserve the short round-robin quantum under contention. A lone
            // ready flow can amortize scheduling, still within byte/packet caps.
            let burst = if self.schedule.has_ready() { OUTPUT_BURST } else { SOLO_OUTPUT_BURST };
            let mut sent_in_burst = false;
            let mut blocked = false;
            for _ in 0..burst {
                if egress.packets >= OUTPUT_PACKETS || egress.bytes >= OUTPUT_BYTES
                    || output.capacity() == 0 { break; }
                match Self::dispatch_one(&mut self.context, self.mtu, peer_mss, output, egress, socket,
                    transmit, self.plain_borrowed_output) {
                    Ok(true) => sent_in_burst = true,
                    Ok(false) => break,
                    Err(()) => {
                        blocked = true;
                        break;
                    }
                }
            }
            Self::wake_reader(socket, reader_blocked);
            if blocked && !sent_in_burst {
                self.schedule.retry(handle);
                return;
            }
            self.refresh(now, handle, sockets);
            if blocked { return; }
        }
    }

    fn dispatch_one(context: &mut Context, mtu: usize, peer_mss: usize,
        output: &mut Output, egress: &mut Egress, socket: &mut Socket<'_>,
        transmit: &mut dyn FnMut(&[u8], &[u8], &[u8], Option<u16>) -> bool,
        plain_borrowed_output: bool) -> Result<bool, ()> {
        let partial = context.tcp_gso();
        let direct = output.len() == 0 && (partial || plain_borrowed_output);
        if egress.packets >= OUTPUT_PACKETS || egress.bytes >= OUTPUT_BYTES
            || output.capacity() == 0 {
            return Err(());
        }
        let mut emitted = false;
        socket.dispatch_split(context, partial, |cx, _, (ip, tcp, tail)| {
            let total_payload = tcp.payload.len() + tail.len();
            let length = ip.header_len() + tcp.header_len() + total_payload;
            if egress.bytes + length > OUTPUT_BYTES { return Err(()); }
            let ip_len = ip.header_len();
            let mss = peer_mss.min(mtu - ip_len - 20)
                .saturating_sub(tcp.header_len() - 20);
            let segmentation = (cx.tcp_gso() && mss > 0 && total_payload > mss)
                .then_some(mss as u16);
            if direct {
                let mut header = [0u8; 100];
                let len = ip_len + tcp.header_len();
                let header = &mut header[..len];
                encode_header_with_len(header, ip, &tcp, total_payload);
                if !partial { complete_tcp_checksum(&mut header[ip_len..], tcp.payload); }
                if transmit(header, tcp.payload, tail, segmentation) {
                    egress.bytes += length;
                    egress.packets += 1;
                    emitted = true;
                    return Ok(());
                }
                let permit = output.reserve().ok_or(())?;
                egress.bytes += length;
                egress.packets += 1;
                emitted = true;
                let mut bytes = Vec::with_capacity(length);
                bytes.extend_from_slice(header);
                bytes.extend_from_slice(tcp.payload);
                bytes.extend_from_slice(tail);
                if partial && segmentation.is_none() {
                    let (hdr, body) = bytes.split_at_mut(len);
                    complete_tcp_checksum(&mut hdr[ip_len..], body);
                }
                let packet = Packet::new(bytes);
                let packet = match segmentation {
                    Some(size) => packet.with_tcp_segmentation(size),
                    None => packet,
                };
                permit.send(packet);
                return Ok(());
            }
            let permit = output.reserve().ok_or(())?;
            egress.bytes += length;
            egress.packets += 1;
            emitted = true;
            emit_parts(permit, ip, tcp, tail, segmentation);
            Ok(())
        })?;
        Ok(emitted)
    }

    pub fn has_other_ready(&self, handle: SocketHandle) -> bool { self.schedule.has_other_ready(handle) }

    fn wake_reader(socket: &mut Socket<'_>, was_blocked: bool) {
        // Dispatch reduces unsent without freeing backing storage. Wake only
        // the zero-to-readable transition, not every packet or retransmission.
        if was_blocked && Buffers::read_budget(socket) > 0 { socket.wake_send(); }
    }

    #[cfg(test)]
    fn poll(&mut self, now: Instant, device: &mut NetstackDevice, sockets: &mut SocketTable) {
        self.ingress(now, device, sockets);
        self.poll_egress(now, device, sockets);
    }


    pub fn pop_completed(&mut self) -> Option<SocketHandle> { self.schedule.pop_completed() }

    // Deferred control replies remain work even without a live socket/timer.
    pub fn has_ready(&self) -> bool { !self.replies.is_empty() || self.schedule.has_ready() }

    pub(crate) fn tcp_gso_payload(&self, socket: &Socket<'_>) -> Option<usize> {
        self.context.tcp_gso().then(|| socket.gso_frame_payload(self.mtu)).flatten()
    }

    pub fn poll_delay(&self, now: Instant) -> Option<Duration> { self.schedule.delay(now) }
}

fn parse_ip(data: &[u8]) -> Option<(IpRepr, &[u8])> {
    match IpVersion::of_packet(data).ok()? {
        IpVersion::Ipv4 => {
            let packet = Ipv4Packet::new_checked(data).ok()?;
            if packet.more_frags() || packet.frag_offset() != 0 { return None; }
            let repr = Ipv4Repr::parse(&packet, &ChecksumCapabilities::default()).ok()?;
            let start = usize::from(packet.header_len());
            let end = usize::from(packet.total_len());
            Some((IpRepr::Ipv4(repr), &data[start..end]))
        }
        IpVersion::Ipv6 => {
            let packet = Ipv6Packet::new_checked(data).ok()?;
            let repr = Ipv6Repr::parse(&packet).ok()?;
            Some((IpRepr::Ipv6(repr), &data[40..40 + usize::from(packet.payload_len())]))
        }
    }
}

fn parse_tcp<'a>(packet: &TcpPacket<&'a [u8]>, ip: &IpRepr, verified: bool) -> Option<TcpRepr<'a>> {
    let mut checksums = ChecksumCapabilities::default();
    if verified { checksums.tcp = Checksum::Tx; }
    TcpRepr::parse(packet, &ip.src_addr(), &ip.dst_addr(), &checksums).ok()
}

fn emit_parts(permit: Permit<'_>, ip: IpRepr, tcp: TcpRepr<'_>, tail: &[u8], segmentation: Option<u16>) {
    permit.send(build_packet_parts(ip, tcp, tail, segmentation));
}

fn send_reply(
    replies: &mut Replies,
    output: &mut Output,
    partial: bool,
    plain_borrowed: bool,
    ip: IpRepr,
    tcp: TcpRepr<'_>,
    transmit: &mut dyn FnMut(&[u8], &[u8], &[u8], Option<u16>) -> bool,
) {
    assert!(tcp.payload.is_empty(), "only immediate control replies may be deferred");
    if replies.is_empty() && output.len() == 0 && (partial || plain_borrowed) {
        let mut header = [0u8; 100];
        let ip_len = ip.header_len();
        let len = ip_len + tcp.header_len();
        let header = &mut header[..len];
        encode_header_with_len(header, ip, &tcp, 0);
        if !partial { complete_tcp_checksum(&mut header[ip_len..], &[]); }
        if transmit(header, &[], &[], None) { return; }
        if partial { complete_tcp_checksum(&mut header[ip_len..], &[]); }
        replies.send(Packet::new(header.to_vec()), output);
        return;
    }
    replies.send(reply_packet(ip, tcp), output);
}

fn reply_packet(ip: IpRepr, tcp: TcpRepr<'_>) -> Packet {
    assert!(tcp.payload.is_empty(), "only immediate control replies may be deferred");
    build_packet_parts(ip, tcp, &[], None)
}

fn build_packet_parts(ip: IpRepr, tcp: TcpRepr<'_>, tail: &[u8], segmentation: Option<u16>) -> Packet {
    let ip_len = ip.header_len();
    let len = ip_len + tcp.header_len();
    let total_payload = tcp.payload.len() + tail.len();
    let mut bytes = Vec::with_capacity(len + total_payload);
    bytes.resize(len, 0);
    encode_header_with_len(&mut bytes, ip, &tcp, total_payload);
    bytes.extend_from_slice(tcp.payload);
    bytes.extend_from_slice(tail);
    if segmentation.is_none() {
        let (hdr, body) = bytes.split_at_mut(len);
        complete_tcp_checksum(&mut hdr[ip_len..], body);
    }
    let packet = Packet::new(bytes);
    match segmentation {
        Some(size) => packet.with_tcp_segmentation(size),
        None => packet,
    }
}

#[cfg(test)]
mod tests;

/// Encode IP and TCP headers with the TCP pseudo-header sum as the checksum seed.
fn encode_header_with_len(bytes: &mut [u8], mut ip: IpRepr, tcp: &TcpRepr<'_>, total_payload: usize) {
    let tcp_len = tcp.header_len();
    let total_tcp_len = tcp_len + total_payload;
    ip.set_payload_len(total_tcp_len);
    let ip_len = ip.header_len();
    let mut checksums = ChecksumCapabilities::default();
    checksums.tcp = Checksum::Rx;
    match ip {
        IpRepr::Ipv4(repr) => repr.emit(&mut Ipv4Packet::new_unchecked(&mut bytes[..ip_len]), &checksums),
        IpRepr::Ipv6(repr) => repr.emit(&mut Ipv6Packet::new_unchecked(&mut bytes[..ip_len])),
    }
    let seed = checksum::pseudo_header(&ip.src_addr(), &ip.dst_addr(), IpProtocol::Tcp, total_tcp_len as u32);
    let header = TcpRepr { payload: &[], ..tcp.clone() };
    header.emit(&mut TcpPacket::new_unchecked(&mut bytes[ip_len..ip_len + tcp_len]),
        &ip.src_addr(), &ip.dst_addr(), &checksums);
    TcpPacket::new_unchecked(&mut bytes[ip_len..ip_len + tcp_len]).set_checksum(seed);
}

fn complete_tcp_checksum(header: &mut [u8], payload: &[u8]) {
    // The seed is in the TCP checksum field, and the header length is
    // a multiple of four so payload summation starts on a word boundary.
    let sum = checksum::combine(&[checksum::data(header), checksum::data(payload)]);
    TcpPacket::new_unchecked(header).set_checksum(!sum);
}
