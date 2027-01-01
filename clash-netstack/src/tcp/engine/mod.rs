//! One owner for packet admission, socket registration and TCP polling.
use super::{
    connections::{SocketHandle, SocketTable},
    driver::{
        Driver, Egress, IngressStatus, OUTPUT_BURST, OUTPUT_BYTES, OUTPUT_PACKETS,
        SOLO_OUTPUT_BURST,
    },
    protocol as tcp,
};
use crate::{
    Packet, PacketHeaders,
    link::device::NetstackDevice,
    link::packet::IpPacket,
    tcp::buffers::Buffers,
    tcp::forward::{Forward, aligned_batch_budget, past_handshake},
    tcp::listener::{TcpStreamHandle, closed_error, new_stream},
    tcp::ready::{Ready, ReadyQueue},
    tcp::schedule::Timers,
    tcp::stream::TcpStream,
};
use futures::task::waker_ref;
use smoltcp::{
    time::{Duration as StackDuration, Instant as StackInstant},
    wire::{IpProtocol, TcpPacket},
};
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{sync::mpsc, time::Instant};

const PACKET_BUDGET: usize = 32;
const SOCKET_BUDGET: usize = 64;
const BUFFER_TIMER_BUDGET: usize = 128;
const MAX_CONNECTIONS: usize = 10_000;

struct Entry {
    socket: SocketHandle,
    buffers: Buffers,
    handle: Arc<TcpStreamHandle>,
    forward: Option<Forward>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(forward) = self.forward.take() {
            forward.finish(Err(closed_error()));
        }
        // Also release a handoff submitted just as the engine stopped.
        self.handle.forward.lock().unwrap().take();
    }
}

pub(crate) struct Engine {
    driver: Driver,
    device: NetstackDevice,
    sockets: SocketTable,
    entries: Vec<Option<Entry>>,
    active_entries: usize,
    ready: Arc<ReadyQueue>,
    buffer_timers: Timers<Instant>,
    clock_origin: Instant,
}

impl Engine {
    fn new(output_packets: usize, mtu: usize) -> Self {
        Self {
            driver: Driver::new(mtu),
            device: NetstackDevice::new(output_packets),
            sockets: SocketTable::new(),
            entries: Vec::new(),
            active_entries: 0,
            ready: Arc::default(),
            buffer_timers: Timers::default(),
            clock_origin: Instant::now(),
        }
    }

    fn entry(&self, handle: SocketHandle) -> Option<&Entry> {
        self.entries
            .get(handle.index())
            .and_then(Option::as_ref)
            .filter(|entry| entry.socket == handle)
    }

    fn insert_entry(&mut self, handle: SocketHandle, entry: Entry) {
        let index = handle.index();
        if index >= self.entries.len() {
            self.entries.resize_with(index + 1, || None);
        }
        debug_assert!(self.entries[index].is_none(), "stale TCP engine entry");
        self.entries[index] = Some(entry);
        self.active_entries += 1;
    }

    fn remove_entry(&mut self, handle: SocketHandle) {
        let index = handle.index();
        if let Some(slot) = self.entries.get_mut(index)
            && slot.as_ref().is_some_and(|entry| entry.socket == handle)
        {
            slot.take();
            self.active_entries -= 1;
        }
    }

    fn contains_entry(&self, handle: SocketHandle) -> bool {
        self.entry(handle).is_some()
    }

    fn step_with_output(
        &mut self,
        ready_batch: &mut Vec<Arc<Ready>>,
        now: Instant,
        transmit: &mut dyn FnMut(&[u8], &[u8], &[u8], Option<u16>) -> bool,
    ) -> (bool, Option<StackDuration>) {
        // The protocol stack and Tokio timers advance on the same clock.
        let stack_now = StackInstant::ZERO
            + StackDuration::from(now.saturating_duration_since(self.clock_origin));
        self.expire_buffers(now);
        let ingress_status =
            self.driver
                .ingress_with(stack_now, &mut self.device, &mut self.sockets, transmit);
        self.reap_completed_at(now);
        let mut egress = self.driver.begin_egress(stack_now, &mut self.device);
        self.ready.take_batch(ready_batch, SOCKET_BUDGET);
        let mut remaining = ready_batch.drain(..);
        while let Some(ready) = remaining.next() {
            ready.begin_service();
            let contended = remaining.len() > 0
                || !self.ready.is_empty()
                || self.driver.has_other_ready(ready.handle);
            if self.service_with_egress(
                ready.handle,
                now,
                Some(stack_now),
                contended,
                &mut egress,
                transmit,
            ) && let Some(entry) = self.entry(ready.handle)
            {
                self.driver
                    .refresh(stack_now, entry.socket, &mut self.sockets);
            }
        }
        self.driver.poll_egress_from(
            stack_now,
            &mut self.device,
            &mut self.sockets,
            &mut egress,
            transmit,
        );
        self.reap_completed_at(now);
        let protocol_delay = self.driver.poll_delay(stack_now);
        let buffer_delay = self.buffer_timers.first().map(|deadline| {
            StackDuration::from(deadline.saturating_duration_since(now))
        });
        let delay = protocol_delay.into_iter().chain(buffer_delay).min();
        let blocked_output = !self.device.output_available();
        // Egress may have drained a local reply after ingress stopped.
        // Resume remaining TCP input even if that used the last output slot.
        let ingress_ready = !self.device.is_empty()
            && match ingress_status {
                IngressStatus::Drained => false,
                IngressStatus::RepliesFull => self.driver.reply_capacity_available(),
                IngressStatus::OutputFull => !blocked_output,
            };
        let work = !self.ready.is_empty()
            || ingress_ready
            || (self.driver.has_ready() && !blocked_output)
            || delay == Some(StackDuration::ZERO);
        (work, delay)
    }

    fn expire_buffers(&mut self, now: Instant) {
        for _ in 0..BUFFER_TIMER_BUDGET {
            let Some(handle) = self.buffer_timers.pop_due(now) else {
                break;
            };
            if let Some(entry) = self.entry(handle) {
                entry.handle.notify();
            }
        }
    }

    pub(super) fn admit(
        &mut self,
        frame: Packet,
        streams: &mpsc::Sender<TcpStream>,
    ) -> io::Result<Option<Packet>> {
        let data = frame.data();
        let Some(protocol) = PacketHeaders::peek_protocol(data) else { return Ok(None); };
        if !matches!(protocol, IpProtocol::Tcp | IpProtocol::Icmp | IpProtocol::Icmpv6) {
            return Ok(IpPacket::new_checked(data).is_ok().then_some(frame));
        }
        self.admit_classified(frame, protocol, streams)?;
        Ok(None)
    }

    pub(super) fn admit_classified(
        &mut self,
        frame: Packet,
        protocol: IpProtocol,
        streams: &mpsc::Sender<TcpStream>,
    ) -> io::Result<()> {
        if self.device.queue_len() == PACKET_BUDGET {
            log::trace!("TCP device input queue full, dropping packet");
            return Ok(());
        }
        // Only a new SYN can allocate socket state. All other IP/TCP header
        // and checksum checks happen in the driver before it processes input.
        let new_syn = if protocol == IpProtocol::Tcp {
            let data = frame.data();
            let Some(&first) = data.first() else { return Ok(()); };
            let start = if first >> 4 == 4 { usize::from(first & 15) * 4 } else { 40 };
            let Some(header) = data.get(start..start + 20).filter(|_| start >= 20)
                else { return Ok(()); };
            header[13] & 0x12 == 0x02
        } else { false };
        if new_syn {
            let Ok(packet) = IpPacket::new_checked(frame.data()) else { return Ok(()); };
            if packet.protocol() != IpProtocol::Tcp { return Ok(()); }
            let Ok(tcp) = TcpPacket::new_checked(packet.payload()) else { return Ok(()); };
            let tuple = (
                SocketAddr::new(packet.src_addr(), tcp.src_port()),
                SocketAddr::new(packet.dst_addr(), tcp.dst_port()),
            );
            if self.sockets.find(&tuple).is_some() {
                self.device.inject(frame);
                return Ok(());
            }
            if !Driver::valid_syn_parsed(&packet, &tcp, frame.rx_checksum_verified())
            {
                return Ok(());
            }
            if self.active_entries >= MAX_CONNECTIONS {
                return Ok(());
            }
            let permit = match streams.try_reserve() {
                Ok(permit) => permit,
                Err(_) => return Ok(()),
            };
            let (buffers, mut socket) = Buffers::new();
            socket.set_keep_alive(Some(StackDuration::from_secs(28)));
            socket.set_timeout(Some(StackDuration::from_secs(60)));
            socket.set_ack_delay(Some(Duration::from_millis(10).into()));
            socket.set_nagle_enabled(false);
            socket.set_congestion_control(tcp::CongestionControl::Cubic);
            socket
                .listen(tuple.1)
                .map_err(|error| io::Error::other(error.to_string()))?;
            let socket = self.sockets.add(socket, tuple);
            let ready = Ready::new(socket, self.ready.clone());
            let (stream, handle) = new_stream(tuple.0, tuple.1, ready.clone());
            self.insert_entry(
                socket,
                Entry {
                    socket,
                    buffers,
                    handle,
                    forward: None,
                },
            );
            ready.schedule();
            permit.send(stream);
        }
        self.device.inject(frame);
        Ok(())
    }

    /// Protocol completion is reported directly, even if its one-shot waker
    /// was consumed before a budget-limited RST could be emitted.
    #[cfg(test)]
    fn reap_completed(&mut self) {
        self.reap_completed_at(Instant::now());
    }

    fn reap_completed_at(&mut self, now: Instant) {
        while let Some(handle) = self.driver.pop_completed() {
            assert_eq!(
                self.entry(handle)
                    .expect("completed TCP entry")
                    .socket,
                handle
            );
            // Run final relay/adapter handling inline before dropping buffers.
            // No protocol waker or second ready-queue dispatch is required.
            self.service_at(handle, now);
            assert!(
                !self.contains_entry(handle),
                "completed TCP entry retained"
            );
        }
    }

    #[cfg(test)]
    fn service(&mut self, handle: SocketHandle) -> bool {
        self.service_at(handle, Instant::now())
    }

    fn service_at(&mut self, handle: SocketHandle, now: Instant) -> bool {
        let mut egress = Egress {
            packets: 0,
            bytes: 0,
        };
        self.service_with_egress(
            handle,
            now,
            None,
            false,
            &mut egress,
            &mut |_, _, _, _| false,
        )
    }

    fn service_with_egress(
        &mut self,
        handle: SocketHandle,
        now: Instant,
        stack_now: Option<StackInstant>,
        contended: bool,
        egress: &mut Egress,
        transmit: &mut dyn FnMut(&[u8], &[u8], &[u8], Option<u16>) -> bool,
    ) -> bool {
        let Some(entry) = self
            .entries
            .get_mut(handle.index())
            .and_then(Option::as_mut)
            .filter(|entry| entry.socket == handle)
        else {
            return false;
        };
        let socket_handle = entry.socket;
        let socket_entry = self.sockets.entry_mut(socket_handle);
        let started = socket_entry.started();
        let socket = &mut socket_entry.socket;
        let before = (socket.state(), socket.recv_queue(), socket.send_queue());
        let waker = waker_ref(&entry.handle.ready);
        let mut cx = Context::from_waker(&waker);
        // Old registrations can still be armed from a previous service. There
        // is no concurrent TCP processing: disarm them while the owner mutates
        // the socket. Native Tokio I/O still uses the independent cx above.
        socket.clear_wakers();
        let aborted = entry.handle.abort.swap(false, Ordering::AcqRel);
        let mut grown = false;
        let mut sent = false;
        if aborted {
            socket.abort();
            entry.handle.close();
            entry.handle.forward.lock().unwrap().take();
            entry.handle.forward_pending.store(false, Ordering::Relaxed);
            if let Some(forward) = entry.forward.take() {
                forward.finish(Err(closed_error()));
            }
        } else if started || socket.state() != tcp::State::Listen {
            if entry.handle.forward_pending.load(Ordering::Acquire) {
                if let Some(request) = entry.handle.forward.lock().unwrap().take() {
                    match Forward::new(request, now) {
                        Ok(forward) => entry.forward = Some(forward),
                        Err((done, err)) => {
                            entry.handle.close();
                            socket.abort();
                            let _ = done.send(Err(err));
                            entry.handle.forward_pending.store(false, Ordering::Relaxed);
                            return true;
                        }
                    }
                }
                entry.handle.forward_pending.store(false, Ordering::Relaxed);
            }
            let mut packet_budget = if contended {
                OUTPUT_BURST
            } else {
                OUTPUT_PACKETS
            };
            let burst = if contended {
                OUTPUT_BURST
            } else {
                SOLO_OUTPUT_BURST
            };
            let gso_payload = self.driver.tcp_gso_payload(socket);
            let driver = &mut self.driver;
            let device = &mut self.device;
            let mut flush = |socket: &mut tcp::Socket<'_>| {
                let Some(stack_now) = stack_now else { return false; };
                let n = driver.flush_socket(
                    stack_now,
                    device,
                    socket_handle,
                    socket,
                    packet_budget.min(burst),
                    egress,
                    transmit,
                );
                packet_budget -= n;
                sent |= n > 0;
                n > 0
            };
            if let Some(forward) = &mut entry.forward {
                if let Poll::Ready(result) = forward.poll(
                    socket,
                    &entry.handle,
                    &mut cx,
                    now,
                    gso_payload,
                    &mut flush,
                ) {
                    entry.handle.close();
                    if result.is_err() {
                        socket.abort();
                    }
                    entry.forward.take().unwrap().finish(result);
                }
            } else if !entry.handle.socket_closed.load(Ordering::Acquire) {
                pump_stream(socket, &entry.handle, gso_payload, &mut flush);
            }
            let consumed = before.1.saturating_sub(socket.recv_queue());
            let send_capacity = socket.send_capacity();
            // Count only a fresh fill by this relay pass, not an unchanged
            // full queue revisited by unrelated wakes or stalled peers.
            let send_limited = socket.may_send()
                && !socket.can_send()
                && socket.send_queue() > before.2;
            grown |= socket.is_active()
                && past_handshake(socket)
                && entry.buffers.grow(
                    socket,
                    consumed,
                    send_limited,
                    self.device.output_available(),
                    now,
                );
            if socket.send_capacity() > send_capacity {
                entry.handle.notify();
            }
        }
        // A draining RX grant can become reclaimable during this relay pass.
        grown |= entry.buffers.reclaim(socket, now);
        let changed = aborted
            || grown
            || sent
            || before != (socket.state(), socket.recv_queue(), socket.send_queue());
        if !socket.is_active()
            && socket.remote_endpoint().is_none()
            && (started || socket.state() != tcp::State::Listen)
        {
            self.driver.remove(socket_handle, &mut self.sockets);
            self.remove_entry(socket_handle);
            self.buffer_timers.remove(socket_handle);
        } else {
            // Includes pending SYNs and aborts waiting for RST capacity. Arm
            // only after close/growth/abort can no longer consume these wakes.
            socket.register_recv_waker(&waker);
            socket.register_send_waker(&waker);
            if let Some(deadline) = entry.buffers.idle_deadline(socket) {
                self.buffer_timers.set(socket_handle, deadline);
            } else {
                self.buffer_timers.remove(socket_handle);
            }
        }
        changed
    }
}

fn pump_stream(
    socket: &mut tcp::Socket<'_>,
    handle: &TcpStreamHandle,
    gso_payload: Option<usize>,
    flush: &mut dyn FnMut(&mut tcp::Socket<'_>) -> bool,
) {
    // Publish before checking ring capacity: a concurrent consumer either
    // frees space for this pass or observes the flag and schedules another.
    handle
        .recv_pending
        .store(socket.can_recv(), Ordering::Release);
    let mut budget = 64 * 1024;
    while socket.can_recv() && !handle.recv().is_full() && budget > 0 {
        let n = socket
            .recv(|data| {
                let n = handle.recv().enqueue_slice(&data[..data.len().min(budget)]);
                (n, n)
            })
            .unwrap_or(0);
        if n == 0 {
            break;
        }
        budget -= n;
    }
    if budget < 64 * 1024 {
        handle.recv_waker.wake();
    }
    if !socket.can_recv() {
        handle.recv_pending.store(false, Ordering::Release);
    }
    if budget == 0 && socket.can_recv() && !handle.recv().is_full() {
        handle.notify();
    }
    let mut total_budget = OUTPUT_BYTES;
    let mut dequeued = false;
    let mut capped = false;
    let batch_cap = |socket: &tcp::Socket<'_>, total_budget: usize| {
        aligned_batch_budget(
            Buffers::read_budget(socket).min(total_budget),
            64 * 1024,
            gso_payload,
        )
    };
    if let Some(buffer) = handle.send_buffer.get() {
        while socket.can_send() && !buffer.is_empty() && total_budget > 0 {
            if gso_payload.is_some_and(|gso| {
                total_budget < OUTPUT_BYTES && total_budget < gso
            }) {
                capped = true;
                break;
            }
            let mut budget = batch_cap(socket, total_budget);
            if budget == 0 {
                if !flush(socket) {
                    break;
                }
                budget = batch_cap(socket, total_budget);
                if budget == 0 {
                    break;
                }
            }
            let batch_budget = budget;
            while socket.can_send() && !buffer.is_empty() && budget > 0 {
                let n = socket
                    .send(|data| {
                        let length = data.len().min(budget);
                        let n = buffer.dequeue_slice(&mut data[..length]);
                        (n, n)
                    })
                    .unwrap_or(0);
                if n == 0 {
                    break;
                }
                budget -= n;
            }
            let read_bytes = batch_budget - budget;
            // A full batch may stop at the inline egress quota before all
            // readable data is consumed. Remaining read credit decides whether
            // to reschedule below, rather than waiting for an unrelated ACK.
            capped = budget == 0;
            total_budget -= read_bytes;
            if read_bytes == 0 {
                break;
            }
            dequeued = true;
            if !flush(socket) {
                break;
            }
        }
    }
    if dequeued {
        handle.send_waker.wake();
    }
    if (total_budget == 0 || capped) && socket.can_send()
        && Buffers::read_budget(socket) > 0
        && handle
            .send_buffer
            .get()
            .is_some_and(|buffer| !buffer.is_empty())
    {
        handle.notify();
    }
    if past_handshake(socket)
        && !socket.may_recv()
        && !socket.can_recv()
        && !handle.read_closed.swap(true, Ordering::AcqRel)
    {
        handle.recv_waker.wake();
    }
    let drained = handle
        .send_buffer
        .get()
        .is_none_or(|buffer| buffer.is_empty());
    if drained
        && (handle.write_shutdown.load(Ordering::Acquire)
            || handle.socket_dropped.load(Ordering::Acquire))
    {
        socket.close();
    }
    if past_handshake(socket)
        && !socket.may_send()
        && !handle.write_closed.swap(true, Ordering::AcqRel)
    {
        handle.send_waker.wake();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::protocol::SocketBuffer;
    use smoltcp::wire::{IpRepr, Ipv4Repr, TcpControl, TcpRepr, TcpSeqNumber};

    fn half_open() -> (
        Engine,
        TcpStream,
        Arc<ReadyQueue>,
        SocketHandle,
    ) {
        let mut engine = Engine::new(1, 1500);
        let ready = engine.ready.clone();
        let (buffers, mut socket) = Buffers::new();
        let flow = (
            "192.0.2.2:49152".parse().unwrap(),
            "198.51.100.2:80".parse().unwrap(),
        );
        let mut context = tcp::Context::new(1500);
        socket.connect(&mut context, flow.1, flow.0).unwrap();
        let handle = engine.sockets.add(socket, flow);
        let wake = Ready::new(handle, ready.clone());
        let (stream, shared) = new_stream(flow.0, flow.1, wake.clone());
        let waker = waker_ref(&wake);
        engine.sockets.get_mut(handle).register_recv_waker(&waker);
        engine.sockets.get_mut(handle).register_send_waker(&waker);
        engine.insert_entry(
            handle,
            Entry {
                socket: handle,
                buffers,
                handle: shared,
                forward: None,
            },
        );
        (engine, stream, ready, handle)
    }

    #[test]
    fn buffer_deadline_wakes_service_without_protocol_traffic() {
        let (mut engine, _stream, ready, handle) = half_open();
        let deadline = Instant::now() + Duration::from_secs(30);
        engine.buffer_timers.set(handle, deadline);
        engine.expire_buffers(deadline - Duration::from_millis(1));
        assert!(ready.is_empty());
        engine.expire_buffers(deadline);
        assert!(!ready.is_empty());
        assert!(engine.buffer_timers.first().is_none());
    }

    #[test]
    fn local_close_and_abort_do_not_self_wake_and_rearm_protocol_wakers() {
        for abort in [false, true] {
            let (mut engine, stream, ready, handle) = half_open();
            if abort {
                stream.handle.abort.store(true, Ordering::Release);
            } else {
                stream.handle.write_shutdown.store(true, Ordering::Release);
            }
            assert!(engine.service(handle));
            assert!(
                ready.is_empty(),
                "local mutation consumed an old protocol waker"
            );
            let socket = engine.sockets.get_mut(handle);
            assert_eq!(socket.state(), tcp::State::Closed);
            let capacity = socket.send_capacity() * 2;
            socket.grow_send_buffer(SocketBuffer::new(vec![0; capacity]));
            assert_eq!(
                ready.pop().unwrap().handle,
                handle,
                "protocol waker was not rearmed"
            );
        }
    }

    #[test]
    fn deferred_reset_completion_is_reaped_without_protocol_wakers() {
        let (mut engine, stream, ready, handle) = half_open();
        stream.handle.abort.store(true, Ordering::Release);
        assert!(engine.service(handle));
        engine
            .driver
            .refresh(StackInstant::ZERO, handle, &mut engine.sockets);
        engine
            .device
            .split().1
            .send(Packet::new(&b"busy"[..]))
            .unwrap();
        engine.driver.poll_egress(
            StackInstant::ZERO,
            &mut engine.device,
            &mut engine.sockets,
        );
        assert!(engine.contains_entry(handle));
        // Simulate a consumed one-shot wake before output capacity returns.
        engine.sockets.get_mut(handle).clear_wakers();
        engine.device.pop_output().unwrap();
        engine.driver.poll_egress(
            StackInstant::ZERO,
            &mut engine.device,
            &mut engine.sockets,
        );
        assert!(engine.device.pop_output().is_some());
        assert!(ready.is_empty());
        engine.reap_completed();
        assert!(!engine.contains_entry(handle));
        let flow = (stream.local_addr(), stream.remote_addr());
        assert!(engine.sockets.find(&flow).is_none());
        assert_eq!(engine.driver.poll_delay(StackInstant::ZERO), None);
    }

    #[test]
    fn full_socket_preserves_adapter_bytes_without_self_waking() {
        let local: SocketAddr = "192.0.2.2:49152".parse().unwrap();
        let remote: SocketAddr = "198.51.100.2:80".parse().unwrap();
        let mut socket = tcp::Socket::new(
            SocketBuffer::new(vec![0; 64]),
            SocketBuffer::new(vec![0; 16]),
        );
        let mut cx = tcp::Context::new(1500);
        socket.connect(&mut cx, remote, local).unwrap();
        let mut sequence = None;
        socket
            .dispatch(&mut cx, |_, _, (_, syn)| {
                sequence = Some(syn.seq_number);
                Ok::<_, ()>(())
            })
            .unwrap();
        let ip = IpRepr::Ipv4(Ipv4Repr {
            src_addr: [198, 51, 100, 2].into(),
            dst_addr: [192, 0, 2, 2].into(),
            next_header: IpProtocol::Tcp,
            payload_len: 20,
            hop_limit: 64,
        });
        let synack = TcpRepr {
            src_port: 80,
            dst_port: 49152,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(100),
            ack_number: Some(sequence.unwrap() + 1),
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        socket.process(&mut cx, &ip, &synack);
        assert_eq!(socket.state(), tcp::State::Established);
        let ready = Arc::new(ReadyQueue::default());
        let wake = Ready::new(SocketHandle::for_test(1), ready.clone());
        let (_stream, handle) = new_stream(local, remote, wake);
        assert_eq!(handle.send().enqueue_slice(&[b'x'; 64]), 64);
        pump_stream(&mut socket, &handle, None, &mut |_| false);
        assert_eq!(socket.send_queue(), 16);
        assert!(!handle.send().is_empty());
        assert!(ready.is_empty());
        // A second service cannot consume more adapter bytes or self-wake
        // until an ACK frees actual socket storage.
        pump_stream(&mut socket, &handle, None, &mut |_| false);
        assert_eq!(socket.send_queue(), 16);
        assert!(!handle.send().is_empty());
        assert!(ready.is_empty());
        let mut remaining = [0; 64];
        assert_eq!(handle.send().dequeue_slice(&mut remaining), 48);
        assert_eq!(&remaining[..48], &[b'x'; 48]);
        assert!(ready.is_empty());
    }

    fn interleaved_engine(window: u16, shift: u8, queued: usize)
        -> (Engine, TcpStream, Arc<TcpStreamHandle>, Arc<ReadyQueue>, SocketHandle) {
        let mut engine = Engine::new(32, 1500);
        let ready = engine.ready.clone();
        engine.driver.enable_tcp_gso();
        let (buffers, mut socket) = Buffers::new();
        socket.grow_send_buffer(SocketBuffer::new(vec![0; 512 * 1024]));
        let flow = (
            "192.0.2.2:49152".parse().unwrap(),
            "198.51.100.2:80".parse().unwrap(),
        );
        let mut cx = tcp::Context::new(1500);
        socket.connect(&mut cx, flow.1, flow.0).unwrap();
        let mut sequence = None;
        socket
            .dispatch(&mut cx, |_, _, (_, syn)| {
                sequence = Some(syn.seq_number);
                Ok::<_, ()>(())
            })
            .unwrap();
        let ip = IpRepr::Ipv4(Ipv4Repr {
            src_addr: [198, 51, 100, 2].into(),
            dst_addr: [192, 0, 2, 2].into(),
            next_header: IpProtocol::Tcp,
            payload_len: 20,
            hop_limit: 64,
        });
        let synack = TcpRepr {
            src_port: 80,
            dst_port: 49152,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(100),
            ack_number: Some(sequence.unwrap() + 1),
            window_len: window,
            window_scale: Some(shift),
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        socket.process(&mut cx, &ip, &synack);
        if shift > 0 {
            let ack = TcpRepr {
                src_port: 80,
                dst_port: 49152,
                control: TcpControl::None,
                seq_number: TcpSeqNumber(101),
                ack_number: Some(sequence.unwrap() + 1),
                window_len: window,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None; 3],
                timestamp: None,
                payload: &[],
            };
            socket.process(&mut cx, &ip, &ack);
        }
        socket.set_congestion_control(tcp::CongestionControl::None);
        socket.set_nagle_enabled(false);
        assert_eq!(
            socket.send_slice(&vec![b'a'; queued]).unwrap(),
            queued
        );

        let handle = engine.sockets.add(socket, flow);
        let wake = Ready::new(handle, ready.clone());
        let (stream, shared) = new_stream(flow.0, flow.1, wake.clone());
        let waker = waker_ref(&wake);
        engine.sockets.get_mut(handle).register_recv_waker(&waker);
        engine.sockets.get_mut(handle).register_send_waker(&waker);
        assert_eq!(
            shared.send().enqueue_slice(&vec![b'b'; 64 * 1024]),
            64 * 1024
        );
        engine.insert_entry(
            handle,
            Entry {
                socket: handle,
                buffers,
                handle: shared.clone(),
                forward: None,
            },
        );
        (engine, stream, shared, ready, handle)
    }

    #[test]
    fn shared_backlog_keeps_engine_runnable_across_socket_budget() {
        let mut engine = Engine::new(32, 1500);
        let mut batch = Vec::with_capacity(SOCKET_BUDGET);
        let now = Instant::now();
        // Stale handles consume a visit without adding protocol work.
        for id in 0..=SOCKET_BUDGET {
            Ready::new(SocketHandle::for_test(id as u32), engine.ready.clone()).schedule();
        }
        let (work, _) = engine.step_with_output(&mut batch, now, &mut |_, _, _, _| false);
        assert!(work);
        assert!(!engine.ready.is_empty());
        assert!(batch.is_empty());
        engine.step_with_output(&mut batch, now, &mut |_, _, _, _| false);
        assert!(engine.ready.is_empty());
    }

    #[test]
    fn interleaved_read_and_send_advances_multiple_batches_within_round_budget() {
        let (mut engine, _stream, shared, ready, handle) =
            interleaved_engine(32 * 1024, 0, 32 * 1024);
        shared.ready.schedule();

        let mut batch = Vec::new();
        let mut direct_bytes = 0;
        engine.step_with_output(
            &mut batch,
            Instant::now(),
            &mut |_, payload, tail, _| {
                direct_bytes += payload.len() + tail.len();
                true
            },
        );
        // Initial read_budget was 32 KiB; reading 32 KiB filled read_budget to 0,
        // and sending it freed enough space to read the entire next batch.
        assert_eq!(direct_bytes, 32 * 1024);
        assert!(shared.send().is_empty());
        assert_eq!(engine.sockets.get_mut(handle).send_queue(), 96 * 1024);
        assert!(ready.is_empty());
    }

    #[test]
    fn contended_service_limits_inline_output_to_one_burst() {
        let (mut engine, _stream, _shared, _ready, handle) =
            interleaved_engine(u16::MAX, 4, 256 * 1024);
        let mut egress = Egress {
            packets: 0,
            bytes: 0,
        };
        let mut emitted = 0;
        engine.service_with_egress(
            handle,
            Instant::now(),
            Some(StackInstant::ZERO),
            true,
            &mut egress,
            &mut |_, _, _, _| {
                emitted += 1;
                true
            },
        );
        assert_eq!(emitted, OUTPUT_BURST);
        assert_eq!(egress.packets, OUTPUT_BURST);
    }

    #[test]
    fn full_stream_batch_reschedules_when_flush_is_blocked_and_reader_has_credit() {
        let (mut engine, _stream, shared, ready, handle) =
            interleaved_engine(u16::MAX, 4, 0);
        let socket = engine.sockets.get_mut(handle);
        pump_stream(socket, &shared, None, &mut |_| {
            // Model the producer refilling the ring after this batch was read.
            assert_eq!(shared.send().enqueue_slice(&vec![b'c'; 64 * 1024]), 64 * 1024);
            false
        });
        assert!(Buffers::read_budget(socket) > 0);
        assert!(!ready.is_empty(), "a full batch needs another service without waiting for ACK");
    }

    #[tokio::test]
    async fn full_forward_batch_reschedules_without_native_pending_or_ack() {
        use crate::tcp::forward::ForwardRequest;
        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream as NativeTcpStream};
        use tokio::sync::oneshot;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let native = NativeTcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let (mut engine, _stream, _shared, ready, handle) =
            interleaved_engine(u16::MAX, 4, 0);
        // Adapter send_buffer holds 64 KiB; feed another 64 KiB through the native
        // stream so pump_download hits its 128 KiB batch cap without polling to Pending.
        peer.write_all(&vec![b'd'; 64 * 1024]).await.unwrap();
        let (done, _result) = oneshot::channel();
        let forward = Forward::new(ForwardRequest {
            socket: native, prefix: Vec::new(), counter: Box::new(|_, _| {}), done,
        }, Instant::now()).unwrap();
        forward.socket().readable().await.unwrap();
        engine.entries[handle.index()].as_mut().unwrap().forward = Some(forward);
        // Exhausted output makes flush fail after the full adapter batch, before
        // poll_read can register a native Pending wake. No ACK is injected.
        let mut egress = Egress { packets: OUTPUT_PACKETS, bytes: OUTPUT_BYTES };
        engine.service_with_egress(handle, Instant::now(), Some(StackInstant::ZERO),
            true, &mut egress, &mut |_, _, _, _| panic!("output budget exhausted"));
        assert!(Buffers::read_budget(engine.sockets.get_mut(handle)) > 0);
        assert!(!ready.is_empty(), "forward must continue reading without waiting for ACK");
    }

    #[test]
    fn stale_wake_is_ignored_after_slab_slot_is_reused() {
        let (mut engine, stream, ready, old_handle) = half_open();
        stream.handle.abort.store(true, Ordering::Release);
        assert!(engine.service(old_handle));
        engine.driver.refresh(StackInstant::ZERO, old_handle, &mut engine.sockets);
        engine.driver.poll_egress(StackInstant::ZERO, &mut engine.device, &mut engine.sockets);
        engine.reap_completed();
        assert!(!engine.contains_entry(old_handle));
        let (buffers, mut socket) = Buffers::new();
        let flow = (
            "192.0.2.3:49153".parse().unwrap(),
            "198.51.100.3:80".parse().unwrap(),
        );
        let mut context = tcp::Context::new(1500);
        socket.connect(&mut context, flow.1, flow.0).unwrap();
        let new_handle = engine.sockets.add(socket, flow);
        assert_eq!(old_handle.index(), new_handle.index());
        assert_ne!(old_handle, new_handle);
        let wake = Ready::new(new_handle, ready);
        let (_new_stream, new_shared) = new_stream(flow.0, flow.1, wake);
        engine.insert_entry(
            new_handle,
            Entry {
                socket: new_handle,
                buffers,
                handle: new_shared.clone(),
                forward: None,
            },
        );
        assert!(!engine.service(old_handle));
        assert!(engine.contains_entry(new_handle));
        assert!(!new_shared.socket_closed.load(Ordering::Acquire));
    }

}

mod integrated;
pub use integrated::TcpDriver;
