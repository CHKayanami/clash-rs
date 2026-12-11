//! Synchronously driven TCP owner for a combined device/protocol event loop.
use std::{io, pin::Pin, sync::Arc, task::{Context, Poll}, time::Duration};
use smoltcp::wire::IpProtocol;
use tokio::{sync::mpsc, time::{Instant, Sleep, sleep_until}};
use super::{Engine, Ready, SOCKET_BUDGET};
use crate::{Packet, TcpListener, TcpStream};

pub struct TcpDriver {
    engine: Engine,
    streams: mpsc::Sender<TcpStream>,
    ready: Vec<Arc<Ready>>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl TcpDriver {
    /// No background task or TCP packet channels are created. Protocol input
    /// is bounded independently of device reads and output reservations.
    pub fn new(mtu: usize, output_packets: usize) -> io::Result<(Self, TcpListener)> {
        if !(1280..=65535).contains(&mtu) || output_packets == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid TCP device limits"));
        }
        let (streams, incoming) = mpsc::channel(256);
        let engine = Engine::new(output_packets, mtu);
        let listener = TcpListener::new(incoming, engine.ready.clone());
        Ok((Self { engine, streams, ready: Vec::with_capacity(SOCKET_BUDGET), timer: None }, listener))
    }

    /// Enable native segmentation only when the caller preserves packet
    /// metadata and writes frames through a device supporting TCP offload.
    pub fn enable_tcp_gso(&mut self) { self.engine.driver.enable_tcp_gso(); }

    /// Enable synchronous borrowed writes with complete checksums.
    pub fn enable_plain_tcp_output(&mut self) { self.engine.driver.enable_plain_tcp_output(); }

    /// Returns non-TCP/ICMP packets to the caller even when TCP input is full.
    /// Congestion drops only the incoming TCP/ICMP packet, before socket state
    /// changes, rather than blocking the shared device reader.
    pub fn receive(&mut self, packet: Packet) -> io::Result<Option<Packet>> {
        self.engine.admit(packet, &self.streams)
    }

    /// Admit a packet already classified as TCP or ICMP by the device loop.
    /// The protocol must come from this packet. The driver still validates it.
    pub fn receive_classified(&mut self, packet: Packet, protocol: IpProtocol) -> io::Result<()> {
        self.engine.admit_classified(packet, protocol, &self.streams)
    }

    pub fn take_output(&mut self) -> Option<Packet> { self.engine.device.pop_output() }

    /// Whether another device producer should use queued output this pass.
    pub fn has_pending_work(&self, now: Instant) -> bool {
        !self.engine.device.is_empty()
            || self.engine.device.has_output()
            || self.engine.driver.has_ready()
            || !self.engine.ready.is_empty()
            || self.timer.as_ref().is_some_and(|timer| timer.deadline() <= now)
    }

    /// Poll one bounded protocol/application pass and register native socket,
    /// application and deadline wakeups directly on the device-loop task.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_with_output(cx, &mut |_, _, _, _| false)
    }

    /// The transmitter may borrow header/payload only for the duration of the
    /// call. Headers carry a partial checksum in GSO mode and a complete
    /// checksum with plain output. Return false without sending any bytes to
    /// use queued output.
    pub fn poll_with_output(&mut self, cx: &mut Context<'_>,
        transmit: &mut dyn FnMut(&[u8], &[u8], &[u8], Option<u16>) -> bool) -> Poll<io::Result<()>> {
        self.poll_with_output_at(cx, Instant::now(), transmit)
    }

    /// Drive a pass using the device owner's current time snapshot.
    pub fn poll_with_output_at(&mut self, cx: &mut Context<'_>, now: Instant,
        transmit: &mut dyn FnMut(&[u8], &[u8], &[u8], Option<u16>) -> bool) -> Poll<io::Result<()>> {
        if self.streams.is_closed() { return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())); }
        self.engine.ready.register_waker(cx.waker());
        let (work, delay) = self.engine.step_with_output(&mut self.ready, now, transmit);
        if work { return Poll::Ready(Ok(())); }
        if let Some(delay) = delay {
            let deadline = now + Duration::from(delay);
            let timer = self.timer.get_or_insert_with(|| Box::pin(sleep_until(deadline)));
            timer.as_mut().reset(deadline);
            if timer.as_mut().poll(cx).is_ready() { return Poll::Ready(Ok(())); }
        } else {
            self.timer = None;
        }
        Poll::Pending
    }
}
