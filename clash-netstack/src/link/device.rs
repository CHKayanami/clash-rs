use crate::{Packet, link::output::{Output, Permit}};
use clash_common::ring_buffer::acquire_vec;
use std::collections::VecDeque;
use smoltcp::{
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    time::Instant,
};

pub struct NetstackDevice {
    rx_queue: VecDeque<Packet>,
    output: Output,
}

impl NetstackDevice {
    pub(crate) fn new(limit: usize) -> Self {
        Self { rx_queue: VecDeque::with_capacity(32), output: Output::new(limit) }
    }

    pub fn inject(&mut self, packet: Packet) { self.rx_queue.push_back(packet); }

    pub fn is_empty(&self) -> bool { self.rx_queue.is_empty() }

    pub(crate) fn queue_len(&self) -> usize { self.rx_queue.len() }


    pub fn output_available(&self) -> bool { self.output.capacity() > 0 }

    pub(crate) fn has_output(&self) -> bool { self.output.len() > 0 }

    pub(crate) fn split(&mut self) -> (&mut VecDeque<Packet>, &mut Output) {
        (&mut self.rx_queue, &mut self.output)
    }

    pub(crate) fn pop_output(&mut self) -> Option<Packet> { self.output.pop() }
}

/// One synchronous ICMP exchange. The packet never enters an unbounded queue;
/// reserving output capacity first keeps receive/transmit token ownership paired.
pub(crate) struct SinglePacketDevice<'a> {
    packet: Option<Packet>,
    outbound: &'a mut Output,
    mtu: usize,
}

impl<'a> SinglePacketDevice<'a> {
    pub(crate) fn new(packet: Option<Packet>, outbound: &'a mut Output, mtu: usize) -> Self {
        Self { packet, outbound, mtu }
    }
}

impl Device for SinglePacketDevice<'_> {
    type RxToken<'a> = RxTokenImpl where Self: 'a;
    type TxToken<'a> = TxTokenImpl<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let permit = self.outbound.reserve()?;
        let packet = self.packet.take()?;
        Some((RxTokenImpl { packet }, TxTokenImpl { tx_sender: permit }))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        self.outbound.reserve().map(|permit| TxTokenImpl { tx_sender: permit })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.max_transmission_unit = self.mtu;
        capabilities.medium = Medium::Ip;
        capabilities
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_output_does_not_block_input() {
        let mut device = NetstackDevice::new(1);
        device.split().1.send(Packet::new(&b"busy"[..])).unwrap();
        device.inject(Packet::new(&b"input"[..]));
        let packet = device.split().0.pop_front().expect("ingress must not reserve an output slot");
        assert_eq!(packet.data(), b"input");
        assert!(device.is_empty());
        device.split().0.push_front(packet);
        assert_eq!(device.split().0.pop_front().unwrap().data(), b"input");
    }
}

pub struct RxTokenImpl {
    packet: Packet,
}

impl RxToken for RxTokenImpl {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.packet.data())
    }
}

pub struct TxTokenImpl<'a> {
    tx_sender: Permit<'a>,
}

impl<'a> TxToken for TxTokenImpl<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = acquire_vec(len);
        let result = f(&mut buffer[..len]);

        let packet = Packet::new(buffer);
        self.tx_sender.send(packet);

        result
    }
}
