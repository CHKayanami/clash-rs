//! Bounded packet reservations for the device owner.
use crate::Packet;
use std::collections::VecDeque;

pub(crate) struct Output {
    packets: VecDeque<Packet>,
    limit: usize,
}

pub(crate) struct Permit<'a>(&'a mut VecDeque<Packet>);

impl Output {
    pub fn new(limit: usize) -> Self {
        assert!(limit > 0);
        Self { packets: VecDeque::with_capacity(limit), limit }
    }

    pub fn capacity(&self) -> usize { self.limit - self.packets.len() }

    pub fn reserve(&mut self) -> Option<Permit<'_>> {
        if self.capacity() == 0 { return None; }
        Some(Permit(&mut self.packets))
    }

    pub fn send(&mut self, packet: Packet) -> Result<(), Packet> {
        match self.reserve() {
            Some(permit) => {
                permit.send(packet);
                Ok(())
            }
            None => Err(packet),
        }
    }

    pub fn len(&self) -> usize { self.packets.len() }

    pub fn pop(&mut self) -> Option<Packet> { self.packets.pop_front() }
}

impl Permit<'_> {
    pub fn send(self, packet: Packet) { self.0.push_back(packet); }
}
