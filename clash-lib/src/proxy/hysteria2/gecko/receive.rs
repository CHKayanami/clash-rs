use std::{
    collections::VecDeque,
    io::{self, IoSliceMut},
    net::SocketAddr,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use futures::ready;
use quinn::{AsyncUdpSocket, udp::RecvMeta};

use super::{HEADER, MAX_CHUNKS, MAX_PACKET, long_header};

const TTL: Duration = Duration::from_secs(8);
const MAX_MESSAGES: usize = 8;

struct Message {
    id: u8,
    count: usize,
    deadline: Instant,
    chunks: [Option<Box<[u8]>>; MAX_CHUNKS],
    received: usize,
    len: usize,
}

pub(super) struct Receiver {
    // One endpoint per server. UdpHop normalizes the port before this layer.
    peer: SocketAddr,
    messages: VecDeque<Message>,
    // One GRO slot may produce several packets with different lengths. Never
    // read another batch until all outputs of this batch have been delivered.
    ready: VecDeque<(RecvMeta, Vec<u8>)>,
}

impl Receiver {
    pub(super) fn new(peer: SocketAddr) -> Self {
        Self { peer, messages: VecDeque::new(), ready: VecDeque::new() }
    }

    pub(super) fn poll(
        &mut self, inner: &dyn AsyncUdpSocket, cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let slots = bufs.len().min(meta.len());
        if slots == 0 {
            return Poll::Ready(Ok(0));
        }
        let (bufs, meta) = (&mut bufs[..slots], &mut meta[..slots]);
        // Also expire lost handshake fragments during short-header traffic.
        if !self.messages.is_empty() {
            self.expire(Instant::now());
        }
        // Bound work even if every datagram is an incomplete fragment.
        for _ in 0..8 {
            let drained = self.drain(bufs, meta);
            if drained != 0 {
                return Poll::Ready(Ok(drained));
            }
            let n = ready!(inner.poll_recv(cx, bufs, meta))?;
            let mut valid = 0;
            for i in 0..n {
                // Quinn compares the full address during the handshake. Restore
                // its representation after checking the canonical IP and port.
                if meta[i].addr != self.peer {
                    if meta[i].addr.port() != self.peer.port()
                        || meta[i].addr.ip().to_canonical() != self.peer.ip().to_canonical()
                    {
                        continue;
                    }
                    meta[i].addr = self.peer;
                }
                let m = meta[i];
                if m.len == 0 || m.stride == 0 || m.len > bufs[i].len() {
                    continue;
                }
                let data = &bufs[i][..m.len];
                if self.ready.is_empty() && !data.chunks(m.stride).any(long_header) {
                    // Keep the common short-header GRO batch intact.
                    if i != valid {
                        bufs.swap(i, valid);
                        meta[valid] = m;
                    }
                    valid += 1;
                    continue;
                }
                // Only reuse slots already consumed from this receive batch.
                self.process(m, data);
                valid += self.drain(&mut bufs[valid..=i], &mut meta[valid..=i]);
            }
            valid += self.drain(&mut bufs[valid..], &mut meta[valid..]);
            if valid != 0 {
                return Poll::Ready(Ok(valid));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn process(&mut self, meta: RecvMeta, data: &[u8]) {
        if !data.chunks(meta.stride).any(long_header) {
            self.ready.push_back((meta, data.to_vec()));
            return;
        }
        for packet in data.chunks(meta.stride) {
            let contents = if long_header(packet) {
                let Some(complete) = self.accept(packet, Instant::now()) else {
                    continue;
                };
                complete
            } else {
                packet.to_vec()
            };
            let len = contents.len();
            self.ready.push_back((RecvMeta { len, stride: len, ..meta }, contents));
        }
    }

    fn drain(&mut self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> usize {
        let mut n = 0;
        while n < bufs.len().min(meta.len()) {
            let Some((m, data)) = self.ready.pop_front() else { break };
            if data.len() > bufs[n].len() {
                continue;
            }
            bufs[n][..data.len()].copy_from_slice(&data);
            meta[n] = m;
            n += 1;
        }
        n
    }

    // Deadlines are ordered by first arrival. Duplicates never extend them.
    fn expire(&mut self, now: Instant) {
        while self.messages.front().is_some_and(|msg| msg.deadline <= now) {
            self.messages.pop_front();
        }
    }

    fn accept(&mut self, frame: &[u8], now: Instant) -> Option<Vec<u8>> {
        let &[0x80, id, index_count, hi, lo] = frame.first_chunk::<HEADER>()? else {
            return None;
        };
        let index = usize::from(index_count >> 4);
        let count = usize::from(index_count & 15);
        if !(2..=MAX_CHUNKS).contains(&count) || index >= count {
            return None;
        }
        let pad = usize::from(u16::from_be_bytes([hi, lo]));
        let chunk = frame.get(HEADER + pad..)?;
        if chunk.len() > MAX_PACKET {
            return None;
        }
        self.expire(now);
        let pos = match self.messages.iter().position(|m| m.id == id) {
            Some(pos) => pos,
            None => {
                // QUIC retransmissions use fresh ids. Lost fragments must not
                // block all subsequent handshake attempts until the TTL elapses.
                if self.messages.len() == MAX_MESSAGES {
                    self.messages.pop_front();
                }
                self.messages.push_back(Message {
                    id, count, deadline: now + TTL, chunks: Default::default(),
                    received: 0, len: 0,
                });
                self.messages.len() - 1
            }
        };
        let msg = &mut self.messages[pos];
        if msg.count != count || msg.chunks[index].is_some()
            || msg.len + chunk.len() > MAX_PACKET
        {
            return None;
        }
        msg.len += chunk.len();
        msg.chunks[index] = Some(chunk.into());
        msg.received += 1;
        if msg.received != count {
            return None;
        }
        let msg = self.messages.remove(pos)?;
        let mut packet = Vec::with_capacity(msg.len);
        for chunk in msg.chunks.into_iter().flatten() {
            packet.extend_from_slice(&chunk);
        }
        long_header(&packet).then_some(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_and_bounds_partial_messages() {
        let peer = "127.0.0.1:443".parse().unwrap();
        let mut rx = Receiver::new(peer);
        let now = Instant::now();
        for bad in [
            &[129, 1, 2, 0, 0, 192][..], &[192, 1, 2, 0, 0, 192],
            &[128, 1], &[128, 1, 1, 0, 0], &[128, 1, 9, 0, 0],
            &[128, 1, 0x22, 0, 0], &[128, 1, 2, 0, 1],
        ] {
            assert!(rx.accept(bad, now).is_none());
        }
        assert!(rx.messages.is_empty());
        for id in 0..=MAX_MESSAGES as u8 {
            assert!(rx.accept(&[128, id, 2, 0, 0, 192], now).is_none());
        }
        assert_eq!(rx.messages.len(), MAX_MESSAGES);
        assert_eq!(rx.messages.front().unwrap().id, 1);
        let new_id = MAX_MESSAGES as u8;
        assert!(rx.accept(&[128, new_id, 0x13, 0, 0, 1], now).is_none());
        assert_eq!(
            rx.accept(&[128, new_id, 0x12, 0, 0, 1], now),
            Some(vec![192, 1]),
        );
        assert!(rx.accept(&[128, 1, 0x12, 0, 0, 1], now + TTL).is_none());
        assert_eq!(rx.messages.len(), 1);
        assert_eq!(rx.accept(&[128, 1, 2, 0, 0, 193], now + TTL), Some(vec![193, 1]));
    }
}
