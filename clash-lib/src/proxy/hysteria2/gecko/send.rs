use std::{
    io::{self, ErrorKind},
    net::SocketAddr,
};

use quinn::{AsyncUdpSocket, udp::Transmit};
use rand::{fill, random_range};

use super::{
    GeckoObfs, HEADER, MAX_CHUNKS, MAX_PACKET, long_header,
    super::salamander::SALAMANDER_SALT_LEN,
};

pub(super) struct Sender {
    min: usize,
    max: usize,
    id: u8,
    pending: Option<Pending>,
}

// Quinn retries the full Transmit after WouldBlock. Keep the original only
// across a blocked write, so a different transmit cannot inherit its cursor.
struct Pending {
    destination: SocketAddr,
    stride: usize,
    contents: Vec<u8>,
    cursor: Cursor,
}

#[derive(Clone, Copy, Default)]
struct Cursor {
    segment: usize,
    count: usize,
    index: usize,
}

impl Sender {
    pub(super) fn new(config: &GeckoObfs) -> Self {
        Self { min: config.min, max: config.max, id: 0, pending: None }
    }

    pub(super) fn send(
        &mut self, inner: &dyn AsyncUdpSocket, tx: &Transmit, stride: usize,
    ) -> io::Result<()> {
        let pending = self.pending.take().filter(|p| {
            p.destination == tx.destination && p.stride == stride
                && p.contents == tx.contents
        });
        let mut cursor = pending.as_ref().map(|p| p.cursor).unwrap_or_default();
        let result = self.write(inner, tx, stride, &mut cursor);
        if matches!(&result, Err(e) if e.kind() == ErrorKind::WouldBlock) {
            self.pending = Some(Pending {
                destination: tx.destination,
                stride,
                contents: pending.map(|p| p.contents)
                    .unwrap_or_else(|| tx.contents.to_vec()),
                cursor,
            });
        }
        result
    }

    fn write(
        &mut self, inner: &dyn AsyncUdpSocket, tx: &Transmit, stride: usize,
        cursor: &mut Cursor,
    ) -> io::Result<()> {
        let mut frame = [0; MAX_PACKET];
        for packet in tx.contents.chunks(stride).skip(cursor.segment) {
            let send = |contents: &[u8]| inner.try_send(&Transmit {
                contents, segment_size: None, ..tx.clone()
            });
            if long_header(packet) {
                if cursor.count == 0 {
                    self.id = self.id.wrapping_add(1);
                    cursor.count = random_range(2..=MAX_CHUNKS);
                }
                let size = packet.len() / cursor.count;
                while cursor.index < cursor.count {
                    let start = cursor.index * size;
                    let end = if cursor.index + 1 == cursor.count {
                        packet.len()
                    } else {
                        start + size
                    };
                    let chunk = &packet[start..end];
                    let len = self.encode(&mut frame, cursor, chunk)?;
                    send(&frame[..len])?;
                    cursor.index += 1;
                }
            } else {
                send(packet)?;
            }
            *cursor = Cursor { segment: cursor.segment + 1, ..Default::default() };
        }
        Ok(())
    }

    fn encode(
        &self, frame: &mut [u8; MAX_PACKET], cursor: &Cursor, chunk: &[u8],
    ) -> io::Result<usize> {
        // Packet-size settings include the salt added by the inner socket.
        // The reference implementation never truncates an oversized chunk.
        let base = HEADER + SALAMANDER_SALT_LEN + chunk.len();
        if base > MAX_PACKET {
            return Err(ErrorKind::InvalidInput.into());
        }
        let pad = if base >= self.max {
            0
        } else {
            random_range(base.max(self.min)..=self.max) - base
        };
        frame[0] = 0x80;
        frame[1] = self.id;
        frame[2] = (cursor.index << 4 | cursor.count) as u8;
        frame[3..HEADER].copy_from_slice(&(pad as u16).to_be_bytes());
        fill(&mut frame[HEADER..HEADER + pad]);
        let len = HEADER + pad + chunk.len();
        frame[HEADER + pad..len].copy_from_slice(chunk);
        Ok(len)
    }
}
