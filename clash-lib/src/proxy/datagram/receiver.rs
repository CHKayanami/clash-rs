use std::{collections::VecDeque, task::{Context, Poll, ready}};

use tokio::sync::mpsc::Receiver;

use super::{UdpPacket, batch::{MAX_BATCH_BYTES, MAX_BATCH_PACKETS}};

/// Receives session messages and buffers complete datagrams across batch limits.
pub(crate) struct DatagramReceiver<T> {
    rx: Receiver<T>,
    scratch: Vec<T>,
    overflow: VecDeque<UdpPacket>,
}

impl<T> DatagramReceiver<T> {
    pub(crate) fn new(rx: Receiver<T>) -> Self {
        Self { rx, scratch: Vec::new(), overflow: VecDeque::new() }
    }

    pub(crate) fn close(&mut self) {
        self.rx.close();
    }

    pub(crate) fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        mut decode: impl FnMut(T) -> Option<UdpPacket>,
    ) -> Poll<Option<UdpPacket>> {
        if let Some(packet) = self.overflow.pop_front() {
            return Poll::Ready(Some(packet));
        }
        while let Some(message) = ready!(self.rx.poll_recv(cx)) {
            if let Some(packet) = decode(message) {
                return Poll::Ready(Some(packet));
            }
        }
        Poll::Ready(None)
    }

    pub(crate) fn poll_recv_batch<P: From<UdpPacket>>(
        &mut self,
        cx: &mut Context<'_>,
        packets: &mut Vec<P>,
        mut decode: impl FnMut(T) -> Option<UdpPacket>,
    ) -> Poll<Option<()>> {
        let mut bytes = 0;
        while packets.len() < MAX_BATCH_PACKETS && bytes < MAX_BATCH_BYTES {
            let Some(packet) = self.overflow.front() else { break; };
            let len = packet.data.len();
            if !packets.is_empty() && bytes + len > MAX_BATCH_BYTES {
                break;
            }
            bytes += len;
            packets.push(self.overflow.pop_front().expect("checked front").into());
        }

        // Incomplete fragments also count toward the work allowed per poll.
        let mut remaining = MAX_BATCH_PACKETS;
        while remaining > 0 && packets.len() < MAX_BATCH_PACKETS
            && bytes < MAX_BATCH_BYTES && self.overflow.is_empty()
        {
            let limit = remaining.min(MAX_BATCH_PACKETS - packets.len());
            match self.rx.poll_recv_many(cx, &mut self.scratch, limit) {
                Poll::Pending => break,
                Poll::Ready(0) => {
                    return Poll::Ready((!packets.is_empty()).then_some(()));
                }
                Poll::Ready(received) => remaining -= received,
            }
            for packet in self.scratch.drain(..).filter_map(&mut decode) {
                let len = packet.data.len();
                // Once a packet spills, keep all later packets behind it.
                if self.overflow.is_empty() && packets.len() < MAX_BATCH_PACKETS
                    && (packets.is_empty() || bytes + len <= MAX_BATCH_BYTES)
                {
                    bytes += len;
                    packets.push(packet.into());
                } else {
                    self.overflow.push_back(packet);
                }
            }
        }

        if !packets.is_empty() {
            Poll::Ready(Some(()))
        } else {
            if remaining == 0 {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use futures::{future::poll_fn, task::noop_waker_ref};
    use std::{convert::identity, time::Duration};
    use tokio::{sync::mpsc, time::timeout};

    #[tokio::test]
    async fn batch_repolls_after_using_its_budget_on_incomplete_packets() {
        let (tx, rx) = mpsc::channel(MAX_BATCH_PACKETS + 1);
        for _ in 0..MAX_BATCH_PACKETS {
            tx.try_send(None).unwrap();
        }
        tx.try_send(Some(UdpPacket::default())).unwrap();
        drop(tx);

        let mut receiver = DatagramReceiver::new(rx);
        let mut packets = Vec::<UdpPacket>::new();
        let mut polls = 0;
        let read = poll_fn(|cx| {
            polls += 1;
            receiver.poll_recv_batch(cx, &mut packets, identity)
        });
        assert_eq!(timeout(Duration::from_secs(1), read).await.unwrap(), Some(()));
        assert_eq!(polls, 2);
        assert_eq!(packets.len(), 1);
        packets.clear();
        assert_eq!(
            poll_fn(|cx| receiver.poll_recv_batch(cx, &mut packets, identity)).await,
            None,
        );
    }

    #[test]
    fn prefilled_batch_defers_oversized_packet_and_returns_existing_packets() {
        let (tx, rx) = mpsc::channel(1);
        let mut receiver = DatagramReceiver::new(rx);
        let mut cx = Context::from_waker(noop_waker_ref());
        let mut packets = vec![UdpPacket::default()];

        assert_eq!(
            receiver.poll_recv_batch(&mut cx, &mut packets, Some),
            Poll::Ready(Some(())),
        );
        let oversized = UdpPacket {
            data: Bytes::from(vec![1; MAX_BATCH_BYTES + 1]),
            ..UdpPacket::default()
        };
        tx.try_send(oversized).unwrap();
        drop(tx);

        // Check both the first read from the channel and the next read from overflow.
        for _ in 0..2 {
            assert_eq!(
                receiver.poll_recv_batch(&mut cx, &mut packets, Some),
                Poll::Ready(Some(())),
            );
            assert_eq!(packets.len(), 1);
            assert!(packets[0].data.is_empty());
        }
        packets.clear();
        assert_eq!(
            receiver.poll_recv_batch(&mut cx, &mut packets, Some),
            Poll::Ready(Some(())),
        );
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].data.len(), MAX_BATCH_BYTES + 1);
        assert_eq!(
            receiver.poll_recv_batch(&mut cx, &mut packets, Some),
            Poll::Ready(Some(())),
        );
        packets.clear();
        assert_eq!(
            receiver.poll_recv_batch(&mut cx, &mut packets, Some),
            Poll::Ready(None),
        );
    }

    #[test]
    fn batch_and_single_reads_preserve_order_across_byte_budget() {
        let (tx, rx) = mpsc::channel(3);
        let mut receiver = DatagramReceiver::new(rx);
        let mut cx = Context::from_waker(noop_waker_ref());
        let mut packets = Vec::<UdpPacket>::new();

        for (id, kib) in [(1, 48), (2, 24), (3, 8)] {
            tx.try_send(UdpPacket {
                data: Bytes::from(vec![id; kib * 1024]),
                ..UdpPacket::default()
            }).unwrap();
        }
        assert_eq!(
            receiver.poll_recv_batch(&mut cx, &mut packets, Some),
            Poll::Ready(Some(())),
        );
        assert_eq!(packets.len(), 1);
        assert_eq!(packets.pop().unwrap().data[0], 1);
        tx.try_send(UdpPacket {
            data: Bytes::from_static(&[4]),
            ..UdpPacket::default()
        }).unwrap();
        drop(tx);

        let Poll::Ready(Some(packet)) = receiver.poll_recv(&mut cx, Some) else {
            panic!("expected the first deferred packet");
        };
        assert_eq!(packet.data[0], 2);

        assert_eq!(
            receiver.poll_recv_batch(&mut cx, &mut packets, Some),
            Poll::Ready(Some(())),
        );
        let ids: Vec<_> = packets.iter().map(|packet| packet.data[0]).collect();
        assert_eq!(ids, [3, 4]);
        packets.clear();
        assert_eq!(
            receiver.poll_recv_batch(&mut cx, &mut packets, Some),
            Poll::Ready(None),
        );
    }
}
