use super::*;
use std::mem::take;
use crate::proxy::datagram::batch::{DatagramBatch, PacketBatch, BatchResult};

impl DatagramBatch for XudpChildDatagram {
    fn poll_send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch) -> Poll<BatchResult> {
        let mut sent = 0;
        for packet in batch.packets_mut() {
            let result = Pin::new(&mut *self).poll_ready(cx);
            match result {
                Poll::Pending => break,
                Poll::Ready(Err(error)) => return Poll::Ready(BatchResult { sent, fatal: true, error: Some(error) }),
                Poll::Ready(Ok(())) => {}
            }
            match self.writer_tx.poll_reserve(cx) {
                Poll::Pending => break,
                Poll::Ready(Err(_)) => return Poll::Ready(BatchResult { sent, fatal: true,
                    error: Some(io::Error::new(io::ErrorKind::BrokenPipe, "XUDP carrier writer closed")) }),
                Poll::Ready(Ok(())) => {}
            }
            let payload_len = match XudpFrame::payload_len(&packet.data) {
                Ok(length) => length,
                Err(error) => {
                    self.writer_tx.abort_send();
                    return Poll::Ready(BatchResult { sent, fatal: false, error: Some(error) });
                }
            };
            let frame = OutgoingFrame::Data {
                session_id: self.session_id,
                first: self.first_packet,
                destination: take(&mut packet.dst_addr),
                payload_len,
                payload: take(&mut packet.data),
            };
            if self.writer_tx.send_item(frame).is_err() {
                return Poll::Ready(BatchResult { sent, fatal: true,
                    error: Some(io::Error::new(io::ErrorKind::BrokenPipe, "XUDP carrier writer closed")) });
            }
            self.first_packet = false;
            sent += 1;
        }
        if sent == 0 { Poll::Pending } else { Poll::Ready(BatchResult::sent(sent)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::super::frame::{SessionStatus, decode_xudp_frame_from_buf};
    use bytes::{Bytes, BytesMut};
    use tokio::io::{AsyncReadExt, duplex};
    use tokio::sync::mpsc;
    use tokio::time::{timeout, Duration};
    use tokio_util::sync::PollSender;
    use futures::future::poll_fn;
    use std::task::{Context, Poll};
    use futures::task::noop_waker;

    #[tokio::test]
    async fn poll_send_batch_moves_domain_destination_and_preserves_unsubmitted() {
        let (client, _server) = duplex(64);
        let carrier = XudpCarrier::new(AnyStream::new(client), 1, 8);
        let domain_a: SocksAddr = "first.example.com:5353".parse().unwrap();
        let domain_b: SocksAddr = "second.example.com:8443".parse().unwrap();
        let mut child = carrier.open_child(domain_a.clone()).unwrap();

        let (tx, mut rx) = mpsc::channel(1);
        child.writer_tx = PollSender::new(tx);

        let mut batch = PacketBatch::default();
        batch.push(UdpPacket { data: Bytes::from_static(b"one"), dst_addr: domain_a.clone(), ..Default::default() }).unwrap();
        batch.push(UdpPacket { data: Bytes::from_static(b"two"), dst_addr: domain_b.clone(), ..Default::default() }).unwrap();

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let Poll::Ready(result) = Pin::new(&mut child).poll_send_batch(&mut cx, &mut batch) else {
            panic!("expected first packet to commit before channel full");
        };
        assert_eq!(result.sent, 1);
        assert!(result.error.is_none());
        assert_eq!(batch.complete(), 3);

        // Unsubmitted packet still retains its original domain destination and payload.
        let remaining = batch.packets().next().unwrap();
        assert_eq!(remaining.dst_addr, domain_b);
        assert_eq!(remaining.data.as_ref(), b"two");

        // Second poll while channel is full must return Pending without modifying packet.
        assert!(Pin::new(&mut child).poll_send_batch(&mut cx, &mut batch).is_pending());
        let remaining = batch.packets().next().unwrap();
        assert_eq!(remaining.dst_addr, domain_b);

        let OutgoingFrame::Data { destination, payload, .. } = rx.recv().await.unwrap() else {
            panic!("expected OutgoingFrame::Data");
        };
        assert_eq!(destination, domain_a);
        assert_eq!(payload.as_ref(), b"one");

        let Poll::Ready(result) = Pin::new(&mut child).poll_send_batch(&mut cx, &mut batch) else {
            panic!("expected second packet to succeed after draining channel");
        };
        assert_eq!(result.sent, 1);
        assert_eq!(batch.complete(), 3);

        let OutgoingFrame::Data { destination, payload, .. } = rx.recv().await.unwrap() else {
            panic!("expected OutgoingFrame::Data");
        };
        assert_eq!(destination, domain_b);
        assert_eq!(payload.as_ref(), b"two");

        // Oversized packet fails payload_len validation before moving dst_addr.
        let oversized_domain: SocksAddr = "oversized.example.com:443".parse().unwrap();
        batch.push(UdpPacket {
            data: Bytes::from(vec![0u8; 65536]),
            dst_addr: oversized_domain.clone(),
            ..Default::default()
        }).unwrap();
        let Poll::Ready(result) = Pin::new(&mut child).poll_send_batch(&mut cx, &mut batch) else {
            panic!("expected validation error");
        };
        assert_eq!(result.sent, 0);
        assert!(!result.fatal);
        assert_eq!(result.error.unwrap().kind(), io::ErrorKind::InvalidInput);
        let failed = batch.packets().next().unwrap();
        assert_eq!(failed.dst_addr, oversized_domain);
        assert_eq!(failed.data.len(), 65536);
    }

    #[tokio::test]
    async fn batch_preserves_new_keep_and_end_order_with_partial_writes() {
        timeout(Duration::from_secs(3), async {
            let (client, mut server) = duplex(3);
            let carrier = XudpCarrier::new(AnyStream::new(client), 1, 8);
            let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
            let mut child = carrier.open_child(target.clone()).unwrap();
            let mut batch = PacketBatch::default();
            for payload in [b"one".as_slice(), b"", b"three"] {
                batch.push(UdpPacket { data: Bytes::copy_from_slice(payload), dst_addr: target.clone(), ..Default::default() }).unwrap();
            }
            let result = poll_fn(|cx| child.poll_send_batch(cx, &mut batch)).await;
            assert_eq!(result.sent, 3);
            assert!(result.error.is_none());
            drop(child);
            let mut buffer = BytesMut::new();
            for (index, payload) in [Some(b"one".as_slice()), Some(b""), Some(b"three"), None].iter().enumerate() {
                let frame = loop {
                    if let Some(frame) = decode_xudp_frame_from_buf(&mut buffer).unwrap() { break frame; }
                    assert_ne!(server.read_buf(&mut buffer).await.unwrap(), 0);
                };
                assert_eq!(frame.status, match index { 0 => SessionStatus::New, 3 => SessionStatus::End, _ => SessionStatus::Keep });
                assert_eq!(frame.payload.as_deref(), *payload);
            }
        }).await.unwrap();
    }
}
