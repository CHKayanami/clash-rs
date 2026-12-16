use std::{io, pin::Pin, task::{Context, Poll}};

use futures::{Sink, SinkExt, Stream};
use tokio::sync::mpsc::{Receiver, Sender};
use tokio_util::sync::{CancellationToken, PollSender};

#[cfg(any(test, feature = "tun", target_os = "linux"))]
use crate::proxy::datagram::segments::DatagramSegments;
use crate::{
    common::errors::new_io_error,
    proxy::datagram::{
        UdpPacket,
        batch::{BatchResult, DatagramBatch, PacketBatch, poll_send_channel, poll_send_single},
        receiver::DatagramReceiver,
    },
    session::SocksAddr,
};

use super::{protocol::{payload_len, validate_addr}, registry::Packet};

pub struct UdpSessionWrapper {
    s: PollSender<UdpPacket>,
    receiver: DatagramReceiver<Packet>,
    src_addr: SocksAddr,
    close_upload: CancellationToken,
}

impl UdpSessionWrapper {
    pub(super) fn new(
        sender: Sender<UdpPacket>, receiver: Receiver<Packet>, src_addr: SocksAddr,
        close_upload: CancellationToken,
    ) -> Self {
        Self {
            s: PollSender::new(sender),
            receiver: DatagramReceiver::new(receiver),
            src_addr,
            close_upload,
        }
    }

    fn poll_recv_into<T: From<UdpPacket>>(
        &mut self, cx: &mut Context<'_>, packets: &mut Vec<T>,
    ) -> Poll<Option<()>> {
        self.receiver.poll_recv_batch(cx, packets, |(data, addr)| {
            Some(UdpPacket::new(data, addr, self.src_addr.clone()))
        })
    }
}

impl Sink<UdpPacket> for UdpSessionWrapper {
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.get_mut().s.poll_ready_unpin(cx).map_err(new_io_error)
    }

    fn start_send(
        self: Pin<&mut Self>,
        item: UdpPacket,
    ) -> Result<(), Self::Error> {
        validate_packet(&item)?;
        self.get_mut().s.start_send_unpin(item).map_err(new_io_error)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.get_mut().s.poll_flush_unpin(cx).map_err(new_io_error)
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        this.close_upload.cancel();
        this.s.poll_close_unpin(cx).map_err(new_io_error)
    }
}

impl Stream for UdpSessionWrapper {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.as_mut().get_mut();
        this.receiver.poll_recv(cx, |(data, addr)| {
            Some(UdpPacket::new(data, addr, this.src_addr.clone()))
        })
    }
}

fn validate_packet(packet: &UdpPacket) -> io::Result<()> {
    payload_len(packet.data.len())?;
    validate_addr(&packet.dst_addr)
}

impl DatagramBatch for UdpSessionWrapper {
    fn poll_send_batch(
        &mut self, cx: &mut Context<'_>, batch: &mut PacketBatch,
    ) -> Poll<BatchResult> {
        // Let the Sink path report the exact failing packet after any valid prefix.
        if batch.packets().any(|packet| validate_packet(packet).is_err()) {
            return poll_send_single(self, cx, batch);
        }
        match Pin::new(&mut *self).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(BatchResult::terminated(err)),
            Poll::Ready(Ok(())) => {}
        }
        poll_send_channel(&mut self.s, cx, batch)
    }

    fn poll_recv_batch(
        &mut self, cx: &mut Context<'_>, packets: &mut Vec<UdpPacket>,
    ) -> Poll<Option<()>> {
        self.poll_recv_into(cx, packets)
    }

    #[cfg(any(test, feature = "tun", target_os = "linux"))]
    fn poll_recv_segments(
        &mut self, cx: &mut Context<'_>, packets: &mut Vec<DatagramSegments>,
    ) -> Poll<Option<()>> {
        self.poll_recv_into(cx, packets)
    }
}
