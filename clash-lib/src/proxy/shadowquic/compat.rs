use std::{io, pin::Pin, task::{Context, Poll, ready}};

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

use super::{direct::DirectSender, protocol::{payload_len, validate_addr}, registry::Packet};

pub(super) enum UploadSender {
    Stream(PollSender<UdpPacket>),
    Direct(Box<DirectSender>),
}

impl UploadSender {
    pub fn stream(tx: Sender<UdpPacket>) -> Self {
        Self::Stream(PollSender::new(tx))
    }

    #[cfg(test)]
    pub async fn closed(&mut self) {
        match self {
            Self::Stream(tx) => tx.get_ref().unwrap().closed().await,
            Self::Direct(tx) => tx.closed().await,
        }
    }
}

impl Sink<UdpPacket> for UploadSender {
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        match self.get_mut() {
            Self::Stream(tx) => tx.poll_ready_unpin(cx).map_err(new_io_error),
            Self::Direct(tx) => {
                ready!(tx.poll_flush(cx))?;
                Poll::Ready(tx.check_open())
            }
        }
    }

    fn start_send(
        self: Pin<&mut Self>,
        item: UdpPacket,
    ) -> Result<(), Self::Error> {
        validate_packet(&item)?;
        match self.get_mut() {
            Self::Stream(tx) => tx.start_send_unpin(item).map_err(new_io_error),
            Self::Direct(tx) => tx.start(item),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        match self.get_mut() {
            Self::Stream(tx) => tx.poll_flush_unpin(cx).map_err(new_io_error),
            Self::Direct(tx) => tx.poll_flush(cx),
        }
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        match self.get_mut() {
            Self::Stream(tx) => tx.poll_close_unpin(cx).map_err(new_io_error),
            Self::Direct(tx) => {
                ready!(tx.poll_flush(cx))?;
                tx.close();
                Poll::Ready(Ok(()))
            }
        }
    }
}

pub struct UdpSessionWrapper {
    s: UploadSender,
    receiver: DatagramReceiver<Packet>,
    src_addr: SocksAddr,
    close_upload: CancellationToken,
}

impl UdpSessionWrapper {
    pub(super) fn new(
        sender: UploadSender, receiver: Receiver<Packet>, src_addr: SocksAddr,
        close_upload: CancellationToken,
    ) -> Self {
        Self {
            s: sender,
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
        self.get_mut().s.poll_ready_unpin(cx)
    }

    fn start_send(
        self: Pin<&mut Self>,
        item: UdpPacket,
    ) -> Result<(), Self::Error> {
        self.get_mut().s.start_send_unpin(item)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.get_mut().s.poll_flush_unpin(cx)
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        this.close_upload.cancel();
        this.s.poll_close_unpin(cx)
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
        if batch.is_flushing() {
            return poll_registration(self, cx, batch);
        }
        if let Err(err) = ready!(self.s.poll_flush_unpin(cx)) {
            return Poll::Ready(BatchResult::terminated(err));
        }
        match &mut self.s {
            UploadSender::Direct(tx) => {
                if let Err(err) = tx.check_open() {
                    return Poll::Ready(BatchResult::terminated(err));
                }
                let mut sent = 0;
                for packet in batch.packets() {
                    let Some(id) = tx.destination(&packet.dst_addr) else { break };
                    if let Err(error) = tx.submit(id, &packet.data) {
                        let fatal = error.kind() != io::ErrorKind::InvalidInput;
                        return Poll::Ready(BatchResult { sent, error: Some(error), fatal });
                    }
                    sent += 1;
                }
                if sent > 0 { return Poll::Ready(BatchResult::sent(sent)); }
                poll_registration(self, cx, batch)
            }
            UploadSender::Stream(tx) => {
                if batch.packets().any(|packet| validate_packet(packet).is_err()) {
                    return poll_send_single(self, cx, batch);
                }
                poll_send_channel(tx, cx, batch)
            }
        }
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

// A new destination can block on control stream credit. Let the single-packet
// Sink own that packet until the registration and first submission complete.
fn poll_registration(
    sender: &mut UdpSessionWrapper, cx: &mut Context<'_>, batch: &mut PacketBatch,
) -> Poll<BatchResult> {
    let mut result = ready!(poll_send_single(sender, cx, batch));
    result.fatal = result.error.as_ref().is_some_and(|e| e.kind() != io::ErrorKind::InvalidInput);
    Poll::Ready(result)
}
