//! Retain pending device operations without blocking protocol processing.
use std::{collections::VecDeque, io, mem, pin::Pin, sync::Arc, task::{Context, Poll}};
use clash_netstack::Packet;
use futures::Future;
use tokio_util::sync::ReusableBoxFuture;
use tun_rs::AsyncDevice;
use super::{Reader, Writer, frame::OutboundFrame};
use tokio::task::unconstrained;
use tokio::sync::OwnedSemaphorePermit;
use super::super::device_loop::PacketIo;
use crate::app::dispatcher::udp::association::direct::BorrowedUdpReply;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
type ReceiveCompletion = (Reader, VecDeque<Packet>, io::Result<usize>);

pub(crate) struct DeviceIo {
    device: Arc<AsyncDevice>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    reader: Reader,
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    reader: Option<Reader>,
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    receiving: Option<ReusableBoxFuture<'static, ReceiveCompletion>>,
    writer: Option<Writer>,
    sending: Option<ReusableBoxFuture<'static, SendCompletion>>,
}

type SendCompletion = (Writer, Vec<OutboundFrame>, Vec<OwnedSemaphorePermit>, io::Result<()>);

impl DeviceIo {
    pub(in crate::proxy::tun) fn new(device: Arc<AsyncDevice>, reader: Reader, writer: Writer) -> Self {
        Self {
            device,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            reader,
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            reader: Some(reader),
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            receiving: None,
            writer: Some(writer),
            sending: None,
        }
    }
}

impl PacketIo for DeviceIo {
    fn try_send_tcp(&mut self, header: &[u8], payload: &[u8], tail: &[u8], size: Option<u16>) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        { super::linux::try_send_tcp(&self.device, header, payload, tail, size) }
        #[cfg(target_os = "android")]
        {
            if size.is_some() { return Ok(false); }
            super::android::write(&self.device, header, payload, tail)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (header, payload, tail, size);
            Ok(false)
        }
    }

    fn supports_borrowed_udp(&self) -> bool { cfg!(any(target_os = "linux", target_os = "android")) }

    fn try_send_udp(&mut self, replies: &[BorrowedUdpReply<'_>]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if let Some(writer) = &self.writer {
            return super::linux::try_send_udp(&self.device, replies, writer.mtu);
        }
        #[cfg(target_os = "android")]
        if self.writer.is_some() {
            return super::android::send_udp(replies, |header, data| {
                super::android::write(&self.device, header, data, &[])
            });
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = replies;
        Ok(0)
    }

    fn poll_receive(&mut self, cx: &mut Context<'_>, packets: &mut VecDeque<Packet>) -> Poll<io::Result<usize>> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        { self.reader.poll_recv(cx, self.device.as_ref(), packets) }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            if let Some(mut reader) = self.reader.take() {
                let device = self.device.clone();
                let mut batch = mem::take(packets);
                let receive = async move {
                    let result = reader.recv(&device, &mut batch).await;
                    (reader, batch, result)
                };
                match &mut self.receiving {
                    Some(pending) => pending.set(receive),
                    None => self.receiving = Some(ReusableBoxFuture::new(receive)),
                }
            }
            match Pin::new(self.receiving.as_mut().unwrap()).poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready((reader, batch, result)) => {
                    *packets = batch;
                    self.reader = Some(reader);
                    result.into()
                }
            }
        }
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, packets: &mut Vec<OutboundFrame>,
        credits: &mut Vec<OwnedSemaphorePermit>) -> Poll<io::Result<()>> {
        #[cfg(target_os = "linux")]
        let mut cursor = super::linux::SendBatch::default();
        #[cfg(target_os = "linux")]
        if let Some(writer) = &self.writer {
            match cursor.try_send(&self.device, packets, writer.mtu) {
                Ok(true) => return Poll::Ready(cursor.finish()),
                Ok(false) => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        #[cfg(target_os = "android")]
        let mut first_pending = 0;
        #[cfg(target_os = "android")]
        if self.writer.is_some() {
            first_pending = super::android::send_prefix(packets, |header, data| {
                super::android::write(&self.device, header, data, &[])
            })?;
            if first_pending == packets.len() { return Poll::Ready(Ok(())); }
        }
        if let Some(owner) = self.writer.take() {
            let device = self.device.clone();
            let batch = mem::take(packets);
            let budget = mem::take(credits);
            let send = async move {
                #[cfg(target_os = "linux")]
                let (batch, result) = {
                    let mut batch = batch;
                    let result = unconstrained(cursor.resume(&device, &mut batch, owner.mtu)).await;
                    (batch, result)
                };
                #[cfg(not(target_os = "linux"))]
                let (owner, result) = {
                    let mut owner = owner;
                    #[cfg(not(target_os = "android"))]
                    let first_pending = 0;
                    let result = unconstrained(owner.send(&device, &batch[first_pending..])).await;
                    (owner, result)
                };
                (owner, batch, budget, result)
            };
            match &mut self.sending {
                Some(pending) => pending.set(send),
                None => self.sending = Some(ReusableBoxFuture::new(send)),
            }
        }
        // Keep the future across Pending: restarting a partially written
        // batch would replay its successful prefix. Credits stay owned
        // by this operation until the actual write completes or cancels.
        match Pin::new(self.sending.as_mut().expect("device write owner")).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((owner, batch, budget, result)) => {
                self.writer = Some(owner);
                *packets = batch;
                *credits = budget;
                Poll::Ready(result)
            },
        }
    }
}
