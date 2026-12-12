use std::{io, pin::Pin, task::Poll};

use bytes::Bytes;
use futures::{Sink, Stream, ready};
use tracing::{debug, error, trace};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    common::errors::new_io_error,
    proxy::{AnyStream, datagram::UdpPacket},
    session::SocksAddr,
};

use super::MAX_CHUNK_SIZE;

pub struct OutboundDatagramVmess {
    inner: AnyStream,
    remote_addr: SocksAddr,

    written: Option<usize>,
    flushed: bool,
    pkt: Option<UdpPacket>,
    buf: Vec<u8>,
}

impl OutboundDatagramVmess {
    pub fn new(inner: AnyStream, remote_addr: SocksAddr) -> Self {
        Self {
            inner,
            remote_addr,
            written: None,
            flushed: true,
            pkt: None,
            buf: Vec::with_capacity(MAX_CHUNK_SIZE),
        }
    }
}

impl Sink<UdpPacket> for OutboundDatagramVmess {
    type Error = std::io::Error;

    fn poll_ready(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        if !self.flushed {
            match self.poll_flush(cx)? {
                Poll::Ready(()) => {}
                Poll::Pending => return Poll::Pending,
            }
        }

        Poll::Ready(Ok(()))
    }

    fn start_send(
        self: std::pin::Pin<&mut Self>,
        item: UdpPacket,
    ) -> Result<(), Self::Error> {
        let pin = self.get_mut();
        pin.pkt = Some(item);
        pin.flushed = false;
        Ok(())
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        if self.flushed {
            return Poll::Ready(Ok(()));
        }

        let Self {
            ref mut inner,
            ref mut pkt,
            ref remote_addr,
            ref mut flushed,
            ref mut written,
            ..
        } = *self;

        let mut inner = Pin::new(inner);

        let pkt_container = pkt;

        if let Some(pkt) = pkt_container {
            if &pkt.dst_addr != remote_addr {
                error!(
                    "udp packet dst_addr not match, pkt.dst_addr: {}, remote_addr: \
                     {}",
                    pkt.dst_addr, remote_addr
                );
                return Poll::Ready(Err(io::Error::other(
                    "udp packet dst_addr not match",
                )));
            }

            if written.is_none() {
                let n = ready!(inner.as_mut().poll_write(cx, pkt.data.as_ref()))?;
                trace!(
                    "send udp packet to remote vmess server, len: {}, remote_addr: \
                     {}, dst_addr: {}",
                    n, remote_addr, pkt.dst_addr
                );
                *written = Some(n);
            }
            if !*flushed {
                let r = inner.as_mut().poll_flush(cx)?;
                if r.is_pending() {
                    return Poll::Pending;
                }
                *flushed = true;
            }
            let total_len = pkt.data.len();

            *pkt_container = None;

            let res = if written.unwrap() == total_len {
                Ok(())
            } else {
                Err(new_io_error(format!(
                    "failed to write entire datagram, written: {}",
                    written.unwrap()
                )))
            };
            *written = None;
            Poll::Ready(res)
        } else {
            debug!("no udp packet to send");
            Poll::Ready(Err(io::Error::other("no packet to send")))
        }
    }

    fn poll_close(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        ready!(self.poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }
}

impl Stream for OutboundDatagramVmess {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let Self {
            ref mut buf,
            ref mut inner,
            ref remote_addr,
            ..
        } = *self;

        let inner = Pin::new(inner);

        let mut read_buf = ReadBuf::uninit(buf.spare_capacity_mut());

        let rv = ready!(inner.poll_read(cx, &mut read_buf));

        match rv {
            Ok(()) if read_buf.filled().is_empty() => Poll::Ready(None),
            Ok(()) => Poll::Ready(Some(UdpPacket {
                data: Bytes::copy_from_slice(read_buf.filled()),
                src_addr: remote_addr.clone(),
                dst_addr: SocksAddr::any_ipv4(),
                inbound_user: None,
            })),
            Err(_) => Poll::Ready(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            SECURITY_AES_128_GCM,
            header::new_auth_id_cipher,
            stream::{
                VmessStream,
                tests::{
                    decode_aead_request, encode_server_chunk, make_server_ciphers,
                    send_aead_response_header,
                },
            },
            user::new_id,
        },
        *,
    };
    use futures::StreamExt;
    use tokio::{
        io::{AsyncWriteExt, duplex},
        sync::oneshot,
    };
    use uuid::Uuid;

    #[tokio::test]
    async fn receives_up_to_max_chunk_size_without_truncation() {
        let (client, mut server) = duplex(MAX_CHUNK_SIZE * 2);
        let remote = SocksAddr::Domain("udp.example.com".into(), 53);
        let mut dg = OutboundDatagramVmess::new(AnyStream::new(client), remote.clone());
        assert_eq!(dg.buf.capacity(), MAX_CHUNK_SIZE);

        let payload = vec![0x5Au8; MAX_CHUNK_SIZE];
        server.write_all(&payload).await.unwrap();
        server.flush().await.unwrap();

        let pkt = dg.next().await.unwrap();
        assert_eq!(pkt.data.len(), MAX_CHUNK_SIZE);
        assert_eq!(pkt.data.as_ref(), payload.as_slice());
        assert_eq!(pkt.src_addr, remote);
    }

    #[tokio::test]
    async fn returns_none_on_clean_eof() {
        // Subcase 1: raw stream EOF yields None rather than an empty packet.
        let (client, mut server) = duplex(4096);
        let remote = SocksAddr::Domain("udp.example.com".into(), 53);
        let mut dg = OutboundDatagramVmess::new(AnyStream::new(client), remote.clone());

        server.write_all(b"udp-one").await.unwrap();
        server.flush().await.unwrap();
        drop(server);

        let pkt = dg.next().await.unwrap();
        assert_eq!(pkt.data.as_ref(), b"udp-one");
        assert!(dg.next().await.is_none());

        // Subcase 2: VmessStream authenticated empty EOF frame yields None with socket open.
        let (client, mut server) = duplex(4096);
        let id = new_id(&Uuid::nil());
        let auth_cipher = new_auth_id_cipher(&id.cmd_key);
        let srv_id = id.clone();
        let srv_auth = new_auth_id_cipher(&srv_id.cmd_key);
        let (done_tx, done_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let (req_iv, req_key, resp_v, _) =
                decode_aead_request(&mut server, &srv_id, &srv_auth).await;
            let (_, mut srv_write, resp_key, resp_iv) =
                make_server_ciphers(&req_iv, &req_key, SECURITY_AES_128_GCM, true);
            send_aead_response_header(&mut server, &resp_key, &resp_iv, resp_v)
                .await;
            server
                .write_all(&encode_server_chunk(&mut srv_write, b"vmess-udp-pkt"))
                .await
                .unwrap();
            server
                .write_all(&encode_server_chunk(&mut srv_write, b""))
                .await
                .unwrap();
            server.flush().await.unwrap();
            let _ = done_rx.await;
        });

        let vmess_stream = VmessStream::new(
            client,
            &id,
            Some(&auth_cipher),
            &remote,
            SECURITY_AES_128_GCM,
            true,
            true,
        )
        .await
        .unwrap();
        let mut vmess_dg = OutboundDatagramVmess::new(
            AnyStream::dynamic(vmess_stream),
            remote,
        );

        let pkt = vmess_dg.next().await.unwrap();
        assert_eq!(pkt.data.as_ref(), b"vmess-udp-pkt");
        assert!(vmess_dg.next().await.is_none());
        let _ = done_tx.send(());
        server_task.await.unwrap();
    }
}
