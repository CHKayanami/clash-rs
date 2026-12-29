use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures::{Sink, Stream, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::debug;

use crate::{
    proxy::{
        AnyStream,
        datagram::{
            UdpPacket,
            batch::{BatchResult, DatagramBatch, PacketBatch, poll_send_single},
        },
    },
    session::SocksAddr,
};

use super::MAX_CHUNK_SIZE;

enum SendState {
    Idle,
    Writing(Bytes),
    Flushing,
}

pub struct OutboundDatagramVmess {
    inner: AnyStream,
    remote_addr: SocksAddr,

    send: SendState,
    buf: Vec<u8>,
}

impl OutboundDatagramVmess {
    pub fn new(inner: AnyStream, remote_addr: SocksAddr) -> Self {
        Self {
            inner,
            remote_addr,
            send: SendState::Idle,
            buf: Vec::with_capacity(MAX_CHUNK_SIZE),
        }
    }
}

impl Sink<UdpPacket> for OutboundDatagramVmess {
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: UdpPacket) -> io::Result<()> {
        debug_assert!(matches!(self.send, SendState::Idle));
        if item.dst_addr != self.remote_addr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMess UDP destination mismatch",
            ));
        }
        self.send = SendState::Writing(item.data);
        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let Self { inner, send, .. } = self.get_mut();
        let mut inner = Pin::new(inner);
        match send {
            SendState::Idle => return Poll::Ready(Ok(())),
            SendState::Writing(data) => {
                // One write must produce exactly one VMess datagram.
                let len = data.len();
                let result = ready!(inner.as_mut().poll_write(cx, data));
                *send = SendState::Idle;
                if result? != len {
                    return Poll::Ready(Err(io::Error::other(
                        "incomplete VMess UDP datagram write",
                    )));
                }
                *send = SendState::Flushing;
            }
            SendState::Flushing => {}
        }
        // A deferred write error can leave part of the frame buffered.
        ready!(inner.poll_flush(cx))?;
        *send = SendState::Idle;
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl DatagramBatch for OutboundDatagramVmess {
    fn poll_send_batch(
        &mut self,
        cx: &mut Context<'_>,
        batch: &mut PacketBatch,
    ) -> Poll<BatchResult> {
        let mut result = ready!(poll_send_single(self, cx, batch));
        // Only destination and size errors are local to one datagram.
        // Stream failures, including nonce exhaustion, require a new association.
        if let Some(error) = &result.error {
            result.fatal = error.kind() != io::ErrorKind::InvalidInput;
        }
        Poll::Ready(result)
    }
}

impl Stream for OutboundDatagramVmess {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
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
            Err(err) => {
                debug!(%err, "VMess UDP read failed");
                Poll::Ready(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            CHUNK_SIZE, Security,
            header::new_auth_id_cipher,
            stream::{
                VmessStream,
                tests::{
                    decode_aead_request, encode_server_chunk, make_server_ciphers,
                    send_aead_response_header, setup_aead_client,
                },
            },
            user::new_id,
        },
        *,
    };
    use std::{future::poll_fn, pin::pin};
    use futures::{SinkExt, StreamExt, poll};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        sync::oneshot,
    };
    use uuid::Uuid;

    #[tokio::test]
    async fn rejects_wrong_destination_and_short_writes() {
        let (client, _server) = duplex(1);
        let remote = SocksAddr::Domain("udp.example.com".into(), 53);
        let mut dg = OutboundDatagramVmess::new(AnyStream::new(client), remote.clone());
        let err = dg.feed(UdpPacket::default()).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        dg.feed(UdpPacket {
            data: Bytes::from_static(b"ab"),
            dst_addr: remote,
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(dg.flush().await.unwrap_err().kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn oversized_packet_does_not_block_next_datagram() {
        for security in [Security::None, Security::Aes128Gcm] {
            let (stream, mut server, mut reader, ..) =
                setup_aead_client(security, 512, true).await;
            let remote = SocksAddr::Domain("example.com".into(), 443);
            let mut dg = OutboundDatagramVmess::new(
                AnyStream::dynamic(stream),
                remote.clone(),
            );
            let overhead = reader.as_ref().map_or(0, |c| c.overhead_len());
            let mut batch = PacketBatch::default();
            for data in [
                Bytes::from(vec![0; CHUNK_SIZE - overhead + 1]),
                Bytes::from_static(b"ok"),
            ] {
                batch.push(UdpPacket {
                    data,
                    dst_addr: remote.clone(),
                    ..Default::default()
                }).unwrap();
            }

            let failed = poll_fn(|cx| dg.poll_send_batch(cx, &mut batch)).await;
            assert!(!failed.fatal);
            assert_eq!(failed.error.unwrap().kind(), io::ErrorKind::InvalidInput);
            batch.complete();
            let sent = poll_fn(|cx| dg.poll_send_batch(cx, &mut batch)).await;
            assert_eq!(sent.sent, 1);
            dg.close().await.unwrap();

            let size = server.read_u16().await.unwrap() as usize;
            assert_eq!(size, 2 + overhead);
            let mut payload = vec![0; size];
            server.read_exact(&mut payload).await.unwrap();
            if let Some(cipher) = &mut reader {
                assert_eq!(cipher.decrypt_inplace(&mut payload).unwrap(), 2);
            }
            assert_eq!(&payload[..2], b"ok");
            let eof = pin!(server.read(&mut payload));
            assert!(matches!(poll!(eof), Poll::Ready(Ok(0))));
        }
    }

    #[tokio::test]
    async fn pending_flush_does_not_resend_datagram() {
        let (stream, mut server, ..) =
            setup_aead_client(Security::None, 512, true).await;
        let remote = SocksAddr::Domain("example.com".into(), 443);
        let mut dg = OutboundDatagramVmess::new(
            AnyStream::dynamic(stream),
            remote.clone(),
        );
        dg.feed(UdpPacket {
            data: Bytes::from(vec![7; 512]),
            dst_addr: remote,
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(poll!(dg.flush()).is_pending());
        let mut wire = [0; 514];
        server.read_exact(&mut wire[..512]).await.unwrap();
        assert!(matches!(poll!(dg.flush()), Poll::Ready(Ok(()))));
        drop(dg);
        server.read_exact(&mut wire[512..]).await.unwrap();
        assert_eq!(&wire[..2], &512u16.to_be_bytes());
        assert_eq!(&wire[2..], &[7; 512]);
        assert_eq!(server.read(&mut wire).await.unwrap(), 0);
    }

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
                make_server_ciphers(&req_iv, &req_key, Security::Aes128Gcm, true);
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
            Security::Aes128Gcm,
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
