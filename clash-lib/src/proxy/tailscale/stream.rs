use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};

use tailscale::netstack::TcpStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::lifecycle::Lease;
use crate::proxy::ProxyStream;

pub struct TailscaleTcpStream<S = TcpStream, D = Lease> {
    // Drop the socket before releasing the runtime, even after a provider refresh.
    inner: S,
    _device: D,
}

impl<S, D> TailscaleTcpStream<S, D> {
    pub(super) fn new(inner: S, device: D) -> Self {
        Self { inner, _device: device }
    }
}

impl<S: AsyncRead + Unpin, D: Unpin> AsyncRead for TailscaleTcpStream<S, D> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin, D: Unpin> AsyncWrite for TailscaleTcpStream<S, D> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        // Tailscale 0.8 sends FIN here. Keep the read half and device alive.
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin, D: Send + Unpin> ProxyStream
    for TailscaleTcpStream<S, D>
{}

#[cfg(test)]
mod tests {
    use super::TailscaleTcpStream;
    use crate::{
        app::dispatcher::TrafficTracker,
        common::io::copy_bidirectional,
        proxy::AnyStream,
    };
    use std::{sync::Arc, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex},
        time::timeout,
    };

    #[tokio::test]
    async fn vectored_writes_preserve_all_slices() {
        use std::io::IoSlice;

        let (outbound, mut peer) = duplex(16);
        let mut stream = TailscaleTcpStream::new(outbound, ());
        assert!(stream.is_write_vectored());
        let slices = [IoSlice::new(b"one"), IoSlice::new(b"two")];
        assert_eq!(stream.write_vectored(&slices).await.unwrap(), 6);
        let mut buf = [0; 6];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"onetwo");
    }

    #[tokio::test]
    async fn provider_replacement_keeps_device_until_reply_after_fin() {
        let provider = Arc::new(());
        let device = Arc::downgrade(&provider);
        let (mut client, inbound) = duplex(8);
        let (outbound, mut peer) = duplex(8);
        let stream = TailscaleTcpStream::new(outbound, provider.clone());
        drop(provider);

        let copy = copy_bidirectional(
            AnyStream::new(inbound), AnyStream::dynamic(stream), 1024,
            TrafficTracker::noop(),
        );
        let exchange = async {
            client.write_all(b"request").await.unwrap();
            client.shutdown().await.unwrap();
            let mut data = Vec::new();
            peer.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"request");
            assert!(device.upgrade().is_some());

            peer.write_all(b"reply").await.unwrap();
            peer.shutdown().await.unwrap();
            data.clear();
            client.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"reply");
        };
        let (counts, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(copy, exchange)
        }).await.expect("half-close stalled");
        assert_eq!(counts.unwrap(), (7, 5));
        assert!(device.upgrade().is_none());
    }
}
