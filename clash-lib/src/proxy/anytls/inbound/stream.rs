use bytes::Bytes;
use std::{
    io::{self, IoSlice},
    mem::take,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};
use tokio_util::sync::{CancellationToken, PollSender};

use crate::proxy::{
    ProxyStream,
    anytls::{stream::{read_data, write_len}, types::Frame},
};

const WRITE_FRAME_SIZE: usize = 16 * 1024;

/// Dispatcher-facing stream backed directly by the session's frame queues.
pub struct InboundStream {
    stream_id: u32,
    incoming: mpsc::Receiver<Bytes>,
    outgoing: PollSender<Bytes>,
    read_buffer: Bytes,
    cancel: CancellationToken,
}

impl InboundStream {
    pub(super) fn new(
        stream_id: u32,
        incoming: mpsc::Receiver<Bytes>,
        outgoing: mpsc::Sender<Bytes>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            stream_id,
            incoming,
            outgoing: PollSender::new(outgoing),
            read_buffer: Bytes::new(),
            cancel,
        }
    }

    pub(super) fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        if !self.read_buffer.is_empty() {
            return Poll::Ready(Ok(take(&mut self.read_buffer)));
        }
        Poll::Ready(Ok(ready!(self.incoming.poll_recv(cx)).unwrap_or_default()))
    }
}

impl AsyncRead for InboundStream {
    fn poll_read(
        mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.read_buffer.is_empty() {
            self.read_buffer = ready!(self.poll_chunk(cx))?;
        }
        read_data(&mut self.read_buffer, buf);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for InboundStream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>, cx: &mut Context<'_>, slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let len = write_len(slices, WRITE_FRAME_SIZE);
        if len == 0 {
            return Poll::Ready(Ok(0));
        }
        ready!(self.outgoing.poll_reserve(cx)).map_err(writer_closed)?;
        let data = Frame::encode_data_slices(self.stream_id, len, slices);
        self.outgoing.send_item(data).map_err(writer_closed)?;
        Poll::Ready(Ok(len))
    }

    fn is_write_vectored(&self) -> bool { true }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>, _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.outgoing.close();
        self.cancel.cancel();
        Poll::Ready(Ok(()))
    }
}

impl Drop for InboundStream {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl ProxyStream for InboundStream {
    fn preferred_write_chunk_size(&self) -> Option<usize> {
        Some(WRITE_FRAME_SIZE)
    }
}

pub(super) fn writer_closed<T>(_: T) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS writer closed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn preferred_size_matches_inbound_write_limit() {
        use tokio::io::AsyncWriteExt;

        let (_, rx) = mpsc::channel(1);
        let (tx, _out) = mpsc::channel(1);
        let mut stream = InboundStream::new(1, rx, tx, CancellationToken::new());
        let n = stream.write(&[0; 16 * 1024 + 1]).await.unwrap();
        assert_eq!(n, 16 * 1024);
        assert_eq!(stream.preferred_write_chunk_size(), Some(n));
    }
}
