use std::{
    fmt::{self, Debug},
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use super::super::copy_frame;
use futures::{Sink, Stream, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

use crate::{
    common::errors::{map_io_error, new_io_error},
    proxy::AnyStream,
};

pub struct WebsocketConn {
    inner: WebSocketStream<AnyStream>,
    read_buffer: Bytes,
}

impl crate::proxy::ProxyStream for WebsocketConn {}

impl Debug for WebsocketConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebsocketConn")
            .field("read_buffer", &self.read_buffer)
            .finish()
    }
}

impl WebsocketConn {
    pub fn from_websocket(stream: WebSocketStream<AnyStream>) -> Self {
        Self {
            inner: stream,
            read_buffer: Bytes::new(),
        }
    }
}

impl AsyncRead for WebsocketConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.read_buffer.is_empty() {
            match ready!(Pin::new(&mut self.inner).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) if data.is_empty() => continue,
                Some(Ok(Message::Binary(data))) => self.read_buffer = data,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(Message::Close(_))) | None => return Poll::Ready(Ok(())),
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                Some(Ok(_)) => return Poll::Ready(Err(new_io_error("ws invalid message type"))),
            }
        }
        copy_frame(&mut self.read_buffer, buf);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WebsocketConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        ready!(Pin::new(&mut self.inner).poll_ready(cx)).map_err(map_io_error)?;
        let message = Message::Binary(Bytes::copy_from_slice(buf));
        Pin::new(&mut self.inner)
            .start_send(message)
            .map_err(map_io_error)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let Self { inner, .. } = self.get_mut();
        Pin::new(inner).poll_flush(cx).map_err(map_io_error)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let Self { inner, .. } = self.get_mut();
        Pin::new(inner).poll_close(cx).map_err(map_io_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::SinkExt;
    use tokio::{
        io::{AsyncReadExt, duplex},
        spawn,
    };
    use tokio_tungstenite::tungstenite::protocol::Role;

    #[tokio::test]
    async fn large_frames_survive_small_reads_and_empty_reads() {
        let (client, server) = duplex(256);
        let mut sender =
            WebSocketStream::from_raw_socket(server, Role::Server, None).await;
        let stream: AnyStream = AnyStream::new(client);
        let mut receiver = WebsocketConn::from_websocket(
            WebSocketStream::from_raw_socket(stream, Role::Client, None).await,
        );
        let expected: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
        let sent = expected.clone();
        let writer = spawn(async move {
            sender.send(Message::Ping(Bytes::new())).await.unwrap();
            sender.send(Message::Pong(Bytes::new())).await.unwrap();
            sender.send(Message::Binary(Bytes::new())).await.unwrap();
            sender.send(Message::Binary(sent.into())).await.unwrap();
            sender
                .send(Message::Binary(Bytes::from_static(b"tail")))
                .await
                .unwrap();
        });
        assert_eq!(receiver.read(&mut []).await.unwrap(), 0);
        let mut received = Vec::new();
        let mut chunk = [0; 137];
        while received.len() < expected.len() + 4 {
            let n = receiver.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            received.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(&received[..expected.len()], expected);
        assert_eq!(&received[expected.len()..], b"tail");
        writer.await.unwrap();
    }
}
