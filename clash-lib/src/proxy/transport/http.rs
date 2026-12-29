use bytes::{Buf, BytesMut};
use std::{
    collections::HashMap,
    io::{self, Write},
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{common::http::format_authority_host, proxy::{AnyStream, ProxyStream}};
use super::{Transport, pending_write::PendingWrite};

pub(super) const MAX_RESPONSE_HEADER_SIZE: usize = 64 * 1024;

pub struct Client {
    host: String,
    port: u16,
    method: String,
    path: Vec<String>,
    headers: HashMap<String, Vec<String>>,
}

impl Client {
    pub fn new(
        host: String,
        port: u16,
        method: String,
        path: Vec<String>,
        headers: HashMap<String, Vec<String>>,
    ) -> Self {
        Self {
            host,
            port,
            method,
            path: if path.is_empty() {
                vec!["/".to_string()]
            } else {
                path
            },
            headers,
        }
    }

    fn request_header(&self) -> io::Result<Vec<u8>> {
        let method = if self.method.is_empty() { "GET" } else { &self.method };
        let path = &self.path[rand::random_range(0..self.path.len())];
        let slash = if path.starts_with('/') { "" } else { "/" };
        let mut buffer = Vec::with_capacity(512);
        write!(buffer, "{method} {slash}{path} HTTP/1.1\r\n")?;

        let mut has_host = false;
        let mut has_user_agent = false;
        let mut has_accept_encoding = false;
        let mut has_connection = false;
        let mut has_pragma = false;
        for (key, values) in &self.headers {
            has_host |= key.eq_ignore_ascii_case("host");
            has_user_agent |= key.eq_ignore_ascii_case("user-agent");
            has_accept_encoding |= key.eq_ignore_ascii_case("accept-encoding");
            has_connection |= key.eq_ignore_ascii_case("connection");
            has_pragma |= key.eq_ignore_ascii_case("pragma");
            if !values.is_empty() {
                let value = &values[rand::random_range(0..values.len())];
                write!(buffer, "{key}: {value}\r\n")?;
            }
        }
        if !has_host {
            write!(buffer, "Host: {}", format_authority_host(&self.host))?;
            if !matches!(self.port, 80 | 443) {
                write!(buffer, ":{}", self.port)?;
            }
            buffer.extend_from_slice(b"\r\n");
        }
        if !has_user_agent {
            buffer.extend_from_slice(
                b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\r\n",
            );
        }

        if !has_accept_encoding {
            buffer.extend_from_slice(b"Accept-Encoding: gzip, deflate\r\n");
        }

        if !has_connection {
            buffer.extend_from_slice(b"Connection: keep-alive\r\n");
        }

        if !has_pragma {
            buffer.extend_from_slice(b"Pragma: no-cache\r\n");
        }

        Ok(buffer)
    }
}

impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> io::Result<AnyStream> {
        Ok(HttpStream::new(stream, self.request_header()?, Mode::Http).into())
    }
}

pub(super) enum Mode {
    Http,
    #[cfg(feature = "shadowsocks")]
    Obfs,
}

pub struct HttpStream {
    inner: AnyStream,
    mode: Mode,
    first_request: bool,
    pending: PendingWrite,
    first_response: bool,
    read_buf: BytesMut,
}

impl ProxyStream for HttpStream {}

impl HttpStream {
    pub(super) fn new(inner: AnyStream, header: Vec<u8>, mode: Mode) -> Self {
        Self {
            inner, mode, first_request: true, pending: PendingWrite::new(header),
            first_response: true, read_buf: BytesMut::new(),
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.first_request && !self.pending.bytes.is_empty() {
            ready!(self.pending.drain(&mut self.inner, cx))?;
            self.pending = PendingWrite::default();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_read_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let start = self.read_buf.len().saturating_sub(3);
            let mut tmp = [0u8; 4096];
            let limit = (MAX_RESPONSE_HEADER_SIZE - self.read_buf.len()).min(tmp.len());
            if limit == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData, "HTTP response header too large",
                )));
            }
            let mut chunk = ReadBuf::new(&mut tmp[..limit]);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut chunk))?;
            if chunk.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.read_buf.extend_from_slice(chunk.filled());
            if let Some(pos) = self.read_buf[start..].windows(4).position(|w| w == b"\r\n\r\n") {
                let end = start + pos;
                if matches!(self.mode, Mode::Http) {
                    check_status(&self.read_buf[..end])?;
                }
                self.read_buf.advance(end + 4);
                self.first_response = false;
                return Poll::Ready(Ok(()));
            }
        }
    }
}

fn check_status(header: &[u8]) -> io::Result<()> {
    let end = header.windows(2).position(|w| w == b"\r\n").unwrap_or(header.len());
    let line = std::str::from_utf8(&header[..end])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let status = parts.next().and_then(|s| s.parse::<u16>().ok());
    if !version.starts_with("HTTP/1.") || !matches!(status, Some(200..=299)) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused, format!("HTTP transport rejected response: {line}"),
        ));
    }
    Ok(())
}

impl AsyncWrite for HttpStream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        let this = self.get_mut();
        if this.first_request {
            let header = &mut this.pending.bytes;
            #[cfg(feature = "shadowsocks")]
            if matches!(this.mode, Mode::Obfs) {
                write!(header, "Content-Length: {}\r\n", buf.len())?;
            }
            header.extend_from_slice(b"\r\n");
            header.extend_from_slice(buf);
            this.first_request = false;
            let result = this.pending.submit(&mut this.inner, cx, buf.len());
            if this.pending.bytes.is_empty() {
                this.pending = PendingWrite::default();
            }
            return result;
        }
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for HttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 { return Poll::Ready(Ok(())); }
        if self.first_response {
            ready!(self.poll_read_header(cx))?;
            if self.read_buf.is_empty() { self.read_buf = BytesMut::new(); }
        }
        if self.read_buf.is_empty() {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let n = self.read_buf.len().min(buf.remaining());
        buf.put_slice(&self.read_buf[..n]);
        self.read_buf.advance(n);
        if self.read_buf.is_empty() { self.read_buf = BytesMut::new(); }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::poll;
    use std::pin::pin;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn cancelled_write_does_not_replay_the_first_payload() {
        let (raw, mut peer) = duplex(16);
        let client = Client::new(
            "2001:db8::1".into(), 8080, String::new(), vec![], HashMap::new(),
        );
        let mut stream = client.proxy_stream(AnyStream::new(raw)).await.unwrap();
        stream.write_all(b"first").await.unwrap();
        assert!(poll!(pin!(stream.write(b"cancelled"))).is_pending());
        let mut wire = Vec::new();
        let send = async {
            stream.flush().await.unwrap();
            stream.write_all(b"!").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let (_, result) = tokio::join!(send, peer.read_to_end(&mut wire));
        result.unwrap();
        let request = String::from_utf8(wire).unwrap();
        assert!(request.contains("Host: [2001:db8::1]:8080\r\n"));
        assert!(request.ends_with("\r\n\r\nfirst!"));
    }

    #[tokio::test]
    async fn test_http_stream_roundtrip() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);

        let mut headers = HashMap::new();
        headers.insert("Host".to_string(), vec!["custom.host.com".to_string()]);

        let client = Client::new(
            "example.com".to_string(),
            80,
            "GET".to_string(),
            vec!["/test-path".to_string()],
            headers,
        );

        let mut stream = client
            .proxy_stream(AnyStream::new(client_io))
            .await
            .unwrap();

        let write_task = tokio::spawn(async move {
            stream.write_all(b"hello payload").await.unwrap();
            stream.flush().await.unwrap();

            let mut response = [0u8; 12];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"pong payload");
        });

        // Server side reads HTTP request
        let mut server_buf = [0u8; 1024];
        let n = server_io.read(&mut server_buf).await.unwrap();
        let req_str = String::from_utf8_lossy(&server_buf[..n]);
        assert!(req_str.starts_with("GET /test-path HTTP/1.1\r\n"));
        assert!(req_str.contains("Host: custom.host.com\r\n"));
        assert!(req_str.ends_with("hello payload"));

        // Server responds with fake HTTP response headers + payload
        server_io
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npong payload",
            )
            .await
            .unwrap();

        write_task.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_http_error_response() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let client = Client::new(
            "example.com".into(),
            80,
            "GET".into(),
            vec![],
            HashMap::new(),
        );
        let mut stream = client
            .proxy_stream(AnyStream::new(client_io))
            .await
            .unwrap();
        server_io
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let mut data = [0; 1];
        let err = stream.read(&mut data).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn rejects_oversized_http_response_header() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let client = Client::new(
            "example.com".into(),
            80,
            "GET".into(),
            vec![],
            HashMap::new(),
        );
        let mut stream = client
            .proxy_stream(AnyStream::new(client_io))
            .await
            .unwrap();
        let writer = tokio::spawn(async move {
            server_io
                .write_all(b"HTTP/1.1 200 OK\r\nX-Fill: ")
                .await
                .unwrap();
            let _ = server_io
                .write_all(&vec![b'a'; MAX_RESPONSE_HEADER_SIZE])
                .await;
        });
        let mut data = [0; 1];
        let err = stream.read(&mut data).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        writer.abort();
    }

    #[tokio::test]
    async fn waits_for_payload_after_header_only_response() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let client = Client::new(
            "example.com".into(),
            80,
            "GET".into(),
            vec![],
            HashMap::new(),
        );
        let mut stream = client
            .proxy_stream(AnyStream::new(client_io))
            .await
            .unwrap();
        server_io
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .unwrap();

        let mut data = [0; 4];
        let read = stream.read(&mut data);
        tokio::pin!(read);
        assert!(matches!(futures::poll!(read.as_mut()), Poll::Pending));

        server_io.write_all(b"pong").await.unwrap();
        assert_eq!(read.await.unwrap(), 4);
        assert_eq!(&data, b"pong");
    }
}
