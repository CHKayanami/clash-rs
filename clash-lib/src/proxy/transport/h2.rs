use bytes::Bytes;
use h2::{RecvStream, SendStream};
use http::{Method, Request, Uri, Version, header::HOST, uri::{Authority, PathAndQuery}};
use std::{
    collections::HashMap,
    fmt::{self, Debug},
    io,
    net::Ipv6Addr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
};

use super::{Transport, h2_common::{ConnectionDriver, open_stream, poll_read_data, poll_write_data, shutdown_h2_send}};
use crate::{common::http::format_authority_host, proxy::AnyStream};

pub struct Client {
    uris: Vec<Uri>,
    request: Request<()>,
}

impl Client {
    pub fn new(
        hosts: Vec<String>,
        headers: HashMap<String, String>,
        method: Method,
        path: PathAndQuery,
    ) -> io::Result<Self> {
        if hosts.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty H2 host list"));
        }
        let mut uris = Vec::with_capacity(hosts.len());
        for host in hosts {
            let authority = if host.parse::<Ipv6Addr>().is_ok() {
                format_authority_host(&host).into_owned()
            } else {
                host
            };
            let authority = Authority::try_from(authority)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let name = authority.host();
            if name.is_empty() || authority.as_str().contains('@')
                || (name.len() != authority.as_str().len() && authority.port().is_none())
                || (name.starts_with('[') && name[1..name.len() - 1].parse::<Ipv6Addr>().is_err())
            {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid H2 authority"));
            }
            let uri = Uri::builder()
                .scheme("https")
                .authority(authority)
                .path_and_query(path.clone())
                .build()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            uris.push(uri);
        }
        let mut request = Request::builder().method(method).version(Version::HTTP_2);
        for (k, v) in headers {
            request = request.header(k, v);
        }
        let mut request = request.body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        request.headers_mut().remove(HOST);
        Ok(Self { uris, request })
    }

    fn req(&self) -> Request<()> {
        let mut request = self.request.clone();
        *request.uri_mut() = self.uris[rand::random_range(0..self.uris.len())].clone();
        request
    }
}

impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> io::Result<AnyStream> {
        let (resp, send_stream, driver) = open_stream(stream, self.req()).await?;
        let response = resp.await.map_err(io::Error::other)?;
        if !response.status().is_success() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("H2 transport rejected response: {}", response.status()),
            ));
        }
        let recv_stream = response.into_body();
        Ok(AnyStream::new(Http2Stream::new(recv_stream, send_stream, driver)))
    }
}

pub struct Http2Stream {
    recv: RecvStream,
    send: SendStream<Bytes>,
    buffer: Bytes,
    write_closed: bool,
    _driver: ConnectionDriver,
}

impl crate::proxy::ProxyStream for Http2Stream {}

impl Debug for Http2Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http2Stream")
            .field("recv", &self.recv)
            .field("send", &self.send)
            .field("buffer", &self.buffer)
            .finish()
    }
}

impl Http2Stream {
    pub(crate) fn new(recv: RecvStream, send: SendStream<Bytes>, driver: ConnectionDriver) -> Self {
        Self {
            recv,
            send,
            buffer: Bytes::new(),
            write_closed: false,
            _driver: driver,
        }
    }
}

impl AsyncRead for Http2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_read_data(&mut this.recv, &mut this.buffer, cx, buf)
    }
}

impl AsyncWrite for Http2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe, "H2 stream write side is closed",
            )));
        }
        poll_write_data(&mut self.send, cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        shutdown_h2_send(&mut this.send, &mut this.write_closed, cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::future::poll_fn;
    use http::Response;
    use h2::server::handshake;
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, duplex},
        spawn,
        time::timeout,
    };

    #[test]
    fn validates_all_authorities_and_headers_before_dial() {
        let build = |hosts, headers| Client::new(hosts, headers, Method::GET, "/".parse().unwrap());
        for (host, expected) in [
            ("2001:db8::1", "[2001:db8::1]"),
            ("[::1]:443", "[::1]:443"),
            ("example.test:8443", "example.test:8443"),
        ] {
            let client = build(vec![host.into()], HashMap::new()).unwrap();
            assert_eq!(client.req().uri().authority().unwrap().as_str(), expected);
        }
        for host in ["", "bad host", "host:bad", "user@host", "[bad]", ":443"] {
            assert!(build(vec!["example.test".into(), host.into()], HashMap::new()).is_err());
        }
        for (key, value) in [("bad name", "x"), ("x-test", "bad\nvalue")] {
            let headers = HashMap::from([(key.into(), value.into())]);
            assert!(build(vec!["example.test".into()], headers).is_err());
        }
    }

    #[tokio::test]
    async fn rejected_response_does_not_become_a_stream() {
        let (client, server) = duplex(4096);
        let peer = spawn(async move {
            let mut h2 = handshake(server).await.unwrap();
            let (_, mut respond) = h2.accept().await.unwrap().unwrap();
            let response = Response::builder().status(403).body(()).unwrap();
            respond.send_response(response, true).unwrap();
            while h2.accept().await.is_some() {}
        });
        let transport = Client::new(
            vec!["example.test".into()], HashMap::new(), Method::GET,
            "/".parse().unwrap(),
        ).unwrap();
        let result = timeout(Duration::from_secs(2), transport.proxy_stream(AnyStream::new(client)))
            .await.unwrap();
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::ConnectionRefused));
        peer.abort();
    }

    #[tokio::test]
    async fn small_reads_preserve_frames_and_release_flow_control() {
        timeout(Duration::from_secs(10), async {
            let (client, server) = duplex(4096);
            let expected: Vec<u8> = (0..131072).map(|i| (i % 251) as u8).collect();
            let payload = Bytes::from(expected.clone());
            let server_task = spawn(async move {
                let mut connection = h2::server::handshake(server).await.unwrap();
                let (_, mut respond) = connection.accept().await.unwrap().unwrap();
                let mut send =
                    respond.send_response(Response::new(()), false).unwrap();
                let writer = spawn(async move {
                    let mut payload = payload;
                    while !payload.is_empty() {
                        send.reserve_capacity(payload.len());
                        let capacity = poll_fn(|cx| send.poll_capacity(cx))
                            .await
                            .unwrap()
                            .unwrap();
                        let n = capacity.min(payload.len());
                        if n > 0 {
                            let chunk = payload.split_to(n);
                            send.send_data(chunk, payload.is_empty()).unwrap();
                        }
                    }
                });
                while connection.accept().await.is_some() {}
                writer.await.unwrap();
            });
            let (mut client, connection) =
                h2::client::handshake(client).await.unwrap();
            let driver = ConnectionDriver::spawn(connection, None);
            let request = Request::builder()
                .uri("https://example.org/")
                .body(())
                .unwrap();
            let (response, send) = client.send_request(request, true).unwrap();
            let recv = response.await.unwrap().into_body();
            let mut stream = Http2Stream::new(recv, send, driver);
            assert_eq!(stream.read(&mut []).await.unwrap(), 0);
            let mut received = Vec::new();
            let mut chunk = [0; 137];
            loop {
                let n = stream.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..n]);
            }
            assert_eq!(received, expected);
            drop(stream);
            drop(client);
            server_task.abort();
        })
        .await
        .unwrap();
    }
}
