use std::{
    fmt::{self, Debug},
    future::Future,
    io,
    mem::replace,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures::{ready, task::{ArcWake, AtomicWaker, waker_ref}};
use http::{HeaderName, HeaderValue, Request, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        handshake::{
            client::{Response, generate_request},
            derive_accept_key,
            machine::TryParse,
        },
        protocol::{Role, WebSocketConfig},
    },
};

use crate::{
    common::errors::{map_io_error, new_io_error},
    proxy::AnyStream,
};

use super::websocket::WebsocketConn;

type UpgradeFuture =
    Pin<Box<dyn Future<Output = io::Result<WebsocketConn>> + Send + Sync>>;

// Both halves may drive the same future. Always give the underlying I/O a
// stable waker so cancelling the last poller cannot strand the other half.
#[derive(Default)]
struct UpgradeWakers {
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl ArcWake for UpgradeWakers {
    fn wake_by_ref(shared: &Arc<Self>) {
        shared.reader.wake();
        shared.writer.wake();
    }
}

impl UpgradeWakers {
    fn finish(&self, current: &Waker) {
        for slot in [&self.reader, &self.writer] {
            if let Some(waker) = slot.take()
                && !waker.will_wake(current)
            {
                waker.wake();
            }
        }
    }
}

enum State {
    Idle {
        stream: AnyStream,
        req: Request<()>,
        ws_config: Option<WebSocketConfig>,
        reader: Option<Waker>,
    },
    Upgrading(UpgradeFuture, Arc<UpgradeWakers>),
    Upgraded(WebsocketConn),
    ClosingWithoutUpgrade(AnyStream),
    Failed(io::Error),
    Transitioning,
}

pub struct WebsocketEarlyDataConn {
    state: State,
    early_data_header_name: HeaderName,
    max_early_data: usize,
}

impl crate::proxy::ProxyStream for WebsocketEarlyDataConn {}

impl Debug for WebsocketEarlyDataConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("WebsocketEarlyDataConn");
        match &self.state {
            State::Idle { req, ws_config, .. } => {
                s.field("state", &"Idle")
                    .field("req", req)
                    .field("ws_config", ws_config);
            }
            State::Upgrading(..) => {
                s.field("state", &"Upgrading");
            }
            State::Upgraded(_) => {
                s.field("state", &"Upgraded");
            }
            State::ClosingWithoutUpgrade(_) => {
                s.field("state", &"ClosingWithoutUpgrade");
            }
            State::Failed(error) => {
                s.field("state", &"Failed").field("upgrade_error", error);
            }
            State::Transitioning => {
                s.field("state", &"Transitioning");
            }
        }
        s.field("early_data_header_name", &self.early_data_header_name)
            .field("max_early_data", &self.max_early_data)
            .finish()
    }
}

fn clone_io_error(error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), error.to_string())
}

impl WebsocketEarlyDataConn {
    pub(super) fn new(
        stream: AnyStream,
        req: Request<()>,
        ws_config: Option<WebSocketConfig>,
        early_data_header_name: HeaderName,
        max_early_data: usize,
    ) -> Self {
        Self {
            state: State::Idle {
                reader: None,
                stream,
                req,
                ws_config,
            },
            early_data_header_name,
            max_early_data,
        }
    }

    fn poll_upgrade(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let State::Upgrading(future, wakers) = &mut self.state else {
            unreachable!("upgrade started");
        };
        let result = {
            let waker = waker_ref(wakers);
            ready!(future.as_mut().poll(&mut Context::from_waker(&waker)))
        };
        wakers.finish(cx.waker());
        let result = match result {
            Ok(conn) => {
                self.state = State::Upgraded(conn);
                Ok(())
            }
            Err(error) => {
                let err = clone_io_error(&error);
                self.state = State::Failed(error);
                Err(err)
            }
        };
        Poll::Ready(result)
    }

    fn poll_write_upgrade(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let State::Upgrading(_, wakers) = &self.state {
            wakers.writer.register(cx.waker());
            return self.poll_upgrade(cx);
        }
        Poll::Ready(Ok(()))
    }

    fn proxy_stream(
        stream: AnyStream,
        req: Request<()>,
        config: Option<WebSocketConfig>,
        early_data_subprotocol: bool,
    ) -> UpgradeFuture {
        async fn run(
            mut stream: AnyStream,
            req: Request<()>,
            config: Option<WebSocketConfig>,
            early_data_subprotocol: bool,
        ) -> io::Result<WebsocketConn> {
            // This header carries proxy early data, not a negotiated WebSocket
            // subprotocol. Servers need not echo it in the upgrade response.
            if early_data_subprotocol {
                let early_data = req.headers().get("Sec-WebSocket-Protocol").cloned();
                let (request, key) = generate_request(req).map_err(map_io_error)?;
                stream.write_all(&request).await?;
                stream.flush().await?;
                let mut response = Vec::new();
                let (size, resp) = loop {
                    if let Some(parsed) = Response::try_parse(&response)
                        .map_err(map_io_error)?
                    {
                        break parsed;
                    }
                    if response.len() >= 64 * 1024 {
                        return Err(new_io_error("websocket response headers too large"));
                    }
                    let mut buf = [0; 1024];
                    let len = stream.read(&mut buf).await?;
                    if len == 0 {
                        return Err(new_io_error("websocket handshake ended before response"));
                    }
                    response.extend_from_slice(&buf[..len]);
                };
                validate_early_data_response(&resp, &key)?;
                if let Some(protocol) = resp.headers().get("Sec-WebSocket-Protocol")
                    && Some(protocol) != early_data.as_ref()
                {
                    return Err(new_io_error("unexpected websocket subprotocol"));
                }
                let stream = WebSocketStream::from_partially_read(
                    stream, response.split_off(size), Role::Client, config,
                ).await;
                return Ok(WebsocketConn::from_websocket(stream));
            }
            super::handshake(req, stream, config).await
        }

        Box::pin(run(stream, req, config, early_data_subprotocol))
    }
}

fn validate_early_data_response(resp: &Response, key: &str) -> io::Result<()> {
    let headers = resp.headers();
    let upgrade = headers.get("Upgrade").and_then(|v| v.to_str().ok());
    let connection = headers.get("Connection").and_then(|v| v.to_str().ok());
    let accept = derive_accept_key(key.as_bytes());
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS
        || !upgrade.is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        || !connection.is_some_and(|v| {
            v.split(',').any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        })
        || !headers.get("Sec-WebSocket-Accept").is_some_and(|v| v == accept.as_str())
        || headers.contains_key("Sec-WebSocket-Extensions")
    {
        return Err(new_io_error("invalid websocket early data upgrade response"));
    }
    Ok(())
}

impl AsyncRead for WebsocketEarlyDataConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if let State::Upgrading(_, wakers) = &this.state {
            wakers.reader.register(cx.waker());
            ready!(this.poll_upgrade(cx))?;
        }
        match &mut this.state {
            State::ClosingWithoutUpgrade(_) => Poll::Ready(Ok(())),
            State::Failed(error) => Poll::Ready(Err(clone_io_error(error))),
            State::Idle { reader, .. } => {
                *reader = Some(cx.waker().clone());
                Poll::Pending
            }
            State::Upgraded(conn) => Pin::new(conn).poll_read(cx, buf),
            State::Transitioning | State::Upgrading(..) => unreachable!("bad state"),
        }
    }
}

impl AsyncWrite for WebsocketEarlyDataConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        let this = self.get_mut();
        match &this.state {
            State::Failed(error) => return Poll::Ready(Err(clone_io_error(error))),
            State::ClosingWithoutUpgrade(_) => {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            _ => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if matches!(this.state, State::Idle { .. }) {
            let State::Idle {
                stream,
                mut req,
                ws_config,
                reader,
            } = replace(&mut this.state, State::Transitioning)
            else {
                unreachable!("checked Idle state");
            };
            let n = this.max_early_data.min(buf.len());
            let encoded = URL_SAFE_NO_PAD.encode(&buf[..n]);
            let value = HeaderValue::from_str(&encoded).expect("base64 early data");
            let header = &this.early_data_header_name;
            req.headers_mut().insert(header.clone(), value);
            let subprotocol = header == "sec-websocket-protocol";
            let wakers = Arc::new(UpgradeWakers::default());
            if let Some(reader) = reader {
                wakers.reader.register(&reader);
            }
            let future = Self::proxy_stream(stream, req, ws_config, subprotocol);
            this.state = State::Upgrading(future, wakers);
            // The upgrade owns these bytes. The first write never waits on it.
            if let Poll::Ready(result) = this.poll_upgrade(cx) {
                result?;
            }
            return Poll::Ready(Ok(n));
        }
        ready!(this.poll_write_upgrade(cx))?;
        match &mut this.state {
            State::Upgraded(conn) => Pin::new(conn).poll_write(cx, buf),
            _ => unreachable!("bad state"),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        match &this.state {
            State::Failed(error) => return Poll::Ready(Err(clone_io_error(error))),
            State::Idle { .. } | State::ClosingWithoutUpgrade(_) => {
                // A flush without a write must preserve the early data opportunity.
                return Poll::Ready(Ok(()));
            }
            _ => {}
        }
        ready!(this.poll_write_upgrade(cx))?;
        match &mut this.state {
            State::Upgraded(conn) => Pin::new(conn).poll_flush(cx),
            _ => unreachable!("bad state"),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        match &this.state {
            State::Failed(error) => return Poll::Ready(Err(clone_io_error(error))),
            State::Idle { .. } => {
                let State::Idle { stream, reader, .. } =
                    replace(&mut this.state, State::Transitioning)
                else {
                    unreachable!("checked Idle state");
                };
                this.state = State::ClosingWithoutUpgrade(stream);
                if let Some(reader) = reader { reader.wake(); }
            }
            _ => {}
        }
        ready!(this.poll_write_upgrade(cx))?;
        match &mut this.state {
            State::ClosingWithoutUpgrade(stream) => Pin::new(stream).poll_shutdown(cx),
            State::Upgraded(conn) => Pin::new(conn).poll_shutdown(cx),
            _ => unreachable!("bad state"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::pending, time::Duration};
    use futures::{SinkExt, StreamExt, task::noop_waker};
    use http::Response as HttpResponse;
    use tokio::io::{DuplexStream, duplex, split};
    use tokio::time::timeout;
    use tokio_test::task::spawn;
    use tokio_tungstenite::{accept_async, accept_hdr_async, tungstenite::Message};
    use crate::proxy::transport::ws::Client;

    fn early_data_pair() -> (WebsocketEarlyDataConn, DuplexStream) {
        let (client, server) = duplex(4096);
        let header = "Sec-WebSocket-Protocol";
        let config = Client::new(
            "localhost".to_owned(), 80, "/".to_owned(),
            [("Host".to_owned(), "localhost".to_owned())].into(), None, 2560,
            header.to_owned(),
        ).unwrap();
        let conn = WebsocketEarlyDataConn::new(
            AnyStream::new(client), config.req(), None, header.parse().unwrap(), 2560,
        );
        (conn, server)
    }

    #[tokio::test]
    async fn failed_upgrade_wakes_reader_and_flusher_and_stays_failed() {
        let (mut conn, peer) = early_data_pair();
        let mut reader = spawn(pending::<()>());
        let mut flusher = spawn(pending::<()>());
        let mut bytes = [0; 1];
        conn.write_all(b"hello").await.unwrap();
        reader.enter(|cx, _| {
            let buf = &mut ReadBuf::new(&mut bytes);
            assert!(Pin::new(&mut conn).poll_read(cx, buf).is_pending());
        });
        flusher.enter(|cx, _| {
            assert!(Pin::new(&mut conn).poll_flush(cx).is_pending());
        });
        assert!(!reader.is_woken() && !flusher.is_woken());
        drop(peer);
        assert!(reader.is_woken() && flusher.is_woken());
        let error = conn.write(b"hello").await.unwrap_err();
        assert_eq!(conn.read(&mut bytes).await.unwrap_err().kind(), error.kind());
        assert_eq!(conn.flush().await.unwrap_err().kind(), error.kind());
        assert_eq!(conn.write(b"hello").await.unwrap_err().to_string(), error.to_string());
    }

    #[tokio::test]
    async fn cancelling_last_upgrade_poller_keeps_other_half_live() {
        for cancel_reader in [true, false] {
            let (mut conn, peer) = early_data_pair();
            conn.write_all(b"hello").await.unwrap();
            let (mut read, mut write) = split(conn);
            let mut buf = [0; 1];
            let mut reader = spawn(read.read_exact(&mut buf));
            let mut writer = spawn(write.flush());
            if cancel_reader {
                assert!(writer.poll().is_pending());
                assert!(reader.poll().is_pending());
                drop(reader);
                assert!(!writer.is_woken());
                let _server = accept_async(peer).await.unwrap();
                assert!(writer.is_woken());
                assert!(matches!(writer.poll(), Poll::Ready(Ok(()))));
                assert!(!writer.is_woken());
            } else {
                assert!(reader.poll().is_pending());
                assert!(writer.poll().is_pending());
                drop(writer);
                assert!(!reader.is_woken());
                let mut server = accept_async(peer).await.unwrap();
                server.send(Message::Binary(vec![7].into())).await.unwrap();
                assert!(reader.is_woken());
                assert!(matches!(reader.poll(), Poll::Ready(Ok(1))));
                assert!(!reader.is_woken());
            }
        }
    }

    #[tokio::test]
    async fn idle_flush_and_shutdown_do_not_start_an_upgrade() {
        let (mut conn, mut peer) = early_data_pair();
        let mut reader = spawn(pending::<()>());
        reader.enter(|cx, _| {
            let mut bytes = [0; 1];
            assert!(Pin::new(&mut conn).poll_read(cx, &mut ReadBuf::new(&mut bytes)).is_pending());
        });
        timeout(Duration::from_secs(2), async {
            assert_eq!(conn.write(b"").await.unwrap(), 0);
            conn.flush().await.unwrap();
            conn.shutdown().await.unwrap();
            assert!(reader.is_woken());
            assert_eq!(conn.read(&mut [0; 1]).await.unwrap(), 0);
            assert_eq!(peer.read_to_end(&mut Vec::new()).await.unwrap(), 0);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn flush_completes_upgrade_without_resending_early_data() {
        let (mut conn, peer) = early_data_pair();
        conn.max_early_data = 5;
        let payload = b"hellotail";
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(Pin::new(&mut conn).poll_write(&mut cx, payload), Poll::Ready(Ok(5))));

        let send = async {
            conn.flush().await.unwrap();
            assert_eq!(conn.write(b"").await.unwrap(), 0);
            conn.write_all(&payload[5..]).await.unwrap();
            conn.flush().await.unwrap();
        };
        let receive = async {
            let mut ws = accept_hdr_async(peer, |req: &Request<()>, resp| {
                assert_eq!(req.headers()["Sec-WebSocket-Protocol"], "aGVsbG8");
                Ok(resp)
            }).await.unwrap();
            assert_eq!(ws.next().await.unwrap().unwrap().into_data().as_ref(), b"tail");
        };
        timeout(Duration::from_secs(2), async {
            tokio::join!(send, receive);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn early_data_without_subprotocol_response() {
        let (mut conn, server) = early_data_pair();
        let server = tokio::spawn(async move {
            let mut ws = accept_hdr_async(server, |req: &Request<()>, resp| {
                assert_eq!(req.headers()["Sec-WebSocket-Protocol"], "aGVsbG8");
                Ok(resp)
            }).await.unwrap();
            ws.send(Message::Binary(b"reply".to_vec().into())).await.unwrap();
        });
        conn.write_all(b"hello").await.unwrap();
        let mut reply = [0; 5];
        conn.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_after_buffered_early_data_finishes_upgrade() {
        let (mut conn, peer) = early_data_pair();
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(Pin::new(&mut conn).poll_write(&mut cx, b"hello"), Poll::Ready(Ok(5))));

        let server = tokio::spawn(async move {
            let mut ws = accept_hdr_async(peer, |req: &Request<()>, resp| {
                assert_eq!(req.headers()["Sec-WebSocket-Protocol"], "aGVsbG8");
                Ok(resp)
            }).await.unwrap();
            assert!(matches!(ws.next().await, Some(Ok(Message::Close(_))) | None));
        });

        timeout(Duration::from_secs(2), async {
            conn.shutdown().await.unwrap();
            assert!(conn.write(b"after").await.is_err());
            server.await.unwrap();
        }).await.unwrap();
    }

    #[test]
    fn early_data_rejects_invalid_upgrade() {
        let key = "test-key";
        let response = HttpResponse::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("Upgrade", "websocket")
            .header("Connection", "Upgrade")
            .header("Sec-WebSocket-Accept", derive_accept_key(key.as_bytes()))
            .body(None).unwrap();
        assert!(validate_early_data_response(&response, key).is_ok());
        for header in ["Upgrade", "Connection", "Sec-WebSocket-Accept"] {
            let mut invalid = response.clone();
            invalid.headers_mut().insert(header, HeaderValue::from_static("invalid"));
            assert!(validate_early_data_response(&invalid, key).is_err());
        }
        let mut invalid = response.clone();
        *invalid.status_mut() = StatusCode::OK;
        assert!(validate_early_data_response(&invalid, key).is_err());
        let mut invalid = response;
        invalid.headers_mut().insert(
            "Sec-WebSocket-Extensions", HeaderValue::from_static("permessage-deflate"),
        );
        assert!(validate_early_data_response(&invalid, key).is_err());
    }
}
