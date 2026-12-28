//! DNS over HTTP/3 (DoH3).

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use anyhow::Context;
use bytes::{Buf, Bytes};
use h3::{
    client::{SendRequest, new as new_h3_client},
    error::{Code, ConnectionError, StreamError},
};
use h3_quinn::{Connection as H3QuinnConnection, OpenStreams};
use parking_lot::Mutex;
use quinn::{Connection, VarInt};
use tokio::time::{Instant, timeout_at};
use tracing::debug;

use crate::app::dns::query::QueryContext;
use super::body::{DnsMessageBody, doh_content_length};
use super::doh_message::{build_doh_request, finish_doh_response};
use super::dial::DialContext;
use super::lifecycle::LifecycleSlot;
use super::owned_task::OwnedTask;
use super::quic_dialer::QuicDialer;
use super::retry::exchange_with_budget;
use super::session::{CloseReason, ReusableSession};

type H3Sender = SendRequest<OpenStreams, Bytes>;

struct H3Session {
    sender: Mutex<Option<H3Sender>>,
    connection: Connection,
    driver_closed: Arc<AtomicBool>,
    driver: OwnedTask,
}

fn is_connection_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<ConnectionError>() || matches!(
            cause.downcast_ref::<StreamError>(),
            Some(StreamError::RemoteClosing { .. } | StreamError::ConnectionError { .. })
        )
    })
}

fn close_h3(connection: &Connection) {
    let code = VarInt::from_u32(Code::H3_NO_ERROR.value() as u32);
    connection.close(code, b"closed");
}

impl ReusableSession for H3Session {
    fn is_closed(&self) -> bool {
        self.driver_closed.load(Ordering::Acquire) || self.connection.is_closed()
    }

    fn connection_failed(&self, error: &anyhow::Error) -> bool {
        self.is_closed() || is_connection_error(error)
    }

    async fn retire(&self, reason: CloseReason) {
        self.driver_closed.store(true, Ordering::Release);
        close_h3(&self.connection);
        self.sender.lock().take();
        self.driver.shutdown(reason.grace()).await;
    }
}

pub(in crate::app::dns) struct Doh3Client {
    quic: QuicDialer,
    session: LifecycleSlot<H3Session>,
    active_tasks: Arc<AtomicUsize>,
}

impl Doh3Client {
    pub(in crate::app::dns) fn new_tracked(
        dial: DialContext,
        active_tasks: Arc<AtomicUsize>,
    ) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            quic: QuicDialer::new(dial, active_tasks.clone(), b"h3")?,
            session: LifecycleSlot::new(),
            active_tasks,
        }))
    }

    pub(in crate::app::dns) async fn exchange(
        self: &Arc<Self>,
        query: &QueryContext,
    ) -> anyhow::Result<Vec<u8>> {
        exchange_with_budget(
            "DoH3",
            self.quic.query_timeout,
            self.quic.dial_timeout,
            || self.exchange_once(query),
        )
        .await
    }

    async fn exchange_once(&self, query: &QueryContext) -> anyhow::Result<Vec<u8>> {
        let session = self.session.acquire_live(|| self.dial_session()).await?;
        let exchange = async {
            let mut sender = session
                .sender
                .lock()
                .as_ref()
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("DoH3 sender closed"))?;
            let orig_id = query.txid().get();
            let wire = query.canonical_wire_arc();

            let req = build_doh_request(&self.quic.endpoint, None, "DoH3")?;

            let mut stream = sender
                .send_request(req)
                .await
                .context("DoH3 send_request")?;

            stream
                .send_data(Bytes::from_owner(wire))
                .await
                .context("DoH3 send_data")?;

            stream.finish().await.context("DoH3 finish")?;

            let response = stream
                .recv_response()
                .await
                .context("DoH3 recv_response")?;

            let status = response.status();
            let content_length = doh_content_length("DoH3", response.headers())?;
            let mut buf = DnsMessageBody::new("DoH3", content_length)?;
            while let Some(mut chunk) = stream
                .recv_data()
                .await
                .context("DoH3 recv_data")?
            {
                while chunk.has_remaining() {
                    let slice = chunk.chunk();
                    buf.push(slice)?;
                    let len = slice.len();
                    chunk.advance(len);
                }
            }

            finish_doh_response("DoH3", status, buf.into_bytes(), orig_id)
        };
        self.session
            .exchange_on(&session, "DoH3 query", self.quic.query_timeout, exchange)
            .await
    }

    async fn dial_session(&self) -> anyhow::Result<H3Session> {
        let deadline = Instant::now() + self.quic.dial_timeout;
        let connection = self.quic.connect(deadline, "DoH3").await?;

        let h3_conn = H3QuinnConnection::new(connection.clone());
        // Keep the large HTTP/3 handshake out of every DNS query future.
        // This allocation occurs only when creating a pooled session.
        let (driver, sender) =
            timeout_at(deadline, Box::pin(new_h3_client(h3_conn)))
                .await
                .map_err(|_| anyhow::anyhow!("DoH3 client setup timed out"))?
                .context("DoH3 client setup")?;

        let driver_closed = Arc::new(AtomicBool::new(false));
        let closed = driver_closed.clone();
        let driver_connection = connection.clone();
        let driver_task = OwnedTask::spawn(
            async move {
                let mut driver = driver;
                let err = driver.wait_idle().await;
                closed.store(true, Ordering::Release);
                close_h3(&driver_connection);
                debug!("DoH3 driver closed: {err:?}");
            },
            Arc::clone(&self.active_tasks),
        );

        Ok(H3Session {
            sender: Mutex::new(Some(sender)),
            connection,
            driver: driver_task,
            driver_closed,
        })
    }

    pub(in crate::app::dns) async fn close(&self) {
        self.session.close_session().await;
        self.quic.close().await;
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use crate::app::dns::query::{IngressProfile, QueryContext};
    use super::super::quic_test_support::{self, SocksProxy};
    use super::*;
    use std::time::Duration;
    use crate::app::dns::endpoint::DnsProtocol;
    use crate::app::dns::query::{DnsName, QType, build_dns_query_wire_with_id};

    #[tokio::test]
    async fn h3_closing_error_survives_context_while_quic_is_open() {
        use http::Request;
        use quinn::Endpoint;
        use tokio::time::timeout;

        let (server, config) = quic_test_support::server(b"h3");
        let endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let connecting = endpoint
            .connect_with(config, server.local_addr().unwrap(), "localhost")
            .unwrap();
        timeout(Duration::from_secs(3), async {
            let (connection, _peer) = tokio::join!(connecting, async {
                server.accept().await.unwrap().await.unwrap()
            });
            let connection = connection.unwrap();
            let (mut driver, mut sender) =
                new_h3_client(H3QuinnConnection::new(connection.clone()))
                    .await.unwrap();
            // shutdown sets the same H3 closing state as a received GOAWAY.
            driver.shutdown(0).await.unwrap();
            let req = Request::get("https://localhost/").body(()).unwrap();
            let error = sender.send_request(req).await
                .context("DoH3 send_request").err().unwrap();
            assert!(!connection.is_closed());
            assert!(is_connection_error(&error));
            assert!(!is_connection_error(&anyhow::anyhow!("HTTP status 500")));
        })
        .await.unwrap();
    }

    #[tokio::test]
    async fn doh3_queries_use_socks5_udp_and_reuse_connection() {
        let (server, client_config) = quic_test_support::server(b"h3");
        let proxy = SocksProxy::new().await;
        let relay = proxy.relay_address;
        let server_endpoint = server.clone();
        let server_task = tokio::spawn(async move {
            let connection = server_endpoint.accept().await.unwrap().await.unwrap();
            assert_eq!(connection.remote_address(), relay);
            let mut h3 = h3::server::Connection::<_, Bytes>::new(
                H3QuinnConnection::new(connection),
            )
            .await
            .unwrap();
            let mut handled = tokio::task::JoinSet::new();
            while let Ok(Some(request)) = h3.accept().await {
                handled.spawn(async move {
                    let (request, mut stream) =
                        request.resolve_request().await.unwrap();
                    assert_eq!(request.uri().path(), "/dns-query");
                    let mut query = Vec::new();
                    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                        while chunk.has_remaining() {
                            let bytes = chunk.chunk();
                            query.extend_from_slice(bytes);
                            let length = bytes.len();
                            chunk.advance(length);
                        }
                    }
                    assert_eq!(query[..2], [0, 0]);
                    query[2] |= 0x80;
                    stream
                        .send_response(
                            http::Response::builder().status(200).body(()).unwrap(),
                        )
                        .await
                        .unwrap();
                    stream.send_data(Bytes::from(query)).await.unwrap();
                    stream.finish().await.unwrap();
                });
            }
            let mut count = 0;
            while let Some(result) = handled.join_next().await {
                result.unwrap();
                count += 1;
            }
            count
        });
        let active = Arc::new(AtomicUsize::new(0));
        let mut client = Doh3Client::new_tracked(
            proxy.dial(server.local_addr().unwrap(), DnsProtocol::H3),
            active.clone(),
        )
        .unwrap();
        Arc::get_mut(&mut client).unwrap().quic.config = client_config;
        for id in [0x1234, 0x5678] {
            let query = build_dns_query_wire_with_id(
                id,
                &DnsName::from_domain("proxy.test").unwrap(),
                QType::A,
            );
            let response = client.exchange(&QueryContext::parse(Bytes::copy_from_slice(&query), IngressProfile::Internal).unwrap()).await.unwrap();
            assert_eq!(response[..2], id.to_be_bytes());
        }
        assert_eq!(proxy.associations.load(Ordering::SeqCst), 1);
        assert!(proxy.forwarded.load(Ordering::SeqCst) > 0);
        assert_eq!(client.session.init_count(), 1);
        assert_eq!(active.load(Ordering::SeqCst), 3);
        client.close().await;
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), server_task)
                .await
                .unwrap()
                .unwrap(),
            2
        );
        server.close(0_u32.into(), b"test finished");
    }
}
