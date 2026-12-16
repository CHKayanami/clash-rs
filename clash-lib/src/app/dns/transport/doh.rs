//! DNS over HTTPS (RFC 8484) over HTTP/2.

use std::sync::{Arc, atomic::AtomicUsize};

use anyhow::Context;
use bytes::Bytes;
use h2::{
    Error as H2Error,
    client::{SendRequest, handshake},
};
use parking_lot::Mutex;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;

use crate::{
    app::dns::query::QueryContext,
    proxy::transport::h2_common::{
        ConnectionState, drive_connection, release_receive_capacity, send_bytes,
    },
};
use super::body::{DnsMessageBody, doh_content_length};
use super::dial::DialContext;
use super::tls::dns_tls_connector;
use super::doh_message::{build_doh_request, finish_doh_response};
use super::lifecycle::LifecycleSlot;
use super::owned_task::OwnedTask;
use super::retry::exchange_with_budget;
use super::session::{CloseReason, ReusableSession};

type H2Sender = SendRequest<Bytes>;

struct H2Session {
    sender: Mutex<Option<H2Sender>>,
    driver: OwnedTask,
    state: Arc<ConnectionState>,
}

impl H2Session {
    fn sender(&self) -> anyhow::Result<H2Sender> {
        self.sender.lock().clone().context("DoH H2 sender closed")
    }
}

impl ReusableSession for H2Session {
    fn is_closed(&self) -> bool {
        self.state.closed()
    }

    fn connection_failed(&self, error: &anyhow::Error) -> bool {
        self.is_closed() || error.chain().any(|cause| {
            cause.downcast_ref::<H2Error>()
                .is_some_and(|error| error.is_io() || error.is_go_away())
        })
    }

    async fn retire(&self, reason: CloseReason) {
        self.state.close();
        self.sender.lock().take();
        self.driver.shutdown(reason.grace()).await;
    }
}

/// Shared DoH (HTTP/2) client for one upstream.
pub(in crate::app::dns) struct DohClient {
    dial: DialContext,
    connector: TlsConnector,
    session: LifecycleSlot<H2Session>,
    active_tasks: Arc<AtomicUsize>,
}

impl DohClient {
    pub(in crate::app::dns) fn new_tracked(
        dial: DialContext,
        active_tasks: Arc<AtomicUsize>,
    ) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            dial,
            connector: dns_tls_connector(b"h2")?,
            session: LifecycleSlot::new(),
            active_tasks,
        }))
    }

    pub(in crate::app::dns) async fn exchange(
        self: &Arc<Self>,
        query: &QueryContext,
    ) -> anyhow::Result<Vec<u8>> {
        exchange_with_budget(
            "DoH",
            self.dial.query_timeout,
            self.dial.dial_timeout,
            || self.exchange_once(query),
        )
        .await
    }

    async fn exchange_once(&self, query: &QueryContext) -> anyhow::Result<Vec<u8>> {
        let session = self.session.acquire_live(|| self.dial_session()).await?;
        let exchange = async {
            let sender = session.sender()?;
            let mut sender = sender.ready().await.context("DoH H2 sender ready error")?;

            let orig_id = query.txid().get();
            let wire = query.canonical_wire_arc();

            let req =
                build_doh_request(&self.dial.endpoint, Some(wire.len()), "DoH")?;

            let (response_fut, mut send_stream) = sender
                .send_request(req, false)
                .context("DoH send_request")?;

            send_bytes(&mut send_stream, Bytes::from_owner(wire), true).await
                .context("DoH send_data")?;

            let response = response_fut.await.context("DoH response error")?;

            let status = response.status();
            let content_length = doh_content_length("DoH", response.headers())?;
            let mut body = response.into_body();
            let mut buf = DnsMessageBody::new("DoH", content_length)?;
            while let Some(chunk) = body.data().await {
                let chunk = chunk.context("DoH body read")?;
                buf.push(&chunk)?;
                release_receive_capacity(&mut body, chunk.len())
                    .context("DoH flow control")?;
            }

            finish_doh_response("DoH", status, buf.into_bytes(), orig_id)
        };
        self.session
            .exchange_on(&session, "DoH query", self.dial.query_timeout, exchange)
            .await
    }

    async fn dial_session(&self) -> anyhow::Result<H2Session> {
        let deadline = Instant::now() + self.dial.dial_timeout;
        let tls_stream = self.dial
            .dial_tls_until(&self.connector, deadline, "DoH")
            .await?;

        let (sender, connection) =
            timeout_at(deadline, handshake(tls_stream))
                .await
                .map_err(|_| anyhow::anyhow!("DoH H2 handshake timed out"))?
                .context("DoH H2 handshake error")?;

        let state = Arc::new(ConnectionState::default());
        let driver_state = Arc::clone(&state);
        let driver = OwnedTask::spawn(
            drive_connection(connection, driver_state, None),
            Arc::clone(&self.active_tasks),
        );

        Ok(H2Session {
            sender: Mutex::new(Some(sender)),
            driver,
            state,
        })
    }

    pub(in crate::app::dns) async fn close(&self) {
        self.session.close_session().await;
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use crate::app::dns::query::{IngressProfile, QueryContext};
    use super::*;
    use std::time::Duration;
    use crate::app::dns::endpoint::{DnsEndpoint, DnsProtocol, DnsStrategy};

    #[tokio::test]
    async fn sender_retired_after_acquire_is_retryable() {
        use super::super::retry::ConnectionFailure;
        use std::future::pending;

        let slot = LifecycleSlot::new();
        let session = slot.acquire_live(|| async {
            Ok(H2Session {
                sender: Mutex::new(None),
                state: Arc::new(ConnectionState::default()),
                driver: OwnedTask::spawn(pending(), Arc::new(AtomicUsize::new(0))),
            })
        }).await.unwrap();
        slot.close_session().await;
        assert!(session.is_closed());
        let error = slot.exchange_on(&session, "test", Duration::from_secs(1), async {
            session.sender()?;
            Ok(Vec::new())
        }).await.unwrap_err();
        assert!(error.is::<ConnectionFailure>());
    }

    #[tokio::test]
    async fn http_error_keeps_shared_h2_connection() {
        #[cfg(feature = "aws-lc-rs")]
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (client_io, server_io) = tokio::io::duplex(16384);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            let mut requests = 0;
            while let Some(Ok((request, mut respond))) = connection.accept().await {
                requests += 1;
                let status = if requests == 1 { 500 } else { 200 };
                tokio::spawn(async move {
                    let mut body = request.into_body();
                    while let Some(data) = body.data().await {
                        let data = data.unwrap();
                        body.flow_control().release_capacity(data.len()).unwrap();
                    }
                    let response =
                        http::Response::builder().status(status).body(()).unwrap();
                    let mut stream = respond.send_response(response, false).unwrap();
                    stream.send_data(Bytes::from(vec![0; 12]), true).unwrap();
                });
            }
            requests
        });
        let (sender, connection) = handshake(client_io).await.unwrap();
        let endpoint = DnsEndpoint::parse(
            "127.0.0.1",
            DnsProtocol::Https,
            None,
            None,
            DnsStrategy::PreferIpv4,
        )
        .unwrap();
        let dial = DialContext {
            endpoint,
            query_timeout: Duration::from_secs(1),
            dial_timeout: Duration::from_secs(1),
            outbound: None,
            iface: None,
            so_mark: None,
            resolver: None,
        };
        let client = DohClient::new_tracked(dial, Arc::new(AtomicUsize::new(0))).unwrap();
        let state = Arc::new(ConnectionState::default());
        let flag = state.clone();
        let driver = OwnedTask::spawn(
            async move {
                let _ = connection.await;
                flag.close();
            },
            client.active_tasks.clone(),
        );
        client
            .session
            .acquire(|| async {
                Ok(H2Session {
                    sender: Mutex::new(Some(sender)),
                    driver,
                    state,
                })
            })
            .await
            .unwrap();
        let mut query = vec![0; 12];
        query[..2].copy_from_slice(&[0x12, 0x34]);
        let error = client.exchange(&QueryContext::parse(Bytes::copy_from_slice(&query), IngressProfile::Internal).unwrap()).await.unwrap_err();
        assert!(error.to_string().contains("500"));
        assert_eq!(client.session.close_count(), 0);
        assert_eq!(client.exchange(&QueryContext::parse(Bytes::copy_from_slice(&query), IngressProfile::Internal).unwrap()).await.unwrap()[..2], [0x12, 0x34]);
        assert_eq!(client.session.init_count(), 1);
        client.close().await;
        assert_eq!(server.await.unwrap(), 2);
    }
}
