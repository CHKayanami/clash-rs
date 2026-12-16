//! DNS over QUIC (RFC 9250).

use std::sync::{Arc, atomic::AtomicUsize};

use anyhow::Context;
use quinn::Connection;
use tokio::time::Instant;

use crate::app::dns::{framing::write_length_prefixed, query::QueryContext};
use super::pipelined::read_dns_frame;
use super::dial::DialContext;
use super::lifecycle::LifecycleSlot;
use super::quic_dialer::QuicDialer;
use super::retry::exchange_with_budget;

pub(in crate::app::dns) struct DoqClient {
    quic: QuicDialer,
    connection: LifecycleSlot<Connection>,
}

impl DoqClient {
    pub(in crate::app::dns) fn new_tracked(
        dial: DialContext,
        active_tasks: Arc<AtomicUsize>,
    ) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            quic: QuicDialer::new(dial, active_tasks, b"doq")?,
            connection: LifecycleSlot::new(),
        }))
    }

    pub(in crate::app::dns) async fn exchange(
        self: &Arc<Self>,
        query: &QueryContext,
    ) -> anyhow::Result<Vec<u8>> {
        exchange_with_budget(
            "DoQ",
            self.quic.query_timeout,
            self.quic.dial_timeout,
            || self.exchange_once(query),
        )
        .await
    }

    async fn exchange_once(&self, query: &QueryContext) -> anyhow::Result<Vec<u8>> {
        let conn = self.connection.acquire_live(|| self.dial()).await?;
        let exchange = async {
            let (mut send, mut recv) = conn.open_bi().await.context("DoQ open_bi")?;

            let orig_id = query.txid().get();
            let wire = query.canonical_wire_arc();
            write_length_prefixed(&mut send, &wire).await?;
            send.finish().context("DoQ finish send")?;

            let mut resp = read_dns_frame(&mut recv).await?;
            resp[..2].copy_from_slice(&orig_id.to_be_bytes());
            Ok(resp)
        };
        self.connection
            .exchange_on(&conn, "DoQ exchange", self.quic.query_timeout, exchange)
            .await
    }

    async fn dial(&self) -> anyhow::Result<Connection> {
        let deadline = Instant::now() + self.quic.dial_timeout;
        self.quic.connect(deadline, "DoQ").await
    }

    pub(in crate::app::dns) async fn close(&self) {
        self.connection.close_session().await;
        self.quic.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::super::quic_test_support::{self, SocksProxy};
    use super::*;
    use crate::app::dns::{
        endpoint::DnsProtocol,
        framing::read_length_prefixed,
        query::{DnsName, IngressProfile, QType, build_dns_query_wire_with_id},
    };
    use bytes::Bytes;
    use std::{sync::atomic::Ordering, time::Duration};
    use tokio::{spawn, time::timeout};

    #[tokio::test]
    async fn doq_queries_use_socks5_udp_and_reuse_connection() {
        let (server, client_config) = quic_test_support::server(b"doq");
        let proxy = SocksProxy::new().await;
        let relay = proxy.relay_address;
        let server_endpoint = server.clone();
        let server_task = spawn(async move {
            let connection = server_endpoint.accept().await.unwrap().await.unwrap();
            assert_eq!(connection.remote_address(), relay);
            for index in 0..3 {
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let mut query = read_length_prefixed(
                    &mut recv,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
                assert_eq!(query[..2], [0, 0]);
                query[2] |= 0x80;
                if index == 0 {
                    query.truncate(11);
                }
                write_length_prefixed(&mut send, &query)
                    .await
                    .unwrap();
                send.finish().unwrap();
            }
            connection.closed().await;
        });
        let active = Arc::new(AtomicUsize::new(0));
        let mut client = DoqClient::new_tracked(
            proxy.dial(server.local_addr().unwrap(), DnsProtocol::Quic),
            active.clone(),
        )
        .unwrap();
        Arc::get_mut(&mut client).unwrap().quic.config = client_config;
        for id in [0x1111, 0x1234, 0x5678] {
            let query = build_dns_query_wire_with_id(
                id,
                &DnsName::from_domain("proxy.test").unwrap(),
                QType::A,
            );
            let query = QueryContext::parse(Bytes::from(query), IngressProfile::Internal)
                .unwrap();
            let result = client.exchange(&query).await;
            if id == 0x1111 {
                assert!(result.unwrap_err().to_string().contains("shorter than"));
            } else {
                assert_eq!(result.unwrap()[..2], id.to_be_bytes());
            }
        }
        assert_eq!(proxy.associations.load(Ordering::SeqCst), 1);
        assert!(proxy.forwarded.load(Ordering::SeqCst) > 0);
        assert_eq!(client.connection.init_count(), 1);
        assert_eq!(active.load(Ordering::SeqCst), 2);
        client.close().await;
        assert_eq!(active.load(Ordering::SeqCst), 0);
        timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap();
        server.close(0_u32.into(), b"test finished");
    }
}
