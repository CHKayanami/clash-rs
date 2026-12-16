//! DNS over TLS (RFC 7858) with RFC 7766 query pipelining multiplexing.

use crate::app::dns::query::QueryContext;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use tokio::time::Instant;
use tokio_rustls::{TlsConnector, client::TlsStream};

use super::dial::DialContext;
use super::tls::dns_tls_connector;
use super::pipelined_pool::PipelinedPool;
use crate::proxy::AnyStream;

type DotStream = TlsStream<AnyStream>;

/// Pipelined DoT client for one upstream multiplexing concurrent queries over a single TLS session.
pub(in crate::app::dns) struct DotPool {
    dial: DialContext,
    connector: TlsConnector,
    pool: PipelinedPool<DotStream>,
}

impl DotPool {
    pub(in crate::app::dns) fn new_tracked(
        dial: DialContext,
        active_tasks: Arc<AtomicUsize>,
    ) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            dial,
            connector: dns_tls_connector(b"dot")?,
            pool: PipelinedPool::new(active_tasks),
        }))
    }

    pub(in crate::app::dns) async fn exchange(
        self: &Arc<Self>,
        query: &QueryContext,
    ) -> anyhow::Result<Vec<u8>> {
        self.pool
            .exchange("DoT", &self.dial, query, || self.connect())
            .await
    }

    async fn connect(&self) -> anyhow::Result<DotStream> {
        let deadline = Instant::now() + self.dial.dial_timeout;
        self.dial.dial_tls_until(&self.connector, deadline, "DoT").await
    }

    pub(in crate::app::dns) async fn close(&self) {
        self.pool.close().await;
    }
}
