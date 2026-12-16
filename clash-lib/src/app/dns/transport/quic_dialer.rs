use std::sync::{Arc, atomic::AtomicUsize};
use std::time::Duration;

use quinn::{ClientConfig, Connection};
use tokio::time::Instant;

use super::{
    dial::DialContext,
    quic::{SharedQuicEndpoint, dns_quic_config, quic_connect_endpoint},
    session::{CloseReason, ReusableSession},
};
use crate::app::dns::endpoint::DnsEndpoint;

pub(super) struct QuicDialer {
    pub(super) endpoint: DnsEndpoint,
    pub(super) query_timeout: Duration,
    pub(super) dial_timeout: Duration,
    pub(super) config: ClientConfig,
    sockets: SharedQuicEndpoint,
}

impl QuicDialer {
    pub(super) fn new(
        dial: DialContext,
        active_tasks: Arc<AtomicUsize>,
        alpn: &[u8],
    ) -> anyhow::Result<Self> {
        Ok(Self {
            endpoint: dial.endpoint.clone(),
            query_timeout: dial.query_timeout,
            dial_timeout: dial.dial_timeout,
            config: dns_quic_config(alpn)?,
            sockets: SharedQuicEndpoint::with_dial(dial, active_tasks),
        })
    }

    pub(super) async fn connect(
        &self,
        deadline: Instant,
        label: &str,
    ) -> anyhow::Result<Connection> {
        quic_connect_endpoint(
            &self.sockets, &self.config, &self.endpoint, deadline, label,
        )
        .await
    }

    pub(super) async fn close(&self) {
        self.sockets.close(CloseReason::Shutdown.grace()).await;
    }
}

impl ReusableSession for Connection {
    fn is_closed(&self) -> bool {
        self.close_reason().is_some()
    }

    async fn retire(&self, reason: CloseReason) {
        let message = match reason {
            CloseReason::Failed => b"failed",
            CloseReason::Stale | CloseReason::Shutdown => b"closed",
        };
        self.close(0_u32.into(), message);
    }
}
