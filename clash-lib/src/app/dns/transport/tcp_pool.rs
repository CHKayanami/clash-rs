//! Plain DNS-over-TCP (RFC 7766) with query pipelining multiplexing.

use anyhow::Context;
use crate::app::dns::query::QueryContext;
use crate::app::dns::response::is_truncated_response;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

use super::dial::DialContext;
use super::pipelined_pool::PipelinedPool;
use super::pipelined::{question_end, read_dns_frame};
use crate::proxy::AnyStream;

pub(crate) async fn retry_udp_over_tcp(
    dial: &DialContext,
    address: SocketAddr,
    query: &QueryContext,
) -> anyhow::Result<Vec<u8>> {
    let query_len = u16::try_from(query.wire().len()).context("DNS query is too long")?;
    let resolver = dial.connection_resolver()?;
    let mut stream = timeout(dial.dial_timeout, dial.connect_tcp(address, resolver))
        .await
        .context("TCP DNS fallback dial timed out")??;
    timeout(dial.query_timeout, async {
        let mut wire = Vec::with_capacity(2 + usize::from(query_len));
        wire.extend_from_slice(&query_len.to_be_bytes());
        wire.extend_from_slice(query.wire());
        stream.write_all(&wire).await?;
        stream.flush().await?;
        let response = read_dns_frame(&mut stream).await?;
        let end = question_end(&response)?;
        anyhow::ensure!(
            response[..2] == query.txid().get().to_be_bytes()
                && response[12..end] == query.shared_question_wire()[..],
            "TCP DNS fallback response does not match the query"
        );
        anyhow::ensure!(
            !is_truncated_response(&response),
            "TCP DNS fallback response is truncated"
        );
        Ok(response)
    })
    .await
    .context("TCP DNS fallback query timed out")?
}

/// Pipelined plain-TCP DNS client for one upstream multiplexing concurrent queries over a single TCP connection.
pub(in crate::app::dns) struct TcpPool {
    dial: DialContext,
    pool: PipelinedPool<AnyStream>,
}

impl TcpPool {
    pub(in crate::app::dns) fn new_tracked(
        dial: DialContext,
        active_tasks: Arc<AtomicUsize>,
    ) -> Arc<Self> {
        Arc::new(Self {
            dial,
            pool: PipelinedPool::new(active_tasks),
        })
    }

    pub(in crate::app::dns) async fn exchange(
        self: &Arc<Self>,
        query: &QueryContext,
    ) -> anyhow::Result<Vec<u8>> {
        self.pool
            .exchange("TCP DNS", &self.dial, query, || self.dial.dial_tcp())
            .await
    }

    pub(in crate::app::dns) async fn close(&self) {
        self.pool.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::{
        endpoint::{DnsEndpoint, DnsProtocol, DnsStrategy},
        query::{DnsName, IngressProfile, QType, build_dns_query_wire},
    };
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn retries_after_eof_and_reuses_replacement_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = DnsEndpoint::parse(
            &listener.local_addr().unwrap().to_string(),
            DnsProtocol::Tcp,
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
        let active = Arc::new(AtomicUsize::new(0));
        let pool = TcpPool::new_tracked(dial, active.clone());
        let name = DnsName::from_domain("reuse.test").unwrap();
        let query = QueryContext::parse(
            build_dns_query_wire(&name, QType::A).into(),
            IngressProfile::Tcp,
        )
        .unwrap();
        let server = async {
            let (mut first, _) = listener.accept().await.unwrap();
            read_dns_frame(&mut first).await.unwrap();
            drop(first);

            let (mut stream, _) = listener.accept().await.unwrap();
            for _ in 0..2 {
                let mut response = read_dns_frame(&mut stream).await.unwrap();
                response[2] |= 0x80;
                stream.write_u16(response.len() as u16).await.unwrap();
                stream.write_all(&response).await.unwrap();
            }
        };
        let client = async {
            for _ in 0..2 {
                let response = pool.exchange(&query).await.unwrap();
                assert_eq!(response[..2], query.wire()[..2]);
            }
            pool.close().await;
            assert_eq!(active.load(Ordering::SeqCst), 0);
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
    }
}
