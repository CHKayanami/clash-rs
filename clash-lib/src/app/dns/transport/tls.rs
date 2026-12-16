use std::sync::Arc;

use rustls::pki_types::ServerName;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::{TlsConnector, client::TlsStream};

use super::dial::DialContext;
use crate::{
    common::tls::{DefaultTlsVerifier, build_tls_client_config},
    proxy::AnyStream,
};

pub(super) fn dns_tls_connector(alpn: &[u8]) -> anyhow::Result<TlsConnector> {
    let verifier = Arc::new(DefaultTlsVerifier::new(None, false));
    let mut config = build_tls_client_config(verifier, None, None)?;
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

impl DialContext {
    pub(super) async fn dial_tls_until(
        &self,
        connector: &TlsConnector,
        deadline: Instant,
        label: &str,
    ) -> anyhow::Result<TlsStream<AnyStream>> {
        let name = ServerName::try_from(self.endpoint.sni.clone())
            .map_err(|e| anyhow::anyhow!("invalid SNI {}: {e}", self.endpoint.sni))?;
        let tcp = self.dial_tcp_until(deadline).await?;
        let stream = timeout_at(deadline, connector.connect(name, tcp))
            .await
            .map_err(|_| anyhow::anyhow!("{label} TLS handshake timed out"))??;
        Ok(stream)
    }
}
