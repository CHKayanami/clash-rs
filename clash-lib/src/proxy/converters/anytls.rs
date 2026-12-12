use std::{sync::Arc, time::Duration};
use tracing::warn;

use crate::{
    Error,
    config::internal::proxy::OutboundAnytls,
    proxy::{
        HandlerCommonOptions,
        anytls::{Handler, HandlerOptions, pool::SessionPoolConfig},
        transport::{TlsClient, TransportLayer},
        utils::RemoteConnector,
    },
};

const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];

impl TryFrom<OutboundAnytls> for Handler {
    type Error = Error;

    fn try_from(value: OutboundAnytls) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

pub fn build_handler(
    s: &OutboundAnytls,
    connector: Option<Arc<RemoteConnector>>,
) -> Result<Handler, Error> {
    let defaults = SessionPoolConfig::default();
    let max_connections = s.max_connections.unwrap_or(defaults.max_connections);
    let min_connections = s.min_idle_session.unwrap_or(defaults.min_connections as u64);
    if s.idle_session_check_interval == Some(0) {
        return Err(Error::InvalidConfig(
            "AnyTLS idle-session-check-interval must be positive".into(),
        ));
    }
    if s.max_connections == Some(0) || s.max_streams == Some(0) {
        return Err(Error::InvalidConfig(
            "AnyTLS max-connections and max-streams must be positive".into(),
        ));
    }
    if min_connections > max_connections as u64 {
        return Err(Error::InvalidConfig(
            "AnyTLS min-idle-session exceeds max-connections".into(),
        ));
    }
    let skip_cert_verify = s.skip_cert_verify.unwrap_or_default();
    if skip_cert_verify {
        warn!("skip_cert_verify is set to true for {}", s.common_opts.name);
    }

    Ok(Handler::new(
        HandlerOptions {
            name: s.common_opts.name.to_owned(),
            common_opts: HandlerCommonOptions {
                connector: s.common_opts.connect_via.clone(),
                tfo: s.common_opts.tfo,
                ..Default::default()
            },
            server: s.common_opts.server.to_owned(),
            port: s.common_opts.port,
            password: s.password.clone(),
            udp: s.udp.unwrap_or_default(),
            pool_config: SessionPoolConfig {
                min_connections: min_connections as usize,
                max_connections,
                max_streams_per_connection: s.max_streams
                    .unwrap_or(defaults.max_streams_per_connection),
                idle_timeout: s.idle_session_timeout.map(Duration::from_secs)
                    .unwrap_or(defaults.idle_timeout),
                idle_session_check_interval: s.idle_session_check_interval
                    .map(Duration::from_secs)
                    .unwrap_or(defaults.idle_session_check_interval),
            },
            tls: {
                let client = TlsClient::new_advanced(
                    skip_cert_verify,
                    s.sni
                        .clone()
                        .unwrap_or_else(|| s.common_opts.server.clone()),
                    s.alpn
                        .clone()
                        .or(Some(DEFAULT_ALPN.map(str::to_owned).to_vec())),
                    None,
                    s.fingerprint.as_deref(),
                    s.client_fingerprint.as_deref(),
                    s.tls_cert.as_deref(),
                    s.tls_key.as_deref(),
                )?;
                Some(TransportLayer::Tls(client))
            },
            transport: None,
        },
        connector,
    ))
}

impl TryFrom<&OutboundAnytls> for Handler {
    type Error = Error;

    fn try_from(s: &OutboundAnytls) -> Result<Self, Self::Error> {
        build_handler(s, None)
    }
}
