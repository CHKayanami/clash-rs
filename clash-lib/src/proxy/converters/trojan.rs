use super::security::http_alpn;
use std::sync::Arc;
use tracing::warn;

use crate::{
    Error,
    config::internal::proxy::OutboundTrojan,
    proxy::{
        HandlerCommonOptions,
        transport::{GrpcClient, TLSOptions, TransportLayer, WsClient},
        trojan::{Handler, HandlerOptions},
        utils::RemoteConnector,
    },
};

impl TryFrom<OutboundTrojan> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundTrojan) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

pub fn build_handler(
    s: &OutboundTrojan,
    connector: Option<Arc<RemoteConnector>>,
) -> Result<Handler, crate::Error> {
    s.smux.as_ref().map(|m| m.validate()).transpose()?;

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
            password: s.password.to_owned(),
            udp: s.udp.unwrap_or_default(),
            tls: Some(TransportLayer::try_from(TLSOptions {
                skip_cert_verify,
                sni: s.sni.clone().unwrap_or_else(|| s.common_opts.server.clone()),
                alpn: Some(http_alpn(
                    s.alpn.as_deref(), s.network.as_deref() == Some("ws"),
                )),
                fingerprint: s.fingerprint.as_deref(),
                client_fingerprint: s.client_fingerprint.as_deref(),
                tls_cert: s.tls_cert.as_deref(),
                tls_key: s.tls_key.as_deref(),
                ..Default::default()
            })?),
            transport: match s.network.as_deref() {
                None | Some("tcp") => None,
                Some("ws") => {
                    let opts = s.ws_opts.as_ref().ok_or_else(|| {
                        Error::InvalidConfig("ws_opts is required for ws".to_owned())
                    })?;
                    let client = WsClient::try_from((opts, &s.common_opts))
                        .map_err(|e| {
                            Error::InvalidConfig(format!("invalid ws options: {e}"))
                        })?;
                    Some(TransportLayer::Ws(client))
                }
                Some("grpc") => {
                    let opts = s.grpc_opts.as_ref().ok_or_else(|| {
                        Error::InvalidConfig("grpc_opts is required for grpc".to_owned())
                    })?;
                    let client = GrpcClient::try_from((
                        s.sni.clone(), opts, &s.common_opts,
                    ))
                        .map_err(|e| {
                            Error::InvalidConfig(format!("invalid grpc options: {e}"))
                        })?;
                    Some(TransportLayer::Grpc(client))
                }
                Some(network) => return Err(Error::InvalidConfig(format!(
                    "unsupported trojan network: {network}"
                ))),
            },
            smux: s.smux.clone(),
        },
        connector,
    ))
}

impl TryFrom<&OutboundTrojan> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundTrojan) -> Result<Self, Self::Error> {
        build_handler(s, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::internal::proxy::{CommonConfigOptions, GrpcOpt};

    #[test]
    fn test_trojan_network_tcp() {
        crate::tests::initialize();
        let config = OutboundTrojan {
            common_opts: CommonConfigOptions {
                name: "test-trojan-tcp".to_string(),
                server: "example.com".to_string(),
                port: 443,
                ..Default::default()
            },
            password: "test-password".to_string(),
            sni: Some("example.com".to_string()),
            network: Some("tcp".to_string()),
            ..Default::default()
        };

        let handler = Handler::try_from(&config);
        assert!(
            handler.is_ok(),
            "Trojan handler with network: tcp should parse successfully"
        );
    }

    #[test]
    fn invalid_transport_config_returns_error() {
        crate::tests::initialize();
        for (network, expected) in [
            ("ws", "ws_opts is required for ws"),
            ("grpc", "grpc_opts is required for grpc"),
            ("unknown", "unsupported trojan network: unknown"),
        ] {
            let config = OutboundTrojan {
                common_opts: CommonConfigOptions {
                    server: "example.com".into(),
                    port: 443,
                    ..Default::default()
                },
                network: Some(network.into()),
                ..Default::default()
            };
            assert!(matches!(
                Handler::try_from(&config),
                Err(Error::InvalidConfig(message)) if message == expected
            ));
        }
    }

    #[test]
    fn invalid_grpc_service_name_returns_error() {
        crate::tests::initialize();
        let config = OutboundTrojan {
            common_opts: CommonConfigOptions {
                name: "invalid-grpc".to_owned(),
                server: "example.com".to_owned(),
                port: 443,
                ..Default::default()
            },
            password: "test-password".to_owned(),
            network: Some("grpc".to_owned()),
            grpc_opts: Some(GrpcOpt {
                grpc_service_name: Some("invalid service".to_owned()),
            }),
            ..Default::default()
        };

        assert!(matches!(
            Handler::try_from(&config),
            Err(Error::InvalidConfig(message)) if message.contains("invalid grpc options")
        ));
    }
}
