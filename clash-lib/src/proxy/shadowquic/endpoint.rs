use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use quinn_jls::{
    ClientConfig, Connection, ConnectionError, Endpoint, EndpointConfig,
    MtuDiscoveryConfig, TransportConfig,
    congestion::{BbrConfig, CubicConfig, NewRenoConfig},
    crypto::rustls::QuicClientConfig,
    rustls::{
        ClientConfig as TlsClientConfig, RootCertStore,
        crypto::aws_lc_rs as crypto_provider, jls::JlsClientConfig, version::TLS13,
    },
};

use tokio::time::timeout;

use crate::{
    app::ecmp::{pool::EcmpPortLease, quic::QuicSocket},
    common::errors::new_io_error, proxy::utils::new_udp_socket, session::Session,
};

use super::{brutal::BrutalConfig, config::{CongestionControl, HandlerOptions}};

pub(crate) struct ClientEndpoint {
    endpoint: Endpoint,
    pub(super) _lease: Option<EcmpPortLease>,
}

impl ClientEndpoint {
    #[cfg(test)]
    pub async fn new(
        opts: &HandlerOptions, addr: SocketAddr, sess: &Session,
    ) -> io::Result<Self> {
        let config = client_config(opts)?;
        Self::new_with_config(config, addr, sess).await
    }

    pub async fn new_with_config(
        config: ClientConfig, addr: SocketAddr, sess: &Session,
    ) -> io::Result<Self> {
        let bind_addr = if addr.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let socket = new_udp_socket(
            Some(bind_addr),
            sess.iface.as_deref(),
            #[cfg(target_os = "linux")]
            sess.so_mark,
            Some(addr),
        ).await?;
        Self::from_socket(config, socket.into_std()?.into())
    }

    pub(super) fn from_socket(config: ClientConfig, socket: QuicSocket) -> io::Result<Self> {
        let endpoint = Endpoint::new(
            EndpointConfig::default(), None, socket.socket, socket.runtime,
        )?;
        endpoint.set_default_client_config(config);
        Ok(Self { endpoint, _lease: None })
    }

    pub(super) async fn handshake(
        &self, addr: SocketAddr, name: &str,
    ) -> io::Result<Connection> {
        let conn = self.endpoint.connect(addr, name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
            .await.map_err(connection_error)?;
        check_jls(&conn)?;
        Ok(conn)
    }

    #[cfg(test)]
    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub(super) fn close(&self, reason: &'static [u8]) {
        self.endpoint.close(0u8.into(), reason);
    }

    pub async fn connect(
        &self, opts: &HandlerOptions, addr: SocketAddr,
    ) -> io::Result<Connection> {
        self.connect_with_timeout(opts, addr, Duration::from_secs(10)).await
    }

    pub(super) async fn connect_with_timeout(
        &self, opts: &HandlerOptions, addr: SocketAddr, deadline: Duration,
    ) -> io::Result<Connection> {
        timeout(deadline, self.connect_inner(opts, addr, deadline)).await
            .map_err(|_| io::Error::new(
                io::ErrorKind::TimedOut, "shadowquic JLS handshake timed out",
            ))?
    }

    async fn connect_inner(
        &self, opts: &HandlerOptions, addr: SocketAddr, deadline: Duration,
    ) -> io::Result<Connection> {
        let connecting = self.endpoint.connect(addr, &opts.server_name)
            .map_err(new_io_error)?;
        let conn = if opts.zero_rtt {
            match connecting.into_0rtt() {
                Ok(conn) => {
                    if conn.is_jls() == Some(false) {
                        check_jls(&conn)?;
                    }
                    let check = conn.clone();
                    tokio::spawn(async move {
                        match timeout(deadline, check.authenticated()).await {
                            Ok(Ok(())) => {
                                tracing::debug!("shadowquic 0-RTT handshake completed");
                                if let Err(err) = check_jls(&check) {
                                    tracing::warn!("shadowquic handshake failed: {err}");
                                }
                            }
                            Ok(Err(err)) => {
                                tracing::warn!("shadowquic 0-RTT handshake failed: {err}");
                            }
                            Err(_) => {
                                check.close(0u8.into(), b"JLS handshake timed out");
                            }
                        }
                    });
                    return Ok(conn);
                }
                Err(connecting) => connecting.await.map_err(new_io_error)?,
            }
        } else {
            connecting.await.map_err(new_io_error)?
        };
        check_jls(&conn)?;
        Ok(conn)
    }
}

fn connection_error(err: ConnectionError) -> io::Error {
    match &err {
        ConnectionError::JlsAuthFailed(_) =>
            io::Error::new(io::ErrorKind::PermissionDenied, err),
        ConnectionError::TransportError(e) if (0x100..=0x1ff).contains(&u64::from(e.code)) =>
            io::Error::new(io::ErrorKind::PermissionDenied, err),
        ConnectionError::TransportError(_) => io::Error::other(err),
        ConnectionError::VersionMismatch =>
            io::Error::new(io::ErrorKind::InvalidData, err),
        _ => err.into(),
    }
}

fn check_jls(conn: &Connection) -> io::Result<()> {
    if conn.is_jls() != Some(true) {
        conn.close(0u8.into(), b"JLS authentication failed");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied, "shadowquic JLS authentication failed",
        ));
    }
    Ok(())
}

pub(super) fn client_config(opts: &HandlerOptions) -> io::Result<ClientConfig> {
    opts.validate()?;
    let mut crypto = TlsClientConfig::builder_with_provider(
        Arc::new(crypto_provider::default_provider()),
    )
        .with_protocol_versions(&[&TLS13])
        .map_err(new_io_error)?
        .with_root_certificates(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.into(),
        })
        .with_no_client_auth();
    crypto.alpn_protocols = opts.alpn.iter().map(|x| x.as_bytes().to_vec()).collect();
    crypto.enable_early_data = opts.zero_rtt;
    crypto.jls_config = JlsClientConfig::new(&opts.password, &opts.username);
    let mut transport = TransportConfig::default();
    let discovery = opts.mtu_discovery.then(|| {
        let mut config = MtuDiscoveryConfig::default();
        config.black_hole_cooldown(Duration::from_secs(120));
        config.interval(Duration::from_secs(90));
        config.blackhole_reset_mtu(false);
        config
    });
    transport
        .max_concurrent_bidi_streams(500u32.into())
        .max_concurrent_uni_streams(500u32.into())
        .stream_receive_window(5_000_000u32.into())
        .datagram_receive_buffer_size(Some(10_000_000))
        .mtu_discovery_config(discovery)
        .min_mtu(opts.min_mtu)
        .initial_mtu(opts.initial_mtu)
        .enable_segmentation_offload(opts.gso)
        .keep_alive_interval(opts.keep_alive());
    match &opts.congestion_control {
        CongestionControl::Bbr | CongestionControl::Bbr3 => {
            if matches!(opts.congestion_control, CongestionControl::Bbr3) {
                tracing::warn!("shadowquic BBR3 is unavailable; using BBR");
            }
            transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
        }
        CongestionControl::Cubic => {
            transport.congestion_controller_factory(Arc::new(CubicConfig::default()));
        }
        CongestionControl::NewReno => {
            transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
        }
        CongestionControl::Brutal(params) => {
            transport.congestion_controller_factory(Arc::new(BrutalConfig::new(params)));
        }
    }
    let mut config = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto).map_err(new_io_error)?,
    ));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

#[cfg(test)]
mod ecmp_tests {
    use super::*;

    #[test]
    fn jls_preserves_timeout_and_reset() {
        use quinn_jls::TransportErrorCode;
        use quinn_proto_jls::TransportError;
        let err = ConnectionError::TransportError(TransportError::new(
            TransportErrorCode::INTERNAL_ERROR, String::new(),
        ));
        assert_eq!(connection_error(err).kind(), io::ErrorKind::Other);
        assert_eq!(connection_error(ConnectionError::TimedOut).kind(), io::ErrorKind::TimedOut);
        assert_eq!(connection_error(ConnectionError::Reset).kind(), io::ErrorKind::ConnectionReset);
    }
}
