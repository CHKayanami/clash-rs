#[cfg(test)]
use parking_lot::Mutex;
use crate::proxy::utils::quic_cache::ConnectionCache;
use erased_serde::Serialize as ErasedSerialize;
use std::{
    collections::HashMap,
    fmt::Debug,
    io,
    net::SocketAddr,
    time::Duration,
    str::FromStr,
    sync::Arc,
};
use quinn_jls::Connection;
use tokio::{sync::OnceCell, time::Instant};
use tokio_util::sync::CancellationToken;

pub mod config;
mod brutal;
mod compat;
mod endpoint;
mod ids;
mod protocol;
mod registry;
pub(crate) mod stream;
mod udp;
#[cfg(test)]
mod client_tests;

pub use config::HandlerOptions;
pub(crate) use compat::UdpSessionWrapper;
use endpoint::{ClientEndpoint, client_config};
use stream::ShadowQuicStream;
use udp::{ClientConnection, ConnectionState, ShadowQuicLease};

use crate::{
    app::ecmp::quic::{self, QuicDial, QuicSocket},
    proxy::utils::{HandshakeMetrics, RemoteConnector},
    app::dns::ThreadSafeDNSResolver,
    common::errors::new_io_error,
    proxy::{AnyOutboundDatagram, AnyStream, utils::DialEndpointGuard},
    session::{Session, SocksAddr},
};

use super::{
    DialWithConnector, OutboundHandler, OutboundType,
    PlainProxyAPIResponse,
};
pub struct Handler {
    pub(crate) connector: Option<Arc<RemoteConnector>>,
    name: String,
    opts: HandlerOptions,
    client_config: OnceCell<quinn_jls::ClientConfig>,
    cache: ConnectionCache<ConnectionState>,
    #[cfg(test)]
    last_dial_local_addr: Mutex<Option<SocketAddr>>,
}

impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handler").field("opts", &self.opts).finish()
    }
}

impl Handler {
    pub fn new(name: String, opts: HandlerOptions) -> Self {
        Self {
            name,
            opts,
            connector: None,
            client_config: OnceCell::new(),
            cache: ConnectionCache::new(),
            #[cfg(test)]
            last_dial_local_addr: Mutex::new(None),
        }
    }

    async fn resolve_server(
        &self, resolver: ThreadSafeDNSResolver,
    ) -> io::Result<SocketAddr> {
        let addr = SocksAddr::from_str(&self.opts.addr).map_err(new_io_error)?;
        match addr {
            SocksAddr::Domain(host, port) => {
                let ip = resolver.resolve(&host, false).await
                    .map_err(new_io_error)?
                    .ok_or_else(|| io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "shadowquic server DNS returned no address",
                    ))?;
                Ok(SocketAddr::new(ip, port))
            }
            SocksAddr::Ip(addr) => Ok(addr),
        }
    }

    async fn prepare_conn(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<(ClientConnection, ShadowQuicLease)> {
        let lease = self.cache.get_or_connect(Duration::from_secs(10), |deadline| {
            self.dial(sess, resolver, deadline)
        }).await?;
        Ok((ClientConnection::from_state(lease.conn().clone()), lease))
    }

    async fn dial(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        deadline: Instant,
    ) -> io::Result<Arc<ConnectionState>> {
        // Resolve again after disconnects, retaining TLS/JLS tickets in
        // `client_config` across endpoint rebuilds.
        if let Some(target) = self.active_ecmp_target() {
            let ((mut ep, conn), mut lease) = Box::pin(quic::dial(
                self, target, sess, &resolver, deadline,
            )).await?;
            if let Some(lease) = &mut lease {
                lease.commit_quic(true);
            }
            ep._lease = lease;
            return Ok(ClientConnection::new_managed(
                conn, Some(Arc::new(ep)), self.cache.entry(),
            ).into_state());
        }
        let addr = self.resolve_server(resolver).await?;
        let config = self
            .client_config
            .get_or_try_init(|| async { client_config(&self.opts) })
            .await?
            .clone();

        let ep_guard = DialEndpointGuard::new(
            Arc::new(ClientEndpoint::new_with_config(config, addr, sess).await?),
            |ep| ep.close(b"dial aborted"),
        );
        #[cfg(test)]
        {
            *self.last_dial_local_addr.lock() = ep_guard.endpoint().local_addr().ok();
        }
        let quic_conn = ep_guard.endpoint().connect(&self.opts, addr).await?;
        let endpoint = ep_guard.disarm();
        Ok(ClientConnection::new_managed(
            quic_conn, Some(endpoint), self.cache.entry(),
        ).into_state())
    }

    #[cfg(test)]
    fn last_dial_local_addr_for_test(&self) -> Option<SocketAddr> {
        *self.last_dial_local_addr.lock()
    }

    #[cfg(test)]
    fn cached_endpoint_for_test(&self) -> Option<Arc<ClientEndpoint>> {
        self.cache.cached().and_then(|c| c.endpoint_for_test())
    }

    #[cfg(test)]
    fn cached_conn_for_test(&self) -> Option<ClientConnection> {
        self.cache.cached().map(ClientConnection::from_state)
    }

    #[cfg(test)]
    fn has_client_config_for_test(&self) -> bool {
        self.client_config.get().is_some()
    }
}

impl QuicDial for Handler {
    type Transport = (ClientEndpoint, Connection);

    async fn handshake(
        &self, socket: QuicSocket, dst: SocketAddr,
    ) -> io::Result<(Self::Transport, HandshakeMetrics)> {
        let config = self.client_config
            .get_or_try_init(|| async { client_config(&self.opts) }).await?;
        let guard = DialEndpointGuard::new(
            ClientEndpoint::from_socket(config.clone(), socket)?,
            |ep| ep.close(b"dial aborted"),
        );
        let conn = guard.endpoint().handshake(dst, &self.opts.server_name).await?;
        let metrics = quic::metrics(conn.rtt(), conn.stats().path.lost_packets);
        Ok(((guard.disarm(), conn), metrics))
    }

    fn close_probe((ep, conn): Self::Transport) {
        conn.close(0u8.into(), b"");
        ep.close(b"");
    }
}

impl DialWithConnector for Handler {
    fn dialer_connector(&self) -> Option<&RemoteConnector> {
        self.connector.as_deref()
    }
}

impl OutboundHandler for Handler {
    /// The name of the outbound handler
    fn name(&self) -> &str {
        &self.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.addr)
    }

    /// The protocol of the outbound handler
    /// only contains Type information, do not rely on the underlying value
    fn proto(&self) -> OutboundType {
        OutboundType::ShadowQuic
    }

    /// whether the outbound handler support UDP
    fn support_udp(&self) -> bool {
        true
    }

    /// connect to remote target via TCP
    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyStream> {
        let (conn, lease) = self.prepare_conn(sess, resolver).await?;
        let (mut send, recv) = conn.connection().open_bi().await
            .map_err(new_io_error)?;
        protocol::write_request(&mut send, protocol::CONNECT, &sess.destination).await?;
        let stream = ShadowQuicStream::new(send, recv, lease);
        sess.push_chain(self.name());
        Ok(AnyStream::new(stream))
    }

    /// connect to remote target via UDP
    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyOutboundDatagram> {
        let (conn, lease) = self.prepare_conn(sess, resolver).await?;
        // clash-rs didn't expose udp associate address, so set to unspecified
        // address
        let addr = if sess.source.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let close_upload = CancellationToken::new();
        let socket = conn.associate_with_lease(
            addr.parse::<SocketAddr>().unwrap().into(),
            self.opts.over_stream,
            Some(lease),
            close_upload.clone(),
        ).await?;
        let chain = UdpSessionWrapper::new(
            socket.0, socket.1, sess.source.into(), close_upload,
        );
        sess.push_chain(self.name());
        Ok(AnyOutboundDatagram::new(chain))
    }

    fn set_keep_idle(&self, keep: bool) {
        self.cache.set_keep_idle(keep);
    }

    fn close_idle_connections(&self) {
        self.cache.close_idle();
    }
}

impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.addr.clone()) as _);
        m.insert(
            "server-name".to_owned(),
            Box::new(self.opts.server_name.clone()) as _,
        );
        m.insert(
            "username".to_owned(),
            Box::new(self.opts.username.clone()) as _,
        );
        m.insert(
            "password".to_owned(),
            Box::new(self.opts.password.clone()) as _,
        );
        if !self.opts.alpn.is_empty() {
            m.insert("alpn".to_owned(), Box::new(self.opts.alpn.clone()) as _);
        }
        m
    }
}
