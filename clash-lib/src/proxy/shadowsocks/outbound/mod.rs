use crate::proxy::transport::uot::{
    OutboundDatagramUotV2, UDP_OVER_TCP_V2_MAGIC_HOST, encode_uot_packet_request,
};

pub(crate) use datagram::{OutboundDatagramShadowsocks, ShadowsocksUdpIo};
pub(crate) use stream::ShadowSocksStream;
mod datagram;
mod stream;
mod udp_replay;

use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::errors::new_io_error,
    impl_default_connector,
    proxy::{
        AnyOutboundDatagram, AnyStream, DialWithConnector,
        HandlerCommonOptions, OutboundHandler, OutboundType,
        PlainProxyAPIResponse, shadowsocks::map_cipher,
        transport::{TransportDialer, TransportLayer},
        utils::{RemoteConnector, new_udp_socket},
    },
    session::{Session, SocksAddr},
};
use erased_serde::Serialize as ErasedSerialize;
use shadowsocks::{
    net::UdpSocket as ShadowsocksUdpSocket, relay::Address,
    ProxyClientStream, ProxySocket, ServerConfig, config::ServerType,
    context::Context, relay::udprelay::proxy_socket::UdpSocketType,
};
use std::{collections::HashMap, fmt::Debug, io, net::SocketAddr, sync::Arc};
use tokio::io::AsyncWriteExt;

use crate::proxy::transport::mux::{MuxManager, MuxOption, MuxOutbound};

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub cipher: String,
    pub plugin: Option<TransportLayer>,
    pub udp: bool,
    pub uot: bool,
    pub smux: Option<MuxOption>,
}

pub struct Handler {
    opts: HandlerOptions,
    ctx: Arc<shadowsocks::context::Context>,
    connector: Option<Arc<RemoteConnector>>,
    /// Built lazily and reused: `ServerConfig::new` re-derives the key from the
    /// password, and this used to run on every single connection.
    cfg: std::sync::OnceLock<ServerConfig>,
    mux: MuxManager,
}

impl_default_connector!(Handler);

impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shadowsocks")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(opts: HandlerOptions, connector: Option<Arc<RemoteConnector>>) -> Self {
        let mux = MuxManager::new(opts.smux.as_ref());

        Self {
            opts,
            ctx: Context::new_shared(ServerType::Local),
            connector,
            cfg: std::sync::OnceLock::new(),
            mux,
        }
    }

    fn server_config(&self) -> Result<&ServerConfig, io::Error> {
        if let Some(cfg) = self.cfg.get() {
            return Ok(cfg);
        }
        let cfg = ServerConfig::new(
            (self.opts.server.to_owned(), self.opts.port),
            self.opts.password.to_owned(),
            map_cipher(self.opts.cipher.as_str())?,
        )
        .map_err(|e| new_io_error(e.to_string()))?;
        Ok(self.cfg.get_or_init(|| cfg))
    }
}

impl MuxOutbound for Handler {
    async fn dial_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        destination: &SocksAddr,
    ) -> io::Result<AnyStream> {
        let dialer = TransportDialer {
            server: &self.opts.server,
            port: self.opts.port,
            common: &self.opts.common_opts,
            session: sess,
            tls: None,
            resolver,
            connector: RemoteConnector::resolve_or_direct(
                self.connector.as_ref(), self,
            ),
        };
        let stream = dialer.dial(self.opts.plugin.as_ref()).await?;
        let stream = ProxyClientStream::from_stream(
            self.ctx.clone(),
            stream,
            self.server_config()?,
            Address::from(destination),
        );
        Ok(AnyStream::new(ShadowSocksStream(stream)))
    }

    async fn dial_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyOutboundDatagram> {
        if self.opts.uot {
            let destination = SocksAddr::Domain(UDP_OVER_TCP_V2_MAGIC_HOST.into(), 0);
            let mut stream = self.dial_stream(sess, resolver, &destination).await?;
            let request = encode_uot_packet_request(&sess.destination)?;
            stream.write_all(&request).await?;
            stream.flush().await?;
            let datagram = OutboundDatagramUotV2::packet_mode(stream);
            return Ok(AnyOutboundDatagram::new(datagram));
        }

        let connector = RemoteConnector::resolve_or_direct(self.connector.as_ref(), self);

        let cfg = self.server_config()?;

        // Resolve up front and dial the concrete address. `connect_datagram`
        // only uses the destination as a socket-family hint, and a domain
        // carries none — so an AAAA-only server used to get an AF_INET socket
        // that could never send to the v6 address resolved below. Resolving
        // once also guarantees the socket and `remote_addr` agree when the
        // server has several A/AAAA records.
        let server_ip = resolver
            .resolve(&self.opts.server, false)
            .await
            .map_err(|x| {
                new_io_error(format!(
                    "failed to resolve {}: {}",
                    self.opts.server, x
                ))
            })?
            .ok_or_else(|| new_io_error(format!(
                "failed to resolve {}",
                self.opts.server
            )))?;
        let server_addr = SocketAddr::new(server_ip, self.opts.port);
        if connector.is_direct_transport() {
            let socket = new_udp_socket(
                None,
                sess.iface.as_deref(),
                #[cfg(target_os = "linux")]
                sess.so_mark,
                Some(server_addr),
            )
            .await?;

            let socket: ProxySocket<ShadowsocksUdpSocket> =
                ProxySocket::from_socket(
                    UdpSocketType::Client,
                    self.ctx.clone(),
                    cfg,
                    socket.into(),
                );
            let d = OutboundDatagramShadowsocks::new(socket, server_addr);
            return Ok(AnyOutboundDatagram::new(d));
        }

        let socket = connector
            .connect_datagram(
                resolver,
                None,
                server_addr.into(),
                sess.iface.as_ref(),
                #[cfg(target_os = "linux")]
                sess.so_mark,
            )
            .await?;

        let socket = ProxySocket::from_socket(
            UdpSocketType::Client,
            self.ctx.clone(),
            cfg,
            ShadowsocksUdpIo::new(socket),
        );
        let d = OutboundDatagramShadowsocks::new(socket, server_addr);
        Ok(AnyOutboundDatagram::new(d))
    }
}

impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        self.opts.name.as_str()
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Shadowsocks
    }

    fn support_udp(&self) -> bool {
        self.opts.udp || self.opts.uot || self.mux.supports_udp()
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyStream> {
        self.mux.connect_stream(self, sess, resolver).await
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyOutboundDatagram> {
        self.mux.connect_datagram(self, sess, resolver).await
    }

    fn set_keep_idle(&self, keep: bool) {
        self.mux.set_keep_idle(keep);
    }

    fn close_idle_connections(&self) {
        self.mux.close_idle_connections();
    }

    fn prune_stale_idle_connections(&self) {
        self.mux.prune_stale_idle_connections();
    }
}

impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.opts.port) as _);
        m.insert("cipher".to_owned(), Box::new(self.opts.cipher.clone()) as _);
        m.insert(
            "password".to_owned(),
            Box::new(self.opts.password.clone()) as _,
        );
        if self.opts.plugin.is_some() {
            m.insert("plugin".to_owned(), Box::new(true) as _);
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::{Handler, OutboundHandler};
    use crate::config::internal::proxy::OutboundShadowsocks;

    #[tokio::test]
    async fn test_ss_uot_config_and_handler() {
        let yaml = r#"
        name: test-ss-uot
        type: ss
        server: 127.0.0.1
        port: 8388
        cipher: aes-128-gcm
        password: secretpassword
        udp: false
        udp-over-tcp: true
        "#;

        let ss_config: OutboundShadowsocks =
            yaml_serde::from_str(yaml).expect("failed to parse ss uot yaml");
        assert!(ss_config.udp_over_tcp);

        let handler = Handler::try_from(ss_config).expect("failed to convert handler");
        assert!(handler.support_udp());
        assert!(handler.opts.uot);
    }
}
