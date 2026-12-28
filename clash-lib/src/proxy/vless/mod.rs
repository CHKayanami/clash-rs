pub(crate) use stream::VlessStream;
pub(crate) use vision::VisionStream;
use self::encryption::{EncryptionClient, EncryptionOptions};
use self::stream::{VLESS_COMMAND_MUX, VLESS_COMMAND_TCP};
use super::{
    AnyOutboundDatagram, AnyStream, DialWithConnector,
    HandlerCommonOptions, OutboundHandler, OutboundType, PlainProxyAPIResponse,
    transport::{TransportDialer, TransportLayer, VisionOptions},
    utils::RemoteConnector,
};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    session::{Session, SocksAddr},
};
use erased_serde::Serialize as ErasedSerialize;
use uuid::Uuid;
use std::{collections::HashMap, io, sync::Arc};

pub mod encryption;
mod stream;
mod vision;

#[cfg(test)]
mod memory_tests;
pub mod xudp;

#[cfg(test)]
mod interop_tests;

use crate::proxy::transport::mux::{MuxManager, MuxOption, MuxOutbound};

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub uuid: Uuid,
    pub(crate) encryption: Option<Arc<EncryptionOptions>>,
    pub udp: bool,
    pub transport: Option<TransportLayer>,
    pub tls: Option<TransportLayer>,
    pub flow: Option<String>,
    pub smux: Option<MuxOption>,
}

pub struct Handler {
    dial: Arc<DialConfig>,
    connector: Option<Arc<RemoteConnector>>,
    mux: MuxManager,
    xudp_pool: Arc<xudp::XudpPool>,
}

struct DialConfig {
    opts: HandlerOptions,
    vision: bool,
    encryption: Option<Arc<EncryptionClient>>,
}

#[cfg(test)]
mod config_tests {
    use super::{Handler, Uuid};
    use crate::config::internal::proxy::OutboundVless;

    #[test]
    fn vision_udp443_normalizes_and_validates_transport() {
        crate::tests::initialize();
        let mut config = OutboundVless {
            uuid: Uuid::nil(),
            tls: Some(true),
            flow: Some("xtls-rprx-vision-udp443".into()),
            ..Default::default()
        };
        config.common_opts.server = "localhost".into();
        for network in [None, Some("tcp"), Some("raw")] {
            config.network = network.map(str::to_owned);
            let handler = Handler::try_from(&config).unwrap();
            assert_eq!(handler.dial.opts.flow.as_deref(), Some("xtls-rprx-vision"));
            assert!(handler.dial.opts.udp);
        }
        for flow in ["xtls-rprx-vision", "xtls-rprx-vision-udp443"] {
            config.flow = Some(flow.into());
            for network in ["ws", "grpc", "h2", "http", "xhttp"] {
                config.network = Some(network.into());
                let error = Handler::try_from(&config).unwrap_err();
                assert!(error.to_string().contains("requires VLESS Encryption"));
            }
        }
    }
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vless")
            .field("name", &self.dial.opts.name)
            .finish()
    }
}

impl DialWithConnector for Handler {
    fn dialer_connector(&self) -> Option<&RemoteConnector> {
        self.connector.as_deref()
    }

    fn support_dialer(&self) -> Option<&str> {
        self.dial.opts.common_opts.connector.as_deref()
    }
}

impl Handler {
    pub fn new(
        opts: HandlerOptions,
        connector: Option<Arc<RemoteConnector>>,
    ) -> Self {
        let mux = MuxManager::new(opts.smux.as_ref());
        let xudp_pool = xudp::XudpPool::new(4, 256);

        let encryption = opts.encryption.clone().map(EncryptionClient::new);
        let vision = opts.flow.as_deref() == Some("xtls-rprx-vision");

        Self {
            dial: Arc::new(DialConfig { opts, vision, encryption }),
            connector,
            mux,
            xudp_pool,
        }
    }

    fn connector(&self) -> &RemoteConnector {
        RemoteConnector::resolve_or_direct(self.connector.as_ref(), self)
    }
}

impl DialConfig {
    async fn dial_proxy_stream(
        &self,
        connector: &RemoteConnector,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        destination: &SocksAddr,
        command: u8,
    ) -> io::Result<AnyStream> {
        let dialer = TransportDialer {
            server: &self.opts.server,
            port: self.opts.port,
            common: &self.opts.common_opts,
            session: sess,
            tls: self.opts.tls.as_ref(),
            resolver,
            connector,
        };
        let (s, mut vision_opts) = match &self.opts.transport {
            Some(TransportLayer::XHttp(client)) => (client.dial(&dialer).await?, None),
            None if command == VLESS_COMMAND_TCP
                && self.encryption.is_none() && self.vision =>
            {
                dialer.dial_spliced().await?
            }
            transport => (dialer.dial(transport.as_ref()).await?, None),
        };
        let s = if let Some(client) = &self.encryption {
            let mut encrypted = client.handshake(s).await?;
            if self.vision {
                let flags = VisionOptions::default();
                encrypted.set_vision(flags.clone());
                vision_opts = Some(flags);
            }
            AnyStream::new(encrypted)
        } else {
            s
        };

        let uuid = self.opts.uuid;
        let vless_stream = VlessStream::new(s, uuid, destination, command, self.vision);

        if self.vision {
            Ok(AnyStream::new(VisionStream::new(vless_stream, uuid, vision_opts)))
        } else {
            Ok(AnyStream::new(vless_stream))
        }
    }
}

impl MuxOutbound for Handler {
    async fn dial_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        destination: &SocksAddr,
    ) -> io::Result<AnyStream> {
        self.dial.dial_proxy_stream(
            self.connector(), sess, resolver, destination, VLESS_COMMAND_TCP,
        ).await
    }

    async fn dial_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyOutboundDatagram> {
        // A slow expansion may outlive this request. Capture the named
        // dialer's route and recursion guard only when a dial is admitted.
        let dial_carrier = || {
            let dial = self.dial.clone();
            let connector = self.connector().clone_connector();
            let sess = sess.clone();
            let resolver = resolver.clone();
            async move {
                dial.dial_proxy_stream(
                    &connector, &sess, resolver, &sess.destination, VLESS_COMMAND_MUX,
                ).await
            }
        };
        let child = self.xudp_pool.open_stream(&sess.destination, dial_carrier).await?;
        Ok(AnyOutboundDatagram::new(child))
    }
}

impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.dial.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.dial.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Vless
    }

    fn support_udp(&self) -> bool {
        self.dial.opts.udp || self.mux.supports_udp()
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
        self.xudp_pool.set_keep_idle(keep);
        if let Some(transport) = &self.dial.opts.transport {
            transport.set_keep_idle(keep);
        }
    }

    fn close_idle_connections(&self) {
        self.mux.close_idle_connections();
        self.xudp_pool.close_idle_connections();
        if let Some(transport) = &self.dial.opts.transport {
            transport.close_idle_connections();
        }
    }

    fn prune_stale_idle_connections(&self) {
        self.mux.prune_stale_idle_connections();
        self.xudp_pool.prune_stale_idle_connections();
        if let Some(transport) = &self.dial.opts.transport {
            transport.prune_stale_idle_connections();
        }
    }
}

impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.dial.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.dial.opts.port) as _);
        m.insert("uuid".to_owned(), Box::new(self.dial.opts.uuid) as _);
        if self.dial.opts.tls.is_some() {
            m.insert("tls".to_owned(), Box::new(true) as _);
        }
        m
    }
}
