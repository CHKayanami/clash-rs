pub(crate) use vmess_impl::VmessStream;
use super::{
    AnyOutboundDatagram, AnyStream, DialWithConnector,
    HandlerCommonOptions, OutboundHandler, OutboundType, PlainProxyAPIResponse,
    transport::{TransportDialer, TransportLayer},
    utils::RemoteConnector,
};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    impl_default_connector,
    session::{Session, SocksAddr},
};
use erased_serde::Serialize as ErasedSerialize;
use std::{
    collections::HashMap,
    io,
    sync::{Arc, OnceLock},
};
pub(crate) use vmess_impl::OutboundDatagramVmess;

mod vmess_impl;

use crate::proxy::transport::mux::{MuxManager, MuxOption, MuxOutbound};

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub alter_id: u16,
    pub security: String,
    pub udp: bool,
    pub transport: Option<TransportLayer>,
    // maybe shadow-tls?
    pub tls: Option<TransportLayer>,
    pub smux: Option<MuxOption>,
}

pub struct Handler {
    opts: HandlerOptions,

    connector: Option<Arc<RemoteConnector>>,
    mux: MuxManager,
    client: OnceLock<Result<vmess_impl::VmessClient, &'static str>>,
}

impl_default_connector!(Handler);

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VMess")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(opts: HandlerOptions, connector: Option<Arc<RemoteConnector>>) -> Self {
        let mux = MuxManager::new(opts.smux.as_ref());

        Self {
            opts,
            connector,
            mux,
            client: OnceLock::new(),
        }
    }

    fn client(&self) -> io::Result<&vmess_impl::VmessClient> {
        self.client
            .get_or_init(|| {
                vmess_impl::VmessClient::new(
                    &self.opts.uuid,
                    self.opts.alter_id,
                    &self.opts.security,
                )
            })
            .as_ref()
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, *msg))
    }

    async fn dial(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        destination: &SocksAddr,
        udp: bool,
    ) -> io::Result<AnyStream> {
        let client = self.client()?;
        let dialer = TransportDialer {
            server: &self.opts.server,
            port: self.opts.port,
            common: &self.opts.common_opts,
            session: sess,
            tls: self.opts.tls.as_ref(),
            resolver,
            connector: RemoteConnector::resolve_or_direct(
                self.connector.as_ref(), self,
            ),
        };
        let stream = dialer.dial(self.opts.transport.as_ref()).await?;
        client.proxy_stream(stream, destination, udp).await
    }
}

impl MuxOutbound for Handler {
    async fn dial_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        destination: &SocksAddr,
    ) -> io::Result<AnyStream> {
        self.dial(sess, resolver, destination, false).await
    }

    async fn dial_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyOutboundDatagram> {
        let stream = self.dial(sess, resolver, &sess.destination, true).await?;
        let datagram = OutboundDatagramVmess::new(stream, sess.destination.clone());
        Ok(AnyOutboundDatagram::new(datagram))
    }
}

impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    /// The protocol of the outbound handler
    fn proto(&self) -> OutboundType {
        OutboundType::Vmess
    }

    /// whether the outbound handler support UDP
    fn support_udp(&self) -> bool {
        self.opts.udp || self.mux.supports_udp()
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
        m.insert("uuid".to_owned(), Box::new(self.opts.uuid.clone()) as _);
        m.insert("alter-id".to_owned(), Box::new(self.opts.alter_id) as _);
        m.insert(
            "cipher".to_owned(),
            Box::new(self.opts.security.clone()) as _,
        );
        if self.opts.tls.is_some() {
            m.insert("tls".to_owned(), Box::new(true) as _);
        }
        m
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn handler_with(uuid: &str, alter_id: u16, security: &str) -> Handler {
        Handler::new(
            HandlerOptions {
                name: "vmess-test".into(),
                common_opts: Default::default(),
                server: "127.0.0.1".into(),
                port: 10086,
                uuid: uuid.into(),
                alter_id,
                security: security.into(),
                udp: true,
                transport: None,
                tls: None,
                smux: None,
            },
            None,
        )
    }

    #[test]
    fn handler_lazily_validates_and_reuses_client() {
        let invalid = handler_with("not-a-uuid", 0, "auto");
        let err = match invalid.client() {
            Ok(_) => panic!("invalid uuid should fail on first use"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let valid = handler_with(
            "b831381d-6324-4d53-ad4f-8cda48b30811",
            0,
            "auto",
        );
        let first = valid.client().unwrap() as *const vmess_impl::VmessClient;
        let second = valid.client().unwrap() as *const vmess_impl::VmessClient;
        assert_eq!(first, second);
    }
}
