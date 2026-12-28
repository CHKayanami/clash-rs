use std::{io, sync::Arc};
use tracing::debug;
use crate::{
    app::{dns::ThreadSafeDNSResolver, net::OutboundInterface},
    proxy::{
        AnyStream, HandlerCommonOptions,
        utils::{DialContext, RemoteConnector, dial_trace::PooledRoute},
    },
    session::Session,
};
use super::{
    TlsClient, RealityClient, Transport, TransportLayer, VisionOptions,
    xhttp::{ConnectionFactory, DialFuture},
};

#[derive(Clone)]
pub(crate) enum TransportSecurity { Tls(TlsClient), Reality(RealityClient) }
impl TransportSecurity {
    pub(crate) fn from_layer(layer: Option<&TransportLayer>) -> io::Result<Option<Self>> {
        match layer {
            Some(TransportLayer::Tls(client)) => Ok(Some(Self::Tls(client.clone()))),
            Some(TransportLayer::Reality(client)) => Ok(Some(Self::Reality(client.clone()))),
            None => Ok(None),
            Some(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid XHTTP security layer")),
        }
    }
    async fn wrap(&self, stream: AnyStream) -> io::Result<AnyStream> {
        match self {
            Self::Tls(client) => Transport::proxy_stream(client, stream).await,
            Self::Reality(client) => Transport::proxy_stream(client, stream).await,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PoolKey {
    connector: usize,
    chained: bool,
    context: DialContext,
    resolver: usize,
    iface: Option<Arc<OutboundInterface>>,
    mark: Option<u32>,
    server: Arc<str>,
    port: u16,
    tfo: bool,
}

impl PoolKey {
    #[cfg(test)]
    pub(super) fn chained_for_test() -> Self {
        Self { connector: 1, chained: true, ..Self::default() }
    }

    pub(super) fn chained(&self) -> bool { self.chained }

    pub(super) fn can_keep_idle(&self) -> bool { self.context.can_keep_idle() }
}

#[cfg(test)]
impl From<&str> for PoolKey {
    fn from(server: &str) -> Self {
        Self { server: server.into(), ..Self::default() }
    }
}

pub(crate) struct TransportDialer<'a> {
    pub(crate) server: &'a str,
    pub(crate) port: u16,
    pub(crate) common: &'a HandlerCommonOptions,
    pub(crate) session: &'a Session,
    pub(crate) tls: Option<&'a TransportLayer>,
    pub(crate) resolver: ThreadSafeDNSResolver,
    pub(crate) connector: &'a RemoteConnector,
}

impl TransportDialer<'_> {
    async fn dial_tcp(self) -> io::Result<AnyStream> {
        self.connector.connect_stream(
            self.resolver,
            self.server,
            self.port,
            self.common.tfo,
            self.session.iface.as_ref(),
            #[cfg(target_os = "linux")]
            self.session.so_mark,
        ).await
    }

    async fn wrap(
        mut stream: AnyStream,
        tls: Option<&TransportLayer>,
        transport: Option<&TransportLayer>,
    ) -> io::Result<AnyStream> {
        if let Some(security) = tls {
            stream = security.wrap(stream).await?;
        }
        if let Some(layer) = transport {
            stream = layer.wrap(stream).await?;
        }
        Ok(stream)
    }

    pub(crate) async fn dial(
        self,
        transport: Option<&TransportLayer>,
    ) -> io::Result<AnyStream> {
        let tls = self.tls;
        Self::wrap(self.dial_tcp().await?, tls, transport).await
    }

    pub(crate) async fn dial_spliced(
        self,
    ) -> io::Result<(AnyStream, Option<VisionOptions>)> {
        let tls = self.tls;
        let stream = self.dial_tcp().await?;
        match tls {
            Some(security) => security.wrap_spliced(stream).await,
            None => Ok((stream, None)),
        }
    }

    pub(crate) async fn dial_pooled(
        self,
        transport: Option<&TransportLayer>,
    ) -> io::Result<(AnyStream, PooledRoute)> {
        let tls = self.tls;
        // Record only the connector's route, before TLS and transport setup.
        let (stream, route) = PooledRoute::dial(self.dial_tcp()).await?;
        Ok((Self::wrap(stream, tls, transport).await?, route))
    }

    pub(crate) fn factory(&self) -> io::Result<ConnectionFactory> {
        self.endpoint_factory(self.server, self.port, TransportSecurity::from_layer(self.tls)?)
    }

    pub(crate) fn endpoint_factory(
        &self, server: &str, port: u16, security: Option<TransportSecurity>,
    ) -> io::Result<ConnectionFactory> {
        let connector = self.connector.clone_connector();
        // A pooled factory is reachable from the resolver's outbound registry.
        // Only an in-flight dial may keep that resolver alive.
        let resolver = Arc::downgrade(&self.resolver);
        let server: Arc<str> = server.into();
        let key = PoolKey {
            connector: connector.pool_key(),
            chained: connector.is_chained(),
            context: connector.pool_context(),
            resolver: resolver.as_ptr() as *const () as usize,
            iface: self.session.iface.clone(),
            mark: self.session.so_mark,
            server: server.clone(), port, tfo: self.common.tfo,
        };
        let iface = self.session.iface.clone();
        let tfo = self.common.tfo;
        #[cfg(target_os = "linux")]
        let mark = self.session.so_mark;
        let dial = Arc::new(move || {
            let connector = connector.clone();
            let resolver = resolver.upgrade();
            let server = server.clone();
            let iface = iface.clone();
            let security = security.clone();
            Box::pin(async move {
                let resolver = resolver.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotConnected, "XHTTP resolver dropped")
                })?;
                let stream = connector.connect_stream(resolver, &server, port, tfo, iface.as_ref(),
                    #[cfg(target_os = "linux")]
                    mark,
                ).await?;
                debug!(%server, port, "XHTTP TCP connection established");
                let stream = match security { Some(security) => security.wrap(stream).await?, None => stream };
                debug!(%server, port, "XHTTP transport security established");
                Ok(stream)
            }) as DialFuture
        });
        Ok(ConnectionFactory { key, dial })
    }
}

#[cfg(test)]
mod tests {
    use super::TransportDialer;
    use std::{io::ErrorKind, sync::Arc};
    use crate::{
        app::dns::MockClashResolver,
        proxy::{HandlerCommonOptions, utils::RemoteConnector},
        session::Session,
    };

    #[tokio::test]
    async fn xhttp_factory_does_not_retain_resolver() {
        let resolver = Arc::new(MockClashResolver::new());
        let weak = Arc::downgrade(&resolver);
        let factory = TransportDialer {
            server: "proxy.example", port: 443,
            common: &HandlerCommonOptions::default(),
            session: &Session::default(), tls: None,
            resolver, connector: &RemoteConnector::Direct,
        }.factory().unwrap();
        assert!(weak.upgrade().is_none());
        let error = (factory.dial)().await.err().unwrap();
        assert_eq!(error.kind(), ErrorKind::NotConnected);
    }

    #[test]
    fn xhttp_endpoint_pool_keys_isolate_servers_and_ports() {
        let common = HandlerCommonOptions::default();
        let session = Session::default();
        let connector = RemoteConnector::Direct;
        let dialer = TransportDialer {
            server: "upload.example", port: 443, common: &common,
            session: &session, tls: None,
            resolver: Arc::new(MockClashResolver::new()), connector: &connector,
        };
        let upload = dialer.factory().unwrap();
        let same = dialer.endpoint_factory("upload.example", 443, None).unwrap();
        let other_server = dialer.endpoint_factory("download.example", 443, None).unwrap();
        let other_port = dialer.endpoint_factory("upload.example", 8443, None).unwrap();
        assert_eq!(upload.key, same.key);
        assert_ne!(upload.key, other_server.key);
        assert_ne!(upload.key, other_port.key);
    }
}
