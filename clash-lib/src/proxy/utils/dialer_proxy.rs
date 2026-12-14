//! Named dialers resolve the current handler instead of capturing a stale node.

use super::{
    OutboundNodeRegistry, ProviderRegistry, ProviderSnapshot, RemoteConnector,
    DialContext, dial_trace, dialer_route,
};
use crate::{
    app::{dns::ThreadSafeDNSResolver, net::OutboundInterface},
    proxy::{AnyOutboundDatagram, OutboundNode, AnyStream},
    session::{Network, Session, SocksAddr, Type},
};
use arc_swap::ArcSwap;
use futures::future::BoxFuture;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Weak},
};

#[derive(Debug, Clone)]
pub struct DialerProxyConnector {
    name: Arc<str>,
    registry: Weak<ArcSwap<HashMap<String, OutboundNode>>>,
    identity: Arc<()>,
    context: DialContext,
    local: Option<Weak<ArcSwap<ProviderSnapshot>>>,
}

impl DialerProxyConnector {
    pub fn new(name: String, registry: &OutboundNodeRegistry) -> Self {
        Self {
            name: name.into(),
            registry: Arc::downgrade(registry),
            identity: Arc::new(()),
            context: DialContext::default(),
            local: None,
        }
    }

    pub fn with_local(mut self, registry: &ProviderRegistry) -> Self {
        self.local = Some(Arc::downgrade(registry));
        self
    }

    pub(crate) fn local_dependency(
        &self, candidate: Option<(&ProviderRegistry, &ProviderSnapshot)>,
    ) -> Option<OutboundNode> {
        let local = self.local.as_ref()?.upgrade()?;
        if let Some((registry, snapshot)) = candidate
            && Arc::ptr_eq(&local, registry)
        {
            return snapshot.entries.get(self.name.as_ref()).cloned();
        }
        local.load().entries.get(self.name.as_ref()).cloned()
    }

    fn handler(&self) -> io::Result<OutboundNode> {
        if let Some(local) = self.local.as_ref().and_then(Weak::upgrade) {
            let snapshot = local.load();
            dial_trace::watch_provider(&local, &snapshot);
            if let Some(handler) = snapshot.entries.get(self.name.as_ref()).cloned() {
                return Ok(handler);
            }
        }
        let registry = self.registry.upgrade().ok_or_else(|| {
            io::Error::other("outbound registry released")
        })?;
        let handler = registry.load().get(self.name.as_ref()).cloned();
        handler.ok_or_else(|| io::Error::other(format!(
            "dialer-proxy {} not available", self.name
        )))
    }

    pub fn outbound_dependency(&self) -> Option<OutboundNode> {
        self.local_dependency(None).or_else(|| {
            self.registry.upgrade()?.load().get(self.name.as_ref()).cloned()
        })
    }

    pub fn clone_connector(&self) -> Arc<RemoteConnector> {
        let mut connector = self.clone();
        // Tokio task locals are not inherited by spawned transport workers.
        connector.context = self.context.capture();
        Arc::new(RemoteConnector::DialerProxy(connector))
    }
    pub fn pool_key(&self) -> usize { Arc::as_ptr(&self.identity) as usize }

    pub(super) fn pool_context(&self) -> DialContext {
        self.context.clone()
    }

    pub fn connect_stream<'a>(
        &'a self, resolver: ThreadSafeDNSResolver, address: &'a str, port: u16,
        _tfo: bool, iface: Option<&'a Arc<OutboundInterface>>,
        #[cfg(target_os = "linux")] packet_mark: Option<u32>,
    ) -> BoxFuture<'a, io::Result<AnyStream>> {
        Box::pin(self.context.with_route(async move {
            let handler = dialer_route::target(self.pool_key(), || self.handler())?;
            let sess = Session {
                network: Network::Tcp, typ: Type::Ignore,
                destination: SocksAddr::try_from((address, port))?,
                iface: iface.cloned(),
                #[cfg(target_os = "linux")]
                so_mark: packet_mark,
                ..Session::with_chain(dial_trace::chain())
            };
            // Normal dialing honors the selected node's own dialer-proxy, allowing
            // arbitrary multi-hop chains without overriding its configured route.
            self.context.enter(&self.name, &handler, handler.connect_stream(&sess, resolver)).await
        }))
    }

    pub fn connect_datagram<'a>(
        &'a self, resolver: ThreadSafeDNSResolver, src: Option<SocketAddr>,
        destination: SocksAddr, iface: Option<&'a Arc<OutboundInterface>>,
        #[cfg(target_os = "linux")] packet_mark: Option<u32>,
    ) -> BoxFuture<'a, io::Result<AnyOutboundDatagram>> {
        Box::pin(self.context.with_route(async move {
            let handler = dialer_route::target(self.pool_key(), || self.handler())?;
            let sess = Session {
                network: Network::Udp, typ: Type::Ignore, destination,
                source: src.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0))),
                iface: iface.cloned(),
                #[cfg(target_os = "linux")]
                so_mark: packet_mark,
                ..Session::with_chain(dial_trace::chain())
            };
            self.context.enter(&self.name, &handler, handler.connect_datagram(&sess, resolver)).await
        }))
    }
}

#[cfg(test)]
#[path = "dialer_context_tests.rs"]
mod context_tests;
