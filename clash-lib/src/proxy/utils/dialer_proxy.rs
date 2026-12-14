//! Named dialers resolve the current handler instead of capturing a stale node.

use super::{
    OutboundNodeRegistry, ProviderRegistry, ProviderSnapshot, RemoteConnector,
    dial_trace, dialer_route::{self, WeakRoute},
};
use crate::{
    app::{dns::ThreadSafeDNSResolver, net::OutboundInterface},
    proxy::{AnyOutboundDatagram, OutboundNode, AnyStream, WeakOutboundNode},
    session::{Network, Session, SocksAddr, Type},
};
use arc_swap::ArcSwap;
use futures::future::BoxFuture;
use std::{
    collections::HashMap,
    future::Future,
    io,
    iter::successors,
    net::SocketAddr,
    sync::{Arc, Weak},
};

// Weak handles preserve allocation identity without retaining handler resources
// or forming cycles through cached transport factories.
type DialerPath = Option<Arc<PathEntry>>;

#[derive(Debug, Clone)]
struct PathEntry {
    target: WeakOutboundNode,
    name: Arc<str>,
    parent: DialerPath,
    depth: usize,
}

impl PartialEq for PathEntry {
    fn eq(&self, other: &Self) -> bool {
        self.depth == other.depth && self.target.ptr_eq(&other.target)
            && self.parent == other.parent
    }
}

impl Eq for PathEntry {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PoolContext {
    ancestry: DialerPath,
    route: Option<usize>,
}

impl PoolContext {
    pub(crate) fn can_keep_idle(&self) -> bool {
        // A different UDP association can never match this key. Also drop
        // factories whose captured provider nodes have already retired.
        self.route.is_none() && successors(self.ancestry.as_deref(), |entry| {
            entry.parent.as_deref()
        }).all(|entry| entry.target.is_alive())
    }
}

tokio::task_local! {
    // A single named hop stays inline in the existing dial future.
    static DIALER_PATH: PathEntry;
}

#[derive(Debug, Clone)]
pub struct DialerProxyConnector {
    name: Arc<str>,
    registry: Weak<ArcSwap<HashMap<String, OutboundNode>>>,
    identity: Arc<()>,
    ancestry: DialerPath,
    local: Option<Weak<ArcSwap<ProviderSnapshot>>>,
    route: Option<WeakRoute>,
}

impl DialerProxyConnector {
    pub fn new(name: String, registry: &OutboundNodeRegistry) -> Self {
        Self {
            name: name.into(),
            registry: Arc::downgrade(registry),
            identity: Arc::new(()),
            ancestry: None,
            local: None,
            route: None,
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

    fn capture_path(&self) -> DialerPath {
        DIALER_PATH.try_with(|entry| Some(Arc::new(entry.clone())))
            .unwrap_or_else(|_| self.ancestry.clone())
    }

    async fn scoped<T>(
        &self,
        handler: &OutboundNode,
        future: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        let parent = self.capture_path();
        let target = handler.downgrade();
        let depth = parent.as_ref().map_or(1, |entry| entry.depth + 1);
        let ancestors = || successors(parent.as_deref(), |entry| entry.parent.as_deref());
        if depth > 64 || ancestors().any(|entry| entry.target.ptr_eq(&target)) {
            let mut names: Vec<_> = ancestors().map(|entry| entry.name.as_ref()).collect();
            names.reverse();
            return Err(io::Error::other(format!(
                "cyclic or too deep dialer-proxy path: {names:?} -> {}", self.name
            )));
        }
        let path = PathEntry { target, name: self.name.clone(), parent, depth };
        DIALER_PATH.scope(path, future).await
    }

    pub fn outbound_dependency(&self) -> Option<OutboundNode> {
        self.local_dependency(None).or_else(|| {
            self.registry.upgrade()?.load().get(self.name.as_ref()).cloned()
        })
    }

    pub fn clone_connector(&self) -> Arc<RemoteConnector> {
        let mut connector = self.clone();
        // Tokio task locals are not inherited by spawned transport workers.
        connector.ancestry = self.capture_path();
        connector.route = dialer_route::capture().or_else(|| self.route.clone());
        Arc::new(RemoteConnector::DialerProxy(connector))
    }
    pub fn pool_key(&self) -> usize { Arc::as_ptr(&self.identity) as usize }

    pub(super) fn pool_context(&self) -> PoolContext {
        PoolContext {
            ancestry: self.ancestry.clone(),
            route: self.route.as_ref().map(|route| route.as_ptr() as usize),
        }
    }

    pub fn connect_stream<'a>(
        &'a self, resolver: ThreadSafeDNSResolver, address: &'a str, port: u16,
        _tfo: bool, iface: Option<&'a Arc<OutboundInterface>>,
        #[cfg(target_os = "linux")] packet_mark: Option<u32>,
    ) -> BoxFuture<'a, io::Result<AnyStream>> {
        Box::pin(dialer_route::scoped(self.route.as_ref(), async move {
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
            self.scoped(&handler, handler.connect_stream(&sess, resolver)).await
        }))
    }

    pub fn connect_datagram<'a>(
        &'a self, resolver: ThreadSafeDNSResolver, src: Option<SocketAddr>,
        destination: SocksAddr, iface: Option<&'a Arc<OutboundInterface>>,
        #[cfg(target_os = "linux")] packet_mark: Option<u32>,
    ) -> BoxFuture<'a, io::Result<AnyOutboundDatagram>> {
        Box::pin(dialer_route::scoped(self.route.as_ref(), async move {
            let handler = dialer_route::target(self.pool_key(), || self.handler())?;
            let sess = Session {
                network: Network::Udp, typ: Type::Ignore, destination,
                source: src.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0))),
                iface: iface.cloned(),
                #[cfg(target_os = "linux")]
                so_mark: packet_mark,
                ..Session::with_chain(dial_trace::chain())
            };
            self.scoped(&handler, handler.connect_datagram(&sess, resolver)).await
        }))
    }
}

#[cfg(test)]
#[path = "dialer_context_tests.rs"]
mod context_tests;
