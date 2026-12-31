//! Static dispatch for protocol establishment and API metadata.
use super::utils::{RemoteConnector, dial_trace};
use super::{AnyOutboundDatagram, AnyStream, OutboundHandler, OutboundType, OutboundNode, DialWithConnector, PlainProxyAPIResponse};
use crate::{app::dns::ThreadSafeDNSResolver, session::Session};
use erased_serde::Serialize;
use futures::future::BoxFuture;
use std::{collections::HashMap, io};

use std::sync::{Arc, Weak};

use crate::proxy::direct::Handler as DirectHandler;
use crate::proxy::reject::Handler as RejectHandler;
use crate::proxy::socks::outbound::Handler as Socks5Handler;
use crate::proxy::http::outbound::Handler as HttpHandler;
use crate::proxy::anytls::Handler as AnyTlsHandler;
use crate::proxy::vmess::Handler as VmessHandler;
use crate::proxy::vless::Handler as VlessHandler;
use crate::proxy::trojan::Handler as TrojanHandler;
use crate::proxy::hysteria2::Handler as Hysteria2Handler;
#[cfg(feature = "shadowsocks")]
use crate::proxy::shadowsocks::outbound::Handler as ShadowsocksHandler;
#[cfg(feature = "ssh")]
use crate::proxy::ssh::Handler as SshHandler;
#[cfg(feature = "tuic")]
use crate::proxy::tuic::Handler as TuicHandler;
#[cfg(feature = "wireguard")]
use crate::proxy::wg::Handler as WireguardHandler;
#[cfg(feature = "shadowquic")]
use crate::proxy::shadowquic::Handler as ShadowQuicHandler;
#[cfg(feature = "tailscale")]
use crate::proxy::tailscale::Handler as TailscaleHandler;
#[cfg(feature = "onion")]
use crate::proxy::tor::Handler as TorHandler;
#[cfg(test)]
use crate::proxy::mocks::MockDummyOutboundHandler as MockHandler;
#[cfg(test)]
use crate::proxy::utils::test_utils::noop::NoopOutboundHandler as NoopHandler;
#[cfg(test)]
use crate::proxy::group::outbound_tests::Leaf as LeafHandler;
#[cfg(test)]
use crate::proxy::utils::dialer_proxy_tests::SpawnedDialer as SpawnedHandler;

use crate::proxy::common::handler_enum;

handler_enum!(ProtocolHandler, WeakProtocolHandler, $;
    Direct(DirectHandler),
    Reject(RejectHandler),
    Socks5(Socks5Handler),
    Http(HttpHandler),
    AnyTls(AnyTlsHandler),
    Vmess(VmessHandler),
    Vless(VlessHandler),
    Trojan(TrojanHandler),
    Hysteria2(Hysteria2Handler),
    #[cfg(feature = "shadowsocks")]
    Shadowsocks(ShadowsocksHandler),
    #[cfg(feature = "ssh")]
    Ssh(SshHandler),
    #[cfg(feature = "tuic")]
    Tuic(TuicHandler),
    #[cfg(feature = "wireguard")]
    Wireguard(WireguardHandler),
    #[cfg(feature = "shadowquic")]
    ShadowQuic(ShadowQuicHandler),
    #[cfg(feature = "tailscale")]
    Tailscale(TailscaleHandler),
    #[cfg(feature = "onion")]
    Tor(TorHandler),
    #[cfg(test)]
    Mock(MockHandler),
    #[cfg(test)]
    Noop(NoopHandler),
    #[cfg(test)]
    Leaf(LeafHandler),
    #[cfg(test)]
    Spawned(SpawnedHandler),
);

/// Subscription metadata shares the same lifetime and identity as its dialer.
/// Static protocols keep their original Arc without an additional allocation.
#[derive(Debug, Clone)]
pub enum ProtocolOutbound {
    Static(ProtocolHandler),
    Provider(Arc<ProviderMember>),
}

#[derive(Debug)]
pub struct ProviderMember {
    handler: ProtocolHandler,
    provider: Arc<str>,
    stats_key: String,
}

#[derive(Debug, Clone)]
pub enum WeakProtocolOutbound {
    Static(WeakProtocolHandler),
    Provider(Weak<ProviderMember>),
}

impl<T> From<Arc<T>> for ProtocolOutbound where ProtocolHandler: From<Arc<T>> {
    fn from(handler: Arc<T>) -> Self { Self::Static(handler.into()) }
}

impl ProtocolOutbound {
    pub(super) fn attach_provider(&mut self, provider: &Arc<str>) {
        let Self::Static(handler) = self else { return };
        // Length-prefix the source so delimiters in either name are unambiguous.
        let stats_key = format!("provider:{}:{}{}", provider.len(), provider, handler.name());
        *self = Self::Provider(Arc::new(ProviderMember {
            handler: handler.clone(), provider: provider.clone(), stats_key,
        }));
    }

    pub(super) fn provider_name(&self) -> &str {
        match self { Self::Static(_) => "", Self::Provider(member) => &member.provider }
    }

    pub(super) fn stats_key(&self) -> &str {
        match self {
            Self::Static(handler) => handler.name(),
            Self::Provider(member) => &member.stats_key,
        }
    }

    pub fn identity(&self) -> usize {
        match self {
            Self::Static(handler) => handler.identity(),
            Self::Provider(member) => Arc::as_ptr(member) as usize,
        }
    }

    pub fn downgrade(&self) -> WeakProtocolOutbound {
        match self {
            Self::Static(handler) => WeakProtocolOutbound::Static(handler.downgrade()),
            Self::Provider(member) => WeakProtocolOutbound::Provider(Arc::downgrade(member)),
        }
    }

    pub(crate) fn direct(&self) -> Option<&DirectHandler> {
        match self.handler() {
            ProtocolHandler::Direct(handler) => Some(handler),
            _ => None,
        }
    }

    #[cfg(feature = "tailscale")]
    pub(crate) fn tailscale(&self) -> Option<&TailscaleHandler> {
        match self.handler() {
            ProtocolHandler::Tailscale(handler) => Some(handler),
            _ => None,
        }
    }

    pub(super) fn is_reject(&self) -> bool {
        matches!(self.handler(), ProtocolHandler::Reject(_))
    }

    fn handler(&self) -> &ProtocolHandler {
        match self {
            Self::Static(handler) => handler,
            Self::Provider(member) => &member.handler,
        }
    }
}

impl WeakProtocolOutbound {
    pub fn is_alive(&self) -> bool {
        match self {
            Self::Static(handler) => handler.is_alive(),
            Self::Provider(member) => member.strong_count() > 0,
        }
    }

    pub fn identity(&self) -> usize {
        match self {
            Self::Static(handler) => handler.identity(),
            Self::Provider(member) => member.as_ptr() as usize,
        }
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Static(a), Self::Static(b)) => a.ptr_eq(b),
            (Self::Provider(a), Self::Provider(b)) => Weak::ptr_eq(a, b),
            _ => false,
        }
    }

    pub fn upgrade(&self) -> Option<ProtocolOutbound> {
        match self {
            Self::Static(handler) => handler.upgrade().map(ProtocolOutbound::Static),
            Self::Provider(member) => member.upgrade().map(ProtocolOutbound::Provider),
        }
    }
}

impl ProtocolHandler {
    fn name(&self) -> &str { dispatch!(self, h, OutboundHandler::name(h.as_ref())) }
}

impl ProtocolOutbound {
    pub fn name(&self) -> &str { self.handler().name() }
    pub fn proto(&self) -> OutboundType { dispatch!(self.handler(), h, OutboundHandler::proto(h.as_ref())) }
    pub fn server_name(&self) -> Option<&str> { dispatch!(self.handler(), h, OutboundHandler::server_name(h.as_ref())) }
    pub fn support_udp(&self) -> bool { dispatch!(self.handler(), h, OutboundHandler::support_udp(h.as_ref())) }
    pub fn support_dialer(&self) -> Option<&str> { dispatch!(self.handler(), h, DialWithConnector::support_dialer(h.as_ref())) }
    pub(crate) fn dialer_connector(&self) -> Option<&RemoteConnector> {
        dispatch!(self.handler(), h, h.dialer_connector())
    }
    pub fn dialer_dependency(&self) -> Option<OutboundNode> {
        self.dialer_connector().and_then(RemoteConnector::outbound_dependency)
    }
    pub fn set_keep_idle(&self, keep: bool) { dispatch!(self.handler(), h, OutboundHandler::set_keep_idle(h.as_ref(), keep)) }
    pub fn close_idle_connections(&self) { dispatch!(self.handler(), h, OutboundHandler::close_idle_connections(h.as_ref())) }
    pub fn prune_stale_idle_connections(&self) { dispatch!(self.handler(), h, OutboundHandler::prune_stale_idle_connections(h.as_ref())) }

    // Box each concrete protocol future, rather than an async match that would
    // reserve the largest protocol state in every connection and its callers.
    pub fn connect_stream<'a>(&'a self, sess: &'a Session, resolver: ThreadSafeDNSResolver) -> BoxFuture<'a, io::Result<AnyStream>> {
        dispatch!(self.handler(), h, dial_trace::connect(
            h.support_dialer().is_some(), sess,
            OutboundHandler::connect_stream(h.as_ref(), sess, resolver),
        ))
    }
    pub fn connect_datagram<'a>(&'a self, sess: &'a Session, resolver: ThreadSafeDNSResolver) -> BoxFuture<'a, io::Result<AnyOutboundDatagram>> {
        dispatch!(self.handler(), h, dial_trace::connect(
            h.support_dialer().is_some(), sess,
            OutboundHandler::connect_datagram(h.as_ref(), sess, resolver),
        ))
    }

    pub async fn as_map(&self) -> HashMap<String, Box<dyn Serialize + Send>> {
        match self.handler() {
            ProtocolHandler::Direct(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            ProtocolHandler::Reject(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            ProtocolHandler::Socks5(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            ProtocolHandler::Http(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            ProtocolHandler::AnyTls(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            ProtocolHandler::Vmess(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            ProtocolHandler::Vless(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            ProtocolHandler::Trojan(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            ProtocolHandler::Hysteria2(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            #[cfg(feature = "shadowsocks")]
            ProtocolHandler::Shadowsocks(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            #[cfg(feature = "ssh")]
            ProtocolHandler::Ssh(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            #[cfg(feature = "tuic")]
            ProtocolHandler::Tuic(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            #[cfg(feature = "wireguard")]
            ProtocolHandler::Wireguard(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            #[cfg(feature = "shadowquic")]
            ProtocolHandler::ShadowQuic(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            #[cfg(feature = "tailscale")]
            ProtocolHandler::Tailscale(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            #[cfg(feature = "onion")]
            ProtocolHandler::Tor(h) => PlainProxyAPIResponse::as_map(h.as_ref()).await,
            #[cfg(test)]
            _ => HashMap::new(),
        }
    }
}
