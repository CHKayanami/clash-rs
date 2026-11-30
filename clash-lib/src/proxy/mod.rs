use crate::{
    app::dns::ThreadSafeDNSResolver, session::Session,
};
use erased_serde::Serialize as ErasedSerialize;
use datagram::batch::DatagramBatch;
use serde::{Deserialize, Serialize};

use std::{
    collections::HashMap,
    fmt::{Debug, Display},
    future::Future,
    io,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite};

use self::utils::RemoteConnector;

pub mod direct;
pub mod reject;

#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub mod ebpf;
pub mod http;
pub mod mixed;
#[cfg(all(target_os = "linux", feature = "tproxy"))]
pub mod tproxy;

#[cfg(all(target_os = "linux", feature = "redir"))]
pub mod redir;

pub(crate) mod datagram;

pub mod anytls;
pub mod converters;
pub mod hysteria2;
#[cfg(feature = "shadowquic")]
pub mod shadowquic;
#[cfg(feature = "shadowsocks")]
pub mod shadowsocks;
pub mod socks;
#[cfg(feature = "ssh")]
pub mod ssh;
#[cfg(feature = "tailscale")]
pub mod tailscale;
#[cfg(feature = "onion")]
pub mod tor;
pub mod trojan;
#[cfg(feature = "tuic")]
pub mod tuic;
#[cfg(feature = "tun")]
pub mod tun;
pub mod utils;
pub mod vless;
pub mod vmess;
#[cfg(feature = "wireguard")]
pub mod wg;

pub mod group;
pub use group::{fallback, loadbalance, selector, urltest};

mod common;
mod outbound;
mod route_change;
pub use route_change::RouteChange;
mod protocol;
pub use protocol::{ProtocolOutbound, WeakProtocolOutbound};
pub mod inbound;
mod options;
pub mod transport;
pub mod tunnel;

pub use options::HandlerCommonOptions;

#[cfg(test)]
pub mod mocks;

#[derive(thiserror::Error, Debug)]
pub enum ProxyError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("proxy error: {0}")]
    General(String),
    #[error("invalid url: {0}")]
    InvalidUrl(String),
    #[allow(dead_code)]
    #[error("socks5 error: {0}")]
    Socks5(String),
}

pub trait ProxyStream: AsyncRead + AsyncWrite + Send + Unpin {
    /// Whether the next read can consume a cached prefix without waiting for I/O.
    /// Transparent wrappers must forward this capability.
    fn has_read_prefix(&self) -> bool {
        false
    }

    /// Returns `true` when this stream still has an outbound protocol header
    /// deferred until first write.
    /// Once started, `poll_handshake` must be polled to completion even if
    /// this method returns `false` while the transport flush is pending.
    ///
    /// Transparent wrappers (`Box<T>`, `AnyStream`, `PrefixedStream<S>`) must
    /// forward this method and `poll_handshake`; protocol layers that already
    /// wrote to their inner stream before returning keep the default.
    fn needs_handshake(&self) -> bool {
        false
    }

    /// Flushes a deferred outbound protocol header when no client payload is
    /// forthcoming.
    ///
    /// Callers that bypass `copy_bidirectional` and may `poll_read` before
    /// writing (server-speaks-first protocols) must poll this to `Ready`
    /// first. Client-speaks-first callers skip it so the header coalesces
    /// with the first `poll_write`.
    fn poll_handshake(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn underlying_socket(&mut self) -> Option<&mut tokio::net::TcpStream> {
        None
    }

    /// Raw TCP eligible for splice after `take_read_prefix()` is forwarded.
    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn zero_copy_socket(&mut self) -> Option<&mut tokio::net::TcpStream> {
        self.underlying_socket()
    }

    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn take_read_prefix(&mut self) -> Option<crate::common::io::SlideBuffer> {
        None
    }
}
mod io_types;
pub(crate) use io_types::{dispatch_datagram, dispatch_stream};
pub use io_types::{AnyOutboundDatagram, AnyStream};

impl ProxyStream for tokio::net::TcpStream {
    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn underlying_socket(&mut self) -> Option<&mut tokio::net::TcpStream> {
        Some(self)
    }
}

impl ProxyStream for tokio::io::DuplexStream {}
#[cfg(feature = "tun")]
impl ProxyStream for clash_netstack::TcpStream {}
impl ProxyStream for hyper_util::rt::TokioIo<hyper::upgrade::Upgraded> {}
impl ProxyStream for tokio_tfo::TfoStream {}

impl<T: ProxyStream + ?Sized> ProxyStream for Box<T> {
    fn has_read_prefix(&self) -> bool {
        (**self).has_read_prefix()
    }

    fn needs_handshake(&self) -> bool {
        (**self).needs_handshake()
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        (**self).poll_handshake(cx)
    }

    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn underlying_socket(&mut self) -> Option<&mut tokio::net::TcpStream> {
        (**self).underlying_socket()
    }

    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn zero_copy_socket(&mut self) -> Option<&mut tokio::net::TcpStream> {
        (**self).zero_copy_socket()
    }

    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn take_read_prefix(&mut self) -> Option<crate::common::io::SlideBuffer> {
        (**self).take_read_prefix()
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Sync + Unpin> ProxyStream
    for tokio_rustls::client::TlsStream<S>
{
}
impl<S: AsyncRead + AsyncWrite + Send + Sync + Unpin> ProxyStream
    for tokio_rustls::server::TlsStream<S>
{
}
impl<S: AsyncRead + AsyncWrite + Send + Sync + Unpin> ProxyStream
    for tokio_boring::SslStream<S>
{
}

pub trait InboundDatagram: DatagramBatch + Send + Sync + Debug {}
impl<T: DatagramBatch + Send + Sync + Debug> InboundDatagram for T {}
pub type AnyInboundDatagram =
    Box<dyn InboundDatagram>;

pub trait OutboundDatagram: DatagramBatch + Send + Sync + 'static {}
impl<T: DatagramBatch + Send + Sync + 'static> OutboundDatagram for T {}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundType {
    Shadowsocks,
    Vmess,
    Vless,
    Trojan,
    Anytls,
    WireGuard,
    Tor,
    Tuic,
    Socks5,
    Http,
    Hysteria2,
    Ssh,
    Tailscale,
    ShadowQuic,

    #[serde(rename = "URLTest")]
    UrlTest,
    Selector,
    LoadBalance,
    Smart,
    Fallback,

    Direct,
    Reject,
}

impl Display for OutboundType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutboundType::Shadowsocks => write!(f, "Shadowsocks"),
            OutboundType::Vmess => write!(f, "Vmess"),
            OutboundType::Vless => write!(f, "Vless"),
            OutboundType::Trojan => write!(f, "Trojan"),
            OutboundType::Anytls => write!(f, "AnyTLS"),
            OutboundType::WireGuard => write!(f, "WireGuard"),
            OutboundType::Tor => write!(f, "Tor"),
            OutboundType::Tuic => write!(f, "Tuic"),
            OutboundType::Http => write!(f, "Http"),
            OutboundType::Socks5 => write!(f, "Socks5"),
            OutboundType::Hysteria2 => write!(f, "Hysteria2"),
            OutboundType::Ssh => write!(f, "ssh"),
            OutboundType::Tailscale => write!(f, "Tailscale"),
            OutboundType::ShadowQuic => write!(f, "ShadowQuic"),

            OutboundType::UrlTest => write!(f, "URLTest"),
            OutboundType::Selector => write!(f, "Selector"),
            OutboundType::LoadBalance => write!(f, "LoadBalance"),
            OutboundType::Smart => write!(f, "Smart"),
            OutboundType::Fallback => write!(f, "Fallback"),

            OutboundType::Direct => write!(f, "Direct"),
            OutboundType::Reject => write!(f, "Reject"),
        }
    }
}

pub trait OutboundHandler: Sync + Send + Unpin + DialWithConnector + Debug {
    /// The name of the outbound handler
    fn name(&self) -> &str;

    /// The server name of the outbound handler, used for
    /// proxy-server-nameserver resolution
    fn server_name(&self) -> Option<&str> {
        None
    }

    /// The protocol of the outbound handler
    /// only contains Type information, do not rely on the underlying value
    fn proto(&self) -> OutboundType;

    /// whether the outbound handler support UDP
    fn support_udp(&self) -> bool;

    /// connect to remote target via TCP
    fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> impl Future<Output = io::Result<AnyStream>> + Send;

    /// connect to remote target via UDP
    fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> impl Future<Output = io::Result<AnyOutboundDatagram>> + Send;

    fn connect_stream_with_connector(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
        _connector: &RemoteConnector,
    ) -> impl Future<Output = io::Result<AnyStream>> + Send {
        async move {
            Err(io::Error::other(format!(
                "tcp connector not supported for {}",
                self.proto()
            )))

        }
    }

    fn connect_datagram_with_connector(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
        _connector: &RemoteConnector,
    ) -> impl Future<Output = io::Result<AnyOutboundDatagram>> + Send {
        async move {
            Err(io::Error::other(format!(
                "udp connector not supported for {}",
                self.proto()
            )))

        }
    }

    /// Controls whether this outbound should keep idle pooled/multiplexed
    /// connections alive. When set to `false`, implementations should close
    /// currently idle connections immediately and release new ones once no
    /// active streams remain.
    fn set_keep_idle(&self, _keep: bool) {}

    /// Closes any currently idle pooled/cached connections without disrupting
    /// active streams.
    fn close_idle_connections(&self) {}

}
pub use outbound::{OutboundNode, WeakOutboundNode};
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub(crate) use outbound::PreparedOutbound;

pub trait DialWithConnector {
    fn dialer_dependency(&self) -> Option<OutboundNode> { None }
    fn support_dialer(&self) -> Option<&str> {
        None
    }
}

/// Plain outbound implements this trait to serialize itself for rest API
/// response.
pub trait PlainProxyAPIResponse: Send + Sync {
    /// used in the API responses.
    fn as_map(&self) -> impl Future<Output = HashMap<String, Box<dyn ErasedSerialize + Send>>> + Send;
}

pub(crate) use outbound::{DatagramConnector, ProtocolOperation};
