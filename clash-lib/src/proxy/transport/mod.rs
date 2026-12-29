use std::{future::Future, io};
use bytes::{Buf, Bytes};
use tokio::io::ReadBuf;
use crate::proxy::AnyStream;
#[cfg(feature = "shadowsocks")]
pub(crate) use simple_obfs::TLSObfs;
pub(crate) use grpc::GrpcStream;
pub(crate) use h2::Http2Stream;
pub(crate) use http::HttpStream;
pub(crate) use ws::{WebsocketConn, WebsocketEarlyDataConn};
#[cfg(feature = "shadowsocks")]
pub(crate) use shadow_tls::VerifiedStream;
mod grpc;
mod dial;
mod h2;
pub(crate) mod h2_common;
mod http;
mod pending_write;
pub mod reality;
#[cfg(feature = "shadowsocks")]
mod shadow_tls;
#[cfg(feature = "shadowsocks")]
mod simple_obfs;
mod tls;
mod tls_splice;
#[cfg(feature = "shadowsocks")]
mod v2ray;
pub mod mux;
pub mod uot;
mod ws;
mod xhttp;

pub use grpc::Client as GrpcClient;
pub(crate) use dial::{TransportDialer, TransportSecurity};
pub use h2::Client as H2Client;
pub use http::Client as HttpClient;
pub use reality::Client as RealityClient;
pub use tls_splice::{SplicableTlsStream, VisionOptions};
#[cfg(feature = "shadowsocks")]
pub use shadow_tls::Client as Shadowtls;
#[cfg(feature = "shadowsocks")]
pub use simple_obfs::{
    SimpleOBFSMode, SimpleOBFSOption, SimpleObfsHttp, SimpleObfsTLS,
};
pub(crate) use tls::TLSOptions;
pub use tls::Client as TlsClient;
#[cfg(feature = "shadowsocks")]
pub use v2ray::{V2RayOBFSOption, V2rayWsClient};
pub use ws::Client as WsClient;
pub use xhttp::Client as XHttpClient;
pub(crate) use xhttp::XHttpStream;

fn copy_frame(frame: &mut Bytes, buf: &mut ReadBuf<'_>) {
    let n = frame.len().min(buf.remaining());
    buf.put_slice(&frame[..n]);
    if n == frame.len() {
        // advance alone would retain the backing allocation while idle.
        *frame = Bytes::new();
    } else {
        frame.advance(n);
    }
}

#[cfg(test)]
#[test]
fn drained_frame_releases_its_allocation() {
    for first in [1, 32] {
        let owner = Bytes::from(vec![1; 32]);
        let mut frame = owner.clone();
        copy_frame(&mut frame, &mut ReadBuf::new(&mut [0; 32][..first]));
        if first < 32 {
            assert!(!owner.is_unique());
            copy_frame(&mut frame, &mut ReadBuf::new(&mut [0; 32]));
        }
        assert!(owner.is_unique());
    }
}

/// Static transport contract; the enum owns runtime dispatch.
pub trait Transport: Send + Sync {
    fn proxy_stream(&self, stream: AnyStream)
        -> impl Future<Output = io::Result<AnyStream>> + Send;

    fn proxy_stream_spliced(&self, stream: AnyStream)
        -> impl Future<Output = io::Result<(AnyStream, Option<VisionOptions>)>> + Send {
        async move { Ok((self.proxy_stream(stream).await?, None)) }
    }
}

/// A closed set of transport layers.
///
/// Replaces `Box<dyn Transport>` storage: the transport set is small and
/// stable, so a closed enum gives static dispatch with no per-layer heap
/// allocation while keeping the same runtime, config-driven composition
/// (a handler holds an ordered stack of these and applies them in turn).
#[allow(clippy::large_enum_variant)]
pub enum TransportLayer {
    Tls(TlsClient),
    Reality(RealityClient),
    Grpc(GrpcClient),
    H2(H2Client),
    Ws(WsClient),
    Http(HttpClient),
    XHttp(XHttpClient),
    #[cfg(feature = "shadowsocks")]
    ShadowTls(Shadowtls),
    #[cfg(feature = "shadowsocks")]
    SimpleObfsHttp(SimpleObfsHttp),
    #[cfg(feature = "shadowsocks")]
    SimpleObfsTls(SimpleObfsTLS),
    #[cfg(feature = "shadowsocks")]
    V2rayWs(V2rayWsClient),
}

impl TryFrom<TLSOptions<'_>> for TransportLayer {
    type Error = io::Error;

    fn try_from(options: TLSOptions<'_>) -> io::Result<Self> {
        TlsClient::try_from(options).map(Self::Tls)
    }
}

impl TransportLayer {
    pub async fn wrap(
        &self,
        stream: super::AnyStream,
    ) -> std::io::Result<super::AnyStream> {
        match self {
            Self::Tls(t) => Transport::proxy_stream(t, stream).await,
            Self::Reality(t) => Transport::proxy_stream(t, stream).await,
            Self::Grpc(t) => Transport::proxy_stream(t, stream).await,
            Self::H2(t) => Transport::proxy_stream(t, stream).await,
            Self::Ws(t) => Transport::proxy_stream(t, stream).await,
            Self::Http(t) => Transport::proxy_stream(t, stream).await,
            Self::XHttp(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput, "XHTTP requires a connection factory",
            )),
            #[cfg(feature = "shadowsocks")]
            // ShadowTLS retains large TLS frame buffers across awaits. Box
            // this concrete future so every other transport stays compact.
            Self::ShadowTls(t) => Box::pin(Transport::proxy_stream(t, stream)).await,
            #[cfg(feature = "shadowsocks")]
            Self::SimpleObfsHttp(t) => Transport::proxy_stream(t, stream).await,
            #[cfg(feature = "shadowsocks")]
            Self::SimpleObfsTls(t) => Transport::proxy_stream(t, stream).await,
            #[cfg(feature = "shadowsocks")]
            Self::V2rayWs(t) => Transport::proxy_stream(t, stream).await,
        }
    }

    pub async fn wrap_spliced(
        &self,
        stream: super::AnyStream,
    ) -> std::io::Result<(super::AnyStream, Option<VisionOptions>)> {
        match self {
            Self::Tls(t) => Transport::proxy_stream_spliced(t, stream).await,
            Self::Reality(t) => Transport::proxy_stream_spliced(t, stream).await,
            other => Ok((other.wrap(stream).await?, None)),
        }
    }

    pub fn set_keep_idle(&self, keep: bool) {
        if let Self::XHttp(client) = self {
            client.set_keep_idle(keep);
        }
    }

    pub fn close_idle_connections(&self) {
        if let Self::XHttp(client) = self {
            client.close_idle_connections();
        }
    }

    pub fn prune_stale_idle_connections(&self) {
        if let Self::XHttp(client) = self {
            client.prune_stale_idle_connections();
        }
    }
}
