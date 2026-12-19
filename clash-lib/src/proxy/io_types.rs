//! Unified transports. Concrete common paths and dynamic protocol stacks share
//! one connection API; dispatch belongs here, not in every outbound handler.
#[cfg(feature = "tun")]
use crate::proxy::datagram::segments::SegmentSendResult;
#[cfg(any(test, feature = "tun", target_os = "linux"))]
use super::datagram::segments::DatagramSegments;
use super::datagram::batch::{DatagramBatch, PacketBatch, BatchResult};

use super::{
    OutboundDatagram, ProxyStream,
    datagram::DatagramReadError,
    anytls::{inbound::InboundStream, stream::AnyTlsStream},
    datagram::UdpPacket,
    direct::{datagram::OutboundDatagramImpl, native::NativeDatagram, pool::PooledDirectDatagram},
    hysteria2::{HystStream, HysteriaDatagramOutbound},
    socks::outbound::Socks5Datagram,
    transport::{
        GrpcStream, Http2Stream, HttpStream, WebsocketConn, WebsocketEarlyDataConn,
        XHttpStream, SplicableTlsStream,
        mux::h2mux::{
            datagram::H2MuxDatagram, padding::PaddingStream, stream::H2MuxStream,
        },
        uot::OutboundDatagramUotV2,
    },
    trojan::OutboundDatagramTrojan,
    vless::{
        VisionStream, VlessStream, encryption::EncryptionStream,
        xudp::pool::XudpChildDatagram,
    },
    vmess::{OutboundDatagramVmess, VmessStream},
};
#[cfg(all(target_os = "linux", feature = "zero_copy"))]
use crate::common::io::SlideBuffer;
use futures::{Sink, Stream};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    net::{TcpStream, UdpSocket},
};

use crate::app::sniffer::PrefixedStream;
use tokio_boring::SslStream;
use tokio_rustls::client::TlsStream;

#[cfg(feature = "shadowquic")]
use super::shadowquic::UdpSessionWrapper;
#[cfg(feature = "ssh")]
use super::ssh::ChannelStreamWrapper;
#[cfg(feature = "tailscale")]
use super::tailscale::TailscaleDatagramOutbound;
#[cfg(feature = "onion")]
use super::tor::StreamWrapper;
#[cfg(feature = "tuic")]
use super::tuic::{TuicDatagramOutbound, stream::TuicStream};
#[cfg(feature = "wireguard")]
use super::wg::{SocketPair, UdpPair};
#[cfg(feature = "shadowsocks")]
use super::{
    shadowsocks::outbound::{
        OutboundDatagramShadowsocks, ShadowSocksStream, ShadowsocksUdpIo,
    },
    transport::{HTTPObfs, TLSObfs, VerifiedStream},
};
#[cfg(feature = "shadowsocks")]
use shadowsocks::{
    net::UdpSocket as ShadowsocksUdpSocket,
    relay::tcprelay::ProxyServerStream,
};
#[cfg(feature = "tailscale")]
use tailscale::netstack::TcpStream as TailscaleTcpStream;
use tokio_tfo::TfoStream;
#[cfg(feature = "tun")]
use clash_netstack::TcpStream as TunTcpStream;
#[cfg(feature = "shadowquic")]
use super::shadowquic::stream::ShadowQuicStream;

// Keep the variant list, conversions and dispatch together. Registered types
// select their concrete variant at compile time through Into.
// Concrete wrappers remain boxed to bound enum size and allow recursive stacks.
macro_rules! define_transport {
    ($d:tt, $name:ident, $bound:ty, [$($constraints:tt)+], $dispatch:ident,
     [$($base:ident($base_ty:ty)),*],
     [$($(#[$attr:meta])* $variant:ident($ty:ty)),* $(,)?]) => {
        pub enum $name {
            $($base($base_ty),)*
            $($(#[$attr])* $variant(Box<$ty>),)*
            Dynamic(Box<$bound>),
        }
        $(
            impl From<$base_ty> for $name {
                fn from(value: $base_ty) -> Self { Self::$base(value) }
            }
        )*
        $(
            $(#[$attr])*
            impl From<$ty> for $name {
                fn from(value: $ty) -> Self { Self::$variant(Box::new(value)) }
            }
        )*
        impl $name {
            pub fn new<T: Into<Self>>(value: T) -> Self { value.into() }

            /// Explicit fallback for extensions and test transports.
            #[allow(dead_code, reason = "the datagram fallback is used by test transports")]
            pub(crate) fn dynamic<T: $($constraints)+ + 'static>(value: T) -> Self {
                Self::Dynamic(Box::new(value))
            }
        }
        macro_rules! $dispatch {
            ($d value:expr, |$d inner:ident| $d body:expr) => {
                match $d value {
                    $($name::$base($d inner) => $d body,)*
                    $($(#[$attr])* $name::$variant($d inner) => $d body,)*
                    $name::Dynamic($d inner) => $d body,
                }
            };
        }
        pub(crate) use $dispatch;
    };
}

type DynamicStream = dyn ProxyStream + Sync;
type DynamicDatagram =
    dyn OutboundDatagram;

define_transport!($, AnyStream, DynamicStream, [ProxyStream + Sync], dispatch_stream, [Tcp(TcpStream), Duplex(DuplexStream)], [
    Tfo(TfoStream),
    Hysteria2(HystStream),
    #[cfg(feature = "tuic")]
    Tuic(TuicStream),
    #[cfg(feature = "wireguard")]
    Wireguard(SocketPair),
    #[cfg(feature = "ssh")]
    Ssh(ChannelStreamWrapper),
    #[cfg(feature = "onion")]
    Tor(StreamWrapper),
    #[cfg(feature = "tailscale")]
    Tailscale(TailscaleTcpStream),
    #[cfg(feature = "tun")]
    Tun(TunTcpStream),
    #[cfg(feature = "shadowquic")]
    ShadowQuic(ShadowQuicStream),
    Tls(TlsStream<AnyStream>),
    BoringTls(SslStream<AnyStream>),
    SplicableTls(SplicableTlsStream),
    Websocket(WebsocketConn),
    WebsocketEarlyData(WebsocketEarlyDataConn),
    Http(HttpStream),
    XHttp(XHttpStream),
    H2(Http2Stream),
    Grpc(GrpcStream),
    H2Mux(H2MuxStream),
    H2MuxPadding(PaddingStream),
    Vmess(VmessStream<AnyStream>),
    Vless(VlessStream),
    VlessEncryption(EncryptionStream),
    Vision(VisionStream),
    AnyTls(AnyTlsStream),
    AnyTlsInbound(InboundStream),
    Prefixed(PrefixedStream<AnyStream>),
    #[cfg(feature = "shadowsocks")]
    Shadowsocks(ShadowSocksStream),
    #[cfg(feature = "shadowsocks")]
    ShadowsocksServer(ProxyServerStream<TcpStream>),
    #[cfg(feature = "shadowsocks")]
    HttpObfs(HTTPObfs),
    #[cfg(feature = "shadowsocks")]
    TlsObfs(TLSObfs),
    #[cfg(feature = "shadowsocks")]
    ShadowTls(VerifiedStream<AnyStream>),
]);

impl AnyStream {
    /// Only transparent prefix wrappers may be removed for a stack handoff.
    #[cfg(feature = "tun")]
    pub(crate) fn into_tun(self) -> Result<(TunTcpStream, Vec<u8>), Self> {
        // Preserve all ordinary transports without rebuilding their wrappers.
        if !self.is_tun() { return Err(self); }
        let mut stream = self;
        let mut bytes = Vec::new();
        loop {
            match stream {
                Self::Tun(stream) => return Ok((*stream, bytes)),
                Self::Prefixed(wrapper) => {
                    let (prefix, inner) = wrapper.into_parts();
                    if let Some(prefix) = prefix { bytes.extend_from_slice(prefix.as_slice()); }
                    stream = inner;
                }
                _ => unreachable!("TUN transport checked before consuming wrappers"),
            }
        }
    }

    #[cfg(feature = "tun")]
    fn is_tun(&self) -> bool {
        let mut stream = self;
        loop {
            match stream {
                Self::Tun(_) => return true,
                Self::Prefixed(wrapper) => stream = wrapper.inner_ref(),
                _ => return false,
            }
        }
    }
}

macro_rules! stream_io {
    ($self:expr, $method:ident $(, $arg:expr)*) => {
        dispatch_stream!($self, |inner| Pin::new(inner).$method($($arg),*))
    };
}

impl AsyncRead for AnyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        stream_io!(self.get_mut(), poll_read, cx, buf)
    }
}

impl AsyncWrite for AnyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        stream_io!(self.get_mut(), poll_write, cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        stream_io!(self.get_mut(), poll_write_vectored, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        dispatch_stream!(self, |inner| inner.is_write_vectored())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        stream_io!(self.get_mut(), poll_flush, cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        stream_io!(self.get_mut(), poll_shutdown, cx)
    }
}

impl ProxyStream for AnyStream {
    fn has_read_prefix(&self) -> bool {
        dispatch_stream!(self, |inner| inner.has_read_prefix())
    }

    fn needs_handshake(&self) -> bool {
        dispatch_stream!(self, |inner| inner.needs_handshake())
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        dispatch_stream!(self, |inner| inner.poll_handshake(cx))
    }

    fn preferred_write_chunk_size(&self) -> Option<usize> {
        dispatch_stream!(self, |inner| inner.preferred_write_chunk_size())
    }

    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn underlying_socket(&mut self) -> Option<&mut TcpStream> {
        dispatch_stream!(self, |inner| inner.underlying_socket())
    }

    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn zero_copy_socket(&mut self) -> Option<&mut TcpStream> {
        dispatch_stream!(self, |inner| inner.zero_copy_socket())
    }

    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn take_read_prefix(&mut self) -> Option<SlideBuffer> {
        dispatch_stream!(self, |inner| inner.take_read_prefix())
    }
}

define_transport!($, AnyOutboundDatagram, DynamicDatagram, [OutboundDatagram], dispatch_datagram,
    [Direct(Box<PooledDirectDatagram>), Udp(Box<OutboundDatagramImpl>), NativeUdp(Box<NativeDatagram>)], [
    Socks5(Socks5Datagram),
    Hysteria2(HysteriaDatagramOutbound),
    #[cfg(feature = "tuic")]
    Tuic(TuicDatagramOutbound),
    #[cfg(feature = "wireguard")]
    Wireguard(UdpPair),
    #[cfg(feature = "tailscale")]
    Tailscale(TailscaleDatagramOutbound),
    #[cfg(feature = "shadowquic")]
    ShadowQuic(UdpSessionWrapper),
    #[cfg(feature = "shadowsocks")]
    Shadowsocks(OutboundDatagramShadowsocks<ShadowsocksUdpIo>),
    #[cfg(feature = "shadowsocks")]
    ShadowsocksUdp(OutboundDatagramShadowsocks<ShadowsocksUdpSocket>),
    Trojan(OutboundDatagramTrojan),
    Vmess(OutboundDatagramVmess),
    Uot(OutboundDatagramUotV2<AnyStream>),
    AnyTlsUot(OutboundDatagramUotV2<AnyTlsStream>),
    H2Mux(H2MuxDatagram),
    Xudp(XudpChildDatagram),
]);

impl AnyOutboundDatagram {
    #[cfg(feature = "tun")]
    pub(crate) fn rebind_to_current_runtime(self) -> io::Result<Self> {
        match self {
            Self::NativeUdp(inner) => Ok(Self::NativeUdp(Box::new(
                inner.rebind_to_current_runtime()?,
            ))),
            Self::Udp(inner) => {
                Ok(Self::Udp(Box::new(inner.rebind_to_current_runtime()?)))
            }
            other => Ok(other),
        }
    }

    #[cfg(feature = "tun")]
    pub(crate) fn native_udp(&mut self) -> Option<&mut NativeDatagram> {
        match self { Self::NativeUdp(inner) => Some(inner), _ => None }
    }

    #[cfg(feature = "tun")]
    pub(crate) fn poll_send_segments(&mut self, cx: &mut Context<'_>, group: &DatagramSegments,
        offset: usize) -> Poll<SegmentSendResult> {
        match self {
            Self::NativeUdp(inner) => inner.poll_send_segments(cx, group, offset),
            Self::Udp(inner) => inner.poll_send_segments(cx, group, offset),
            _ => Poll::Ready(SegmentSendResult { bytes: 0, failed: 0,
                error: Some(io::Error::new(io::ErrorKind::Unsupported, "segmented send requires a physical UDP socket")), fatal: true }),
        }
    }

    pub(crate) fn physical_socket(&self) -> Option<(&UdpSocket, bool)> {
        match self {
            Self::NativeUdp(inner) => Some(inner.physical_socket()),
            Self::Udp(inner) => Some(inner.physical_socket()),
            _ => None,
        }
    }

    #[cfg(feature = "shadowsocks")]
    pub(crate) fn physical_recv_socket(&self) -> Option<&UdpSocket> {
        match self {
            Self::NativeUdp(inner) => inner.physical_recv_socket(),
            Self::Udp(inner) => inner.physical_recv_socket(),
            _ => None,
        }
    }

    pub(crate) fn read_error_handle(&self) -> Option<DatagramReadError> {
        match self {
            Self::H2Mux(datagram) => Some(datagram.read_error_handle()),
            Self::Uot(datagram) => Some(datagram.read_error_handle()),
            Self::AnyTlsUot(datagram) => Some(datagram.read_error_handle()),
            _ => None,
        }
    }

    /// Whether writes can address different targets on the same transport.
    /// This controls mapping reuse, not reply filtering or server NAT behavior.
    /// Fixed-target VMess and UoT connect mode cannot be shared.
    pub(crate) fn supports_multi_target(&self) -> bool {
        match self {
            Self::Uot(datagram) => datagram.supports_multi_target(),
            Self::AnyTlsUot(datagram) => datagram.supports_multi_target(),
            Self::Udp(_) | Self::NativeUdp(_) | Self::Socks5(_) | Self::Hysteria2(_) | Self::Trojan(_)
            | Self::H2Mux(_) | Self::Xudp(_) => true,
            #[cfg(feature = "shadowsocks")]
            Self::Shadowsocks(_) | Self::ShadowsocksUdp(_) => true,
            #[cfg(feature = "tuic")]
            Self::Tuic(_) => true,
            #[cfg(feature = "shadowquic")]
            Self::ShadowQuic(_) => true,
            _ => false,
        }
    }

    /// Whether received packet addresses identify the remote peer.
    /// Source projection is independent of accepting an unsolicited reply.
    pub(crate) fn reports_peer_source(&self) -> bool {
        // Dynamic extensions retain their existing per-target contract.
        !matches!(self, Self::Dynamic(_))
    }
}

macro_rules! datagram_io {
    ($self:expr, $method:ident $(, $arg:expr)*) => {
        dispatch_datagram!($self, |inner| Pin::new(inner).$method($($arg),*))
    };
}

impl Stream for AnyOutboundDatagram {
    type Item = UdpPacket;
    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<UdpPacket>> {
        datagram_io!(self.get_mut(), poll_next, cx)
    }
}

impl Sink<UdpPacket> for AnyOutboundDatagram {
    type Error = io::Error;
    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        datagram_io!(self.get_mut(), poll_ready, cx)
    }
    fn start_send(self: Pin<&mut Self>, packet: UdpPacket) -> io::Result<()> {
        datagram_io!(self.get_mut(), start_send, packet)
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        datagram_io!(self.get_mut(), poll_flush, cx)
    }
    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        datagram_io!(self.get_mut(), poll_close, cx)
    }
}

impl DatagramBatch for AnyOutboundDatagram {
    #[cfg(any(feature = "tun", all(test, target_os = "linux")))]
    fn enable_udp_offload(&mut self) { dispatch_datagram!(self, |inner| inner.enable_udp_offload()) }
    #[cfg(any(test, feature = "tun", target_os = "linux"))]
    fn poll_recv_segments(&mut self, cx: &mut Context<'_>, packets: &mut Vec<DatagramSegments>) -> Poll<Option<()>> {
        dispatch_datagram!(self, |inner| inner.poll_recv_segments(cx, packets))
    }
    fn poll_send_batch(&mut self, cx: &mut Context<'_>, batch: &mut PacketBatch) -> Poll<BatchResult> {
        dispatch_datagram!(self, |inner| inner.poll_send_batch(cx, batch))
    }
    fn poll_recv_batch(&mut self, cx: &mut Context<'_>, packets: &mut Vec<UdpPacket>) -> Poll<Option<()>> {
        dispatch_datagram!(self, |inner| inner.poll_recv_batch(cx, packets))
    }
}

macro_rules! single_packet_transport {
    ($($(#[$attr:meta])* $ty:ty),* $(,)?) => {
        $($(#[$attr])* impl DatagramBatch for $ty {})*
    };
}
single_packet_transport!(
    PooledDirectDatagram,
    OutboundDatagramVmess,
    #[cfg(feature = "wireguard")] UdpPair,
    #[cfg(feature = "tailscale")] TailscaleDatagramOutbound,
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::io::SlideBuffer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn inline_duplex_does_not_grow_transport_layout() {
        // Before inlining Duplex, TCP and the fat dynamic pointer determined
        // the layout; every other protocol variant contains one Box pointer.
        #[allow(dead_code)]
        enum PreviousLayout {
            Tcp(TcpStream),
            Dynamic(Box<dyn ProxyStream + Sync>),
        }
        assert_eq!(
            std::mem::size_of::<AnyStream>(),
            std::mem::size_of::<PreviousLayout>()
        );
    }

    #[tokio::test]
    async fn prefixed_enum_preserves_vectored_writes() {
        let (client, mut peer) = tokio::io::duplex(64);
        let mut prefix = SlideBuffer::new(8);
        prefix.extend_from_slice(b"prefix");
        let mut stream =
            AnyStream::new(PrefixedStream::new(prefix, AnyStream::new(client)));
        assert!(stream.is_write_vectored());
        let bufs = [io::IoSlice::new(b"one"), io::IoSlice::new(b"two")];
        assert_eq!(stream.write_vectored(&bufs).await.unwrap(), 6);
        stream.shutdown().await.unwrap();
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"onetwo");
        peer.write_all(b"body").await.unwrap();
        peer.shutdown().await.unwrap();
        received.clear();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"prefixbody");
    }

    #[tokio::test]
    async fn nested_transport_preserves_prefix_and_half_close() {
        for dynamic in [false, true] {
            let (client, mut peer) = tokio::io::duplex(64);
            let inner = if dynamic {
                AnyStream::dynamic(client)
            } else {
                AnyStream::new(client)
            };
            let mut prefix = SlideBuffer::new(8);
            prefix.extend_from_slice(b"prefix:");
            let mut stream = AnyStream::new(PrefixedStream::new(prefix, inner));
            assert!(matches!(stream, AnyStream::Prefixed(_)));

            peer.write_all(b"body").await.unwrap();
            peer.shutdown().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"prefix:body");

            stream.write_all(b"reply").await.unwrap();
            stream.shutdown().await.unwrap();
            received.clear();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"reply");

            let AnyStream::Prefixed(wrapper) = stream else {
                unreachable!()
            };
            assert_eq!(
                matches!(wrapper.into_inner(), AnyStream::Dynamic(_)),
                dynamic
            );
        }
    }

    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn failed_tun_handoff_preserves_nested_prefixes() {
        let (client, mut peer) = tokio::io::duplex(64);
        let mut inner_prefix = SlideBuffer::new(8);
        inner_prefix.extend_from_slice(b"inner:");
        let mut outer_prefix = SlideBuffer::new(8);
        outer_prefix.extend_from_slice(b"outer:");
        let stream = AnyStream::new(PrefixedStream::new(outer_prefix,
            AnyStream::new(PrefixedStream::new(inner_prefix, AnyStream::new(client)))));
        let mut stream = match stream.into_tun() {
            Err(stream) => stream,
            Ok(_) => panic!("duplex transport cannot be handed to a TCP stack"),
        };
        peer.write_all(b"body").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"outer:inner:body");
    }
}
