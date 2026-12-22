#[cfg(test)]
pub mod test_utils;

pub(crate) mod dial_coordinator;
pub(crate) mod lease;
mod platform;
pub(crate) use platform::must_bind_socket_on_interface;

pub mod provider_helper;
mod proxy_connector;
#[cfg(any(feature = "tuic", feature = "shadowquic"))]
mod endpoint_guard;
#[cfg(any(feature = "tuic", feature = "shadowquic"))]
pub(crate) use endpoint_guard::DialEndpointGuard;
pub(crate) mod quic_cache;
pub(crate) mod quic_stream;
mod dialer_proxy;
pub(crate) mod dial_trace;
pub(crate) mod dialer_route;
pub use dialer_proxy::DialerProxyConnector;
mod dial_context;
pub(crate) use dial_context::DialContext;
mod shared_handler;
mod socket_helpers;
mod tcp_metrics;
#[cfg(all(target_os = "linux", any(feature = "tproxy", feature = "ebpf")))]
pub(crate) mod transparent_reply;
mod udp_send;
pub(crate) mod udp_batch;
pub(crate) use udp_send::poll_send_to_vectored;

pub use proxy_connector::*;
pub use shared_handler::{OutboundNodeRegistry, ProviderRegistry, ProviderSnapshot};
pub use socket_helpers::*;
pub use tcp_metrics::TcpConnectMetrics;

#[cfg(test)]
pub(crate) mod dialer_proxy_tests;

#[cfg(all(target_os = "linux", any(feature = "tun", feature = "redir")))]
mod original_dst;
#[cfg(all(target_os = "linux", any(feature = "tun", feature = "redir")))]
pub(crate) use original_dst::get_original_destination_addr;
