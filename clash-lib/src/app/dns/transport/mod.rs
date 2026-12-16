//! Encrypted and pooled DNS transports (DoT / DoH / DoQ / DoH3 / TCP / UDP).

mod body;
mod dial;
mod doh;
mod doh3;
mod doh_message;
mod doq;
mod dot;
mod lifecycle;
mod owned_task;
mod pipelined;
mod pipelined_pool;
mod quic;
mod quic_dialer;
mod quic_proxy;
#[cfg(test)]
pub(crate) mod quic_test_support;
mod retry;
mod session;
mod tcp_pool;
mod tls;
mod udp_pool;

pub use body::{DnsMessageBody, doh_content_length};
pub use dial::DialContext;
pub(super) use doh::DohClient;
pub(super) use doh3::Doh3Client;
pub(super) use doq::DoqClient;
pub(super) use dot::DotPool;
pub use lifecycle::LifecycleSlot;
pub use owned_task::OwnedTask;
pub(super) use tcp_pool::TcpPool;
pub(crate) use tcp_pool::retry_udp_over_tcp;
pub use udp_pool::UdpPool;
pub(crate) use udp_pool::{NETWORK_RETRY_DELAY, SocketFailure, network_error};
