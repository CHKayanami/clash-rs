use crate::tcp_owners::TcpLease;
use std::net::SocketAddr;

/// Keep this session alive with the accepted TCP stream. Dropping it releases
/// the owner's claim on the proxy route after a short ACK grace period.
#[must_use]
#[derive(Debug)]
pub struct EbpfSession {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub(crate) _lease: TcpLease,
    pub protocol: TransportProtocol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}
