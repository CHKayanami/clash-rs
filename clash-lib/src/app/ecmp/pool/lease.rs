use std::{net::SocketAddr, sync::Arc};

use super::EcmpTarget;
use super::super::stats::{BusinessOutcome, FallbackReason};
use crate::proxy::utils::HandshakeMetrics;

/// Result of attempting to acquire an immediately usable preferred port for an
/// endpoint dial. Does not commit terminal business counters so Happy Eyeballs
/// racing only records a single terminal outcome for the winning branch.
pub enum AcquireAttempt {
    Leased(EcmpPortLease),
    NoPort(FallbackReason),
}

/// Unified port-level feedback reported by `EcmpConnector` on a leased port.
#[derive(Debug, Clone, Copy)]
pub enum PortFeedback {
    Connected(Option<HandshakeMetrics>),
    BindConflict,
    Timeout,
    PathError,
    TargetRejected,
}

/// RAII lease tying a preferred local source port to a live transport connection.
///
/// Field ordering in `EcmpTrackedStream` ensures the OS socket is closed before
/// this lease drops. Dropping a lease without calling `feedback()` (e.g. when a
/// Happy Eyeballs branch is cancelled) releases `LocalPortGuard` and restores
/// port eligibility without penalizing port quality or distorting business
/// statistics. Only an observed local bind/connect conflict places a business
/// port into cooldown.
pub struct EcmpPortLease {
    pub(super) target: Arc<EcmpTarget>,
    pub(super) scope_gen: u64,
    pub(super) dst_addr: SocketAddr,
    pub(super) port: u16,
    pub(super) resolved: bool,
    pub(super) committed: bool,
}

impl EcmpPortLease {
    #[inline]
    pub fn port(&self) -> u16 {
        self.port
    }

    #[inline]
    pub fn dst_addr(&self) -> SocketAddr {
        self.dst_addr
    }

    /// QUIC can require application authentication after the transport handshake.
    pub(crate) fn commit_quic(&mut self, accepted: bool) {
        if self.committed {
            return;
        }
        self.committed = true;
        self.target.commit_business_outcome(if accepted {
            BusinessOutcome::PreferredConnected
        } else {
            BusinessOutcome::PreferredFailed
        });
    }

    /// Report port-level handshake feedback once for this leased port.
    pub fn feedback(&mut self, feedback: PortFeedback) {
        if self.resolved {
            return;
        }
        self.resolved = true;
        self.target
            .apply_port_feedback(self.scope_gen, self.port, feedback);
    }
}

impl Drop for EcmpPortLease {
    fn drop(&mut self) {
        self.target.release_port_lease(
            self.scope_gen,
            self.dst_addr.is_ipv6(),
            self.port,
        );
    }
}
