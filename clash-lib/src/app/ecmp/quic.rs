//! One lease per physical QUIC connection. Probes stop at the transport
//! handshake, before protocol authentication, stream creation or cache insertion.
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Weak},
    time::Duration,
};

use async_trait::async_trait;
use quinn::ConnectionError;
pub(crate) use super::quic_runtime::QuicSocket;
use tokio::time::{Instant, timeout, timeout_at};

use super::{
    connector::{MIN_FALLBACK_BUDGET, PREFERRED_CONNECT_TIMEOUT},
    dial::{
        PreferredLeaseOutcome, acquire_preferred_lease,
        classify_path_error_feedback, is_remote_refused,
        maybe_refresh_scope_for_resolved_ips, precheck_preferred_dial,
    },
    pool::{EcmpPortLease, EcmpTarget, PortFeedback},
    probe::{PROBE_CONNECT_TIMEOUT, ProbeOutcome, classify_probe_error},
    scope::{
        BusinessScope, PoolScope, resolve_business_scope_ref, resolve_target_ips,
    },
    stats::{BusinessOutcome, FallbackReason},
};
use crate::{
    app::{dns::ThreadSafeDNSResolver, net::OutboundInterface},
    proxy::{
        DialWithConnector,
        utils::{HandshakeMetrics, RemoteConnector, bind_quic_socket, is_local_bind_conflict},
    },
    session::Session,
};

pub(crate) trait QuicDial: DialWithConnector + Send + Sync + 'static {
    type Transport: Send;

    /// Always wait for the authenticated handshake, even with a 0-RTT ticket.
    fn handshake(
        &self, socket: QuicSocket, dst: SocketAddr,
    ) -> impl Future<Output = io::Result<(Self::Transport, HandshakeMetrics)>> + Send;

    fn close_probe(transport: Self::Transport);

    fn ecmp_target(&self) -> Option<&Arc<EcmpTarget>> {
        self.dialer_connector()?.ecmp_target()
    }

    fn active_ecmp_target(&self) -> Option<&Arc<EcmpTarget>> {
        self.ecmp_target().filter(|target| target.is_enabled())
    }
}

#[async_trait]
pub(super) trait QuicProbe: Send + Sync {
    async fn probe(
        &self, socket: QuicSocket, dst: SocketAddr,
    ) -> io::Result<HandshakeMetrics>;
}

#[async_trait]
impl<H: QuicDial> QuicProbe for H {
    async fn probe(
        &self, socket: QuicSocket, dst: SocketAddr,
    ) -> io::Result<HandshakeMetrics> {
        let (transport, metrics) = self.handshake(socket, dst).await?;
        H::close_probe(transport);
        Ok(metrics)
    }
}

// The handler owns the target through its connector. A weak back reference
// lets probes reuse its TLS configuration without retaining removed providers.
pub(crate) fn attach_quic_handler<H: QuicDial>(handler: H) -> Arc<H> {
    let handler = Arc::new(handler);
    if let Some(target) = handler.dialer_connector()
        .and_then(RemoteConnector::ecmp_target)
    {
        let probe = Arc::downgrade(&handler);
        assert!(target.quic.set(probe).is_ok());
    }
    handler
}

pub(super) async fn probe_quic_port(
    target: &EcmpTarget,
    scope: &PoolScope,
    port: u16,
    iface: Option<&OutboundInterface>,
    disable_autoflowlabel: bool,
) -> ProbeOutcome {
    let Some(handler) = target.quic.get().and_then(Weak::upgrade) else {
        return ProbeOutcome::Failed;
    };
    let socket = match bind_quic_socket(
        SocketAddr::new(scope.local_ip, port), iface, disable_autoflowlabel,
        #[cfg(target_os = "linux")]
        scope.so_mark,
    ) {
        Ok(socket) => socket,
        Err(err) => return classify_probe_error(&err),
    };
    let pin = target.guard.pin_driver(scope.dst_addr.is_ipv6(), port);
    let socket = QuicSocket::new(socket, Some(pin));
    match timeout(PROBE_CONNECT_TIMEOUT, handler.probe(socket, scope.dst_addr)).await {
        Ok(Ok(metrics)) if metrics.rtt_ms > 0.0 => ProbeOutcome::Connected(metrics),
        Ok(Ok(_)) => ProbeOutcome::Failed,
        Ok(Err(err)) => classify_probe_error(&err),
        Err(_) => ProbeOutcome::Timeout,
    }
}

pub(crate) fn metrics(rtt: Duration, lost_packets: u64) -> HandshakeMetrics {
    HandshakeMetrics {
        rtt_ms: rtt.as_secs_f64() * 1000.0,
        retransmitted: lost_packets > 0,
    }
}

// QUIC TLS alerts occupy the CRYPTO_ERROR range. Retrying the same
// credentials on a different source port cannot fix authentication.
pub(crate) fn connection_error(err: ConnectionError) -> io::Error {
    match &err {
        ConnectionError::TransportError(e) if (0x100..=0x1ff).contains(&u64::from(e.code)) =>
            io::Error::new(io::ErrorKind::PermissionDenied, err),
        ConnectionError::TransportError(_) => io::Error::other(err),
        ConnectionError::VersionMismatch =>
            io::Error::new(io::ErrorKind::InvalidData, err),
        _ => err.into(),
    }
}

fn terminal(err: &io::Error) -> bool {
    is_remote_refused(err) || matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput
            | io::ErrorKind::InvalidData | io::ErrorKind::ConnectionAborted
    )
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

struct Route<'a> {
    dst: SocketAddr,
    iface: Option<&'a Arc<OutboundInterface>>,
    scope: Option<BusinessScope>,
    #[cfg(target_os = "linux")]
    mark: Option<u32>,
}

impl<'a> Route<'a> {
    fn new(target: &EcmpTarget, sess: &'a Session, dst: SocketAddr) -> Self {
        let iface = sess.iface.as_ref()
            .filter(|_| !dst.ip().is_loopback() && !cfg!(target_os = "android"));
        let scope = resolve_business_scope_ref(
            target.local_ip_cache(), dst, iface,
            #[cfg(target_os = "linux")]
            sess.so_mark,
        ).ok();
        Self {
            dst, iface, scope,
            #[cfg(target_os = "linux")]
            mark: sess.so_mark,
        }
    }

    fn bind(&self, target: &EcmpTarget, local: SocketAddr) -> io::Result<QuicSocket> {
        let socket = bind_quic_socket(
            local, self.iface.map(Arc::as_ref), target.config.disable_ipv6_autoflowlabel,
            #[cfg(target_os = "linux")]
            self.mark,
        )?;
        let pin = (local.port() != 0)
            .then(|| target.guard.pin_driver(local.is_ipv6(), local.port()));
        Ok(QuicSocket::new(socket, pin))
    }
}

enum Preferred<T> {
    Connected(T, EcmpPortLease),
    Ordinary(BusinessOutcome),
    Refused(io::Error),
}

async fn preferred<H: QuicDial>(
    handler: &H, target: &Arc<EcmpTarget>, route: &Route<'_>, deadline: Instant,
) -> io::Result<Preferred<H::Transport>> {
    use BusinessOutcome::Fallback;
    use Preferred::Ordinary;

    if let Some(outcome) = precheck_preferred_dial(target, route.dst.is_ipv6()) {
        return Ok(Ordinary(outcome));
    }
    let wait = (remaining(deadline) / 2).min(PREFERRED_CONNECT_TIMEOUT);
    let Some(scope) = route.scope.as_ref().filter(|_| wait >= MIN_FALLBACK_BUDGET) else {
        return Ok(Ordinary(Fallback(FallbackReason::Inactive)));
    };
    let mut lease = match acquire_preferred_lease(target, scope) {
        PreferredLeaseOutcome::Fallback(outcome) => return Ok(Ordinary(outcome)),
        PreferredLeaseOutcome::Leased(lease) => lease,
    };
    let socket = match route.bind(target, SocketAddr::new(scope.local_ip, lease.port())) {
        Ok(socket) => socket,
        Err(err) if is_local_bind_conflict(&err) => {
            lease.feedback(PortFeedback::BindConflict);
            return Ok(Ordinary(Fallback(FallbackReason::BindError)));
        }
        Err(err) => {
            lease.commit_quic(false);
            return Err(err);
        }
    };
    let result = timeout(wait, handler.handshake(socket, route.dst)).await
        .unwrap_or_else(|elapsed| Err(elapsed.into()));
    match result {
        Ok((transport, metrics)) => {
            lease.feedback(PortFeedback::Connected(Some(metrics)));
            // The protocol commits issued after any required authentication.
            Ok(Preferred::Connected(transport, lease))
        }
        Err(err) if terminal(&err) => {
            lease.feedback(PortFeedback::TargetRejected);
            if is_remote_refused(&err) {
                return Ok(Preferred::Refused(err));
            }
            lease.commit_quic(false);
            Err(err)
        }
        Err(err) => {
            lease.feedback(classify_path_error_feedback(&err));
            if remaining(deadline) < MIN_FALLBACK_BUDGET {
                lease.commit_quic(false);
                return Err(err);
            }
            Ok(Ordinary(Fallback(FallbackReason::ConnectError)))
        }
    }
}

async fn ordinary<H: QuicDial>(
    handler: &H, target: &EcmpTarget, route: &Route<'_>, deadline: Instant,
) -> io::Result<H::Transport> {
    let any = if route.dst.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    // The first ordinary dial may be the only attempt for short TUIC budgets.
    if remaining(deadline).is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let socket = route.bind(target, any)?;
    let generation = target.current_scope_gen();
    let result = timeout_at(deadline, handler.handshake(socket, route.dst)).await
        .unwrap_or_else(|elapsed| Err(elapsed.into()));
    if let Some(scope) = &route.scope {
        let m = result.as_ref().map(|(_, m)| *m).unwrap_or_default();
        target.record_ordinary_handshake(
            generation, scope, m.rtt_ms, m.retransmitted, result.is_ok(),
        );
    }
    result.map(|(transport, _)| transport)
}

/// One deadline includes reconnect queuing, DNS, preferred and ordinary dials.
pub(crate) async fn dial<H: QuicDial>(
    handler: &H,
    target: &Arc<EcmpTarget>,
    sess: &Session,
    resolver: &ThreadSafeDNSResolver,
    deadline: Instant,
) -> io::Result<(H::Transport, Option<EcmpPortLease>)> {
    let ips = timeout_at(
        deadline, resolve_target_ips(resolver, &target.server, target.config.ip_version),
    ).await??;
    maybe_refresh_scope_for_resolved_ips(target, &ips);
    let mut candidates = [ips.v4, ips.v6];
    if target.scope_is_ipv6() {
        candidates.swap(0, 1);
    }
    let mut routes = candidates.into_iter().flatten()
        .map(|ip| Route::new(target, sess, SocketAddr::new(ip, target.port)));
    let mut first = routes.next().ok_or_else(|| io::Error::other("no QUIC address"))?;
    // Route lookup can fail on a single-stack host with dual-stack DNS.
    // Leave the full budget for the usable family in that case.
    let mut second = routes.next().filter(|route| route.scope.is_some());
    if first.scope.is_none() && let Some(other) = second.take() {
        first = other;
    }
    let outcome = match preferred(handler, target, &first, deadline).await? {
        Preferred::Connected(transport, lease) => return Ok((transport, Some(lease))),
        Preferred::Ordinary(outcome) => outcome,
        Preferred::Refused(err) => {
            // A refusal rules out this address, not the other family.
            let Some(other) = second.take()
                .filter(|_| remaining(deadline) >= MIN_FALLBACK_BUDGET)
            else {
                target.commit_business_outcome(BusinessOutcome::PreferredFailed);
                return Err(err);
            };
            first = other;
            BusinessOutcome::Fallback(FallbackReason::ConnectError)
        }
    };
    let left = remaining(deadline);
    let first_end = if second.is_some() && left >= 2 * MIN_FALLBACK_BUDGET {
        deadline - left / 2
    } else {
        deadline
    };
    let mut result = ordinary(handler, target, &first, first_end).await;
    if let Err(err) = &result
        && (!terminal(err) || is_remote_refused(err))
        && let Some(other) = second
        && remaining(deadline) >= MIN_FALLBACK_BUDGET
    {
        result = ordinary(handler, target, &other, deadline).await;
    }
    target.commit_business_outcome(outcome);
    result.map(|transport| (transport, None))
}

#[cfg(test)]
pub(crate) fn test_connector(dst: SocketAddr, start: u16) -> (Arc<RemoteConnector>, u16) {
    use std::net::UdpSocket;
    use super::{
        EcmpConnector, EcmpManager, EcmpOption, GlobalEcmpConfig,
        scope::resolve_business_scope,
    };

    let manager = EcmpManager::new(GlobalEcmpConfig::default());
    use super::config::QUIC_PLAN;
    let config = EcmpOption::default()
        .resolve_with_plan(&manager.global_cfg, QUIC_PLAN).unwrap();
    let target = manager.create_target_with_resolved(
        "local".into(), dst.ip().to_string(), dst.port(), config,
    );
    let scope = resolve_business_scope(
        target.local_ip_cache(), dst, None,
        #[cfg(target_os = "linux")]
        None,
    ).unwrap();
    target.ensure_scope(scope);
    let port = (start..=start + 100)
        .find(|&p| UdpSocket::bind((dst.ip(), p)).is_ok()).unwrap();
    target.seed_ready_port(port, 20.0);
    (Arc::new(RemoteConnector::Ecmp(EcmpConnector::new(target))), port)
}
