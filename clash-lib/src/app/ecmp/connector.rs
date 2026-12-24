use std::{
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tracing::{debug, trace};

use super::{
    config::EcmpMode,
    pool::{AcquireAttempt, EcmpPortLease, EcmpTarget, PortFeedback},
    scope::{PoolScope, resolve_business_scope, resolve_target_ips},
    stats::{BusinessOutcome, FallbackReason},
};
use crate::{
    app::{dns::ThreadSafeDNSResolver, net::OutboundInterface},
    proxy::{
        AnyOutboundDatagram, AnyStream, ProxyStream,
        utils::{
            DirectConnector, is_local_bind_conflict, new_tcp_stream_with_metrics,
            race_happy_eyeballs_result,
        },
    },
    session::SocksAddr,
};

const BUSINESS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap preferred-port handshake attempt so a blackholed ECMP path leaves
/// ample budget for an immediate ordinary-port fallback within the shared 10s
/// connection timeout.
pub(super) const PREFERRED_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const MIN_FALLBACK_BUDGET: Duration = Duration::from_millis(250);

/// Outbound TCP stream wrapped with an ECMP source port lease.
///
/// Field declaration order guarantees `inner` is dropped (closing the OS socket
/// fd) *before* `_lease` drops to release `LocalPortGuard` and restore the port.
/// Preferred-port dials always use a standard TCP handshake (not TFO) so the
/// handshake is verified complete before committing `issued` or winning Happy
/// Eyeballs racing.
pub struct EcmpTrackedStream {
    inner: TcpStream,
    _lease: EcmpPortLease,
}

impl fmt::Debug for EcmpTrackedStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcmpTrackedStream")
            .field("local_port", &self._lease.port())
            .field("dst", &self._lease.dst_addr())
            .finish()
    }
}

impl EcmpTrackedStream {
    fn from_any_stream(stream: AnyStream, lease: EcmpPortLease) -> AnyStream {
        match stream {
            AnyStream::Tcp(tcp) => AnyStream::new(Self {
                inner: tcp,
                _lease: lease,
            }),
            other => other,
        }
    }
}

impl AsyncRead for EcmpTrackedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for EcmpTrackedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl ProxyStream for EcmpTrackedStream {
    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn underlying_socket(&mut self) -> Option<&mut TcpStream> {
        Some(&mut self.inner)
    }
}

pub(super) fn is_remote_refused(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    )
}

struct EndpointSuccess {
    stream: AnyStream,
    outcome: BusinessOutcome,
}

struct EndpointError {
    err: io::Error,
    outcome: BusinessOutcome,
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.err.fmt(f)
    }
}

enum PreferredDial {
    Connected(EndpointSuccess),
    TerminalError(EndpointError),
    Fallback(BusinessOutcome, Option<PoolScope>),
}

#[derive(Debug, Clone)]
pub struct EcmpConnector {
    target: Arc<EcmpTarget>,
}

impl EcmpConnector {
    pub fn new(target: Arc<EcmpTarget>) -> Self {
        Self { target }
    }

    pub fn target(&self) -> &Arc<EcmpTarget> {
        &self.target
    }

    pub fn pool_key(&self) -> usize {
        Arc::as_ptr(&self.target) as usize
    }

    pub async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        tfo: bool,
        iface: Option<&Arc<OutboundInterface>>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ) -> io::Result<AnyStream> {
        // Bypass ECMP directly when this target is disabled or when a protocol
        // (e.g., XHTTP separate download server) dials a different endpoint.
        if !self.target.is_enabled()
            || port != self.target.port
            || address != self.target.server
        {
            return DirectConnector
                .connect_stream(
                    resolver,
                    address,
                    port,
                    tfo,
                    iface,
                    #[cfg(target_os = "linux")]
                    so_mark,
                )
                .await;
        }

        let (primary, secondary) = self.resolve_endpoints(&resolver, address, port).await?;

        let result = race_happy_eyeballs_result(primary, secondary, |dst_addr| {
            self.dial_endpoint_with_timeouts(
                dst_addr,
                tfo,
                iface,
                BUSINESS_CONNECT_TIMEOUT,
                PREFERRED_CONNECT_TIMEOUT,
                #[cfg(target_os = "linux")]
                so_mark,
            )
        })
        .await;

        // Commit exactly one terminal business outcome for the winning or final
        // attempt so cancelled Happy Eyeballs branches never double-count stats.
        match result {
            Ok(success) => {
                self.target.commit_business_outcome(success.outcome);
                Ok(success.stream)
            }
            Err(failure) => {
                self.target.commit_business_outcome(failure.outcome);
                Err(failure.err)
            }
        }
    }

    pub async fn connect_datagram(
        &self,
        resolver: ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&Arc<OutboundInterface>>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ) -> io::Result<AnyOutboundDatagram> {
        DirectConnector
            .connect_datagram(
                resolver,
                src,
                destination,
                iface,
                #[cfg(target_os = "linux")]
                so_mark,
            )
            .await
    }

    /// Resolve destination endpoints via the shared DNS helper while preserving
    /// standard IPv6-first Happy Eyeballs order in `observe` mode.
    async fn resolve_endpoints(
        &self,
        resolver: &ThreadSafeDNSResolver,
        address: &str,
        port: u16,
    ) -> io::Result<(SocketAddr, Option<SocketAddr>)> {
        let resolved =
            resolve_target_ips(resolver, address, self.target.config.ip_version).await?;

        let prefer_v4 = self.target.config.mode == EcmpMode::Live
            && self
                .target
                .current_scope()
                .is_some_and(|s| s.dst_addr.is_ipv4());

        match (prefer_v4, resolved.v4, resolved.v6) {
            (true, Some(v4), Some(v6)) => {
                Ok((SocketAddr::new(v4, port), Some(SocketAddr::new(v6, port))))
            }
            (false, Some(v4), Some(v6)) => {
                Ok((SocketAddr::new(v6, port), Some(SocketAddr::new(v4, port))))
            }
            (_, Some(v4), None) => Ok((SocketAddr::new(v4, port), None)),
            (_, None, Some(v6)) => Ok((SocketAddr::new(v6, port), None)),
            (_, None, None) => {
                Err(io::Error::other(format!("no dns result for {address}")))
            }
        }
    }

    async fn dial_endpoint_with_timeouts(
        &self,
        dst_addr: SocketAddr,
        tfo: bool,
        iface: Option<&Arc<OutboundInterface>>,
        total_timeout: Duration,
        preferred_timeout: Duration,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ) -> Result<EndpointSuccess, EndpointError> {
        let deadline = Instant::now() + total_timeout;

        let (fallback_outcome, resolved_scope) = match self
            .try_dial_preferred(
                dst_addr,
                iface,
                deadline,
                preferred_timeout,
                #[cfg(target_os = "linux")]
                so_mark,
            )
            .await
        {
            PreferredDial::Connected(ok) => return Ok(ok),
            PreferredDial::TerminalError(err) => return Err(err),
            PreferredDial::Fallback(outcome, scope) => (outcome, scope),
        };

        self.dial_ordinary(
            dst_addr,
            tfo,
            iface,
            deadline,
            fallback_outcome,
            resolved_scope,
            #[cfg(target_os = "linux")]
            so_mark,
        )
        .await
    }

    async fn try_dial_preferred(
        &self,
        dst_addr: SocketAddr,
        iface: Option<&Arc<OutboundInterface>>,
        deadline: Instant,
        preferred_timeout: Duration,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ) -> PreferredDial {
        if !self.target.is_enabled() {
            return PreferredDial::Fallback(
                BusinessOutcome::Fallback(FallbackReason::Inactive),
                None,
            );
        }
        if self.target.config.mode == EcmpMode::Observe {
            return PreferredDial::Fallback(BusinessOutcome::ObserveOrdinary, None);
        }
        if !self.target.config.ip_version.allows(dst_addr.is_ipv6()) {
            return PreferredDial::Fallback(
                BusinessOutcome::Fallback(FallbackReason::Inactive),
                None,
            );
        }
        let Ok(scope) = resolve_business_scope(
            self.target.local_ip_cache(),
            dst_addr,
            iface,
            #[cfg(target_os = "linux")]
            so_mark,
        ) else {
            return PreferredDial::Fallback(
                BusinessOutcome::Fallback(FallbackReason::Inactive),
                None,
            );
        };

        let mut lease = match self.target.try_acquire_preferred_port(&scope) {
            AcquireAttempt::NoPort(reason) => {
                return PreferredDial::Fallback(
                    BusinessOutcome::Fallback(reason),
                    Some(scope),
                );
            }
            AcquireAttempt::Leased(lease) => lease,
        };

        // Retry only a local conflict, sharing the original preferred deadline.
        let preferred_end = deadline.min(Instant::now() + preferred_timeout);
        let mut retried = false;
        let result = loop {
            let local_addr = SocketAddr::new(scope.local_ip, lease.port());
            let pref_timeout = preferred_end.saturating_duration_since(Instant::now());

            trace!(
                proxy = %self.target.name,
                dst = %dst_addr,
                src = %local_addr,
                "dialing TCP outbound with ECMP preferred source port"
            );

            // Always use a real TCP 3-way handshake (tfo=false) for preferred-port
            // dials so handshake completion, RTT, and elimination are reliable.
            let result = new_tcp_stream_with_metrics(
                dst_addr,
                Some(local_addr),
                iface.map(Arc::as_ref),
                false,
                pref_timeout,
                self.target.config.disable_ipv6_autoflowlabel,
                #[cfg(target_os = "linux")]
                so_mark,
            )
            .await;
            if !retried && result.as_ref().is_err_and(is_local_bind_conflict)
                && preferred_end.saturating_duration_since(Instant::now()) >= MIN_FALLBACK_BUDGET
                && let AcquireAttempt::Leased(next) =
                    self.target.try_acquire_preferred_port(&scope)
            {
                lease.feedback(PortFeedback::BindConflict);
                lease = next;
                retried = true;
                continue;
            }
            break result;
        };
        match result {
            Ok((stream, metrics)) => {
                lease.feedback(PortFeedback::Connected(metrics));
                PreferredDial::Connected(EndpointSuccess {
                    stream: EcmpTrackedStream::from_any_stream(stream, lease),
                    outcome: BusinessOutcome::PreferredConnected,
                })
            }
            Err(err) if is_local_bind_conflict(&err) => {
                debug!(
                    proxy = %self.target.name,
                    port = lease.port(),
                    "ECMP preferred port bind conflict ({err}), falling back to ephemeral port"
                );
                lease.feedback(PortFeedback::BindConflict);
                PreferredDial::Fallback(
                    BusinessOutcome::Fallback(FallbackReason::BindError),
                    Some(scope),
                )
            }
            Err(err) if is_remote_refused(&err) => {
                debug!(
                    proxy = %self.target.name,
                    port = lease.port(),
                    "ECMP preferred port refused/unreachable ({err}), not retrying"
                );
                lease.feedback(PortFeedback::TargetRejected);
                PreferredDial::TerminalError(EndpointError {
                    err,
                    outcome: BusinessOutcome::PreferredFailed,
                })
            }
            Err(err) => {
                let is_timeout = err.kind() == io::ErrorKind::TimedOut;
                let feedback = if is_timeout {
                    PortFeedback::Timeout
                } else {
                    PortFeedback::PathError
                };
                let can_fallback =
                    deadline.saturating_duration_since(Instant::now()) >= MIN_FALLBACK_BUDGET;
                debug!(
                    proxy = %self.target.name,
                    port = lease.port(),
                    is_timeout,
                    can_fallback,
                    "ECMP preferred port handshake failed ({err}), eliminating port"
                );
                lease.feedback(feedback);
                if !can_fallback {
                    PreferredDial::TerminalError(EndpointError {
                        err,
                        outcome: BusinessOutcome::PreferredFailed,
                    })
                } else {
                    PreferredDial::Fallback(
                        BusinessOutcome::Fallback(FallbackReason::ConnectError),
                        Some(scope),
                    )
                }
            }
        }
    }

    async fn dial_ordinary(
        &self,
        dst_addr: SocketAddr,
        tfo: bool,
        iface: Option<&Arc<OutboundInterface>>,
        deadline: Instant,
        fallback_outcome: BusinessOutcome,
        resolved_scope: Option<PoolScope>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ) -> Result<EndpointSuccess, EndpointError> {
        let fallback_timeout = deadline.saturating_duration_since(Instant::now());
        if fallback_timeout < MIN_FALLBACK_BUDGET {
            return Err(EndpointError {
                err: io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TCP connection budget exhausted before fallback",
                ),
                outcome: fallback_outcome,
            });
        }

        let ordinary_scope = resolved_scope.or_else(|| {
            resolve_business_scope(
                self.target.local_ip_cache(),
                dst_addr,
                iface,
                #[cfg(target_os = "linux")]
                so_mark,
            )
            .ok()
        });
        let ordinary_scope_gen = self.target.current_scope_gen();
        match new_tcp_stream_with_metrics(
            dst_addr,
            None,
            iface.map(Arc::as_ref),
            tfo,
            fallback_timeout,
            self.target.config.disable_ipv6_autoflowlabel,
            #[cfg(target_os = "linux")]
            so_mark,
        )
        .await
        {
            Ok((stream, metrics)) => {
                if let (Some(scope), Some(m)) = (&ordinary_scope, metrics) {
                    self.target.record_ordinary_handshake(
                        ordinary_scope_gen,
                        scope,
                        m.rtt_ms,
                        m.retransmitted,
                        true,
                    );
                } else if tfo && matches!(fallback_outcome, BusinessOutcome::Fallback(_))
                    && let Some(scope) = &ordinary_scope
                {
                    self.target.record_tfo_fallback(ordinary_scope_gen, scope);
                }
                Ok(EndpointSuccess {
                    stream,
                    outcome: fallback_outcome,
                })
            }
            Err(err) => {
                if let Some(scope) = &ordinary_scope {
                    self.target.record_ordinary_handshake(
                        ordinary_scope_gen,
                        scope,
                        0.0,
                        false,
                        false,
                    );
                }
                Err(EndpointError {
                    err,
                    outcome: fallback_outcome,
                })
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn dial_endpoint_for_test(
        &self,
        dst_addr: SocketAddr,
        tfo: bool,
        total_timeout: Duration,
        preferred_timeout: Duration,
    ) -> io::Result<AnyStream> {
        match self
            .dial_endpoint_with_timeouts(
                dst_addr,
                tfo,
                None,
                total_timeout,
                preferred_timeout,
                #[cfg(target_os = "linux")]
                None,
            )
            .await
        {
            Ok(s) => {
                self.target.commit_business_outcome(s.outcome);
                Ok(s.stream)
            }
            Err(e) => {
                self.target.commit_business_outcome(e.outcome);
                Err(e.err)
            }
        }
    }
}
