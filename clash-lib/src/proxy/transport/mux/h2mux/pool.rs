use parking_lot::RwLock;
use std::{
    future::Future,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::time::timeout;
use tracing::{debug, warn};

use super::{
    datagram::H2MuxDatagram,
    session::{H2MuxSession, OpenPressure, StreamLease},
};
use crate::{
    proxy::{
        AnyStream,
        transport::mux::MuxOption,
        utils::{
            dial_coordinator::{AcquireOutcome, DialCoordinator, DialDecision},
            dial_trace::PooledRoute,
        },
    },
    session::SocksAddr,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_REUSE_FAILURES: usize = 2;

#[derive(Clone, Copy)]
struct PoolLimits {
    max_conns: usize,
    min_streams: usize,
    extra_per_dial: usize,
}

struct SessionScan {
    candidate: Option<Arc<H2MuxSession>>,
    should_create: bool,
    live_count: usize,
    prune: bool,
}

pub(super) struct PoolInner {
    opt: MuxOption,
    sessions: RwLock<Vec<Arc<H2MuxSession>>>,
    dials: DialCoordinator,
    keep_idle: Arc<AtomicBool>,
}

impl PoolInner {
    pub(super) fn slots_available(&self, count: usize) {
        self.dials.wake_available(count);
    }

    pub(super) fn slot_released(&self) {
        self.dials.wake_waiter();
    }

    pub(super) fn remove_session(&self, target: &Arc<H2MuxSession>) {
        {
            let mut sessions = self.sessions.write();
            sessions.retain(|s| !Arc::ptr_eq(s, target) && !s.is_closed());
        }
        self.slot_released();
    }

    fn close_sessions(sessions: Vec<Arc<H2MuxSession>>) {
        for session in sessions {
            session.begin_graceful_close();
        }
    }

    fn collect_prunable_locked(
        sessions: &mut Vec<Arc<H2MuxSession>>,
        all: bool,
        to_close: &mut Vec<Arc<H2MuxSession>>,
    ) {
        let mut i = 0;
        while i < sessions.len() {
            if sessions[i].is_closed() {
                sessions.swap_remove(i);
            } else if (all || !sessions[i].route.current())
                && sessions[i].try_claim_idle_close()
            {
                to_close.push(sessions.swap_remove(i));
            } else {
                i += 1;
            }
        }
    }

    fn prune_idle(&self, all: bool) {
        let mut to_close = Vec::new();
        {
            let mut sessions = self.sessions.write();
            Self::collect_prunable_locked(&mut sessions, all, &mut to_close);
        }
        Self::close_sessions(to_close);
    }

    // Caller holds the dial coordination lock during publication. Defer closing
    // evicted sessions until both locks are released.
    fn insert_session(
        &self,
        session: &Arc<H2MuxSession>,
        max_conns: usize,
    ) -> (Option<usize>, Vec<Arc<H2MuxSession>>) {
        let mut to_close = Vec::new();
        let mut sessions = self.sessions.write();
        Self::collect_prunable_locked(&mut sessions, false, &mut to_close);
        let live = sessions
            .iter()
            .filter(|s| s.route.current() && !s.is_closed())
            .count();
        if live >= max_conns || !session.route.current() || session.is_closed() {
            return (None, to_close);
        }
        sessions.push(Arc::clone(session));
        (Some(live + 1), to_close)
    }
}

impl Drop for PoolInner {
    fn drop(&mut self) {
        self.keep_idle.store(false, Ordering::SeqCst);
        let sessions = std::mem::take(self.sessions.get_mut());
        for session in sessions {
            if session.try_claim_idle_close() {
                session.begin_graceful_close();
            }
        }
    }
}

pub struct H2MuxPool {
    inner: Arc<PoolInner>,
}

impl Drop for H2MuxPool {
    fn drop(&mut self) {
        self.inner.keep_idle.store(false, Ordering::SeqCst);
        self.inner.prune_idle(true);
    }
}

impl H2MuxPool {
    pub fn new(opt: MuxOption) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(PoolInner {
                opt,
                sessions: RwLock::new(Vec::new()),
                dials: DialCoordinator::default(),
                keep_idle: Arc::new(AtomicBool::new(true)),
            }),
        })
    }

    pub fn supports_udp(&self) -> bool {
        !self.inner.opt.only_tcp
    }

    pub fn set_keep_idle(&self, keep: bool) {
        self.inner.keep_idle.store(keep, Ordering::SeqCst);
        if !keep {
            self.close_idle_connections();
        }
    }

    pub fn close_idle_connections(&self) {
        self.inner.prune_idle(true);
    }

    pub fn prune_stale_idle_connections(&self) {
        self.inner.prune_idle(false);
    }

    #[cfg(test)]
    pub(crate) fn session_count_for_test(&self) -> usize {
        self.inner.sessions.read().len()
    }

    #[cfg(test)]
    pub(super) fn sessions_for_test(&self) -> Vec<Arc<H2MuxSession>> {
        self.inner.sessions.read().clone()
    }

    #[cfg(test)]
    pub(super) fn dial_in_flight_for_test(&self) -> usize {
        self.inner.dials.in_flight()
    }

    #[cfg(test)]
    pub(super) fn dial_waiters_for_test(&self) -> usize {
        self.inner.dials.waiters()
    }

    pub async fn open_datagram<F, Fut>(
        &self,
        destination: &SocksAddr,
        dial_carrier: F,
    ) -> io::Result<H2MuxDatagram>
    where
        F: Fn() -> Fut + Send + Sync,
        Fut: Future<Output = io::Result<AnyStream>> + Send,
    {
        if !self.supports_udp() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "h2mux UDP disabled by only-tcp",
            ));
        }
        let stream = self.open_stream(destination, true, dial_carrier).await?;
        Ok(H2MuxDatagram::new(stream))
    }

    fn pool_limits(&self) -> PoolLimits {
        let opt = &self.inner.opt;
        let streams_only = opt.max_connections == 0 && opt.max_streams > 0;
        let max_conns = if streams_only {
            usize::MAX
        } else if opt.max_connections == 0 {
            4
        } else {
            opt.max_connections
        };
        let min_streams = if streams_only {
            opt.max_streams
        } else if opt.min_streams == 0 {
            4
        } else {
            opt.min_streams
        };
        // Bound the estimated per-dial capacity by the configured local
        // max_streams hard cap so a low max_streams (e.g. 1) does not stall
        // concurrent dials behind an inflated default min_streams.
        let dial_capacity = if opt.max_streams == 0 {
            min_streams
        } else {
            min_streams.min(opt.max_streams)
        };
        PoolLimits {
            max_conns,
            min_streams,
            extra_per_dial: dial_capacity.saturating_sub(1),
        }
    }

    fn scan_sessions(
        &self,
        blocked: &[Arc<H2MuxSession>],
        prefer_new: bool,
        limits: PoolLimits,
    ) -> SessionScan {
        let sessions = self.inner.sessions.read();
        let mut live_count = 0;
        let mut prune = false;
        let mut best: Option<(&Arc<H2MuxSession>, OpenPressure, usize)> = None;
        for session in sessions.iter() {
            let Some((active, available)) = session.live_status() else {
                prune = true;
                continue;
            };
            if !session.route.current() {
                prune |= active == 0;
                continue;
            }
            live_count += 1;
            if !available || blocked.iter().any(|s| Arc::ptr_eq(s, session)) {
                continue;
            }
            let pressure = session.open_pressure();
            if best.is_none_or(|(_, waiting, min)| {
                (pressure, active) < (waiting, min)
            }) {
                best = Some((session, pressure, active));
            }
        }
        let should_create = live_count < limits.max_conns
            && (prefer_new
                || best.is_none_or(|(_, pressure, active)| {
                    pressure == OpenPressure::Saturated
                        || active >= limits.min_streams
                }));
        let candidate = best.map(|(session, _, _)| session.clone());
        SessionScan {
            candidate,
            should_create,
            live_count,
            prune,
        }
    }

    async fn acquire_session<F, Fut>(
        &self,
        blocked: &[Arc<H2MuxSession>],
        prefer_new: bool,
        dial_carrier: &F,
    ) -> io::Result<(Arc<H2MuxSession>, StreamLease, bool)>
    where
        F: Fn() -> Fut + Send + Sync,
        Fut: Future<Output = io::Result<AnyStream>> + Send,
    {
        let limits = self.pool_limits();

        loop {
            let outcome = self
                .inner
                .dials
                .acquire(
                    limits.extra_per_dial,
                    || {
                        let scan = self.scan_sessions(blocked, prefer_new, limits);
                        if scan.prune {
                            self.inner.prune_idle(false);
                        }
                        if !scan.should_create {
                            scan.candidate
                        } else {
                            None
                        }
                    },
                    |admission| {
                        let scan = self.scan_sessions(blocked, prefer_new, limits);
                        let mut to_close = Vec::new();
                        if scan.prune {
                            let mut sessions = self.inner.sessions.write();
                            PoolInner::collect_prunable_locked(
                                &mut sessions,
                                false,
                                &mut to_close,
                            );
                        }

                        let decision = if !scan.should_create {
                            if let Some(session) = scan.candidate {
                                DialDecision::Ready(session)
                            } else if admission.in_flight() > 0 {
                                DialDecision::Wait
                            } else {
                                DialDecision::Exhausted(io::Error::new(
                                    io::ErrorKind::WouldBlock,
                                    "h2mux connection and stream limits reached",
                                ))
                            }
                        } else if admission.should_dial(
                            scan.live_count,
                            limits.max_conns,
                            limits.extra_per_dial,
                        ) {
                            DialDecision::Dial
                        } else if !prefer_new
                            && let Some(session) = scan.candidate
                        {
                            // Another dial already covers demand or fills the
                            // pool cap; reuse the warm session without waiting.
                            DialDecision::Ready(session)
                        } else {
                            // `should_create` guarantees `live_count < max_conns`,
                            // so `should_dial == false` implies `in_flight > 0`.
                            DialDecision::Wait
                        };
                        (decision, to_close)
                    },
                    PoolInner::close_sessions,
                )
                .await?;

            match outcome {
                AcquireOutcome::Ready(session) => match session.reserve_stream() {
                    Ok(lease) => return Ok((session, lease, false)),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::ConnectionAborted
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e),
                },
                AcquireOutcome::Dial(permit) => {
                    debug!("dialing new carrier connection for h2mux session");
                    let session = timeout(CONNECT_TIMEOUT, async {
                        let (carrier, route) =
                            PooledRoute::dial(dial_carrier()).await?;
                        H2MuxSession::new_managed(
                            carrier,
                            self.inner.opt.clone(),
                            self.inner.keep_idle.clone(),
                            Arc::downgrade(&self.inner),
                            route,
                        )
                        .await
                    })
                    .await
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            "h2mux carrier setup timed out",
                        )
                    })??;
                    let lease = session.reserve_stream()?;
                    let wake_capacity = session.spare_capacity();
                    permit.publish(
                        limits.max_conns,
                        wake_capacity,
                        || self.inner.insert_session(&session, limits.max_conns),
                        |accepted, to_close| {
                            PoolInner::close_sessions(to_close);
                            if accepted.is_none() {
                                session.retire();
                            }
                        },
                    );
                    return Ok((session, lease, true));
                }
            }
        }
    }

    pub async fn open_stream<F, Fut>(
        &self,
        destination: &SocksAddr,
        is_udp: bool,
        dial_carrier: F,
    ) -> io::Result<AnyStream>
    where
        F: Fn() -> Fut + Send + Sync,
        Fut: Future<Output = io::Result<AnyStream>> + Send,
    {
        let mut blocked = Vec::new();
        let mut failures = 0;
        loop {
            let prefer_new = failures >= MAX_REUSE_FAILURES;
            let (session, lease, fresh) = self
                .acquire_session(&blocked, prefer_new, &dial_carrier)
                .await?;
            let result = session
                .open_stream_with_lease(destination, is_udp, lease)
                .await;
            match session.route.finish(result) {
                Ok(stream) => return Ok(stream),
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => return Err(e),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if fresh || prefer_new {
                        return Err(e);
                    }
                    blocked.push(session);
                }
                Err(e) => {
                    warn!("h2mux open_stream failed: {e}");
                    session.retire();
                    self.inner.remove_session(&session);
                    if fresh || prefer_new {
                        return Err(e);
                    }
                }
            }
            failures += 1;
        }
    }
}
