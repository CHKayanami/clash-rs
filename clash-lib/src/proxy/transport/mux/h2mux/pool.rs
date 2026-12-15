use parking_lot::RwLock;
use std::{
    future::Future,
    time::Duration,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{sync::Mutex, time::timeout};
use tracing::{debug, warn};

use super::{
    datagram::H2MuxDatagram,
    session::{H2MuxSession, OpenPressure, StreamLease},
};
use crate::{
    proxy::{AnyStream, transport::mux::MuxOption, utils::dial_trace::PooledRoute},
    session::SocksAddr,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_REUSE_FAILURES: usize = 2;

pub(super) struct PoolInner {
    opt: MuxOption,
    sessions: RwLock<Vec<Arc<H2MuxSession>>>,
    connecting: Mutex<()>,
    keep_idle: Arc<AtomicBool>,
}

impl PoolInner {
    pub(super) fn remove_session(&self, target: &Arc<H2MuxSession>) {
        let mut sessions = self.sessions.write();
        sessions.retain(|s| !Arc::ptr_eq(s, target) && !s.is_closed());
    }

    fn prune_idle(&self, all: bool) {
        let mut to_close = Vec::new();
        {
            let mut sessions = self.sessions.write();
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
        for session in to_close {
            session.begin_graceful_close();
        }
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
                connecting: Mutex::new(()),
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

    #[cfg(test)]
    pub(crate) fn session_count_for_test(&self) -> usize {
        self.inner.sessions.read().len()
    }

    #[cfg(test)]
    pub(super) fn sessions_for_test(&self) -> Vec<Arc<H2MuxSession>> {
        self.inner.sessions.read().clone()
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

    fn choose_session(
        &self,
        blocked: &[Arc<H2MuxSession>],
        prefer_new: bool,
    ) -> (Option<Arc<H2MuxSession>>, bool) {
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
            if best.is_none_or(|(_, waiting, min)| (pressure, active) < (waiting, min)) {
                best = Some((session, pressure, active));
            }
        }
        let create = live_count < max_conns && (prefer_new
            || best.is_none_or(|(_, pressure, active)| {
                pressure == OpenPressure::Saturated || active >= min_streams
            }));
        let best = best.map(|(session, _, _)| session.clone());
        drop(sessions);
        if prune { self.inner.prune_idle(false); }
        (best, create)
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
        loop {
            let (existing, should_create) = self.choose_session(blocked, prefer_new);
            let candidate = if should_create {
                // Only new connections wait on this lock. If another dial is
                // already in progress, an available carrier can be reused.
                let creation_guard = match self.inner.connecting.try_lock() {
                    Ok(guard) => Some(guard),
                    Err(_) if existing.is_some() && !prefer_new => None,
                    Err(_) => Some(self.inner.connecting.lock().await),
                };
                if let Some(_creation_guard) = creation_guard {
                    let (existing, should_create) = self.choose_session(blocked, prefer_new);
                    if should_create {
                        debug!("dialing new carrier connection for h2mux session");
                        let session = timeout(CONNECT_TIMEOUT, async {
                            let (carrier, route) = PooledRoute::dial(dial_carrier()).await?;
                            H2MuxSession::new_managed(
                                carrier,
                                self.inner.opt.clone(),
                                self.inner.keep_idle.clone(),
                                Arc::downgrade(&self.inner),
                                route,
                            ).await
                        }).await.map_err(|_| io::Error::new(
                            io::ErrorKind::TimedOut, "h2mux carrier setup timed out",
                        ))??;
                        let lease = session.reserve_stream()?;
                        self.inner.sessions.write().push(session.clone());
                        return Ok((session, lease, true));
                    }
                    existing
                } else {
                    existing
                }
            } else {
                existing
            };
            let Some(session) = candidate else {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "h2mux connection and stream limits reached",
                ));
            };
            match session.reserve_stream() {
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
                .acquire_session(&blocked, prefer_new, &dial_carrier).await?;
            let result = session
                .open_stream_with_lease(destination, is_udp, lease).await;
            match session.route.finish(result) {
                Ok(stream) => return Ok(stream),
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => return Err(e),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if fresh || prefer_new { return Err(e); }
                    blocked.push(session);
                }
                Err(e) => {
                    warn!("h2mux open_stream failed: {e}");
                    session.retire();
                    self.inner.remove_session(&session);
                    if fresh || prefer_new { return Err(e); }
                }
            }
            failures += 1;
        }
    }
}
