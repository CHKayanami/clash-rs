mod opening;

use bytes::Bytes;
use opening::{MAX_OPENING, Openers};
use std::{
    io,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    runtime::Handle,
    time::{sleep, timeout},
};
use tokio_util::task::AbortOnDropHandle;

use super::{
    padding::PaddingStream,
    pool::PoolInner,
    protocol::{SessionRequest, StreamRequest, build_h2_connect_request},
    stream::H2MuxStream,
};
use crate::{
    common::errors::map_io_error,
    proxy::{
        AnyStream, utils::dial_trace::PooledRoute,
        transport::{
            h2_common::{ConnectionDriver, ConnectionState, client_builder},
            mux::MuxOption,
        },
    },
    session::SocksAddr,
};

const H2MUX_CLOSING_BIT: usize = 1usize << (usize::BITS - 1);
const OPEN_TIMEOUT: Duration = Duration::from_millis(100);
const KEEP_ALIVE: Duration = Duration::from_secs(30);
const IDLE_INTERVAL: Duration = Duration::from_secs(60);
const H2MUX_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum OpenPressure {
    Ready,
    Opening,
    Saturated,
}

pub struct StreamLease {
    session: Arc<H2MuxSession>,
}

impl Drop for StreamLease {
    fn drop(&mut self) {
        self.session.release_lease();
    }
}

pub struct H2MuxSession {
    pub(super) route: PooledRoute,
    openers: Openers,
    used: AtomicBool,
    _idle_task: AbortOnDropHandle<()>,
    active_streams: AtomicUsize,
    driver_state: Arc<ConnectionState>,
    keep_idle: Arc<AtomicBool>,
    pool: Weak<PoolInner>,
    runtime: Handle,
    drain_timeout_ms: AtomicU64,
    max_streams: usize,
}

impl H2MuxSession {
    #[cfg(test)]
    pub async fn new(
        carrier: AnyStream,
        opt: MuxOption,
    ) -> io::Result<Arc<Self>> {
        Self::new_managed(
            carrier,
            opt,
            Arc::new(AtomicBool::new(true)),
            Weak::new(),
            PooledRoute::default(),
        )
        .await
    }

    pub(super) async fn new_managed(
        mut carrier: AnyStream,
        opt: MuxOption,
        keep_idle: Arc<AtomicBool>,
        pool: Weak<PoolInner>,
        route: PooledRoute,
    ) -> io::Result<Arc<Self>> {
        // Send sing-box session request header over raw carrier stream
        let session_req = SessionRequest::new_h2mux(opt.padding);
        session_req.write(&mut carrier).await?;
        if opt.padding {
            carrier = AnyStream::new(PaddingStream::new(carrier));
        }

        let mut builder = client_builder();
        builder.initial_window_size(4 * 1024 * 1024);
        builder.initial_connection_window_size(16 * 1024 * 1024);
        // Wait for peer SETTINGS before admitting concurrent requests.
        builder.initial_max_send_streams(0);

        let (send_request, connection) =
            builder.handshake(carrier).await.map_err(map_io_error)?;

        let driver = ConnectionDriver::spawn(connection, Some(KEEP_ALIVE));
        let driver_state = driver.state();

        driver_state.initialized().await?;

        Ok(Arc::new_cyclic(|weak| Self {
            route,
            openers: Openers::new(driver, send_request),
            used: AtomicBool::new(true),
            _idle_task: Self::watch_idle(weak.clone()),
            active_streams: AtomicUsize::new(0),
            driver_state,
            keep_idle,
            pool,
            runtime: Handle::current(),
            drain_timeout_ms: AtomicU64::new(
                H2MUX_DRAIN_TIMEOUT.as_millis() as u64,
            ),
            max_streams: opt.max_streams,
        }))
    }

    // Two consecutive idle samples avoid a timer reset on every short stream.
    fn watch_idle(weak: Weak<Self>) -> AbortOnDropHandle<()> {
        AbortOnDropHandle::new(Handle::current().spawn(async move {
            loop {
                sleep(IDLE_INTERVAL).await;
                let Some(session) = weak.upgrade() else { break; };
                if session.is_closed() {
                    if let Some(pool) = session.pool.upgrade() {
                        pool.remove_session(&session);
                    }
                    break;
                }
                if !session.used.swap(false, Ordering::Relaxed)
                    && session.try_claim_idle_close()
                {
                    if let Some(pool) = session.pool.upgrade() {
                        pool.remove_session(&session);
                    }
                    session.begin_graceful_close();
                    break;
                }
            }
        }))
    }

    fn drain_timeout(&self) -> Duration {
        Duration::from_millis(self.drain_timeout_ms.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    pub(super) fn set_drain_timeout_for_test(&self, timeout: Duration) {
        self.drain_timeout_ms
            .store(timeout.as_millis().max(1) as u64, Ordering::Relaxed);
    }

    /// Reject new streams but keep driving outstanding leases through GOAWAY.
    pub(super) fn retire(&self) {
        let old = self.active_streams.fetch_or(H2MUX_CLOSING_BIT, Ordering::SeqCst);
        if old == 0 {
            self.begin_graceful_close();
        }
    }

    fn stream_limit(&self) -> usize {
        let peer = self.driver_state.limit();
        if self.max_streams == 0 { peer } else { peer.min(self.max_streams) }
    }

    pub fn is_closing(&self) -> bool {
        (self.active_streams.load(Ordering::Acquire) & H2MUX_CLOSING_BIT) != 0
    }

    pub fn is_closed(&self) -> bool {
        self.is_closing() || self.driver_state.closed()
    }

    #[cfg(test)]
    pub fn active_streams(&self) -> usize {
        self.active_streams.load(Ordering::Acquire) & !H2MUX_CLOSING_BIT
    }

    pub(super) fn open_pressure(&self) -> OpenPressure {
        match self.openers.available() {
            0 => OpenPressure::Saturated,
            MAX_OPENING => OpenPressure::Ready,
            _ => OpenPressure::Opening,
        }
    }

    /// Returns `(active_streams, can_accept_more)` if the session is still open.
    pub(super) fn live_status(&self) -> Option<(usize, bool)> {
        let raw = self.active_streams.load(Ordering::Acquire);
        if (raw & H2MUX_CLOSING_BIT) != 0 || self.driver_state.closed() {
            return None;
        }
        let available = raw < self.stream_limit();
        Some((raw, available))
    }

    #[cfg(test)]
    pub fn is_available(&self) -> bool {
        self.live_status().is_some_and(|(_, available)| available)
    }

    pub(super) fn try_claim_idle_close(&self) -> bool {
        self.active_streams
            .compare_exchange(
                0,
                H2MUX_CLOSING_BIT,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    pub(super) fn begin_graceful_close(&self) {
        self.active_streams
            .fetch_or(H2MUX_CLOSING_BIT, Ordering::SeqCst);
        let Some(mut driver) = self.openers.close() else {
            return;
        };
        let drain_timeout = self.drain_timeout();
        // Do not capture `Arc<H2MuxSession>`: external callers and active
        // `StreamLease`s own session lifetime; the driver task only keeps the
        // HTTP/2 connection running until queued frames flush or drain times out.
        self.runtime.spawn(async move {
            let _ = timeout(drain_timeout, driver.wait()).await;
            drop(driver);
        });
    }

    fn release_lease(self: &Arc<Self>) {
        self.used.store(true, Ordering::Relaxed);
        let keep_idle = self.keep_idle.load(Ordering::SeqCst);
        let mut closed_now = false;
        let mut became_zero = false;
        let _ = self.active_streams.try_update(
            Ordering::SeqCst,
            Ordering::SeqCst,
            |val| {
                let closing = (val & H2MUX_CLOSING_BIT) != 0;
                let count = (val & !H2MUX_CLOSING_BIT).saturating_sub(1);
                let next_closing = closing || (!keep_idle && count == 0);
                closed_now = next_closing && count == 0;
                became_zero = !next_closing && count == 0;
                Some(if next_closing {
                    H2MUX_CLOSING_BIT | count
                } else {
                    count
                })
            },
        );
        if closed_now {
            if let Some(pool) = self.pool.upgrade() {
                pool.remove_session(self);
            }
            self.begin_graceful_close();
        } else if became_zero
            && !self.route.can_keep_idle(self.keep_idle.load(Ordering::SeqCst))
            && self.try_claim_idle_close()
        {
            // Re-check `keep_idle` / `evicted` after publishing zero (SeqCst)
            // so a concurrent `set_keep_idle(false)` or eviction cannot miss.
            if let Some(pool) = self.pool.upgrade() {
                pool.remove_session(self);
            }
            self.begin_graceful_close();
        }
    }

    pub(super) fn reserve_stream(self: &Arc<Self>) -> io::Result<StreamLease> {
        let mut closing = false;
        self.active_streams
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |val| {
                if (val & H2MUX_CLOSING_BIT) != 0 {
                    closing = true;
                    return None;
                }
                if val >= self.stream_limit() {
                    return None;
                }
                val.checked_add(1)
            })
            .map_err(|_| {
                if closing {
                    io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "h2mux session is closing",
                    )
                } else {
                    io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "h2mux stream limit reached",
                    )
                }
            })?;
        Ok(StreamLease {
            session: self.clone(),
        })
    }

    #[cfg(test)]
    pub async fn open_stream(
        self: &Arc<Self>,
        destination: &SocksAddr,
        is_udp: bool,
    ) -> io::Result<AnyStream> {
        let lease = self.reserve_stream()?;
        self.open_stream_with_lease(destination, is_udp, lease).await
    }

    pub(super) async fn open_stream_with_lease(
        self: &Arc<Self>,
        destination: &SocksAddr,
        is_udp: bool,
        lease: StreamLease,
    ) -> io::Result<AnyStream> {
        // Validate the destination before opening an H2 stream. A malformed
        // address is a caller error and must not retire a healthy carrier.
        let request_bytes =
            Bytes::from(StreamRequest::new(destination.clone(), is_udp).encode()?);
        let req = build_h2_connect_request()?;
        let (resp, send_stream) = timeout(OPEN_TIMEOUT, self.open_request(req))
            .await.map_err(|_| io::ErrorKind::WouldBlock)??;
        let stream =
            H2MuxStream::new(resp, send_stream, request_bytes, Some(lease));

        Ok(AnyStream::new(stream))
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
