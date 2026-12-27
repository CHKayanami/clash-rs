mod batch;
mod carrier_io;
mod expansion;
use expansion::Expansion;
use carrier_io::OutgoingFrame;
use futures::{Sink, Stream, ready};
use parking_lot::{Mutex, RwLock};
use std::{
    collections::{HashMap, hash_map::Entry},
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    runtime::Handle,
    sync::{
        mpsc::{self, error::TrySendError},
        oneshot,
    },
    time::{Duration, Instant, interval, sleep_until, timeout},
};
use tokio_util::sync::PollSender;
use tracing::debug;

use super::frame::XudpFrame;
use crate::proxy::utils::{
    dial_coordinator::{AcquireOutcome, DialCoordinator, DialDecision},
    lease::{AcquireError, LeaseState, Release},
};
use crate::{
    proxy::{AnyStream, datagram::UdpPacket, utils::dial_trace::PooledRoute},
    session::SocksAddr,
};

const DEFAULT_MAX_CARRIERS: usize = 4;
const DEFAULT_MAX_STREAMS_PER_CARRIER: usize = 256;
const SCALE_OUT_THRESHOLD: usize = 64;
// Allow slightly staggered cold dials to share a burst. A slow dial must
// not hold queued requests indefinitely when a live carrier has room.
const SCALE_OUT_GRACE: Duration = Duration::from_millis(5);
// Give a new carrier a chance to serve sequential opens before falling
// back. This budget applies only to the caller initiating a soft dial.
const EXPANSION_WAIT: Duration = Duration::from_millis(15);
const UDP_BUFFER_CAPACITY: usize = 128;
const WRITER_QUEUE_CAPACITY: usize = 256;
const RECV_BUFFER_INITIAL_CAPACITY: usize = 64 * 1024;
const IDLE_CARRIER_TIMEOUT_MS: u64 = 120 * 1000;
const IDLE_CLEANUP_INTERVAL_MS: u64 = 30 * 1000;
const XUDP_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
struct ChildSession {
    tx: mpsc::Sender<UdpPacket>,
    peer: SocksAddr,
}

struct SessionTable {
    children: HashMap<u16, ChildSession>,
    next_id: u16,
}

impl SessionTable {
    fn insert(&mut self, session: ChildSession) -> io::Result<u16> {
        for _ in 0..u16::MAX {
            let id = self.next_id;
            self.next_id = if id == u16::MAX { 1 } else { id + 1 };
            if let Entry::Vacant(entry) = self.children.entry(id) {
                entry.insert(session);
                return Ok(id);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "no free XUDP session id on carrier",
        ))
    }
}

struct XudpStreamLease {
    carrier: Arc<XudpCarrier>,
}

impl Drop for XudpStreamLease {
    fn drop(&mut self) {
        self.carrier.release_lease();
    }
}

pub struct XudpCarrier {
    route: PooledRoute,
    carrier_id: u64,
    sessions: Arc<RwLock<SessionTable>>,
    writer_tx: mpsc::Sender<OutgoingFrame>,
    leases: Arc<LeaseState>,
    clock_origin: Instant,
    idle_since_ms: Arc<AtomicU64>,
    max_streams: usize,
    keep_idle: Arc<AtomicBool>,
    pool: Weak<XudpPoolInner>,
    drain_tx: Mutex<Option<oneshot::Sender<()>>>,
    drain_timeout_ms: Arc<AtomicU64>,
    idle_timeout_ms: u64,
    runtime: Handle,
    #[cfg(test)]
    before_remove_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl XudpCarrier {
    #[cfg(test)]
    pub fn new(stream: AnyStream, carrier_id: u64, max_streams: usize) -> Arc<Self> {
        Self::new_managed(
            stream,
            carrier_id,
            max_streams,
            Arc::new(AtomicBool::new(true)),
            Weak::new(),
            IDLE_CARRIER_TIMEOUT_MS,
            PooledRoute::default(),
        )
    }

    fn new_managed(
        stream: AnyStream,
        carrier_id: u64,
        max_streams: usize,
        keep_idle: Arc<AtomicBool>,
        pool: Weak<XudpPoolInner>,
        idle_timeout_ms: u64,
        route: PooledRoute,
    ) -> Arc<Self> {
        let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);

        let sessions = Arc::new(RwLock::new(SessionTable { children: HashMap::new(), next_id: 1 }));
        let leases = Arc::new(LeaseState::default());
        let clock_origin = Instant::now();
        let idle_since_ms = Arc::new(AtomicU64::new(0));
        let (drain_tx, drain_rx) = oneshot::channel();

        let drain_timeout_ms =
            Arc::new(AtomicU64::new(XUDP_DRAIN_TIMEOUT.as_millis() as u64));

        let carrier = Arc::new(Self {
            route,
            carrier_id,
            sessions: sessions.clone(),
            writer_tx,
            leases: leases.clone(),
            clock_origin,
            idle_since_ms: idle_since_ms.clone(),
            max_streams,
            keep_idle,
            pool: pool.clone(),
            drain_tx: Mutex::new(Some(drain_tx)),
            drain_timeout_ms: drain_timeout_ms.clone(),
            idle_timeout_ms,
            runtime: Handle::current(),
            #[cfg(test)]
            before_remove_hook: Mutex::new(None),
        });

        tokio::spawn(async move {
            let result = carrier_io::run(stream, carrier_id, &sessions, writer_rx, drain_rx, || {
                Duration::from_millis(drain_timeout_ms.load(Ordering::Relaxed))
            }).await;
            leases.mark_closing();
            sessions.write().children.clear();
            if let Err(error) = result {
                debug!("XUDP carrier [{}] I/O ended: {}", carrier_id, error);
            }
            if let Some(pool) = pool.upgrade() {
                pool.remove_carrier(carrier_id);
            }
        });

        carrier
    }

    fn drain_timeout(&self) -> Duration {
        Duration::from_millis(self.drain_timeout_ms.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    fn set_drain_timeout_for_test(&self, timeout: Duration) {
        self.drain_timeout_ms
            .store(timeout.as_millis().max(1) as u64, Ordering::Relaxed);
    }

    #[cfg(test)]
    fn set_before_remove_hook_for_test<F: FnOnce() + Send + 'static>(&self, hook: F) {
        *self.before_remove_hook.lock() = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_before_remove_hook_for_test(&self) {
        let hook = self.before_remove_hook.lock().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    pub fn is_closing(&self) -> bool {
        self.leases.is_closing()
    }

    pub fn is_closed(&self) -> bool {
        self.is_closing() || self.is_transport_closed()
    }

    /// True once the underlying carrier I/O loop has exited and dropped the
    /// writer receiver. Retired carriers keep serving existing children until
    /// their last lease drains, so existing children check this rather than
    /// `is_closing()`.
    fn is_transport_closed(&self) -> bool {
        self.writer_tx.is_closed()
    }

    fn open_stream_count(&self) -> Option<usize> {
        if self.is_transport_closed() {
            return None;
        }
        self.leases.open_count()
    }

    #[cfg(test)]
    pub fn active_streams(&self) -> usize {
        self.leases.count()
    }

    pub fn is_idle_expired(&self) -> bool {
        if self.leases.open_count() == Some(0) {
            let last = self.idle_since_ms.load(Ordering::Relaxed);
            let now = self.clock_origin.elapsed().as_millis() as u64;
            now.saturating_sub(last) >= self.idle_timeout_ms
        } else {
            false
        }
    }

    fn try_claim_idle_close(&self) -> bool {
        self.leases.try_close_if_idle()
    }

    fn retire(&self) {
        if self.leases.mark_closing() {
            self.begin_graceful_close();
        }
    }

    fn begin_graceful_close(&self) {
        self.leases.mark_closing();
        if let Some(tx) = self.drain_tx.lock().take() {
            let _ = tx.send(());
        }
    }

    fn release_lease(&self) {
        let action = self.leases.release_with_idle_hook(
            self.keep_idle.load(Ordering::SeqCst),
            || self.route.can_keep_idle(self.keep_idle.load(Ordering::SeqCst)),
            || {
                let elapsed = self.clock_origin.elapsed().as_millis() as u64;
                self.idle_since_ms.store(elapsed, Ordering::Relaxed);
            },
        );
        if matches!(action, Release::Close | Release::Drained) {
            #[cfg(test)]
            self.run_before_remove_hook_for_test();
            if let Some(pool) = self.pool.upgrade() {
                pool.remove_carrier(self.carrier_id);
            }
            self.begin_graceful_close();
        } else if let Some(pool) = self.pool.upgrade() {
            pool.slot_released();
        }
    }

    pub fn open_child(
        self: &Arc<Self>,
        target: SocksAddr,
    ) -> io::Result<XudpChildDatagram> {
        if self.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "XUDP carrier is closed",
            ));
        }

        self.leases.try_acquire_below(|| self.max_streams)
            .map_err(|reason| match reason {
                AcquireError::Closing => io::Error::new(
                    io::ErrorKind::NotConnected,
                    "XUDP carrier is closing",
                ),
                AcquireError::Full => io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "XUDP carrier stream limit reached",
                ),
            })?;
        let lease = XudpStreamLease { carrier: self.clone() };

        let (tx, rx) = mpsc::channel(UDP_BUFFER_CAPACITY);
        let session_id = {
            let mut sessions = self.sessions.write();
            if self.is_closed() {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "XUDP carrier is closed",
                ));
            }
            sessions.insert(ChildSession { tx, peer: target })?
        };

        self.route.replay();
        Ok(XudpChildDatagram {
            session_id,
            carrier: self.clone(),
            lease: Some(lease),
            writer_tx: PollSender::new(self.writer_tx.clone()),
            rx,
            first_packet: true,
            ended: false,
            pending_frame: None,
        })
    }

    fn remove_child(&self, session_id: u16) {
        self.sessions.write().children.remove(&session_id);
    }
}

pub struct XudpChildDatagram {
    session_id: u16,
    carrier: Arc<XudpCarrier>,
    lease: Option<XudpStreamLease>,
    writer_tx: PollSender<OutgoingFrame>,
    rx: mpsc::Receiver<UdpPacket>,
    first_packet: bool,
    ended: bool,
    pending_frame: Option<OutgoingFrame>,
}

impl Stream for XudpChildDatagram {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

impl Sink<UdpPacket> for XudpChildDatagram {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if self.ended {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XUDP session is already closed",
            )));
        }
        if self.pending_frame.is_some() {
            match self.as_mut().poll_flush(cx)? {
                Poll::Ready(()) => {}
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.carrier.is_transport_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XUDP carrier connection closed",
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        if self.ended {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XUDP session is already closed",
            ));
        }
        let frame = OutgoingFrame::Data {
            session_id: self.session_id,
            first: self.first_packet,
            destination: item.dst_addr,
            payload_len: XudpFrame::payload_len(&item.data)?,
            payload: item.data,
        };
        self.first_packet = false;
        self.pending_frame = Some(frame);
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if self.pending_frame.is_none() {
            return Poll::Ready(Ok(()));
        }

        match self.writer_tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let frame = self.pending_frame.take().unwrap();
                match self.writer_tx.send_item(frame) {
                    Ok(()) => Poll::Ready(Ok(())),
                    Err(_) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "XUDP carrier writer closed",
                    ))),
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XUDP carrier writer closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if let Err(err) = ready!(self.as_mut().poll_flush(cx)) {
            self.lease.take();
            return Poll::Ready(Err(err));
        }

        if !self.ended {
            self.pending_frame = Some(OutgoingFrame::End(self.session_id));
            self.ended = true;
            self.carrier.remove_child(self.session_id);
        }

        if let Err(err) = ready!(self.as_mut().poll_flush(cx)) {
            self.lease.take();
            return Poll::Ready(Err(err));
        }

        self.lease.take();
        Poll::Ready(Ok(()))
    }
}

impl Drop for XudpChildDatagram {
    fn drop(&mut self) {
        let (pending_data, end_frame) = if !self.ended {
            self.ended = true;
            self.carrier.remove_child(self.session_id);
            (
                self.pending_frame.take(),
                Some(OutgoingFrame::End(self.session_id)),
            )
        } else {
            (None, self.pending_frame.take())
        };
        let lease = self.lease.take();

        let Some(tx) = self.writer_tx.get_ref() else {
            return;
        };

        let mut frames = pending_data.into_iter().chain(end_frame);
        while let Some(frame) = frames.next() {
            match tx.try_send(frame) {
                Ok(()) => {}
                Err(TrySendError::Closed(_)) => return,
                Err(TrySendError::Full(frame)) => {
                    let tx = tx.clone();
                    let drain_timeout = self.carrier.drain_timeout();
                    let runtime = self.carrier.runtime.clone();
                    let handle = Handle::try_current().unwrap_or(runtime);
                    handle.spawn(async move {
                        let _lease = lease;
                        let _ = timeout(drain_timeout, async move {
                            for frame in Some(frame).into_iter().chain(frames) {
                                if tx.send(frame).await.is_err() {
                                    break;
                                }
                            }
                        })
                        .await;
                    });
                    return;
                }
            }
        }
    }
}

struct CarrierScan {
    candidate: Option<Arc<XudpCarrier>>,
    live: usize,
    prefer_dial: bool,
    to_close: Vec<Arc<XudpCarrier>>,
}

struct XudpPoolInner {
    carriers: Mutex<Vec<Arc<XudpCarrier>>>,
    max_carriers: usize,
    max_streams_per_carrier: usize,
    next_carrier_id: AtomicU64,
    dials: Arc<DialCoordinator>,
    expansion: Expansion,
    keep_idle: Arc<AtomicBool>,
    cleanup_running: AtomicBool,
    idle_timeout_ms: AtomicU64,
    cleanup_interval_ms: AtomicU64,
}

impl XudpPoolInner {
    fn slot_released(&self) {
        self.dials.wake_waiter();
    }

    fn remove_carrier(&self, carrier_id: u64) {
        {
            let mut carriers = self.carriers.lock();
            carriers.retain(|c| c.carrier_id != carrier_id && !c.is_closed());
        }
        self.slot_released();
    }

    fn collect_prunable_carriers_locked(
        &self,
        carriers: &mut Vec<Arc<XudpCarrier>>,
    ) -> Vec<Arc<XudpCarrier>> {
        let keep_idle = self.keep_idle.load(Ordering::SeqCst);
        let mut to_close = Vec::new();
        let mut i = 0;
        while i < carriers.len() {
            let c = &carriers[i];
            if c.is_closed() {
                carriers.swap_remove(i);
            } else if (!keep_idle || c.is_idle_expired() || !c.route.current())
                && c.try_claim_idle_close()
            {
                to_close.push(carriers.swap_remove(i));
            } else {
                i += 1;
            }
        }
        to_close
    }

    fn close_carriers(carriers: Vec<Arc<XudpCarrier>>) {
        for carrier in carriers {
            carrier.begin_graceful_close();
        }
    }

    fn prune_carriers(&self) {
        let to_close = {
            let mut carriers = self.carriers.lock();
            self.collect_prunable_carriers_locked(&mut carriers)
        };
        Self::close_carriers(to_close);
    }

    // Caller holds the dial coordination lock during publication. Defer closing
    // evicted carriers until both locks are released.
    fn insert_carrier(
        &self,
        carrier: &Arc<XudpCarrier>,
    ) -> (Option<usize>, Vec<Arc<XudpCarrier>>) {
        let mut carriers = self.carriers.lock();
        let to_close = self.collect_prunable_carriers_locked(&mut carriers);
        let live = carriers
            .iter()
            .filter(|c| c.route.current() && !c.is_closed())
            .count();
        // Background expansion may publish without an initial child. Check
        // idle policy under the same lock as close_idle_connections.
        if live >= self.max_carriers || !carrier.route.current()
            || carrier.is_closed()
            || (!self.keep_idle.load(Ordering::SeqCst)
                && carrier.open_stream_count() == Some(0))
        {
            return (None, to_close);
        }
        carriers.push(Arc::clone(carrier));
        (Some(live + 1), to_close)
    }

    fn close_idle_connections(&self) {
        let mut to_close = Vec::new();
        {
            let mut carriers = self.carriers.lock();
            let mut i = 0;
            while i < carriers.len() {
                let c = &carriers[i];
                if c.is_closed() {
                    carriers.swap_remove(i);
                } else if c.try_claim_idle_close() {
                    to_close.push(carriers.swap_remove(i));
                } else {
                    i += 1;
                }
            }
        }
        Self::close_carriers(to_close);
    }

    fn prune_stale_idle_carriers(&self) {
        let mut to_close = Vec::new();
        {
            let mut carriers = self.carriers.lock();
            let mut i = 0;
            while i < carriers.len() {
                let c = &carriers[i];
                if c.is_closed() {
                    carriers.swap_remove(i);
                } else if !c.route.current() && c.try_claim_idle_close() {
                    to_close.push(carriers.swap_remove(i));
                } else {
                    i += 1;
                }
            }
        }
        Self::close_carriers(to_close);
    }
}

impl Drop for XudpPoolInner {
    fn drop(&mut self) {
        self.keep_idle.store(false, Ordering::SeqCst);
        let carriers = std::mem::take(self.carriers.get_mut());
        for carrier in carriers {
            if carrier.try_claim_idle_close() {
                carrier.begin_graceful_close();
            }
        }
    }
}

pub struct XudpPool {
    inner: Arc<XudpPoolInner>,
}

impl Drop for XudpPool {
    fn drop(&mut self) {
        self.inner.keep_idle.store(false, Ordering::SeqCst);
        self.inner.expansion.cancel_active();
        self.inner.close_idle_connections();
    }
}

impl XudpPool {
    pub fn new(max_carriers: usize, max_streams_per_carrier: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(XudpPoolInner {
                carriers: Mutex::new(Vec::new()),
                max_carriers: if max_carriers == 0 {
                    DEFAULT_MAX_CARRIERS
                } else {
                    max_carriers
                },
                max_streams_per_carrier: if max_streams_per_carrier == 0 {
                    DEFAULT_MAX_STREAMS_PER_CARRIER
                } else {
                    max_streams_per_carrier
                },
                next_carrier_id: AtomicU64::new(1),
                dials: Arc::default(),
                expansion: Expansion::default(),
                keep_idle: Arc::new(AtomicBool::new(true)),
                cleanup_running: AtomicBool::new(false),
                idle_timeout_ms: AtomicU64::new(IDLE_CARRIER_TIMEOUT_MS),
                cleanup_interval_ms: AtomicU64::new(IDLE_CLEANUP_INTERVAL_MS),
            }),
        })
    }

    pub fn set_keep_idle(&self, keep: bool) {
        self.inner.keep_idle.store(keep, Ordering::SeqCst);
        if !keep {
            self.inner.expansion.cancel_active();
            self.close_idle_connections();
        }
    }

    pub fn close_idle_connections(&self) {
        self.inner.close_idle_connections();
    }

    pub fn prune_stale_idle_connections(&self) {
        self.inner.prune_stale_idle_carriers();
    }

    #[cfg(test)]
    fn carrier_count_for_test(&self) -> usize {
        self.inner.carriers.lock().len()
    }

    #[cfg(test)]
    fn carriers_for_test(&self) -> Vec<Arc<XudpCarrier>> {
        self.inner.carriers.lock().clone()
    }

    #[cfg(test)]
    fn set_idle_policy_for_test(&self, idle_timeout: Duration, check_interval: Duration) {
        self.inner
            .idle_timeout_ms
            .store(idle_timeout.as_millis().max(1) as u64, Ordering::Relaxed);
        self.inner
            .cleanup_interval_ms
            .store(check_interval.as_millis().max(1) as u64, Ordering::Relaxed);
    }

    #[cfg(test)]
    fn set_after_scan_gate_for_test(
        &self,
        entered_tx: oneshot::Sender<()>,
        resume_rx: oneshot::Receiver<()>,
    ) {
        self.inner
            .dials
            .set_before_wait_gate_for_test(entered_tx, resume_rx);
    }

    fn ensure_cleanup_task(&self) {
        if self
            .inner
            .cleanup_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let inner_weak = Arc::downgrade(&self.inner);
        let check_interval = Duration::from_millis(
            self.inner.cleanup_interval_ms.load(Ordering::Relaxed),
        );
        tokio::spawn(async move {
            let mut ticker = interval(check_interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(inner) = inner_weak.upgrade() else {
                    break;
                };
                inner.prune_carriers();
                // Check `in_flight` before taking `carriers` to preserve the
                // `dials -> carriers` lock order; any dial publishing after
                // this point restarts the cleanup task via `ensure_cleanup_task`.
                if inner.dials.in_flight() == 0 {
                    let carriers = inner.carriers.lock();
                    if carriers.is_empty() {
                        inner.cleanup_running.store(false, Ordering::Release);
                        drop(carriers);
                        break;
                    }
                }
            }
        });
    }

    fn scan_carriers(&self) -> CarrierScan {
        let mut carriers = self.inner.carriers.lock();
        let keep_idle = self.inner.keep_idle.load(Ordering::SeqCst);
        let mut to_close = Vec::new();
        let mut best: Option<Arc<XudpCarrier>> = None;
        let mut min_active = usize::MAX;
        let mut live_carriers = 0usize;

        let mut i = 0;
        while i < carriers.len() {
            let c = &carriers[i];
            let Some(active) = c.open_stream_count() else {
                carriers.swap_remove(i);
                continue;
            };
            let current = c.route.current();
            if active == 0 && (!keep_idle || !current || c.is_idle_expired()) {
                if c.try_claim_idle_close() {
                    to_close.push(carriers.swap_remove(i));
                }
                // Re-check index `i` whether swapped or concurrently mutated.
                continue;
            }
            if !current {
                i += 1;
                continue;
            }
            live_carriers += 1;
            if active < c.max_streams && active < min_active {
                min_active = active;
                best = Some(c.clone());
            }
            i += 1;
        }

        CarrierScan {
            candidate: best,
            live: live_carriers,
            prefer_dial: live_carriers < self.inner.max_carriers
                && min_active >= SCALE_OUT_THRESHOLD,
            to_close,
        }
    }

    async fn acquire_carrier(
        &self,
    ) -> io::Result<(AcquireOutcome<'_, Arc<XudpCarrier>>, bool)> {
        let limit = self.inner.max_streams_per_carrier;
        let extra = limit.min(SCALE_OUT_THRESHOLD).saturating_sub(1);
        let queued = AtomicBool::new(false);
        let mut deadline = None;
        let mut optional_dial = false;
        let outcome = self.inner.dials.acquire_with_timer(
            extra,
            || {
                let scan = self.scan_carriers();
                XudpPoolInner::close_carriers(scan.to_close);
                if !scan.prefer_dial
                    || (!queued.load(Ordering::Relaxed)
                        && (self.inner.expansion.cooling_down()
                            || (self.inner.dials.in_flight() > 0
                                && !self.inner.dials.has_waiters())))
                {
                    scan.candidate
                } else {
                    None
                }
            },
            |admission| {
                let scan = self.scan_carriers();
                let decision = if scan.prefer_dial && admission.should_dial(
                    scan.live, self.inner.max_carriers, extra,
                ) {
                    if let Some(carrier) = scan.candidate {
                        if self.inner.expansion.cooling_down() {
                            return (DialDecision::Ready(carrier), scan.to_close);
                        }
                        optional_dial = true;
                    }
                    DialDecision::Dial
                } else if let Some(carrier) = scan.candidate {
                    // Fresh arrivals can use the warm carrier immediately.
                    // Only already queued callers wait briefly for balance.
                    if queued.load(Ordering::Relaxed)
                        && scan.prefer_dial
                        && admission.in_flight() > 0
                    {
                        let now = Instant::now();
                        let until = *deadline.get_or_insert(now + SCALE_OUT_GRACE);
                        if now < until {
                            DialDecision::WaitUntil(until)
                        } else {
                            DialDecision::Ready(carrier)
                        }
                    } else {
                        DialDecision::Ready(carrier)
                    }
                } else if admission.in_flight() > 0 {
                    queued.store(true, Ordering::Relaxed);
                    DialDecision::Wait
                } else {
                    DialDecision::Exhausted(io::Error::other(
                        "XUDP carrier limit reached and all carriers are full",
                    ))
                };
                (decision, scan.to_close)
            },
            XudpPoolInner::close_carriers,
            sleep_until,
        ).await?;
        Ok((outcome, optional_dial))
    }

    fn try_open_warm_child(
        &self,
        destination: &SocksAddr,
    ) -> io::Result<Option<XudpChildDatagram>> {
        loop {
            let scan = self.scan_carriers();
            XudpPoolInner::close_carriers(scan.to_close);
            let Some(carrier) = scan.candidate else {
                return Ok(None);
            };
            match carrier.open_child(destination.clone()) {
                Ok(child) => return Ok(Some(child)),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotConnected | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn new_carrier(&self, stream: AnyStream, route: PooledRoute) -> Arc<XudpCarrier> {
        XudpCarrier::new_managed(
            stream,
            self.inner.next_carrier_id.fetch_add(1, Ordering::SeqCst),
            self.inner.max_streams_per_carrier,
            self.inner.keep_idle.clone(),
            Arc::downgrade(&self.inner),
            self.inner.idle_timeout_ms.load(Ordering::Relaxed),
            route,
        )
    }

    fn finish_publication(
        &self,
        carrier: &XudpCarrier,
        accepted: bool,
        to_close: Vec<Arc<XudpCarrier>>,
    ) {
        XudpPoolInner::close_carriers(to_close);
        if accepted {
            self.inner.expansion.reset();
            self.ensure_cleanup_task();
        } else {
            carrier.retire();
        }
    }

    /// The factory may borrow caller state. Its returned future must own the
    /// resources needed to finish an optional dial after the caller returns.
    pub async fn open_stream<F, Fut>(
        self: &Arc<Self>,
        destination: &SocksAddr,
        dial_carrier: F,
    ) -> io::Result<XudpChildDatagram>
    where
        F: Fn() -> Fut + Send + Sync,
        Fut: Future<Output = io::Result<AnyStream>> + Send + 'static,
    {
        loop {
            let (outcome, optional_dial) = self.acquire_carrier().await?;
            let permit = match outcome {
                AcquireOutcome::Ready(carrier) => {
                    match carrier.open_child(destination.clone()) {
                        Ok(child) => return Ok(child),
                        Err(e) if matches!(e.kind(),
                            io::ErrorKind::NotConnected | io::ErrorKind::WouldBlock
                        ) => continue,
                        Err(e) => return Err(e),
                    }
                }
                AcquireOutcome::Dial(permit) => permit,
            };

            debug!("dialing new carrier connection for XUDP pool");
            let dial = PooledRoute::dial(dial_carrier());
            let result = if optional_dial {
                // Only optional scale-out may outlive the caller. Poll the
                // original dial here first to capture its task-local route.
                let mut dial = Box::pin(dial);
                match timeout(EXPANSION_WAIT, &mut dial).await {
                    Ok(result) => result,
                    Err(_) => {
                        if let Some(child) = self.try_open_warm_child(destination)? {
                            self.continue_expansion(permit, dial);
                            return Ok(child);
                        }
                        // All hard slots filled during the grace period.
                        dial.await
                    }
                }
            } else {
                dial.await
            };
            let result = result.and_then(|(stream, route)| {
                let carrier = self.new_carrier(stream, route);
                match carrier.open_child(destination.clone()) {
                    Ok(child) => Ok((carrier, child)),
                    Err(error) => {
                        carrier.begin_graceful_close();
                        Err(error)
                    }
                }
            });
            let (carrier, child) = match result {
                Ok(pair) => pair,
                Err(error) => {
                    // Publish cooldown before dropping the permit wakes a waiter.
                    let fallback = self.try_open_warm_child(destination);
                    if optional_dial || matches!(fallback, Ok(Some(_))) {
                        self.inner.expansion.failed();
                    }
                    drop(permit);
                    if let Some(child) = fallback? {
                        debug!("XUDP dial failed, reusing live carrier: {error}");
                        return Ok(child);
                    }
                    return Err(error);
                }
            };
            permit.publish(
                self.inner.max_carriers,
                self.inner.max_streams_per_carrier.saturating_sub(1),
                || self.inner.insert_carrier(&carrier),
                |live, old| self.finish_publication(&carrier, live.is_some(), old),
            );
            return Ok(child);
        }
    }
}

#[cfg(test)]
mod tests;
