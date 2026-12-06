use std::{net::SocketAddr, sync::{Arc, atomic::{AtomicBool, AtomicU64, Ordering}}, time::Duration};
use tokio::{sync::mpsc, time::Instant};

use crate::{app::dispatcher::{TrackGuard, TrackerInfo}, proxy::datagram::UdpPacket, session::SocksAddr};
use super::{Association, Outgoing};

pub(crate) struct ReplyActivity {
    epoch: Instant,
    last_reply: AtomicU64,
    #[cfg(feature = "tun")]
    last_upload: AtomicU64,
    closed: AtomicBool,
}

impl ReplyActivity {
    pub(crate) fn new() -> Self {
        Self {
            epoch: Instant::now(),
            last_reply: AtomicU64::new(0),
            #[cfg(feature = "tun")]
            last_upload: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        }
    }
    #[cfg(test)]
    pub(crate) fn record(&self) {
        self.record_at(Instant::now());
    }
    pub(crate) fn record_at(&self, now: Instant) {
        self.last_reply.store(now.duration_since(self.epoch).as_nanos() as u64 + 1, Ordering::Relaxed);
    }
    #[cfg(feature = "tun")]
    pub(crate) fn record_upload_at(&self, now: Instant) {
        self.last_upload.store(now.duration_since(self.epoch).as_nanos() as u64 + 1, Ordering::Relaxed);
    }
    #[cfg(feature = "tun")]
    pub(crate) fn latest_upload(&self) -> Option<Instant> {
        let elapsed = self.last_upload.load(Ordering::Relaxed);
        (elapsed != 0).then(|| self.epoch + Duration::from_nanos(elapsed - 1))
    }
    pub(crate) fn latest(&self) -> Option<Instant> {
        let elapsed = self.last_reply.load(Ordering::Relaxed);
        (elapsed != 0).then(|| self.epoch + Duration::from_nanos(elapsed - 1))
    }
    pub(super) fn is_closed(&self) -> bool { self.closed.load(Ordering::Relaxed) }
    pub(super) fn mark_closed(&self) { self.closed.store(true, Ordering::Relaxed); }
    pub(super) fn swap_closed(&self) -> bool { self.closed.swap(true, Ordering::Relaxed) }
}

#[derive(Clone)]
pub(crate) struct FlowClosed {
    pub id: u64,
    pub source: SocketAddr,
    pub original: SocksAddr,
    pub user: Option<Arc<str>>,
}

pub(super) struct FlowState {
    pub id: u64,
    pub source: SocketAddr,
    pub target: SocksAddr,
    pub original: SocksAddr,
    pub aliases: Vec<SocksAddr>,
    pub tracker: Arc<TrackerInfo>,
    pub activity: Arc<ReplyActivity>,
    pub events: mpsc::UnboundedSender<FlowClosed>,
    pub _guard: TrackGuard,
}

impl FlowState {
    pub fn is_closed(&self) -> bool { self.activity.is_closed() }
    fn request_close(&self) {
        self.activity.mark_closed();
        self._guard.request_close();
    }
    pub fn close(&self) {
        if !self.activity.swap_closed() {
            let _ = self.events.send(FlowClosed {
                id: self.id, source: self.source, original: self.original.clone(), user: self.tracker.session_holder.inbound_user.clone(),
            });
        }
    }
}

/// A cached route and a lease. No per-flow task, packet queue or receive loop.
pub(crate) struct UdpFlow {
    pub(super) state: Arc<FlowState>,
    pub(super) association: Arc<Association>,
    #[cfg(feature = "tun")]
    pub(super) _direct_registration: Option<super::direct::Registration>,
}

impl UdpFlow {
    #[cfg(feature = "tun")]
    pub(crate) fn enable_direct_upload(&self) {
        if !self.is_closed() && let Some(registration) = &self._direct_registration {
            registration.enable(&self.state, &self.association);
        }
    }
    pub(crate) fn is_closed(&self) -> bool {
        self.state.is_closed() || self.association.outgoing.is_closed()
    }
    pub(crate) fn reply_activity(&self) -> Arc<ReplyActivity> {
        self.state.activity.clone()
    }
    pub(crate) fn try_send(&self, packet: UdpPacket) -> Result<(), mpsc::error::TrySendError<UdpPacket>> {
        if self.is_closed() {
            return Err(mpsc::error::TrySendError::Closed(packet));
        }
        // Preserve the inbound address on admission failure. The worker applies
        // the physical target only after accepting this logical-flow packet.
        self.association.outgoing.try_send(Outgoing {
            id: self.state.id, packet,
        }).map_err(|err| match err {
            mpsc::error::TrySendError::Full(outgoing) => mpsc::error::TrySendError::Full(outgoing.packet),
            mpsc::error::TrySendError::Closed(outgoing) => mpsc::error::TrySendError::Closed(outgoing.packet),
        })
    }
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        self.state.request_close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn reply_activity_uses_the_receive_timestamp_without_resampling() {
        let activity = ReplyActivity::new();
        let received = Instant::now();
        tokio::time::advance(Duration::from_millis(5)).await;
        activity.record_at(received);
        assert_eq!(activity.latest(), Some(received));
    }
}
