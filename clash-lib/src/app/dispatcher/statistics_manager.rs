use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    num::NonZeroUsize,
    sync::{Arc, Weak, atomic::Ordering},
    time::Duration,
};

use chrono::{DateTime, Utc};
use dashmap::{DashMap, mapref::entry::Entry};
use lru::LruCache;
use memory_stats::memory_stats;
use parking_lot::Mutex;
use portable_atomic::{AtomicU64, AtomicUsize};
use serde::{Serialize, Serializer, ser::SerializeStruct};
use tokio::sync::{
    mpsc::{self, Receiver, Sender},
    oneshot,
};
use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::{
    app::{
        dispatcher::udp::association::{
            AssociationGuard, AssociationRegistry, UserTrafficCounters,
        },
        router::{Rule, RuleMatcher},
    },
    runner::ServiceContext,
    session::{Network, Session},
};

/// Per-user traffic since the last drain.  Both upload and download are in
/// bytes.
#[derive(Serialize, Clone, Debug, Default)]
pub struct UserTraffic {
    pub upload: u64,
    pub download: u64,
}


struct DisplayStr<T>(T);

impl<T: std::fmt::Display> Serialize for DisplayStr<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

/// Align hot atomic counters to 128 bytes to prevent false sharing on both
/// 64-byte (x86_64) and 128-byte (Apple Silicon / ARM64) cache lines.
#[repr(align(128))]
#[derive(Default)]
struct CachePadded<T>(T);

#[derive(Default)]
pub struct TrackerInfo {
    pub id: u64,
    pub session_holder: Session,
    upload_total: AtomicU64,
    download_total: AtomicU64,
    pub start_time: DateTime<Utc>,
    pub rule: String,
    pub rule_payload: String,
}

impl Serialize for TrackerInfo {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("TrackerInfo", 8)?;
        state.serialize_field("id", &DisplayStr(self.id))?;
        state.serialize_field("metadata", &self.session_holder)?;
        state.serialize_field("upload", &self.upload_total)?;
        state.serialize_field("download", &self.download_total)?;
        state.serialize_field("start", &DisplayStr(self.start_time.to_rfc3339()))?;
        state.serialize_field("chains", &self.session_holder.proxy_chain)?;
        state.serialize_field("rule", &self.rule)?;
        state.serialize_field("rulePayload", &self.rule_payload)?;
        state.end()
    }
}

impl TrackerInfo {
    pub fn new(sess: Session, rule: Option<&Rule>) -> Self {
        Self {
            id: sess.id,
            session_holder: sess,
            start_time: Utc::now(),
            rule: rule.map(|r| r.type_name().to_string()).unwrap_or_default(),
            rule_payload: rule.map(|r| r.payload()).unwrap_or_default(),
            ..Default::default()
        }
    }

    /// Record bytes for this connection only, excluding global and user totals.
    #[inline]
    pub fn record_upload(&self, bytes: usize) {
        self.upload_total.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Record received bytes for this connection only.
    #[inline]
    pub fn record_download(&self, bytes: usize) {
        self.download_total.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    #[inline]
    pub fn upload_total(&self) -> u64 {
        self.upload_total.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn download_total(&self) -> u64 {
        self.download_total.load(Ordering::Relaxed)
    }
}

impl Clone for TrackerInfo {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            session_holder: self.session_holder.clone(),
            upload_total: AtomicU64::new(self.upload_total()),
            download_total: AtomicU64::new(self.download_total()),
            start_time: self.start_time,
            rule: self.rule.clone(),
            rule_payload: self.rule_payload.clone(),
        }
    }
}

#[derive(Clone, Default)]
pub enum TrafficTracker {
    #[default]
    Noop,
    Active {
        tracker: Arc<TrackerInfo>,
        manager: Arc<Manager>,
        user: Option<Arc<UserTrafficCounters>>,
    },
}

impl TrafficTracker {
    pub fn new(tracker: Arc<TrackerInfo>, manager: Arc<Manager>) -> Self {
        let user = tracker
            .session_holder
            .inbound_user
            .as_ref()
            .map(|u| manager.user_counters(u));
        Self::Active {
            tracker,
            manager,
            user,
        }
    }

    #[cfg(any(test, feature = "allocation-tests"))]
    pub fn noop() -> Self {
        Self::Noop
    }

    #[inline(always)]
    pub fn push_upload(&self, n: usize) {
        if let Self::Active {
            tracker,
            manager,
            user,
        } = self
        {
            tracker.record_upload(n);
            if let Some(counters) = user {
                counters.upload.fetch_add(n as u64, Ordering::Relaxed);
            }
            manager.push_uploaded(n);
        }
    }

    #[inline(always)]
    pub fn push_download(&self, n: usize) {
        if let Self::Active {
            tracker,
            manager,
            user,
        } = self
        {
            tracker.record_download(n);
            if let Some(counters) = user {
                counters.download.fetch_add(n as u64, Ordering::Relaxed);
            }
            manager.push_downloaded(n);
        }
    }
}

/// RAII Drop Guard that ensures a connection is untracked from `Manager`
/// even if the holding future / task is cancelled or aborted.
pub struct TrackGuard {
    id: u64,
    manager: Arc<Manager>,
}

impl TrackGuard {
    pub fn new(id: u64, manager: Arc<Manager>) -> Self {
        Self { id, manager }
    }

    /// Signal the owner without untracking bytes still retained by pending I/O.
    pub(crate) fn request_close(&self) { self.manager.close(self.id); }
}

impl Drop for TrackGuard {
    fn drop(&mut self) {
        self.manager.untrack(self.id);
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    download_total: u64,
    upload_total: u64,
    connections: Vec<Arc<TrackerInfo>>,
    memory: usize,
}



#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowKey {
    pub dst_host: String,
    pub dst_port: u16,
    pub is_tcp: bool,
}

impl From<&Session> for FlowKey {
    fn from(session: &Session) -> Self {
        Self {
            dst_host: session.display_host().into_owned(),
            dst_port: session.destination.port(),
            is_tcp: matches!(session.network, Network::Tcp),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct FlowEntry {
    active_count: usize,
    conn_count: usize,
    pub upload_total: u64,
    pub download_total: u64,
    pub src_ips: Vec<IpAddr>,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub country: Option<String>,
    pub asn: Option<String>,
    pub last_seen: DateTime<Utc>,
}

impl FlowEntry {
    fn new(info: &TrackerInfo) -> Self {
        let mut entry = Self {
            last_seen: info.start_time,
            ..Self::default()
        };
        entry.add(info);
        entry
    }

    pub(crate) fn new_active(info: &TrackerInfo) -> Self {
        let mut entry = Self::new(info);
        entry.active_count = 1;
        entry
    }

    pub(crate) fn add_active(&mut self, info: &TrackerInfo) {
        self.add(info);
        self.active_count += 1;
    }

    fn add(&mut self, info: &TrackerInfo) {
        const MAX_SRC_IPS: usize = 32;
        let src_ip = info.session_holder.source.ip();
        self.conn_count += 1;
        self.upload_total += info.upload_total();
        self.download_total += info.download_total();
        if self.src_ips.len() < MAX_SRC_IPS && !self.src_ips.contains(&src_ip) {
            self.src_ips.push(src_ip);
        }
        if info.start_time > self.last_seen {
            self.last_seen = info.start_time;
        }
        if self.rule.is_empty() && !info.rule.is_empty() {
            self.rule = info.rule.clone();
        }
        if self.rule_payload.is_empty() && !info.rule_payload.is_empty() {
            self.rule_payload = info.rule_payload.clone();
        }
        if self.chains.is_empty() {
            self.chains = info.session_holder.proxy_chain.snapshot();
        }
        if self.country.is_none() {
            self.country = info.session_holder.country.clone();
        }
        if self.asn.is_none() {
            self.asn = info.session_holder.asn.clone();
        }
    }

    pub(crate) fn conn_count(&self) -> usize {
        self.conn_count
    }

    pub(crate) fn active_count(&self) -> usize {
        self.active_count
    }

    pub(crate) fn closed_count(&self) -> usize {
        self.conn_count.saturating_sub(self.active_count)
    }

    pub(crate) fn bytes_total(&self) -> u64 {
        self.upload_total + self.download_total
    }
}

/// The close notifier is an `Option` so that [`Manager::close`] can *take* it
/// (a `oneshot::Sender` is consumed by `send`) without removing the map entry.
/// Removal — and the byte accounting that goes with it — stays the exclusive
/// job of [`Manager::untrack`], which runs from the tracker's `Drop`.
type ConnectionMap = DashMap<u64, (Arc<TrackerInfo>, Option<oneshot::Sender<()>>)>;

const STATS_COMMAND_CAPACITY: usize = 4096;

const MAX_CLOSED_CONNECTIONS: usize = 500;

#[derive(Clone, Serialize)]
pub(crate) struct ClosedConnection {
    #[serde(flatten)]
    info: Arc<TrackerInfo>,
    #[serde(rename = "closedAt")]
    closed_at: DateTime<Utc>,
}

enum StatsCommand {
    ConnectionClosed(ClosedConnection),
    GetClosedConnections {
        since: Option<DateTime<Utc>>,
        reply: oneshot::Sender<Vec<ClosedConnection>>,
    },
    GetClosedFlows(oneshot::Sender<HashMap<FlowKey, FlowEntry>>),
}

pub struct Manager {
    connections: ConnectionMap,
    connection_count: CachePadded<AtomicUsize>,
    association_lifetimes: Arc<AssociationRegistry>,
    user_traffic: DashMap<Arc<str>, Arc<UserTrafficCounters>>,
    tx: Sender<StatsCommand>,
    actor_rx: Mutex<Option<Receiver<StatsCommand>>>,
    upload_blip: AtomicU64,
    download_blip: AtomicU64,
    upload_total: CachePadded<AtomicU64>,
    download_total: CachePadded<AtomicU64>,
}

impl Manager {
    pub fn new() -> Arc<Self> {
        let (tx, rx) = mpsc::channel(STATS_COMMAND_CAPACITY);

        Arc::new(Self {
            connections: DashMap::new(),
            connection_count: CachePadded(AtomicUsize::new(0)),
            association_lifetimes: Arc::new(AssociationRegistry::default()),
            user_traffic: DashMap::new(),
            tx,
            actor_rx: Mutex::new(Some(rx)),
            upload_blip: AtomicU64::new(0),
            download_blip: AtomicU64::new(0),
            upload_total: CachePadded(AtomicU64::new(0)),
            download_total: CachePadded(AtomicU64::new(0)),
        })
    }

    /// Starts the closed-history actor and periodic rate/shrink ticker under
    /// `ctx`. Both tasks exit promptly when `ctx.cancellation_token()` cancels.
    pub fn run(self: &Arc<Self>, ctx: &ServiceContext) {
        if let Some(rx) = self.actor_rx.lock().take() {
            let cancel = ctx.cancellation_token().clone();
            ctx.spawn(Self::run_actor(rx, cancel));
        }
        let weak = Arc::downgrade(self);
        let cancel = ctx.cancellation_token().clone();
        ctx.spawn(Self::kick_off(weak, cancel));
    }

    #[cfg(test)]
    pub(crate) fn start_for_test(self: &Arc<Self>) -> CancellationToken {
        let ctx = ServiceContext::default();
        self.run(&ctx);
        ctx.cancellation_token().clone()
    }

    async fn run_actor(
        mut rx: Receiver<StatsCommand>,
        cancel: CancellationToken,
    ) {
        const MAX_CLOSED_FLOWS: usize = 500;
        let mut closed_flows: LruCache<FlowKey, FlowEntry> =
            LruCache::new(NonZeroUsize::new(MAX_CLOSED_FLOWS).unwrap());

        let mut history = VecDeque::new();
        loop {
            let cmd = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                cmd = rx.recv() => match cmd {
                    Some(cmd) => cmd,
                    None => break,
                },
            };
            match cmd {
                StatsCommand::ConnectionClosed(connection) => {
                    Self::record_closed_flow(&mut closed_flows, &connection.info);
                    if history.len() == MAX_CLOSED_CONNECTIONS {
                        history.pop_back();
                    }
                    history.push_front(connection);
                }
                StatsCommand::GetClosedConnections { since, reply } => {
                    let snapshot = match since {
                        Some(cutoff) => history
                            .iter()
                            .filter(|conn| conn.closed_at >= cutoff)
                            .cloned()
                            .collect(),
                        None => history.iter().cloned().collect(),
                    };
                    let _ = reply.send(snapshot);
                }
                StatsCommand::GetClosedFlows(reply) => {
                    let mut snapshot = HashMap::with_capacity(closed_flows.len());
                    for (k, v) in closed_flows.iter() {
                        snapshot.insert(k.clone(), v.clone());
                    }
                    let _ = reply.send(snapshot);
                }
            }
        }
    }

    fn record_closed_flow(
        closed_flows: &mut LruCache<FlowKey, FlowEntry>,
        info: &TrackerInfo,
    ) {
        let key = FlowKey::from(&info.session_holder);
        if let Some(entry) = closed_flows.get_mut(&key) {
            entry.add(info);
        } else {
            closed_flows.push(key, FlowEntry::new(info));
        }
    }

    pub fn track(
        &self,
        id: u64,
        item: Arc<TrackerInfo>,
        close_notify: oneshot::Sender<()>,
    ) {
        match self.connections.entry(id) {
            Entry::Vacant(entry) => {
                self.connection_count.0.fetch_add(1, Ordering::Relaxed);
                entry.insert((item, Some(close_notify)));
            }
            Entry::Occupied(mut entry) => {
                entry.insert((item, Some(close_notify)));
            }
        }
    }

    /// Untrack a connection.
    /// This method is not async because it is called in Drop.
    /// Non-blocking: pushes an event to the Actor channel.
    pub fn untrack(&self, id: u64) {
        // Update the count before releasing the same entry lock used by track.
        let removed = match self.connections.entry(id) {
            Entry::Occupied(entry) => {
                self.connection_count.0.fetch_sub(1, Ordering::Relaxed);
                Some(entry.remove())
            }
            Entry::Vacant(_) => None,
        };

        if let Some((info, _)) = removed {
            let _ = self.tx.try_send(StatsCommand::ConnectionClosed(ClosedConnection {
                info,
                closed_at: Utc::now(),
            }));
        }
    }

    /// Return `Arc<TrackerInfo>` for every currently-active connection.
    /// Unlike `snapshot()`, this preserves the full `session_holder` so
    /// callers can access destination, source, and network fields directly.
    pub fn active_connections_snapshot(&self) -> Vec<Arc<TrackerInfo>> {
        self.connections
            .iter()
            .map(|r| r.value().0.clone())
            .collect()
    }

    /// Individual connections in reverse removal order, before flow aggregation.
    /// When `since` is set, only connections closed at or after `since` are returned.
    pub(crate) async fn closed_connections(
        &self,
        since: Option<DateTime<Utc>>,
    ) -> Option<Vec<ClosedConnection>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StatsCommand::GetClosedConnections { since, reply })
            .await
            .ok()?;
        rx.await.ok()
    }

    /// Return a snapshot of pre-aggregated recently closed flows.
    pub async fn closed_flows_snapshot(
        &self,
    ) -> HashMap<FlowKey, FlowEntry> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.send(StatsCommand::GetClosedFlows(reply_tx)).await.is_ok() {
            reply_rx.await.unwrap_or_default()
        } else {
            HashMap::new()
        }
    }

    /// Return per-user traffic accumulated since the last call (for both closed
    /// and currently-active connections) and reset all counters.
    ///
    /// Called by the `/user-stats` REST endpoint so FAC can poll for deltas.
    pub fn drain_user_stats(&self) -> HashMap<String, UserTraffic> {
        let mut result = HashMap::new();
        for r in self.user_traffic.iter() {
            let upload = r.value().upload.swap(0, Ordering::Relaxed);
            let download = r.value().download.swap(0, Ordering::Relaxed);
            if upload != 0 || download != 0 {
                result.insert(r.key().to_string(), UserTraffic { upload, download });
            }
        }
        // The entry lock excludes new handles during reclamation. An active
        // worker holds an Arc, so its counters cannot be removed while writing.
        self.user_traffic.retain(|_, counters| {
            Arc::strong_count(counters) > 1
                || counters.upload.load(Ordering::Relaxed) != 0
                || counters.download.load(Ordering::Relaxed) != 0
        });
        result
    }

    /// Signal a connection to close.
    ///
    /// This deliberately does **not** remove the map entry. The tracker sees the
    /// signal on its next poll, returns `BrokenPipe`/EOF, and is dropped — and
    /// its `Drop` calls [`Manager::untrack`], which pushes the flow into
    /// `closed_flows`. Removing the entry here would make that `untrack` a no-op
    /// and silently lose the closed-flow record.
    pub fn close(&self, id: u64) {
        if let Some(mut entry) = self.connections.get_mut(&id)
            && let Some(close_notify) = entry.value_mut().1.take()
        {
            let _ = close_notify.send(());
        }
    }

    pub fn close_all(&self) {
        self.association_lifetimes.close_all();
        let keys: Vec<u64> = self.connections.iter().map(|r| *r.key()).collect();
        for key in keys {
            self.close(key);
        }
    }

    pub(crate) fn register_udp_association(
        &self,
        id: u64,
        close: oneshot::Sender<()>,
    ) -> AssociationGuard {
        self.association_lifetimes.register(id, close)
    }

    pub(crate) fn user_counters(&self, user: &Arc<str>) -> Arc<UserTrafficCounters> {
        self.user_traffic.entry(user.clone()).or_default().clone()
    }

    pub fn push_uploaded(&self, n: usize) {
        self.upload_total.0.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn push_downloaded(&self, n: usize) {
        self.download_total.0.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn traffic_summary(&self) -> (u64, u64, u64, u64, usize) {
        (
            self.upload_blip.load(Ordering::Relaxed),
            self.download_blip.load(Ordering::Relaxed),
            self.upload_total.0.load(Ordering::Relaxed),
            self.download_total.0.load(Ordering::Relaxed),
            self.connection_count.0.load(Ordering::Relaxed),
        )
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            download_total: self.download_total.0.load(Ordering::Relaxed),
            upload_total: self.upload_total.0.load(Ordering::Relaxed),
            connections: self.active_connections_snapshot(),
            memory: self.memory_usage(),
        }
    }

    fn shrink_connections(&self, capacity: usize, len: usize) {
        debug!(
            "shrinking connections DashMap from capacity {} (active len: {})",
            capacity,
            len
        );
        self.connections.shrink_to_fit();
    }

    pub fn memory_usage(&self) -> usize {
        memory_stats().map(|x| x.physical_mem).unwrap_or(0)
    }

    /// Test helper: directly populate `user_traffic` to simulate closed
    /// connections without going through the full `Tracked` machinery.
    #[cfg(test)]
    pub fn inject_closed_user_bytes(
        &self,
        user: &str,
        upload: u64,
        download: u64,
    ) {
        let user: Arc<str> = Arc::from(user);
        let counters = self.user_counters(&user);
        counters.upload.fetch_add(upload, Ordering::Relaxed);
        counters.download.fetch_add(download, Ordering::Relaxed);
    }

    async fn kick_off(this: Weak<Self>, cancel: CancellationToken) {
        let mut ticker = interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut shrink_controller = ShrinkController::new();
        let mut prev_upload = 0u64;
        let mut prev_download = 0u64;

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = ticker.tick() => {}
            }
            // Last owner gone — nothing left to tick for.
            let Some(me) = this.upgrade() else { break };
            let cur_upload = me.upload_total.0.load(Ordering::Relaxed);
            let cur_download = me.download_total.0.load(Ordering::Relaxed);
            let up_blip = cur_upload.saturating_sub(prev_upload);
            let down_blip = cur_download.saturating_sub(prev_download);
            prev_upload = cur_upload;
            prev_download = cur_download;

            me.upload_blip.store(up_blip, Ordering::Relaxed);
            me.download_blip.store(down_blip, Ordering::Relaxed);

            let len = me.connections.len();
            let capacity = me.connections.capacity();
            let total_traffic_rate = up_blip.saturating_add(down_blip);

            if shrink_controller.should_shrink(len, capacity, total_traffic_rate) {
                me.shrink_connections(capacity, len);
            }
        }
    }
}

/// Controller to safely trigger DashMap shrinkage only during genuine, sustained idle periods,
/// preventing thrashing and lock contention during traffic bursts.
#[derive(Debug)]
struct ShrinkController {
    /// Consecutive seconds during which connection count and capacity met the shrink criteria.
    low_watermark_seconds: u32,
    /// Seconds elapsed since the last shrink operation (cooldown tracking).
    cooldown_seconds: u32,
}

impl ShrinkController {
    /// Minimum consecutive seconds of low connection count and low traffic required before shrinking.
    const REQUIRED_IDLE_SECONDS: u32 = 60;
    /// Minimum seconds between consecutive shrink operations to prevent thrashing.
    const COOLDOWN_SECONDS: u32 = 300;
    /// Maximum traffic rate (upload + download) in bytes/sec to still be considered an idle period (512 KB/s).
    const MAX_IDLE_TRAFFIC_BYTES_PER_SEC: u64 = 512 * 1024;

    fn new() -> Self {
        Self {
            low_watermark_seconds: 0,
            // Initialize with cooldown satisfied so first shrink after a peak isn't unnecessarily delayed.
            cooldown_seconds: Self::COOLDOWN_SECONDS,
        }
    }

    /// Evaluates conditions on each 1-second tick and returns true if shrinking should be performed.
    fn should_shrink(&mut self, len: usize, capacity: usize, current_traffic_rate: u64) -> bool {
        self.cooldown_seconds = self.cooldown_seconds.saturating_add(1);

        // If capacity is not bloated, reset idle period counter.
        if capacity <= 512 || capacity <= len.saturating_mul(4) {
            self.low_watermark_seconds = 0;
            return false;
        }

        // If there is significant active network throughput, we are not in an idle window.
        if current_traffic_rate > Self::MAX_IDLE_TRAFFIC_BYTES_PER_SEC {
            self.low_watermark_seconds = 0;
            return false;
        }

        self.low_watermark_seconds = self.low_watermark_seconds.saturating_add(1);

        if self.cooldown_seconds >= Self::COOLDOWN_SECONDS
            && self.low_watermark_seconds >= Self::REQUIRED_IDLE_SECONDS
        {
            self.cooldown_seconds = 0;
            self.low_watermark_seconds = 0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn track_connection(manager: &Manager, id: u64) {
        let info = Arc::new(TrackerInfo { id, ..Default::default() });
        let (tx, _) = tokio::sync::oneshot::channel();
        manager.track(id, info, tx);
    }

    #[tokio::test]
    async fn connection_count_handles_replacements_and_close() {
        let manager = Manager::new();
        track_connection(&manager, 1);
        track_connection(&manager, 1);
        assert_eq!(manager.traffic_summary().4, 1);
        track_connection(&manager, 2);
        track_connection(&manager, 1);
        manager.close(1);
        assert_eq!(manager.traffic_summary().4, 2);
        manager.untrack(1);
        manager.untrack(1);
        assert_eq!(manager.traffic_summary().4, 1);
        manager.untrack(2);
        assert_eq!(manager.traffic_summary().4, 0);
        assert!(manager.active_connections_snapshot().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn connection_count_survives_concurrent_same_id_updates() {
        let manager = Manager::new();
        let mut tasks = Vec::new();
        for worker in 0..8 {
            let manager = manager.clone();
            tasks.push(tokio::spawn(async move {
                for step in 0..256 {
                    let id = (worker + step) % 4;
                    track_connection(&manager, id);
                    tokio::task::yield_now().await;
                    manager.untrack(id);
                }
            }));
        }
        for task in tasks { task.await.unwrap(); }
        assert_eq!(manager.traffic_summary().4, 0);
        assert!(manager.active_connections_snapshot().is_empty());
    }

    #[tokio::test]
    async fn test_drain_user_stats_empty() {
        let mgr = Manager::new();
        let stats = mgr.drain_user_stats();
        assert!(stats.is_empty(), "fresh manager should have no user stats");
    }

    #[tokio::test]
    async fn test_drain_user_stats_returns_closed_connection_bytes() {
        let mgr = Manager::new();
        mgr.inject_closed_user_bytes("user1", 1000, 2000);

        let stats = mgr.drain_user_stats();
        let u = stats.get("user1").expect("user1 not found");
        assert_eq!(u.upload, 1000);
        assert_eq!(u.download, 2000);
    }

    #[tokio::test]
    async fn test_drain_user_stats_resets_on_read() {
        let mgr = Manager::new();
        mgr.inject_closed_user_bytes("user1", 500, 750);

        let first = mgr.drain_user_stats();
        assert!(!first.is_empty());

        let second = mgr.drain_user_stats();
        assert!(
            second.is_empty(),
            "second drain should be empty after reset"
        );
    }

    #[tokio::test]
    async fn test_drain_user_stats_multiple_users() {
        let mgr = Manager::new();
        mgr.inject_closed_user_bytes("alice", 100, 200);
        mgr.inject_closed_user_bytes("bob", 300, 400);

        let stats = mgr.drain_user_stats();
        assert_eq!(stats.len(), 2);
        assert_eq!(stats["alice"].upload, 100);
        assert_eq!(stats["alice"].download, 200);
        assert_eq!(stats["bob"].upload, 300);
        assert_eq!(stats["bob"].download, 400);
    }

    #[tokio::test]
    async fn test_drain_user_stats_accumulates_across_connections() {
        let mgr = Manager::new();
        // Same user closes two separate connections before a drain.
        mgr.inject_closed_user_bytes("user1", 100, 200);
        mgr.inject_closed_user_bytes("user1", 50, 80);

        let stats = mgr.drain_user_stats();
        let u = stats.get("user1").expect("user1 not found");
        assert_eq!(u.upload, 150, "upload should be sum of both connections");
        assert_eq!(
            u.download, 280,
            "download should be sum of both connections"
        );
    }

    #[tokio::test]
    async fn closed_history_is_bounded_and_newest_first() {
        let mgr = Manager::new();
        let _guard = mgr.start_for_test().drop_guard();
        track_connection(&mgr, 0);
        for id in 1..=MAX_CLOSED_CONNECTIONS as u64 + 1 {
            track_connection(&mgr, id);
            mgr.untrack(id);
            mgr.untrack(id);
        }
        let history = mgr.closed_connections(None).await.unwrap();
        assert_eq!(history.len(), MAX_CLOSED_CONNECTIONS);
        for (i, item) in history.iter().enumerate() {
            assert_eq!(item.info.id, (MAX_CLOSED_CONNECTIONS + 1 - i) as u64);
        }
    }

    #[tokio::test]
    async fn closed_history_filters_by_since() {
        use chrono::TimeDelta;

        let mgr = Manager::new();
        let _guard = mgr.start_for_test().drop_guard();
        let now = Utc::now();
        let old = ClosedConnection {
            info: Arc::new(TrackerInfo { id: 1, ..Default::default() }),
            closed_at: now - TimeDelta::minutes(12),
        };
        let boundary = ClosedConnection {
            info: Arc::new(TrackerInfo { id: 2, ..Default::default() }),
            closed_at: now - TimeDelta::minutes(5),
        };
        let recent = ClosedConnection {
            info: Arc::new(TrackerInfo { id: 3, ..Default::default() }),
            closed_at: now - TimeDelta::minutes(2),
        };
        mgr.tx.send(StatsCommand::ConnectionClosed(old)).await.unwrap();
        mgr.tx.send(StatsCommand::ConnectionClosed(boundary)).await.unwrap();
        mgr.tx.send(StatsCommand::ConnectionClosed(recent)).await.unwrap();

        let within_5m = mgr
            .closed_connections(Some(now - TimeDelta::minutes(5)))
            .await
            .unwrap();
        let ids: Vec<u64> = within_5m.iter().map(|c| c.info.id).collect();
        assert_eq!(ids, vec![3, 2]);

        let within_10m = mgr
            .closed_connections(Some(now - TimeDelta::minutes(10)))
            .await
            .unwrap();
        let ids: Vec<u64> = within_10m.iter().map(|c| c.info.id).collect();
        assert_eq!(ids, vec![3, 2]);

        let all = mgr.closed_connections(None).await.unwrap();
        let ids: Vec<u64> = all.iter().map(|c| c.info.id).collect();
        assert_eq!(ids, vec![3, 2, 1]);
    }

    #[tokio::test]
    async fn test_closed_flows_pre_aggregation() {
        use crate::session::SocksAddr;
        use std::net::SocketAddr;

        let mgr = Manager::new();
        let _guard = mgr.start_for_test().drop_guard();

        let mut sess1 = Session::default();
        sess1.destination = SocksAddr::Domain("example.com".into(), 443);
        sess1.source = "192.168.1.10:12345".parse::<SocketAddr>().unwrap();
        sess1.country = Some("US".into());
        sess1.asn = Some("Cloudflare".into());

        let tracker1 = Arc::new(TrackerInfo::new(sess1.clone(), None));
        tracker1.record_upload(100);
        tracker1.record_download(200);

        let (close_tx1, _) = oneshot::channel();
        mgr.track(sess1.id, tracker1, close_tx1);

        let mut sess2 = Session::default();
        sess2.destination = SocksAddr::Domain("example.com".into(), 443);
        sess2.source = "192.168.1.20:12346".parse::<SocketAddr>().unwrap();

        let tracker2 = Arc::new(TrackerInfo::new(sess2.clone(), None));
        tracker2.record_upload(300);
        tracker2.record_download(400);

        let (close_tx2, _) = oneshot::channel();
        mgr.track(sess2.id, tracker2, close_tx2);

        // Untrack both (they close)
        mgr.untrack(sess1.id);
        mgr.untrack(sess2.id);

        tokio::task::yield_now().await;

        let history = mgr.closed_connections(None).await.unwrap();
        assert_eq!(history.len(), 2);
        let latest = serde_json::to_value(&history[0]).unwrap();
        assert_eq!(latest["id"], sess2.id.to_string());
        assert_eq!(latest["metadata"]["sourcePort"], 12346);
        assert_eq!(latest["upload"], 300);
        assert_eq!(latest["download"], 400);
        assert!(history[0].closed_at >= history[0].info.start_time);
        assert!(latest["closedAt"].is_string());

        let closed = mgr.closed_flows_snapshot().await;
        let key = FlowKey {
            dst_host: "example.com".into(),
            dst_port: 443,
            is_tcp: true,
        };

        let entry = closed.get(&key).expect("flow key should exist");
        assert_eq!(entry.conn_count(), 2);
        assert_eq!(entry.active_count(), 0);
        assert_eq!(entry.closed_count(), 2);
        assert_eq!(entry.upload_total, 400);
        assert_eq!(entry.download_total, 600);
        assert_eq!(entry.src_ips.len(), 2);
        assert_eq!(entry.country.as_deref(), Some("US"));
        assert_eq!(entry.asn.as_deref(), Some("Cloudflare"));
    }

    #[tokio::test]
    async fn test_connections_shrink_via_controller() {
        let mgr = Manager::new();
        // Insert 2000 connections to force DashMap growth
        for i in 0..2000u64 {
            let mut sess = Session::default();
            sess.id = i;
            let tracker = Arc::new(TrackerInfo::new(sess, None));
            let (tx, _) = oneshot::channel();
            mgr.track(i, tracker, tx);
        }

        let cap_before = mgr.connections.capacity();
        assert!(cap_before >= 2000, "capacity should expand to accommodate 2000 items");

        // Remove 1990 connections, keeping only 10 live
        for i in 0..1990u64 {
            mgr.untrack(i);
        }
        let len = mgr.connections.len();
        assert_eq!(len, 10);

        // Before shrink, capacity remains high due to tombstone retention
        let capacity = mgr.connections.capacity();
        assert!(capacity > 512);

        // Trigger shrink once ShrinkController approves sustained idle period
        let mut controller = ShrinkController::new();
        for _ in 0..59 {
            assert!(!controller.should_shrink(len, capacity, 0));
        }
        assert!(controller.should_shrink(len, capacity, 0));
        mgr.shrink_connections(capacity, len);

        let cap_after = mgr.connections.capacity();
        assert!(
            cap_after < cap_before,
            "capacity should shrink significantly (before: {}, after: {})",
            cap_before,
            cap_after
        );
        assert!(
            cap_after <= 512,
            "capacity should be shrunk near active count, got {}",
            cap_after
        );
    }

    #[test]
    fn tracker_info_serializes_expected_fields() {
        let mut sess = Session::default();
        sess.id = 42;
        sess.push_chain("DIRECT");
        let tracker = TrackerInfo::new(sess, None);
        tracker.record_upload(12);
        tracker.record_download(34);

        let value = serde_json::to_value(&tracker).unwrap();
        let obj = value.as_object().unwrap();
        assert_eq!(obj["id"], "42");
        assert_eq!(obj["upload"], 12);
        assert_eq!(obj["download"], 34);
        assert_eq!(obj["chains"], serde_json::json!(["DIRECT"]));
        assert_eq!(obj["rule"], "");
        assert_eq!(obj["rulePayload"], "");
        assert!(obj["metadata"].is_object());
        assert_eq!(
            obj["start"].as_str().unwrap(),
            tracker.start_time.to_rfc3339()
        );
    }

    #[test]
    fn test_shrink_controller_logic() {
        let mut controller = ShrinkController::new();

        // 1. Not bloated: capacity <= 512 or <= len * 4 -> should NOT shrink
        for _ in 0..100 {
            assert!(!controller.should_shrink(200, 500, 0));
        }

        // 2. Bloated, but high traffic -> should NOT shrink
        for _ in 0..100 {
            assert!(!controller.should_shrink(10, 2048, 1024 * 1024));
        }

        // 3. Bloated and low traffic, but before 60s threshold -> should NOT shrink
        for _ in 0..59 {
            assert!(!controller.should_shrink(10, 2048, 100));
        }

        // 4. Exactly at 60s of sustained low traffic & bloated capacity -> TRIGGER shrink!
        assert!(controller.should_shrink(10, 2048, 100));

        // 5. Immediately after shrinking, cooldown is active (300s) -> should NOT shrink
        for _ in 0..299 {
            assert!(!controller.should_shrink(10, 2048, 100));
        }

        // 6. After cooldown finishes and 60s sustained idle -> can trigger again
        assert!(controller.should_shrink(10, 2048, 100));
    }
}


