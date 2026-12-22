use std::{
    cmp::{Ordering, Reverse},
    collections::{BinaryHeap, HashMap, HashSet, VecDeque},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use parking_lot::Mutex;

use super::{
    config::{EcmpMode, ResolvedEcmpConfig},
    planner::{self, COLD_START_MAX_INITIAL},
    port_guard::LocalPortGuard,
    probe::ProbeOutcome,
    quality::{
        BaselineLearner, MAINTENANCE_INTERVAL_SECS, Observation, PORT_REFRESH_SECS,
        PORT_TTL_SECS, ProbeKind, median_of, round_ms,
    },
    scope::{LocalIpCache, PoolScope},
    stats::{
        BusinessCounters, BusinessOutcome, EcmpPortEntrySnapshot, EcmpProxySummary,
        EcmpTargetSnapshot, EcmpTargetStatsSnapshot, FallbackReason, SampleBucket,
        ScopeQualityStats,
    },
};
use crate::proxy::utils::TcpConnectMetrics;

pub(crate) const COLD_START_BATCH_GAP_SECS: i64 = 2;
const MAX_CONSECUTIVE_FAILURES: u32 = 3;
const TOP_PORTS_SNAPSHOT_LIMIT: usize = 32;
const EPOCH_HEADROOM_SECS: i64 = 7200;

#[inline]
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[inline]
pub(crate) fn ms_to_us(ms: f64) -> u32 {
    if !ms.is_finite() || ms <= 0.0 {
        return 0;
    }
    ((ms * 1000.0).round() as u64).clamp(1, u32::MAX as u64) as u32
}

#[inline]
pub(crate) fn us_to_ms(us: u32) -> f64 {
    us as f64 / 1000.0
}

/// Compact 12-byte per-port record stored sparsely only for measured/cooling
/// ports. Unmeasured ports consume zero memory.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CompactPortRecord {
    /// Seconds since `PortInventory::epoch` (0 = never measured).
    pub measured_rel: u32,
    /// Cooldown expiry in seconds since `PortInventory::epoch` (0 = no cooldown).
    pub hold_rel: u32,
    /// Qualified handshake RTT in microseconds (0 = not qualified / eliminated).
    pub rtt_us: u32,
}

impl CompactPortRecord {
    #[inline]
    pub fn measured_at(self, epoch: i64) -> i64 {
        if self.measured_rel == 0 {
            0
        } else {
            epoch + i64::from(self.measured_rel)
        }
    }

    #[inline]
    pub fn hold_until(self, epoch: i64) -> i64 {
        if self.hold_rel == 0 {
            0
        } else {
            epoch + i64::from(self.hold_rel)
        }
    }

    #[inline]
    pub fn is_good(self, epoch: i64, now: i64) -> bool {
        self.rtt_us > 0 && self.measured_at(epoch) > now - PORT_TTL_SECS
    }

    #[inline]
    pub fn needs_refresh(self, epoch: i64, now: i64) -> bool {
        if !self.is_good(epoch, now) {
            return true;
        }
        now - self.measured_at(epoch) >= PORT_REFRESH_SECS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadyPortEntry {
    pub port: u16,
    pub rtt_us: u32,
    pub measured_rel: u32,
}

impl ReadyPortEntry {
    /// Deterministic strict-weak-ordering key: bucket by 100us RTT band, prefer
    /// newer measurements within the same 100us band, then exact RTT and port.
    #[inline]
    fn sort_key(&self) -> (u32, Reverse<u32>, u32, u16) {
        (
            self.rtt_us / 100,
            Reverse(self.measured_rel),
            self.rtt_us,
            self.port,
        )
    }
}

impl Ord for ReadyPortEntry {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for ReadyPortEntry {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ScheduledProbe {
    pub port: u16,
    pub kind: ProbeKind,
    pub scope_gen: u64,
}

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
    Connected(Option<TcpConnectMetrics>),
    BindConflict,
    Timeout,
    PathError,
    TargetRejected,
}

/// Owned port state: sparse quality records, sorted ready ports, cooldown heap,
/// active lease/probe occupancy, and retest candidates.
pub(crate) struct PortInventory {
    pub epoch: i64,
    pub measured: HashMap<u16, CompactPortRecord>,
    pub ready_ports: Vec<ReadyPortEntry>,
    pub cooling_heap: BinaryHeap<Reverse<(i64, u16)>>,
    pub cooling_good: HashSet<u16>,
    pub in_use: HashSet<u16>,
    pub reserved: HashSet<u16>,
    pub waiting_retest: Vec<u16>,
    pub scan_cursor: usize,
}

impl PortInventory {
    fn new() -> Self {
        Self {
            epoch: now_unix().saturating_sub(EPOCH_HEADROOM_SECS),
            measured: HashMap::new(),
            ready_ports: Vec::new(),
            cooling_heap: BinaryHeap::new(),
            cooling_good: HashSet::new(),
            in_use: HashSet::new(),
            reserved: HashSet::new(),
            waiting_retest: Vec::new(),
            scan_cursor: 0,
        }
    }

    fn reset(&mut self) {
        self.epoch = now_unix().saturating_sub(EPOCH_HEADROOM_SECS);
        self.measured.clear();
        self.ready_ports.clear();
        self.cooling_heap.clear();
        self.cooling_good.clear();
        self.in_use.clear();
        self.reserved.clear();
        self.waiting_retest.clear();
        self.scan_cursor = 0;
    }

    #[inline]
    pub fn to_rel(&self, unix_ts: i64) -> u32 {
        if unix_ts <= self.epoch {
            1
        } else {
            (unix_ts - self.epoch).min(i64::from(u32::MAX)) as u32
        }
    }

    pub fn remove_ready(&mut self, port: u16) {
        if let Some(pos) = self.ready_ports.iter().position(|e| e.port == port) {
            self.ready_ports.remove(pos);
        }
    }

    pub fn insert_ready(&mut self, entry: ReadyPortEntry) {
        self.remove_ready(entry.port);
        let pos = self.ready_ports.partition_point(|e| *e < entry);
        self.ready_ports.insert(pos, entry);
    }

    pub fn mark_cooldown(&mut self, port: u16, until: i64, now: i64) {
        let rel = self.to_rel(until);
        let rec = self.measured.entry(port).or_default();
        if rel > rec.hold_rel {
            rec.hold_rel = rel;
        }
        let is_good = rec.is_good(self.epoch, now);
        let effective_until = rec.hold_until(self.epoch);
        if effective_until > now {
            self.remove_ready(port);
            if is_good && !self.in_use.contains(&port) && !self.reserved.contains(&port) {
                self.cooling_good.insert(port);
                self.cooling_heap.push(Reverse((effective_until, port)));
            }
        }
    }

    pub fn qualify_port(
        &mut self,
        cfg: &ResolvedEcmpConfig,
        port: u16,
        rtt_ms: f64,
        measured_at: i64,
        now: i64,
    ) {
        if !cfg.port_range.contains(port) || cfg.exclusions.is_excluded(port) {
            return;
        }
        if measured_at <= now - PORT_TTL_SECS {
            return;
        }
        let rtt_us = ms_to_us(rtt_ms);
        if rtt_us == 0 {
            self.disqualify_port(port, now);
            return;
        }
        let measured_rel = self.to_rel(measured_at);
        let rec = self.measured.entry(port).or_default();
        rec.measured_rel = measured_rel;
        rec.rtt_us = rtt_us;
        let hold_until = rec.hold_until(self.epoch);

        if self.in_use.contains(&port) || self.reserved.contains(&port) {
            self.remove_ready(port);
            self.cooling_good.remove(&port);
            return;
        }

        if hold_until > now {
            self.remove_ready(port);
            self.cooling_good.insert(port);
            self.cooling_heap.push(Reverse((hold_until, port)));
        } else {
            self.cooling_good.remove(&port);
            self.insert_ready(ReadyPortEntry {
                port,
                rtt_us,
                measured_rel,
            });
        }
    }

    pub fn disqualify_port(&mut self, port: u16, now: i64) {
        let measured_rel = self.to_rel(now);
        if let Some(rec) = self.measured.get_mut(&port) {
            rec.rtt_us = 0;
            rec.measured_rel = measured_rel;
        }
        self.remove_ready(port);
        self.cooling_good.remove(&port);
    }

    /// Restore an already-qualified port back into `ready_ports` (or
    /// `cooling_good` if still cooling), e.g. when a queued Recheck probe
    /// skipped launch due to cross-target `LocalPortGuard` contention or when
    /// a zero-cooldown lease is released.
    pub fn restore_ready_if_qualified(&mut self, port: u16, now: i64) {
        if self.in_use.contains(&port) || self.reserved.contains(&port) {
            return;
        }
        if let Some(&rec) = self.measured.get(&port)
            && rec.is_good(self.epoch, now)
        {
            let hold_until = rec.hold_until(self.epoch);
            if hold_until > now {
                self.cooling_good.insert(port);
                self.cooling_heap.push(Reverse((hold_until, port)));
            } else {
                self.insert_ready(ReadyPortEntry {
                    port,
                    rtt_us: rec.rtt_us,
                    measured_rel: rec.measured_rel,
                });
            }
        }
    }

    /// Move qualified ports whose cooldown expired back into `ready_ports` and
    /// drop expired TTL entries from the small active indices.
    pub fn drain_expired_cooling(&mut self, now: i64) {
        while let Some(&Reverse((until, port))) = self.cooling_heap.peek() {
            if until > now {
                break;
            }
            self.cooling_heap.pop();
            let Some(&rec) = self.measured.get(&port) else {
                self.cooling_good.remove(&port);
                continue;
            };
            if rec.hold_until(self.epoch) > now {
                continue;
            }
            self.cooling_good.remove(&port);
            if rec.is_good(self.epoch, now)
                && !self.in_use.contains(&port)
                && !self.reserved.contains(&port)
            {
                self.insert_ready(ReadyPortEntry {
                    port,
                    rtt_us: rec.rtt_us,
                    measured_rel: rec.measured_rel,
                });
            }
        }

        let epoch = self.epoch;
        let measured = &self.measured;
        self.ready_ports.retain(|e| {
            measured
                .get(&e.port)
                .is_some_and(|rec| rec.is_good(epoch, now) && rec.hold_until(epoch) <= now)
        });
        self.cooling_good.retain(|port| {
            measured
                .get(port)
                .is_some_and(|rec| rec.is_good(epoch, now) && rec.hold_until(epoch) > now)
        });
    }

    /// Remove stale non-cooling records from the sparse map to bound memory,
    /// and prune waiting retest candidates whose measurement records expired.
    pub fn gc_stale_records(&mut self, now: i64) {
        let epoch = self.epoch;
        let in_use = &self.in_use;
        let reserved = &self.reserved;
        self.measured.retain(|port, rec| {
            in_use.contains(port)
                || reserved.contains(port)
                || rec.hold_until(epoch) > now
                || (rec.measured_rel > 0 && now - rec.measured_at(epoch) < PORT_TTL_SECS)
        });
        let measured = &self.measured;
        self.waiting_retest.retain(|port| {
            measured.get(port).is_some_and(|rec| {
                rec.measured_rel > 0 && now - rec.measured_at(epoch) < PORT_TTL_SECS - 45
            })
        });
    }

    #[inline]
    pub fn is_port_ready_local(&self, cfg: &ResolvedEcmpConfig, now: i64, port: u16) -> bool {
        if !cfg.port_range.contains(port)
            || cfg.exclusions.is_excluded(port)
            || self.in_use.contains(&port)
            || self.reserved.contains(&port)
        {
            return false;
        }
        self.measured
            .get(&port)
            .is_none_or(|rec| rec.hold_until(self.epoch) <= now)
    }

    #[inline]
    pub fn free_inventory_count(&self) -> usize {
        self.ready_ports.len() + self.cooling_good.len()
    }
}

/// Active probe batch state: pending queue, inflight count, and round samples.
#[derive(Default)]
pub(crate) struct ProbeBatch {
    pub queue: VecDeque<ScheduledProbe>,
    pub inflight: usize,
    pub open: bool,
    pub count: u64,
    pub control_round: Vec<Observation>,
    pub seed_round: Vec<Observation>,
    pub retest_round: Vec<Observation>,
}

impl ProbeBatch {
    fn reset_for_scope(&mut self) {
        self.queue.clear();
        self.open = false;
        self.control_round.clear();
        self.seed_round.clear();
        self.retest_round.clear();
    }
}

/// Probe scheduling timers, failure pause state, and cold-start progress.
pub(crate) struct ProbeSchedule {
    pub cold: bool,
    pub initial_explored: usize,
    pub next_batch_at: i64,
    pub next_maintenance_at: i64,
    pub retry_after: i64,
    pub last_measured_at: i64,
    pub consecutive_failures: u32,
    pub pause_reason: Option<String>,
    pub retest_requested: bool,
}

impl Default for ProbeSchedule {
    fn default() -> Self {
        Self {
            cold: true,
            initial_explored: 0,
            next_batch_at: 0,
            next_maintenance_at: 0,
            retry_after: 0,
            last_measured_at: 0,
            consecutive_failures: 0,
            pause_reason: None,
            retest_requested: false,
        }
    }
}

impl ProbeSchedule {
    fn reset_for_scope(&mut self) {
        self.cold = true;
        self.initial_explored = 0;
        self.next_batch_at = 0;
        self.next_maintenance_at = 0;
        self.retry_after = 0;
        self.consecutive_failures = 0;
        self.pause_reason = None;
    }
}

pub(crate) struct TargetInner {
    pub scope: Option<PoolScope>,
    pub scope_gen: u64,
    pub ports: PortInventory,
    pub batch: ProbeBatch,
    pub baseline: BaselineLearner,
    pub schedule: ProbeSchedule,
    pub counters: BusinessCounters,
    pub stats: ScopeQualityStats,
}

impl TargetInner {
    fn new() -> Self {
        Self {
            scope: None,
            scope_gen: 1,
            ports: PortInventory::new(),
            batch: ProbeBatch::default(),
            baseline: BaselineLearner::default(),
            schedule: ProbeSchedule::default(),
            counters: BusinessCounters::default(),
            stats: ScopeQualityStats::default(),
        }
    }

    fn reset_scope_data(&mut self, new_scope: Option<PoolScope>) {
        self.scope_gen = self.scope_gen.wrapping_add(1).max(1);
        self.scope = new_scope;
        self.ports.reset();
        self.batch.reset_for_scope();
        self.baseline.reset();
        self.schedule.reset_for_scope();
        self.stats.reset();
    }

    /// Reset learned quality, measurement timestamps, and cold-start progress
    /// while preserving active per-port `hold_until` cooldowns to avoid TCP
    /// TIME_WAIT bind collisions. Shared by manual retest and failure-pause
    /// recovery so small port ranges can re-explore immediately once resumed.
    pub(crate) fn reset_quality_for_reprobe(&mut self, now: i64) {
        self.baseline.reset();
        self.ports.ready_ports.clear();
        self.ports.cooling_good.clear();
        self.ports.cooling_heap.clear();
        self.ports.waiting_retest.clear();
        self.batch.control_round.clear();
        self.batch.seed_round.clear();
        self.batch.retest_round.clear();
        for rec in self.ports.measured.values_mut() {
            rec.measured_rel = 0;
            rec.rtt_us = 0;
        }
        self.schedule.cold = true;
        self.schedule.initial_explored = 0;
        self.schedule.consecutive_failures = 0;
        self.schedule.next_batch_at = 0;
        self.schedule.next_maintenance_at = 0;
        self.ports.gc_stale_records(now);
    }

    pub fn complete_batch(&mut self, cfg: &ResolvedEcmpConfig, now: i64) {
        let cutoff = now - PORT_TTL_SECS;
        let mut controls = std::mem::take(&mut self.batch.control_round);
        controls.retain(|obs| obs.measured_at > cutoff);
        let mut seeds = std::mem::take(&mut self.batch.seed_round);
        seeds.retain(|obs| obs.measured_at > cutoff);

        let mut unbiased = Vec::with_capacity(controls.len() + seeds.len());
        unbiased.extend(controls.iter().map(|obs| obs.ms));
        unbiased.extend(seeds.iter().map(|obs| obs.ms));
        self.baseline.learn(&unbiased, cfg.strategy);

        let cut = self.baseline.cut;
        let mut limit = cut;
        if self.baseline.split {
            for obs in seeds {
                if obs.ms <= cut {
                    self.ports
                        .qualify_port(cfg, obs.port, obs.ms, obs.measured_at, now);
                }
            }
        } else {
            let ctrl_rtts: Vec<f64> = controls.iter().map(|obs| obs.ms).collect();
            let ctrl_med = median_of(&ctrl_rtts);
            if ctrl_med > 0.0 && (limit <= 0.0 || ctrl_med < limit) {
                limit = ctrl_med;
            }
            seeds.sort_by(|a, b| a.ms.total_cmp(&b.ms));
            let take = seeds.len().div_ceil(5);
            for obs in seeds.into_iter().take(take) {
                if !self.ports.waiting_retest.contains(&obs.port) {
                    self.ports.waiting_retest.push(obs.port);
                }
            }
        }

        let retests = std::mem::take(&mut self.batch.retest_round);
        for obs in retests {
            self.stats.checked += 1;
            if limit > 0.0 && obs.ms <= limit && obs.measured_at > cutoff {
                self.stats.kept += 1;
                self.ports
                    .qualify_port(cfg, obs.port, obs.ms, obs.measured_at, now);
            }
        }

        self.batch.open = false;
        self.schedule.last_measured_at = now;
        let cooldown = cfg.cooldown_secs as i64;
        let max_initial = COLD_START_MAX_INITIAL.min(cfg.usable_ports);
        let free = self.ports.free_inventory_count();

        if self.schedule.initial_explored >= max_initial || free >= cfg.stock {
            self.schedule.cold = false;
        }

        // Decouple per-port cooldown (strictly `cooldown_secs`) from inter-batch
        // pacing so fresh unprobed ports can advance cold start quickly and
        // waiting retests can run as soon as their individual cooldowns expire.
        self.schedule.next_batch_at = if self.schedule.cold {
            if cooldown > 0 {
                now + COLD_START_BATCH_GAP_SECS
            } else {
                now
            }
        } else if free < cfg.stock
            && let Some(ready_at) = planner::earliest_waiting_retest_ready_at(self, now)
        {
            ready_at
        } else if cooldown > 0 {
            now + cooldown + 5
        } else {
            now
        };
        if self.schedule.next_maintenance_at == 0 {
            self.schedule.next_maintenance_at = now + MAINTENANCE_INTERVAL_SECS;
        }

        self.ports.gc_stale_records(now);
    }

    pub fn compute_state(
        &self,
        cfg: &ResolvedEcmpConfig,
        available: usize,
        cooling: usize,
    ) -> &'static str {
        if self.schedule.pause_reason.is_some() {
            "paused"
        } else if cfg.mode == EcmpMode::Observe {
            "observe"
        } else if available > 0 {
            "active"
        } else if cooling > 0 {
            "cooling"
        } else {
            "warming"
        }
    }
}

pub struct EcmpTarget {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub config: Arc<ResolvedEcmpConfig>,
    guard: Arc<LocalPortGuard>,
    local_ip_cache: Arc<LocalIpCache>,
    selected: AtomicBool,
    scope_gen: AtomicU64,
    inner: Mutex<TargetInner>,
}

impl std::fmt::Debug for EcmpTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcmpTarget")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .finish()
    }
}

/// RAII lease tying a preferred local source port to a live TCP connection.
///
/// Field ordering in `EcmpTrackedStream` ensures the OS socket is closed before
/// this lease drops. Dropping a lease without calling `feedback()` (e.g. when a
/// Happy Eyeballs branch is cancelled) releases `LocalPortGuard` and applies
/// cooldown without penalizing port quality or distorting business statistics.
pub struct EcmpPortLease {
    target: Arc<EcmpTarget>,
    scope_gen: u64,
    dst_addr: SocketAddr,
    port: u16,
    resolved: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TargetScheduleStatus {
    pub has_scope: bool,
    pub inflight: usize,
    pub has_queued_probes: bool,
    pub next_schedule_unix: Option<i64>,
}

impl EcmpTarget {
    pub fn new(
        name: String,
        server: String,
        port: u16,
        config: Arc<ResolvedEcmpConfig>,
        guard: Arc<LocalPortGuard>,
        local_ip_cache: Arc<LocalIpCache>,
    ) -> Arc<Self> {
        let inner = TargetInner::new();
        let scope_gen = inner.scope_gen;
        Arc::new(Self {
            name,
            server,
            port,
            config,
            guard,
            local_ip_cache,
            selected: AtomicBool::new(false),
            scope_gen: AtomicU64::new(scope_gen),
            inner: Mutex::new(inner),
        })
    }

    /// Returns whether this outbound is currently selected by an active proxy
    /// group (Selector / URL-Test / Fallback / GLOBAL).
    #[inline]
    pub fn is_selected(&self) -> bool {
        self.selected.load(AtomicOrdering::Acquire)
    }

    /// Update selection priority flag. Returns `true` if the flag changed.
    #[inline]
    pub fn set_selected(&self, selected: bool) -> bool {
        self.selected.swap(selected, AtomicOrdering::AcqRel) != selected
    }

    pub fn local_ip_cache(&self) -> &Arc<LocalIpCache> {
        &self.local_ip_cache
    }

    /// Lock-free read of the current scope generation.
    #[inline]
    pub fn current_scope_gen(&self) -> u64 {
        self.scope_gen.load(AtomicOrdering::Acquire)
    }

    pub fn current_scope(&self) -> Option<PoolScope> {
        self.inner.lock().scope.clone()
    }

    /// Update the active scope if endpoint/local_ip/interface/mark changed.
    /// Returns `true` if the scope changed and the pool was reset.
    pub fn ensure_scope(&self, new_scope: PoolScope) -> bool {
        let mut inner = self.inner.lock();
        if inner.scope.as_ref() == Some(&new_scope) {
            return false;
        }
        inner.reset_scope_data(Some(new_scope));
        self.scope_gen
            .store(inner.scope_gen, AtomicOrdering::Release);
        true
    }

    pub fn invalidate_for_network_change(&self) {
        let mut inner = self.inner.lock();
        inner.reset_scope_data(None);
        self.scope_gen
            .store(inner.scope_gen, AtomicOrdering::Release);
    }

    pub fn request_retest(&self) {
        let mut inner = self.inner.lock();
        inner.schedule.retest_requested = true;
        inner.schedule.retry_after = 0;
        inner.schedule.pause_reason = None;
    }

    #[cfg(test)]
    pub fn is_warming(&self) -> bool {
        let inner = self.inner.lock();
        inner.schedule.cold
            && inner.scope.is_some()
            && inner.schedule.pause_reason.is_none()
    }

    #[cfg(test)]
    pub(crate) fn is_batch_open(&self) -> bool {
        self.inner.lock().batch.open
    }

    #[cfg(test)]
    pub(crate) fn is_retest_requested(&self) -> bool {
        self.inner.lock().schedule.retest_requested
    }

    /// Snapshot all scheduling-relevant fields under a single lock acquisition
    /// so the scheduler can make concurrency and wakeup decisions cleanly.
    pub(crate) fn schedule_status(&self, now: i64) -> TargetScheduleStatus {
        let inner = self.inner.lock();
        let has_scope = inner.scope.is_some();
        TargetScheduleStatus {
            has_scope,
            inflight: inner.batch.inflight,
            has_queued_probes: has_scope && !inner.batch.queue.is_empty(),
            next_schedule_unix: planner::next_schedule_at(&inner, &self.config, now),
        }
    }

    /// O(1)/O(k) hot-path acquisition of an immediately usable preferred port.
    /// Does not commit terminal fallback counters so Happy Eyeballs racing
    /// avoids double counting.
    pub fn try_acquire_preferred_port(
        self: &Arc<Self>,
        scope: &PoolScope,
    ) -> AcquireAttempt {
        let now = now_unix();
        let mut inner = self.inner.lock();

        if inner.scope.as_ref() != Some(scope)
            || self.config.mode != EcmpMode::Live
            || inner.schedule.pause_reason.is_some()
        {
            return AcquireAttempt::NoPort(FallbackReason::Inactive);
        }

        inner.ports.drain_expired_cooling(now);
        let is_v6 = scope.dst_addr.is_ipv6();
        let scope_gen = inner.scope_gen;

        let mut picked: Option<u16> = None;
        let mut idx = 0;
        while idx < inner.ports.ready_ports.len() {
            let entry = inner.ports.ready_ports[idx];
            if self.config.exclusions.is_excluded(entry.port)
                || inner.ports.in_use.contains(&entry.port)
                || inner.ports.reserved.contains(&entry.port)
            {
                inner.ports.ready_ports.remove(idx);
                continue;
            }
            if self.guard.try_acquire(is_v6, entry.port) {
                inner.ports.ready_ports.remove(idx);
                picked = Some(entry.port);
                break;
            }
            idx += 1;
        }

        if let Some(port) = picked {
            inner.ports.in_use.insert(port);
            inner.counters.preferred_attempted += 1;
            return AcquireAttempt::Leased(EcmpPortLease {
                target: Arc::clone(self),
                scope_gen,
                dst_addr: scope.dst_addr,
                port,
                resolved: false,
            });
        }

        if inner.schedule.cold {
            AcquireAttempt::NoPort(FallbackReason::Inactive)
        } else {
            AcquireAttempt::NoPort(FallbackReason::Empty)
        }
    }

    /// Commit the single terminal business outcome for a completed connection
    /// attempt (called once per `EcmpConnector::connect_stream` after Happy
    /// Eyeballs racing settles).
    pub fn commit_business_outcome(&self, outcome: BusinessOutcome) {
        if outcome == BusinessOutcome::ObserveOrdinary {
            return;
        }
        let mut inner = self.inner.lock();
        match outcome {
            BusinessOutcome::PreferredConnected => inner.counters.issued += 1,
            BusinessOutcome::PreferredFailed => inner.counters.preferred_failed += 1,
            BusinessOutcome::Fallback(FallbackReason::Inactive) => {
                inner.counters.fallback_inactive += 1;
            }
            BusinessOutcome::Fallback(FallbackReason::Empty) => {
                inner.counters.fallback_empty += 1;
            }
            BusinessOutcome::Fallback(FallbackReason::BindError) => {
                inner.counters.fallback_bind_error += 1;
            }
            BusinessOutcome::Fallback(FallbackReason::ConnectError) => {
                inner.counters.fallback_connect_error += 1;
            }
            BusinessOutcome::ObserveOrdinary => {}
        }
    }

    /// Record an ordinary ephemeral TCP handshake result, discarding stale
    /// results if a scope/network change occurred while the dial was in flight
    /// or if the dialed endpoint/egress context does not match the active
    /// probed scope (e.g. IPv6 Happy Eyeballs fallback against an IPv4 pool).
    pub fn record_ordinary_handshake(
        &self,
        scope_gen: u64,
        scope: &PoolScope,
        rtt_ms: f64,
        retransmitted: bool,
        success: bool,
    ) {
        let mut inner = self.inner.lock();
        if inner.scope_gen != scope_gen || inner.scope.as_ref() != Some(scope) {
            return;
        }
        inner.stats.ordinary.attempted += 1;
        if success {
            inner.stats.ordinary.connected += 1;
            if retransmitted {
                inner.stats.ordinary.retransmit += 1;
            } else if rtt_ms > 0.0 {
                inner.stats.ordinary.record_rtt(rtt_ms);
            }
        } else {
            inner.stats.ordinary.failed += 1;
        }
    }

    fn apply_port_feedback(
        &self,
        scope_gen: u64,
        port: u16,
        feedback: PortFeedback,
    ) {
        let now = now_unix();
        let mut inner = self.inner.lock();
        if inner.scope_gen != scope_gen {
            return;
        }

        match feedback {
            PortFeedback::Connected(metrics) => {
                inner.stats.business.attempted += 1;
                inner.stats.business.connected += 1;
                let retransmitted = metrics.is_some_and(|m| m.retransmitted);
                if retransmitted {
                    inner.stats.business.retransmit += 1;
                    inner.ports.disqualify_port(port, now);
                } else if let Some(m) = metrics {
                    if m.rtt_ms > 0.0 {
                        inner.stats.business.record_rtt(m.rtt_ms);
                    }
                    let cut = inner.baseline.cut;
                    if m.rtt_ms > 0.0 && (cut <= 0.0 || m.rtt_ms <= cut) {
                        let measured_rel = inner.ports.to_rel(now);
                        let rec = inner.ports.measured.entry(port).or_default();
                        rec.measured_rel = measured_rel;
                        rec.rtt_us = ms_to_us(m.rtt_ms);
                    } else {
                        inner.ports.disqualify_port(port, now);
                    }
                }
            }
            PortFeedback::BindConflict => {
                inner.stats.business.bind_error += 1;
                let cooldown = self.config.cooldown_secs.max(1) as i64;
                inner.ports.mark_cooldown(port, now + cooldown, now);
            }
            PortFeedback::Timeout => {
                inner.stats.business.attempted += 1;
                inner.stats.business.timeout += 1;
                inner.ports.disqualify_port(port, now);
            }
            PortFeedback::PathError => {
                inner.stats.business.attempted += 1;
                inner.stats.business.failed += 1;
                inner.ports.disqualify_port(port, now);
            }
            PortFeedback::TargetRejected => {
                inner.stats.business.attempted += 1;
                inner.stats.business.failed += 1;
            }
        }
    }

    fn release_port_lease(&self, scope_gen: u64, is_v6: bool, port: u16) {
        let now = now_unix();
        {
            let mut inner = self.inner.lock();
            if inner.scope_gen == scope_gen {
                inner.ports.in_use.remove(&port);
                let cooldown = self.config.cooldown_secs as i64;
                if cooldown > 0 {
                    inner.ports.mark_cooldown(port, now + cooldown, now);
                } else {
                    inner.ports.restore_ready_if_qualified(port, now);
                }
            }
        }
        self.guard.release(is_v6, port);
    }

    /// Pop the next probe job if this target is eligible to launch one now.
    /// Rate pacing is owned solely by the scheduler's token buckets.
    pub fn pop_next_probe(
        &self,
        per_target_max_inflight: usize,
    ) -> Option<(PoolScope, ScheduledProbe)> {
        self.pop_next_probe_at(now_unix(), per_target_max_inflight)
    }

    pub(crate) fn pop_next_probe_at(
        &self,
        now: i64,
        per_target_max_inflight: usize,
    ) -> Option<(PoolScope, ScheduledProbe)> {
        let mut inner = self.inner.lock();
        planner::schedule_if_needed(&mut inner, &self.config, &self.guard, now);

        if inner.batch.inflight >= per_target_max_inflight {
            return None;
        }
        let scope = inner.scope.clone()?;
        let is_v6 = scope.dst_addr.is_ipv6();

        while let Some(job) = inner.batch.queue.pop_front() {
            let is_cooling = inner
                .ports
                .measured
                .get(&job.port)
                .is_some_and(|rec| rec.hold_until(inner.ports.epoch) > now);
            if job.scope_gen != inner.scope_gen
                || self.config.exclusions.is_excluded(job.port)
                || is_cooling
            {
                inner.ports.reserved.remove(&job.port);
                if job.kind == ProbeKind::Recheck && is_cooling {
                    inner.ports.restore_ready_if_qualified(job.port, now);
                }
                continue;
            }
            if !self.guard.try_acquire(is_v6, job.port) {
                inner.ports.reserved.remove(&job.port);
                if job.kind == ProbeKind::Recheck {
                    inner.ports.restore_ready_if_qualified(job.port, now);
                }
                continue;
            }
            inner.batch.inflight += 1;
            if job.kind == ProbeKind::Explore && inner.schedule.cold {
                inner.schedule.initial_explored += 1;
            }
            match job.kind {
                ProbeKind::Explore => {
                    inner.stats.explore.attempted += 1;
                }
                ProbeKind::Control => {
                    inner.stats.control.attempted += 1;
                }
                ProbeKind::Recheck => {
                    inner.stats.recheck.attempted += 1;
                }
            }
            return Some((scope, job));
        }

        if inner.batch.open && inner.batch.inflight == 0 && inner.batch.queue.is_empty() {
            inner.complete_batch(&self.config, now);
        }
        None
    }

    pub fn finish_probe(
        &self,
        scope: &PoolScope,
        job: ScheduledProbe,
        outcome: ProbeOutcome,
    ) {
        self.finish_probe_at(now_unix(), scope, job, outcome);
    }

    pub(crate) fn finish_probe_at(
        &self,
        now: i64,
        scope: &PoolScope,
        job: ScheduledProbe,
        outcome: ProbeOutcome,
    ) {
        self.guard.release(scope.dst_addr.is_ipv6(), job.port);

        let mut inner = self.inner.lock();
        inner.batch.inflight = inner.batch.inflight.saturating_sub(1);
        inner.ports.reserved.remove(&job.port);

        if inner.scope_gen != job.scope_gen || inner.scope.as_ref() != Some(scope) {
            return;
        }

        // Apply cooldown uniformly to ALL probed ports (including out-of-range
        // Control ports); `gc_stale_records` cleans up expired temporary entries.
        let cooldown = self.config.cooldown_secs as i64;
        if cooldown > 0 {
            inner.ports.mark_cooldown(job.port, now + cooldown, now);
        }

        // A failure pause can close the batch while other probes are in flight.
        // No subsequent batch opens until all of those probes have returned.
        if !inner.batch.open {
            return;
        }

        let record_into = |bucket: &mut SampleBucket, outcome: ProbeOutcome| match outcome {
            ProbeOutcome::Connected(m) => {
                bucket.connected += 1;
                if m.retransmitted {
                    bucket.retransmit += 1;
                } else if m.rtt_ms > 0.0 {
                    bucket.record_rtt(m.rtt_ms);
                }
            }
            ProbeOutcome::BindConflict => bucket.bind_error += 1,
            ProbeOutcome::Timeout => bucket.timeout += 1,
            ProbeOutcome::Failed => bucket.failed += 1,
        };

        match job.kind {
            ProbeKind::Explore => {
                record_into(&mut inner.stats.explore, outcome);
            }
            ProbeKind::Control => {
                record_into(&mut inner.stats.control, outcome);
            }
            ProbeKind::Recheck => {
                record_into(&mut inner.stats.recheck, outcome);
            }
        }

        match outcome {
            ProbeOutcome::BindConflict => {
                // Local bind conflict means no SYN was sent; do not penalize target health.
            }
            ProbeOutcome::Connected(metrics) => {
                // Any completed TCP handshake proves the target is reachable;
                // separate target liveness from per-port path quality.
                inner.schedule.consecutive_failures = 0;
                if !metrics.retransmitted && metrics.rtt_ms > 0.0 {
                    if job.kind != ProbeKind::Control
                        && self.config.port_range.contains(job.port)
                    {
                        let measured_rel = inner.ports.to_rel(now);
                        let rec = inner.ports.measured.entry(job.port).or_default();
                        rec.measured_rel = measured_rel;
                        rec.rtt_us = 0;
                        inner.ports.remove_ready(job.port);
                        inner.ports.cooling_good.remove(&job.port);
                    }
                    match job.kind {
                        ProbeKind::Explore => {
                            inner.batch.seed_round.push(Observation {
                                port: job.port,
                                ms: metrics.rtt_ms,
                                measured_at: now,
                            });
                        }
                        ProbeKind::Recheck => {
                            inner.batch.retest_round.push(Observation {
                                port: job.port,
                                ms: metrics.rtt_ms,
                                measured_at: now,
                            });
                        }
                        ProbeKind::Control => {
                            inner.batch.control_round.push(Observation {
                                port: job.port,
                                ms: metrics.rtt_ms,
                                measured_at: now,
                            });
                        }
                    }
                } else if self.config.port_range.contains(job.port) {
                    // Retransmitted or invalid-RTT handshake disqualifies only this port.
                    inner.ports.disqualify_port(job.port, now);
                }
            }
            ProbeOutcome::Timeout | ProbeOutcome::Failed => {
                inner.schedule.consecutive_failures += 1;
                if self.config.port_range.contains(job.port) {
                    inner.ports.disqualify_port(job.port, now);
                }
                if inner.schedule.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                    inner.schedule.retry_after = now + MAINTENANCE_INTERVAL_SECS;
                    inner.schedule.pause_reason = Some("probe_failures".to_string());
                    let drained: Vec<_> = inner.batch.queue.drain(..).collect();
                    for queued in drained {
                        inner.ports.reserved.remove(&queued.port);
                    }
                    inner.batch.open = false;
                    inner.reset_quality_for_reprobe(now);
                    return;
                }
            }
        }

        if inner.batch.open && inner.batch.inflight == 0 && inner.batch.queue.is_empty() {
            inner.complete_batch(&self.config, now);
        }
    }

    #[cfg(test)]
    pub fn snapshot(&self) -> EcmpTargetSnapshot {
        self.snapshot_with_identity(String::new(), String::new())
    }

    pub fn snapshot_with_identity(
        &self,
        id: String,
        provider: String,
    ) -> EcmpTargetSnapshot {
        let now = now_unix();
        let mut inner = self.inner.lock();
        inner.ports.drain_expired_cooling(now);
        let available = inner.ports.ready_ports.len();
        let cooling = inner.ports.cooling_good.len();
        let cut = inner.baseline.cut;
        let state = inner.compute_state(&self.config, available, cooling);
        let method = if inner.baseline.split {
            "bands"
        } else {
            "percentile"
        };

        let business = inner.stats.business.report(cut);
        let ordinary = inner.stats.ordinary.report(cut);
        let control = inner.stats.control.report(cut);
        let recheck = inner.stats.recheck.report(cut);
        let explore = inner.stats.explore.report(cut);
        let gain_ms = inner.stats.estimate_gain_ms();
        let next_probe_at =
            planner::next_schedule_at(&inner, &self.config, now).unwrap_or(0);

        let mut top_ports = Vec::new();
        for (&port, &rec) in &inner.ports.measured {
            if self.config.exclusions.is_excluded(port)
                || !rec.is_good(inner.ports.epoch, now)
            {
                continue;
            }
            let hold_until = rec.hold_until(inner.ports.epoch);
            let status = if inner.ports.in_use.contains(&port) {
                "in_use"
            } else if inner.ports.reserved.contains(&port) {
                "probing"
            } else if hold_until > now {
                "cooling"
            } else {
                "ready"
            };
            top_ports.push(EcmpPortEntrySnapshot {
                port,
                rtt_ms: round_ms(us_to_ms(rec.rtt_us)),
                status,
                measured_at: rec.measured_at(inner.ports.epoch),
                cooldown_remaining_secs: (hold_until - now).max(0),
            });
        }
        top_ports.sort_by(|a, b| a.rtt_ms.total_cmp(&b.rtt_ms));
        top_ports.truncate(TOP_PORTS_SNAPSHOT_LIMIT);

        EcmpTargetSnapshot {
            id,
            name: self.name.clone(),
            provider,
            server: self.server.clone(),
            port: self.port,
            resolved_addr: inner.scope.as_ref().map(|s| s.dst_addr.to_string()),
            local_ip: inner.scope.as_ref().map(|s| s.local_ip.to_string()),
            iface: inner.scope.as_ref().and_then(|s| s.iface_name.clone()),
            mode: self.config.mode.as_str(),
            strategy: self.config.strategy.as_str(),
            ip_version: self.config.ip_version.as_str(),
            disable_ipv6_autoflowlabel: self.config.disable_ipv6_autoflowlabel,
            selected: self.is_selected(),
            state,
            pause_reason: inner.schedule.pause_reason.clone(),
            method,
            boundary_ms: round_ms(cut),
            stock_target: self.config.stock,
            available,
            cooling,
            in_use: inner.ports.in_use.len(),
            candidates: inner.ports.waiting_retest.len(),
            pending_probes: inner.batch.queue.len() + inner.batch.inflight,
            batch_count: inner.batch.count,
            preferred_attempted: inner.counters.preferred_attempted,
            issued: inner.counters.issued,
            preferred_failed: inner.counters.preferred_failed,
            fallback_empty: inner.counters.fallback_empty,
            fallback_inactive: inner.counters.fallback_inactive,
            fallback_bind_error: inner.counters.fallback_bind_error,
            fallback_connect_error: inner.counters.fallback_connect_error,
            checked: inner.stats.checked,
            kept: inner.stats.kept,
            gain_ms,
            last_measured_at: inner.schedule.last_measured_at,
            next_probe_at,
            port_range: self.config.port_range.format_range(),
            stats: EcmpTargetStatsSnapshot {
                business,
                ordinary,
                control,
                recheck,
                explore,
            },
            top_ports,
        }
    }

    /// Lightweight summary for proxy cards (`GET /proxies`). Reads directly from
    /// the target mutex without scanning ports, sorting RTTs, or allocating.
    pub fn proxy_summary(&self) -> EcmpProxySummary {
        let now = now_unix();
        let mut inner = self.inner.lock();
        inner.ports.drain_expired_cooling(now);
        let available = inner.ports.ready_ports.len();
        let cooling = inner.ports.cooling_good.len();
        EcmpProxySummary {
            enabled: true,
            mode: self.config.mode.as_str(),
            state: inner.compute_state(&self.config, available, cooling),
            method: if inner.baseline.split {
                "bands"
            } else {
                "percentile"
            },
            available,
            cooling,
            in_use: inner.ports.in_use.len(),
            issued: inner.counters.issued,
            fallback: inner.counters.total_fallback(),
            boundary_ms: round_ms(inner.baseline.cut),
            gain_ms: inner.stats.estimate_gain_ms(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;
    use crate::app::ecmp::{
        config::{EcmpOption, GlobalEcmpConfig},
        planner::{COLD_START_INITIAL_BATCH, CONTROL_BATCH},
    };

    fn test_target(cooldown_secs: u64, port_range: Option<&str>) -> Arc<EcmpTarget> {
        let mut global = GlobalEcmpConfig::default();
        global.cooldown_secs = cooldown_secs;
        let opt = EcmpOption {
            enabled: true,
            stock: 8,
            port_range: port_range.map(ToOwned::to_owned),
            ..Default::default()
        };
        let cfg = Arc::new(opt.resolve(&global).unwrap());
        EcmpTarget::new(
            "test-node".to_string(),
            "127.0.0.1".to_string(),
            443,
            cfg,
            Arc::new(LocalPortGuard::new()),
            Arc::new(LocalIpCache::new()),
        )
    }

    fn start_test_probe(target: &EcmpTarget, port: u16, kind: ProbeKind) -> ScheduledProbe {
        let mut inner = target.inner.lock();
        assert!(target.guard.try_acquire(false, port));
        assert!(inner.ports.reserved.insert(port));
        inner.batch.open = true;
        inner.batch.inflight += 1;
        ScheduledProbe { port, kind, scope_gen: inner.scope_gen }
    }

    #[test]
    fn ready_port_entry_ordering_is_strict_total_and_transitive() {
        let a = ReadyPortEntry {
            port: 61001,
            rtt_us: 1000,
            measured_rel: 10,
        };
        let b = ReadyPortEntry {
            port: 61002,
            rtt_us: 1080,
            measured_rel: 20,
        };
        let c = ReadyPortEntry {
            port: 61003,
            rtt_us: 1160,
            measured_rel: 30,
        };
        // B and A are in the same 100us bucket (10), B is newer => B < A.
        assert!(b < a);
        // C is in bucket 11 => A < C and B < C (no cycle!).
        assert!(a < c);
        assert!(b < c);
    }

    #[test]
    fn bimodal_cold_start_qualifies_fast_band_and_leases_after_cooldown() {
        let target = test_target(0, None);
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());

        let mut launched = Vec::new();
        while let Some((s, job)) = target.pop_next_probe(64) {
            assert_eq!(s, scope);
            launched.push(job);
        }
        assert_eq!(launched.len(), COLD_START_INITIAL_BATCH);

        let mut fast_ports = HashSet::new();
        for (idx, job) in launched.into_iter().enumerate() {
            let is_fast = idx < 24;
            if is_fast {
                fast_ports.insert(job.port);
            }
            let rtt_ms = if is_fast { 128.0 } else { 142.0 };
            target.finish_probe(
                &scope,
                job,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms,
                    retransmitted: false,
                }),
            );
        }

        let snap = target.snapshot();
        assert_eq!(snap.method, "bands");
        assert!(snap.boundary_ms > 130.0 && snap.boundary_ms < 140.0);
        assert!(snap.available > 0);
        assert_eq!(snap.state, "active");

        let mut lease = match target.try_acquire_preferred_port(&scope) {
            AcquireAttempt::Leased(l) => l,
            AcquireAttempt::NoPort(r) => panic!("expected preferred port lease, got {r:?}"),
        };
        assert!(fast_ports.contains(&lease.port()));
        lease.feedback(PortFeedback::Connected(Some(TcpConnectMetrics {
            rtt_ms: 127.5,
            retransmitted: false,
        })));
        target.commit_business_outcome(BusinessOutcome::PreferredConnected);
        drop(lease);

        let snap2 = target.snapshot();
        assert_eq!(snap2.issued, 1);
        assert_eq!(snap2.stats.business.connected, 1);
    }

    #[test]
    fn small_port_range_with_real_cooldown_converges_and_retest_respects_cooldown() {
        let target = test_target(125, Some("61000-61063"));
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());

        let t0 = now_unix();
        // Round 1: initial 48 fresh probes with continuous RTTs (no bimodal split).
        let mut r1 = Vec::new();
        while let Some((_, job)) = target.pop_next_probe_at(t0, 64) {
            r1.push(job);
        }
        assert_eq!(r1.len(), 48);
        for (idx, job) in r1.into_iter().enumerate() {
            target.finish_probe_at(
                t0,
                &scope,
                job,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: 50.0 + (idx as f64) * 0.4,
                    retransmitted: false,
                }),
            );
        }
        assert!(target.is_warming());

        // Round 2: after the short cold-start inter-batch gap (not full 125s cooldown),
        // the remaining 16 unprobed ports are explored immediately while already-probed
        // ports strictly stay in their 125s individual cooldown.
        let t1 = t0 + COLD_START_BATCH_GAP_SECS + 1;
        let mut r2 = Vec::new();
        while let Some((_, job)) = target.pop_next_probe_at(t1, 64) {
            r2.push(job);
        }
        assert!(
            r2.iter().any(|j| j.kind == ProbeKind::Explore),
            "expected remaining unprobed fresh ports to be explored in round 2"
        );
        assert!(
            r2.iter().all(|j| j.kind != ProbeKind::Recheck),
            "cooling ports must not be rechecked before their 125s cooldown expires"
        );
        for (idx, job) in r2.into_iter().enumerate() {
            target.finish_probe_at(
                t1,
                &scope,
                job,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: 50.1 + (idx as f64) * 0.4,
                    retransmitted: false,
                }),
            );
        }

        // Round 3: all 64 usable ports are now measured within TTL -> cold start must exit.
        let t2 = t1 + 130;
        let mut r3 = Vec::new();
        while let Some((_, job)) = target.pop_next_probe_at(t2, 64) {
            r3.push(job);
        }
        for job in r3 {
            target.finish_probe_at(
                t2,
                &scope,
                job,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: 48.0,
                    retransmitted: false,
                }),
            );
        }
        let _ = target.pop_next_probe_at(t2 + 130, 64);
        assert!(
            !target.is_warming(),
            "small port range must exit warming once all usable ports are measured"
        );

        // Manual retest resets measurement timestamps while preserving active cooldowns:
        // at t2+10 (ports still cooling from t2), cooling ports are NOT immediately re-bound.
        target.request_retest();
        let t_retest_early = t2 + 10;
        let mut early = Vec::new();
        while let Some((_, job)) = target.pop_next_probe_at(t_retest_early, 64) {
            early.push(job);
        }
        // After full cooldown passes, all 64 ports are eligible again for fresh retest.
        let t_retest_ready = t2 + 135;
        for job in early {
            target.finish_probe_at(
                t_retest_early,
                &scope,
                job,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: 55.0,
                    retransmitted: false,
                }),
            );
        }
        let mut after_cooldown = Vec::new();
        while let Some((_, job)) = target.pop_next_probe_at(t_retest_ready, 64) {
            after_cooldown.push(job);
        }
        assert!(
            !after_cooldown.is_empty(),
            "manual retest must schedule fresh probes once port cooldowns expire"
        );
    }

    #[test]
    fn out_of_range_control_port_records_cooldown_and_stale_ordinary_is_ignored() {
        let target = test_target(125, Some("61000-61100"));
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());
        let gen1 = target.current_scope_gen();

        let now = now_unix();
        let ctrl_job = start_test_probe(&target, 15000, ProbeKind::Control);
        target.finish_probe_at(
            now,
            &scope,
            ctrl_job,
            ProbeOutcome::Connected(TcpConnectMetrics {
                rtt_ms: 42.0,
                retransmitted: false,
            }),
        );
        {
            let inner = target.inner.lock();
            let rec = inner
                .ports
                .measured
                .get(&15000)
                .expect("out-of-range control port must record cooldown");
            assert!(rec.hold_until(inner.ports.epoch) >= now + 125);
        }

        // Switch scope and verify stale ordinary handshake from gen1 is discarded.
        let scope2 = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        assert!(target.ensure_scope(scope2.clone()));
        target.record_ordinary_handshake(gen1, &scope, 99.0, false, true);
        assert_eq!(target.snapshot().stats.ordinary.attempted, 0);

        // Even with the current scope_gen, a mismatched scope (e.g. IPv6 fallback
        // against an IPv4 pool) must not contaminate this scope's ordinary bucket.
        let gen2 = target.current_scope_gen();
        target.record_ordinary_handshake(gen2, &scope, 88.0, false, true);
        assert_eq!(target.snapshot().stats.ordinary.attempted, 0);

        target.record_ordinary_handshake(gen2, &scope2, 55.0, false, true);
        assert_eq!(target.snapshot().stats.ordinary.attempted, 1);
    }

    #[test]
    fn scope_change_resets_quality_stats_and_old_lease_releases_guard_cleanly() {
        let guard = Arc::new(LocalPortGuard::new());
        let cfg = Arc::new(
            EcmpOption {
                enabled: true,
                stock: 8,
                ..Default::default()
            }
            .resolve(&GlobalEcmpConfig {
                cooldown_secs: 0,
                ..Default::default()
            })
            .unwrap(),
        );
        let target = EcmpTarget::new(
            "scope-test".to_string(),
            "127.0.0.1".to_string(),
            443,
            cfg,
            Arc::clone(&guard),
            Arc::new(LocalIpCache::new()),
        );
        let scope1 = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
            local_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope1.clone());
        let gen1 = target.current_scope_gen();
        target.record_ordinary_handshake(gen1, &scope1, 120.0, false, true);

        let mut jobs = Vec::new();
        while let Some((_, j)) = target.pop_next_probe(64) {
            jobs.push(j);
        }
        for (idx, j) in jobs.into_iter().enumerate() {
            let rtt = if idx < 24 { 20.0 } else { 40.0 };
            target.finish_probe(
                &scope1,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: rtt,
                    retransmitted: false,
                }),
            );
        }

        let lease = match target.try_acquire_preferred_port(&scope1) {
            AcquireAttempt::Leased(l) => l,
            AcquireAttempt::NoPort(r) => panic!("expected lease, got {r:?}"),
        };
        let leased_port = lease.port();
        assert!(guard.is_busy(false, leased_port));

        let scope2 = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 443),
            local_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            iface_name: None,
            so_mark: None,
        };
        assert!(target.ensure_scope(scope2));

        let snap = target.snapshot();
        assert_eq!(snap.stats.ordinary.valid, 0);
        assert_eq!(snap.stats.explore.valid, 0);

        drop(lease);
        assert!(!guard.is_busy(false, leased_port));
    }

    #[test]
    fn percentile_candidate_count_rounds_up_exactly_once() {
        assert_eq!(5usize.div_ceil(5), 1);
        assert_eq!(16usize.div_ceil(5), 4);
        assert_eq!(32usize.div_ceil(5), 7);
        assert_eq!(48usize.div_ceil(5), 10);
    }

    #[test]
    fn maintenance_with_full_stock_runs_control_and_advances_deadline_without_spinning() {
        let target = test_target(125, Some("61000-61127"));
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());

        let t0 = now_unix();
        // Cold start round with bimodal RTTs so 24 fast ports exceed target stock (8).
        let mut jobs = Vec::new();
        while let Some((_, job)) = target.pop_next_probe_at(t0, 64) {
            jobs.push(job);
        }
        assert_eq!(jobs.len(), COLD_START_INITIAL_BATCH);
        for (idx, job) in jobs.into_iter().enumerate() {
            let rtt_ms = if idx < 24 { 20.0 } else { 40.0 };
            target.finish_probe_at(
                t0,
                &scope,
                job,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms,
                    retransmitted: false,
                }),
            );
        }

        let maint_at = {
            let inner = target.inner.lock();
            assert!(!inner.schedule.cold, "cold start should complete once stock >= target");
            assert!(inner.schedule.next_maintenance_at > t0);
            inner.schedule.next_maintenance_at
        };

        // At maintenance time (15m), ports are not yet old enough for 30m recheck.
        // Planner still schedules Control baseline maintenance and advances deadline.
        let mut maint_jobs = Vec::new();
        while let Some((_, job)) = target.pop_next_probe_at(maint_at, 64) {
            maint_jobs.push(job);
        }
        assert_eq!(maint_jobs.len(), CONTROL_BATCH);
        assert!(maint_jobs.iter().all(|j| j.kind == ProbeKind::Control));
        for job in maint_jobs {
            target.finish_probe_at(
                maint_at,
                &scope,
                job,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: 35.0,
                    retransmitted: false,
                }),
            );
        }

        let next_after_maint = {
            let inner = target.inner.lock();
            assert!(
                inner.schedule.next_maintenance_at > maint_at,
                "next_maintenance_at must advance after control maintenance batch"
            );
            planner::next_schedule_at(&inner, &target.config, maint_at)
        };
        assert!(
            next_after_maint.is_some_and(|ts| ts > maint_at),
            "scheduler deadline must be strictly in the future after maintenance"
        );

        // Edge case: even if every port is excluded/cooling so zero probes can be
        // enqueued when maintenance fires, deadline still advances (> now).
        let guard = Arc::new(LocalPortGuard::new());
        let cfg = Arc::new(
            EcmpOption {
                enabled: true,
                stock: 16,
                port_range: Some("61000-61063".to_string()),
                exclude_ports: vec!["1024-60999".to_string(), "61064-65535".to_string()],
                ..Default::default()
            }
            .resolve(&GlobalEcmpConfig {
                cooldown_secs: 125,
                ..Default::default()
            })
            .unwrap(),
        );
        let constrained = EcmpTarget::new(
            "constrained-maint".to_string(),
            "127.0.0.1".to_string(),
            443,
            cfg,
            guard,
            Arc::new(LocalIpCache::new()),
        );
        constrained.ensure_scope(scope.clone());
        let t1 = t0 + 1000;
        {
            let mut inner = constrained.inner.lock();
            inner.schedule.cold = false;
            inner.baseline.cut = 30.0;
            inner.baseline.split = true;
            for port in 61000..=61063 {
                inner.ports.mark_cooldown(port, t1 + 125, t1);
                inner.ports.qualify_port(&constrained.config, port, 20.0, t1, t1);
            }
            inner.schedule.next_maintenance_at = t1;
            inner.schedule.next_batch_at = 0;
        }
        assert!(constrained.pop_next_probe_at(t1, 64).is_none());
        let next_constrained = {
            let inner = constrained.inner.lock();
            planner::next_schedule_at(&inner, &constrained.config, t1)
        };
        assert!(
            next_constrained.is_some_and(|ts| ts > t1),
            "no-op maintenance branch must advance deadline strictly past now"
        );
    }

    #[test]
    fn low_stock_earliest_at_is_respected_and_control_maintenance_preserves_good_ports() {
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        let t0 = now_unix();

        // 1. Low stock with an expired-cooldown waiting_retest port must still obey
        //    `next_batch_at` so next_schedule_at and schedule_if_needed never diverge.
        let low = test_target(125, Some("61000-61127"));
        low.ensure_scope(scope.clone());
        {
            let mut inner = low.inner.lock();
            inner.schedule.cold = false;
            inner.ports.waiting_retest.push(61010);
            inner.schedule.next_batch_at = t0 + 30;
            let sched = planner::next_schedule_at(&inner, &low.config, t0);
            assert_eq!(sched, Some(t0 + 30));
        }
        assert!(low.pop_next_probe_at(t0, 16).is_none());

        // 2. Custom low port range (8000-8100): Control samples outside preferred range
        //    and never evicts qualified preferred ports.
        let guard = Arc::new(LocalPortGuard::new());
        let cfg = Arc::new(
            EcmpOption {
                enabled: true,
                stock: 16,
                port_range: Some("8000-8100".to_string()),
                ..Default::default()
            }
            .resolve(&GlobalEcmpConfig {
                cooldown_secs: 0,
                ..Default::default()
            })
            .unwrap(),
        );
        let target = EcmpTarget::new(
            "low-range-control".to_string(),
            "127.0.0.1".to_string(),
            443,
            cfg,
            guard,
            Arc::new(LocalIpCache::new()),
        );
        target.ensure_scope(scope.clone());

        let mut cold_jobs = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
            cold_jobs.push(j);
        }
        for (idx, j) in cold_jobs.into_iter().enumerate() {
            let rtt = if idx < 24 { 20.0 } else { 40.0 };
            target.finish_probe_at(
                t0,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: rtt,
                    retransmitted: false,
                }),
            );
        }
        let (maint_at, ready_before) = {
            let inner = target.inner.lock();
            assert!(!inner.schedule.cold);
            assert!(inner.ports.ready_ports.len() >= 16);
            (inner.schedule.next_maintenance_at, inner.ports.ready_ports.len())
        };

        let mut ctrl_jobs = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(maint_at, 64) {
            ctrl_jobs.push(j);
        }
        assert_eq!(ctrl_jobs.len(), CONTROL_BATCH);
        assert!(ctrl_jobs.iter().all(|j| j.kind == ProbeKind::Control));
        assert!(
            ctrl_jobs.iter().all(|j| !(8000..=8100).contains(&j.port)),
            "control probes for low port range should sample outside preferred range"
        );
        for j in ctrl_jobs {
            target.finish_probe_at(
                maint_at,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: 30.0,
                    retransmitted: false,
                }),
            );
        }
        assert_eq!(target.inner.lock().ports.ready_ports.len(), ready_before);

        // 3. Wide port range (10000-61000) forcing in-range Control sampling must
        //    skip already-qualified preferred ports.
        let wide_guard = Arc::new(LocalPortGuard::new());
        let wide_cfg = Arc::new(
            EcmpOption {
                enabled: true,
                stock: 16,
                port_range: Some("10000-61000".to_string()),
                ..Default::default()
            }
            .resolve(&GlobalEcmpConfig {
                cooldown_secs: 0,
                ..Default::default()
            })
            .unwrap(),
        );
        let wide = EcmpTarget::new(
            "wide-range-control".to_string(),
            "127.0.0.1".to_string(),
            443,
            wide_cfg,
            wide_guard,
            Arc::new(LocalIpCache::new()),
        );
        wide.ensure_scope(scope.clone());
        let mut wide_cold = Vec::new();
        while let Some((_, j)) = wide.pop_next_probe_at(t0, 64) {
            wide_cold.push(j);
        }
        for (idx, j) in wide_cold.into_iter().enumerate() {
            let rtt = if idx < 24 { 20.0 } else { 40.0 };
            wide.finish_probe_at(
                t0,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: rtt,
                    retransmitted: false,
                }),
            );
        }
        let (wide_maint_at, wide_good_ports) = {
            let inner = wide.inner.lock();
            let good: HashSet<u16> = inner.ports.ready_ports.iter().map(|e| e.port).collect();
            assert!(good.len() >= 16);
            (inner.schedule.next_maintenance_at, good)
        };
        let mut wide_ctrl = Vec::new();
        while let Some((_, j)) = wide.pop_next_probe_at(wide_maint_at, 64) {
            wide_ctrl.push(j);
        }
        assert_eq!(wide_ctrl.len(), CONTROL_BATCH);
        for j in wide_ctrl {
            assert!(
                !wide_good_ports.contains(&j.port),
                "in-range control probe must skip already-qualified preferred port {}",
                j.port
            );
            wide.finish_probe_at(
                wide_maint_at,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: 30.0,
                    retransmitted: false,
                }),
            );
        }
        assert_eq!(wide.inner.lock().ports.ready_ports.len(), wide_good_ports.len());
    }

    #[test]
    fn frequent_replenishment_does_not_starve_periodic_maintenance() {
        let target = test_target(0, Some("61000-61300"));
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());

        let t0 = now_unix();
        let mut cold = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
            cold.push(j);
        }
        for (idx, j) in cold.into_iter().enumerate() {
            let rtt = if idx < 12 { 20.0 } else { 40.0 };
            target.finish_probe_at(
                t0,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: rtt,
                    retransmitted: false,
                }),
            );
        }
        let initial_maint_at = target.inner.lock().schedule.next_maintenance_at;
        assert_eq!(initial_maint_at, t0 + MAINTENANCE_INTERVAL_SECS);

        // Repeatedly drop stock and replenish every 3 minutes before initial_maint_at.
        for step in 1..=4 {
            let t = t0 + step * 180;
            {
                let mut inner = target.inner.lock();
                // Disqualify most ready ports so free < stock / 2 triggers replenishment.
                let to_drop: Vec<u16> = inner.ports.ready_ports.iter().skip(1).map(|e| e.port).collect();
                for p in to_drop {
                    inner.ports.disqualify_port(p, t);
                }
            }
            let mut replenish = Vec::new();
            while let Some((_, j)) = target.pop_next_probe_at(t, 64) {
                replenish.push(j);
            }
            assert!(!replenish.is_empty());
            assert!(
                replenish.iter().all(|j| j.kind != ProbeKind::Control),
                "non-maintenance replenishment should not run control"
            );
            for (idx, j) in replenish.into_iter().enumerate() {
                let rtt = if idx < 12 { 20.0 } else { 40.0 };
                target.finish_probe_at(
                    t,
                    &scope,
                    j,
                    ProbeOutcome::Connected(TcpConnectMetrics {
                        rtt_ms: rtt,
                        retransmitted: false,
                    }),
                );
            }
            assert_eq!(
                target.inner.lock().schedule.next_maintenance_at,
                initial_maint_at,
                "replenishment at +{step}*3m must not postpone periodic maintenance"
            );
        }

        // Also verify a replenishment batch started BEFORE initial_maint_at (14:55)
        // that finishes AFTER initial_maint_at (15:12) still does not skip Control.
        let t_straddle_start = initial_maint_at - 5;
        let t_straddle_end = initial_maint_at + 12;
        {
            let mut inner = target.inner.lock();
            let to_drop: Vec<u16> = inner.ports.ready_ports.iter().skip(1).map(|e| e.port).collect();
            for p in to_drop {
                inner.ports.disqualify_port(p, t_straddle_start);
            }
        }
        let mut straddle = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t_straddle_start, 64) {
            straddle.push(j);
        }
        assert!(!straddle.is_empty());
        assert!(straddle.iter().all(|j| j.kind != ProbeKind::Control));
        for (idx, j) in straddle.into_iter().enumerate() {
            let rtt = if idx < 12 { 20.0 } else { 40.0 };
            target.finish_probe_at(
                t_straddle_end,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: rtt,
                    retransmitted: false,
                }),
            );
        }
        assert_eq!(
            target.inner.lock().schedule.next_maintenance_at,
            initial_maint_at,
            "ordinary batch straddling maintenance deadline must not advance next_maintenance_at"
        );

        // Immediately after the straddling batch finishes, Control maintenance fires
        // on the next scheduling opportunity and advances next_maintenance_at.
        let mut maint = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t_straddle_end, 64) {
            maint.push(j);
        }
        assert_eq!(
            maint.iter().filter(|j| j.kind == ProbeKind::Control).count(),
            CONTROL_BATCH,
            "periodic maintenance must run Control batch immediately after straddling replenishment"
        );
        assert_eq!(
            target.inner.lock().schedule.next_maintenance_at,
            t_straddle_end + MAINTENANCE_INTERVAL_SECS,
            "planner must advance next_maintenance_at when maintenance batch is enqueued"
        );
        for j in maint {
            target.finish_probe_at(
                t_straddle_end + 2,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: 30.0,
                    retransmitted: false,
                }),
            );
        }
        assert_eq!(
            target.inner.lock().schedule.next_maintenance_at,
            t_straddle_end + MAINTENANCE_INTERVAL_SECS
        );
    }

    #[test]
    fn maintenance_refreshes_before_candidates_and_respects_stock_gap() {
        // test_target has a stock goal of eight, including one cooling port.
        for (stock, due, candidates) in [(9, 0, 0), (8, 2, 0), (7, 2, 1), (3, 2, 5)] {
            let target = test_target(125, Some("61000-61127"));
            target.ensure_scope(PoolScope {
                dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
                local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                iface_name: None,
                so_mark: None,
            });
            let now = now_unix() + PORT_REFRESH_SECS;
            let mut inner = target.inner.lock();
            inner.schedule.cold = false;
            for i in 0..stock {
                let age = if i < due { PORT_REFRESH_SECS } else { 300 };
                inner.ports.qualify_port(&target.config, 61000 + i, 20.0, now - age, now);
            }
            inner.ports.mark_cooldown(61000 + stock - 1, now + 60, now);
            let measured = inner.ports.to_rel(now - 300);
            for port in 61050..61060 {
                inner.ports.measured.entry(port).or_default().measured_rel = measured;
                inner.ports.waiting_retest.push(port);
            }

            planner::schedule_if_needed(&mut inner, &target.config, &target.guard, now);
            let queue = &inner.batch.queue;
            assert_eq!(
                queue.iter().filter(|j| j.kind == ProbeKind::Control).count(),
                CONTROL_BATCH,
            );
            assert_eq!(queue.iter().any(|j| j.kind == ProbeKind::Explore), stock < 8);
            let rechecks: Vec<_> = queue.iter()
                .filter(|j| j.kind == ProbeKind::Recheck)
                .map(|j| j.port)
                .collect();
            let refresh = if stock < 4 { 0 } else { due };
            let expected: Vec<_> = (61000..61000 + refresh)
                .chain(61050..61050 + candidates)
                .collect();
            assert_eq!(rechecks, expected);
            assert_eq!(inner.ports.waiting_retest.len(), 10 - usize::from(candidates));
        }
    }

    #[test]
    fn recheck_guard_contention_restores_qualified_port_to_ready_pool() {
        let guard = Arc::new(LocalPortGuard::new());
        let cfg = Arc::new(
            EcmpOption {
                enabled: true,
                stock: 8,
                port_range: Some("61000-61127".to_string()),
                ..Default::default()
            }
            .resolve(&GlobalEcmpConfig {
                cooldown_secs: 0,
                ..Default::default()
            })
            .unwrap(),
        );
        let target = EcmpTarget::new(
            "recheck-contention".to_string(),
            "127.0.0.1".to_string(),
            443,
            cfg,
            Arc::clone(&guard),
            Arc::new(LocalIpCache::new()),
        );
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());

        let t0 = now_unix();
        let mut cold = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
            cold.push(j);
        }
        for (idx, j) in cold.into_iter().enumerate() {
            let rtt = if idx < 16 { 20.0 } else { 40.0 };
            target.finish_probe_at(
                t0,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: rtt,
                    retransmitted: false,
                }),
            );
        }

        // Advance exactly to the deterministic 30m refresh threshold so ready ports
        // are immediately eligible for Recheck without jitter delay.
        let t_refresh = t0 + PORT_REFRESH_SECS;
        let first_recheck_port = {
            let mut inner = target.inner.lock();
            planner::schedule_if_needed(&mut inner, &target.config, &guard, t_refresh);
            inner
                .batch
                .queue
                .iter()
                .find(|j| j.kind == ProbeKind::Recheck)
                .map(|j| j.port)
                .expect("expected at least one Recheck probe queued at refresh age")
        };

        // Simulate another ECMP node claiming the same port right before pop_next_probe.
        assert!(guard.try_acquire(false, first_recheck_port));
        let mut popped = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t_refresh, 64) {
            assert_ne!(j.port, first_recheck_port);
            popped.push(j);
        }
        guard.release(false, first_recheck_port);

        assert!(
            target
                .inner
                .lock()
                .ports
                .ready_ports
                .iter()
                .any(|e| e.port == first_recheck_port),
            "contended Recheck port must be restored to ready_ports instead of silently lost"
        );

        for j in popped {
            target.finish_probe_at(
                t_refresh,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: 20.0,
                    retransmitted: false,
                }),
            );
        }
    }

    #[test]
    fn control_sampling_falls_back_across_ranges_when_primary_range_excluded() {
        let guard = Arc::new(LocalPortGuard::new());
        let cfg = Arc::new(
            EcmpOption {
                enabled: true,
                stock: 8,
                port_range: Some("61000-61127".to_string()),
                // Exclude the entire primary low-side out-of-range space (10000-60999).
                exclude_ports: vec!["10000-60999".to_string()],
                ..Default::default()
            }
            .resolve(&GlobalEcmpConfig {
                cooldown_secs: 0,
                ..Default::default()
            })
            .unwrap(),
        );
        let target = EcmpTarget::new(
            "ctrl-fallback".to_string(),
            "127.0.0.1".to_string(),
            443,
            cfg,
            guard,
            Arc::new(LocalIpCache::new()),
        );
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());

        let t0 = now_unix();
        let mut cold = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
            cold.push(j);
        }
        for (idx, j) in cold.into_iter().enumerate() {
            let rtt = if idx < 16 { 20.0 } else { 40.0 };
            target.finish_probe_at(
                t0,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: rtt,
                    retransmitted: false,
                }),
            );
        }
        let (maint_at, good_ports) = {
            let inner = target.inner.lock();
            let good: HashSet<u16> = inner.ports.ready_ports.iter().map(|e| e.port).collect();
            (inner.schedule.next_maintenance_at, good)
        };

        // Low-side 10000-60999 is completely excluded; Control must fall back to
        // in-range 61000-61127 while skipping already-qualified preferred ports.
        let mut ctrl = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(maint_at, 64) {
            ctrl.push(j);
        }
        assert_eq!(ctrl.len(), CONTROL_BATCH);
        for j in ctrl {
            assert_eq!(j.kind, ProbeKind::Control);
            assert!((61000..=61127).contains(&j.port));
            assert!(!good_ports.contains(&j.port));
            target.finish_probe_at(
                maint_at,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: 30.0,
                    retransmitted: false,
                }),
            );
        }
        assert_eq!(target.inner.lock().ports.ready_ports.len(), good_ports.len());
    }

    #[test]
    fn retransmitted_probes_disqualify_port_without_pausing_target() {
        let target = test_target(0, Some("61000-61200"));
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());

        let t0 = now_unix();
        let mut cold = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
            cold.push(j);
        }
        for (idx, j) in cold.into_iter().enumerate() {
            let rtt = if idx < 16 { 20.0 } else { 40.0 };
            target.finish_probe_at(
                t0,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: rtt,
                    retransmitted: false,
                }),
            );
        }
        let initial_ready_ports: HashSet<u16> = target
            .inner
            .lock()
            .ports
            .ready_ports
            .iter()
            .map(|e| e.port)
            .collect();
        assert!(initial_ready_ports.len() >= 16);

        // Pick 5 ports disjoint from existing ready ports so assertions are 100% deterministic.
        let probe_ports: Vec<u16> = (61000u16..=61200)
            .filter(|p| !initial_ready_ports.contains(p))
            .take(5)
            .collect();
        assert_eq!(probe_ports.len(), 5);

        // Five consecutive retransmitted probes on different ports must disqualify
        // only those probed ports without resetting preferred inventory or pausing.
        for &port in &probe_ports {
            let job = start_test_probe(&target, port, ProbeKind::Explore);
            target.finish_probe_at(
                t0 + 10,
                &scope,
                job,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: 220.0,
                    retransmitted: true,
                }),
            );
        }
        {
            let inner = target.inner.lock();
            assert!(
                inner.schedule.pause_reason.is_none(),
                "retransmitted handshakes prove target is reachable and must not pause target"
            );
            assert_eq!(inner.schedule.consecutive_failures, 0);
            assert_eq!(inner.ports.ready_ports.len(), initial_ready_ports.len());
            for &p in &probe_ports {
                assert!(!inner.ports.ready_ports.iter().any(|e| e.port == p));
            }
        }

        // Three consecutive genuine Timeouts still pause the target and clear stock.
        for &port in probe_ports.iter().take(3) {
            let job = start_test_probe(&target, port, ProbeKind::Explore);
            target.finish_probe_at(t0 + 20, &scope, job, ProbeOutcome::Timeout);
        }
        {
            let inner = target.inner.lock();
            assert_eq!(
                inner.schedule.pause_reason.as_deref(),
                Some("probe_failures")
            );
            assert!(inner.ports.ready_ports.is_empty());
        }
    }

    #[test]
    fn complete_batch_preserves_probe_measured_at_and_skips_expired_samples() {
        let target = test_target(0, Some("61000-61200"));
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());

        let t0 = now_unix();
        let mut jobs = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
            jobs.push(j);
        }
        assert_eq!(jobs.len(), COLD_START_INITIAL_BATCH);

        let expired_port = jobs[0].port;
        let mid_time = t0 + 1200;
        let finish_time = t0 + PORT_TTL_SECS + 100;
        let mut mid_fast_ports = Vec::new();

        for (idx, job) in jobs.into_iter().enumerate() {
            let (ts, rtt_ms) = if idx == 0 {
                // Measured > PORT_TTL_SECS before batch completion -> already expired.
                (t0, 20.0)
            } else if idx < 24 {
                mid_fast_ports.push(job.port);
                (mid_time, 20.0)
            } else {
                (finish_time, 45.0)
            };
            target.finish_probe_at(
                ts,
                &scope,
                job,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms,
                    retransmitted: false,
                }),
            );
        }

        let inner = target.inner.lock();
        assert!(
            !inner.ports.ready_ports.iter().any(|e| e.port == expired_port),
            "sample already older than PORT_TTL_SECS at batch completion must not be qualified"
        );
        for port in mid_fast_ports {
            let rec = inner.ports.measured.get(&port).expect("fast port record");
            assert!(rec.is_good(inner.ports.epoch, finish_time));
            assert_eq!(
                rec.measured_at(inner.ports.epoch),
                mid_time,
                "qualified port must retain its actual probe completion timestamp, not batch completion time"
            );
        }
    }

    #[test]
    fn expired_batch_samples_do_not_contaminate_baseline_learning() {
        let target = test_target(0, Some("61000-61200"));
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());

        let t0 = now_unix();
        let mut jobs = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
            jobs.push(j);
        }
        assert_eq!(jobs.len(), COLD_START_INITIAL_BATCH);

        // First 24 samples are expired (> PORT_TTL_SECS old) with extreme RTTs (500ms);
        // remaining 24 samples are fresh and clearly bimodal around 20ms vs 40ms.
        let finish_time = t0 + PORT_TTL_SECS + 120;
        let fresh_time = finish_time - 30;
        for (idx, job) in jobs.into_iter().enumerate() {
            let (ts, rtt_ms) = if idx < 24 {
                (t0, 500.0)
            } else if idx < 36 {
                (fresh_time, 20.0)
            } else {
                (fresh_time, 40.0)
            };
            target.finish_probe_at(
                ts,
                &scope,
                job,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms,
                    retransmitted: false,
                }),
            );
        }

        let inner = target.inner.lock();
        assert_eq!(
            inner.baseline.seen.len(),
            24,
            "expired batch observations must be excluded before baseline.learn()"
        );
        assert!(inner.baseline.split);
        assert!(
            inner.baseline.cut > 22.0 && inner.baseline.cut < 38.0,
            "baseline boundary must reflect only fresh 20ms/40ms samples, got {}",
            inner.baseline.cut
        );
    }

    #[test]
    fn failure_pause_recovery_allows_small_port_range_to_reprobe_immediately() {
        let target = test_target(125, Some("61000-61063"));
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());

        let t0 = now_unix();
        // Measure all 64 ports in the small range.
        let mut r1 = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
            r1.push(j);
        }
        for (idx, j) in r1.into_iter().enumerate() {
            let rtt = if idx < 24 { 20.0 } else { 40.0 };
            target.finish_probe_at(
                t0,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: rtt,
                    retransmitted: false,
                }),
            );
        }
        // Mark remaining ports measured too so all 64 are within 60m TTL.
        {
            let mut inner = target.inner.lock();
            let rel = inner.ports.to_rel(t0);
            for p in 61000..=61063 {
                let rec = inner.ports.measured.entry(p).or_default();
                if rec.measured_rel == 0 {
                    rec.measured_rel = rel;
                }
            }
        }

        // Trigger 3 consecutive probe timeouts to pause target for 15 minutes.
        let fail_at = t0 + 10;
        let late_success = start_test_probe(&target, 61003, ProbeKind::Explore);
        let late_failure = start_test_probe(&target, 61004, ProbeKind::Explore);
        for p in 61000..61003 {
            let job = start_test_probe(&target, p, ProbeKind::Explore);
            target.finish_probe_at(fail_at, &scope, job, ProbeOutcome::Timeout);
        }
        target.finish_probe_at(
            fail_at + 1,
            &scope,
            late_success,
            ProbeOutcome::Connected(TcpConnectMetrics {
                rtt_ms: 12.0,
                retransmitted: false,
            }),
        );
        target.finish_probe_at(fail_at + 2, &scope, late_failure, ProbeOutcome::Timeout);
        for port in [61003, 61004] {
            assert!(!target.guard.is_busy(false, port));
            let inner = target.inner.lock();
            assert_eq!(inner.batch.inflight, 0);
            assert!(inner.batch.seed_round.is_empty());
            assert_eq!(inner.schedule.consecutive_failures, 0);
            assert!(!inner.ports.reserved.contains(&port));
            let rec = inner.ports.measured[&port];
            assert_eq!(rec.measured_rel, 0);
            assert!(rec.hold_until(inner.ports.epoch) >= fail_at + 126);
        }
        {
            let inner = target.inner.lock();
            assert_eq!(
                inner.schedule.pause_reason.as_deref(),
                Some("probe_failures")
            );
            // Active cooldowns must still be preserved right after failure reset.
            assert!(
                inner
                    .ports
                    .measured
                    .get(&61000)
                    .is_some_and(|rec| rec.hold_until(inner.ports.epoch) > fail_at)
            );
        }

        // Once the 15-minute pause ends (still well inside the original 60m TTL),
        // the small port range must immediately start a fresh cold-start batch.
        let resume_at = fail_at + MAINTENANCE_INTERVAL_SECS;
        let mut resumed = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(resume_at, 64) {
            resumed.push(j);
        }
        assert_eq!(
            resumed.len(),
            COLD_START_INITIAL_BATCH,
            "small port range must recover immediately after failure pause without waiting for 60m TTL"
        );
    }

    #[test]
    fn manual_retest_starts_a_new_failure_streak() {
        let target = test_target(125, Some("61000-61063"));
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());
        let now = now_unix();
        for port in [61000, 61001] {
            let job = start_test_probe(&target, port, ProbeKind::Explore);
            target.finish_probe_at(now, &scope, job, ProbeOutcome::Timeout);
        }
        target.request_retest();
        let (_, job) = target.pop_next_probe_at(now, 1).unwrap();
        target.finish_probe_at(now, &scope, job, ProbeOutcome::Timeout);
        let inner = target.inner.lock();
        assert_eq!(inner.schedule.consecutive_failures, 1);
        assert!(inner.schedule.pause_reason.is_none());
    }

    #[test]
    fn expired_waiting_retest_is_dropped_and_dequeue_enforces_cooldown() {
        let target = test_target(125, Some("61000-61063"));
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());

        let t0 = now_unix();
        // 1. Stale waiting_retest whose measured record was GC'd must be dropped
        //    instead of being scheduled as both Recheck and Explore.
        {
            let mut inner = target.inner.lock();
            inner.schedule.cold = false;
            inner.ports.waiting_retest.push(61010);
            // Simulate a port missing from `measured` (already GC'd).
            inner.ports.measured.remove(&61010);
            inner.schedule.next_batch_at = 0;
        }
        let mut batch = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
            batch.push(j);
        }
        let mut seen_ports = HashSet::new();
        for j in &batch {
            assert!(
                seen_ports.insert(j.port),
                "port {} must never appear twice in the same batch",
                j.port
            );
            if j.port == 61010 {
                assert_ne!(
                    j.kind,
                    ProbeKind::Recheck,
                    "GC'd port without a valid measurement record must not be scheduled as Recheck"
                );
            }
        }
        for j in batch {
            target.finish_probe_at(
                t0,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: 25.0,
                    retransmitted: false,
                }),
            );
        }

        // 2. Final dequeue cooldown guard: if a queued job's port enters cooldown
        //    before dequeue, pop_next_probe_at skips it and restores qualified Recheck.
        let t_later = t0 + 300;
        let scope_gen = target.current_scope_gen();
        {
            let mut inner = target.inner.lock();
            inner.ports.qualify_port(&target.config, 61020, 18.0, t_later - 10, t_later);
            inner.ports.remove_ready(61020);
            inner.ports.reserved.insert(61020);
            inner.batch.open = true;
            inner.batch.queue.push_back(ScheduledProbe {
                port: 61020,
                kind: ProbeKind::Recheck,
                scope_gen,
            });
            // Force active cooldown on 61020 before dequeue.
            inner.ports.mark_cooldown(61020, t_later + 125, t_later);
        }
        assert!(
            target.pop_next_probe_at(t_later, 16).is_none(),
            "cooling port must not be dequeued for probing"
        );
        let inner = target.inner.lock();
        assert!(!inner.ports.reserved.contains(&61020));
        assert!(
            inner.ports.cooling_good.contains(&61020),
            "skipped cooling Recheck port must be restored to cooling_good"
        );
    }

    #[test]
    fn reserved_recheck_ports_report_probing_status_in_snapshot() {
        let guard = Arc::new(LocalPortGuard::new());
        let cfg = Arc::new(
            EcmpOption {
                enabled: true,
                stock: 16,
                port_range: Some("61000-61127".to_string()),
                ..Default::default()
            }
            .resolve(&GlobalEcmpConfig {
                cooldown_secs: 0,
                ..Default::default()
            })
            .unwrap(),
        );
        let target = EcmpTarget::new(
            "probing-status".to_string(),
            "127.0.0.1".to_string(),
            443,
            cfg,
            Arc::clone(&guard),
            Arc::new(LocalIpCache::new()),
        );
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        };
        target.ensure_scope(scope.clone());

        let t0 = now_unix();
        let mut cold = Vec::new();
        while let Some((_, j)) = target.pop_next_probe_at(t0, 64) {
            cold.push(j);
        }
        for (idx, j) in cold.into_iter().enumerate() {
            let rtt = if idx < 16 { 20.0 } else { 40.0 };
            target.finish_probe_at(
                t0,
                &scope,
                j,
                ProbeOutcome::Connected(TcpConnectMetrics {
                    rtt_ms: rtt,
                    retransmitted: false,
                }),
            );
        }

        // Trigger refresh at t0 + PORT_REFRESH_SECS so 8 ports are reserved for Recheck.
        let t_refresh = t0 + PORT_REFRESH_SECS;
        {
            let mut inner = target.inner.lock();
            planner::schedule_if_needed(&mut inner, &target.config, &guard, t_refresh);
            assert!(
                !inner.ports.reserved.is_empty(),
                "expected recheck ports to be reserved"
            );
        }

        // Snapshot runs at `now_unix()` (which is ~t0); reserved ports must be
        // reported as "probing" rather than "ready", keeping ready count == available.
        let snap = target.snapshot();
        let probing_count = snap
            .top_ports
            .iter()
            .filter(|p| p.status == "probing")
            .count();
        let ready_count = snap
            .top_ports
            .iter()
            .filter(|p| p.status == "ready")
            .count();
        assert_eq!(probing_count, 8);
        assert_eq!(ready_count, snap.available);
    }
}
