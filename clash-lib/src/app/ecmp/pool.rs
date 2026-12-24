use std::{
    cmp::{Ordering, Reverse},
    collections::{BinaryHeap, HashMap, HashSet, VecDeque},
    net::SocketAddr,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering as AtomicOrdering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use parking_lot::Mutex;
use tokio::sync::Notify;

use super::{
    config::{EcmpMode, EcmpTransport, ResolvedEcmpConfig},
    planner,
    port_guard::LocalPortGuard,
    probe::ProbeOutcome,
    quality::{
        BaselineLearner, MAINTENANCE_INTERVAL_SECS, Observation, PORT_REFRESH_SECS,
        PORT_TTL_SECS, ProbeKind, median_of, round_ms,
    },
    quic::QuicProbe,
    scope::{LocalIpCache, PoolScope},
    stats::{
        BusinessCounters, BusinessOutcome, EcmpPortEntrySnapshot,
        EcmpProxySummary, EcmpTargetSnapshot, EcmpTargetStatsSnapshot,
        FallbackReason, SampleBucket, ScopeQualityStats,
    },
};
use crate::proxy::utils::HandshakeMetrics;

pub(crate) const COLD_START_BATCH_GAP_SECS: i64 = 2;
const MAX_CONSECUTIVE_FAILURES: u32 = 3;
const TOP_PORTS_SNAPSHOT_LIMIT: usize = 32;
const EPOCH_HEADROOM_SECS: i64 = 7200;
const SCOPE_FAMILY_NONE: u8 = 0;
const SCOPE_FAMILY_V4: u8 = 1;
const SCOPE_FAMILY_V6: u8 = 2;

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

/// Compact per-port record stored sparsely only for measured/cooling
/// ports. Unmeasured ports consume zero memory.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CompactPortRecord {
    /// Seconds since `PortInventory::epoch` (0 = never measured).
    pub measured_rel: u32,
    /// Cooldown expiry in seconds since `PortInventory::epoch` (0 = no cooldown).
    pub hold_rel: u32,
    /// Qualified handshake RTT in microseconds (0 = not qualified / eliminated).
    pub rtt_us: u32,
    pub(super) over_limit: bool,
}

impl CompactPortRecord {
    // Business handshakes and refresh probes share one consecutive RTT streak.
    fn renew(&mut self, rtt_ms: f64, limit: f64, measured_rel: u32) -> bool {
        let rtt_us = ms_to_us(rtt_ms);
        if rtt_us == 0 {
            return false;
        }
        if limit > 0.0 && rtt_ms > limit {
            // Keep the last accepted RTT and its original expiry until confirmed.
            if self.over_limit {
                return false;
            }
            self.over_limit = true;
            return true;
        }
        self.over_limit = false;
        self.measured_rel = measured_rel;
        self.rtt_us = rtt_us;
        true
    }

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
    pub fn is_retest_candidate(self, epoch: i64, now: i64) -> bool {
        self.measured_rel != 0 && self.rtt_us == 0
            && now - self.measured_at(epoch) < PORT_TTL_SECS
    }

    #[inline]
    pub fn needs_refresh(self, epoch: i64, now: i64) -> bool {
        if self.over_limit || !self.is_good(epoch, now) {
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
    Connected(Option<HandshakeMetrics>),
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
        if let Some(pos) = self.ready_ports.iter().rposition(|e| e.port == port) {
            self.ready_ports.remove(pos);
        }
    }

    // Stored worst-to-best so hot-path acquisition pops from the tail in O(1).
    pub fn insert_ready(&mut self, entry: ReadyPortEntry) {
        self.remove_ready(entry.port);
        let pos = self.ready_ports.partition_point(|e| *e > entry);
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
            if is_good
                && !self.in_use.contains(&port)
                && !self.reserved.contains(&port)
                && self.cooling_good.insert(port)
            {
                self.cooling_heap.push(Reverse((effective_until, port)));
            }
        }
    }

    fn renew_port(
        &mut self,
        cfg: &ResolvedEcmpConfig,
        obs: Observation,
        mut previous: CompactPortRecord,
        limit: f64,
        now: i64,
    ) -> bool {
        if !cfg.port_range.contains(obs.port) || cfg.exclusions.is_excluded(obs.port)
            || !previous.renew(obs.ms, limit, self.to_rel(obs.measured_at))
            || !previous.is_good(self.epoch, now)
        {
            return false;
        }
        let Some(rec) = self.measured.get_mut(&obs.port) else {
            return false;
        };
        previous.hold_rel = rec.hold_rel;
        *rec = previous;
        self.restore_ready_if_qualified(obs.port, now);
        // A pending confirmation is not a successful quality check.
        !previous.over_limit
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
        rec.over_limit = false;
        self.restore_ready_if_qualified(port, now);
    }

    pub fn disqualify_port(&mut self, port: u16, now: i64) {
        let measured_rel = self.to_rel(now);
        if let Some(rec) = self.measured.get_mut(&port) {
            rec.rtt_us = 0;
            rec.over_limit = false;
            rec.measured_rel = measured_rel;
        }
        self.remove_ready(port);
        self.cooling_good.remove(&port);
        self.waiting_retest.retain(|&candidate| candidate != port);
    }

    /// Restore an already-qualified port back into `ready_ports` (or
    /// `cooling_good` if still cooling), e.g. when a queued Recheck probe
    /// skipped launch due to cross-target `LocalPortGuard` contention or when
    /// a business lease is released.
    pub fn restore_ready_if_qualified(&mut self, port: u16, now: i64) {
        if self.in_use.contains(&port) || self.reserved.contains(&port) {
            self.remove_ready(port);
            self.cooling_good.remove(&port);
            return;
        }
        if let Some(&rec) = self.measured.get(&port)
            && rec.is_good(self.epoch, now)
        {
            let hold_until = rec.hold_until(self.epoch);
            if hold_until > now {
                self.remove_ready(port);
                if self.cooling_good.insert(port) {
                    self.cooling_heap.push(Reverse((hold_until, port)));
                }
            } else {
                self.cooling_good.remove(&port);
                self.insert_ready(ReadyPortEntry {
                    port,
                    rtt_us: rec.rtt_us,
                    measured_rel: rec.measured_rel,
                });
            }
        }
    }

    /// Restore an interrupted `Recheck` port back to its prior pool role:
    /// still-qualified ports return to `ready_ports`/`cooling_good`, while
    /// retest candidates return to `waiting_retest` without losing cooldowns.
    pub fn restore_recheck_port(&mut self, port: u16, now: i64) {
        if self.in_use.contains(&port) || self.reserved.contains(&port) {
            self.remove_ready(port);
            self.cooling_good.remove(&port);
            return;
        }
        let Some(&rec) = self.measured.get(&port) else {
            return;
        };
        if rec.is_good(self.epoch, now) {
            self.restore_ready_if_qualified(port, now);
        } else if rec.is_retest_candidate(self.epoch, now)
            && !self.waiting_retest.contains(&port)
        {
            self.waiting_retest.push(port);
        }
    }

    fn promote_cooled(&mut self, now: i64) {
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
    }

    pub fn drain_expired_cooling(&mut self, now: i64) {
        self.promote_cooled(now);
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
                rec.is_retest_candidate(epoch, now)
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

    fn needs_refill_wake(
        &mut self,
        cfg: &ResolvedEcmpConfig,
        guard: &LocalPortGuard,
        is_v6: bool,
        remaining: usize,
        now: i64,
    ) -> bool {
        // The suffix was busy. Count only enough usable ports to rule out a wake.
        let low = cfg.stock.div_ceil(4);
        let ready = {
            let busy = guard.occupancy(is_v6);
            let cutoff = now - PORT_TTL_SECS;
            self.ready_ports[..remaining].iter().rev().filter(|e| {
                self.epoch + i64::from(e.measured_rel) > cutoff && !busy(e.port)
            }).take(low).count()
        };
        if ready >= low {
            return false;
        }
        // Avoid scanning leases when even the unfiltered inventory has room.
        let cooling = self.cooling_good.len();
        let upper = self.ready_ports.len() + self.in_use.len() + cooling;
        if planner::reserve_goal(cfg, upper, ready, cooling) > upper {
            return true;
        }
        // Stale entries must not mask a vacancy at the hard inventory cap.
        self.drain_expired_cooling(now);
        let stock = self.qualified_count(now);
        planner::reserve_goal(cfg, stock, ready, self.cooling_good.len()) > stock
    }

    #[inline]
    pub fn qualified_count(&self, now: i64) -> usize {
        // A live lease may survive a manual reset, disqualification or TTL.
        let leased = self.in_use.iter().filter(|port| {
            self.measured.get(*port).is_some_and(|rec| rec.is_good(self.epoch, now))
        }).count();
        self.ready_ports.len() + self.cooling_good.len() + leased
    }
}

/// Active probe batch state: pending queue, inflight count, and round samples.
#[derive(Default)]
pub(crate) struct ProbeBatch {
    pub queue: VecDeque<ScheduledProbe>,
    pub inflight: usize,
    pub open: bool,
    pub count: u64,
    pub goal: usize,
    pub maintenance: bool,
    pub seed_round: Vec<Observation>,
    // Keep prior quality out of the unqualified record while a batch is pending.
    pub retest_round: Vec<(Observation, Option<CompactPortRecord>)>,
}

impl ProbeBatch {
    fn reset_for_scope(&mut self) {
        self.queue.clear();
        self.goal = 0;
        self.maintenance = false;
        self.open = false;
        self.seed_round.clear();
        self.retest_round.clear();
    }
}

/// Probe scheduling timers, failure pause state, and cold-start progress.
pub(crate) struct ProbeSchedule {
    pub cold: bool,
    pub refilling: bool,
    // A notification is pending or the scheduler already covers the earliest batch.
    pub refill_wake_pending: bool,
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
            refilling: false,
            refill_wake_pending: false,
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
        self.refilling = false;
        self.refill_wake_pending = false;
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
        self.batch.goal = 0;
        self.batch.maintenance = false;
        self.batch.seed_round.clear();
        self.batch.retest_round.clear();
        for rec in self.ports.measured.values_mut() {
            rec.measured_rel = 0;
            rec.rtt_us = 0;
            rec.over_limit = false;
        }
        self.schedule.cold = true;
        self.schedule.refilling = false;
        self.schedule.refill_wake_pending = false;
        self.schedule.initial_explored = 0;
        self.schedule.consecutive_failures = 0;
        self.schedule.next_batch_at = 0;
        self.schedule.next_maintenance_at = 0;
        self.ports.gc_stale_records(now);
    }

    /// Abort an in-progress probe batch cleanly without stranding unevaluated
    /// ports for `PORT_TTL_SECS` or erasing active `hold_rel` cooldowns.
    pub(crate) fn abort_open_batch(&mut self, cfg: &ResolvedEcmpConfig, now: i64) {
        let drained: Vec<_> = self.batch.queue.drain(..).collect();
        for queued in drained {
            self.ports.reserved.remove(&queued.port);
            if queued.kind == ProbeKind::Recheck {
                self.ports.restore_recheck_port(queued.port, now);
            }
        }
        for obs in self.batch.seed_round.drain(..) {
            if obs.kind == ProbeKind::Revisit {
                continue;
            }
            if let Some(rec) = self.ports.measured.get_mut(&obs.port) {
                rec.measured_rel = 0;
                rec.rtt_us = 0;
            }
            if self.schedule.cold {
                self.schedule.initial_explored =
                    self.schedule.initial_explored.saturating_sub(1);
            }
        }
        for (obs, _) in self.batch.retest_round.drain(..) {
            if cfg.port_range.contains(obs.port)
                && !cfg.exclusions.is_excluded(obs.port)
            {
                self.ports.restore_recheck_port(obs.port, now);
            }
        }
        self.batch.open = false;
        self.batch.goal = 0;
        self.batch.maintenance = false;
        self.ports.gc_stale_records(now);
    }

    pub fn complete_batch(&mut self, cfg: &ResolvedEcmpConfig, now: i64) {
        self.ports.drain_expired_cooling(now);

        let cutoff = now - PORT_TTL_SECS;
        let mut seeds = std::mem::take(&mut self.batch.seed_round);
        seeds.retain(|obs| obs.measured_at > cutoff);

        let samples: Vec<_> = seeds.iter()
            .filter(|obs| obs.kind == ProbeKind::Explore)
            .map(|obs| obs.ms)
            .collect();
        self.baseline.learn(&samples, cfg.strategy);
        let cut = self.baseline.cut;
        // A few fast probes can skew the round median. Require at least half
        // the normal maintenance sample before tightening percentile rechecks.
        let maintenance = std::mem::take(&mut self.batch.maintenance);
        let retest_limit = if maintenance
            && !self.baseline.split
            && samples.len() >= planner::MAINTENANCE_EXPLORE.div_ceil(2)
            && !self.batch.retest_round.is_empty()
        {
            cut.min(median_of(&samples))
        } else {
            cut
        };
        let goal = std::mem::take(&mut self.batch.goal).max(cfg.stock);

        // Refreshes and previously selected candidates have priority.
        let retests = std::mem::take(&mut self.batch.retest_round);
        let limit = self.baseline.retention_limit(retest_limit);
        for (obs, previous) in retests {
            self.stats.checked += 1;
            if retest_limit <= 0.0 || obs.measured_at <= cutoff {
                continue;
            }
            if let Some(previous) = previous {
                if self.ports.renew_port(cfg, obs, previous, limit, now) {
                    self.stats.kept += 1;
                }
            } else if obs.ms <= retest_limit {
                self.stats.kept += 1;
                self.ports
                    .qualify_port(cfg, obs.port, obs.ms, obs.measured_at, now);
            }
        }

        if self.baseline.split {
            let stock = self.ports.qualified_count(now);
            seeds.retain(|obs| obs.ms <= cut);
            seeds.sort_by(|a, b| {
                a.ms.total_cmp(&b.ms).then_with(|| a.port.cmp(&b.port))
            });
            for obs in seeds.into_iter().take(goal.saturating_sub(stock)) {
                self.ports
                    .qualify_port(cfg, obs.port, obs.ms, obs.measured_at, now);
            }
        } else {
            seeds.sort_by(|a, b| a.ms.total_cmp(&b.ms));
            let take = seeds.len().div_ceil(5);
            for obs in seeds.into_iter().take(take) {
                if !self.ports.waiting_retest.contains(&obs.port) {
                    self.ports.waiting_retest.push(obs.port);
                }
            }
        }

        self.batch.open = false;
        self.schedule.last_measured_at = now;
        let cooldown = cfg.cooldown_secs as i64;
        let max_initial = cfg.plan.cold_limit.min(cfg.usable_ports);
        let stock = self.ports.qualified_count(now);

        if self.schedule.initial_explored >= max_initial || stock >= cfg.stock {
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
        } else if stock < goal
            && let Some(ready_at) =
                planner::earliest_waiting_retest_ready_at(self, cfg, now)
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

    /// Both API views use the same reservation snapshot, including QUIC drains.
    pub(super) fn available_ports(
        &self,
        guard: &LocalPortGuard,
        mut visit: impl FnMut(u16, &'static str),
    ) -> usize {
        if self.ports.ready_ports.is_empty() {
            return 0;
        }
        let is_v6 = self.scope.as_ref().is_some_and(|s| s.dst_addr.is_ipv6());
        let busy = guard.occupancy(is_v6);
        let mut available = 0;
        for entry in &self.ports.ready_ports {
            if busy(entry.port) {
                visit(entry.port, "busy");
            } else {
                available += 1;
                visit(entry.port, "ready");
            }
        }
        available
    }

    fn compute_state(
        &self,
        cfg: &ResolvedEcmpConfig,
        enabled: bool,
        now: i64,
    ) -> &'static str {
        if !enabled {
            "disabled"
        } else if self.schedule.pause_reason.is_some() {
            "paused"
        } else if cfg.mode == EcmpMode::Observe {
            "observe"
        } else if self.ports.qualified_count(now) > self.ports.cooling_good.len() {
            "active"
        } else if !self.ports.cooling_good.is_empty() {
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
    pub(super) guard: Arc<LocalPortGuard>,
    local_ip_cache: Arc<LocalIpCache>,
    wake: Arc<Notify>,
    pub(super) quic: OnceLock<Weak<dyn QuicProbe>>,
    enabled: AtomicBool,
    selected: AtomicBool,
    scope_family: AtomicU8,
    scope_gen: AtomicU64,
    counters: BusinessCounters,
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

/// RAII lease tying a preferred local source port to a live transport connection.
///
/// Field ordering in `EcmpTrackedStream` ensures the OS socket is closed before
/// this lease drops. Dropping a lease without calling `feedback()` (e.g. when a
/// Happy Eyeballs branch is cancelled) releases `LocalPortGuard` and restores
/// port eligibility without penalizing port quality or distorting business
/// statistics. Only an observed local bind/connect conflict places a business
/// port into cooldown.
pub struct EcmpPortLease {
    target: Arc<EcmpTarget>,
    scope_gen: u64,
    dst_addr: SocketAddr,
    port: u16,
    resolved: bool,
    committed: bool,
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
        wake: Arc<Notify>,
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
            wake,
            quic: OnceLock::new(),
            enabled: AtomicBool::new(true),
            selected: AtomicBool::new(false),
            scope_family: AtomicU8::new(SCOPE_FAMILY_NONE),
            scope_gen: AtomicU64::new(scope_gen),
            counters: BusinessCounters::default(),
            inner: Mutex::new(inner),
        })
    }

    /// Returns whether ECMP probing and preferred-port dialing are enabled for
    /// this target.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(AtomicOrdering::Acquire)
    }

    /// Enable or disable ECMP probing and preferred-port dialing for this
    /// target. Returns `true` if the enabled flag changed.
    pub fn set_enabled(&self, enabled: bool) -> bool {
        self.set_enabled_at(enabled, now_unix())
    }

    pub(crate) fn set_enabled_at(&self, enabled: bool, now: i64) -> bool {
        let mut inner = self.inner.lock();
        let prev = self.enabled.swap(enabled, AtomicOrdering::AcqRel);
        if prev == enabled {
            return false;
        }
        if !enabled {
            inner.schedule.refill_wake_pending = false;
            inner.abort_open_batch(&self.config, now);
            inner.schedule.retest_requested = false;
            inner.schedule.retry_after = 0;
            inner.schedule.pause_reason = None;
        } else {
            inner.schedule.retry_after = 0;
            inner.schedule.pause_reason = None;
        }
        true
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

    /// Lock-free check whether the active scope targets an IPv4 endpoint.
    #[inline]
    pub fn scope_is_ipv4(&self) -> bool {
        self.scope_family.load(AtomicOrdering::Acquire) == SCOPE_FAMILY_V4
    }

    /// Lock-free check whether the active scope targets an IPv6 endpoint.
    #[inline]
    pub fn scope_is_ipv6(&self) -> bool {
        self.scope_family.load(AtomicOrdering::Acquire) == SCOPE_FAMILY_V6
    }

    #[cfg(test)]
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
        let family = if new_scope.dst_addr.is_ipv6() {
            SCOPE_FAMILY_V6
        } else {
            SCOPE_FAMILY_V4
        };
        inner.reset_scope_data(Some(new_scope));
        self.scope_family.store(family, AtomicOrdering::Release);
        self.scope_gen
            .store(inner.scope_gen, AtomicOrdering::Release);
        true
    }

    pub fn invalidate_for_network_change(&self) {
        let mut inner = self.inner.lock();
        inner.reset_scope_data(None);
        self.scope_family
            .store(SCOPE_FAMILY_NONE, AtomicOrdering::Release);
        self.scope_gen
            .store(inner.scope_gen, AtomicOrdering::Release);
    }

    pub fn request_retest(&self) -> bool {
        let mut inner = self.inner.lock();
        if !self.is_enabled() {
            return false;
        }
        inner.schedule.retest_requested = true;
        inner.schedule.retry_after = 0;
        inner.schedule.pause_reason = None;
        true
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
        const DISABLED: TargetScheduleStatus = TargetScheduleStatus {
            has_scope: false,
            inflight: 0,
            has_queued_probes: false,
            next_schedule_unix: None,
        };
        if !self.is_enabled() {
            return DISABLED;
        }
        let mut inner = self.inner.lock();
        if !self.is_enabled() {
            return DISABLED;
        }
        if !inner.batch.open {
            inner.ports.drain_expired_cooling(now);
            if inner.schedule.refilling
                && inner.available_ports(&self.guard, |_, _| {}) >= self.config.stock.div_ceil(2)
            {
                inner.schedule.refilling = false;
            }
        }
        let has_scope = inner.scope.is_some();
        let next_schedule_unix =
            planner::next_schedule_at(&inner, &self.guard, &self.config, now);
        // A new deficit can advance a maintenance deadline, but cannot move
        // a scheduled probe earlier than the per-target batch deadline.
        inner.schedule.refill_wake_pending = !inner.batch.open
            && next_schedule_unix.is_some_and(|due| {
                due <= inner.schedule.next_batch_at.max(now)
            });
        TargetScheduleStatus {
            has_scope,
            inflight: inner.batch.inflight,
            has_queued_probes: has_scope && !inner.batch.queue.is_empty(),
            next_schedule_unix,
        }
    }

    #[cfg(test)]
    pub(crate) fn seed_ready_port(&self, port: u16, rtt_ms: f64) {
        let now = now_unix();
        self.inner.lock().ports.qualify_port(&self.config, port, rtt_ms, now, now);
    }

    /// O(1)/O(k) hot-path acquisition of an immediately usable preferred port.
    /// Does not commit terminal fallback counters so Happy Eyeballs racing
    /// avoids double counting.
    pub fn try_acquire_preferred_port(
        self: &Arc<Self>,
        scope: &PoolScope,
    ) -> AcquireAttempt {
        if !self.is_enabled() || self.config.mode != EcmpMode::Live {
            return AcquireAttempt::NoPort(FallbackReason::Inactive);
        }
        let now = now_unix();
        let mut inner = self.inner.lock();

        if !self.is_enabled()
            || inner.scope.as_ref() != Some(scope)
            || inner.schedule.pause_reason.is_some()
        {
            return AcquireAttempt::NoPort(FallbackReason::Inactive);
        }

        // Validate only entries visited before the first successful reservation.
        inner.ports.promote_cooled(now);
        let is_v6 = scope.dst_addr.is_ipv6();
        let scope_gen = inner.scope_gen;

        let mut picked: Option<u16> = None;
        let mut remaining = inner.ports.ready_ports.len();
        while remaining > 0 {
            remaining -= 1;
            let entry = inner.ports.ready_ports[remaining];
            if inner.ports.epoch + i64::from(entry.measured_rel) <= now - PORT_TTL_SECS {
                inner.ports.ready_ports.remove(remaining);
                continue;
            }
            if self.guard.try_acquire(is_v6, entry.port) {
                inner.ports.ready_ports.remove(remaining);
                picked = Some(entry.port);
                break;
            }
        }

        let cold = inner.schedule.cold;
        if let Some(port) = picked {
            inner.ports.in_use.insert(port);
        }

        if self.config.plan.transport == EcmpTransport::Tcp
            && !cold
            && !inner.batch.open
            && !inner.schedule.refill_wake_pending
            && inner.ports.needs_refill_wake(
                &self.config, &self.guard, is_v6, remaining, now,
            )
        {
            inner.schedule.refill_wake_pending = true;
            drop(inner);
            self.wake.notify_one();
        }

        if let Some(port) = picked {
            return AcquireAttempt::Leased(EcmpPortLease {
                target: Arc::clone(self),
                scope_gen,
                dst_addr: scope.dst_addr,
                port,
                resolved: false,
                committed: false,
            });
        }

        if cold {
            AcquireAttempt::NoPort(FallbackReason::Inactive)
        } else {
            AcquireAttempt::NoPort(FallbackReason::Empty)
        }
    }

    /// Commit the single terminal business outcome for a completed connection
    /// attempt (called once per `EcmpConnector::connect_stream` after Happy
    /// Eyeballs racing settles).
    #[inline]
    pub fn commit_business_outcome(&self, outcome: BusinessOutcome) {
        self.counters.record(outcome);
    }

    pub(super) fn record_tfo_fallback(&self, scope_gen: u64, scope: &PoolScope) {
        let mut inner = self.inner.lock();
        if inner.scope_gen == scope_gen && inner.scope.as_ref() == Some(scope) {
            inner.stats.last_tfo_fallback = Some(now_unix());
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
                inner.stats.ordinary.record_rtt(now_unix(), rtt_ms);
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
                        inner.stats.business.record_rtt(now, m.rtt_ms);
                    }
                    let limit = inner.baseline.retention_limit(inner.baseline.cut);
                    let measured_rel = inner.ports.to_rel(now);
                    let epoch = inner.ports.epoch;
                    // A reset while the handshake was pending revoked this lease.
                    if let Some(rec) = inner.ports.measured.get_mut(&port)
                        && rec.is_good(epoch, now)
                        && !rec.renew(m.rtt_ms, limit, measured_rel)
                    {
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
                inner.ports.restore_ready_if_qualified(port, now);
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
        if !self.is_enabled() {
            return None;
        }
        let mut inner = self.inner.lock();
        if !self.is_enabled() {
            return None;
        }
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
                ProbeKind::Recheck | ProbeKind::Revisit => {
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

        let cooldown = self.config.cooldown_secs as i64;
        if cooldown > 0 {
            inner.ports.mark_cooldown(job.port, now + cooldown, now);
        }

        // A failure pause or manual disable can close the batch while other
        // probes are in flight. Preserve cooldowns and restore interrupted
        // candidacy so ports are neither reused prematurely nor stranded.
        if !inner.batch.open {
            if job.kind == ProbeKind::Recheck
                && self.config.port_range.contains(job.port)
            {
                inner.ports.restore_recheck_port(job.port, now);
            } else if job.kind == ProbeKind::Explore && inner.schedule.cold {
                inner.schedule.initial_explored =
                    inner.schedule.initial_explored.saturating_sub(1);
            }
            return;
        }

        let record_into = |bucket: &mut SampleBucket, outcome: ProbeOutcome| match outcome {
            ProbeOutcome::Connected(m) => {
                bucket.connected += 1;
                if m.retransmitted {
                    bucket.retransmit += 1;
                } else if m.rtt_ms > 0.0 {
                    bucket.record_rtt(now, m.rtt_ms);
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
            ProbeKind::Recheck | ProbeKind::Revisit => {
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
                    let mut previous = None;
                    if self.config.port_range.contains(job.port) {
                        let epoch = inner.ports.epoch;
                        let measured_rel = inner.ports.to_rel(now);
                        let rec = inner.ports.measured.entry(job.port).or_default();
                        previous = rec.is_good(epoch, now).then_some(*rec);
                        rec.over_limit = false;
                        rec.measured_rel = measured_rel;
                        rec.rtt_us = 0;
                        inner.ports.remove_ready(job.port);
                        inner.ports.cooling_good.remove(&job.port);
                    }
                    let obs = Observation {
                        port: job.port,
                        ms: metrics.rtt_ms,
                        measured_at: now,
                        kind: job.kind,
                    };
                    match job.kind {
                        ProbeKind::Explore | ProbeKind::Revisit => inner.batch.seed_round.push(obs),
                        ProbeKind::Recheck => {
                            inner.batch.retest_round.push((obs, previous));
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
        let cooling = inner.ports.cooling_good.len();
        let cut = inner.baseline.cut;
        let method = if inner.baseline.split {
            "bands"
        } else {
            "percentile"
        };

        inner.stats.expire(now);
        let stats = inner.stats.clone();
        let enabled = self.is_enabled();
        let next_probe_at = if enabled {
            planner::next_schedule_at(&inner, &self.guard, &self.config, now).unwrap_or(0)
        } else {
            0
        };

        let mut top_ports = Vec::with_capacity(self.config.stock);
        let ports = &inner.ports;
        let mut add_port = |port, status| {
            let Some(rec) = ports.measured.get(&port).filter(|r| r.is_good(ports.epoch, now))
            else { return };
            let hold_until = rec.hold_until(ports.epoch);
            top_ports.push(EcmpPortEntrySnapshot {
                port,
                rtt_ms: round_ms(us_to_ms(rec.rtt_us)),
                status,
                measured_at: rec.measured_at(inner.ports.epoch),
                cooldown_remaining_secs: (hold_until - now).max(0),
            });
        };
        let available = inner.available_ports(&self.guard, &mut add_port);
        for &port in &ports.cooling_good {
            add_port(port, "cooling");
        }
        for &port in &ports.in_use {
            add_port(port, "in_use");
        }
        for &port in &ports.reserved {
            add_port(port, "probing");
        }
        let state = inner.compute_state(&self.config, enabled, now);
        let scope = inner.scope.clone();
        let pause_reason = if enabled {
            inner.schedule.pause_reason.clone()
        } else {
            None
        };
        let in_use = inner.ports.in_use.len();
        let candidates = inner.ports.waiting_retest.len();
        let pending_probes = inner.batch.queue.len() + inner.batch.inflight;
        let batch_count = inner.batch.count;
        let last_measured_at = inner.schedule.last_measured_at;
        drop(inner);
        let counters = self.counters.snapshot();

        let gain_ms = stats.measured_gain_ms();
        let estimated_gain_ms = if gain_ms.is_none() {
            stats.pool_gain_ms(&top_ports)
        } else {
            None
        };
        let business = stats.business.report(cut);
        let explore = stats.explore.report(cut);
        let p95_gain_ms = explore.p95_gain(&business);
        top_ports.sort_by(|a, b| a.rtt_ms.total_cmp(&b.rtt_ms));
        top_ports.truncate(TOP_PORTS_SNAPSHOT_LIMIT);

        EcmpTargetSnapshot {
            id,
            name: self.name.clone(),
            provider,
            server: self.server.clone(),
            port: self.port,
            transport: self.config.plan.transport.as_str(),
            resolved_addr: scope.as_ref().map(|s| s.dst_addr.to_string()),
            local_ip: scope.as_ref().map(|s| s.local_ip.to_string()),
            iface: scope.as_ref().and_then(|s| s.iface_name.clone()),
            mode: self.config.mode.as_str(),
            strategy: self.config.strategy.as_str(),
            ip_version: self.config.ip_version.as_str(),
            disable_ipv6_autoflowlabel: self.config.disable_ipv6_autoflowlabel,
            enabled,
            selected: self.is_selected(),
            state,
            pause_reason,
            method,
            boundary_ms: round_ms(cut),
            stock_target: self.config.stock,
            available,
            cooling,
            in_use,
            candidates,
            pending_probes,
            batch_count,
            preferred_attempted: counters.preferred_attempted(),
            issued: counters.issued,
            preferred_failed: counters.preferred_failed,
            fallback_empty: counters.fallback_empty,
            fallback_inactive: counters.fallback_inactive,
            fallback_bind_error: counters.fallback_bind_error,
            fallback_connect_error: counters.fallback_connect_error,
            checked: stats.checked,
            kept: stats.kept,
            gain_ms,
            estimated_gain_ms,
            p95_gain_ms,
            last_measured_at,
            next_probe_at,
            port_range: self.config.port_range.format_range(),
            stats: EcmpTargetStatsSnapshot {
                business,
                ordinary: stats.ordinary.report(cut),
                recent_tfo_fallback: stats.last_tfo_fallback.is_some(),
                recheck: stats.recheck.report(cut),
                explore,
            },
            top_ports,
        }
    }

    fn disabled_proxy_summary(&self) -> EcmpProxySummary {
        EcmpProxySummary {
            enabled: false,
            mode: self.config.mode.as_str(),
            state: "disabled",
            method: "percentile",
            available: 0,
            cooling: 0,
            in_use: 0,
            issued: 0,
            fallback: 0,
            boundary_ms: 0.0,
            gain_ms: None,
        }
    }

    /// Lightweight summary for proxy cards (`GET /proxies`). Reads directly from
    /// the target mutex without scanning historical records, sorting RTTs or allocating.
    pub fn proxy_summary(&self) -> EcmpProxySummary {
        if !self.is_enabled() {
            return self.disabled_proxy_summary();
        }
        let now = now_unix();
        let mut inner = self.inner.lock();
        if !self.is_enabled() {
            return self.disabled_proxy_summary();
        }
        inner.ports.drain_expired_cooling(now);
        inner.stats.expire(now);
        let available = inner.available_ports(&self.guard, |_, _| {});
        let cooling = inner.ports.cooling_good.len();
        let counters = self.counters.snapshot();
        EcmpProxySummary {
            enabled: true,
            mode: self.config.mode.as_str(),
            state: inner.compute_state(&self.config, true, now),
            method: if inner.baseline.split {
                "bands"
            } else {
                "percentile"
            },
            available,
            cooling,
            in_use: inner.ports.in_use.len(),
            issued: counters.issued,
            fallback: counters.total_fallback(),
            boundary_ms: round_ms(inner.baseline.cut),
            gain_ms: inner.stats.measured_gain_ms(),
        }
    }
}

#[cfg(test)]
mod tests;
