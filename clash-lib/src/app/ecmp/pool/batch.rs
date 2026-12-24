use std::collections::VecDeque;

use super::inventory::{CompactPortRecord, PortInventory};
use super::super::{
    clock::now_unix,
    config::{EcmpMode, ResolvedEcmpConfig},
    planner,
    port_guard::LocalPortGuard,
    quality::{
        BaselineLearner, MAINTENANCE_INTERVAL_SECS, Observation, PORT_TTL_SECS,
        ProbeKind, median_of,
    },
    scope::PoolScope,
    stats::ScopeQualityStats,
};

pub(crate) const COLD_START_BATCH_GAP_SECS: i64 = 2;

#[derive(Debug, Clone, Copy)]
pub struct ScheduledProbe {
    pub port: u16,
    pub kind: ProbeKind,
    pub scope_gen: u64,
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
    pub(crate) fn reset_for_scope(&mut self) {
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
    /// Wall-clock Unix timestamp (seconds) recorded when the last batch completed.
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
    pub(crate) fn reset_for_scope(&mut self) {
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
    pub(crate) fn new() -> Self {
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

    pub(crate) fn reset_scope_data(&mut self, new_scope: Option<PoolScope>) {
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
        self.batch.goal = 0;
        self.batch.maintenance = false;
        self.batch.seed_round.clear();
        self.batch.retest_round.clear();
        self.schedule.cold = true;
        self.schedule.refilling = false;
        self.schedule.refill_wake_pending = false;
        self.schedule.initial_explored = 0;
        self.schedule.consecutive_failures = 0;
        self.schedule.next_batch_at = 0;
        self.schedule.next_maintenance_at = 0;
        self.ports.reset_quality_preserving_cooldowns(now);
    }

    /// Abort an in-progress probe batch cleanly without stranding unevaluated
    /// ports for `PORT_TTL_SECS` or erasing active `hold_rel` cooldowns.
    pub(crate) fn abort_open_batch(&mut self, cfg: &ResolvedEcmpConfig, now: i64) {
        let drained: Vec<_> = self.batch.queue.drain(..).collect();
        for queued in drained {
            self.ports.release_reservation(queued.port);
            if queued.kind == ProbeKind::Recheck {
                self.ports.restore_recheck_port(queued.port, now);
            }
        }
        for obs in self.batch.seed_round.drain(..) {
            if obs.kind == ProbeKind::Revisit {
                continue;
            }
            self.ports.clear_aborted_measurement(obs.port);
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

        let samples: Vec<_> = seeds
            .iter()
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
                self.ports.enqueue_waiting_retest(obs.port);
            }
        }

        self.batch.open = false;
        self.schedule.last_measured_at = now_unix();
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
    pub(crate) fn available_ports(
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

    pub(crate) fn compute_state(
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
