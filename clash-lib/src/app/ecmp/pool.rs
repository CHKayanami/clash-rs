mod batch;
mod inventory;
mod lease;
mod snapshot;
#[cfg(test)]
mod tests;

use std::{
    net::IpAddr,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering as AtomicOrdering},
    },
};

use parking_lot::Mutex;
use tokio::sync::Notify;

pub(crate) use batch::{ScheduledProbe, TargetInner};
#[cfg(test)]
use batch::COLD_START_BATCH_GAP_SECS;
#[cfg(test)]
use inventory::ReadyPortEntry;
pub use lease::{AcquireAttempt, EcmpPortLease, PortFeedback};

use super::{
    clock::now_mono,
    config::{EcmpMode, EcmpTransport, ResolvedEcmpConfig},
    planner,
    port_guard::LocalPortGuard,
    probe::ProbeOutcome,
    quality::{MAINTENANCE_INTERVAL_SECS, Observation, PORT_TTL_SECS, ProbeKind},
    quic::QuicProbe,
    scope::{LocalIpCache, PoolScope, ScopeView},
    stats::{BusinessCounters, BusinessOutcome, FallbackReason, SampleBucket},
};

const MAX_CONSECUTIVE_FAILURES: u32 = 3;
const SCOPE_FAMILY_NONE: u8 = 0;
const SCOPE_FAMILY_V4: u8 = 1;
const SCOPE_FAMILY_V6: u8 = 2;

pub(crate) const SCOPE_REFRESH_NONE: u8 = 0;
pub(crate) const SCOPE_REFRESH_ON_DEMAND: u8 = 1 << 0;
pub(crate) const SCOPE_REFRESH_MANUAL: u8 = 1 << 1;

pub(crate) struct PopProbeOutcome {
    pub job: Option<(PoolScope, ScheduledProbe)>,
    pub status: TargetScheduleStatus,
    pub deferred_for_manual_refresh: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct TargetScheduleStatus {
    pub has_scope: bool,
    pub inflight: usize,
    pub has_queued_probes: bool,
    pub next_schedule_at: Option<i64>,
    pub cold_or_refilling: bool,
    pub has_busy_ready: bool,
}

impl TargetScheduleStatus {
    pub(crate) const DISABLED: Self = Self {
        has_scope: false,
        inflight: 0,
        has_queued_probes: false,
        next_schedule_at: None,
        cold_or_refilling: false,
        has_busy_ready: false,
    };
}

pub struct EcmpTarget {
    pub name: String,
    pub server: String,
    pub port: u16,
    is_ip_literal: bool,
    pub config: Arc<ResolvedEcmpConfig>,
    pub(super) guard: Arc<LocalPortGuard>,
    local_ip_cache: Arc<LocalIpCache>,
    wake: Arc<Notify>,
    pub(super) quic: OnceLock<Weak<dyn QuicProbe>>,
    enabled: AtomicBool,
    selected: AtomicBool,
    scope_family: AtomicU8,
    scope_gen: AtomicU64,
    schedule_dirty: AtomicBool,
    scope_refresh_requested: AtomicU8,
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
        let is_ip_literal = server.parse::<IpAddr>().is_ok();
        let inner = TargetInner::new();
        let scope_gen = inner.scope_gen;
        Arc::new(Self {
            name,
            server,
            port,
            is_ip_literal,
            config,
            guard,
            local_ip_cache,
            wake,
            quic: OnceLock::new(),
            enabled: AtomicBool::new(true),
            selected: AtomicBool::new(false),
            scope_family: AtomicU8::new(SCOPE_FAMILY_NONE),
            scope_gen: AtomicU64::new(scope_gen),
            schedule_dirty: AtomicBool::new(true),
            scope_refresh_requested: AtomicU8::new(SCOPE_REFRESH_NONE),
            counters: BusinessCounters::default(),
            inner: Mutex::new(inner),
        })
    }

    #[inline]
    pub(crate) fn is_ip_literal(&self) -> bool {
        self.is_ip_literal
    }

    #[inline]
    pub(crate) fn mark_schedule_dirty(&self) {
        self.schedule_dirty.store(true, AtomicOrdering::Release);
    }

    #[inline]
    pub(crate) fn take_schedule_dirty(&self) -> bool {
        self.schedule_dirty.load(AtomicOrdering::Acquire)
            && self.schedule_dirty.swap(false, AtomicOrdering::AcqRel)
    }

    #[inline]
    pub(crate) fn request_scope_refresh(&self) -> bool {
        let prev = self
            .scope_refresh_requested
            .fetch_or(SCOPE_REFRESH_ON_DEMAND, AtomicOrdering::AcqRel);
        if prev & SCOPE_REFRESH_ON_DEMAND == 0 {
            self.wake.notify_one();
            return true;
        }
        false
    }

    #[inline]
    pub(crate) fn scope_refresh_flags(&self) -> u8 {
        self.scope_refresh_requested.load(AtomicOrdering::Acquire)
    }

    #[inline]
    pub(crate) fn has_manual_scope_refresh(&self) -> bool {
        self.scope_refresh_flags() & SCOPE_REFRESH_MANUAL != 0
    }

    #[inline]
    pub(crate) fn clear_manual_scope_refresh(&self) -> bool {
        self.scope_refresh_requested
            .fetch_and(!SCOPE_REFRESH_MANUAL, AtomicOrdering::AcqRel)
            & SCOPE_REFRESH_MANUAL
            != 0
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn has_scope_refresh_requested(&self) -> bool {
        self.scope_refresh_flags() != SCOPE_REFRESH_NONE
    }

    #[inline]
    pub(crate) fn take_all_scope_refresh_requests(&self) -> u8 {
        self.scope_refresh_requested
            .swap(SCOPE_REFRESH_NONE, AtomicOrdering::AcqRel)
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
        self.set_enabled_at(enabled, now_mono())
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
            self.scope_refresh_requested
                .store(SCOPE_REFRESH_NONE, AtomicOrdering::Release);
        } else {
            inner.schedule.retry_after = 0;
            inner.schedule.pause_reason = None;
        }
        self.mark_schedule_dirty();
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
        let changed = self.selected.swap(selected, AtomicOrdering::AcqRel) != selected;
        if changed {
            self.mark_schedule_dirty();
        }
        changed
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
        self.mark_schedule_dirty();
        true
    }

    pub fn invalidate_for_network_change(&self) {
        let mut inner = self.inner.lock();
        inner.reset_scope_data(None);
        self.scope_family
            .store(SCOPE_FAMILY_NONE, AtomicOrdering::Release);
        self.scope_gen
            .store(inner.scope_gen, AtomicOrdering::Release);
        self.scope_refresh_requested
            .store(SCOPE_REFRESH_NONE, AtomicOrdering::Release);
        self.mark_schedule_dirty();
    }

    pub fn request_retest(&self) -> bool {
        let mut inner = self.inner.lock();
        if !self.is_enabled() {
            return false;
        }
        // Arm the manual refresh bit while holding `inner` so any concurrent
        // `pop_next_probe_with_status` observing `retest_requested` also sees
        // the pending manual refresh bit under the same lock ordering.
        self.scope_refresh_requested
            .fetch_or(SCOPE_REFRESH_MANUAL, AtomicOrdering::AcqRel);
        inner.schedule.retest_requested = true;
        inner.schedule.retry_after = 0;
        inner.schedule.pause_reason = None;
        self.mark_schedule_dirty();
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

    fn compute_schedule_status(
        &self,
        inner: &mut TargetInner,
        now: i64,
    ) -> TargetScheduleStatus {
        let mut has_busy_ready = false;
        if !inner.batch.open {
            inner.ports.drain_expired_cooling(now);
            let available = inner.available_ports(&self.guard, |_, st| {
                if st == "busy" {
                    has_busy_ready = true;
                }
            });
            if inner.schedule.refilling
                && available >= self.config.stock.div_ceil(2)
            {
                inner.schedule.refilling = false;
            }
        }
        let has_scope = inner.scope.is_some();
        let next_schedule_at =
            planner::next_schedule_at(inner, &self.guard, &self.config, now);
        // A new deficit can advance a maintenance deadline, but cannot move
        // a scheduled probe earlier than the per-target batch deadline.
        inner.schedule.refill_wake_pending = !inner.batch.open
            && next_schedule_at.is_some_and(|due| {
                due <= inner.schedule.next_batch_at.max(now)
            });
        TargetScheduleStatus {
            has_scope,
            inflight: inner.batch.inflight,
            has_queued_probes: has_scope && !inner.batch.queue.is_empty(),
            next_schedule_at,
            cold_or_refilling: inner.schedule.cold || inner.schedule.refilling,
            has_busy_ready,
        }
    }

    /// Snapshot all scheduling-relevant fields under a single lock acquisition
    /// so the scheduler can make concurrency and wakeup decisions cleanly.
    pub(crate) fn schedule_status(&self, now: i64) -> TargetScheduleStatus {
        if !self.is_enabled() {
            return TargetScheduleStatus::DISABLED;
        }
        let mut inner = self.inner.lock();
        if !self.is_enabled() {
            return TargetScheduleStatus::DISABLED;
        }
        self.compute_schedule_status(&mut inner, now)
    }

    #[cfg(test)]
    pub(crate) fn seed_ready_port(&self, port: u16, rtt_ms: f64) {
        let now = now_mono();
        self.inner
            .lock()
            .ports
            .qualify_port(&self.config, port, rtt_ms, now, now);
    }

    /// O(1)/O(k) hot-path acquisition of an immediately usable preferred port.
    /// Does not commit terminal fallback counters so Happy Eyeballs racing
    /// avoids double counting.
    pub fn try_acquire_preferred_port<S: ScopeView + ?Sized>(
        self: &Arc<Self>,
        scope: &S,
    ) -> AcquireAttempt {
        if !self.is_enabled() || self.config.mode != EcmpMode::Live {
            return AcquireAttempt::NoPort(FallbackReason::Inactive);
        }
        let now = now_mono();
        let mut inner = self.inner.lock();

        if !self.is_enabled() || inner.schedule.pause_reason.is_some() {
            return AcquireAttempt::NoPort(FallbackReason::Inactive);
        }

        let scope_matches = inner.scope.as_ref().is_some_and(|cur| scope.matches(cur));
        if !scope_matches {
            // Only trigger an on-demand scope refresh when no scope exists yet
            // or the mismatch is within the active address family. Ignore
            // cross-family Happy Eyeballs / dual-stack fallback branches.
            let should_refresh = inner.scope.as_ref().is_none_or(|cur| {
                cur.dst_addr.is_ipv6() == scope.dst_addr().is_ipv6()
            });
            drop(inner);
            if should_refresh {
                self.request_scope_refresh();
            }
            return AcquireAttempt::NoPort(FallbackReason::Inactive);
        }

        // Validate only entries visited before the first successful reservation.
        inner.ports.promote_cooled(now);
        let dst_addr = scope.dst_addr();
        let is_v6 = dst_addr.is_ipv6();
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
            inner.ports.mark_in_use(port);
        }

        if self.config.plan.transport == EcmpTransport::Tcp
            && !cold
            && !inner.batch.open
            && !inner.schedule.refill_wake_pending
            && inner.ports.needs_refill_wake(
                &self.config,
                &self.guard,
                is_v6,
                remaining,
                now,
            )
        {
            inner.schedule.refill_wake_pending = true;
            self.mark_schedule_dirty();
            drop(inner);
            self.wake.notify_one();
        }

        if let Some(port) = picked {
            return AcquireAttempt::Leased(EcmpPortLease {
                target: Arc::clone(self),
                scope_gen,
                dst_addr,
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

    pub(super) fn record_tfo_fallback<S: ScopeView + ?Sized>(
        &self,
        scope_gen: u64,
        scope: &S,
    ) {
        let mut inner = self.inner.lock();
        if inner.scope_gen == scope_gen
            && inner.scope.as_ref().is_some_and(|cur| scope.matches(cur))
        {
            inner.stats.last_tfo_fallback = Some(now_mono());
        }
    }

    /// Record an ordinary ephemeral TCP handshake result, discarding stale
    /// results if a scope/network change occurred while the dial was in flight
    /// or if the dialed endpoint/egress context does not match the active
    /// probed scope (e.g. IPv6 Happy Eyeballs fallback against an IPv4 pool).
    pub fn record_ordinary_handshake<S: ScopeView + ?Sized>(
        &self,
        scope_gen: u64,
        scope: &S,
        rtt_ms: f64,
        retransmitted: bool,
        success: bool,
    ) {
        let mut inner = self.inner.lock();
        if inner.scope_gen != scope_gen
            || !inner.scope.as_ref().is_some_and(|cur| scope.matches(cur))
        {
            return;
        }
        inner.stats.ordinary.attempted += 1;
        if success {
            inner.stats.ordinary.connected += 1;
            if retransmitted {
                inner.stats.ordinary.retransmit += 1;
            } else if rtt_ms > 0.0 {
                inner.stats.ordinary.record_rtt(now_mono(), rtt_ms);
            }
        } else {
            inner.stats.ordinary.failed += 1;
        }
    }

    pub(super) fn apply_port_feedback(
        &self,
        scope_gen: u64,
        port: u16,
        feedback: PortFeedback,
    ) {
        let now = now_mono();
        let mut inner = self.inner.lock();
        if inner.scope_gen != scope_gen {
            return;
        }

        let mut pool_degraded = false;
        match feedback {
            PortFeedback::Connected(metrics) => {
                inner.stats.business.attempted += 1;
                inner.stats.business.connected += 1;
                let retransmitted = metrics.is_some_and(|m| m.retransmitted);
                if retransmitted {
                    inner.stats.business.retransmit += 1;
                    inner.ports.disqualify_port(port, now);
                    pool_degraded = true;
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
                        pool_degraded = true;
                    }
                }
            }
            PortFeedback::BindConflict => {
                inner.stats.business.bind_error += 1;
                let cooldown = self.config.cooldown_secs.max(1) as i64;
                inner.ports.mark_cooldown(port, now + cooldown, now);
                pool_degraded = true;
            }
            PortFeedback::Timeout => {
                inner.stats.business.attempted += 1;
                inner.stats.business.timeout += 1;
                inner.ports.disqualify_port(port, now);
                pool_degraded = true;
            }
            PortFeedback::PathError => {
                inner.stats.business.attempted += 1;
                inner.stats.business.failed += 1;
                inner.ports.disqualify_port(port, now);
                pool_degraded = true;
            }
            PortFeedback::TargetRejected => {
                inner.stats.business.attempted += 1;
                inner.stats.business.failed += 1;
            }
        }
        if pool_degraded {
            self.mark_schedule_dirty();
            if !inner.schedule.cold
                && !inner.batch.open
                && !inner.schedule.refill_wake_pending
            {
                drop(inner);
                self.wake.notify_one();
            }
        }
    }

    pub(super) fn release_port_lease(&self, scope_gen: u64, is_v6: bool, port: u16) {
        let now = now_mono();
        {
            let mut inner = self.inner.lock();
            if inner.scope_gen == scope_gen {
                inner.ports.release_lease(port, now);
                self.mark_schedule_dirty();
            }
        }
        self.guard.release(is_v6, port);
    }

    /// Pop the next probe job if this target is eligible to launch one now.
    /// Rate pacing is owned solely by the scheduler's token buckets.
    #[cfg(test)]
    pub fn pop_next_probe(
        &self,
        per_target_max_inflight: usize,
    ) -> Option<(PoolScope, ScheduledProbe)> {
        self.pop_next_probe_at(now_mono(), per_target_max_inflight)
    }

    #[cfg(test)]
    pub(crate) fn pop_next_probe_at(
        &self,
        now: i64,
        per_target_max_inflight: usize,
    ) -> Option<(PoolScope, ScheduledProbe)> {
        self.pop_next_probe_with_status(now, per_target_max_inflight, false)
            .job
    }

    /// Pop the next probe job and compute the updated `TargetScheduleStatus`
    /// under a single lock acquisition and consistent timestamp.
    ///
    /// When `defer_stale_manual_retest` is `true` and an unconsumed manual
    /// refresh bit is present under `inner`, probe planning/dequeue is deferred
    /// so a manual retest racing with probe launch never consumes budget on a
    /// stale scope before the refresh runs.
    pub(crate) fn pop_next_probe_with_status(
        &self,
        now: i64,
        per_target_max_inflight: usize,
        defer_stale_manual_retest: bool,
    ) -> PopProbeOutcome {
        if !self.is_enabled() {
            return PopProbeOutcome {
                job: None,
                status: TargetScheduleStatus::DISABLED,
                deferred_for_manual_refresh: false,
            };
        }
        let mut inner = self.inner.lock();
        if !self.is_enabled() {
            return PopProbeOutcome {
                job: None,
                status: TargetScheduleStatus::DISABLED,
                deferred_for_manual_refresh: false,
            };
        }
        if defer_stale_manual_retest && self.has_manual_scope_refresh() {
            let status = self.compute_schedule_status(&mut inner, now);
            return PopProbeOutcome {
                job: None,
                status,
                deferred_for_manual_refresh: true,
            };
        }
        planner::schedule_if_needed(&mut inner, &self.config, &self.guard, now);

        let mut popped = None;
        if inner.batch.inflight < per_target_max_inflight
            && let Some(scope) = inner.scope.clone()
        {
            let is_v6 = scope.dst_addr.is_ipv6();
            while let Some(job) = inner.batch.queue.pop_front() {
                let is_cooling = inner.ports.is_cooling(job.port, now);
                if job.scope_gen != inner.scope_gen
                    || self.config.exclusions.is_excluded(job.port)
                    || is_cooling
                {
                    inner.ports.release_reservation(job.port);
                    if job.kind == ProbeKind::Recheck && is_cooling {
                        inner.ports.restore_ready_if_qualified(job.port, now);
                    }
                    continue;
                }
                if !self.guard.try_acquire(is_v6, job.port) {
                    inner.ports.release_reservation(job.port);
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
                popped = Some((scope, job));
                break;
            }
        }

        if popped.is_none()
            && inner.batch.open
            && inner.batch.inflight == 0
            && inner.batch.queue.is_empty()
        {
            inner.complete_batch(&self.config, now);
        }

        let status = self.compute_schedule_status(&mut inner, now);
        PopProbeOutcome {
            job: popped,
            status,
            deferred_for_manual_refresh: false,
        }
    }

    pub fn finish_probe(
        &self,
        scope: &PoolScope,
        job: ScheduledProbe,
        outcome: ProbeOutcome,
    ) {
        self.finish_probe_at(now_mono(), scope, job, outcome);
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
        inner.ports.release_reservation(job.port);
        self.mark_schedule_dirty();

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
                    let previous = if self.config.port_range.contains(job.port) {
                        inner.ports.record_probe_measurement(job.port, now)
                    } else {
                        None
                    };
                    let obs = Observation {
                        port: job.port,
                        ms: metrics.rtt_ms,
                        measured_at: now,
                        kind: job.kind,
                    };
                    match job.kind {
                        ProbeKind::Explore | ProbeKind::Revisit => {
                            inner.batch.seed_round.push(obs);
                        }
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
                        inner.ports.release_reservation(queued.port);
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
}
