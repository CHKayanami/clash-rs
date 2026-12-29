use std::{
    collections::HashMap,
    future::pending,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace};

use super::{
    clock::now_mono,
    config::{EcmpTransport, EffectiveEcmpBudgets},
    manager::EcmpManager,
    pool::{
        EcmpTarget, SCOPE_REFRESH_MANUAL, SCOPE_REFRESH_ON_DEMAND, ScheduledProbe,
        TargetScheduleStatus,
    },
    probe::{ProbeOutcome, probe_tcp_port},
    quic::probe_quic_port,
    scope::{PoolScope, resolve_probe_scope},
};
use crate::app::dns::ThreadSafeDNSResolver;

pub(crate) const MAX_CONCURRENT_SCOPE_REFRESHES: usize = 4;
const SCOPE_RETRY_BASE_SECS: u64 = 2;
const SCOPE_RETRY_MAX_SECS: u64 = 60;
const SCOPE_REFRESH_SELECTED_DOMAIN: Duration = Duration::from_secs(20);
const SCOPE_REFRESH_SELECTED_IP: Duration = Duration::from_secs(60);
const SCOPE_REFRESH_ACTIVE_DOMAIN: Duration = Duration::from_secs(45);
const SCOPE_REFRESH_ACTIVE_IP: Duration = Duration::from_secs(90);
const SCOPE_REFRESH_IDLE: Duration = Duration::from_secs(300);
const SCOPE_ONDEMAND_MIN_INTERVAL: Duration = Duration::from_secs(5);
const BUSY_STATUS_RECHECK_INTERVAL: Duration = Duration::from_secs(5);
const IDLE_STATUS_RECHECK_INTERVAL: Duration = Duration::from_secs(60);
const MAX_IDLE_SLEEP: Duration = Duration::from_secs(30);
/// Anti-starvation cap: after 8 consecutive selected-node launches, allow one
/// background launch before returning to selected priority.
const SELECTED_WEIGHT_STREAK: usize = 8;
/// Anti-starvation cap for DNS scope refreshes: after 3 consecutive selected
/// refreshes, yield one refresh slot to background targets when available.
const SELECTED_REFRESH_STREAK: usize = 3;
const GLOBAL_BUCKET_CAPACITY: f64 = 1.0;
const SELECTED_BUCKET_CAPACITY: f64 = 2.0;
const NORMAL_BUCKET_CAPACITY: f64 = 1.0;

#[derive(Debug, Clone)]
struct TokenBucket {
    rate_per_sec: f64,
    capacity: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(rate_per_sec: usize, capacity: f64, now: Instant) -> Self {
        debug_assert!(rate_per_sec > 0 && capacity >= 1.0);
        Self {
            rate_per_sec: rate_per_sec as f64,
            capacity,
            tokens: capacity,
            last_refill: now,
        }
    }

    fn set_rate(&mut self, rate_per_sec: usize, capacity: f64, now: Instant) {
        self.refill(now);
        debug_assert!(rate_per_sec > 0 && capacity >= 1.0);
        self.rate_per_sec = rate_per_sec as f64;
        self.capacity = capacity;
        if self.tokens > self.capacity {
            self.tokens = self.capacity;
        }
    }

    fn refill(&mut self, now: Instant) {
        if now > self.last_refill {
            let elapsed = now.duration_since(self.last_refill).as_secs_f64();
            self.tokens =
                (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
            self.last_refill = now;
        }
    }

    fn has_token(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= 1.0 - 1e-9
    }

    fn consume(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 - 1e-9 {
            self.tokens = (self.tokens - 1.0).max(0.0);
            true
        } else {
            false
        }
    }

    fn time_until_token(&mut self, now: Instant) -> Duration {
        self.refill(now);
        if self.tokens >= 1.0 - 1e-9 {
            Duration::ZERO
        } else {
            let missing = (1.0 - self.tokens).max(0.0);
            Duration::from_secs_f64(missing / self.rate_per_sec)
                + Duration::from_millis(1)
        }
    }
}

struct ProbeCompletion {
    target: Arc<EcmpTarget>,
    scope: PoolScope,
    job: ScheduledProbe,
    outcome: ProbeOutcome,
}

struct ScopeCompletion {
    target_idx: usize,
    target_key: usize,
    target: Arc<EcmpTarget>,
    net_gen: u64,
    result: Option<PoolScope>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeRefresh {
    Idle,
    Running(u64),
    ForRetest(u64),
}

struct TargetScheduleState {
    created_at: Instant,
    last_success_at: Option<Instant>,
    last_attempt_at: Option<Instant>,
    retry_after: Option<Instant>,
    consecutive_errors: u32,
    refresh: ScopeRefresh,
    bucket: TokenBucket,
    last_selected: bool,
}

impl TargetScheduleState {
    fn new(now: Instant, selected: bool, budgets: EffectiveEcmpBudgets) -> Self {
        let (rate, cap) = if selected {
            (budgets.selected_rate, SELECTED_BUCKET_CAPACITY)
        } else {
            (budgets.per_target_rate, NORMAL_BUCKET_CAPACITY)
        };
        Self {
            created_at: now,
            last_success_at: None,
            last_attempt_at: None,
            retry_after: None,
            consecutive_errors: 0,
            refresh: ScopeRefresh::Idle,
            bucket: TokenBucket::new(rate, cap, now),
            last_selected: selected,
        }
    }

    #[inline]
    fn is_refreshing(&self, current_net_gen: u64) -> bool {
        matches!(self.refresh, ScopeRefresh::Running(gen_id)
            | ScopeRefresh::ForRetest(gen_id) if gen_id == current_net_gen)
    }

    fn reset_for_network_change(&mut self, now: Instant) {
        self.created_at = now;
        self.last_success_at = None;
        self.last_attempt_at = None;
        self.retry_after = None;
        self.refresh = ScopeRefresh::Idle;
        self.consecutive_errors = 0;
    }

    fn sync_rate(&mut self, selected: bool, budgets: EffectiveEcmpBudgets, now: Instant) {
        if self.last_selected != selected {
            self.last_selected = selected;
            let (rate, cap) = if selected {
                (budgets.selected_rate, SELECTED_BUCKET_CAPACITY)
            } else {
                (budgets.per_target_rate, NORMAL_BUCKET_CAPACITY)
            };
            self.bucket.set_rate(rate, cap, now);
        }
    }
}

struct ScheduledTarget {
    key: usize,
    target: Arc<EcmpTarget>,
    state: TargetScheduleState,
    status: TargetScheduleStatus,
    status_checked_at: Option<Instant>,
}

impl ScheduledTarget {
    fn new(target: Arc<EcmpTarget>, now: Instant, budgets: EffectiveEcmpBudgets) -> Self {
        let key = target_key(&target);
        let selected = target.is_selected();
        Self {
            key,
            target,
            state: TargetScheduleState::new(now, selected, budgets),
            status: TargetScheduleStatus::default(),
            status_checked_at: None,
        }
    }

    fn refresh_status_if_needed(
        &mut self,
        now_inst: Instant,
        now_m: i64,
    ) -> TargetScheduleStatus {
        // Consume the dirty flag *before* checking enabled/locking so a
        // concurrent re-enable or mutation can never lose its invalidation.
        let dirty = self.target.take_schedule_dirty();
        if !self.target.is_enabled() {
            self.status = TargetScheduleStatus::DISABLED;
            self.status_checked_at = None;
            return self.status;
        }
        let fallback = if self.status.has_busy_ready {
            BUSY_STATUS_RECHECK_INTERVAL
        } else {
            IDLE_STATUS_RECHECK_INTERVAL
        };
        // A due deadline makes this target a candidate. Dequeue rechecks
        // inventory under the pool lock once the target gets a probe slot.
        let needs_lock = dirty
            || self.status_checked_at.is_none_or(|last| {
                now_inst.saturating_duration_since(last) >= fallback
            });
        if needs_lock {
            self.status = self.target.schedule_status(now_m);
            self.status_checked_at = Some(now_inst);
        }
        self.status
    }

    fn is_scope_stale_for_manual_retest(&self, now_inst: Instant) -> bool {
        self.state.last_success_at.is_none_or(|last_ok| {
            now_inst.saturating_duration_since(last_ok) >= SCOPE_ONDEMAND_MIN_INTERVAL
        })
    }

    // Pending requests live on the target. Only an in-flight refresh needs
    // scheduler state, since starting it consumes the request flags.
    fn defer_for_retest(&mut self, now: Instant, net_gen: u64) -> bool {
        // A disable/enable pair can be coalesced while all slots are full.
        // Only consult the locked request state for an actual retest refresh.
        if let ScopeRefresh::ForRetest(id) = self.state.refresh
            && !self.target.is_retest_requested()
        {
            self.state.refresh = ScopeRefresh::Running(id);
        }
        if !self.target.is_enabled() {
            return false;
        }
        if self.target.has_manual_scope_refresh() {
            if self.is_scope_stale_for_manual_retest(now) {
                if !self.state.is_refreshing(net_gen) {
                    return true;
                }
                self.state.refresh = ScopeRefresh::ForRetest(net_gen);
            }
            self.target.clear_manual_scope_refresh();
        }
        self.state.refresh == ScopeRefresh::ForRetest(net_gen)
    }

    fn dequeue_probe(
        &mut self,
        now: Instant,
        net_gen: u64,
        target_conc: usize,
    ) -> Option<(PoolScope, ScheduledProbe)> {
        self.target.take_schedule_dirty();
        let pop = self.target.pop_next_probe_with_status(
            now_mono(),
            target_conc,
            self.is_scope_stale_for_manual_retest(now),
        );
        self.status = pop.status;
        self.status_checked_at = Some(now);
        if pop.deferred_for_manual_refresh {
            // A retest raced the precheck. Attach it to any running refresh
            // before a saturated scheduler can skip the next wakeup scan.
            self.defer_for_retest(now, net_gen);
        }
        pop.job
    }

    fn begin_scope_refresh(&mut self, now: Instant, net_gen: u64) {
        let flags = self.target.take_all_scope_refresh_requests();
        self.state.refresh = if flags & SCOPE_REFRESH_MANUAL != 0
            && self.is_scope_stale_for_manual_retest(now)
        {
            ScopeRefresh::ForRetest(net_gen)
        } else {
            ScopeRefresh::Running(net_gen)
        };
    }

    fn next_refresh_at(&self) -> Instant {
        let flags = self.target.scope_refresh_flags();
        let manual = flags & SCOPE_REFRESH_MANUAL != 0;
        let ondemand = flags & SCOPE_REFRESH_ON_DEMAND != 0;
        if let Some(retry_at) = self.state.retry_after {
            if manual {
                return self
                    .state
                    .last_attempt_at
                    .map_or(self.state.created_at, |at| {
                        at + SCOPE_ONDEMAND_MIN_INTERVAL
                    })
                    .min(retry_at);
            }
            return retry_at;
        }
        let Some(last_ok) = self.state.last_success_at else {
            return self.state.created_at;
        };
        let interval = scope_refresh_interval(&self.target, &self.status);
        let scheduled = last_ok + interval;
        if manual || ondemand {
            scheduled.min(last_ok + SCOPE_ONDEMAND_MIN_INTERVAL)
        } else {
            scheduled
        }
    }
}

fn scope_refresh_interval(
    target: &EcmpTarget,
    status: &TargetScheduleStatus,
) -> Duration {
    let is_ip = target.is_ip_literal();
    if target.is_selected() {
        if is_ip {
            SCOPE_REFRESH_SELECTED_IP
        } else {
            SCOPE_REFRESH_SELECTED_DOMAIN
        }
    } else if status.cold_or_refilling || !status.has_scope {
        if is_ip {
            SCOPE_REFRESH_ACTIVE_IP
        } else {
            SCOPE_REFRESH_ACTIVE_DOMAIN
        }
    } else {
        SCOPE_REFRESH_IDLE
    }
}

#[inline]
fn target_key(target: &Arc<EcmpTarget>) -> usize {
    Arc::as_ptr(target) as usize
}

#[derive(Default)]
struct RefreshCursors {
    selected_cursor: usize,
    normal_cursor: usize,
    selected_streak: usize,
}

fn pick_group_refresh(
    targets: &[ScheduledTarget],
    want_selected: bool,
    cursor: &mut usize,
    scheduler_net_gen: u64,
    now_inst: Instant,
) -> Option<usize> {
    let len = targets.len();
    if len == 0 {
        return None;
    }
    let start = *cursor % len;
    for offset in 0..len {
        let idx = (start + offset) % len;
        let entry = &targets[idx];
        if !entry.target.is_enabled() || entry.target.is_selected() != want_selected {
            continue;
        }
        if entry.state.is_refreshing(scheduler_net_gen)
            || now_inst < entry.next_refresh_at()
        {
            continue;
        }
        *cursor = (idx + 1) % len;
        return Some(idx);
    }
    None
}

fn pick_next_refresh_target(
    targets: &[ScheduledTarget],
    cursors: &mut RefreshCursors,
    scheduler_net_gen: u64,
    now_inst: Instant,
) -> Option<usize> {
    // Rotate all due targets together within a tier. Persistent DNS failures
    // must not preempt periodic refreshes for targets with a working scope.
    let prefer_selected = cursors.selected_streak < SELECTED_REFRESH_STREAK;
    for selected in [prefer_selected, !prefer_selected] {
        let cursor = if selected {
            &mut cursors.selected_cursor
        } else {
            &mut cursors.normal_cursor
        };
        if let Some(idx) =
            pick_group_refresh(targets, selected, cursor, scheduler_net_gen, now_inst)
        {
            cursors.selected_streak = if selected {
                (cursors.selected_streak + 1).min(SELECTED_REFRESH_STREAK)
            } else {
                0
            };
            return Some(idx);
        }
    }
    None
}

fn sync_scheduled_targets(
    existing: Vec<ScheduledTarget>,
    live: Vec<Arc<EcmpTarget>>,
    now: Instant,
    budgets: EffectiveEcmpBudgets,
) -> Vec<ScheduledTarget> {
    let mut prev: HashMap<usize, ScheduledTarget> = existing
        .into_iter()
        .map(|entry| (entry.key, entry))
        .collect();
    let mut next = Vec::with_capacity(live.len());
    for target in live {
        let key = target_key(&target);
        if let Some(mut entry) = prev.remove(&key) {
            entry
                .state
                .sync_rate(entry.target.is_selected(), budgets, now);
            next.push(entry);
        } else {
            next.push(ScheduledTarget::new(target, now, budgets));
        }
    }
    next
}

/// Event-driven selected-priority ECMP background scheduler powered by token
/// buckets.
///
/// Selected outbounds claim DNS refresh slots and probe budget ahead of
/// background outbounds (with an 8:1 anti-starvation yield so background nodes
/// keep making progress). Global and per-target concurrency caps are enforced
/// both during launch and wakeup calculation to eliminate busy-spinning.
pub(crate) async fn run_scheduler(
    manager: Arc<EcmpManager>,
    resolver: ThreadSafeDNSResolver,
    default_so_mark: Option<u32>,
    cancel: CancellationToken,
) {
    let (probe_tx, mut probe_rx) = mpsc::channel::<ProbeCompletion>(256);
    let (scope_tx, mut scope_rx) = mpsc::channel::<ScopeCompletion>(64);

    let budgets = manager.global_cfg.effective_budgets();
    let mut targets: Vec<ScheduledTarget> = Vec::new();
    let mut cached_registry_version: u64 = 0;
    let mut scheduler_net_gen: u64 = 1;
    let mut net_cancel = cancel.child_token();
    let mut inflight_refreshes = 0usize;

    let mut global_bucket =
        TokenBucket::new(budgets.global_rate, GLOBAL_BUCKET_CAPACITY, Instant::now());
    let mut refresh_cursors = RefreshCursors::default();
    let mut selected_group = Vec::new();
    let mut normal_group = Vec::new();
    let mut selected_cursor = 0usize;
    let mut normal_cursor = 0usize;
    let mut selected_streak = 0usize;

    #[cfg(feature = "tun")]
    let mut net_rx = crate::app::net::subscribe_network_changes();

    info!(
        global_rate = budgets.global_rate,
        global_conc = budgets.global_concurrency,
        selected_rate = budgets.selected_rate,
        selected_conc = budgets.selected_concurrency,
        per_target_rate = budgets.per_target_rate,
        per_target_conc = budgets.per_target_concurrency,
        "ECMP background scheduler started"
    );

    // Trigger an immediate initial sync so targets published before the
    // scheduler task starts are picked up without waiting for a notification.
    let mut next_wakeup: Option<Instant> = Some(Instant::now());

    loop {
        #[cfg(feature = "tun")]
        let net_changed = async {
            let _ = net_rx.changed().await;
        };
        #[cfg(not(feature = "tun"))]
        let net_changed = pending::<()>();

        let timer = async {
            match next_wakeup {
                Some(at) => {
                    let dur = at.saturating_duration_since(Instant::now());
                    tokio::time::sleep(dur).await;
                }
                None => pending::<()>().await,
            }
        };

        let mut sync_priorities = false;
        let mut first_probe = None;
        let mut first_scope = None;
        tokio::select! {
            _ = cancel.cancelled() => {
                info!("ECMP background scheduler stopped");
                return;
            }
            _ = net_changed => {
                info!("network change detected, invalidating ECMP port pools");
                scheduler_net_gen = scheduler_net_gen.wrapping_add(1).max(1);
                net_cancel.cancel();
                net_cancel = cancel.child_token();
                inflight_refreshes = 0;

                manager.local_ip_cache().invalidate_all();
                let now = Instant::now();
                for target in manager.live_targets() {
                    target.invalidate_for_network_change();
                }
                for entry in &mut targets {
                    entry.state.reset_for_network_change(now);
                    entry.status = TargetScheduleStatus::default();
                    entry.status_checked_at = None;
                }
            }
            Some(done) = probe_rx.recv() => first_probe = Some(done),
            Some(done) = scope_rx.recv() => first_scope = Some(done),
            _ = manager.wake.notified() => sync_priorities = true,
            _ = timer => {}
        }

        let probe_completed = first_probe.is_some();
        while let Some(done) = first_probe.take().or_else(|| probe_rx.try_recv().ok()) {
            manager.global_inflight.fetch_sub(1, Ordering::Relaxed);
            done.target.finish_probe(&done.scope, done.job, done.outcome);
        }
        // A completion frees concurrency, but cannot launch another probe
        // before the global token refills. Preserve earlier DNS/timer deadlines.
        if probe_completed {
            let now = Instant::now();
            let wait = global_bucket.time_until_token(now);
            if !wait.is_zero() && next_wakeup.is_some_and(|w| w > now) {
                next_wakeup = next_wakeup.map(|w| w.min(now + wait));
                continue;
            }
        }
        while let Some(done) = first_scope.take().or_else(|| scope_rx.try_recv().ok()) {
            apply_scope_completion(
                &mut targets,
                done,
                scheduler_net_gen,
                &mut inflight_refreshes,
                Instant::now(),
            );
        }

        let now_inst = Instant::now();
        let current_registry_version = manager.registry_version();
        if current_registry_version != cached_registry_version {
            let live = manager.live_targets();
            // A publication after live_targets() must still invalidate this snapshot.
            cached_registry_version = current_registry_version;
            targets = sync_scheduled_targets(targets, live, now_inst, budgets);
            if targets.is_empty() {
                next_wakeup = None;
                continue;
            }
        } else if targets.is_empty() {
            next_wakeup = None;
            continue;
        }

        // Selection changes and registry publications signal manager.wake.
        if sync_priorities {
            for entry in &mut targets {
                entry
                    .state
                    .sync_rate(entry.target.is_selected(), budgets, now_inst);
            }
        }

        // Rotate due DNS refreshes within each tier, yielding to background targets.
        while inflight_refreshes < MAX_CONCURRENT_SCOPE_REFRESHES {
            let Some(idx) = pick_next_refresh_target(
                &targets,
                &mut refresh_cursors,
                scheduler_net_gen,
                now_inst,
            ) else {
                break;
            };
            let entry = &mut targets[idx];
            entry.begin_scope_refresh(now_inst, scheduler_net_gen);
            inflight_refreshes += 1;

            let key = entry.key;
            let target_clone = Arc::clone(&entry.target);
            let cache_clone = Arc::clone(manager.local_ip_cache());
            let resolver_clone = Arc::clone(&resolver);
            let scope_tx_clone = scope_tx.clone();
            let task_cancel = net_cancel.clone();
            let net_gen = scheduler_net_gen;
            tokio::spawn(async move {
                let result = tokio::select! {
                    _ = task_cancel.cancelled() => return,
                    res = resolve_probe_scope(
                        &cache_clone,
                        &target_clone,
                        &resolver_clone,
                        default_so_mark,
                    ) => res,
                };
                let _ = scope_tx_clone
                    .send(ScopeCompletion {
                        target_idx: idx,
                        target_key: key,
                        target: target_clone,
                        net_gen,
                        result,
                    })
                    .await;
            });
        }

        // DNS completions may arrive much faster than the probe budget.
        // Skip target locks until there is capacity to start a probe.
        let mut global_rate_limited = !global_bucket.has_token(now_inst);
        let now_m_launch = now_mono();

        if !global_rate_limited
            && manager.global_inflight.load(Ordering::Relaxed)
                < budgets.global_concurrency
        {
            // Simple two-queue priority: selected targets vs background targets.
            selected_group.clear();
            normal_group.clear();

            for (idx, entry) in targets.iter_mut().enumerate() {
                if entry.defer_for_retest(now_inst, scheduler_net_gen) {
                    continue;
                }
                let st = entry.refresh_status_if_needed(now_inst, now_m_launch);
                if !st.has_scope {
                    continue;
                }
                let selected = entry.target.is_selected();
                let target_conc = if selected {
                    budgets.selected_concurrency
                } else {
                    budgets.per_target_concurrency
                };
                if st.inflight >= target_conc {
                    continue;
                }
                if !st.has_queued_probes
                    && st.next_schedule_at.is_none_or(|at| at > now_m_launch)
                {
                    continue;
                }
                if selected {
                    selected_group.push(idx);
                } else {
                    normal_group.push(idx);
                }
            }

            while manager.global_inflight.load(Ordering::Relaxed)
                < budgets.global_concurrency
            {
                let now_loop = Instant::now();
                if !global_bucket.has_token(now_loop) {
                    global_rate_limited = true;
                    break;
                }

                let prefer_selected = !selected_group.is_empty()
                    && (normal_group.is_empty()
                        || selected_streak < SELECTED_WEIGHT_STREAK);
                let launched = launch_by_priority(
                    prefer_selected, &mut selected_streak, |selected| {
                        let (group, cursor, limit) = if selected {
                            (&selected_group, &mut selected_cursor,
                                budgets.selected_concurrency)
                        } else {
                            (&normal_group, &mut normal_cursor,
                                budgets.per_target_concurrency)
                        };
                        try_launch_from_group(
                            &manager, &mut targets, group, cursor, &probe_tx,
                            now_loop, scheduler_net_gen, limit,
                        )
                    },
                );
                if !launched {
                    break;
                }
                let _ = global_bucket.consume(now_loop);
            }
        }

        next_wakeup = compute_next_wakeup(
            &mut targets,
            scheduler_net_gen,
            inflight_refreshes,
            budgets,
            manager.global_inflight.load(Ordering::Relaxed),
            global_rate_limited,
            &mut global_bucket,
            Instant::now(),
            now_mono(),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_next_wakeup(
    targets: &mut [ScheduledTarget],
    scheduler_net_gen: u64,
    inflight_refreshes: usize,
    budgets: EffectiveEcmpBudgets,
    global_inflight: usize,
    global_rate_limited: bool,
    global_bucket: &mut TokenBucket,
    now_end: Instant,
    now_m: i64,
) -> Option<Instant> {
    if targets.is_empty() {
        return None;
    }

    let mut earliest = now_end + MAX_IDLE_SLEEP;
    let global_wait = global_bucket.time_until_token(now_end);
    let has_global_conc = global_inflight < budgets.global_concurrency;

    if global_rate_limited && has_global_conc {
        earliest = earliest.min(now_end + global_wait);
    }

    let has_refresh_slot = inflight_refreshes < MAX_CONCURRENT_SCOPE_REFRESHES;
    let check_probes = has_global_conc && !global_rate_limited;
    if !check_probes && !has_refresh_slot {
        return Some(earliest);
    }

    for entry in targets.iter_mut() {
        let deferred = entry.defer_for_retest(now_end, scheduler_net_gen);
        if !entry.target.is_enabled() {
            continue;
        }
        if has_refresh_slot && !entry.state.is_refreshing(scheduler_net_gen) {
            earliest = earliest.min(entry.next_refresh_at());
        }
        if !check_probes || deferred {
            continue;
        }
        let status = entry.refresh_status_if_needed(now_end, now_m);
        if !status.has_scope {
            continue;
        }
        if status.has_busy_ready {
            let checked = entry.status_checked_at.unwrap_or(now_end);
            earliest = earliest.min(checked + BUSY_STATUS_RECHECK_INTERVAL);
        }
        let target_conc = if entry.target.is_selected() {
            budgets.selected_concurrency
        } else {
            budgets.per_target_concurrency
        };
        if status.inflight >= target_conc {
            continue;
        }
        if status.has_queued_probes {
            let target_wait = entry.state.bucket.time_until_token(now_end);
            earliest = earliest.min(now_end + target_wait.max(global_wait));
        } else if let Some(wake_mono) = status.next_schedule_at {
            let delta_secs = (wake_mono - now_m).max(0) as u64;
            if delta_secs == 0 {
                let target_wait = entry.state.bucket.time_until_token(now_end);
                earliest = earliest.min(now_end + target_wait.max(global_wait));
            } else {
                earliest = earliest.min(now_end + Duration::from_secs(delta_secs));
            }
        }
    }

    Some(earliest)
}

fn apply_scope_completion(
    targets: &mut [ScheduledTarget],
    done: ScopeCompletion,
    current_net_gen: u64,
    inflight: &mut usize,
    now: Instant,
) {
    if done.net_gen != current_net_gen {
        return;
    }
    debug_assert!(*inflight > 0);
    *inflight = inflight.saturating_sub(1);
    let entry = if targets
        .get(done.target_idx)
        .is_some_and(|e| e.key == done.target_key)
    {
        &mut targets[done.target_idx]
    } else if let Some(entry) = targets.iter_mut().find(|e| e.key == done.target_key) {
        entry
    } else {
        return;
    };
    entry.state.refresh = ScopeRefresh::Idle;
    entry.state.last_attempt_at = Some(now);
    match done.result {
        Some(scope) => {
            entry.state.consecutive_errors = 0;
            entry.state.last_success_at = Some(now);
            entry.state.retry_after = None;
            if done.target.ensure_scope(scope.clone()) {
                entry.status_checked_at = None;
                debug!(
                    proxy = %done.target.name,
                    dst = %scope.dst_addr,
                    local_ip = %scope.local_ip,
                    iface = ?scope.iface_name(),
                    "ECMP scope initialized/updated"
                );
            }
        }
        None => {
            entry.state.consecutive_errors =
                entry.state.consecutive_errors.saturating_add(1);
            let exp = (entry.state.consecutive_errors - 1).min(5);
            let backoff_secs = (SCOPE_RETRY_BASE_SECS << exp).min(SCOPE_RETRY_MAX_SECS);
            entry.state.retry_after = Some(now + Duration::from_secs(backoff_secs));
            debug!(
                proxy = %done.target.name,
                backoff_secs,
                "ECMP scope refresh failed, backing off"
            );
        }
    }
}

// A background launch using spare capacity keeps the current streak.
// Only a scheduled yield to the background resets it.
fn launch_by_priority(
    prefer_selected: bool,
    streak: &mut usize,
    mut launch: impl FnMut(bool) -> bool,
) -> bool {
    if !prefer_selected {
        *streak = 0;
    }
    for selected in [prefer_selected, !prefer_selected] {
        if launch(selected) {
            *streak += usize::from(selected);
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn try_launch_from_group(
    manager: &Arc<EcmpManager>,
    targets: &mut [ScheduledTarget],
    group: &[usize],
    cursor: &mut usize,
    probe_tx: &mpsc::Sender<ProbeCompletion>,
    now_loop: Instant,
    scheduler_net_gen: u64,
    target_conc: usize,
) -> bool {
    if group.is_empty() {
        return false;
    }
    let count = group.len();
    for _ in 0..count {
        let target_idx = group[*cursor % count];
        *cursor = (*cursor + 1) % count;

        let entry = &mut targets[target_idx];
        if entry.defer_for_retest(now_loop, scheduler_net_gen) {
            continue;
        }
        if !entry.state.bucket.has_token(now_loop) {
            continue;
        }

        if let Some((scope, job)) =
            entry.dequeue_probe(now_loop, scheduler_net_gen, target_conc)
        {
            let _ = entry.state.bucket.consume(now_loop);
            manager.global_inflight.fetch_add(1, Ordering::Relaxed);
            manager.record_probe_launch(now_loop);

            let target_clone = Arc::clone(&entry.target);
            let disable_autoflowlabel = target_clone.config.disable_ipv6_autoflowlabel;
            let tx_clone = probe_tx.clone();
            #[cfg(target_os = "linux")]
            let mark = scope.so_mark;
            trace!(
                proxy = %target_clone.name,
                selected = target_clone.is_selected(),
                port = job.port,
                kind = ?job.kind,
                dst = %scope.dst_addr,
                "launching ECMP probe"
            );
            tokio::spawn(async move {
                let outcome =
                    if target_clone.config.plan.transport == EcmpTransport::Quic {
                        probe_quic_port(
                            &target_clone,
                            &scope,
                            job.port,
                            disable_autoflowlabel,
                        )
                        .await
                    } else {
                        probe_tcp_port(
                            scope.dst_addr,
                            Some(scope.local_ip),
                            job.port,
                            scope.iface.as_ref(),
                            disable_autoflowlabel,
                            #[cfg(target_os = "linux")]
                            mark,
                        )
                        .await
                    };
                let _ = tx_clone
                    .send(ProbeCompletion {
                        target: target_clone,
                        scope,
                        job,
                        outcome,
                    })
                    .await;
            });
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        slice,
    };

    use super::*;
    use crate::{
        app::ecmp::config::{EcmpOption, GlobalEcmpConfig},
        proxy::utils::HandshakeMetrics,
    };

    fn make_scheduled(
        target: Arc<EcmpTarget>,
        now: Instant,
        budgets: EffectiveEcmpBudgets,
    ) -> ScheduledTarget {
        ScheduledTarget::new(target, now, budgets)
    }

    #[test]
    fn empty_targets_returns_no_timer_wakeup() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let now = Instant::now();
        let mut global_bucket =
            TokenBucket::new(budgets.global_rate, GLOBAL_BUCKET_CAPACITY, now);
        let wake = compute_next_wakeup(
            &mut [],
            1,
            0,
            budgets,
            0,
            false,
            &mut global_bucket,
            now,
            now_mono(),
        );
        assert_eq!(wake, None);
    }

    #[test]
    fn token_bucket_achieves_full_selected_rate_under_global_budget() {
        let t0 = Instant::now();
        let mut global = TokenBucket::new(12, GLOBAL_BUCKET_CAPACITY, t0);
        let mut selected = TokenBucket::new(8, SELECTED_BUCKET_CAPACITY, t0);
        let mut bg: Vec<TokenBucket> = (0..5)
            .map(|_| TokenBucket::new(2, NORMAL_BUCKET_CAPACITY, t0))
            .collect();

        let mut selected_launches = 0usize;
        let mut bg_launches = 0usize;
        let mut streak = 0usize;
        let mut bg_cursor = 0usize;

        for ms in (0..6000u64).step_by(5) {
            let now = t0 + Duration::from_millis(ms);
            while global.has_token(now) {
                let launched = launch_by_priority(
                    streak < SELECTED_WEIGHT_STREAK, &mut streak, |priority| {
                        if priority {
                            let ok = selected.consume(now);
                            selected_launches += usize::from(ok);
                            return ok;
                        }
                        for _ in 0..bg.len() {
                            let idx = bg_cursor % bg.len();
                            bg_cursor += 1;
                            if bg[idx].consume(now) {
                                bg_launches += 1;
                                return true;
                            }
                        }
                        false
                    },
                );
                if launched {
                    let _ = global.consume(now);
                } else {
                    break;
                }
            }
        }

        assert!(
            selected_launches >= 45,
            "expected selected target to utilize ~8/s (>=45 in 6s), got {selected_launches}"
        );
        assert!(
            selected_launches + bg_launches <= 73,
            "global 12/s cap must be strictly respected, got {}",
            selected_launches + bg_launches
        );
        assert!(
            bg_launches >= 18,
            "background targets should consume remaining ~4/s surplus, got {bg_launches}"
        );
    }

    #[test]
    fn full_refresh_slots_do_not_produce_zero_sleep_busy_loop() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let mut targets = Vec::new();
        let now = Instant::now();
        let past = now - Duration::from_secs(5);
        let mut global_bucket = TokenBucket::new(12, GLOBAL_BUCKET_CAPACITY, now);

        for i in 0..10 {
            let t = mgr
                .register_target(
                    format!("node-{i}"),
                    format!("host-{i}.example.test"),
                    443,
                    &EcmpOption {
                        enabled: true,
                        ..Default::default()
                    },
                )
                .unwrap();
            let mut entry = make_scheduled(t, past, budgets);
            if i < MAX_CONCURRENT_SCOPE_REFRESHES {
                entry.state.refresh = ScopeRefresh::Running(1);
            }
            targets.push(entry);
        }

        let wake_full = compute_next_wakeup(
            &mut targets,
            1,
            MAX_CONCURRENT_SCOPE_REFRESHES,
            budgets,
            0,
            false,
            &mut global_bucket,
            now,
            now_mono(),
        )
        .unwrap();
        assert!(
            wake_full > now + Duration::from_secs(1),
            "expected idle sleep when refresh slots are full, got {:?}",
            wake_full.saturating_duration_since(now)
        );

        assert!(global_bucket.consume(now));
        let refill = now + global_bucket.time_until_token(now);
        let wake_refill = compute_next_wakeup(
            &mut targets,
            1,
            MAX_CONCURRENT_SCOPE_REFRESHES,
            budgets,
            0,
            true,
            &mut global_bucket,
            now,
            now_mono(),
        )
        .unwrap();
        assert_eq!(wake_refill, refill);

        let wake_free = compute_next_wakeup(
            &mut targets,
            1,
            MAX_CONCURRENT_SCOPE_REFRESHES - 1,
            budgets,
            0,
            true,
            &mut global_bucket,
            now,
            now_mono(),
        )
        .unwrap();
        assert!(wake_free <= now);
    }

    #[test]
    fn concurrency_limits_and_inflight_batches_do_not_cause_zero_sleep_spin() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let now = Instant::now();
        let now_m = now_mono();
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        };

        // 1. Selected target at per-target concurrency limit (4/4) with 44 queued probes.
        let selected = mgr
            .register_target(
                "sel-conc-full".to_string(),
                "127.0.0.1".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        selected.set_selected(true);
        selected.ensure_scope(scope.clone());

        let mut popped = Vec::new();
        for _ in 0..budgets.selected_concurrency {
            let (_, job) = selected
                .pop_next_probe_at(now_m, budgets.selected_concurrency)
                .expect("should pop up to selected_concurrency probes");
            popped.push(job);
        }
        let st = selected.schedule_status(now_m);
        assert_eq!(st.inflight, budgets.selected_concurrency);
        assert!(st.has_queued_probes);

        let mut sel_entry = make_scheduled(Arc::clone(&selected), now, budgets);
        sel_entry.state.last_success_at = Some(now);
        sel_entry.status = st;
        sel_entry.status_checked_at = Some(now);
        sel_entry.target.take_schedule_dirty();

        let mut global_bucket =
            TokenBucket::new(budgets.global_rate, GLOBAL_BUCKET_CAPACITY, now);
        let wake_per_target_full = compute_next_wakeup(
            slice::from_mut(&mut sel_entry),
            1,
            0,
            budgets,
            budgets.selected_concurrency,
            false,
            &mut global_bucket,
            now,
            now_m,
        )
        .unwrap();
        assert_eq!(wake_per_target_full, now + MAX_IDLE_SLEEP);

        // 2. Global concurrency full with another ready target.
        let other = mgr
            .register_target(
                "other-ready".to_string(),
                "127.0.0.1".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        other.ensure_scope(scope.clone());
        let mut other_entry = make_scheduled(Arc::clone(&other), now, budgets);
        other_entry.state.last_success_at = Some(now);

        let mut targets = vec![sel_entry, other_entry];
        let wake_global_full = compute_next_wakeup(
            &mut targets,
            1,
            0,
            budgets,
            budgets.global_concurrency,
            true,
            &mut global_bucket,
            now,
            now_m,
        )
        .unwrap();
        assert_eq!(wake_global_full, now + MAX_IDLE_SLEEP);

        // 3. Batch open with empty queue and inflight > 0 (below per-target cap).
        let small = mgr
            .register_target(
                "batch-tail".to_string(),
                "127.0.0.1".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        small.ensure_scope(scope.clone());
        let mut batch_jobs = Vec::new();
        while let Some((_, job)) = small.pop_next_probe_at(now_m, 64) {
            batch_jobs.push(job);
        }
        assert!(batch_jobs.len() >= 2);
        for job in batch_jobs.drain(..batch_jobs.len() - 1) {
            small.finish_probe_at(
                now_m,
                &scope,
                job,
                ProbeOutcome::Connected(HandshakeMetrics {
                    rtt_ms: 25.0,
                    retransmitted: false,
                }),
            );
        }
        assert!(
            small.is_batch_open(),
            "batch must still be open while the last probe is inflight"
        );
        let tail_st = small.schedule_status(now_m);
        assert!(!tail_st.has_queued_probes);
        assert_eq!(tail_st.inflight, 1);
        assert_eq!(tail_st.next_schedule_at, None);

        let mut tail_entry = make_scheduled(Arc::clone(&small), now, budgets);
        tail_entry.state.last_success_at = Some(now);
        tail_entry.status = tail_st;
        tail_entry.status_checked_at = Some(now);
        tail_entry.target.take_schedule_dirty();
        let wake_tail = compute_next_wakeup(
            slice::from_mut(&mut tail_entry),
            1,
            0,
            budgets,
            1,
            false,
            &mut global_bucket,
            now,
            now_m,
        )
        .unwrap();
        assert_eq!(wake_tail, now + MAX_IDLE_SLEEP);

        for job in popped {
            selected.finish_probe_at(now_m, &scope, job, ProbeOutcome::Failed);
        }
        for job in batch_jobs {
            small.finish_probe_at(now_m, &scope, job, ProbeOutcome::Failed);
        }
    }

    #[test]
    fn manual_retest_without_scope_waits_for_dns_refresh_without_spinning() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let now = Instant::now();
        let now_m = now_mono();

        let target = mgr
            .register_target(
                "no-scope-retest".to_string(),
                "unresolved.example.test".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(target.current_scope().is_none());
        target.request_retest();

        let retry_at = now + Duration::from_secs(10);
        let mut entry = make_scheduled(Arc::clone(&target), now, budgets);
        entry.state.last_attempt_at = Some(now);
        entry.state.retry_after = Some(retry_at);

        let mut global_bucket =
            TokenBucket::new(budgets.global_rate, GLOBAL_BUCKET_CAPACITY, now);
        let wake = compute_next_wakeup(
            slice::from_mut(&mut entry),
            1,
            0,
            budgets,
            0,
            false,
            &mut global_bucket,
            now,
            now_m,
        )
        .unwrap();
        assert_eq!(wake, now + SCOPE_ONDEMAND_MIN_INTERVAL);
    }

    #[test]
    fn stale_generation_scope_completion_is_rejected_after_network_change() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let target = mgr
            .register_target(
                "net-gen-node".to_string(),
                "127.0.0.1".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();

        let key = target_key(&target);
        let mut targets = vec![make_scheduled(Arc::clone(&target), Instant::now(), budgets)];

        let stale_scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            iface: None,
            so_mark: None,
        };

        let mut inflight = 0;
        apply_scope_completion(
            &mut targets,
            ScopeCompletion {
                target_idx: 0,
                target_key: key,
                target: Arc::clone(&target),
                net_gen: 1,
                result: Some(stale_scope),
            },
            2,
            &mut inflight,
            Instant::now(),
        );
        assert_eq!(inflight, 0);
        assert!(
            target.current_scope().is_none(),
            "stale network generation completion must not populate target scope"
        );
    }

    #[test]
    fn periodic_refresh_progresses_among_persistent_dns_failures() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let now = Instant::now();
        let mut targets = Vec::new();
        for i in 0..101 {
            let target = mgr
                .register_target(
                    format!("dns-{i}"),
                    format!("host-{i}.example.test"),
                    443,
                    &EcmpOption {
                        enabled: true,
                        ..Default::default()
                    },
                )
                .unwrap();
            let mut entry = make_scheduled(Arc::clone(&target), now, budgets);
            if i < 100 {
                entry.state.consecutive_errors = 10;
            } else {
                target.ensure_scope(PoolScope {
                    dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
                    local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    iface: None,
                    so_mark: None,
                });
            }
            targets.push(entry);
        }

        // 100 timeouts at 4 slots x 3s take longer than the maximum retry delay.
        let mut cursors = RefreshCursors::default();
        for wave in 0..26 {
            let start = now + Duration::from_secs(wave * 3);
            for _ in 0..MAX_CONCURRENT_SCOPE_REFRESHES {
                let idx =
                    pick_next_refresh_target(&targets, &mut cursors, 1, start).unwrap();
                if idx == 100 {
                    return;
                }
                let key = targets[idx].key;
                let target = Arc::clone(&targets[idx].target);
                apply_scope_completion(
                    &mut targets,
                    ScopeCompletion {
                        target_idx: idx,
                        target_key: key,
                        target,
                        net_gen: 1,
                        result: None,
                    },
                    1,
                    &mut 1,
                    start + Duration::from_secs(3),
                );
            }
        }
        panic!("periodic refresh starved behind failed DNS retries");
    }

    #[test]
    fn dns_refresh_rotates_without_starving_tail() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let t0 = Instant::now();

        let mut targets = Vec::new();
        for i in 0..100 {
            let t = mgr
                .register_target(
                    format!("sub-node-{i}"),
                    format!("host-{i}.example.test"),
                    443,
                    &EcmpOption {
                        enabled: true,
                        ..Default::default()
                    },
                )
                .unwrap();
            let selected = i < 6;
            if selected {
                t.set_selected(true);
            }
            let mut entry = make_scheduled(t, t0, budgets);
            entry.status.cold_or_refilling = true;
            targets.push(entry);
        }

        // Simulate 4 concurrent DNS slots with 2.5s per lookup.
        let mut cursors = RefreshCursors::default();
        let mut inflight: Vec<(Instant, usize)> = Vec::new();
        let mut refresh_counts = vec![0usize; targets.len()];
        let mut now = t0;

        for _ in 0..60 {
            let mut still_inflight = Vec::new();
            for (done_at, idx) in inflight.drain(..) {
                if done_at <= now {
                    targets[idx].state.refresh = ScopeRefresh::Idle;
                    targets[idx].state.last_success_at = Some(now);
                    targets[idx].status.has_scope = true;
                    refresh_counts[idx] += 1;
                } else {
                    still_inflight.push((done_at, idx));
                }
            }
            inflight = still_inflight;

            while inflight.len() < MAX_CONCURRENT_SCOPE_REFRESHES {
                let Some(idx) =
                    pick_next_refresh_target(&targets, &mut cursors, 1, now)
                else {
                    break;
                };
                targets[idx].state.refresh = ScopeRefresh::Running(1);
                inflight.push((now + Duration::from_millis(2500), idx));
            }
            now += Duration::from_millis(2500);
        }

        for (idx, count) in refresh_counts.iter().enumerate() {
            assert!(
                *count >= 1,
                "target {idx} should have completed at least one refresh"
            );
        }

        let before_steady = refresh_counts.clone();
        for _ in 0..40 {
            let mut still_inflight = Vec::new();
            for (done_at, idx) in inflight.drain(..) {
                if done_at <= now {
                    targets[idx].state.refresh = ScopeRefresh::Idle;
                    targets[idx].state.last_success_at = Some(now);
                    refresh_counts[idx] += 1;
                } else {
                    still_inflight.push((done_at, idx));
                }
            }
            inflight = still_inflight;

            while inflight.len() < MAX_CONCURRENT_SCOPE_REFRESHES {
                let Some(idx) =
                    pick_next_refresh_target(&targets, &mut cursors, 1, now)
                else {
                    break;
                };
                targets[idx].state.refresh = ScopeRefresh::Running(1);
                inflight.push((now + Duration::from_millis(2500), idx));
            }
            now += Duration::from_millis(2500);
        }

        let tail_refreshed = (80..100)
            .filter(|&idx| refresh_counts[idx] > before_steady[idx])
            .count();
        assert!(
            tail_refreshed > 0,
            "steady-state periodic DNS refreshes must rotate to tail nodes"
        );
    }

    #[test]
    fn disabled_target_is_skipped_by_refresh_and_wakeup() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let now = Instant::now();
        let now_m = now_mono();

        let target = mgr
            .register_target(
                "disabled-node".to_string(),
                "127.0.0.1".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        target.set_selected(true);
        target.set_enabled(false);

        let mut entry = make_scheduled(Arc::clone(&target), now - Duration::from_secs(5), budgets);
        let mut cursors = RefreshCursors::default();
        assert_eq!(
            pick_next_refresh_target(slice::from_ref(&entry), &mut cursors, 1, now),
            None
        );

        let mut global_bucket =
            TokenBucket::new(budgets.global_rate, GLOBAL_BUCKET_CAPACITY, now);
        let wake = compute_next_wakeup(
            slice::from_mut(&mut entry),
            1,
            0,
            budgets,
            0,
            false,
            &mut global_bucket,
            now,
            now_m,
        )
        .unwrap();
        assert_eq!(wake, now + MAX_IDLE_SLEEP);
    }

    #[test]
    fn tiered_scope_refresh_intervals_and_selection_promotion() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let t0 = Instant::now();

        let domain = mgr
            .register_target(
                "domain-node".to_string(),
                "edge.example.test".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let ip = mgr
            .register_target(
                "ip-node".to_string(),
                "203.0.113.10".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();

        let mut domain_entry = make_scheduled(Arc::clone(&domain), t0, budgets);
        let mut ip_entry = make_scheduled(Arc::clone(&ip), t0, budgets);
        assert_eq!(domain_entry.next_refresh_at(), t0);
        assert_eq!(ip_entry.next_refresh_at(), t0);

        // Cold/refilling background targets refresh slower than selected targets.
        domain_entry.state.last_success_at = Some(t0);
        domain_entry.status.has_scope = true;
        domain_entry.status.cold_or_refilling = true;
        assert_eq!(
            domain_entry.next_refresh_at(),
            t0 + SCOPE_REFRESH_ACTIVE_DOMAIN
        );

        ip_entry.state.last_success_at = Some(t0);
        ip_entry.status.has_scope = true;
        ip_entry.status.cold_or_refilling = true;
        assert_eq!(ip_entry.next_refresh_at(), t0 + SCOPE_REFRESH_ACTIVE_IP);

        // Stable idle background targets drop to 5-minute refresh.
        domain_entry.status.cold_or_refilling = false;
        ip_entry.status.cold_or_refilling = false;
        assert_eq!(domain_entry.next_refresh_at(), t0 + SCOPE_REFRESH_IDLE);
        assert_eq!(ip_entry.next_refresh_at(), t0 + SCOPE_REFRESH_IDLE);

        // Promoting an idle node to selected immediately shortens its deadline.
        domain.set_selected(true);
        ip.set_selected(true);
        assert_eq!(
            domain_entry.next_refresh_at(),
            t0 + SCOPE_REFRESH_SELECTED_DOMAIN
        );
        assert_eq!(ip_entry.next_refresh_at(), t0 + SCOPE_REFRESH_SELECTED_IP);

        // On-demand business scope mismatch accelerates refresh with throttling.
        domain.set_selected(false);
        domain.request_scope_refresh();
        assert_eq!(
            domain_entry.next_refresh_at(),
            t0 + SCOPE_ONDEMAND_MIN_INTERVAL
        );
    }

    #[test]
    fn due_status_is_reused_until_dirty_or_periodic_recheck() {
        let budgets = GlobalEcmpConfig::default().effective_budgets();
        let t0 = Instant::now();
        let now = now_mono();
        for busy in [false, true] {
            let mut entry = stale_target(t0, budgets);
            if busy {
                entry.target.seed_ready_port(61000, 12.0);
                assert!(entry.target.guard.try_acquire(false, 61000));
            }
            let initial = entry.refresh_status_if_needed(t0, now);
            assert_eq!(initial.next_schedule_at, Some(now));
            assert!(!initial.has_queued_probes);
            assert_eq!(initial.has_busy_ready, busy);
            let interval = if busy {
                BUSY_STATUS_RECHECK_INTERVAL
            } else {
                IDLE_STATUS_RECHECK_INTERVAL
            };

            // Other targets keep winning the global token.
            for elapsed in 1..interval.as_secs() {
                let tick = t0 + Duration::from_secs(elapsed);
                let cached = entry.refresh_status_if_needed(tick, now + elapsed as i64);
                assert_eq!(cached, initial);
                assert_eq!(entry.status_checked_at, Some(t0));
            }

            if busy {
                entry.target.guard.release(false, 61000);
            }
            let recheck = t0 + interval;
            let at = now + interval.as_secs() as i64;
            let refreshed = entry.refresh_status_if_needed(recheck, at);
            assert!(!refreshed.has_busy_ready);
            assert_eq!(entry.status_checked_at, Some(recheck));

            entry.target.mark_schedule_dirty();
            let next = recheck + Duration::from_millis(1);
            entry.refresh_status_if_needed(next, at);
            assert_eq!(entry.status_checked_at, Some(next));
        }
    }

    #[test]
    fn empty_dequeue_replaces_due_cache_and_advances_wakeup() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let target = mgr.register_target(
            "saturated".into(), "127.0.0.1".into(), 443,
            &EcmpOption {
                enabled: true,
                port_range: Some("61000-61063".into()),
                ..Default::default()
            },
        ).unwrap();
        target.ensure_scope(PoolScope {
            dst_addr: "127.0.0.1:443".parse().unwrap(),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        });
        let t0 = Instant::now();
        let now = now_mono();
        let mut entry = make_scheduled(target, t0, budgets);
        entry.state.last_success_at = Some(t0);
        let initial = entry.refresh_status_if_needed(t0, now);
        assert_eq!(initial.next_schedule_at, Some(now));

        // Another target reserves the entire range after candidate selection.
        for port in 61000..=61063 {
            assert!(entry.target.guard.try_acquire(false, port));
        }
        let tick = t0 + Duration::from_millis(100);
        assert!(entry.dequeue_probe(tick, 1, 1).is_none());
        assert_eq!(entry.status_checked_at, Some(tick));
        assert!(entry.status.next_schedule_at.is_some_and(|at| at > now));
        let mut bucket = TokenBucket::new(
            budgets.global_rate, GLOBAL_BUCKET_CAPACITY, tick,
        );
        let wake = compute_next_wakeup(
            slice::from_mut(&mut entry), 1, 0, budgets, 0, false,
            &mut bucket, tick, now,
        );
        assert!(wake.is_some_and(|at| at > tick));
    }

    #[test]
    fn ondemand_refresh_respects_exponential_backoff() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let t0 = Instant::now();

        let target = mgr
            .register_target(
                "backoff-node".to_string(),
                "edge.example.test".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut targets = vec![make_scheduled(Arc::clone(&target), t0, budgets)];
        let key = targets[0].key;

        let expected_backoffs = [2u64, 4, 8, 16, 32, 60, 60];
        let mut now = t0;
        for &secs in &expected_backoffs {
            targets[0].state.refresh = ScopeRefresh::Running(1);
            apply_scope_completion(
                &mut targets,
                ScopeCompletion {
                    target_idx: 0,
                    target_key: key,
                    target: Arc::clone(&target),
                    net_gen: 1,
                    result: None,
                },
                1,
                &mut 1,
                now,
            );
            // Repeated business on-demand requests must never bypass backoff.
            target.request_scope_refresh();
            assert_eq!(
                targets[0].next_refresh_at(),
                now + Duration::from_secs(secs),
                "on-demand refresh must respect {secs}s backoff"
            );
            target.take_all_scope_refresh_requests();
            now += Duration::from_secs(secs);
        }

        // Manual retest may shorten a long backoff down to the minimum throttle
        // interval without spinning immediately after a failed attempt.
        let last_fail = targets[0].state.last_attempt_at.unwrap();
        assert!(target.request_retest());
        assert_eq!(
            targets[0].next_refresh_at(),
            last_fail + SCOPE_ONDEMAND_MIN_INTERVAL
        );
    }

    #[test]
    fn reenable_after_disable_does_not_lose_dirty_refresh() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let t0 = Instant::now();
        let now_m = now_mono();

        let target = mgr
            .register_target(
                "toggle-node".to_string(),
                "127.0.0.1".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        target.ensure_scope(PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        });

        let mut entry = make_scheduled(Arc::clone(&target), t0, budgets);
        assert!(entry.refresh_status_if_needed(t0, now_m).has_scope);

        // Disable and observe scheduler seeing disabled state.
        assert!(target.set_enabled(false));
        let disabled = entry.refresh_status_if_needed(t0 + Duration::from_secs(1), now_m + 1);
        assert_eq!(disabled, TargetScheduleStatus::DISABLED);
        assert!(
            entry.status_checked_at.is_none(),
            "disabled target must remain uninitialized so re-enable always reloads"
        );

        // Re-enable and simulate a racing dirty clear; reload must still occur.
        assert!(target.set_enabled(true));
        target.take_schedule_dirty();
        let reenabled =
            entry.refresh_status_if_needed(t0 + Duration::from_secs(2), now_m + 2);
        assert!(reenabled.has_scope);
        assert!(entry.status_checked_at.is_some());
    }

    #[test]
    fn queued_probes_reuse_cached_status_and_refresh_on_completion_or_scope_change() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let t0 = Instant::now();
        let now_m = now_mono();

        let target = mgr
            .register_target(
                "queued-node".to_string(),
                "127.0.0.1".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let scope1 = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        };
        target.ensure_scope(scope1.clone());

        let mut entry = make_scheduled(Arc::clone(&target), t0, budgets);
        entry.target.take_schedule_dirty();
        let pop = entry.target.pop_next_probe_with_status(
            now_m,
            budgets.per_target_concurrency,
            false,
        );
        let (job_scope, job) =
            pop.job.expect("cold target should open batch and pop probe");
        entry.status = pop.status;
        entry.status_checked_at = Some(t0);
        assert!(entry.status.has_queued_probes);
        assert_eq!(entry.status.inflight, 1);

        // Next tick without dirty flag must reuse cached queued status without locking.
        let t1 = t0 + Duration::from_secs(2);
        let cached = entry.refresh_status_if_needed(t1, now_m + 2);
        assert!(cached.has_queued_probes);
        assert_eq!(entry.status_checked_at, Some(t0));

        // Completing the inflight probe marks dirty so inflight count refreshes.
        target.finish_probe_at(now_m + 2, &job_scope, job, ProbeOutcome::Failed);
        let t2 = t0 + Duration::from_secs(3);
        let after_finish = entry.refresh_status_if_needed(t2, now_m + 3);
        assert_eq!(entry.status_checked_at, Some(t2));
        assert_eq!(after_finish.inflight, 0);

        // Changing scope resets the queue and marks dirty so cached queue state clears.
        let scope2 = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        };
        assert!(target.ensure_scope(scope2));
        let t3 = t0 + Duration::from_secs(4);
        let after_scope = entry.refresh_status_if_needed(t3, now_m + 4);
        assert_eq!(entry.status_checked_at, Some(t3));
        assert!(!after_scope.has_queued_probes);
    }

    #[test]
    fn manual_retest_defers_probes_until_stale_scope_refresh_completes() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let t0 = Instant::now();
        let now_m = now_mono();

        let target = mgr
            .register_target(
                "retest-node".to_string(),
                "edge.example.test".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        target.ensure_scope(PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        });

        let mut targets = vec![make_scheduled(Arc::clone(&target), t0, budgets)];
        let key = targets[0].key;
        targets[0].state.last_success_at = Some(t0);
        targets[0].status = target.schedule_status(now_m);
        targets[0].status_checked_at = Some(t0);

        // Fresh scope (< 5s): manual retest proceeds immediately without deferring.
        let t_fresh = t0 + Duration::from_secs(2);
        assert!(target.request_retest());
        assert!(!targets[0].defer_for_retest(t_fresh, 1));

        // Normal on-demand refresh never defers probes.
        let t_stale = t0 + Duration::from_secs(30);
        target.request_scope_refresh();
        assert!(!targets[0].defer_for_retest(t_stale, 1));
        target.take_all_scope_refresh_requests();

        // Stale scope (>= 5s): manual retest defers probes until refresh completes.
        assert!(target.request_retest());
        assert!(targets[0].defer_for_retest(t_stale, 1));
        assert!(targets[0].next_refresh_at() <= t_stale);

        // While refresh is inflight, compute_next_wakeup must not busy-spin on probes.
        targets[0].begin_scope_refresh(t_stale, 1);
        let mut global_bucket =
            TokenBucket::new(budgets.global_rate, GLOBAL_BUCKET_CAPACITY, t_stale);
        let wake = compute_next_wakeup(
            &mut targets,
            1,
            1,
            budgets,
            0,
            false,
            &mut global_bucket,
            t_stale,
            now_m + 30,
        )
        .unwrap();
        assert_eq!(wake, t_stale + MAX_IDLE_SLEEP);

        // Even if the refresh fails, probe deferral clears so retest runs on old scope.
        apply_scope_completion(
            &mut targets,
            ScopeCompletion {
                target_idx: 0,
                target_key: key,
                target: Arc::clone(&target),
                net_gen: 1,
                result: None,
            },
            1,
            &mut 1,
            t_stale + Duration::from_secs(1),
        );
        assert!(!targets[0].defer_for_retest(t_stale, 1));
        assert!(target.is_retest_requested());
        let pop = target.pop_next_probe_with_status(
            now_m + 31, budgets.per_target_concurrency, true,
        );
        let (scope, job) = pop.job.expect("retest should resume on the old scope");
        assert_eq!(Some(&scope), target.current_scope().as_ref());
        assert!(!target.is_retest_requested());
        assert_eq!(targets[0].next_refresh_at(), t_stale + Duration::from_secs(3));
        target.finish_probe_at(now_m + 31, &scope, job, ProbeOutcome::Failed);
    }

    #[test]
    fn apply_scope_completion_falls_back_when_target_index_shifts() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let t0 = Instant::now();

        let t_a = mgr
            .register_target(
                "node-a".to_string(),
                "127.0.0.1".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let t_b = mgr
            .register_target(
                "node-b".to_string(),
                "127.0.0.2".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut targets = vec![
            make_scheduled(Arc::clone(&t_a), t0, budgets),
            make_scheduled(Arc::clone(&t_b), t0, budgets),
        ];
        targets[1].state.refresh = ScopeRefresh::Running(1);
        let key_b = targets[1].key;
        let scope_b = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        };

        // Pass a stale index (0) while target_b is at index 1; key lookup must recover.
        apply_scope_completion(
            &mut targets,
            ScopeCompletion {
                target_idx: 0,
                target_key: key_b,
                target: Arc::clone(&t_b),
                net_gen: 1,
                result: Some(scope_b.clone()),
            },
            1,
            &mut 1,
            t0 + Duration::from_secs(1),
        );
        assert!(targets[1].state.refresh == ScopeRefresh::Idle);
        assert_eq!(t_b.current_scope(), Some(scope_b));
        assert!(t_a.current_scope().is_none());
    }

    #[test]
    fn manual_retest_consumed_during_refresh_launch_preserves_gate() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let t0 = Instant::now();
        let t_stale = t0 + Duration::from_secs(100);

        let target = mgr
            .register_target(
                "race-refresh-node".to_string(),
                "edge.example.test".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        target.ensure_scope(PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        });

        let mut entry = make_scheduled(Arc::clone(&target), t0, budgets);
        entry.state.last_success_at = Some(t0);

        // 1. Gate sync runs before the API thread calls request_retest().
        assert!(!entry.defer_for_retest(t_stale, 1));

        // 2. API thread triggers manual retest while scope is stale.
        assert!(target.request_retest());

        // 3. Scheduler picks the due refresh and atomically consumes flags.
        entry.begin_scope_refresh(t_stale, 1);
        assert!(
            entry.defer_for_retest(t_stale, 1),
            "consuming Manual during refresh launch must arm probe deferral"
        );
        assert!(entry.state.is_refreshing(1));
        assert!(!target.has_manual_scope_refresh());
    }

    fn stale_target(now: Instant, budgets: EffectiveEcmpBudgets) -> ScheduledTarget {
        let mgr = EcmpManager::new(GlobalEcmpConfig::default());
        let target = mgr.register_target(
            "race-launch-node".into(), "edge.example.test".into(), 443,
            &EcmpOption { enabled: true, ..Default::default() },
        ).unwrap();
        target.ensure_scope(PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface: None,
            so_mark: None,
        });
        let mut entry = make_scheduled(target, now, budgets);
        entry.state.last_success_at = Some(now);
        entry
    }

    #[test]
    fn manual_retest_arriving_after_gate_sync_defers_probe_launch() {
        let budgets = GlobalEcmpConfig::default().effective_budgets();
        let t0 = Instant::now();
        let now = t0 + SCOPE_ONDEMAND_MIN_INTERVAL;
        let mut entry = stale_target(t0, budgets);
        assert!(!entry.defer_for_retest(now, 1));
        assert!(entry.target.request_retest());
        assert!(entry.dequeue_probe(now, 1, 1).is_none());
        assert!(entry.target.is_retest_requested());
        assert!(entry.target.has_manual_scope_refresh());
        assert!(entry.defer_for_retest(now, 1));
    }

    #[test]
    fn retest_racing_dequeue_joins_running_refresh_even_when_saturated() {
        let budgets = GlobalEcmpConfig::default().effective_budgets();
        let t0 = Instant::now();
        let now = t0 + SCOPE_ONDEMAND_MIN_INTERVAL;
        let mut entry = stale_target(t0, budgets);
        entry.begin_scope_refresh(now, 1);
        assert!(!entry.defer_for_retest(now, 1));

        // Inject the request between the launch precheck and locked dequeue.
        assert!(entry.target.request_retest());
        assert!(entry.dequeue_probe(now, 1, 1).is_none());
        assert!(entry.state.refresh == ScopeRefresh::ForRetest(1));
        assert!(!entry.target.has_manual_scope_refresh());
        assert!(entry.target.is_retest_requested());

        let mut inflight = MAX_CONCURRENT_SCOPE_REFRESHES;
        let mut bucket = TokenBucket::new(budgets.global_rate, GLOBAL_BUCKET_CAPACITY, now);
        compute_next_wakeup(
            slice::from_mut(&mut entry), 1, inflight, budgets,
            budgets.global_concurrency, false, &mut bucket, now, now_mono(),
        );
        let done = ScopeCompletion {
            target_idx: 0,
            target_key: entry.key,
            target: Arc::clone(&entry.target),
            net_gen: 1,
            result: None,
        };
        apply_scope_completion(slice::from_mut(&mut entry), done, 1, &mut inflight, now);
        assert_eq!(inflight, MAX_CONCURRENT_SCOPE_REFRESHES - 1);
        assert!(!entry.defer_for_retest(now, 1));
        let (scope, job) = entry.dequeue_probe(now, 1, 1)
            .expect("failed refresh must allow immediate retest on the old scope");
        entry.target.finish_probe(&scope, job, ProbeOutcome::Failed);
    }

    #[test]
    fn disable_cancels_retest_gate_even_if_wakeup_skips_disabled_target() {
        let budgets = GlobalEcmpConfig::default().effective_budgets();
        let t0 = Instant::now();
        let now = t0 + SCOPE_ONDEMAND_MIN_INTERVAL;
        for inflight in [1, MAX_CONCURRENT_SCOPE_REFRESHES] {
            let mut entry = stale_target(t0, budgets);
            assert!(entry.target.request_retest());
            entry.begin_scope_refresh(now, 1);
            assert!(entry.defer_for_retest(now, 1));
            entry.target.set_enabled(false);
            let mut bucket = TokenBucket::new(
                budgets.global_rate, GLOBAL_BUCKET_CAPACITY, now,
            );
            compute_next_wakeup(
                slice::from_mut(&mut entry), 1, inflight, budgets,
                budgets.global_concurrency, false, &mut bucket, now, now_mono(),
            );
            entry.target.set_enabled(true);
            assert!(!entry.defer_for_retest(now, 1));
            assert!(entry.state.refresh == ScopeRefresh::Running(1));
        }
    }

    #[test]
    fn fresh_manual_retest_preserves_independent_ondemand_refresh() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let t0 = Instant::now();

        let target = mgr
            .register_target(
                "bitflag-node".to_string(),
                "edge.example.test".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut entry = make_scheduled(Arc::clone(&target), t0, budgets);
        entry.state.last_success_at = Some(t0);
        entry.status.has_scope = true;
        entry.status.cold_or_refilling = false;

        // T=2s: business path detects mismatch and sets OnDemand.
        assert!(target.request_scope_refresh());
        // T=3s: user clicks manual retest while scope is still within 5s fresh window.
        assert!(target.request_retest());
        let t3 = t0 + Duration::from_secs(3);
        assert!(!entry.defer_for_retest(t3, 1));

        // Manual bit is cleared without blocking probes, while OnDemand survives.
        assert!(!target.has_manual_scope_refresh());
        assert_eq!(
            target.scope_refresh_flags(),
            SCOPE_REFRESH_ON_DEMAND
        );
        assert_eq!(entry.next_refresh_at(), t0 + SCOPE_ONDEMAND_MIN_INTERVAL);
    }
}
