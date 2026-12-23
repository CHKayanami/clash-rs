use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace};

use super::{
    config::{EcmpTransport, EffectiveEcmpBudgets},
    manager::EcmpManager,
    pool::{EcmpTarget, ScheduledProbe, TargetScheduleStatus, now_unix},
    probe::{ProbeOutcome, probe_tcp_port},
    quic::probe_quic_port,
    scope::{PoolScope, SCOPE_REFRESH_INTERVAL, resolve_probe_scope},
};
use crate::app::{dns::ThreadSafeDNSResolver, net::OutboundInterface};

pub(crate) const MAX_CONCURRENT_SCOPE_REFRESHES: usize = 4;
const SCOPE_RETRY_BASE_SECS: u64 = 2;
const SCOPE_RETRY_MAX_SECS: u64 = 60;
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
        let rate = rate_per_sec.max(1) as f64;
        let cap = capacity.max(1.0);
        Self {
            rate_per_sec: rate,
            capacity: cap,
            tokens: cap,
            last_refill: now,
        }
    }

    fn set_rate(&mut self, rate_per_sec: usize, capacity: f64, now: Instant) {
        self.refill(now);
        self.rate_per_sec = rate_per_sec.max(1) as f64;
        self.capacity = capacity.max(1.0);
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
    target_key: usize,
    target: Arc<EcmpTarget>,
    net_gen: u64,
    result: Option<(PoolScope, Option<Arc<OutboundInterface>>)>,
}

struct TargetScheduleState {
    next_refresh_at: Instant,
    consecutive_errors: u32,
    refreshing_gen: Option<u64>,
    dial_iface: Option<Arc<OutboundInterface>>,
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
            next_refresh_at: now,
            consecutive_errors: 0,
            refreshing_gen: None,
            dial_iface: None,
            bucket: TokenBucket::new(rate, cap, now),
            last_selected: selected,
        }
    }

    #[inline]
    fn is_refreshing(&self, current_net_gen: u64) -> bool {
        self.refreshing_gen == Some(current_net_gen)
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
    targets: &[Arc<EcmpTarget>],
    target_states: &HashMap<usize, TargetScheduleState>,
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
        let target = &targets[idx];
        if !target.is_enabled() || target.is_selected() != want_selected {
            continue;
        }
        let Some(state) = target_states.get(&target_key(target)) else {
            continue;
        };
        if state.is_refreshing(scheduler_net_gen) || now_inst < state.next_refresh_at {
            continue;
        }
        *cursor = (idx + 1) % len;
        return Some(idx);
    }
    None
}

fn pick_next_refresh_target(
    targets: &[Arc<EcmpTarget>],
    target_states: &HashMap<usize, TargetScheduleState>,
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
        if let Some(idx) = pick_group_refresh(
            targets, target_states, selected, cursor, scheduler_net_gen, now_inst,
        ) {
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
    let mut targets: Vec<Arc<EcmpTarget>> = Vec::new();
    let mut cached_registry_version: u64 = 0;
    let mut statuses: Vec<TargetScheduleStatus> = Vec::new();
    let mut target_states: HashMap<usize, TargetScheduleState> = HashMap::new();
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

    let mut next_wakeup = Instant::now();

    loop {
        #[cfg(feature = "tun")]
        let net_changed = async {
            let _ = net_rx.changed().await;
        };
        #[cfg(not(feature = "tun"))]
        let net_changed = std::future::pending::<()>();

        let sleep_dur = next_wakeup.saturating_duration_since(Instant::now());

        let mut sync_priorities = false;
        let mut probe_completed = false;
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
                for state in target_states.values_mut() {
                    state.refreshing_gen = None;
                    state.next_refresh_at = now;
                    state.consecutive_errors = 0;
                    state.dial_iface = None;
                }
            }
            Some(done) = probe_rx.recv() => {
                probe_completed = true;
                manager.global_inflight.fetch_sub(1, Ordering::Relaxed);
                done.target.finish_probe(&done.scope, done.job, done.outcome);
            }
            Some(done) = scope_rx.recv() => {
                if done.net_gen == scheduler_net_gen {
                    inflight_refreshes = inflight_refreshes.saturating_sub(1);
                    apply_scope_completion(
                        &mut target_states,
                        done,
                        scheduler_net_gen,
                        Instant::now(),
                    );
                }
            }
            _ = manager.wake.notified() => sync_priorities = true,
            _ = tokio::time::sleep(sleep_dur) => {}
        }

        while let Ok(done) = probe_rx.try_recv() {
            manager.global_inflight.fetch_sub(1, Ordering::Relaxed);
            done.target.finish_probe(&done.scope, done.job, done.outcome);
        }
        // A completion frees concurrency, but cannot launch another probe
        // before the global token refills. Preserve earlier DNS/timer deadlines.
        if probe_completed {
            let now = Instant::now();
            let wait = global_bucket.time_until_token(now);
            if !wait.is_zero() && next_wakeup > now {
                next_wakeup = next_wakeup.min(now + wait);
                continue;
            }
        }
        while let Ok(done) = scope_rx.try_recv() {
            if done.net_gen == scheduler_net_gen {
                inflight_refreshes = inflight_refreshes.saturating_sub(1);
                apply_scope_completion(
                    &mut target_states,
                    done,
                    scheduler_net_gen,
                    Instant::now(),
                );
            }
        }

        let now_inst = Instant::now();
        let current_registry_version = manager.registry_version();
        if current_registry_version != cached_registry_version {
            targets = manager.live_targets();
            // A publication after live_targets() must still invalidate this snapshot.
            cached_registry_version = current_registry_version;
            if targets.is_empty() {
                target_states.clear();
                statuses.clear();
                next_wakeup = now_inst + MAX_IDLE_SLEEP;
                continue;
            }
            let live_keys: HashSet<usize> = targets.iter().map(target_key).collect();
            target_states.retain(|k, _| live_keys.contains(k));
            for target in &targets {
                let selected = target.is_selected();
                target_states.entry(target_key(target)).or_insert_with(|| {
                    TargetScheduleState::new(now_inst, selected, budgets)
                });
            }
        } else if targets.is_empty() {
            next_wakeup = now_inst + MAX_IDLE_SLEEP;
            continue;
        }

        // Selection changes and registry publications signal manager.wake.
        if sync_priorities {
            for target in &targets {
                if let Some(state) = target_states.get_mut(&target_key(target)) {
                    state.sync_rate(target.is_selected(), budgets, now_inst);
                }
            }
        }

        // Rotate due DNS refreshes within each tier, yielding to background targets.
        while inflight_refreshes < MAX_CONCURRENT_SCOPE_REFRESHES {
            let Some(idx) = pick_next_refresh_target(
                &targets,
                &target_states,
                &mut refresh_cursors,
                scheduler_net_gen,
                now_inst,
            ) else {
                break;
            };
            let target = &targets[idx];
            let key = target_key(target);
            let Some(state) = target_states.get_mut(&key) else {
                continue;
            };
            state.refreshing_gen = Some(scheduler_net_gen);
            inflight_refreshes += 1;

            let target_clone = Arc::clone(target);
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
        let now_u_launch = now_unix();
        statuses.clear();

        if !global_rate_limited
            && manager.global_inflight.load(Ordering::Relaxed) < budgets.global_concurrency
        {
            statuses.reserve(targets.len());
            // Simple two-queue priority: selected targets vs background targets.
            selected_group.clear();
            normal_group.clear();

            for (idx, t) in targets.iter().enumerate() {
                let st = t.schedule_status(now_u_launch);
                statuses.push(st);
                if !st.has_scope {
                    continue;
                }
                let selected = t.is_selected();
                let target_conc = if selected {
                    budgets.selected_concurrency
                } else {
                    budgets.per_target_concurrency
                };
                if st.inflight >= target_conc {
                    continue;
                }
                if !st.has_queued_probes
                    && st.next_schedule_unix.is_none_or(|at| at > now_u_launch)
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

                let launched = if prefer_selected {
                    if try_launch_from_group(
                        &manager,
                        &targets,
                        &mut statuses,
                        &selected_group,
                        &mut selected_cursor,
                        &mut target_states,
                        &probe_tx,
                        now_loop,
                        budgets.selected_concurrency,
                    ) {
                        selected_streak += 1;
                        true
                    } else {
                        // Selected targets had no ready token/work; let background
                        // nodes consume surplus global capacity without forfeiting
                        // selected priority on the next token refill.
                        try_launch_from_group(
                            &manager,
                            &targets,
                            &mut statuses,
                            &normal_group,
                            &mut normal_cursor,
                            &mut target_states,
                            &probe_tx,
                            now_loop,
                            budgets.per_target_concurrency,
                        )
                    }
                } else {
                    selected_streak = 0;
                    if try_launch_from_group(
                        &manager,
                        &targets,
                        &mut statuses,
                        &normal_group,
                        &mut normal_cursor,
                        &mut target_states,
                        &probe_tx,
                        now_loop,
                        budgets.per_target_concurrency,
                    ) {
                        true
                    } else if try_launch_from_group(
                        &manager,
                        &targets,
                        &mut statuses,
                        &selected_group,
                        &mut selected_cursor,
                        &mut target_states,
                        &probe_tx,
                        now_loop,
                        budgets.selected_concurrency,
                    ) {
                        selected_streak += 1;
                        true
                    } else {
                        false
                    }
                };

                if launched {
                    let _ = global_bucket.consume(now_loop);
                } else {
                    break;
                }
            }
        }

        next_wakeup = compute_next_wakeup(
            &targets,
            &statuses,
            &mut target_states,
            scheduler_net_gen,
            inflight_refreshes,
            budgets,
            manager.global_inflight.load(Ordering::Relaxed),
            global_rate_limited,
            &mut global_bucket,
            Instant::now(),
            now_unix(),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_next_wakeup(
    targets: &[Arc<EcmpTarget>],
    statuses: &[TargetScheduleStatus],
    target_states: &mut HashMap<usize, TargetScheduleState>,
    scheduler_net_gen: u64,
    inflight_refreshes: usize,
    budgets: EffectiveEcmpBudgets,
    global_inflight: usize,
    global_rate_limited: bool,
    global_bucket: &mut TokenBucket,
    now_end: Instant,
    now_u: i64,
) -> Instant {
    let mut earliest = now_end + MAX_IDLE_SLEEP;
    let global_wait = global_bucket.time_until_token(now_end);
    let has_global_conc = global_inflight < budgets.global_concurrency;

    if global_rate_limited && has_global_conc {
        earliest = earliest.min(now_end + global_wait);
    }

    let has_refresh_slot = inflight_refreshes < MAX_CONCURRENT_SCOPE_REFRESHES;
    let check_probes = has_global_conc && !global_rate_limited;
    if !check_probes && !has_refresh_slot {
        return earliest;
    }

    for (idx, target) in targets.iter().enumerate() {
        if !target.is_enabled() {
            continue;
        }
        let key = target_key(target);
        let Some(state) = target_states.get_mut(&key) else {
            continue;
        };
        if has_refresh_slot && !state.is_refreshing(scheduler_net_gen) {
            earliest = earliest.min(state.next_refresh_at);
        }
        if !check_probes {
            continue;
        }
        let status = statuses
            .get(idx)
            .copied()
            .unwrap_or_else(|| target.schedule_status(now_u));
        if !status.has_scope {
            continue;
        }
        let target_conc = if target.is_selected() {
            budgets.selected_concurrency
        } else {
            budgets.per_target_concurrency
        };
        if status.inflight >= target_conc {
            continue;
        }
        if status.has_queued_probes {
            let target_wait = state.bucket.time_until_token(now_end);
            earliest = earliest.min(now_end + target_wait.max(global_wait));
        } else if let Some(wake_unix) = status.next_schedule_unix {
            let delta_secs = (wake_unix - now_u).max(0) as u64;
            if delta_secs == 0 {
                let target_wait = state.bucket.time_until_token(now_end);
                earliest = earliest.min(now_end + target_wait.max(global_wait));
            } else {
                earliest = earliest.min(now_end + Duration::from_secs(delta_secs));
            }
        }
    }

    earliest
}

fn apply_scope_completion(
    target_states: &mut HashMap<usize, TargetScheduleState>,
    done: ScopeCompletion,
    current_net_gen: u64,
    now: Instant,
) {
    if done.net_gen != current_net_gen {
        return;
    }
    let Some(state) = target_states.get_mut(&done.target_key) else {
        return;
    };
    state.refreshing_gen = None;
    match done.result {
        Some((scope, dial_iface)) => {
            state.consecutive_errors = 0;
            state.next_refresh_at = now + SCOPE_REFRESH_INTERVAL;
            state.dial_iface = dial_iface;
            if done.target.ensure_scope(scope.clone()) {
                debug!(
                    proxy = %done.target.name,
                    dst = %scope.dst_addr,
                    local_ip = %scope.local_ip,
                    iface = ?scope.iface_name,
                    "ECMP scope initialized/updated"
                );
            }
        }
        None => {
            state.consecutive_errors = state.consecutive_errors.saturating_add(1);
            let exp = (state.consecutive_errors - 1).min(5);
            let backoff_secs = (SCOPE_RETRY_BASE_SECS << exp).min(SCOPE_RETRY_MAX_SECS);
            state.next_refresh_at = now + Duration::from_secs(backoff_secs);
            debug!(
                proxy = %done.target.name,
                backoff_secs,
                "ECMP scope refresh failed, backing off"
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_launch_from_group(
    manager: &Arc<EcmpManager>,
    targets: &[Arc<EcmpTarget>],
    statuses: &mut [TargetScheduleStatus],
    group: &[usize],
    cursor: &mut usize,
    target_states: &mut HashMap<usize, TargetScheduleState>,
    probe_tx: &mpsc::Sender<ProbeCompletion>,
    now_loop: Instant,
    target_conc: usize,
) -> bool {
    if group.is_empty() {
        return false;
    }
    let count = group.len();
    for _ in 0..count {
        let target_idx = group[*cursor % count];
        let target = &targets[target_idx];
        *cursor = (*cursor + 1) % count;

        let key = target_key(target);
        let Some(state) = target_states.get_mut(&key) else {
            continue;
        };
        if !state.bucket.has_token(now_loop) {
            continue;
        }

        let popped = target.pop_next_probe(target_conc);
        if let Some(slot) = statuses.get_mut(target_idx) {
            *slot = target.schedule_status(now_unix());
        }
        if let Some((scope, job)) = popped {
            let _ = state.bucket.consume(now_loop);
            let dial_iface = state.dial_iface.clone();
            manager.global_inflight.fetch_add(1, Ordering::Relaxed);
            manager.record_probe_launch(now_loop);

            let target_clone = Arc::clone(target);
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
                let outcome = if target_clone.config.plan.transport == EcmpTransport::Quic {
                    probe_quic_port(
                        &target_clone, &scope, job.port, dial_iface.as_deref(),
                        disable_autoflowlabel,
                    ).await
                } else {
                    probe_tcp_port(
                        scope.dst_addr,
                        Some(scope.local_ip),
                        job.port,
                        dial_iface.as_ref(),
                        disable_autoflowlabel,
                        #[cfg(target_os = "linux")]
                        mark,
                    ).await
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
                let launched = if streak < SELECTED_WEIGHT_STREAK && selected.consume(now) {
                    selected_launches += 1;
                    streak += 1;
                    true
                } else {
                    let mut bg_ok = false;
                    for _ in 0..bg.len() {
                        let idx = bg_cursor % bg.len();
                        bg_cursor += 1;
                        if bg[idx].consume(now) {
                            bg_launches += 1;
                            if streak >= SELECTED_WEIGHT_STREAK {
                                streak = 0;
                            }
                            bg_ok = true;
                            break;
                        }
                    }
                    if !bg_ok && selected.consume(now) {
                        selected_launches += 1;
                        streak = 1;
                        true
                    } else {
                        bg_ok
                    }
                };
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
        let mut states = HashMap::new();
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
            let mut st = TargetScheduleState::new(past, false, budgets);
            if i < MAX_CONCURRENT_SCOPE_REFRESHES {
                st.refreshing_gen = Some(1);
            }
            states.insert(target_key(&t), st);
            targets.push(t);
        }

        let wake_full = compute_next_wakeup(
            &targets,
            &[],
            &mut states,
            1,
            MAX_CONCURRENT_SCOPE_REFRESHES,
            budgets,
            0,
            false,
            &mut global_bucket,
            now,
            now_unix(),
        );
        assert!(
            wake_full > now + Duration::from_secs(1),
            "expected idle sleep when refresh slots are full, got {:?}",
            wake_full.saturating_duration_since(now)
        );

        assert!(global_bucket.consume(now));
        let refill = now + global_bucket.time_until_token(now);
        let wake_refill = compute_next_wakeup(
            &targets,
            &[],
            &mut states,
            1,
            MAX_CONCURRENT_SCOPE_REFRESHES,
            budgets,
            0,
            true,
            &mut global_bucket,
            now,
            now_unix(),
        );
        assert_eq!(wake_refill, refill);

        let wake_free = compute_next_wakeup(
            &targets,
            &[],
            &mut states,
            1,
            MAX_CONCURRENT_SCOPE_REFRESHES - 1,
            budgets,
            0,
            true,
            &mut global_bucket,
            now,
            now_unix(),
        );
        assert!(wake_free <= now);
    }

    #[test]
    fn concurrency_limits_and_inflight_batches_do_not_cause_zero_sleep_spin() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let now = Instant::now();
        let now_u = now_unix();
        let future_refresh = now + Duration::from_secs(600);
        let scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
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
                .pop_next_probe_at(now_u, budgets.selected_concurrency)
                .expect("should pop up to selected_concurrency probes");
            popped.push(job);
        }
        let st = selected.schedule_status(now_u);
        assert_eq!(st.inflight, budgets.selected_concurrency);
        assert!(st.has_queued_probes);

        let mut states = HashMap::new();
        let mut sel_state = TargetScheduleState::new(now, true, budgets);
        sel_state.next_refresh_at = future_refresh;
        states.insert(target_key(&selected), sel_state);

        let mut global_bucket = TokenBucket::new(budgets.global_rate, GLOBAL_BUCKET_CAPACITY, now);
        let wake_per_target_full = compute_next_wakeup(
            slice::from_ref(&selected),
            slice::from_ref(&st),
            &mut states,
            1,
            0,
            budgets,
            budgets.selected_concurrency,
            false,
            &mut global_bucket,
            now,
            now_u,
        );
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
        let mut other_state = TargetScheduleState::new(now, false, budgets);
        other_state.next_refresh_at = future_refresh;
        states.insert(target_key(&other), other_state);

        let targets = vec![Arc::clone(&selected), Arc::clone(&other)];
        let wake_global_full = compute_next_wakeup(
            &targets,
            &[],
            &mut states,
            1,
            0,
            budgets,
            budgets.global_concurrency,
            true,
            &mut global_bucket,
            now,
            now_u,
        );
        assert_eq!(wake_global_full, now + MAX_IDLE_SLEEP);

        // 3. Batch open with empty queue and inflight > 0 (below per-target cap).
        //    Finish earlier probes with successful handshakes so the target does
        //    not pause and `batch.open` genuinely remains true.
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
        while let Some((_, job)) = small.pop_next_probe_at(now_u, 64) {
            batch_jobs.push(job);
        }
        assert!(batch_jobs.len() >= 2);
        for job in batch_jobs.drain(..batch_jobs.len() - 1) {
            small.finish_probe_at(
                now_u,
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
        let tail_st = small.schedule_status(now_u);
        assert!(!tail_st.has_queued_probes);
        assert_eq!(tail_st.inflight, 1);
        assert_eq!(tail_st.next_schedule_unix, None);

        let mut tail_states = HashMap::new();
        let mut tail_state = TargetScheduleState::new(now, false, budgets);
        tail_state.next_refresh_at = future_refresh;
        tail_states.insert(target_key(&small), tail_state);
        let wake_tail = compute_next_wakeup(
            slice::from_ref(&small),
            slice::from_ref(&tail_st),
            &mut tail_states,
            1,
            0,
            budgets,
            1,
            false,
            &mut global_bucket,
            now,
            now_u,
        );
        assert_eq!(wake_tail, now + MAX_IDLE_SLEEP);

        for job in popped {
            selected.finish_probe_at(now_u, &scope, job, ProbeOutcome::Failed);
        }
        for job in batch_jobs {
            small.finish_probe_at(now_u, &scope, job, ProbeOutcome::Failed);
        }
    }

    #[test]
    fn manual_retest_without_scope_waits_for_dns_refresh_without_spinning() {
        let cfg = GlobalEcmpConfig::default();
        let budgets = cfg.effective_budgets();
        let mgr = EcmpManager::new(cfg);
        let now = Instant::now();
        let now_u = now_unix();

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

        let refresh_at = now + Duration::from_secs(10);
        let mut states = HashMap::new();
        let mut st = TargetScheduleState::new(now, true, budgets);
        st.next_refresh_at = refresh_at;
        states.insert(target_key(&target), st);

        let mut global_bucket = TokenBucket::new(budgets.global_rate, GLOBAL_BUCKET_CAPACITY, now);
        let wake = compute_next_wakeup(
            slice::from_ref(&target),
            &[],
            &mut states,
            1,
            0,
            budgets,
            0,
            false,
            &mut global_bucket,
            now,
            now_u,
        );
        assert_eq!(wake, refresh_at);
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
        let mut states = HashMap::new();
        states.insert(
            key,
            TargetScheduleState::new(Instant::now(), false, budgets),
        );

        let stale_scope = PoolScope {
            dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            iface_name: None,
            so_mark: None,
        };

        apply_scope_completion(
            &mut states,
            ScopeCompletion {
                target_key: key,
                target: Arc::clone(&target),
                net_gen: 1,
                result: Some((stale_scope, None)),
            },
            2,
            Instant::now(),
        );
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
        let mut states = HashMap::new();
        for i in 0..101 {
            let target = mgr.register_target(
                format!("dns-{i}"),
                format!("host-{i}.example.test"),
                443,
                &EcmpOption { enabled: true, ..Default::default() },
            ).unwrap();
            let mut state = TargetScheduleState::new(now, false, budgets);
            if i < 100 {
                state.consecutive_errors = 10;
            } else {
                target.ensure_scope(PoolScope {
                    dst_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
                    local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    iface_name: None,
                    so_mark: None,
                });
            }
            states.insert(target_key(&target), state);
            targets.push(target);
        }

        // 100 timeouts at 4 slots x 3s take longer than the maximum retry delay.
        let mut cursors = RefreshCursors::default();
        for wave in 0..26 {
            let start = now + Duration::from_secs(wave * 3);
            for _ in 0..MAX_CONCURRENT_SCOPE_REFRESHES {
                let idx = pick_next_refresh_target(
                    &targets, &states, &mut cursors, 1, start,
                ).unwrap();
                if idx == 100 {
                    return;
                }
                apply_scope_completion(
                    &mut states,
                    ScopeCompletion {
                        target_key: target_key(&targets[idx]),
                        target: targets[idx].clone(),
                        net_gen: 1,
                        result: None,
                    },
                    1,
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
        let mut states = HashMap::new();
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
            states.insert(
                target_key(&t),
                TargetScheduleState::new(t0, selected, budgets),
            );
            targets.push(t);
        }

        // Simulate 4 concurrent DNS slots with 2.5s per lookup and 15s refresh
        // interval (the exact starvation scenario where head-first scanning
        // starves tail nodes permanently).
        let mut cursors = RefreshCursors::default();
        let mut inflight: Vec<(Instant, usize)> = Vec::new();
        let mut refresh_counts = vec![0usize; targets.len()];
        let mut now = t0;

        for _ in 0..60 {
            // Complete finished lookups at `now`.
            let mut still_inflight = Vec::new();
            for (done_at, idx) in inflight.drain(..) {
                if done_at <= now {
                    let key = target_key(&targets[idx]);
                    let st = states.get_mut(&key).unwrap();
                    st.refreshing_gen = None;
                    st.next_refresh_at = now + SCOPE_REFRESH_INTERVAL;
                    refresh_counts[idx] += 1;
                } else {
                    still_inflight.push((done_at, idx));
                }
            }
            inflight = still_inflight;

            while inflight.len() < MAX_CONCURRENT_SCOPE_REFRESHES {
                let Some(idx) = pick_next_refresh_target(
                    &targets,
                    &states,
                    &mut cursors,
                    1,
                    now,
                ) else {
                    break;
                };
                let key = target_key(&targets[idx]);
                states.get_mut(&key).unwrap().refreshing_gen = Some(1);
                inflight.push((now + Duration::from_millis(2500), idx));
            }
            now += Duration::from_millis(2500);
        }

        // All 100 targets (including tail node 99) must have initialized their
        // scopes despite head nodes repeatedly passing the 15s refresh window.
        for idx in 0..targets.len() {
            assert!(
                refresh_counts[idx] >= 1,
                "target {idx} should have completed at least one refresh"
            );
        }

        // Now all 100 targets have scopes; run another 30 waves and verify
        // steady-state periodic refreshes rotate all the way to the tail too.
        let before_steady = refresh_counts.clone();
        for _ in 0..30 {
            let mut still_inflight = Vec::new();
            for (done_at, idx) in inflight.drain(..) {
                if done_at <= now {
                    let key = target_key(&targets[idx]);
                    let st = states.get_mut(&key).unwrap();
                    st.refreshing_gen = None;
                    st.next_refresh_at = now + SCOPE_REFRESH_INTERVAL;
                    refresh_counts[idx] += 1;
                } else {
                    still_inflight.push((done_at, idx));
                }
            }
            inflight = still_inflight;

            while inflight.len() < MAX_CONCURRENT_SCOPE_REFRESHES {
                let Some(idx) = pick_next_refresh_target(
                    &targets,
                    &states,
                    &mut cursors,
                    1,
                    now,
                ) else {
                    break;
                };
                let key = target_key(&targets[idx]);
                states.get_mut(&key).unwrap().refreshing_gen = Some(1);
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
        let now_u = now_unix();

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

        let mut states = HashMap::new();
        states.insert(
            target_key(&target),
            TargetScheduleState::new(now - Duration::from_secs(5), true, budgets),
        );
        let mut cursors = RefreshCursors::default();
        assert_eq!(
            pick_next_refresh_target(
                slice::from_ref(&target),
                &states,
                &mut cursors,
                1,
                now,
            ),
            None
        );

        let mut global_bucket = TokenBucket::new(budgets.global_rate, GLOBAL_BUCKET_CAPACITY, now);
        let wake = compute_next_wakeup(
            slice::from_ref(&target),
            &[],
            &mut states,
            1,
            0,
            budgets,
            0,
            false,
            &mut global_bucket,
            now,
            now_u,
        );
        assert_eq!(wake, now + MAX_IDLE_SLEEP);
    }
}
