use std::collections::HashSet;

use rand::{RngExt, seq::SliceRandom};

use super::{
    config::ResolvedEcmpConfig,
    pool::{ScheduledProbe, TargetInner},
    port_guard::LocalPortGuard,
    quality::{MAINTENANCE_INTERVAL_SECS, PORT_TTL_SECS, ProbeKind},
};

pub(crate) const COLD_START_INITIAL_BATCH: usize = 48;
pub(crate) const COLD_START_MAX_INITIAL: usize = 256;
pub(crate) const EXPLORE_BATCH: usize = 32;
pub(crate) const RECHECK_BATCH: usize = 8;
pub(crate) const CONTROL_BATCH: usize = 8;

const SMALL_RANGE_SCAN_THRESHOLD: usize = 512;

/// Return the earliest unix timestamp when at least one port in
/// `waiting_retest` has finished its individual cooldown (or `now` if one is
/// already ready).
pub(crate) fn earliest_waiting_retest_ready_at(
    inner: &TargetInner,
    now: i64,
) -> Option<i64> {
    let mut earliest: Option<i64> = None;
    for &p in &inner.ports.waiting_retest {
        if inner.ports.in_use.contains(&p) || inner.ports.reserved.contains(&p) {
            continue;
        }
        let Some(&rec) = inner.ports.measured.get(&p) else {
            continue;
        };
        if rec.measured_rel == 0
            || now - rec.measured_at(inner.ports.epoch) >= PORT_TTL_SECS - 45
        {
            continue;
        }
        let ready_at = rec.hold_until(inner.ports.epoch);
        let effective = ready_at.max(now);
        earliest = Some(match earliest {
            Some(prev) => prev.min(effective),
            None => effective,
        });
        if effective == now {
            break;
        }
    }
    earliest
}

/// Unified earliest unix timestamp when a new batch is eligible to run
/// (assuming no active queue, no inflight probes, not in retry backoff, and
/// no pending manual retest).
///
/// Shared by both `next_schedule_at` and `schedule_if_needed` so wakeup
/// computation and execution eligibility can never diverge.
fn next_batch_due_at(
    inner: &TargetInner,
    cfg: &ResolvedEcmpConfig,
    now: i64,
) -> i64 {
    let base = inner.schedule.next_batch_at;
    if inner.schedule.cold {
        return base;
    }
    let free = inner.ports.free_inventory_count();
    let goal = cfg.stock;
    if free < (goal / 2).max(1) {
        return base;
    }
    let maint = inner.schedule.next_maintenance_at.max(base);
    if free < goal
        && let Some(wait_ready) = earliest_waiting_retest_ready_at(inner, now)
    {
        return wait_ready.max(base).min(maint);
    }
    maint
}

/// Return the earliest unix timestamp when this target might next need probe
/// scheduling, or `None` if it has no scope or is waiting on inflight probes.
pub(crate) fn next_schedule_at(
    inner: &TargetInner,
    cfg: &ResolvedEcmpConfig,
    now: i64,
) -> Option<i64> {
    inner.scope.as_ref()?;
    if !inner.batch.queue.is_empty() {
        return Some(now);
    }
    if inner.batch.inflight > 0 {
        return None;
    }
    if now < inner.schedule.retry_after {
        return Some(inner.schedule.retry_after);
    }
    if inner.schedule.retest_requested {
        return Some(now);
    }
    Some(next_batch_due_at(inner, cfg, now).max(now))
}

/// Fast-path probe batch planner.
///
/// Evaluates pause, manual retest, unified schedule deadline, and O(1)
/// incremental inventory before allocating or touching `LocalPortGuard`.
pub(crate) fn schedule_if_needed(
    inner: &mut TargetInner,
    cfg: &ResolvedEcmpConfig,
    guard: &LocalPortGuard,
    now: i64,
) {
    if inner.scope.is_none() || inner.batch.open || inner.batch.inflight > 0 {
        return;
    }

    if now < inner.schedule.retry_after {
        inner.schedule.pause_reason = Some("probe_failures".to_string());
        return;
    }
    if inner.schedule.pause_reason.as_deref() == Some("probe_failures") {
        inner.schedule.pause_reason = None;
    }

    if inner.schedule.retest_requested {
        apply_manual_retest(inner, now);
    }

    inner.ports.drain_expired_cooling(now);
    let free = inner.ports.free_inventory_count();
    let goal = cfg.stock;
    if inner.schedule.cold && free >= goal {
        inner.schedule.cold = false;
    }

    if now < next_batch_due_at(inner, cfg, now) {
        return;
    }

    let is_v6 = inner.scope.as_ref().is_some_and(|s| s.dst_addr.is_ipv6());
    let initial_batch = COLD_START_INITIAL_BATCH.min(cfg.usable_ports);
    let max_initial = COLD_START_MAX_INITIAL.min(cfg.usable_ports);
    let maintenance_due = !inner.schedule.cold && now >= inner.schedule.next_maintenance_at;

    // Unified batch sizing across the four core regimes:
    // 1. Cold-start initial:  48 Explore
    // 2. Cold-start followup: 32 Explore + up to 8 Recheck
    // 3. Maintenance due:     (32 Explore if free < stock) + up to 8 Recheck + 8 Control
    // 4. Stock replenishment: (32 Explore if free < stock/2) + up to 8 Recheck
    let (explore_limit, recheck_limit, control_limit) = if inner.schedule.cold {
        if inner.schedule.initial_explored < initial_batch {
            (initial_batch - inner.schedule.initial_explored, 0, 0)
        } else {
            (
                EXPLORE_BATCH
                    .min(max_initial.saturating_sub(inner.schedule.initial_explored)),
                RECHECK_BATCH,
                0,
            )
        }
    } else if maintenance_due {
        let explore = if free < goal { EXPLORE_BATCH } else { 0 };
        (explore, RECHECK_BATCH, CONTROL_BATCH)
    } else if free < (goal / 2).max(1) {
        (EXPLORE_BATCH, RECHECK_BATCH, 0)
    } else {
        (0, RECHECK_BATCH, 0)
    };

    let retests = if recheck_limit > 0 {
        collect_retests(inner, cfg, guard, is_v6, now, recheck_limit, free)
    } else {
        Vec::new()
    };

    let fresh = if explore_limit > 0 {
        sample_fresh_ports(inner, cfg, guard, is_v6, now, explore_limit, &retests)
    } else {
        Vec::new()
    };

    if fresh.is_empty() && retests.is_empty() && control_limit == 0 {
        advance_deadline_when_no_jobs(inner, cfg, now, maintenance_due);
        return;
    }

    let added = enqueue_batch(inner, cfg, guard, now, control_limit, retests, fresh);
    if added == 0 {
        advance_deadline_when_no_jobs(inner, cfg, now, maintenance_due);
    } else if maintenance_due {
        inner.schedule.next_maintenance_at = now + MAINTENANCE_INTERVAL_SECS;
    }
}

fn collect_retests(
    inner: &mut TargetInner,
    cfg: &ResolvedEcmpConfig,
    guard: &LocalPortGuard,
    is_v6: bool,
    now: i64,
    limit: usize,
    free: usize,
) -> Vec<u16> {
    let mut retests = Vec::with_capacity(limit);
    // Refresh the oldest qualified ports first. When stock is low, keep
    // the remaining ready ports available for business connections.
    if free >= (cfg.stock / 2).max(1) {
        let mut due: Vec<_> = inner.ports.ready_ports.iter().filter_map(|e| {
            let rec = inner.ports.measured.get(&e.port)?;
            (rec.needs_refresh(inner.ports.epoch, now)
                && !guard.is_busy(is_v6, e.port))
                .then_some((rec.measured_rel, e.port))
        }).collect();
        due.sort_unstable();
        retests.extend(due.into_iter().take(limit).map(|(_, port)| port));
    }

    // Refreshes replace existing stock. Only admit candidates for the
    // pre-batch shortfall, counting qualified cooling ports as inventory.
    let vacancies = cfg.stock.saturating_sub(free).min(limit - retests.len());
    if vacancies == 0 {
        return retests;
    }
    let max_retests = retests.len() + vacancies;
    let mut waiting = std::mem::take(&mut inner.ports.waiting_retest);
    waiting.retain(|&p| {
        let Some(rec) = inner.ports.measured.get(&p) else {
            return false;
        };
        if rec.measured_rel == 0
            || now - rec.measured_at(inner.ports.epoch) >= PORT_TTL_SECS - 45
            || rec.is_good(inner.ports.epoch, now)
            || cfg.exclusions.is_excluded(p)
        {
            return false;
        }
        if retests.len() < max_retests
            && inner.ports.is_port_ready_local(cfg, now, p)
            && !guard.is_busy(is_v6, p)
        {
            retests.push(p);
            return false;
        }
        true
    });
    inner.ports.waiting_retest = waiting;
    retests
}

/// Ensure every no-op scheduling branch advances the next deadline so the
/// scheduler never spins repeatedly on an idle or saturated target.
fn advance_deadline_when_no_jobs(
    inner: &mut TargetInner,
    cfg: &ResolvedEcmpConfig,
    now: i64,
    maintenance_due: bool,
) {
    if inner.schedule.cold {
        handle_exhausted_fresh(inner, cfg, now);
        return;
    }
    if let Some(wait_ready) = earliest_waiting_retest_ready_at(inner, now)
        && wait_ready > now
    {
        inner.schedule.next_batch_at = inner.schedule.next_batch_at.max(wait_ready);
        return;
    }
    if maintenance_due {
        inner.schedule.next_maintenance_at = now + MAINTENANCE_INTERVAL_SECS;
    }
    inner.schedule.next_batch_at = inner.schedule.next_batch_at.max(now + 30);
}

/// Reset port quality & measurement timestamps for a manual retest while
/// keeping active `hold_until` cooldowns intact to avoid TCP TIME_WAIT bind
/// collisions.
fn apply_manual_retest(inner: &mut TargetInner, now: i64) {
    inner.schedule.retest_requested = false;
    inner.reset_quality_for_reprobe(now);
}

/// Distinguish "all usable ports are temporarily cooling" vs "all usable ports
/// have already been measured within TTL" so small port ranges converge cleanly.
fn handle_exhausted_fresh(
    inner: &mut TargetInner,
    cfg: &ResolvedEcmpConfig,
    now: i64,
) {
    let mut earliest_cooling: Option<i64> = None;
    let mut measured_within_ttl = 0usize;
    for (&port, &rec) in &inner.ports.measured {
        if !cfg.port_range.contains(port) || cfg.exclusions.is_excluded(port) {
            continue;
        }
        let hold = rec.hold_until(inner.ports.epoch);
        if hold > now {
            earliest_cooling = Some(match earliest_cooling {
                Some(prev) => prev.min(hold),
                None => hold,
            });
        }
        if rec.measured_rel > 0
            && now - rec.measured_at(inner.ports.epoch) < PORT_TTL_SECS
        {
            measured_within_ttl += 1;
        }
    }

    if measured_within_ttl >= cfg.usable_ports {
        inner.schedule.cold = false;
        inner.schedule.next_batch_at = now + (cfg.cooldown_secs as i64).max(1);
    } else if let Some(wake) = earliest_cooling {
        inner.schedule.next_batch_at = wake + 1;
    } else {
        inner.schedule.cold = false;
        inner.schedule.next_batch_at = now + 5;
    }
}

fn is_fresh_candidate(
    inner: &TargetInner,
    cfg: &ResolvedEcmpConfig,
    guard: &LocalPortGuard,
    is_v6: bool,
    now: i64,
    port: u16,
) -> bool {
    if !inner.ports.is_port_ready_local(cfg, now, port) {
        return false;
    }
    if let Some(rec) = inner.ports.measured.get(&port)
        && rec.measured_rel > 0
        && now - rec.measured_at(inner.ports.epoch) < PORT_TTL_SECS
    {
        return false;
    }
    !guard.is_busy(is_v6, port)
}

/// Select up to `limit` fresh ports without allocating or scanning the entire
/// port range on large ranges, skipping any ports already selected for
/// Recheck in the same batch.
fn sample_fresh_ports(
    inner: &mut TargetInner,
    cfg: &ResolvedEcmpConfig,
    guard: &LocalPortGuard,
    is_v6: bool,
    now: i64,
    limit: usize,
    exclude_batch: &[u16],
) -> Vec<u16> {
    if limit == 0 {
        return Vec::new();
    }

    let mut rng = rand::rng();
    let range_len = cfg.port_range.len();

    if range_len <= SMALL_RANGE_SCAN_THRESHOLD {
        let mut all = Vec::with_capacity(range_len.min(limit * 4));
        for port in cfg.port_range.start..=cfg.port_range.end {
            if !exclude_batch.contains(&port)
                && is_fresh_candidate(inner, cfg, guard, is_v6, now, port)
            {
                all.push(port);
            }
        }
        all.shuffle(&mut rng);
        all.truncate(limit);
        return all;
    }

    let mut picked = Vec::with_capacity(limit);
    let mut seen = HashSet::with_capacity(limit * 2);
    let max_draws = (limit * 8).clamp(64, 512);
    for _ in 0..max_draws {
        if picked.len() >= limit {
            break;
        }
        let port = rng.random_range(cfg.port_range.start..=cfg.port_range.end);
        if seen.contains(&port) || exclude_batch.contains(&port) {
            continue;
        }
        if is_fresh_candidate(inner, cfg, guard, is_v6, now, port) {
            seen.insert(port);
            picked.push(port);
        }
    }

    if picked.len() < limit {
        let sweep_steps = range_len.min(1024);
        let start_offset = inner.ports.scan_cursor % range_len;
        for step in 0..sweep_steps {
            if picked.len() >= limit {
                break;
            }
            let offset = (start_offset + step) % range_len;
            let port = cfg.port_range.start + offset as u16;
            if seen.contains(&port) || exclude_batch.contains(&port) {
                continue;
            }
            if is_fresh_candidate(inner, cfg, guard, is_v6, now, port) {
                seen.insert(port);
                picked.push(port);
            }
        }
        inner.ports.scan_cursor = (start_offset + sweep_steps) % range_len;
    }

    picked
}

fn pick_control_port(
    inner: &TargetInner,
    cfg: &ResolvedEcmpConfig,
    guard: &LocalPortGuard,
    is_v6: bool,
    now: i64,
    excluded_batch: &HashSet<u16>,
    rng: &mut impl rand::Rng,
) -> Option<u16> {
    // Try up to three candidate ranges in priority order:
    // 1. Out-of-range below `port_range.start`
    // 2. Out-of-range above `port_range.end`
    // 3. Inside `port_range` (skipping already-qualified preferred ports)
    let low_lo = 10000u16;
    let low_hi = cfg.port_range.start.saturating_sub(1);
    let high_lo = cfg.port_range.end.saturating_add(1).max(10000);
    let high_hi = 60999u16;

    let mut ranges = [(0u16, 0u16); 3];
    let mut range_count = 0usize;
    if low_hi > low_lo + 128 {
        ranges[range_count] = (low_lo, low_hi);
        range_count += 1;
    }
    if cfg.port_range.end < high_hi && high_hi > high_lo + 128 {
        ranges[range_count] = (high_lo, high_hi);
        range_count += 1;
    }
    ranges[range_count] = (cfg.port_range.start, cfg.port_range.end);
    range_count += 1;

    for &(lo, hi) in &ranges[..range_count] {
        for _ in 0..64 {
            let port = rng.random_range(lo..=hi);
            if cfg.exclusions.is_excluded(port)
                || excluded_batch.contains(&port)
                || inner.ports.reserved.contains(&port)
                || inner.ports.in_use.contains(&port)
                || guard.is_busy(is_v6, port)
            {
                continue;
            }
            if let Some(rec) = inner.ports.measured.get(&port)
                && (rec.hold_until(inner.ports.epoch) > now
                    || (cfg.port_range.contains(port)
                        && rec.is_good(inner.ports.epoch, now)))
            {
                continue;
            }
            return Some(port);
        }
    }
    None
}

fn enqueue_batch(
    inner: &mut TargetInner,
    cfg: &ResolvedEcmpConfig,
    guard: &LocalPortGuard,
    now: i64,
    control_limit: usize,
    retests: Vec<u16>,
    fresh: Vec<u16>,
) -> usize {
    let Some(scope) = inner.scope.as_ref() else {
        return 0;
    };
    let is_v6 = scope.dst_addr.is_ipv6();
    let scope_gen = inner.scope_gen;
    let mut rng = rand::rng();

    let mut batch_ports: HashSet<u16> =
        HashSet::with_capacity(retests.len() + fresh.len() + control_limit);
    batch_ports.extend(retests.iter().copied());
    batch_ports.extend(fresh.iter().copied());
    let mut retests = retests.into_iter();

    let mut added = 0usize;
    for _ in 0..control_limit {
        let start = inner.batch.queue.len();
        if let Some(ctrl_port) =
            pick_control_port(inner, cfg, guard, is_v6, now, &batch_ports, &mut rng)
        {
            batch_ports.insert(ctrl_port);
            inner.batch.queue.push_back(ScheduledProbe {
                port: ctrl_port,
                kind: ProbeKind::Control,
                scope_gen,
            });
            inner.ports.reserved.insert(ctrl_port);
            added += 1;
        }
        if let Some(rp) = retests.next() {
            inner.ports.remove_ready(rp);
            inner.batch.queue.push_back(ScheduledProbe {
                port: rp,
                kind: ProbeKind::Recheck,
                scope_gen,
            });
            inner.ports.reserved.insert(rp);
            added += 1;
        }
        if inner.batch.queue.len() - start == 2 && rng.random_bool(0.5) {
            let last = inner.batch.queue.len() - 1;
            inner.batch.queue.swap(start, last);
        }
    }

    for rp in retests {
        inner.ports.remove_ready(rp);
        inner.batch.queue.push_back(ScheduledProbe {
            port: rp,
            kind: ProbeKind::Recheck,
            scope_gen,
        });
        inner.ports.reserved.insert(rp);
        added += 1;
    }

    for port in fresh {
        if inner.ports.reserved.contains(&port) {
            continue;
        }
        inner.batch.queue.push_back(ScheduledProbe {
            port,
            kind: ProbeKind::Explore,
            scope_gen,
        });
        inner.ports.reserved.insert(port);
        added += 1;
    }

    if added > 0 {
        inner.batch.control_round.clear();
        inner.batch.seed_round.clear();
        inner.batch.retest_round.clear();
        inner.batch.open = true;
        inner.batch.count += 1;
    }
    added
}
