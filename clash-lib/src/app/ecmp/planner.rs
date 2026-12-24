use std::collections::HashSet;

use rand::{RngExt, rng, seq::{IteratorRandom, SliceRandom}};

use super::{
    config::{EcmpTransport, ResolvedEcmpConfig},
    pool::{ScheduledProbe, TargetInner},
    port_guard::LocalPortGuard,
    quality::{MAINTENANCE_INTERVAL_SECS, PORT_TTL_SECS, ProbeKind},
};

pub(crate) const MAINTENANCE_EXPLORE: usize = 8;

const SMALL_RANGE_SCAN_THRESHOLD: usize = 512;

fn waiting_retest_ready_at(
    inner: &TargetInner,
    cfg: &ResolvedEcmpConfig,
    now: i64,
    port: u16,
) -> Option<i64> {
    if inner.ports.in_use.contains(&port)
        || inner.ports.reserved.contains(&port)
        || !cfg.port_range.contains(port)
        || cfg.exclusions.is_excluded(port)
    {
        return None;
    }
    let rec = inner.ports.measured.get(&port)?;
    if !rec.is_retest_candidate(inner.ports.epoch, now) {
        return None;
    }
    Some(rec.hold_until(inner.ports.epoch).max(now))
}

// Stop once we can cover the shortfall and have an immediately usable
// candidate. A zero shortfall requests just the earliest deadline.
fn waiting_retests(
    inner: &TargetInner,
    cfg: &ResolvedEcmpConfig,
    now: i64,
    shortfall: usize,
) -> (usize, Option<i64>) {
    let mut count = 0;
    let mut earliest = None;
    for &port in &inner.ports.waiting_retest {
        let Some(at) = waiting_retest_ready_at(inner, cfg, now, port) else {
            continue;
        };
        count += 1;
        earliest = Some(at.min(earliest.unwrap_or(at)));
        if at == now && count >= shortfall {
            break;
        }
    }
    (count, earliest)
}

pub(super) fn earliest_waiting_retest_ready_at(
    inner: &TargetInner,
    cfg: &ResolvedEcmpConfig,
    now: i64,
) -> Option<i64> {
    waiting_retests(inner, cfg, now, 0).1
}

// Start replenishing below 25% ready and stop at 50%. Leases, cooldowns
// and cross-target reservations still count towards the hard inventory cap.
fn inventory_goal(
    inner: &TargetInner,
    cfg: &ResolvedEcmpConfig,
    guard: &LocalPortGuard,
    stock: usize,
) -> (usize, bool) {
    if inner.schedule.cold || cfg.plan.transport != EcmpTransport::Tcp {
        return (cfg.stock, false);
    }
    let ready = inner.available_ports(guard, |_, _| {});
    let reserve = cfg.stock.div_ceil(2);
    let refill = ready < cfg.stock.div_ceil(4)
        || (inner.schedule.refilling && ready < reserve);
    let goal = if refill {
        reserve_goal(cfg, stock, ready, inner.ports.cooling_good.len()).max(cfg.stock)
    } else {
        cfg.stock
    };
    (goal, refill)
}

// Cooling ports are already in stock and will replenish the ready reserve.
pub(super) fn reserve_goal(
    cfg: &ResolvedEcmpConfig,
    stock: usize,
    ready: usize,
    cooling: usize,
) -> usize {
    let deficit = cfg.stock.div_ceil(2).saturating_sub(ready + cooling);
    (stock + deficit).min(cfg.stock * 2).min(cfg.usable_ports)
}

// Compute the deadline and whether fresh exploration is needed together.
fn next_batch(
    inner: &TargetInner,
    cfg: &ResolvedEcmpConfig,
    now: i64,
    stock: usize,
    goal: usize,
    refill: bool,
) -> (i64, bool) {
    let base = inner.schedule.next_batch_at;
    let cold = inner.schedule.cold;
    if cold && cfg.plan.transport == EcmpTransport::Tcp {
        return (base, true);
    }
    let maint = inner.schedule.next_maintenance_at.max(base);
    if stock >= goal {
        return (maint, false);
    }
    let gap = goal - stock;
    let (count, ready) = waiting_retests(inner, cfg, now, gap);
    let explore = count < gap;
    // QUIC can pause cold exploration once it has enough candidates.
    if cold {
        return (if explore { base } else { ready.unwrap_or(base).max(base) }, explore);
    }
    if (refill || stock < cfg.stock / 2) && explore {
        return (base, true);
    }
    (ready.unwrap_or(maint).max(base).min(maint), explore)
}

/// Return the earliest unix timestamp when this target might next need probe
/// scheduling, or `None` if it has no scope or is waiting on inflight probes.
pub(crate) fn next_schedule_at(
    inner: &TargetInner,
    guard: &LocalPortGuard,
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
    let stock = inner.ports.qualified_count(now);
    let (goal, refill) = inventory_goal(inner, cfg, guard, stock);
    Some(next_batch(inner, cfg, now, stock, goal, refill).0.max(now))
}

/// Fast-path probe batch planner.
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

    inner.schedule.refill_wake_pending = false;
    inner.ports.drain_expired_cooling(now);
    let stock = inner.ports.qualified_count(now);
    if inner.schedule.cold && stock >= cfg.stock {
        inner.schedule.cold = false;
    }

    let (goal, refill) = inventory_goal(inner, cfg, guard, stock);
    inner.schedule.refilling = refill;
    let (due, mut needs_explore) = next_batch(inner, cfg, now, stock, goal, refill);
    if now < due {
        return;
    }

    let is_v6 = inner.scope.as_ref().is_some_and(|s| s.dst_addr.is_ipv6());
    // A busy, due candidate must not keep the next deadline at "now".
    // Forget only its candidacy, preserving measurement and cooldown history.
    let ports = &mut inner.ports;
    let before = ports.waiting_retest.len();
    if before > 0 && stock < goal {
        {
            let busy = guard.occupancy(is_v6);
            ports.waiting_retest.retain(|p| {
                ports.measured.get(p).is_some_and(|rec| {
                    rec.is_retest_candidate(ports.epoch, now)
                        && (rec.hold_until(ports.epoch) > now || !busy(*p))
                })
            });
        }
        if ports.waiting_retest.len() != before {
            let (due, explore) = next_batch(inner, cfg, now, stock, goal, refill);
            if now < due {
                return;
            }
            needs_explore = explore;
        }
    }
    let cold = inner.schedule.cold;
    let maintenance_due = !cold && now >= inner.schedule.next_maintenance_at;
    let explored = inner.schedule.initial_explored;
    let initial = cfg.plan.initial.min(cfg.usable_ports);
    let first = cold && explored < initial && needs_explore;
    let retests = if first {
        Vec::new()
    } else {
        collect_retests(inner, cfg, guard, is_v6, now, stock, goal)
    };

    let explore_limit = if first {
        initial - explored
    } else if needs_explore && (cold || maintenance_due || refill || stock < cfg.stock / 2) {
        if cold {
            let cap = cfg.plan.cold_limit.min(cfg.usable_ports);
            cfg.plan.explore.min(cap.saturating_sub(explored))
        } else {
            cfg.plan.explore
        }
    } else if maintenance_due {
        MAINTENANCE_EXPLORE
    } else {
        0
    };
    let fresh = sample_fresh_ports(inner, cfg, guard, is_v6, now, explore_limit, &retests);

    // Tiny ranges can run out of unseen ports. Revisit only ordinary,
    // cooled measurements during maintenance, never qualified ports.
    let revisits = if maintenance_due && fresh.len() < MAINTENANCE_EXPLORE {
        // Only lock the shared guard for the final occupancy check. Fresh
        // ports cannot be retest candidates within the same TTL window.
        let ports = &inner.ports;
        ports.measured.iter()
            .filter_map(|(&p, rec)| {
                (rec.is_retest_candidate(ports.epoch, now)
                    && !retests.contains(&p)
                    && !ports.waiting_retest.contains(&p)
                    && ports.is_port_ready_local(cfg, now, p)
                    && !guard.is_busy(is_v6, p)).then_some(p)
            })
            .sample(&mut rng(), MAINTENANCE_EXPLORE - fresh.len())
    } else {
        Vec::new()
    };

    let added = enqueue_batch(inner, retests, fresh, revisits);
    if added == 0 {
        advance_deadline_when_no_jobs(inner, cfg, now, maintenance_due);
        return;
    }
    inner.batch.goal = goal;
    inner.batch.maintenance = maintenance_due;
    if maintenance_due {
        inner.schedule.next_maintenance_at = now + MAINTENANCE_INTERVAL_SECS;
    }
}

fn collect_retests(
    inner: &mut TargetInner,
    cfg: &ResolvedEcmpConfig,
    guard: &LocalPortGuard,
    is_v6: bool,
    now: i64,
    stock: usize,
    goal: usize,
) -> Vec<u16> {
    let limit = cfg.plan.recheck;
    let mut retests = Vec::with_capacity(limit);
    // The inventory cap or pending cooldowns can leave no vacancies even
    // while refilling. Keep refreshing ready ports in that case.
    let refresh = if inner.schedule.refilling && stock < goal {
        0
    } else {
        (inner.available_ports(guard, |_, _| {}) / 2).min(limit)
    };
    if refresh > 0 {
        // Confirm first strikes even outside the normal refresh suffix.
        let ready = &inner.ports.ready_ports;
        let mut due: Vec<_> = ready.iter().rev().enumerate().filter_map(|(i, e)| {
            let rec = inner.ports.measured.get(&e.port)?;
            ((i < goal || rec.over_limit)
                && rec.needs_refresh(inner.ports.epoch, now)
                && !guard.is_busy(is_v6, e.port))
                .then_some((!rec.over_limit, rec.measured_rel, e.port))
        }).collect();
        due.sort_unstable();
        retests.extend(due.into_iter().take(refresh).map(|(_, _, port)| port));
    }

    // Refreshes replace existing stock. Only admit candidates for the
    // pre-batch shortfall, counting qualified cooling ports as inventory.
    let vacancies = goal.saturating_sub(stock).min(limit - retests.len());
    if vacancies == 0 {
        return retests;
    }
    let max_retests = retests.len() + vacancies;
    let mut waiting = std::mem::take(&mut inner.ports.waiting_retest);
    waiting.retain(|&p| {
        if retests.len() < max_retests
            && inner.ports.is_port_ready_local(cfg, now, p)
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
    if let Some(wait_ready) = earliest_waiting_retest_ready_at(inner, cfg, now)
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

    let mut rng = rng();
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

fn enqueue_batch(
    inner: &mut TargetInner,
    retests: Vec<u16>,
    fresh: Vec<u16>,
    revisits: Vec<u16>,
) -> usize {
    let scope_gen = inner.scope_gen;
    let mut added = 0usize;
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

    let candidates = fresh.into_iter().map(|p| (p, ProbeKind::Explore))
        .chain(revisits.into_iter().map(|p| (p, ProbeKind::Revisit)));
    for (port, kind) in candidates {
        if inner.ports.reserved.contains(&port) {
            continue;
        }
        inner.batch.queue.push_back(ScheduledProbe {
            port,
            kind,
            scope_gen,
        });
        inner.ports.reserved.insert(port);
        added += 1;
    }

    if added > 0 {
        inner.batch.seed_round.clear();
        inner.batch.retest_round.clear();
        inner.batch.open = true;
        inner.batch.count += 1;
    }
    added
}
