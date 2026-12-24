use std::{
    cmp::{Ordering, Reverse},
    collections::{BinaryHeap, HashMap, HashSet},
};

use super::super::{
    clock::now_mono,
    config::ResolvedEcmpConfig,
    planner,
    port_guard::LocalPortGuard,
    quality::{Observation, PORT_REFRESH_SECS, PORT_TTL_SECS},
};

const EPOCH_HEADROOM_SECS: i64 = 7200;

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
    pub(crate) over_limit: bool,
}

impl CompactPortRecord {
    // Business handshakes and refresh probes share one consecutive RTT streak.
    pub(crate) fn renew(&mut self, rtt_ms: f64, limit: f64, measured_rel: u32) -> bool {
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
        self.measured_rel != 0
            && self.rtt_us == 0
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
    pub(crate) fn new() -> Self {
        Self {
            epoch: now_mono().saturating_sub(EPOCH_HEADROOM_SECS),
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

    pub(crate) fn reset(&mut self) {
        self.epoch = now_mono().saturating_sub(EPOCH_HEADROOM_SECS);
        self.measured.clear();
        self.ready_ports.clear();
        self.cooling_heap.clear();
        self.cooling_good.clear();
        self.in_use.clear();
        self.reserved.clear();
        self.waiting_retest.clear();
        self.scan_cursor = 0;
    }

    pub(crate) fn reset_quality_preserving_cooldowns(&mut self, now: i64) {
        self.ready_ports.clear();
        self.cooling_good.clear();
        self.cooling_heap.clear();
        self.waiting_retest.clear();
        for rec in self.measured.values_mut() {
            rec.measured_rel = 0;
            rec.rtt_us = 0;
            rec.over_limit = false;
        }
        self.gc_stale_records(now);
    }

    #[inline]
    pub fn to_rel(&self, mono_ts: i64) -> u32 {
        if mono_ts <= self.epoch {
            1
        } else {
            (mono_ts - self.epoch).min(i64::from(u32::MAX)) as u32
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

    /// Reserve a port for a queued probe. Returns `false` if already reserved.
    #[inline]
    pub(crate) fn reserve_probe(&mut self, port: u16, remove_from_ready: bool) -> bool {
        if remove_from_ready {
            self.remove_ready(port);
        }
        self.reserved.insert(port)
    }

    /// Release a probe reservation without changing cooldown or measurement data.
    #[inline]
    pub(crate) fn release_reservation(&mut self, port: u16) {
        self.reserved.remove(&port);
    }

    /// Record that a port has been leased to a live business connection.
    #[inline]
    pub(crate) fn mark_in_use(&mut self, port: u16) {
        self.in_use.insert(port);
    }

    /// Release a business lease and restore port eligibility if still qualified.
    pub(crate) fn release_lease(&mut self, port: u16, now: i64) {
        self.in_use.remove(&port);
        self.restore_ready_if_qualified(port, now);
    }

    /// Record a freshly completed probe measurement before batch classification,
    /// returning the prior qualified record if the port was already good.
    pub(crate) fn record_probe_measurement(
        &mut self,
        port: u16,
        now: i64,
    ) -> Option<CompactPortRecord> {
        let epoch = self.epoch;
        let measured_rel = self.to_rel(now);
        let rec = self.measured.entry(port).or_default();
        let previous = rec.is_good(epoch, now).then_some(*rec);
        rec.over_limit = false;
        rec.measured_rel = measured_rel;
        rec.rtt_us = 0;
        self.remove_ready(port);
        self.cooling_good.remove(&port);
        previous
    }

    /// Clear measurement timestamp/RTT for an aborted exploration probe while
    /// preserving any active cooldown.
    pub(crate) fn clear_aborted_measurement(&mut self, port: u16) {
        if let Some(rec) = self.measured.get_mut(&port) {
            rec.measured_rel = 0;
            rec.rtt_us = 0;
        }
    }

    pub(crate) fn enqueue_waiting_retest(&mut self, port: u16) {
        if !self.waiting_retest.contains(&port) {
            self.waiting_retest.push(port);
        }
    }

    /// Drop waiting-retest candidates that are expired or currently busy on
    /// another target at `now`, returning whether any candidate was removed.
    pub(crate) fn prune_busy_waiting_retests(
        &mut self,
        guard: &LocalPortGuard,
        is_v6: bool,
        now: i64,
    ) -> bool {
        let before = self.waiting_retest.len();
        if before == 0 {
            return false;
        }
        let busy = guard.occupancy(is_v6);
        let epoch = self.epoch;
        let measured = &self.measured;
        self.waiting_retest.retain(|p| {
            measured.get(p).is_some_and(|rec| {
                rec.is_retest_candidate(epoch, now)
                    && (rec.hold_until(epoch) > now || !busy(*p))
            })
        });
        self.waiting_retest.len() != before
    }

    /// Move up to `max_take` locally ready waiting-retest candidates into `out`.
    pub(crate) fn drain_ready_waiting_retests(
        &mut self,
        cfg: &ResolvedEcmpConfig,
        now: i64,
        max_take: usize,
        out: &mut Vec<u16>,
    ) {
        let target_len = out.len() + max_take;
        let mut waiting = std::mem::take(&mut self.waiting_retest);
        waiting.retain(|&p| {
            if out.len() < target_len && self.is_port_ready_local(cfg, now, p) {
                out.push(p);
                return false;
            }
            true
        });
        self.waiting_retest = waiting;
    }

    pub fn mark_cooldown(&mut self, port: u16, until: i64, now: i64) {
        let rel = self.to_rel(until);
        let rec = self.measured.entry(port).or_default();
        let extended = rel > rec.hold_rel;
        if extended {
            rec.hold_rel = rel;
        }
        let is_good = rec.is_good(self.epoch, now);
        let effective_until = rec.hold_until(self.epoch);
        if effective_until > now {
            self.remove_ready(port);
            if is_good
                && !self.in_use.contains(&port)
                && !self.reserved.contains(&port)
            {
                let inserted = self.cooling_good.insert(port);
                if inserted || extended {
                    self.cooling_heap.push(Reverse((effective_until, port)));
                }
            }
        }
    }

    pub(crate) fn renew_port(
        &mut self,
        cfg: &ResolvedEcmpConfig,
        obs: Observation,
        mut previous: CompactPortRecord,
        limit: f64,
        now: i64,
    ) -> bool {
        if !cfg.port_range.contains(obs.port)
            || cfg.exclusions.is_excluded(obs.port)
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
        } else if rec.is_retest_candidate(self.epoch, now) {
            self.enqueue_waiting_retest(port);
        }
    }

    pub(crate) fn promote_cooled(&mut self, now: i64) {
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
                // Stale heap entry from an earlier shorter cooldown; leave
                // `cooling_good` intact for the newer heap entry to promote.
                continue;
            }
            if !self.cooling_good.remove(&port) {
                continue;
            }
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
            measured
                .get(port)
                .is_some_and(|rec| rec.is_retest_candidate(epoch, now))
        });
    }

    #[inline]
    pub fn is_port_ready_local(
        &self,
        cfg: &ResolvedEcmpConfig,
        now: i64,
        port: u16,
    ) -> bool {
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
    pub(crate) fn is_cooling(&self, port: u16, now: i64) -> bool {
        self.measured
            .get(&port)
            .is_some_and(|rec| rec.hold_until(self.epoch) > now)
    }

    pub(crate) fn needs_refill_wake(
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
            self.ready_ports[..remaining]
                .iter()
                .rev()
                .filter(|e| {
                    self.epoch + i64::from(e.measured_rel) > cutoff && !busy(e.port)
                })
                .take(low)
                .count()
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
        let leased = self
            .in_use
            .iter()
            .filter(|port| {
                self.measured
                    .get(*port)
                    .is_some_and(|rec| rec.is_good(self.epoch, now))
            })
            .count();
        self.ready_ports.len() + self.cooling_good.len() + leased
    }
}
