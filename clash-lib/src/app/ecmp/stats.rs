use std::{
    collections::VecDeque,
    sync::atomic::{AtomicU64, Ordering},
};

use serde::Serialize;

use super::quality::round_ms;

pub const SAMPLE_RTT_WINDOW: usize = 256;
// At eight samples per 15 minutes this retains up to 128 maintenance samples.
const SAMPLE_MAX_AGE_SECS: i64 = 4 * 60 * 60;
const MIN_MEAN_SAMPLES: usize = 16;
const MIN_ESTIMATE_PORTS: usize = 4;
const MIN_P95_SAMPLES: u64 = 64;
const RTT_SUM_RECOMPUTE_INTERVAL: u32 = 1024;

#[derive(Debug, Clone, Default)]
pub struct SampleBucket {
    pub attempted: u64,
    pub connected: u64,
    pub retransmit: u64,
    pub timeout: u64,
    pub bind_error: u64,
    pub failed: u64,
    rtt: VecDeque<(i64, f64)>,
    rtt_sum: f64,
    rtt_ops: u32,
}

impl SampleBucket {
    fn expire(&mut self, now: i64) {
        while self.rtt.front().is_some_and(|&(at, _)| at <= now - SAMPLE_MAX_AGE_SECS) {
            self.rtt_sum -= self.rtt.pop_front().unwrap().1;
        }
        if self.rtt.is_empty() {
            self.rtt_sum = 0.0;
        }
    }

    pub fn record_rtt(&mut self, now: i64, ms: f64) {
        if ms <= 0.0 || !ms.is_finite() {
            return;
        }
        self.expire(now);
        if self.rtt.len() >= SAMPLE_RTT_WINDOW
            && let Some((_, old)) = self.rtt.pop_front()
        {
            self.rtt_sum -= old;
        }
        self.rtt.push_back((now, ms));
        self.rtt_sum += ms;
        self.rtt_ops = self.rtt_ops.wrapping_add(1);
        if self.rtt_ops % RTT_SUM_RECOMPUTE_INTERVAL == 0 {
            self.rtt_sum = self.rtt.iter().map(|&(_, ms)| ms).sum();
        }
    }

    /// O(1) incremental mean over the sliding RTT window.
    #[inline]
    pub fn mean_ms(&self) -> Option<f64> {
        if self.rtt.len() < MIN_MEAN_SAMPLES {
            return None;
        }
        Some((self.rtt_sum / self.rtt.len() as f64).max(0.0))
    }

    pub fn report(&self, cut: f64) -> SampleReport {
        let mut v: Vec<_> = self.rtt.iter().map(|&(_, ms)| ms).collect();
        let n = v.len();
        let mut r = SampleReport {
            attempted: self.attempted,
            connected: self.connected,
            retransmit: self.retransmit,
            timeout: self.timeout,
            bind_error: self.bind_error,
            failed: self.failed,
            valid: n as u64,
            low: 0,
            mean_ms: 0.0,
            median_ms: 0.0,
            p95_ms: 0.0,
            jitter_ms: 0.0,
        };
        if n == 0 {
            return r;
        }
        v.sort_by(f64::total_cmp);
        let mut sum = 0.0;
        for &x in v.iter() {
            if cut > 0.0 && x <= cut {
                r.low += 1;
            }
            sum += x;
        }
        let mean = sum / n as f64;
        let var =
            v.iter().map(|&x| (x - mean) * (x - mean)).sum::<f64>() / n as f64;
        r.mean_ms = round_ms(mean);
        r.median_ms = round_ms((v[(n - 1) / 2] + v[n / 2]) / 2.0);
        r.p95_ms = round_ms(v[(n * 95).saturating_sub(1) / 100]);
        r.jitter_ms = round_ms(var.sqrt());
        r
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SampleReport {
    pub attempted: u64,
    pub connected: u64,
    pub retransmit: u64,
    pub timeout: u64,
    pub bind_error: u64,
    pub failed: u64,
    pub valid: u64,
    pub low: u64,
    pub mean_ms: f64,
    pub median_ms: f64,
    pub p95_ms: f64,
    pub jitter_ms: f64,
}

/// Reason a business connection fell back to an ordinary ephemeral source port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackReason {
    Inactive,
    Empty,
    BindError,
    ConnectError,
}

/// Terminal outcome of a single business connection (committed once at the
/// connector layer after Happy Eyeballs racing settles).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusinessOutcome {
    PreferredConnected,
    PreferredFailed,
    Fallback(FallbackReason),
    ObserveOrdinary,
}

/// Quality metrics isolated to the current `PoolScope` (reset on scope /
/// network change so stale RTTs from a previous network never contaminate gain
/// calculations or reports).
#[derive(Debug, Clone, Default)]
pub struct ScopeQualityStats {
    pub checked: u64,
    pub kept: u64,
    pub business: SampleBucket,
    pub ordinary: SampleBucket,
    pub last_tfo_fallback: Option<i64>,
    pub recheck: SampleBucket,
    pub explore: SampleBucket,
}

impl ScopeQualityStats {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn expire(&mut self, now: i64) {
        self.business.expire(now);
        self.explore.expire(now);
        self.ordinary.expire(now);
        if self.last_tfo_fallback.is_some_and(|at| at <= now - SAMPLE_MAX_AGE_SECS) {
            self.last_tfo_fallback = None;
        }
        self.recheck.expire(now);
    }

    /// Use the most recent RTT per eligible port, before the display list
    /// is sorted and truncated. Never count this as a business measurement.
    pub fn pool_gain_ms(&self, ports: &[EcmpPortEntrySnapshot]) -> Option<f64> {
        let baseline = self.explore.mean_ms()?;
        let mut sum = 0.0;
        let mut count = 0;
        for entry in ports {
            if matches!(entry.status, "ready" | "cooling" | "in_use") {
                sum += entry.rtt_ms;
                count += 1;
            }
        }
        (count >= MIN_ESTIMATE_PORTS).then(|| round_ms(baseline - sum / count as f64))
    }

    pub fn measured_gain_ms(&self) -> Option<f64> {
        Some(round_ms(self.explore.mean_ms()? - self.business.mean_ms()?))
    }
}

impl SampleReport {
    pub fn p95_gain(&self, business: &Self) -> Option<f64> {
        (self.valid >= MIN_P95_SAMPLES && business.valid >= MIN_P95_SAMPLES)
            .then(|| round_ms(self.p95_ms - business.p95_ms))
    }
}

/// Cumulative business connection outcome counters.
///
/// Every live business connection resolves to exactly one terminal outcome
/// committed at the connector layer after Happy Eyeballs racing completes:
/// - `issued`: preferred source port handshake succeeded.
/// - `fallback_*`: fell back to ordinary ephemeral port.
/// - `preferred_failed`: preferred source port handshake failed with no fallback.
#[derive(Debug, Default)]
pub struct BusinessCounters {
    issued: AtomicU64,
    preferred_failed: AtomicU64,
    fallback_empty: AtomicU64,
    fallback_inactive: AtomicU64,
    fallback_bind_error: AtomicU64,
    fallback_connect_error: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BusinessCountersSnapshot {
    pub issued: u64,
    pub preferred_failed: u64,
    pub fallback_empty: u64,
    pub fallback_inactive: u64,
    pub fallback_bind_error: u64,
    pub fallback_connect_error: u64,
}

impl BusinessCounters {
    #[inline]
    pub fn record(&self, outcome: BusinessOutcome) {
        let counter = match outcome {
            BusinessOutcome::PreferredConnected => &self.issued,
            BusinessOutcome::PreferredFailed => &self.preferred_failed,
            BusinessOutcome::Fallback(FallbackReason::Inactive) => {
                &self.fallback_inactive
            }
            BusinessOutcome::Fallback(FallbackReason::Empty) => {
                &self.fallback_empty
            }
            BusinessOutcome::Fallback(FallbackReason::BindError) => {
                &self.fallback_bind_error
            }
            BusinessOutcome::Fallback(FallbackReason::ConnectError) => {
                &self.fallback_connect_error
            }
            BusinessOutcome::ObserveOrdinary => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn snapshot(&self) -> BusinessCountersSnapshot {
        BusinessCountersSnapshot {
            issued: self.issued.load(Ordering::Relaxed),
            preferred_failed: self.preferred_failed.load(Ordering::Relaxed),
            fallback_empty: self.fallback_empty.load(Ordering::Relaxed),
            fallback_inactive: self.fallback_inactive.load(Ordering::Relaxed),
            fallback_bind_error: self.fallback_bind_error.load(Ordering::Relaxed),
            fallback_connect_error: self
                .fallback_connect_error
                .load(Ordering::Relaxed),
        }
    }
}

impl BusinessCountersSnapshot {
    /// Count completed dials whose terminal branch tried a preferred port.
    /// Retries within that branch and cancelled races do not add outcomes.
    pub fn preferred_attempted(&self) -> u64 {
        self.issued + self.preferred_failed + self.fallback_bind_error
            + self.fallback_connect_error
    }

    #[inline]
    pub fn total_fallback(&self) -> u64 {
        self.fallback_empty
            + self.fallback_inactive
            + self.fallback_bind_error
            + self.fallback_connect_error
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EcmpPortEntrySnapshot {
    pub port: u16,
    pub rtt_ms: f64,
    pub status: &'static str,
    pub measured_at: i64,
    pub cooldown_remaining_secs: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EcmpTargetStatsSnapshot {
    pub business: SampleReport,
    pub ordinary: SampleReport,
    pub recent_tfo_fallback: bool,
    pub recheck: SampleReport,
    pub explore: SampleReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct EcmpTargetSnapshot {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub server: String,
    pub port: u16,
    pub transport: &'static str,
    pub resolved_addr: Option<String>,
    pub local_ip: Option<String>,
    pub iface: Option<String>,
    pub mode: &'static str,
    pub strategy: &'static str,
    pub ip_version: &'static str,
    pub disable_ipv6_autoflowlabel: bool,
    pub enabled: bool,
    pub selected: bool,
    pub state: &'static str,
    pub pause_reason: Option<String>,
    pub method: &'static str,
    pub boundary_ms: f64,
    pub stock_target: usize,
    pub stock: usize,
    pub available: usize,
    pub cooling: usize,
    pub in_use: usize,
    pub candidates: usize,
    pub pending_probes: usize,
    pub batch_count: u64,
    pub preferred_attempted: u64,
    pub issued: u64,
    pub preferred_failed: u64,
    pub fallback_empty: u64,
    pub fallback_inactive: u64,
    pub fallback_bind_error: u64,
    pub fallback_connect_error: u64,
    pub checked: u64,
    pub kept: u64,
    pub gain_ms: Option<f64>,
    pub estimated_gain_ms: Option<f64>,
    pub p95_gain_ms: Option<f64>,
    pub last_measured_at: i64,
    pub next_probe_at: i64,
    pub port_range: String,
    pub stats: EcmpTargetStatsSnapshot,
    pub top_ports: Vec<EcmpPortEntrySnapshot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EcmpProxySummary {
    pub enabled: bool,
    pub mode: &'static str,
    pub state: &'static str,
    pub method: &'static str,
    pub available: usize,
    pub cooling: usize,
    pub in_use: usize,
    pub issued: u64,
    pub fallback: u64,
    pub boundary_ms: f64,
    pub gain_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EcmpSummarySnapshot {
    pub total_targets: usize,
    pub selected_targets: usize,
    pub active_targets: usize,
    pub warming_targets: usize,
    pub cooling_targets: usize,
    pub paused_targets: usize,
    pub observe_targets: usize,
    pub disabled_targets: usize,
    pub total_available: usize,
    pub total_cooling: usize,
    pub total_in_use: usize,
    pub total_issued: u64,
    pub total_fallback: u64,
    pub total_preferred_failed: u64,
    pub hit_rate: Option<f64>,
    pub avg_gain_ms: Option<f64>,
    pub avg_p95_gain_ms: Option<f64>,
    pub global_inflight: usize,
    pub global_rate_limit: usize,
    pub global_concurrency_limit: usize,
    pub selected_rate_limit: usize,
    pub selected_concurrency_limit: usize,
    pub recent_probe_rate_10s: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EcmpStatusResponse {
    pub enabled: bool,
    pub summary: EcmpSummarySnapshot,
    pub targets: Vec<EcmpTargetSnapshot>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gains_require_recent_exploration_and_business_samples() {
        let mut stats = ScopeQualityStats::default();
        for i in 0..64 {
            stats.explore.record_rtt(10, if i < 60 { 80.0 } else { 160.0 });
            stats.recheck.record_rtt(10, 10.0);
        }
        assert_eq!(stats.measured_gain_ms(), None);
        for count in 1..=64 {
            stats.business.record_rtt(20, 100.0);
            assert_eq!(stats.measured_gain_ms(), (count >= 16).then_some(-15.0));
            let exp = stats.explore.report(0.0);
            let biz = stats.business.report(0.0);
            assert_eq!(exp.p95_gain(&biz), (count >= 64).then_some(60.0));
        }
        stats.last_tfo_fallback = Some(10);
        stats.expire(10 + SAMPLE_MAX_AGE_SECS);
        assert!(stats.last_tfo_fallback.is_none());
        assert_eq!(stats.measured_gain_ms(), None);
        assert_eq!(stats.business.report(0.0).valid, 64);
        assert_eq!(stats.explore.report(0.0).valid, 0);
    }

    #[test]
    fn rolling_window_evicts_by_count_and_age() {
        let mut bucket = SampleBucket::default();
        bucket.record_rtt(1, 900.0);
        for _ in 0..SAMPLE_RTT_WINDOW {
            bucket.record_rtt(2, 20.0);
        }
        assert_eq!(bucket.mean_ms(), Some(20.0));
        bucket.expire(2 + SAMPLE_MAX_AGE_SECS);
        assert_eq!(bucket.mean_ms(), None);
    }
}
