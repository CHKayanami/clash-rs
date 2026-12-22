use std::collections::VecDeque;

use serde::Serialize;

use super::quality::round_ms;

pub const SAMPLE_RTT_WINDOW: usize = 256;
const RTT_SUM_RECOMPUTE_INTERVAL: u32 = 1024;

#[derive(Debug, Clone, Default)]
pub struct SampleBucket {
    pub attempted: u64,
    pub connected: u64,
    pub retransmit: u64,
    pub timeout: u64,
    pub bind_error: u64,
    pub failed: u64,
    pub rtt: VecDeque<f64>,
    rtt_sum: f64,
    rtt_ops: u32,
}

impl SampleBucket {
    pub fn record_rtt(&mut self, ms: f64) {
        if ms <= 0.0 || !ms.is_finite() {
            return;
        }
        if self.rtt.len() >= SAMPLE_RTT_WINDOW
            && let Some(old) = self.rtt.pop_front()
        {
            self.rtt_sum -= old;
        }
        self.rtt.push_back(ms);
        self.rtt_sum += ms;
        self.rtt_ops = self.rtt_ops.wrapping_add(1);
        if self.rtt_ops % RTT_SUM_RECOMPUTE_INTERVAL == 0 {
            self.rtt_sum = self.rtt.iter().copied().sum();
        }
    }

    /// O(1) incremental mean over the sliding RTT window.
    #[inline]
    pub fn mean_ms(&self) -> Option<f64> {
        if self.rtt.is_empty() {
            return None;
        }
        Some((self.rtt_sum / self.rtt.len() as f64).max(0.0))
    }

    pub fn report(&self, cut: f64) -> SampleReport {
        let mut v: Vec<f64> = self.rtt.iter().copied().collect();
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
        for &x in &v {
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
    pub control: SampleBucket,
    pub recheck: SampleBucket,
    pub explore: SampleBucket,
}

impl ScopeQualityStats {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Estimate RTT gain in milliseconds from two unambiguous sources:
    /// 1. Live business gain: `Control mean - Preferred Business mean`.
    /// 2. Probe-estimated gain when no business/control pair exists yet:
    ///    `Explore mean - Recheck mean`.
    pub fn estimate_gain_ms(&self) -> Option<f64> {
        if let (Some(ctrl), Some(biz)) =
            (self.control.mean_ms(), self.business.mean_ms())
        {
            return Some(round_ms(ctrl - biz));
        }
        if let (Some(exp), Some(rec)) =
            (self.explore.mean_ms(), self.recheck.mean_ms())
        {
            return Some(round_ms(exp - rec));
        }
        None
    }
}

/// Cumulative business connection outcome counters.
///
/// Every live business connection resolves to exactly one terminal outcome
/// committed at the connector layer after Happy Eyeballs racing completes:
/// - `issued`: preferred source port handshake succeeded.
/// - `fallback_*`: fell back to ordinary ephemeral port.
/// - `preferred_failed`: preferred source port handshake failed with no fallback.
#[derive(Debug, Clone, Default)]
pub struct BusinessCounters {
    pub preferred_attempted: u64,
    pub issued: u64,
    pub preferred_failed: u64,
    pub fallback_empty: u64,
    pub fallback_inactive: u64,
    pub fallback_bind_error: u64,
    pub fallback_connect_error: u64,
}

impl BusinessCounters {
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
    pub control: SampleReport,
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
    pub resolved_addr: Option<String>,
    pub local_ip: Option<String>,
    pub iface: Option<String>,
    pub mode: &'static str,
    pub strategy: &'static str,
    pub ip_version: &'static str,
    pub disable_ipv6_autoflowlabel: bool,
    pub selected: bool,
    pub state: &'static str,
    pub pause_reason: Option<String>,
    pub method: &'static str,
    pub boundary_ms: f64,
    pub stock_target: usize,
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
    pub total_available: usize,
    pub total_cooling: usize,
    pub total_in_use: usize,
    pub total_issued: u64,
    pub total_fallback: u64,
    pub total_preferred_failed: u64,
    pub hit_rate: Option<f64>,
    pub avg_gain_ms: Option<f64>,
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
