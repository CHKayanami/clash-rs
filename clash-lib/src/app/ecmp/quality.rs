use super::config::EcmpStrategy;

pub const PORT_TTL_SECS: i64 = 60 * 60;
/// Deterministic 30m refresh threshold so a default 16-port pool gets two full
/// 15m maintenance cycles (at 30m and 45m, 8 rechecks each) before 60m TTL.
pub const PORT_REFRESH_SECS: i64 = 30 * 60;
pub const MAINTENANCE_INTERVAL_SECS: i64 = 15 * 60;
pub const MIN_BAND_SAMPLES: usize = 16;
pub const SEEN_WINDOW_SIZE: usize = 96;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKind {
    Explore,
    // Previously measured, non-qualified port. Eligible for selection but
    // excluded from the fresh baseline because qualified ports were filtered.
    Revisit,
    Recheck,
}

#[derive(Debug, Clone, Copy)]
pub struct Observation {
    pub port: u16,
    pub ms: f64,
    pub measured_at: i64,
    pub kind: ProbeKind,
}

#[inline]
pub fn round_ms(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[inline]
fn median_of_sorted(sorted: &[f64]) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let n = sorted.len();
    (sorted[(n - 1) / 2] + sorted[n / 2]) / 2.0
}

pub fn median_of(data: &[f64]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut v = data.to_vec();
    v.sort_by(f64::total_cmp);
    median_of_sorted(&v)
}

/// Detect a bimodal RTT split among pre-sorted exploration samples.
fn detect_boundary_sorted(v: &[f64]) -> Option<f64> {
    let n = v.len();
    if n < MIN_BAND_SAMPLES {
        return None;
    }

    let margin = (n / 6).max(4);
    if margin >= n || n - margin < margin {
        return None;
    }

    let mut gap = 0.0;
    let mut cut = 0.0;
    for i in margin..=(n - margin) {
        let d = v[i] - v[i - 1];
        if d > gap {
            gap = d;
            cut = (v[i] + v[i - 1]) / 2.0;
        }
    }

    let iqr = v[n * 3 / 4] - v[n / 4];
    if gap < (0.30 * iqr).max(1.0) {
        return None;
    }

    let first = v.partition_point(|&x| x <= cut);
    if first == 0 || first >= n {
        return None;
    }
    let lo_center = v[first / 2];
    let hi_center = v[(first + n) / 2];
    let diff = hi_center - lo_center;
    if diff < 1.0 || gap < diff * 0.28 {
        return None;
    }

    Some(cut)
}

/// Detect a bimodal RTT split among exploration samples.
#[cfg(test)]
pub fn detect_boundary(data: &[f64]) -> Option<f64> {
    if data.len() < MIN_BAND_SAMPLES {
        return None;
    }
    let mut v = data.to_vec();
    v.sort_by(f64::total_cmp);
    detect_boundary_sorted(&v)
}

/// Rolling baseline of fresh exploration RTTs, reset on scope changes.
#[derive(Debug, Clone, Default)]
pub struct BaselineLearner {
    pub seen: Vec<f64>,
    pub cut: f64,
    pub split: bool,
}

impl BaselineLearner {
    // In split mode even a small margin can include the entire slow band.
    pub fn retention_limit(&self, cut: f64) -> f64 {
        if self.split || cut <= 0.0 {
            cut
        } else {
            cut + (cut * 0.10).max(2.0)
        }
    }

    pub fn reset(&mut self) {
        self.seen.clear();
        self.cut = 0.0;
        self.split = false;
    }

    pub fn learn(&mut self, samples: &[f64], strategy: EcmpStrategy) {
        if samples.is_empty() {
            return;
        }

        self.seen.extend_from_slice(samples);
        if self.seen.len() > SEEN_WINDOW_SIZE {
            let drain = self.seen.len() - SEEN_WINDOW_SIZE;
            self.seen.drain(0..drain);
        }

        let mut sorted = self.seen.clone();
        sorted.sort_by(f64::total_cmp);

        let detected = match strategy {
            EcmpStrategy::Auto => detect_boundary_sorted(&sorted),
            EcmpStrategy::Percentile => None,
        };
        if let Some(cut) = detected {
            self.split = true;
            self.cut = cut;
        } else {
            self.split = false;
            self.cut = median_of_sorted(&sorted);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_boundary_identifies_clear_bimodal_bands() {
        let mut samples = Vec::new();
        for i in 0..16 {
            samples.push(128.5 + (i % 4) as f64 * 0.3);
        }
        for i in 0..16 {
            samples.push(140.0 + (i % 4) as f64 * 0.4);
        }
        let cut = detect_boundary(&samples).expect("should detect bimodal split");
        assert!(cut > 130.0 && cut < 139.0, "unexpected cut: {cut}");
    }

    #[test]
    fn detect_boundary_returns_none_for_continuous_distribution() {
        let samples: Vec<f64> = (0..32).map(|i| 50.0 + i as f64 * 0.4).collect();
        assert!(detect_boundary(&samples).is_none());
    }

    #[test]
    fn baseline_learner_adapts_via_sliding_window() {
        let mut learner = BaselineLearner::default();
        let initial: Vec<f64> = (0..48)
            .map(|i| if i % 2 == 0 { 100.0 } else { 115.0 })
            .collect();
        learner.learn(&initial, EcmpStrategy::Auto);
        assert!(learner.split);
        assert!(learner.cut > 102.0 && learner.cut < 113.0);

        // Feed shifted bimodal samples across two batches to flush the 96-sample window.
        let shifted: Vec<f64> = (0..48)
            .map(|i| if i % 2 == 0 { 160.0 } else { 180.0 })
            .collect();
        learner.learn(&shifted, EcmpStrategy::Auto);
        learner.learn(&shifted, EcmpStrategy::Auto);
        assert_eq!(learner.seen.len(), SEEN_WINDOW_SIZE);
        assert!(learner.split);
        assert!(learner.cut > 162.0 && learner.cut < 178.0);
    }
}
