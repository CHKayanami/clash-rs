//! Penalty mechanism for smart proxy group
//!
//! This module implements a penalty system that tracks proxy performance
//! and applies exponential penalties for failures with time-based decay.

/// Tracks and manages the penalty score for a proxy
///
/// The penalty system uses exponential growth for failures and exponential
/// decay over time to allow recovery. Higher penalty values indicate worse
/// performance and lower selection priority.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProxyPenalty {
    /// Current penalty value (higher = worse performance)
    value: f64,
    /// When the penalty was last updated (Unix timestamp seconds)
    last_update_secs: u64,
}

impl ProxyPenalty {
    /// Create a new ProxyPenalty with initial score 0
    ///
    /// # Returns
    /// A new penalty tracker with zero penalty
    #[inline]
    pub(super) fn new(now: u64) -> Self {
        Self {
            value: 0.0,
            last_update_secs: now,
        }
    }

    /// Get the current penalty value
    ///
    /// # Returns
    /// Current penalty score
    #[inline]
    pub fn value(&self) -> f64 {
        self.value
    }

    /// Increase penalty exponentially after a failure
    ///
    /// Penalty grows more severely with consecutive failures to quickly
    /// identify and deprioritize problematic proxies. Uses exponential
    /// growth: penalty = (penalty + 1) * 2
    #[inline]
    pub(super) fn add_penalty(&mut self, now: u64) {
        self.decay_at(now);
        self.value = (self.value + 1.0) * 2.0;
    }

    /// Decay penalty over time when not used
    ///
    /// Uses exponential decay based on elapsed time to allow proxies
    /// to recover from temporary issues. The half-life is approximately
    /// 10 seconds, meaning penalty is halved every 10 seconds.
    #[inline]
    pub fn decay_at(&mut self, now_secs: u64) {
        let elapsed_secs = now_secs.saturating_sub(self.last_update_secs) as f64; // u64 -> f64

        if elapsed_secs > 300.0 {
            // 5-minute timeout
            self.value = 0.0;
        } else if elapsed_secs > 0.0 {
            // Exponential decay with half-life of 10 seconds
            self.value *= 0.5f64.powf(elapsed_secs / 10.0);
        }
        self.clear_negligible();
        self.last_update_secs = now_secs;
    }

    /// Reduce penalty significantly after a success
    ///
    /// Quick recovery mechanism to allow retrying previously failed
    /// proxies. Reduces penalty by 80% to rapidly restore confidence
    /// in recovering proxies.
    #[inline]
    pub(super) fn reward(&mut self, now: u64) {
        self.decay_at(now);
        self.value *= 0.2;
        self.clear_negligible();
    }

    fn clear_negligible(&mut self) {
        if self.value <= 0.01 {
            self.value = 0.0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_penalty_creation() {
        let penalty = ProxyPenalty::new(100);
        assert_eq!(penalty.value(), 0.0);
    }

    #[test]
    fn test_penalty_growth() {
        let mut penalty = ProxyPenalty::new(100);

        penalty.add_penalty(100);
        assert_eq!(penalty.value(), 2.0); // (0 + 1) * 2

        penalty.add_penalty(100);
        assert_eq!(penalty.value(), 6.0); // (2 + 1) * 2

        penalty.add_penalty(100);
        assert_eq!(penalty.value(), 14.0); // (6 + 1) * 2
    }

    #[test]
    fn test_penalty_reward() {
        let mut penalty: ProxyPenalty = ProxyPenalty::new(100);
        penalty.add_penalty(100); // value = 2.0
        penalty.add_penalty(100); // value = 6.0

        penalty.reward(100);
        assert!((penalty.value() - 1.2).abs() < 1e-6); // 6.0 * 0.2

        penalty.reward(100);
        assert!((penalty.value() - 0.24).abs() < 1e-6); // 1.2 * 0.2
    }

    #[test]
    fn test_penalty_decay() {
        let mut penalty = ProxyPenalty::new(100);
        penalty.add_penalty(100); // value = 2.0

        penalty.decay_at(110);

        // After 10 seconds (one half-life), penalty should be ~1.0
        assert!((penalty.value() - 1.0).abs() < 0.1);
    }
    #[test]
    fn updates_decay_old_penalties_before_changing_the_score() {
        let mut failed = ProxyPenalty::new(100);
        failed.add_penalty(100);
        failed.add_penalty(110);
        assert_eq!(failed.value(), 4.0);
        failed.add_penalty(411);
        assert_eq!(failed.value(), 2.0);

        let mut recovered = ProxyPenalty::new(100);
        recovered.add_penalty(100);
        recovered.reward(160);
        assert_eq!(recovered.value(), 0.0);
        recovered.add_penalty(160);
        recovered.reward(461);
        assert_eq!(recovered.value(), 0.0);
    }

}
