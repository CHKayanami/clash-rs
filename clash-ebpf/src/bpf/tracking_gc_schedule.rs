//! Independent sweep cadence for each tracking map.
use std::time::Duration;

const NORMAL: Duration = Duration::from_secs(5);
pub(super) const PRESSURE: Duration = Duration::from_secs(1);
const IDLE_MAX: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Retry(Duration);

impl Retry {
    pub(super) fn failed(&mut self) -> Duration {
        self.0 = (self.0 * 2).clamp(Duration::from_secs(1), Duration::from_secs(30));
        self.0
    }

    pub(super) fn reset(&mut self) { self.0 = Duration::ZERO; }
}

pub(super) enum Schedule {
    Normal,
    Pressure,
    Idle(Duration),
}

impl Schedule {
    pub(super) fn new() -> Self { Self::Normal }

    pub(super) fn pause(&self) -> Duration {
        match self {
            Self::Normal => NORMAL,
            Self::Pressure => PRESSURE,
            Self::Idle(delay) => *delay,
        }
    }

    /// Sample only completed sweeps. Keep pressure cadence down to 50%.
    pub(super) fn update(&mut self, usage_percent: u64, empty: bool) {
        *self = match *self {
            _ if usage_percent >= 70 => Self::Pressure,
            Self::Pressure if usage_percent >= 50 => Self::Pressure,
            Self::Idle(delay) if empty => Self::Idle((delay * 2).min(IDLE_MAX)),
            _ if empty => Self::Idle(NORMAL),
            _ => Self::Normal,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_backoff_is_bounded_and_resets() {
        let mut retry = Retry::default();
        for seconds in [1, 2, 4, 8, 16, 30, 30] {
            assert_eq!(retry.failed(), Duration::from_secs(seconds));
        }
        retry.reset();
        assert_eq!(retry.failed(), Duration::from_secs(1));
    }

    #[test]
    fn empty_sweeps_back_off_and_live_entries_reset_the_delay() {
        let mut schedule = Schedule::new();
        for seconds in [5, 10, 20, 30, 30] {
            schedule.update(0, true);
            assert_eq!(schedule.pause(), Duration::from_secs(seconds));
        }
        schedule.update(1, false);
        assert_eq!(schedule.pause(), NORMAL);
        schedule.update(0, true);
        assert_eq!(schedule.pause(), NORMAL);
    }

    #[test]
    fn pressure_exits_on_first_low_sweep() {
        let mut schedule = Schedule::new();
        for (usage, pause) in [(69, NORMAL), (70, PRESSURE), (50, PRESSURE), (49, NORMAL)] {
            schedule.update(usage, false);
            assert_eq!(schedule.pause(), pause);
        }
    }

    #[test]
    fn pressure_cancels_idle_backoff() {
        let mut schedule = Schedule::new();
        for _ in 0..4 { schedule.update(0, true); }
        schedule.update(90, false);
        assert_eq!(schedule.pause(), PRESSURE);
        schedule.update(0, true);
        assert_eq!(schedule.pause(), NORMAL);
    }
}
