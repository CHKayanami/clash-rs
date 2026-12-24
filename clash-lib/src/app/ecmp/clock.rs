use std::{
    sync::OnceLock,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const MIN_MONO_BASE_SECS: i64 = 1_000_000;

struct MonoClock {
    origin_mono: Instant,
    origin_unix: i64,
}

static MONO_CLOCK: OnceLock<MonoClock> = OnceLock::new();

fn clock() -> &'static MonoClock {
    MONO_CLOCK.get_or_init(|| MonoClock {
        origin_mono: Instant::now(),
        origin_unix: now_unix().max(MIN_MONO_BASE_SECS),
    })
}

/// Current wall-clock Unix timestamp in seconds, used only for external API
/// timestamps and initializing the monotonic baseline.
#[inline]
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Process-local monotonic timestamp in seconds anchored to the startup Unix
/// epoch so internal TTLs, cooldowns, and schedules never jump backwards or
/// forwards on wall-clock adjustments while staying on the same numeric scale.
#[inline]
pub fn now_mono() -> i64 {
    let clk = clock();
    clk.origin_unix
        .saturating_add(clk.origin_mono.elapsed().as_secs() as i64)
}

/// Convert an internal monotonic timestamp (past event or future deadline) to
/// a wall-clock Unix timestamp relative to `(now_mono, now_unix)`.
#[inline]
pub fn mono_to_unix(mono_ts: i64, current_mono: i64, current_unix: i64) -> i64 {
    if mono_ts <= 0 {
        return 0;
    }
    current_unix.saturating_add(mono_ts.saturating_sub(current_mono)).max(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mono_to_unix_preserves_past_and_future_offsets_across_wall_drift() {
        let now_m = 1_700_000_500;
        // Simulate wall clock jumped backwards by 120 seconds relative to monotonic.
        let now_u = 1_700_000_380;

        assert_eq!(mono_to_unix(0, now_m, now_u), 0);
        assert_eq!(mono_to_unix(now_m - 30, now_m, now_u), now_u - 30);
        assert_eq!(mono_to_unix(now_m + 90, now_m, now_u), now_u + 90);
    }

    #[test]
    fn now_mono_is_positive_and_non_decreasing() {
        let a = now_mono();
        let b = now_mono();
        assert!(a >= MIN_MONO_BASE_SECS);
        assert!(b >= a);
    }
}
