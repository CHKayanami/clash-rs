use std::sync::atomic::{AtomicUsize, Ordering};

const CLOSING: usize = 1 << (usize::BITS - 1);

/// Keep the closing flag and count in one word so claiming an idle connection
/// and acquiring a new lease are mutually exclusive. Closing is irreversible.
#[derive(Default)]
pub(crate) struct LeaseState(AtomicUsize);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AcquireError {
    Closing,
    Full,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Release {
    Retained,
    Close,
    /// Last lease on a retiring session. Owners that defer shutdown until
    /// drain (AnyTLS, H2Mux and XUDP) can now close the transport.
    Drained,
}

impl LeaseState {
    pub fn try_acquire(&self) -> bool {
        self.try_acquire_below(|| CLOSING - 1).is_ok()
    }

    /// Re-read dynamic peer limits on every CAS retry.
    pub fn try_acquire_below(
        &self,
        limit: impl Fn() -> usize,
    ) -> Result<(), AcquireError> {
        self.0.try_update(Ordering::SeqCst, Ordering::SeqCst, |state| {
            if state >= CLOSING - 1 || state >= limit() {
                None
            } else {
                Some(state + 1)
            }
        }).map(|_| ()).map_err(|state| {
            if state & CLOSING != 0 {
                AcquireError::Closing
            } else {
                AcquireError::Full
            }
        })
    }

    pub fn open_count(&self) -> Option<usize> {
        let state = self.0.load(Ordering::SeqCst);
        (state & CLOSING == 0).then_some(state)
    }

    pub fn is_closing(&self) -> bool {
        self.0.load(Ordering::Acquire) & CLOSING != 0
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst) & !CLOSING
    }

    pub fn try_close_if_idle(&self) -> bool {
        self.0.compare_exchange(0, CLOSING, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Retire only if the caller holds the sole lease. The caller still
    /// owns that lease and must release it even after a successful claim.
    pub fn try_close_if_sole_lease(&self) -> bool {
        self.0.compare_exchange(1, CLOSING | 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Returns true only for the first transition from open and idle.
    pub fn mark_closing(&self) -> bool {
        self.0.fetch_or(CLOSING, Ordering::SeqCst) == 0
    }

    pub fn release(&self, keep_idle: bool, recheck: impl FnOnce() -> bool) -> Release {
        self.release_with_idle_hook(keep_idle, recheck, || {})
    }

    /// The hook publishes idle metadata before zero becomes visible. It may
    /// run again on CAS retries, so it must not perform cleanup.
    pub fn release_with_idle_hook(
        &self,
        keep_idle: bool,
        recheck: impl FnOnce() -> bool,
        before_idle: impl Fn(),
    ) -> Release {
        let previous = self.0.try_update(Ordering::SeqCst, Ordering::SeqCst, |state| {
            let count = state & !CLOSING;
            if count == 0 {
                return None;
            }
            if state == 1 {
                if !keep_idle {
                    return Some(CLOSING);
                }
                before_idle();
            }
            Some(state - 1)
        }).expect("release requires an active lease");

        if previous == (CLOSING | 1) {
            return Release::Drained;
        }
        if previous != 1 {
            return Release::Retained;
        }
        // Recheck after publishing zero so a concurrent eviction or policy
        // change cannot miss the last release. A new lease may win the CAS.
        if !keep_idle || (!recheck() && self.try_close_if_idle()) {
            Release::Close
        } else {
            Release::Retained
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sole_lease_claim_preserves_siblings_and_requires_release() {
        let state = LeaseState::default();
        assert!(!state.try_close_if_sole_lease());
        assert!(state.try_acquire());
        assert!(state.try_acquire());
        assert!(!state.try_close_if_sole_lease());
        assert_eq!(state.release(true, || true), Release::Retained);
        assert!(state.try_close_if_sole_lease());
        assert!(!state.try_acquire());
        assert_eq!(state.release(true, || true), Release::Drained);
        assert_eq!(state.count(), 0);
    }

    #[test]
    fn retire_rejects_new_leases_and_drains_once() {
        let state = LeaseState::default();
        assert!(state.try_acquire());
        assert_eq!(state.try_acquire_below(|| 1), Err(AcquireError::Full));
        assert!(state.try_acquire_below(|| 2).is_ok());
        assert!(!state.try_close_if_idle());
        assert!(!state.mark_closing());
        assert_eq!(state.try_acquire_below(|| 2), Err(AcquireError::Closing));
        assert_eq!(state.release(false, || false), Release::Retained);
        assert_eq!(state.release(true, || true), Release::Drained);
        assert_eq!(state.count(), 0);
        assert!(!state.mark_closing());
        assert!(!state.try_acquire());
    }

    #[test]
    fn changing_idle_policy_claims_zero_unless_reacquired() {
        let state = LeaseState::default();
        assert!(state.try_acquire());
        let result = state.release(true, || {
            assert!(state.try_acquire());
            false
        });
        assert_eq!(result, Release::Retained);
        assert_eq!(state.open_count(), Some(1));
        assert_eq!(state.release(true, || false), Release::Close);
        assert!(!state.try_close_if_idle());
        assert!(!state.try_acquire());
    }

    #[test]
    fn retirement_during_last_release_retries_without_losing_the_close() {
        let state = LeaseState::default();
        assert!(state.try_acquire());
        let action = state.release_with_idle_hook(
            true,
            || unreachable!(),
            || {
                assert_eq!(state.open_count(), Some(1));
                assert!(!state.mark_closing());
            },
        );
        assert_eq!(action, Release::Drained);
        assert_eq!(state.count(), 0);
        assert!(!state.try_acquire());
    }

    #[test]
    fn idle_metadata_precedes_zero_and_close_is_exclusive() {
        let state = LeaseState::default();
        assert!(state.try_acquire());
        let result = state.release_with_idle_hook(
            true,
            || {
                assert_eq!(state.open_count(), Some(0));
                true
            },
            || assert_eq!(state.open_count(), Some(1)),
        );
        assert_eq!(result, Release::Retained);
        assert!(state.try_close_if_idle());
        assert!(!state.try_acquire());

        let state = LeaseState::default();
        assert!(state.try_acquire());
        let result = state.release_with_idle_hook(
            false,
            || unreachable!(),
            || unreachable!(),
        );
        assert_eq!(result, Release::Close);
        assert!(state.is_closing());
    }
}
