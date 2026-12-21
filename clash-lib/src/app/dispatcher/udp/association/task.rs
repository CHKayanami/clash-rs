//! Association cancellation does not require a separate forwarding task.
#[cfg(feature = "tun")]
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
#[cfg(feature = "tun")]
use tokio_util::sync::CancellationToken;
use tokio::task::JoinHandle;

#[cfg(feature = "tun")]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum DirectStatus {
    Pending,
    Active(usize),
    Finished,
}

#[cfg(feature = "tun")]
pub(super) struct DirectState(AtomicUsize);

#[cfg(feature = "tun")]
impl DirectState {
    // Neither sentinel can index the engine's Vec<Option<Entry>>.
    const PENDING: usize = usize::MAX;
    const FINISHED: usize = usize::MAX - 1;

    fn new() -> Self { Self(AtomicUsize::new(Self::PENDING)) }

    pub fn status(&self) -> DirectStatus {
        match self.0.load(Ordering::Acquire) {
            Self::PENDING => DirectStatus::Pending,
            Self::FINISHED => DirectStatus::Finished,
            slot => DirectStatus::Active(slot),
        }
    }

    // Only the session owner publishes slots. Cancellation requests do
    // not write this state, and dropping the owner is always the last write.
    pub fn publish(&self, slot: usize) {
        debug_assert!(slot < Self::FINISHED);
        self.0.store(slot, Ordering::Release);
    }
    pub fn unpublish(&self) { self.0.store(Self::PENDING, Ordering::Release); }
    fn mark_finished(&self) { self.0.store(Self::FINISHED, Ordering::Release); }
}

pub(super) enum Task {
    Spawned(JoinHandle<()>),
    #[cfg(feature = "tun")]
    Owned {
        cancel: CancellationToken,
        #[cfg(test)]
        state: Arc<DirectState>,
    },
}
#[cfg(feature = "tun")]
pub(super) struct Owner {
    pub cancel: CancellationToken,
    state: Arc<DirectState>,
}
#[cfg(feature = "tun")]
impl Owner {
    pub fn direct_state(&self) -> Arc<DirectState> { self.state.clone() }
}
#[cfg(feature = "tun")]
impl Drop for Owner {
    fn drop(&mut self) { self.state.mark_finished(); }
}
impl From<JoinHandle<()>> for Task {
    fn from(task: JoinHandle<()>) -> Self { Self::Spawned(task) }
}
impl Task {
    #[cfg(feature = "tun")]
    pub fn owned() -> (Self, Owner) {
        let cancel = CancellationToken::new();
        let state = Arc::new(DirectState::new());
        (Self::Owned { cancel: cancel.clone(), #[cfg(test)] state: state.clone() },
            Owner { cancel, state })
    }
    #[cfg(all(test, feature = "tun"))]
    pub fn direct_state(&self) -> Option<Arc<DirectState>> {
        match self { Self::Owned { state, .. } => Some(state.clone()), _ => None }
    }
    pub fn abort(&self) {
        match self {
            Self::Spawned(task) => task.abort(),
            #[cfg(feature = "tun")]
            Self::Owned { cancel, .. } => cancel.cancel(),
        }
    }
    #[cfg(all(test, feature = "tun"))]
    pub fn is_finished(&self) -> bool {
        match self {
            Self::Spawned(task) => task.is_finished(),
            Self::Owned { state, .. } => state.status() == DirectStatus::Finished,
        }
    }
}

#[cfg(all(test, feature = "tun"))]
mod tests {
    use super::*;
    #[test]
    fn owner_drop_publishes_completion_without_retaining_the_session() {
        let (task, owner) = Task::owned();
        let state = task.direct_state().unwrap();
        assert_eq!(state.status(), DirectStatus::Pending);
        drop(owner);
        assert_eq!(state.status(), DirectStatus::Finished);
        assert!(task.is_finished());
    }
}
