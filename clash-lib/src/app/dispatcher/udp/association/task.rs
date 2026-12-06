//! Association cancellation does not require a separate forwarding task.
#[cfg(feature = "tun")]
use std::sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}};
#[cfg(feature = "tun")]
use tokio_util::sync::CancellationToken;
use tokio::task::JoinHandle;

#[cfg(feature = "tun")]
pub(super) struct DirectState {
    location: AtomicUsize,
    finished: AtomicBool,
}

#[cfg(feature = "tun")]
impl DirectState {
    pub fn new() -> Self {
        Self { location: AtomicUsize::new(usize::MAX), finished: AtomicBool::new(false) }
    }
    pub fn location(&self) -> usize { self.location.load(Ordering::Acquire) }
    pub fn set_location(&self, slot: usize) { self.location.store(slot, Ordering::Release); }
    #[cfg(test)]
    pub fn swap_location(&self, slot: usize) -> usize { self.location.swap(slot, Ordering::AcqRel) }
    pub fn is_finished(&self) -> bool { self.finished.load(Ordering::Acquire) }
    pub fn mark_finished(&self) { self.finished.store(true, Ordering::Release); }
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
            Self::Owned { state, .. } => state.is_finished(),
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
        assert!(!state.is_finished());
        drop(owner);
        assert!(state.is_finished());
        assert!(task.is_finished());
    }
}
