//! Coalesced routing invalidation; consumers only need the latest state.
use std::sync::Arc;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[cfg(all(target_os = "linux", feature = "ebpf"))]
use parking_lot::Mutex;
use tokio::sync::watch;

#[cfg(all(target_os = "linux", feature = "ebpf"))]
static NEXT_EPOCH_SUB_ID: AtomicUsize = AtomicUsize::new(1);

/// Per-coordinator monotonic invalidation epoch used as a lightweight
/// conservative hint (not a strict linearizable barrier).
///
/// `current` starts at `1` while `synced` starts at `0`, so consumers remain
/// conservative until the coordinator completes its initial topology build.
/// Each attached `RouteChange::notify()` bumps `current` BEFORE sending the
/// `watch` notification; the coordinator advances `synced` after coalesced
/// reconciliation and converges reliably via the underlying `watch` stream.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[derive(Debug)]
pub(crate) struct RouteEpoch {
    current: AtomicU64,
    synced: AtomicU64,
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
impl Default for RouteEpoch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
impl RouteEpoch {
    pub(crate) fn new() -> Self {
        Self {
            current: AtomicU64::new(1),
            synced: AtomicU64::new(0),
        }
    }

    pub(crate) fn current(&self) -> u64 {
        self.current.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn synced(&self) -> u64 {
        self.synced.load(Ordering::Acquire)
    }

    pub(crate) fn is_synced(&self) -> bool {
        self.synced.load(Ordering::Acquire) >= self.current.load(Ordering::Acquire)
    }

    pub(crate) fn bump(&self) {
        self.current.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn advance_synced(&self, epoch: u64) -> bool {
        if epoch == 0 {
            return false;
        }
        let prev = self.synced.fetch_max(epoch, Ordering::AcqRel);
        epoch > prev
    }
}

#[derive(Clone, Debug)]
pub struct RouteChange(Arc<Source>);

#[cfg(all(target_os = "linux", feature = "ebpf"))]
type EpochList = Vec<(usize, Arc<RouteEpoch>)>;

#[derive(Debug)]
struct Source {
    tx: watch::Sender<()>,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    epoch_count: AtomicUsize,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    epochs: Mutex<Option<Box<EpochList>>>,
}

/// RAII subscription attaching a `RouteChange` source to a single coordinator's
/// `RouteEpoch`. Automatically detaches on drop.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[derive(Debug)]
pub(crate) struct EpochSubscription {
    source: RouteChange,
    id: usize,
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
impl Drop for EpochSubscription {
    fn drop(&mut self) {
        let mut guard = self.source.0.epochs.lock();
        if let Some(epochs) = guard.as_mut() {
            epochs.retain(|(id, _)| *id != self.id);
            let len = epochs.len();
            if len == 0 {
                *guard = None;
            }
            self.source.0.epoch_count.store(len, Ordering::Release);
        }
    }
}

impl Default for RouteChange {
    fn default() -> Self {
        Self(Arc::new(Source {
            tx: watch::channel(()).0,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            epoch_count: AtomicUsize::new(0),
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            epochs: Mutex::new(None),
        }))
    }
}

impl RouteChange {
    pub(crate) fn identity(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn subscribe_epoch(
        &self,
        epoch: &Arc<RouteEpoch>,
    ) -> EpochSubscription {
        let id = NEXT_EPOCH_SUB_ID.fetch_add(1, Ordering::Relaxed);
        {
            let mut guard = self.0.epochs.lock();
            let epochs = guard.get_or_insert_with(|| Box::new(Vec::new()));
            epochs.push((id, Arc::clone(epoch)));
            self.0
                .epoch_count
                .store(epochs.len(), Ordering::Release);
        }
        EpochSubscription {
            source: self.clone(),
            id,
        }
    }

    pub fn notify(&self) {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        if self.0.epoch_count.load(Ordering::Acquire) != 0 {
            let guard = self.0.epochs.lock();
            if let Some(epochs) = guard.as_ref() {
                for (_, epoch) in epochs.iter() {
                    epoch.bump();
                }
            }
        }
        // Consumers subscribe before reading current state; changes without
        // subscribers do not need a retained notification.
        if self.0.tx.receiver_count() != 0 {
            self.0.tx.send_replace(());
        }
    }

    #[cfg(test)]
    pub(crate) fn subscribers(&self) -> usize {
        self.0.tx.receiver_count()
    }

    #[cfg(all(test, target_os = "linux", feature = "ebpf"))]
    pub(crate) fn has_epoch_subscription(&self) -> bool {
        self.0.epoch_count.load(Ordering::Acquire) != 0
    }

    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.0.tx.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use super::Source;
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    use tokio::sync::watch;

    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    #[test]
    fn source_size_matches_watch_sender_without_ebpf() {
        assert_eq!(size_of::<Source>(), size_of::<watch::Sender<()>>());
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    #[test]
    fn source_size_is_compact_with_ebpf() {
        // Boxed epoch list keeps idle Source compact (<= 32 bytes on 64-bit).
        assert!(size_of::<Source>() <= 32);
    }
}
