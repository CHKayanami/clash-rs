//! Coalesced routing invalidation; consumers only need the latest state.
use std::sync::Arc;
use tokio::sync::watch;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use {parking_lot::Mutex, std::sync::Weak};

#[derive(Clone, Debug)]
pub struct RouteChange(Arc<Source>);

#[derive(Debug)]
struct Source {
    tx: watch::Sender<()>,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    versions: Mutex<Vec<Weak<watch::Sender<u64>>>>,
}

impl Default for RouteChange {
    fn default() -> Self {
        Self(Arc::new(Source {
            tx: watch::channel(()).0,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            versions: Mutex::default(),
        }))
    }
}
impl RouteChange {
    pub(crate) fn identity(&self) -> usize { Arc::as_ptr(&self.0) as usize }
    pub fn notify(&self) {
        // Consumers subscribe before reading current state; changes without
        // subscribers do not need a retained notification.
        if self.0.tx.receiver_count() != 0 { self.0.tx.send_replace(()); }
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        self.0.versions.lock().retain(|weak| {
            let Some(tx) = weak.upgrade() else { return false; };
            tx.send_modify(|v| *v = v.wrapping_add(1));
            true
        });
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn forward_to(&self, version: &Arc<watch::Sender<u64>>) {
        let mut versions = self.0.versions.lock();
        versions.retain(|weak| weak.strong_count() != 0);
        let weak = Arc::downgrade(version);
        if !versions.iter().any(|v| v.ptr_eq(&weak)) { versions.push(weak); }
    }

    #[cfg(test)]
    pub(crate) fn subscribers(&self) -> usize { self.0.tx.receiver_count() }
    pub fn subscribe(&self) -> watch::Receiver<()> { self.0.tx.subscribe() }
}
