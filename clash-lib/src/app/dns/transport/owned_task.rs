use std::future::Future;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::task::JoinHandle;
use tokio_util::task::AbortOnDropHandle;

// Tests count live workers per pool. Production carries no allocation or atomics.
#[cfg(test)]
pub type TaskCounter = Arc<AtomicUsize>;

#[cfg(not(test))]
#[derive(Clone, Default)]
pub struct TaskCounter;

pub struct OwnedTask {
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl OwnedTask {
    pub fn spawn<F>(future: F, _active: TaskCounter) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        #[cfg(test)]
        let future = {
            _active.fetch_add(1, Ordering::SeqCst);
            let guard = ActiveTaskGuard(_active);
            async move {
                let _guard = guard;
                future.await;
            }
        };
        let handle = tokio::spawn(future);
        Self {
            handle: Mutex::new(Some(handle)),
        }
    }

    pub async fn shutdown(&self, timeout: Duration) {
        let Some(handle) = self.handle.lock().take() else {
            return;
        };
        let mut handle = AbortOnDropHandle::new(handle);
        if tokio::time::timeout(timeout, &mut handle).await.is_err() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for OwnedTask {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.get_mut().take() {
            handle.abort();
        }
    }
}

#[cfg(test)]
struct ActiveTaskGuard(Arc<AtomicUsize>);

#[cfg(test)]
impl Drop for ActiveTaskGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;

    #[tokio::test]
    async fn abort_before_first_poll_releases_task_count() {
        let active = Arc::new(AtomicUsize::new(0));
        let task = OwnedTask::spawn(pending(), active.clone());
        drop(task);
        tokio::time::timeout(Duration::from_secs(1), async {
            while active.load(Ordering::SeqCst) != 0 {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
    }

    #[tokio::test]
    async fn cancelled_shutdown_aborts_worker() {
        let active = Arc::new(AtomicUsize::new(0));
        let task = OwnedTask::spawn(pending(), active.clone());
        let mut shutdown = Box::pin(task.shutdown(Duration::from_secs(60)));
        tokio::select! {
            biased;
            _ = &mut shutdown => panic!("pending worker exited"),
            _ = tokio::task::yield_now() => {}
        }
        drop(shutdown);
        tokio::time::timeout(Duration::from_secs(1), async {
            while active.load(Ordering::SeqCst) != 0 {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
    }
}
