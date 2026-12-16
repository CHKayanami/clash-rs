use std::{
    fs::{self, FileTimes, metadata},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, atomic::{AtomicBool, Ordering}},
    time::{Duration, SystemTime},
};

use chrono::{DateTime, Utc};
use futures::future::BoxFuture;
use parking_lot::Mutex;
use tempfile::NamedTempFile;
use tokio::{
    sync::Mutex as AsyncMutex,
    task::{JoinHandle, spawn_blocking},
    time::{Instant, MissedTickBehavior, interval_at},
};
use tokio_util::sync::CancellationToken;
use tracing::{info, trace, warn};

use crate::common::utils;

use super::{ProviderVehicleType, ThreadSafeProviderVehicle};

struct Inner {
    // Serialize downloads through publication without blocking metadata readers.
    hash: AsyncMutex<Option<[u8; 16]>>,
    updated_at: Mutex<SystemTime>,
    thread_handle: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(handle) = self.thread_handle.get_mut().take() {
            handle.abort();
        }
    }
}

// Stage the file before taking the graph lock. A rejected candidate drops
// its temporary file without replacing the last accepted cache.
pub(crate) struct StagedCache(Option<(NamedTempFile, PathBuf)>);

impl StagedCache {
    fn prepare(vehicle: &ThreadSafeProviderVehicle, content: &[u8]) -> anyhow::Result<Self> {
        if vehicle.typ() == ProviderVehicleType::File { return Ok(Self(None)); }
        let path = PathBuf::from(vehicle.path());
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut tmp = NamedTempFile::new_in(parent)?;
        tmp.write_all(content)?;
        Ok(Self(Some((tmp, path))))
    }

    pub(crate) fn publish(self) -> anyhow::Result<()> {
        if let Some((tmp, path)) = self.0 { tmp.persist(path)?; }
        Ok(())
    }
}

type Commit<T> = dyn Fn(&T, StagedCache) -> anyhow::Result<()> + Send + Sync;

pub struct Fetcher<U, P, T> {
    commit: Option<Arc<Commit<T>>>,
    name: String,
    interval: Duration,
    vehicle: ThreadSafeProviderVehicle,
    inner: Arc<Inner>,
    parser: Arc<P>,
    pub on_update: Option<Arc<U>>,
    cancellation_token: CancellationToken,
    update_retry: Option<Arc<AtomicBool>>,
}

impl<U, P, T> Drop for Fetcher<U, P, T> {
    fn drop(&mut self) {
        // A sleeping pull loop may still hold Inner, so Inner::drop alone
        // cannot promptly release its vehicle, parser and update callback.
        self.cancellation_token.cancel();
    }
}

impl<T, U, P> Fetcher<U, P, T>
where
    T: Send + Sync + 'static,
    U: Fn(T) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    P: Fn(&[u8]) -> anyhow::Result<T> + Send + Sync + 'static,
{
    pub fn new(
        name: String,
        interval: Duration,
        vehicle: ThreadSafeProviderVehicle,
        parser: P,
        on_update: Option<U>,
    ) -> Self {
        Self {
            commit: None,
            name,
            interval,
            vehicle,
            inner: Arc::new(Inner {
                updated_at: Mutex::new(SystemTime::UNIX_EPOCH),
                hash: AsyncMutex::new(None),
                thread_handle: Mutex::new(None),
            }),
            parser: Arc::new(parser),
            on_update: on_update.map(Arc::new),
            cancellation_token: CancellationToken::new(),
            update_retry: None,
        }
    }

    pub(crate) fn with_commit(mut self, commit: Arc<Commit<T>>) -> Self {
        self.commit = Some(commit);
        self
    }

    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    pub(crate) fn with_update_retry(mut self, retry: Arc<AtomicBool>) -> Self {
        self.update_retry = Some(retry);
        self
    }

    pub fn vehicle_type(&self) -> ProviderVehicleType {
        self.vehicle.typ()
    }

    pub fn updated_at(&self) -> DateTime<Utc> {
        (*self.inner.updated_at.lock()).into()
    }

    /// Finish an in-flight update before stopping, so its listener handles
    /// remain available for the inbound manager to clean up.
    pub async fn stop_and_wait(&self) {
        self.cancellation_token.cancel();
        let handle = self.inner.thread_handle.lock().take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }

    /// Publish the returned snapshot before starting polling, since a stale
    /// cache may trigger a refresh immediately.
    pub async fn load_initial(&self) -> anyhow::Result<T> {
        let mut hash = self.inner.hash.lock().await;
        let path = self.vehicle.path();
        let (mut content, mut cached_at) = match metadata(path) {
            Ok(meta) if meta.is_file() => (fs::read(path)?, Some(meta.modified()?)),
            _ => (self.vehicle.read().await?, None),
        };

        let items = match (self.parser)(&content) {
            Ok(proxies) => proxies,
            Err(e) => {
                if cached_at.is_none() {
                    return Err(e);
                }
                warn!(
                    "failed to parse local cache for {}, falling back to remote: {}",
                    self.name, e
                );
                let fetched = self.vehicle.read().await?;
                let proxies = (self.parser)(&fetched)?;
                content = fetched;
                cached_at = None;
                proxies
            }
        };

        if cached_at.is_none() {
            Self::save_cache(&self.vehicle, &content)?;
        }

        *hash = Some(Self::content_hash(&content));
        *self.inner.updated_at.lock() = cached_at.unwrap_or_else(SystemTime::now);
        Ok(items)
    }

    fn content_hash(content: &[u8]) -> [u8; 16] {
        utils::md5(content).try_into().expect("md5 must be 16 bytes")
    }

    fn save_cache(
        vehicle: &ThreadSafeProviderVehicle,
        content: &[u8],
    ) -> anyhow::Result<()> {
        if vehicle.typ() != ProviderVehicleType::File {
            let path = Path::new(vehicle.path());
            if let Some(prefix) = path.parent()
                && !prefix.as_os_str().is_empty() && !prefix.exists()
            {
                fs::create_dir_all(prefix)?;
            }
            fs::write(path, content)?;
        }
        Ok(())
    }

    pub async fn update(&self) -> anyhow::Result<()> {
        let mut hash = self.inner.hash.lock().await;
        let items = Self::fetch(
            &self.inner, &mut hash, &self.vehicle, &self.parser,
            self.update_retry.as_deref(), self.commit.as_ref(), None,
        ).await?;
        if let (Some(items), Some(updater)) = (items, &self.on_update) {
            updater(items).await;
        }
        Ok(())
    }

    async fn fetch(
        inner: &Inner,
        previous: &mut Option<[u8; 16]>,
        vehicle: &ThreadSafeProviderVehicle,
        parser: &P,
        retry: Option<&AtomicBool>,
        commit: Option<&Arc<Commit<T>>>,
        cancel: Option<&CancellationToken>,
    ) -> anyhow::Result<Option<T>> {
        let content = if let Some(cancel) = cancel {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(None),
                result = vehicle.read() => result?,
            }
        } else {
            vehicle.read().await?
        };
        let hash = Self::content_hash(&content);
        let now = SystemTime::now();
        let items = if Some(hash) == *previous {
            // An inbound listener update can fail after the cache was committed.
            let items = if retry.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                Some(parser(&content)?)
            } else {
                None
            };
            fs::File::options()
                .write(true)
                .open(vehicle.path())?
                .set_times(FileTimes::new().set_accessed(now).set_modified(now))?;
            items
        } else {
            let items = parser(&content)?;
            let items = if let Some(commit) = commit.cloned() {
                let vehicle = vehicle.clone();
                spawn_blocking(move || {
                    let staged = StagedCache::prepare(&vehicle, &content)?;
                    commit(&items, staged)?;
                    Ok::<_, anyhow::Error>(items)
                }).await??
            } else {
                Self::save_cache(vehicle, &content)?;
                items
            };
            *previous = Some(hash);
            Some(items)
        };
        *inner.updated_at.lock() = now;
        Ok(items)
    }

    #[cfg(test)]
    pub async fn stop(&self) {
        self.cancellation_token.cancel();
        if let Some(handle) = self.inner.thread_handle.lock().take() {
            handle.abort();
        }
    }

    pub fn start_polling(&self) {
        if self.interval.is_zero() {
            return;
        }
        let age = self.inner.updated_at.lock().elapsed().unwrap_or_default();
        let first = Instant::now() + self.interval.saturating_sub(age);
        let mut ticker = interval_at(first, self.interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let weak_inner = Arc::downgrade(&self.inner);
        let vehicle = self.vehicle.clone();
        let parser = self.parser.clone();
        let commit = self.commit.clone();
        let on_update = self.on_update.clone();
        let name = self.name.clone();
        let cancel = self.cancellation_token.clone();
        let update_retry = self.update_retry.clone();

        let thread_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                let Some(inner) = weak_inner.upgrade() else {
                    break;
                };
                // Cancellation may interrupt the download, but an update callback
                // must finish before the next refresh or graceful shutdown.
                let mut hash = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    hash = inner.hash.lock() => hash,
                };
                let result = Self::fetch(
                    &inner, &mut hash, &vehicle, &parser, update_retry.as_deref(),
                    commit.as_ref(), Some(&cancel),
                ).await;
                match result {
                    Ok(Some(items)) => {
                        if let Some(updater) = &on_update {
                            info!("fetcher {} updated", name);
                            updater(items).await;
                        }
                    }
                    Ok(None) => trace!("fetcher {} no update", name),
                    Err(e) => warn!("{} update failed: {}", name, e),
                }
            }
        });

        if let Some(old_handle) = self.inner.thread_handle.lock().replace(thread_handle) {
            old_handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{File, FileTimes},
        sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}},
        time::{Duration, SystemTime},
    };

    use futures::future::BoxFuture;
    use tempfile::tempdir;
    use tokio::time::sleep;

    use crate::{
        app::remote_content_manager::providers::{MockProviderVehicle, ProviderVehicleType},
        common::utils,
    };

    use super::Fetcher;
    use super::super::ProviderVehicle;

    struct BlockingVehicle {
        started: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl ProviderVehicle for BlockingVehicle {
        async fn read(&self) -> std::io::Result<Vec<u8>> {
            self.started.notify_one();
            futures::future::pending().await
        }

        fn path(&self) -> &str { "unused" }
        fn typ(&self) -> ProviderVehicleType { ProviderVehicleType::Http }
    }

    #[tokio::test]
    async fn stopping_fetcher_cancels_in_flight_download() {
        let vehicle = Arc::new(BlockingVehicle {
            started: tokio::sync::Notify::new(),
        });
        let fetcher = Fetcher::new(
            "cancel-test".into(), Duration::from_secs(3600), vehicle.clone(),
            |input: &[u8]| -> anyhow::Result<Vec<u8>> { Ok(input.to_vec()) },
            Some(|_: Vec<u8>| -> BoxFuture<'static, ()> {
                Box::pin(async { panic!("cancelled download reached callback") })
            }),
        );
        fetcher.start_polling();
        vehicle.started.notified().await;
        assert!(fetcher.inner.hash.try_lock().is_err());
        assert_eq!(SystemTime::from(fetcher.updated_at()), SystemTime::UNIX_EPOCH);
        tokio::time::timeout(Duration::from_secs(1), fetcher.stop_and_wait())
            .await.expect("stop waited for the blocked download");
    }

    #[tokio::test]
    async fn stopping_fetcher_finishes_in_flight_callback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.yaml");
        std::fs::write(&path, b"updated").unwrap();
        let mut vehicle = MockProviderVehicle::new();
        vehicle.expect_path().return_const(path.to_str().unwrap().to_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::File);
        vehicle.expect_read().returning(|| Ok(b"updated".to_vec()));
        let started = Arc::new(tokio::sync::Notify::new());
        let finish = Arc::new(tokio::sync::Notify::new());
        let (committed_tx, committed_rx) = tokio::sync::oneshot::channel();
        let committed = Arc::new(std::sync::Mutex::new(Some(committed_tx)));
        let callback_started = started.clone();
        let callback_finish = finish.clone();
        let fetcher = Arc::new(Fetcher::new(
            "transaction-test".into(), Duration::from_secs(3600), Arc::new(vehicle),
            |input: &[u8]| -> anyhow::Result<Vec<u8>> { Ok(input.to_vec()) },
            Some(move |_: Vec<u8>| -> BoxFuture<'static, ()> {
                let started = callback_started.clone();
                let finish = callback_finish.clone();
                let committed = committed.clone();
                Box::pin(async move {
                    started.notify_one();
                    finish.notified().await;
                    committed.lock().unwrap().take().unwrap().send(()).unwrap();
                })
            }),
        ));
        fetcher.start_polling();
        started.notified().await;
        let stopping_fetcher = fetcher.clone();
        let stop = tokio::spawn(async move { stopping_fetcher.stop_and_wait().await });
        fetcher.cancellation_token.cancelled().await;
        assert!(!stop.is_finished());
        finish.notify_one();
        tokio::time::timeout(Duration::from_secs(1), stop).await.unwrap().unwrap();
        committed_rx.await.expect("stop interrupted the update transaction");
    }

    #[tokio::test(start_paused = true)]
    async fn first_refresh_respects_cache_age_and_repair() {
        for (age, corrupt, startup_reads, next_tick) in [
            (None, false, 1, 60),
            (Some(30), false, 0, 30),
            (Some(90), false, 1, 60),
            (Some(90), true, 1, 60),
        ] {
            let dir = tempdir().unwrap();
            let path = dir.path().join("provider.yaml");
            if let Some(seconds) = age {
                let file = File::create(&path).unwrap();
                file.set_modified(SystemTime::now() - Duration::from_secs(seconds))
                    .unwrap();
            }
            let reads = Arc::new(AtomicUsize::new(0));
            let counter = reads.clone();
            let mut vehicle = MockProviderVehicle::new();
            vehicle.expect_path().return_const(path.to_string_lossy().into_owned());
            vehicle.expect_typ().return_const(ProviderVehicleType::Http);
            vehicle.expect_read().returning(move || {
                counter.fetch_add(1, Ordering::Relaxed);
                Ok(b"remote".to_vec())
            });
            let fetcher = Fetcher::new(
                "startup".to_owned(), Duration::from_secs(60), Arc::new(vehicle),
                move |input: &[u8]| -> anyhow::Result<()> {
                    anyhow::ensure!(!corrupt || !input.is_empty(), "bad cache");
                    Ok(())
                },
                None::<fn(()) -> BoxFuture<'static, ()>>,
            );
            fetcher.load_initial().await.unwrap();
            fetcher.start_polling();
            sleep(Duration::from_secs(next_tick - 2)).await;
            assert_eq!(reads.load(Ordering::Relaxed), startup_reads);
            sleep(Duration::from_secs(3)).await;
            assert_eq!(reads.load(Ordering::Relaxed), startup_reads + 1);
            fetcher.stop_and_wait().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_fetcher_releases_sleeping_update_resources() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.yaml");
        std::fs::write(&path, b"unchanged").unwrap();
        let ticked = Arc::new(tokio::sync::Notify::new());
        let notify_tick = ticked.clone();
        let mut vehicle = MockProviderVehicle::new();
        vehicle.expect_path().return_const(path.to_str().unwrap().to_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::File);
        vehicle.expect_read().returning(move || {
            notify_tick.notify_one();
            Ok(b"unchanged".to_vec())
        });
        let resource = Arc::new(());
        let weak = Arc::downgrade(&resource);
        let parser = move |input: &[u8]| -> anyhow::Result<Vec<u8>> {
            assert!(Arc::strong_count(&resource) > 0);
            Ok(input.to_vec())
        };
        let fetcher = Fetcher::new(
            "drop-test".into(), Duration::from_secs(3600), Arc::new(vehicle),
            parser, None::<fn(Vec<u8>) -> BoxFuture<'static, ()>>,
        );
        fetcher.load_initial().await.unwrap();
        fetcher.start_polling();
        ticked.notified().await;
        tokio::task::yield_now().await;
        drop(fetcher);
        tokio::time::timeout(Duration::from_secs(1), async {
            while weak.strong_count() != 0 {
                tokio::task::yield_now().await;
            }
        }).await.expect("sleeping provider retained its parser after drop");
    }

    #[tokio::test]
    async fn unchanged_content_skips_parsing_except_for_pending_retry() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("provider.yaml");
        std::fs::write(&path, b"original").unwrap();
        let mut vehicle = MockProviderVehicle::new();
        vehicle.expect_path().return_const(path.to_string_lossy().into_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::Http);
        vehicle.expect_read().returning(|| Ok(b"updated".to_vec()));

        let parses = Arc::new(AtomicUsize::new(0));
        let calls = parses.clone();
        let retry = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let fetcher = Fetcher::new(
            "retry-test".to_owned(),
            Duration::ZERO,
            Arc::new(vehicle),
            move |input: &[u8]| -> anyhow::Result<Vec<u8>> {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(input.to_vec())
            },
            Some(move |input: Vec<u8>| -> BoxFuture<'static, ()> {
                tx.send(input).unwrap();
                Box::pin(async {})
            }),
        ).with_update_retry(retry.clone());

        assert_eq!(fetcher.load_initial().await.unwrap(), b"original");
        fetcher.update().await.unwrap();
        assert_eq!(rx.try_recv().unwrap(), b"updated");
        fetcher.update().await.unwrap();
        assert!(rx.try_recv().is_err());
        assert_eq!(parses.load(Ordering::Relaxed), 2);

        retry.store(true, Ordering::Release);
        fetcher.update().await.unwrap();
        assert_eq!(rx.try_recv().unwrap(), b"updated");
        assert_eq!(parses.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn test_fetcher_corrupt_cache_repaired_and_hash_updated() {
        let mut mock_vehicle = MockProviderVehicle::new();
        let mock_file = std::env::temp_dir().join(format!(
            "{}-{}",
            "mock_corrupt_cache",
            uuid::Uuid::new_v4()
        ));
        let mock_path_str = mock_file.to_str().unwrap().to_owned();

        // Write corrupt bytes to cache file
        std::fs::write(&mock_file, b"corrupted").unwrap();

        mock_vehicle.expect_path().return_const(mock_path_str.clone());
        mock_vehicle
            .expect_read()
            .returning(|| Ok(b"repaired content".to_vec()));
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::Http);

        let parser = |i: &[u8]| -> anyhow::Result<String> {
            if i == b"corrupted" {
                anyhow::bail!("corrupted local cache");
            }
            Ok(String::from_utf8_lossy(i).to_string())
        };

        let f = Fetcher::new(
            "test_corrupt_cache".to_string(),
            Duration::from_secs(60),
            Arc::new(mock_vehicle),
            parser,
            None::<fn(String) -> BoxFuture<'static, ()>>,
        );

        let res = f.load_initial().await;
        assert!(res.is_ok());
        assert_eq!(res.unwrap(), "repaired content");

        // Verify the cache file on disk has been repaired
        let disk_content = std::fs::read(&mock_file).unwrap();
        assert_eq!(disk_content, b"repaired content");

        // Verify the hash in inner matches the repaired content
        let expected_hash: [u8; 16] = utils::md5(b"repaired content")[..16]
            .try_into()
            .unwrap();
        assert_eq!(*f.inner.hash.lock().await, Some(expected_hash));

        f.stop().await;
        let _ = std::fs::remove_file(&mock_file);
    }

    #[tokio::test]
    async fn test_fetcher_future_timestamp_does_not_panic() {
        let mut mock_vehicle = MockProviderVehicle::new();
        let mock_file = std::env::temp_dir().join(format!(
            "{}-{}",
            "mock_future_ts",
            uuid::Uuid::new_v4()
        ));
        let mock_path_str = mock_file.to_str().unwrap().to_owned();

        std::fs::write(&mock_file, b"valid content").unwrap();

        // Set modification time 1 hour into the future
        let future_time = SystemTime::now() + Duration::from_secs(3600);
        File::options()
            .write(true)
            .open(&mock_file)
            .unwrap()
            .set_times(
                FileTimes::new()
                    .set_accessed(future_time)
                    .set_modified(future_time),
            )
            .unwrap();

        mock_vehicle.expect_path().return_const(mock_path_str.clone());
        mock_vehicle
            .expect_read()
            .returning(|| Ok(b"remote content".to_vec()));
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::Http);

        let parser = |i: &[u8]| -> anyhow::Result<String> {
            Ok(String::from_utf8_lossy(i).to_string())
        };

        let f = Fetcher::new(
            "test_future_ts".to_string(),
            Duration::from_secs(60),
            Arc::new(mock_vehicle),
            parser,
            None::<fn(String) -> BoxFuture<'static, ()>>,
        );

        // Future timestamps must not underflow when scheduling the first tick.
        let res = f.load_initial().await;
        assert!(res.is_ok());
        assert_eq!(res.unwrap(), "valid content");
        f.start_polling();

        f.stop().await;
        let _ = std::fs::remove_file(&mock_file);
    }
}
