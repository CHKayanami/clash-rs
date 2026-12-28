use std::{
    fs::{self, FileTimes},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use chrono::{DateTime, Utc};
use futures::future::BoxFuture;
use parking_lot::Mutex;
use tempfile::NamedTempFile;
use tokio::{
    fs::{metadata, read},
    sync::Mutex as AsyncMutex,
    task::spawn_blocking,
    time::{Instant, MissedTickBehavior, interval_at},
};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, trace};

use crate::{Result as ClashResult, common::utils};

use super::{ProviderVehicleType, ThreadSafeProviderVehicle};

struct Inner {
    // Serialize downloads through publication without blocking metadata readers.
    hash: AsyncMutex<Option<[u8; 16]>>,
    updated_at: Mutex<SystemTime>,
}

// Stage the file before taking the graph lock. A rejected candidate drops
// its temporary file without replacing the last accepted cache.
pub(crate) struct StagedCache(Option<(NamedTempFile, PathBuf)>);

impl StagedCache {
    fn prepare(path: Option<PathBuf>, content: &[u8]) -> anyhow::Result<Self> {
        let Some(path) = path else { return Ok(Self(None)) };
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut tmp = NamedTempFile::new_in(parent)?;
        tmp.write_all(content)?;
        Ok(Self(Some((tmp, path))))
    }

    pub(crate) fn publish(self) -> anyhow::Result<()> {
        if let Some((tmp, path)) = self.0 {
            tmp.persist(path)?;
        }
        Ok(())
    }
}

type Commit<T> = dyn Fn(&T, StagedCache) -> anyhow::Result<()> + Send + Sync;

pub struct Fetcher<U, P, T> {
    commit: Option<Arc<Commit<T>>>,
    name: String,
    interval: Duration,
    vehicle: ThreadSafeProviderVehicle,
    inner: Inner,
    parser: P,
    on_update: Option<U>,
}

impl<T, U, P> Fetcher<U, P, T>
where
    T: Send + Sync + 'static,
    U: Fn(T) -> BoxFuture<'static, ClashResult<()>> + Send + Sync + 'static,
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
            inner: Inner {
                updated_at: Mutex::new(SystemTime::UNIX_EPOCH),
                hash: AsyncMutex::new(None),
            },
            parser,
            on_update,
        }
    }

    pub(crate) fn with_commit(mut self, commit: Arc<Commit<T>>) -> Self {
        self.commit = Some(commit);
        self
    }

    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    pub fn vehicle_type(&self) -> ProviderVehicleType {
        self.vehicle.typ()
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    pub fn updated_at(&self) -> DateTime<Utc> {
        (*self.inner.updated_at.lock()).into()
    }

    /// Loads initial content from local cache or remote vehicle without
    /// starting periodic background refreshes.
    pub async fn load_initial(&self) -> anyhow::Result<T> {
        let mut hash = self.inner.hash.lock().await;
        let path = self.vehicle.path();
        let (content, cached_at) = match metadata(path).await {
            Ok(meta) => (read(path).await?, Some(meta.modified()?)),
            Err(e) if e.kind() == ErrorKind::NotFound => (self.vehicle.read().await?, None),
            Err(e) => return Err(e.into()),
        };
        let items = (self.parser)(&content)?;
        let digest = Self::content_hash(&content);
        if cached_at.is_none() && let Some(path) = self.cache_path() {
            // A cancelled build may finish staging, but cannot publish a late
            // rename or keep the vehicle (and its resolver) alive.
            let staged = spawn_blocking(move || {
                StagedCache::prepare(Some(path), &content)
            }).await??;
            staged.publish()?;
        }

        *hash = Some(digest);
        *self.inner.updated_at.lock() = cached_at.unwrap_or_else(SystemTime::now);
        Ok(items)
    }

    fn cache_path(&self) -> Option<PathBuf> {
        (self.vehicle.typ() == ProviderVehicleType::Http)
            .then(|| PathBuf::from(self.vehicle.path()))
    }

    fn content_hash(content: &[u8]) -> [u8; 16] {
        utils::md5(content).try_into().expect("md5 must be 16 bytes")
    }

    pub(super) async fn publish(&self, items: T) -> ClashResult<()> {
        if let Some(updater) = &self.on_update {
            updater(items).await?;
        }
        Ok(())
    }

    /// Cancellation stops queued and downloading updates. Once publication
    /// begins, finish the commit and callback together.
    pub async fn update(&self, cancel: &CancellationToken) -> anyhow::Result<bool> {
        let Some(mut previous) = cancel.run_until_cancelled(self.inner.hash.lock()).await
        else {
            return Ok(false);
        };
        let Some(content) = cancel.run_until_cancelled(self.vehicle.read()).await else {
            return Ok(false);
        };
        let content = content?;
        let path = self.cache_path();
        let hash = Self::content_hash(&content);
        let now = SystemTime::now();
        if Some(hash) == *previous {
            if let Some(path) = path {
                spawn_blocking(move || {
                    fs::File::options().write(true).open(path)?
                        .set_times(FileTimes::new().set_modified(now))
                }).await??;
            }
            trace!("fetcher {} no update", self.name);
        } else {
            let items = (self.parser)(&content)?;
            let commit = self.commit.clone();
            let items = if path.is_some() || commit.is_some() {
                spawn_blocking(move || {
                    let staged = StagedCache::prepare(path, &content)?;
                    match commit {
                        Some(commit) => commit(&items, staged)?,
                        None => staged.publish()?,
                    }
                    Ok::<_, anyhow::Error>(items)
                }).await??
            } else {
                items
            };
            // The cache now contains the new content. Until publication
            // succeeds, no hash represents the (possibly partial) live state.
            *previous = None;
            self.publish(items).await?;
            *previous = Some(hash);
            info!("fetcher {} updated", self.name);
        }
        *self.inner.updated_at.lock() = now;
        Ok(true)
    }

    /// Runs periodic refreshes until `cancel` is triggered. Returns immediately
    /// when `interval` is zero.
    ///
    /// Cancellation interrupts in-flight downloads, while any already-committed
    /// update callback runs to completion before exiting.
    pub async fn run(&self, cancel: CancellationToken) {
        if self.interval.is_zero() {
            return;
        }
        let age = self.inner.updated_at.lock().elapsed().unwrap_or_default();
        let first = Instant::now() + self.interval.saturating_sub(age);
        let mut ticker = interval_at(first, self.interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = ticker.tick() => {}
            }
            if let Err(e) = self.update(&cancel).await
                && !cancel.is_cancelled()
            {
                error!("{} update failed: {e:#}", self.name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{File, FileTimes, remove_file},
        io::{Error as IoError, ErrorKind},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, SystemTime},
    };

    use futures::future::BoxFuture;
    use tempfile::tempdir;
    use tokio::time::sleep;
    use tokio_util::sync::CancellationToken;

    use crate::{
        app::remote_content_manager::providers::{
            MockProviderVehicle, ProviderVehicle, ProviderVehicleType,
        },
        Error, Result as ClashResult,
    };

    use super::Fetcher;

    struct BlockingVehicle {
        started: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl ProviderVehicle for BlockingVehicle {
        async fn read(&self) -> std::io::Result<Vec<u8>> {
            self.started.notify_one();
            futures::future::pending().await
        }

        fn path(&self) -> &str {
            "unused"
        }
        fn typ(&self) -> ProviderVehicleType {
            ProviderVehicleType::Http
        }
    }

    #[tokio::test]
    async fn cancelling_fetcher_cancels_in_flight_download() {
        let vehicle = Arc::new(BlockingVehicle {
            started: tokio::sync::Notify::new(),
        });
        let fetcher = Arc::new(Fetcher::new(
            "cancel-test".into(),
            Duration::from_secs(3600),
            vehicle.clone(),
            |input: &[u8]| -> anyhow::Result<Vec<u8>> { Ok(input.to_vec()) },
            Some(|_: Vec<u8>| -> BoxFuture<'static, ClashResult<()>> {
                Box::pin(async { panic!("cancelled download reached callback") })
            }),
        ));
        let cancel = CancellationToken::new();
        let task = tokio::spawn({
            let fetcher = fetcher.clone();
            let cancel = cancel.clone();
            async move { fetcher.run(cancel).await }
        });
        vehicle.started.notified().await;
        assert!(fetcher.inner.hash.try_lock().is_err());
        assert_eq!(
            SystemTime::from(fetcher.updated_at()),
            SystemTime::UNIX_EPOCH
        );
        let queued = CancellationToken::new();
        queued.cancel();
        assert!(!fetcher.update(&queued).await.unwrap());
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("cancel waited for the blocked download")
            .unwrap();
    }

    #[tokio::test]
    async fn unchanged_http_provider_reports_missing_cache() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cache.yaml");
        let mut vehicle = MockProviderVehicle::new();
        vehicle.expect_path().return_const(path.to_str().unwrap().to_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::Http);
        vehicle.expect_read().returning(|| Ok(b"same".to_vec()));
        let fetcher = Fetcher::new(
            "remote".into(), Duration::ZERO, Arc::new(vehicle),
            |_: &[u8]| Ok(()),
            None::<fn(()) -> BoxFuture<'static, ClashResult<()>>>,
        );
        fetcher.load_initial().await.unwrap();
        remove_file(&path).unwrap();
        let err = fetcher.update(&CancellationToken::new()).await.unwrap_err();
        assert_eq!(err.downcast_ref::<IoError>().unwrap().kind(), ErrorKind::NotFound);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn unchanged_file_provider_keeps_source_timestamp() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("local.yaml");
        let file = File::create(&path).unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(60)).unwrap();
        let before = file.metadata().unwrap().modified().unwrap();
        let mut vehicle = MockProviderVehicle::new();
        vehicle.expect_path().return_const(path.to_str().unwrap().to_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::File);
        vehicle.expect_read().returning(|| Ok(Vec::new()));
        let fetcher = Fetcher::new(
            "local".into(), Duration::ZERO, Arc::new(vehicle),
            |_: &[u8]| Ok(()),
            None::<fn(()) -> BoxFuture<'static, ClashResult<()>>>,
        );
        fetcher.load_initial().await.unwrap();
        assert!(fetcher.update(&CancellationToken::new()).await.unwrap());
        assert_eq!(file.metadata().unwrap().modified().unwrap(), before);
    }

    #[tokio::test]
    async fn cancelling_fetcher_finishes_in_flight_callback() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("provider.yaml");
        std::fs::write(&path, b"updated").unwrap();
        let mut vehicle = MockProviderVehicle::new();
        vehicle
            .expect_path()
            .return_const(path.to_str().unwrap().to_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::File);
        vehicle.expect_read().returning(|| Ok(b"updated".to_vec()));
        let started = Arc::new(tokio::sync::Notify::new());
        let finish = Arc::new(tokio::sync::Notify::new());
        let (committed_tx, committed_rx) = tokio::sync::oneshot::channel();
        let committed = Arc::new(std::sync::Mutex::new(Some(committed_tx)));
        let callback_started = started.clone();
        let callback_finish = finish.clone();
        let fetcher = Arc::new(Fetcher::new(
            "transaction-test".into(),
            Duration::from_secs(3600),
            Arc::new(vehicle),
            |input: &[u8]| -> anyhow::Result<Vec<u8>> { Ok(input.to_vec()) },
            Some(move |_: Vec<u8>| -> BoxFuture<'static, ClashResult<()>> {
                let started = callback_started.clone();
                let finish = callback_finish.clone();
                let committed = committed.clone();
                Box::pin(async move {
                    started.notify_one();
                    finish.notified().await;
                    committed.lock().unwrap().take().unwrap().send(()).unwrap();
                    Ok(())
                })
            }),
        ));
        let cancel = CancellationToken::new();
        let task = tokio::spawn({
            let fetcher = fetcher.clone();
            let cancel = cancel.clone();
            async move { fetcher.update(&cancel).await }
        });
        started.notified().await;
        cancel.cancel();
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        finish.notify_one();
        let completed = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(completed, "cancellation after publication must not report failure");
        committed_rx
            .await
            .expect("cancel interrupted the update transaction");
    }

    #[tokio::test(start_paused = true)]
    async fn first_refresh_respects_cache_age() {
        for (age, startup_reads, next_tick) in [
            (None, 1, 60),
            (Some(30), 0, 30),
            (Some(90), 1, 60),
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
            vehicle
                .expect_path()
                .return_const(path.to_string_lossy().into_owned());
            vehicle.expect_typ().return_const(ProviderVehicleType::Http);
            vehicle.expect_read().returning(move || {
                counter.fetch_add(1, Ordering::Relaxed);
                Ok(b"remote".to_vec())
            });
            let fetcher = Arc::new(Fetcher::new(
                "startup".to_owned(),
                Duration::from_secs(60),
                Arc::new(vehicle),
                |_: &[u8]| Ok(()),
                None::<fn(()) -> BoxFuture<'static, ClashResult<()>>>,
            ));
            fetcher.load_initial().await.unwrap();
            let cancel = CancellationToken::new();
            let task = tokio::spawn({
                let fetcher = fetcher.clone();
                let cancel = cancel.clone();
                async move { fetcher.run(cancel).await }
            });
            sleep(Duration::from_secs(next_tick - 2)).await;
            assert_eq!(reads.load(Ordering::Relaxed), startup_reads);
            sleep(Duration::from_secs(3)).await;
            assert_eq!(reads.load(Ordering::Relaxed), startup_reads + 1);
            cancel.cancel();
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn failed_callback_reports_error_and_allows_next_refresh() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("provider.yaml");
        std::fs::write(&path, b"original").unwrap();
        let mut vehicle = MockProviderVehicle::new();
        vehicle
            .expect_path()
            .return_const(path.to_string_lossy().into_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::Http);
        vehicle.expect_read().returning(|| Ok(b"updated".to_vec()));

        let parses = Arc::new(AtomicUsize::new(0));
        let calls = parses.clone();
        let publications = AtomicUsize::new(0);
        let fetcher = Fetcher::new(
            "callback-test".to_owned(),
            Duration::ZERO,
            Arc::new(vehicle),
            move |input: &[u8]| -> anyhow::Result<Vec<u8>> {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(input.to_vec())
            },
            Some(move |input: Vec<u8>| -> BoxFuture<'static, ClashResult<()>> {
                assert_eq!(input, b"updated");
                let first = publications.fetch_add(1, Ordering::Relaxed) == 0;
                Box::pin(async move {
                    if first {
                        return Err(Error::Operation("bind failed".into()));
                    }
                    Ok(())
                })
            }),
        );

        assert_eq!(fetcher.load_initial().await.unwrap(), b"original");
        let err = fetcher.update(&Default::default()).await.unwrap_err();
        assert!(err.to_string().contains("bind failed"));
        fetcher.update(&Default::default()).await.unwrap();
        fetcher.update(&Default::default()).await.unwrap();
        assert_eq!(parses.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn test_fetcher_corrupt_cache_returns_error() {
        let mut mock_vehicle = MockProviderVehicle::new();
        let mock_file = std::env::temp_dir().join(format!(
            "{}-{}",
            "mock_corrupt_cache",
            uuid::Uuid::new_v4()
        ));
        let mock_path_str = mock_file.to_str().unwrap().to_owned();

        std::fs::write(&mock_file, b"corrupted").unwrap();

        mock_vehicle.expect_path().return_const(mock_path_str.clone());
        mock_vehicle.expect_read().times(0);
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
            None::<fn(String) -> BoxFuture<'static, ClashResult<()>>>,
        );

        let error = f.load_initial().await.unwrap_err();
        assert!(error.to_string().contains("corrupted local cache"));
        assert_eq!(std::fs::read(&mock_file).unwrap(), b"corrupted");
        assert_eq!(*f.inner.hash.lock().await, None);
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

        let f = Arc::new(Fetcher::new(
            "test_future_ts".to_string(),
            Duration::from_secs(60),
            Arc::new(mock_vehicle),
            parser,
            None::<fn(String) -> BoxFuture<'static, ClashResult<()>>>,
        ));

        let res = f.load_initial().await;
        assert!(res.is_ok());
        assert_eq!(res.unwrap(), "valid content");
        let cancel = CancellationToken::new();
        let task = tokio::spawn({
            let f = f.clone();
            let cancel = cancel.clone();
            async move { f.run(cancel).await }
        });
        tokio::task::yield_now().await;
        cancel.cancel();
        task.await.unwrap();

        let _ = std::fs::remove_file(&mock_file);
    }
}
