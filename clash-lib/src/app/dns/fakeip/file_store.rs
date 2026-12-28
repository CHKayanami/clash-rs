use std::{
    collections::{HashMap, HashSet},
    mem::take,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};
#[cfg(test)]
use anyhow::bail;
use tokio::{pin, sync::mpsc, task::spawn_blocking, time::sleep};
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

use super::{InMemStore, Store};
use crate::app::profile::{FakeIpOperation, ThreadSafeCacheFile};

const FLUSH_WINDOW: Duration = Duration::from_secs(2);
const FLUSH_BATCH_SIZE: usize = 512;

enum FakeIpCommand {
    Operation(FakeIpOperation),
    Operations(Vec<FakeIpOperation>),
    DeleteBatch {
        items: Vec<(String, Option<String>)>,
    },
}

/// Event-driven background persistence worker for [`FileStore`].
///
/// Sleeps without timers when idle; when dirty operations arrive, batches them
/// for up to [`FLUSH_WINDOW`] measured from the first pending operation (or
/// flushes immediately on [`FLUSH_BATCH_SIZE`] / `DeleteBatch`) and commits via
/// `spawn_blocking`. Drains and commits remaining operations once all
/// `FileStore` senders drop.
pub struct FakeIpPersistWorker {
    file: ThreadSafeCacheFile,
    rx: mpsc::UnboundedReceiver<FakeIpCommand>,
    pending: Vec<FakeIpOperation>,
    #[cfg(test)]
    fail_writes: usize,
}

impl FakeIpPersistWorker {
    fn push_command(&mut self, command: FakeIpCommand) -> bool {
        match command {
            FakeIpCommand::Operation(op) => {
                self.pending.push(op);
                false
            }
            FakeIpCommand::Operations(ops) => {
                self.pending.extend(ops);
                false
            }
            FakeIpCommand::DeleteBatch { items } => {
                self.pending.extend(items.into_iter().map(|(ip, host_key)| {
                    FakeIpOperation::Delete { ip, host_key }
                }));
                true
            }
        }
    }

    async fn collect_batch(&mut self, retrying: bool) -> bool {
        if self.pending.is_empty() {
            let Some(first) = self.rx.recv().await else { return false };
            if self.push_command(first) {
                return true;
            }
        }
        let deadline = sleep(FLUSH_WINDOW);
        pin!(deadline);
        while retrying || self.pending.len() < FLUSH_BATCH_SIZE {
            tokio::select! {
                biased;
                _ = &mut deadline => break,
                command = self.rx.recv() => {
                    let Some(command) = command else { return false };
                    if self.push_command(command) && !retrying {
                        break;
                    }
                }
            }
        }
        true
    }

    async fn flush(&mut self) -> anyhow::Result<()> {
        #[cfg(test)]
        if self.fail_writes > 0 {
            self.fail_writes -= 1;
            bail!("injected write failure");
        }
        let file = self.file.clone();
        let mut batch = take(&mut self.pending);
        let (pending, result) = spawn_blocking(move || {
            let result = file.apply_fake_ip_batch(&batch);
            if result.is_ok() {
                batch.clear();
            } else {
                compact_failed_batch(&mut batch);
            }
            (batch, result)
        }).await?;
        self.pending = pending;
        result
    }

    pub async fn run(mut self, finish: CancellationToken) -> anyhow::Result<()> {
        let mut retrying = false;
        loop {
            tokio::select! {
                biased;
                _ = finish.cancelled() => break,
                ready = self.collect_batch(retrying) => {
                    if !ready {
                        break;
                    }
                }
            }
            retrying = match self.flush().await {
                Ok(()) => false,
                Err(err) if !self.pending.is_empty() => {
                    error!("fake-ip write failed, retrying: {err:#}");
                    true
                }
                Err(err) => return Err(err),
            };
        }

        // A connection may still retain a resolver clone. Stop accepting new
        // writes and commit everything queued before the shutdown boundary.
        self.rx.close();
        while let Some(cmd) = self.rx.recv().await {
            self.push_command(cmd);
        }
        if !self.pending.is_empty() {
            for _ in 0..2 {
                match self.flush().await {
                    Ok(()) => return Ok(()),
                    Err(err) if !self.pending.is_empty() => {
                        error!("fake-ip final write failed, retrying: {err:#}");
                        sleep(FLUSH_WINDOW).await;
                    }
                    Err(err) => return Err(err),
                }
            }
            return self.flush().await;
        }
        Ok(())
    }
}

// Only compact on failure. The two indexes can be overwritten separately:
// discard an operation only if every key it touches has a later write.
fn compact_failed_batch(batch: &mut Vec<FakeIpOperation>) {
    let mut ips = HashSet::new();
    let mut hosts = HashSet::new();
    batch.reverse();
    batch.retain(|op| {
        let (ip, host) = match op {
            FakeIpOperation::Prune { .. } => return true,
            FakeIpOperation::Put { ip, host_key, .. } => (ip, Some(host_key)),
            FakeIpOperation::Delete { ip, host_key } => (ip, host_key.as_ref()),
        };
        let new_ip = ips.insert(ip.clone());
        let new_host = host.is_some_and(|key| hosts.insert(key.clone()));
        new_ip || new_host
    });
    batch.reverse();
}

// Reconcile indexes independently: removing an obsolete host key must not
// remove an IP mapping that is still retained (and vice versa).
fn reconciliation_operations(
    host_to_ip: &HashMap<String, String>,
    ip_to_host: &HashMap<String, String>,
    desired_hosts: &HashMap<String, String>,
    desired_ips: &HashMap<String, String>,
) -> Vec<FakeIpOperation> {
    let ips: Vec<_> = ip_to_host
        .keys()
        .filter(|ip| !desired_ips.contains_key(*ip))
        .cloned()
        .collect();
    let host_keys: Vec<_> = host_to_ip
        .keys()
        .filter(|key| !desired_hosts.contains_key(*key))
        .cloned()
        .collect();
    let mut operations = Vec::new();
    if !ips.is_empty() || !host_keys.is_empty() {
        operations.push(FakeIpOperation::Prune { ips, host_keys });
    }
    for (host_key, ip) in desired_hosts {
        let Some(host) = desired_ips.get(ip) else {
            continue;
        };
        if ip_to_host.get(ip) != Some(host) || host_to_ip.get(host_key) != Some(ip) {
            operations.push(FakeIpOperation::Put {
                ip: ip.clone(),
                host: host.clone(),
                host_key: host_key.clone(),
            });
        }
    }
    operations
}

pub struct FileStore {
    cache: InMemStore,
    file: ThreadSafeCacheFile,
    tx: Option<mpsc::UnboundedSender<FakeIpCommand>>,
    // Keep persistent commands in the same order as in-memory mutations.
    mutations: parking_lot::Mutex<()>,
    initial_v4_offset: u32,
    initial_v6_offset: u128,
}

impl FileStore {
    pub fn new(
        store: ThreadSafeCacheFile,
        ipnet: ipnet::Ipv4Net,
        ipnet6: ipnet::Ipv6Net,
    ) -> anyhow::Result<Self> {
        Self::with_capacity(store, super::DEFAULT_CACHE_CAPACITY, ipnet, ipnet6)
    }

    pub fn new_async(
        store: ThreadSafeCacheFile,
        ipnet: ipnet::Ipv4Net,
        ipnet6: ipnet::Ipv6Net,
    ) -> anyhow::Result<(Self, FakeIpPersistWorker)> {
        Self::with_capacity_async(
            store,
            super::DEFAULT_CACHE_CAPACITY,
            ipnet,
            ipnet6,
        )
    }

    /// Synchronous store constructor (commits directly on each mutation without
    /// spawning background tasks).
    pub fn with_capacity(
        store: ThreadSafeCacheFile,
        capacity: usize,
        ipnet: ipnet::Ipv4Net,
        ipnet6: ipnet::Ipv6Net,
    ) -> anyhow::Result<Self> {
        let (cache, initial_v4_offset, initial_v6_offset) =
            Self::restore(&store, capacity, ipnet, ipnet6)?;

        Ok(Self {
            cache,
            mutations: parking_lot::Mutex::new(()),
            file: store,
            tx: None,
            initial_v4_offset,
            initial_v6_offset,
        })
    }

    /// Async-backed store constructor that returns an explicit
    /// [`FakeIpPersistWorker`] without spawning any task during construction.
    pub fn with_capacity_async(
        store: ThreadSafeCacheFile,
        capacity: usize,
        ipnet: ipnet::Ipv4Net,
        ipnet6: ipnet::Ipv6Net,
    ) -> anyhow::Result<(Self, FakeIpPersistWorker)> {
        let (cache, initial_v4_offset, initial_v6_offset) =
            Self::restore(&store, capacity, ipnet, ipnet6)?;
        let (tx, rx) = mpsc::unbounded_channel::<FakeIpCommand>();
        let worker = FakeIpPersistWorker {
            file: store.clone(),
            rx,
            pending: Vec::new(),
            #[cfg(test)]
            fail_writes: 0,
        };
        let file_store = Self {
            cache,
            mutations: parking_lot::Mutex::new(()),
            file: store,
            tx: Some(tx),
            initial_v4_offset,
            initial_v6_offset,
        };
        Ok((file_store, worker))
    }

    fn restore(
        store: &ThreadSafeCacheFile,
        capacity: usize,
        ipnet: ipnet::Ipv4Net,
        ipnet6: ipnet::Ipv6Net,
    ) -> anyhow::Result<(InMemStore, u32, u128)> {
        let (min_v4, max_v4) =
            super::compute_v4_range(&ipnet).unwrap_or((u32::MAX, 0));
        let (prefix_v6, prefix_len_v6, min_host_v6, max_host_v6) =
            super::compute_v6_range(&ipnet6).unwrap_or(([0; 16], 128, 1, 0));
        let mask_v6 = super::v6_prefix_mask(prefix_len_v6);
        let prefix_u128_v6 = u128::from_be_bytes(prefix_v6) & mask_v6;

        let is_valid_v4 = |v4: Ipv4Addr| -> bool {
            if v4.is_broadcast() || v4.is_multicast() {
                return false;
            }
            let u = u32::from(v4);
            u >= min_v4 && u <= max_v4
        };

        let is_valid_v6 = |v6: Ipv6Addr| -> bool {
            if v6.is_multicast() {
                return false;
            }
            let u = u128::from(v6);
            if u & mask_v6 != prefix_u128_v6 {
                return false;
            }
            let host_id = u & !mask_v6;
            host_id >= min_host_v6 && host_id <= max_host_v6
        };

        let (host_to_ip, ip_to_host) = store.get_fake_ip_tables()?;
        let (v4_capacity, v6_capacity) = super::cache_capacities(
            capacity,
            max_v4.checked_sub(min_v4).map_or(0, |n| u128::from(n) + 1),
            max_host_v6
                .checked_sub(min_host_v6)
                .map_or(0, |n| n.saturating_add(1)),
        );
        let cache = InMemStore::with_capacities(v4_capacity, v6_capacity);

        let mut max_v4_offset: Option<u32> = None;
        let mut max_v6_offset: Option<u128> = None;
        let is_valid = |ip: IpAddr| match ip {
            IpAddr::V4(ip) => is_valid_v4(ip),
            IpAddr::V6(ip) => is_valid_v6(ip),
        };
        // Normalize legacy host entries first, then let the IP index win
        // conflicts, as in the previous two-pass restore.
        let mut candidates: HashMap<IpAddr, (&str, bool)> = HashMap::new();
        for (host_key, ip_str) in &host_to_ip {
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                continue;
            };
            if !is_valid(ip) {
                continue;
            }
            let host = if let Some(host) = host_key.strip_suffix("#v4") {
                if !ip.is_ipv4() {
                    continue;
                }
                host
            } else if let Some(host) = host_key.strip_suffix("#v6") {
                if !ip.is_ipv6() {
                    continue;
                }
                host
            } else {
                host_key.as_str()
            };
            candidates.insert(ip, (host, false));
        }
        for (ip_str, host) in &ip_to_host {
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                continue;
            };
            if !is_valid(ip) {
                continue;
            }
            match ip {
                IpAddr::V4(ip) => {
                    let offset = u32::from(ip) - min_v4;
                    max_v4_offset =
                        Some(max_v4_offset.map_or(offset, |m| m.max(offset)));
                }
                IpAddr::V6(ip) => {
                    let offset = (u128::from(ip) & !mask_v6) - min_host_v6;
                    max_v6_offset =
                        Some(max_v6_offset.map_or(offset, |m| m.max(offset)));
                }
            }
            candidates.insert(ip, (host, true));
        }
        let mut desired_hosts = HashMap::new();
        let mut desired_ips = HashMap::new();
        let mut v4_count = 0;
        let mut v6_count = 0;
        // Choose retained mappings before populating the cache, so restoration
        // never triggers runtime batch eviction. Prefer authoritative IP entries.
        for authoritative in [true, false] {
            for (&ip, &(host, from_ip_table)) in &candidates {
                if from_ip_table != authoritative {
                    continue;
                }
                let (count, capacity) = if ip.is_ipv4() {
                    (&mut v4_count, v4_capacity)
                } else {
                    (&mut v6_count, v6_capacity)
                };
                if *count >= capacity {
                    continue;
                }
                let host_key = Self::make_host_key(host, ip.is_ipv6());
                if desired_hosts.contains_key(&host_key) {
                    continue;
                }
                cache.put_with_evictions(ip, host);
                let ip_str = ip.to_string();
                desired_hosts.insert(host_key, ip_str.clone());
                desired_ips.insert(ip_str, host.to_owned());
                *count += 1;
            }
        }
        let valid_count = v4_count + v6_count;
        let initial_pending = reconciliation_operations(
            &host_to_ip,
            &ip_to_host,
            &desired_hosts,
            &desired_ips,
        );
        // Release startup snapshots before spawning the worker.
        drop(candidates);
        drop(host_to_ip);
        drop(ip_to_host);
        drop(desired_hosts);
        drop(desired_ips);
        store.apply_fake_ip_batch(&initial_pending)?;
        info!("loaded {} fake-ip entries from cache file", valid_count);

        let pool_size_v4 = (max_v4 - min_v4).saturating_add(1);
        let initial_v4_offset = if pool_size_v4 > 0 {
            max_v4_offset.map(|o| (o + 1) % pool_size_v4).unwrap_or(0)
        } else {
            0
        };

        let pool_size_v6 = (max_host_v6 - min_host_v6).saturating_add(1);
        let initial_v6_offset = if pool_size_v6 > 0 {
            max_v6_offset.map(|o| (o + 1) % pool_size_v6).unwrap_or(0)
        } else {
            0
        };

        Ok((cache, initial_v4_offset, initial_v6_offset))
    }

    fn submit_operation(&self, operation: FakeIpOperation) {
        if let Some(tx) = &self.tx {
            if let Err(e) = tx.send(FakeIpCommand::Operation(operation)) {
                error!("fake-ip persistence worker unavailable: {}", e);
            }
        } else if let Err(err) = self.file.apply_fake_ip_batch(&[operation]) {
            error!("failed to persist fake-ip operation: {err:#}");
        }
    }

    fn submit(&self, operations: Vec<FakeIpOperation>) {
        if let Some(tx) = &self.tx {
            if let Err(e) = tx.send(FakeIpCommand::Operations(operations)) {
                error!("fake-ip persistence worker unavailable: {}", e);
            }
        } else if let Err(err) = self.file.apply_fake_ip_batch(&operations) {
            error!("failed to persist fake-ip operations: {err:#}");
        }
    }

    fn put(&self, ip: IpAddr, host: &str) {
        let _mutation = self.mutations.lock();
        let (retained, removed) = self.cache.put_with_evictions(ip, host);
        let put = retained.then(|| FakeIpOperation::Put {
            ip: ip.to_string(),
            host: host.to_owned(),
            host_key: Self::make_host_key(host, ip.is_ipv6()),
        });
        if removed.is_empty() {
            if let Some(put) = put {
                self.submit_operation(put);
            }
            return;
        }
        let mut operations: Vec<_> = removed
            .into_iter()
            .map(|(ip, host)| FakeIpOperation::Delete {
                ip: ip.to_string(),
                host_key: Some(Self::make_host_key(&host, ip.is_ipv6())),
            })
            .collect();
        operations.extend(put);
        self.submit(operations);
    }

    fn make_host_key(host: &str, is_v6: bool) -> String {
        if is_v6 {
            format!("{}#v6", host)
        } else {
            format!("{}#v4", host)
        }
    }
}

impl Store for FileStore {
    fn get_by_host(&self, host: &str) -> Option<IpAddr> {
        self.cache.get_by_host(host)
    }

    fn get_v6_by_host(&self, host: &str) -> Option<IpAddr> {
        self.cache.get_v6_by_host(host)
    }

    fn get_by_ip(&self, ip: IpAddr) -> Option<String> {
        self.cache.get_by_ip(ip)
    }

    fn put_by_ip(&self, ip: IpAddr, host: &str) {
        self.put(ip, host);
    }

    #[cfg(test)]
    fn del_by_ip(&self, ip: IpAddr) {
        let _mutation = self.mutations.lock();
        let host = self.cache.get_by_ip(ip);
        self.cache.del_by_ip(ip);

        let host_key = host
            .as_deref()
            .map(|h| Self::make_host_key(h, ip.is_ipv6()));

        self.submit_operation(FakeIpOperation::Delete {
            ip: ip.to_string(),
            host_key,
        });
    }

    fn evict_batch(&self, ip: IpAddr) -> Option<IpAddr> {
        let _mutation = self.mutations.lock();
        let removed = self.cache.evict_with_entries(ip);
        let victim = removed.first().map(|(ip, _)| *ip);
        if !removed.is_empty() {
            self.submit(
                removed
                    .into_iter()
                    .map(|(ip, host)| FakeIpOperation::Delete {
                        ip: ip.to_string(),
                        host_key: Some(Self::make_host_key(&host, ip.is_ipv6())),
                    })
                    .collect(),
            );
        }
        victim
    }

    fn exist(&self, ip: IpAddr) -> bool {
        self.cache.exist(ip)
    }

    fn copy_to(&self, #[allow(unused)] store: &dyn Store) {
        // NO-OP
    }

    fn search_by_wildcard_limited(
        &self,
        pattern: &str,
        limit: usize,
    ) -> (usize, Vec<(IpAddr, String)>) {
        self.cache.search_by_wildcard_limited(pattern, limit)
    }

    fn del_by_wildcard(&self, pattern: &str) -> usize {
        let _mutation = self.mutations.lock();
        let pattern = pattern.trim();
        let items = self.cache.take_by_wildcard(pattern);

        if items.is_empty() {
            return 0;
        }

        let count = items.len();
        let mut deletes = Vec::with_capacity(count);

        for (ip, host) in items {
            let host_key = Self::make_host_key(&host, ip.is_ipv6());
            deletes.push((ip.to_string(), Some(host_key)));
        }

        if let Some(tx) = &self.tx {
            if let Err(e) = tx.send(FakeIpCommand::DeleteBatch { items: deletes }) {
                error!(
                    "failed to send fakeip delete batch to background worker: {}",
                    e
                );
            }
        } else {
            self.submit(deletes.into_iter()
                .map(|(ip, host_key)| FakeIpOperation::Delete { ip, host_key })
                .collect());
        }

        count
    }

    fn initial_offset_v4(&self, _min: u32, _max: u32) -> u32 {
        self.initial_v4_offset
    }

    fn initial_offset_v6(
        &self,
        _prefix: &[u8; 16],
        _prefix_len: u8,
        _min_host: u128,
        _max_host: u128,
    ) -> u128 {
        self.initial_v6_offset
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::poll;
    use tempfile::{TempDir, tempdir};
    use tokio::time::{Instant, advance};

    fn worker_fixture() -> (TempDir, FileStore, FakeIpPersistWorker) {
        let dir = tempdir().unwrap();
        let file = ThreadSafeCacheFile::new(
            dir.path().join("worker.db").to_str().unwrap(), true,
        ).unwrap();
        let (store, worker) = FileStore::new_async(
            file, "198.18.0.0/16".parse().unwrap(), "fc00::/64".parse().unwrap(),
        ).unwrap();
        (dir, store, worker)
    }

    #[tokio::test(start_paused = true)]
    async fn batch_window_starts_on_first_write_and_never_slides() {
        let (_dir, store, mut worker) = worker_fixture();
        let mut batch = Box::pin(worker.collect_batch(false));
        assert!(poll!(&mut batch).is_pending());
        advance(FLUSH_WINDOW).await;
        store.put_by_ip("198.18.0.2".parse().unwrap(), "one.example");
        assert!(poll!(&mut batch).is_pending());
        advance(FLUSH_WINDOW / 2).await;
        store.put_by_ip("198.18.0.3".parse().unwrap(), "two.example");
        assert!(poll!(&mut batch).is_pending());
        advance(FLUSH_WINDOW / 2).await;
        assert!(poll!(&mut batch).is_ready());
        drop(batch);
        assert_eq!(worker.pending.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn initial_pending_starts_timer_and_full_batch_flushes_immediately() {
        let (_dir, store, mut worker) = worker_fixture();
        let delete = || FakeIpOperation::Delete {
            ip: "198.18.0.2".into(), host_key: None,
        };
        worker.pending.push(delete());
        let start = Instant::now();
        assert!(worker.collect_batch(false).await);
        assert_eq!(start.elapsed(), FLUSH_WINDOW);
        store.submit((1..FLUSH_BATCH_SIZE).map(|_| delete()).collect());
        assert!(worker.collect_batch(false).await);
        assert_eq!(worker.pending.len(), FLUSH_BATCH_SIZE);
        assert_eq!(start.elapsed(), FLUSH_WINDOW);
    }

    #[tokio::test]
    async fn finish_drains_commands_with_a_live_sender() {
        let (_dir, store, worker) = worker_fixture();
        let finish = CancellationToken::new();
        store.put_by_ip("198.18.0.2".parse().unwrap(), "queued.example");
        finish.cancel();
        worker.run(finish).await.unwrap();
        assert_eq!(store.file.get_fake_ip("queued.example#v4").as_deref(), Some("198.18.0.2"));
    }

    #[test]
    fn reconciliation_leaves_unchanged_mappings_and_repairs_only_differences() {
        let hosts = HashMap::from([
            ("stable.com#v4".into(), "198.18.0.2".into()),
            ("stable.com".into(), "198.18.0.2".into()),
            ("legacy.com".into(), "198.18.0.3".into()),
        ]);
        let ips = HashMap::from([("198.18.0.2".into(), "stable.com".into())]);
        let desired_hosts = HashMap::from([
            ("stable.com#v4".into(), "198.18.0.2".into()),
            ("legacy.com#v4".into(), "198.18.0.3".into()),
        ]);
        let desired_ips = HashMap::from([
            ("198.18.0.2".into(), "stable.com".into()),
            ("198.18.0.3".into(), "legacy.com".into()),
        ]);
        assert!(
            reconciliation_operations(
                &desired_hosts,
                &desired_ips,
                &desired_hosts,
                &desired_ips,
            )
            .is_empty()
        );
        let operations =
            reconciliation_operations(&hosts, &ips, &desired_hosts, &desired_ips);
        assert_eq!(operations.len(), 2);
        match &operations[0] {
            FakeIpOperation::Prune { ips, host_keys } => {
                assert!(ips.is_empty());
                assert_eq!(host_keys.len(), 2);
                assert!(host_keys.iter().any(|key| key == "stable.com"));
                assert!(host_keys.iter().any(|key| key == "legacy.com"));
            }
            _ => panic!("expected independent index pruning"),
        }
        assert!(
            matches!(&operations[1], FakeIpOperation::Put { host, .. } if host == "legacy.com")
        );
    }

    #[test]
    fn restore_repairs_conflicting_indexes_and_noncanonical_ipv6() {
        let dir = tempfile::tempdir().unwrap();
        let file = ThreadSafeCacheFile::new(
            dir.path().join("conflicts.db").to_str().unwrap(),
            true,
        )
        .unwrap();
        file.set_ip_to_host("198.18.0.2", "winner.com");
        file.set_host_to_ip("wrong.com#v4", "198.18.0.2");
        file.set_host_to_ip("winner.com#v4", "198.18.0.3");
        file.set_host_to_ip("winner.com", "198.18.0.2");
        file.set_host_to_ip("fallback.com#v4", "198.18.0.4");
        file.set_ip_to_host("fc00:0:0:0:0:0:0:2", "v6.com");
        file.set_host_to_ip("v6.com#v6", "fc00:0:0:0:0:0:0:2");
        file.set_host_to_ip("bad-family.com#v6", "198.18.0.5");
        let store = FileStore::new(
            file.clone(),
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(
            store.get_by_host("winner.com"),
            Some("198.18.0.2".parse().unwrap())
        );
        assert_eq!(
            store.get_by_host("fallback.com"),
            Some("198.18.0.4".parse().unwrap())
        );
        assert_eq!(store.get_by_host("wrong.com"), None);
        assert_eq!(store.get_by_host("bad-family.com"), None);
        assert!(!store.exist("198.18.0.3".parse().unwrap()));
        let (hosts, ips) = file.get_fake_ip_tables().unwrap();
        assert_eq!(hosts.len(), 3);
        assert_eq!(ips.len(), 3);
        assert_eq!(hosts.get("v6.com#v6").map(String::as_str), Some("fc00::2"));
        assert!(!ips.contains_key("fc00:0:0:0:0:0:0:2"));
        for (ip, host) in ips {
            let address: IpAddr = ip.parse().unwrap();
            assert_eq!(
                hosts.get(&FileStore::make_host_key(&host, address.is_ipv6())),
                Some(&ip)
            );
            assert_eq!(store.get_by_ip(address), Some(host));
        }
    }

    #[test]
    fn restore_fills_capacity_without_runtime_batch_eviction() {
        let dir = tempfile::tempdir().unwrap();
        let file = ThreadSafeCacheFile::new(
            dir.path().join("full-restore.db").to_str().unwrap(),
            true,
        )
        .unwrap();
        let puts: Vec<_> = (2..=22)
            .map(|i| FakeIpOperation::Put {
                ip: format!("198.18.0.{i}"),
                host: format!("{i}.com"),
                host_key: format!("{i}.com#v4"),
            })
            .collect();
        file.apply_fake_ip_batch(&puts).unwrap();
        let store = FileStore::with_capacity(
            file.clone(),
            40,
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(store.search_by_wildcard_limited("*", 0).0, 20);
        let (hosts, ips) = file.get_fake_ip_tables().unwrap();
        assert_eq!(hosts.len(), 20);
        assert_eq!(ips.len(), 20);
    }

    #[tokio::test(start_paused = true)]
    async fn final_flush_stops_after_three_failed_attempts() {
        let (_dir, store, mut worker) = worker_fixture();
        store.put_by_ip("198.18.0.2".parse().unwrap(), "retry.example");
        worker.fail_writes = 3;
        let finish = CancellationToken::new();
        finish.cancel();
        let started = Instant::now();
        let err = worker.run(finish).await.unwrap_err();
        assert_eq!(err.to_string(), "injected write failure");
        assert_eq!(started.elapsed(), FLUSH_WINDOW * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn final_flush_stops_as_soon_as_retry_succeeds() {
        let (_dir, store, mut worker) = worker_fixture();
        store.put_by_ip("198.18.0.2".parse().unwrap(), "retry.example");
        worker.fail_writes = 1;
        let finish = CancellationToken::new();
        finish.cancel();
        let started = Instant::now();
        worker.run(finish).await.unwrap();
        assert_eq!(started.elapsed(), FLUSH_WINDOW);
        assert_eq!(store.file.get_fake_ip("retry.example#v4").as_deref(), Some("198.18.0.2"));
    }

    #[test]
    fn failed_batch_keeps_independent_host_and_ip_writes() {
        let put = |ip: &str, host: &str| FakeIpOperation::Put {
            ip: ip.into(), host: host.into(), host_key: format!("{host}#v4"),
        };
        let mut ops = vec![
            put("198.18.0.1", "one"), put("198.18.0.1", "two"),
            put("198.18.0.1", "two"), put("198.18.0.2", "two"),
        ];
        compact_failed_batch(&mut ops);
        assert_eq!(ops.len(), 3);
        assert!(matches!(&ops[0], FakeIpOperation::Put { host, .. } if host == "one"));
        assert!(matches!(&ops[1], FakeIpOperation::Put { ip, .. } if ip == "198.18.0.1"));
        assert!(matches!(&ops[2], FakeIpOperation::Put { ip, .. } if ip == "198.18.0.2"));
    }

    #[test]
    fn restore_prunes_history_to_family_budgets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bounded.db");
        let file = ThreadSafeCacheFile::new(path.to_str().unwrap(), true).unwrap();
        let mut puts = Vec::new();
        for i in 2..=7 {
            for (ip, host, suffix) in [
                (format!("198.18.0.{i}"), format!("v4-{i}.com"), "v4"),
                (format!("fc00::{i}"), format!("v6-{i}.com"), "v6"),
            ] {
                puts.push(FakeIpOperation::Put {
                    ip,
                    host_key: format!("{host}#{suffix}"),
                    host,
                });
            }
        }
        file.apply_fake_ip_batch(&puts).unwrap();
        let store = FileStore::with_capacity(
            file.clone(),
            4,
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        )
        .unwrap();
        let (count, entries) = store.search_by_wildcard_limited("*", usize::MAX);
        assert_eq!(count, 4);
        assert_eq!(entries.iter().filter(|(ip, _)| ip.is_ipv4()).count(), 2);
        assert_eq!(entries.iter().filter(|(ip, _)| ip.is_ipv6()).count(), 2);
        let (hosts, ips) = file.get_fake_ip_tables().unwrap();
        assert_eq!(hosts.len(), 4);
        assert_eq!(ips.len(), 4);
        for (ip, host) in &entries {
            assert_eq!(
                file.get_fake_ip(&ip.to_string()).as_deref(),
                Some(host.as_str())
            );
            assert_eq!(
                file.get_fake_ip(&FileStore::make_host_key(host, ip.is_ipv6()))
                    .as_deref(),
                Some(ip.to_string().as_str())
            );
        }
        drop(store);
        drop(file);
        let file = ThreadSafeCacheFile::new(path.to_str().unwrap(), true).unwrap();
        let reloaded = FileStore::with_capacity(
            file,
            4,
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(reloaded.search_by_wildcard_limited("*", 0).0, 4);
        for (ip, host) in entries {
            assert_eq!(reloaded.get_by_ip(ip), Some(host));
        }
    }

    #[test]
    fn legacy_host_only_history_is_normalized_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let file = ThreadSafeCacheFile::new(
            dir.path().join("legacy-capacity.db").to_str().unwrap(),
            true,
        )
        .unwrap();
        for i in 2..=7 {
            file.set_host_to_ip(
                &format!("legacy-{i}.com"),
                &format!("198.18.0.{i}"),
            );
        }
        let store = FileStore::with_capacity(
            file.clone(),
            4,
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        )
        .unwrap();
        let (count, retained) = store.search_by_wildcard_limited("*", usize::MAX);
        assert_eq!(count, 2);
        let (hosts, ips) = file.get_fake_ip_tables().unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(ips.len(), 2);
        assert!(hosts.keys().all(|key| key.ends_with("#v4")));
        for (ip, host) in retained {
            assert_eq!(store.get_by_host(&host), Some(ip));
            assert_eq!(
                file.get_fake_ip(&ip.to_string()).as_deref(),
                Some(host.as_str())
            );
        }
    }

    #[test]
    fn batch_eviction_is_persisted_and_stays_evicted_after_restore() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("batch-eviction.db");
        let file = ThreadSafeCacheFile::new(path.to_str().unwrap(), true).unwrap();
        let v4_net = "198.18.0.0/16".parse().unwrap();
        let v6_net = "fc00::/64".parse().unwrap();
        let store =
            FileStore::with_capacity(file.clone(), 40, v4_net, v6_net).unwrap();
        // Insert in a known order instead of relying on database restore order.
        for i in 2..=21 {
            store.put_by_ip(
                format!("198.18.0.{i}").parse().unwrap(),
                &format!("{i}.com"),
            );
        }
        store.put_by_ip("fc00::2".parse().unwrap(), "v6.com");
        store.put_by_ip("198.18.0.22".parse().unwrap(), "new.com");
        for i in 2..=3 {
            assert_eq!(file.get_fake_ip(&format!("198.18.0.{i}")), None);
            assert_eq!(file.get_fake_ip(&format!("{i}.com#v4")), None);
        }
        let (hosts, ips) = file.get_fake_ip_tables().unwrap();
        assert_eq!(hosts.len(), 20); // 19 IPv4 + 1 IPv6
        assert_eq!(ips.len(), 20);
        assert_eq!(store.search_by_wildcard_limited("*", 0).0, 20);
        drop(store);
        drop(file);
        let file = ThreadSafeCacheFile::new(path.to_str().unwrap(), true).unwrap();
        let reloaded = FileStore::with_capacity(file, 40, v4_net, v6_net).unwrap();
        assert_eq!(reloaded.search_by_wildcard_limited("*", 0).0, 20);
        assert_eq!(reloaded.get_by_host("2.com"), None);
        assert_eq!(reloaded.get_by_host("3.com"), None);
        assert_eq!(
            reloaded.get_by_host("new.com").unwrap().to_string(),
            "198.18.0.22"
        );
        assert_eq!(
            reloaded.get_v6_by_host("v6.com").unwrap().to_string(),
            "fc00::2"
        );
        // The explicit eviction path used by an exhausted IP pool must also
        // remove every selected mapping from both persistent indexes.
        let (_, before) = reloaded.search_by_wildcard_limited("*", usize::MAX);
        let victim = reloaded.evict_batch("198.18.0.2".parse().unwrap()).unwrap();
        assert!(!reloaded.exist(victim));
        let removed: Vec<_> = before
            .into_iter()
            .filter(|(ip, _)| !reloaded.exist(*ip))
            .collect();
        assert_eq!(removed.len(), 2);
        for (ip, host) in removed {
            assert_eq!(reloaded.file.get_fake_ip(&ip.to_string()), None);
            assert_eq!(
                reloaded
                    .file
                    .get_fake_ip(&FileStore::make_host_key(&host, false)),
                None
            );
        }
        assert_eq!(reloaded.file.get_fake_ip_tables().unwrap().0.len(), 18);
        assert_eq!(
            reloaded.get_v6_by_host("v6.com").unwrap().to_string(),
            "fc00::2"
        );
    }

    #[test]
    fn runtime_eviction_removes_both_persisted_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let file = ThreadSafeCacheFile::new(
            dir.path().join("eviction.db").to_str().unwrap(),
            true,
        )
        .unwrap();
        let store = FileStore::with_capacity(
            file.clone(),
            2,
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        )
        .unwrap();
        let first: IpAddr = "198.18.0.2".parse().unwrap();
        let second: IpAddr = "198.18.0.3".parse().unwrap();
        let v6: IpAddr = "fc00::2".parse().unwrap();
        store.put_by_ip(v6, "same.com");
        store.put_by_ip(first, "same.com");
        store.put_by_ip(second, "next.com");
        assert!(!store.exist(first));
        assert_eq!(file.get_fake_ip(&first.to_string()), None);
        assert_eq!(file.get_fake_ip("same.com#v4"), None);
        assert_eq!(file.get_fake_ip("same.com#v6").as_deref(), Some("fc00::2"));
        store.put_by_ip(second, "renamed.com");
        assert_eq!(file.get_fake_ip("next.com#v4"), None);
        assert_eq!(
            file.get_fake_ip("renamed.com#v4").as_deref(),
            Some("198.18.0.3")
        );
        let (hosts, ips) = file.get_fake_ip_tables().unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(ips.len(), 2);
    }

    #[tokio::test]
    async fn queued_evictions_are_persisted_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let file = ThreadSafeCacheFile::new(
            dir.path().join("async-eviction.db").to_str().unwrap(),
            true,
        )
        .unwrap();
        let (store, worker) = FileStore::with_capacity_async(
            file.clone(),
            2,
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        )
        .unwrap();
        let worker_task = tokio::spawn(worker.run(CancellationToken::new()));
        store.put_by_ip("198.18.0.2".parse().unwrap(), "old.com");
        store.put_by_ip("198.18.0.3".parse().unwrap(), "new.com");
        store.put_by_ip("fc00::2".parse().unwrap(), "v6.com");
        assert_eq!(store.del_by_wildcard("v6.com"), 1); // triggers flush
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if file.get_fake_ip("new.com#v4").is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        drop(store);
        worker_task.await.unwrap().unwrap();
        let (hosts, ips) = file.get_fake_ip_tables().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(ips.len(), 1);
        assert_eq!(file.get_fake_ip("old.com#v4"), None);
        assert_eq!(file.get_fake_ip("198.18.0.3").as_deref(), Some("new.com"));
    }
}
