use std::{
    collections::HashMap,
    net::{self, IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use parking_lot::Mutex;
use tracing::debug;

use crate::{
    Error,
    app::{
        dns::filters::DomainFilter, profile::ThreadSafeCacheFile,
        router::ThreadSafeRuleProvider,
    },
    config::def::FakeIpFilterMode,
};

use enum_dispatch::enum_dispatch;

mod file_store;
mod mem_store;

pub use file_store::{FakeIpPersistWorker, FileStore};
pub use mem_store::InMemStore;

const DEFAULT_CACHE_CAPACITY: usize = 20_000;

#[enum_dispatch]
pub trait Store: Sync + Send {
    fn get_by_host(&self, host: &str) -> Option<net::IpAddr>;
    fn get_v6_by_host(&self, host: &str) -> Option<net::IpAddr>;

    fn get_by_ip(&self, ip: net::IpAddr) -> Option<String>;
    fn put_by_ip(&self, ip: net::IpAddr, host: &str);
    #[cfg(test)]
    fn del_by_ip(&self, ip: net::IpAddr);
    /// Evict a batch from the given address family, returning an IP to reuse.
    fn evict_batch(&self, ip: net::IpAddr) -> Option<net::IpAddr>;
    fn exist(&self, ip: net::IpAddr) -> bool;
    fn copy_to(&self, store: &dyn Store);
    fn search_by_wildcard_limited(
        &self,
        pattern: &str,
        limit: usize,
    ) -> (usize, Vec<(net::IpAddr, String)>);
    fn del_by_wildcard(&self, pattern: &str) -> usize;

    fn initial_offset_v4(&self, _min: u32, _max: u32) -> u32 {
        0
    }
    fn initial_offset_v6(
        &self,
        _prefix: &[u8; 16],
        _prefix_len: u8,
        _min_host: u128,
        _max_host: u128,
    ) -> u128 {
        0
    }
}

#[enum_dispatch(Store)]
pub enum FakeStore {
    Memory(InMemStore),
    File(FileStore),
}

pub struct Opts {
    pub ipnet: ipnet::Ipv4Net,
    pub ipnet6: ipnet::Ipv6Net,
    pub domain_filter: Option<DomainFilter>,
    pub filter_mode: FakeIpFilterMode,
    pub cache_file: Option<ThreadSafeCacheFile>,
    pub store: Option<FakeStore>,
}

pub(crate) fn compute_v4_range(ipnet: &ipnet::Ipv4Net) -> Result<(u32, u32), Error> {
    let prefix_len = ipnet.prefix_len();
    if prefix_len > 30 {
        return Err(Error::InvalidConfig(format!(
            "fake ip range {} is too small, need /30 or wider",
            ipnet
        )));
    }
    let host_bits = 32 - prefix_len;
    let total: u32 = if host_bits >= 32 {
        u32::MAX - 2
    } else {
        (1u32 << host_bits) - 2
    };
    let min = u32::from(ipnet.network()).saturating_add(2);
    let max = min.saturating_add(total - 1);
    Ok((min, max))
}

pub(crate) fn compute_v6_range(
    ipnet6: &ipnet::Ipv6Net,
) -> Result<([u8; 16], u8, u128, u128), Error> {
    let prefix_len6 = ipnet6.prefix_len();
    if prefix_len6 > 126 {
        return Err(Error::InvalidConfig(format!(
            "fake ipv6 range {} is too small, need /126 or wider",
            ipnet6
        )));
    }
    let host_bits = 128 - prefix_len6;
    let max_host = if host_bits >= 128 {
        u128::MAX - 2
    } else {
        (1u128 << host_bits) - 2
    };
    let prefix = ipnet6.network().octets();
    let min_host = 1;
    Ok((prefix, prefix_len6, min_host, max_host))
}

pub(crate) fn v6_prefix_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// Split a total mapping budget without expanding it for large address pools.
pub(crate) fn cache_capacities(
    total: usize,
    v4_addresses: u128,
    v6_addresses: u128,
) -> (usize, usize) {
    let total = if total == 0 { 1000 } else { total };
    let v4 = (total / 2 + total % 2) as u128;
    let v6 = (total / 2) as u128;
    (v4.min(v4_addresses) as usize, v6.min(v6_addresses) as usize)
}

pub type ThreadSafeFakeDns = Arc<FakeDns>;

pub struct FakePoolV4 {
    pub min: u32,
    pub max: u32,
    pub offset: Mutex<u32>,
}

pub struct FakePoolV6 {
    pub prefix: [u8; 16],
    pub prefix_len: u8,
    pub min_host: u128,
    pub max_host: u128,
    pub offset: Mutex<u128>,
}

pub struct FakeDns {
    v4_pool: Option<FakePoolV4>,
    v6_pool: Option<FakePoolV6>,
    domain_filter: Option<DomainFilter>,
    filter_mode: FakeIpFilterMode,
    store: FakeStore,
    /// Memoized `should_skip` verdicts. Covers both static `fake-ip-filter`
    /// entries and `rule-set:` matches; cleared wholesale whenever one of the
    /// bound rule-sets reloads (see [`FakeDns::add_rule_set`]).
    skip_cache: Arc<quick_cache::sync::Cache<String, bool>>,
}

impl Opts {
    #[allow(dead_code)]
    pub fn new(ipnet: ipnet::Ipv4Net, ipnet6: ipnet::Ipv6Net) -> Self {
        Self {
            ipnet,
            ipnet6,
            domain_filter: None,
            filter_mode: FakeIpFilterMode::Blacklist,
            cache_file: None,
            store: None,
        }
    }
}

impl FakeDns {
    #[cfg(test)]
    pub fn new(mut opt: Opts) -> Result<Self, Error> {
        if opt.store.is_none() && let Some(file) = opt.cache_file.take() {
            // Restore can prune persisted mappings. Validate both ranges first.
            compute_v4_range(&opt.ipnet)?;
            compute_v6_range(&opt.ipnet6)?;
            let store = FileStore::new(file, opt.ipnet, opt.ipnet6)
                .map_err(|e| Error::ProfileError(format!("restore fake-ip cache: {e:#}")))?;
            opt.store = Some(FakeStore::File(store));
        }
        Self::build(opt).map(|(dns, _)| dns)
    }

    pub(super) fn build(
        opt: Opts,
    ) -> Result<(Self, Option<FakeIpPersistWorker>), Error> {
        let mut persistence = None;
        let (min, max) = compute_v4_range(&opt.ipnet)?;
        let (prefix, prefix_len6, min_host, max_host) =
            compute_v6_range(&opt.ipnet6)?;
        let (v4_capacity, v6_capacity) = cache_capacities(
            DEFAULT_CACHE_CAPACITY,
            u128::from(max) - u128::from(min) + 1,
            max_host - min_host + 1,
        );
        let store = match (opt.store, opt.cache_file) {
            (Some(store), _) => store,
            (None, Some(file)) => {
                let (store, worker) = FileStore::new_async(file, opt.ipnet, opt.ipnet6)
                    .map_err(|e| Error::ProfileError(format!("restore fake-ip cache: {e:#}")))?;
                persistence = Some(worker);
                FakeStore::File(store)
            }
            (None, None) => FakeStore::Memory(InMemStore::with_capacities(
                v4_capacity, v6_capacity,
            )),
        };

        let initial_offset_v4 = store.initial_offset_v4(min, max);
        let v4_pool = Some(FakePoolV4 {
            min,
            max,
            offset: Mutex::new(initial_offset_v4),
        });

        let initial_offset_v6 =
            store.initial_offset_v6(&prefix, prefix_len6, min_host, max_host);
        let v6_pool = Some(FakePoolV6 {
            prefix,
            prefix_len: prefix_len6,
            min_host,
            max_host,
            offset: Mutex::new(initial_offset_v6),
        });

        Ok((Self {
            v4_pool,
            v6_pool,
            domain_filter: opt.domain_filter,
            filter_mode: opt.filter_mode,
            store,
            skip_cache: Arc::new(quick_cache::sync::Cache::new(1000)),
        }, persistence))
    }

    pub fn lookup(&self, host: &str) -> net::IpAddr {
        if let Some(ip) = self.store.get_by_host(host) {
            return ip;
        }

        let ip = self.get(host);
        ip
    }

    pub fn lookupv6(&self, host: &str) -> net::IpAddr {
        if let Some(ip) = self.store.get_v6_by_host(host) {
            return ip;
        }

        let ip = self.getv6(host);
        ip
    }

    pub fn reverse_lookup(&self, ip: net::IpAddr) -> Option<String> {
        self.store.get_by_ip(ip)
    }

    pub fn search_cache_limited(
        &self,
        pattern: &str,
        limit: usize,
    ) -> (usize, Vec<(net::IpAddr, String)>) {
        self.store.search_by_wildcard_limited(pattern.trim(), limit)
    }

    #[cfg(test)]
    pub fn search_cache(&self, pattern: &str) -> Vec<(net::IpAddr, String)> {
        self.search_cache_limited(pattern, usize::MAX).1
    }

    pub fn delete_cache(&self, pattern: &str) -> usize {
        let pattern = pattern.trim();
        if pattern != "*" {
            return self.store.del_by_wildcard(pattern);
        }
        // Match allocation lock ordering: IPv4 before IPv6.
        let mut v4_offset = self.v4_pool.as_ref().map(|pool| pool.offset.lock());
        let mut v6_offset = self.v6_pool.as_ref().map(|pool| pool.offset.lock());
        let deleted = self.store.del_by_wildcard(pattern);
        if let Some(offset) = v4_offset.as_deref_mut() {
            *offset = 0;
        }
        if let Some(offset) = v6_offset.as_deref_mut() {
            *offset = 0;
        }
        deleted
    }

    pub async fn add_rule_set(
        &self,
        rp_map: &HashMap<String, ThreadSafeRuleProvider>,
    ) {
        if let Some(filter) = &self.domain_filter {
            if let Some(providers) = filter.add_rule_set(rp_map) {
                // Subscribe before publishing the providers, so no query can be
                // served from a cache that isn't wired for invalidation yet.
                //
                // `Arc<quick_cache>` handles are cheap to clone and share one backing
                // store, so the callback carries a handle rather than a
                // back-reference to `FakeDns` — no reference cycle, and nothing
                // here keeps the resolver alive.
                for rp in providers.iter().filter_map(|rp| rp.upgrade()) {
                    let cache = self.skip_cache.clone();
                    let name = rp.name().to_owned();
                    rp.on_change(Arc::new(move || {
                        debug!(
                            "rule-set {} reloaded, clearing fake-ip skip cache",
                            name
                        );
                        cache.clear();
                    }));
                }

                // Verdicts computed before the rule-sets were bound assumed there
                // were none; drop them.
                self.skip_cache.clear();
            }
        }
    }

    pub fn should_skip(&self, domain: &str) -> bool {
        if let Some(cached) = self.skip_cache.get(domain) {
            return cached;
        }

        let verdict = self.compute_should_skip(domain);
        self.skip_cache.insert(domain.to_owned(), verdict);
        verdict
    }

    /// Uncached `should_skip`. Every exit here must be invalidated by something
    /// — the static trie is fixed for the process lifetime, and rule-set
    /// matches are covered by the `on_change` subscription installed in
    /// [`FakeDns::add_rule_set`].
    fn compute_should_skip(&self, domain: &str) -> bool {
        let matched = if let Some(filter) = &self.domain_filter {
            filter.apply(domain)
        } else {
            false
        };
        match self.filter_mode {
            FakeIpFilterMode::Blacklist => matched,
            FakeIpFilterMode::Whitelist => !matched,
        }
    }

    #[allow(dead_code)]
    pub fn exist(&self, ip: net::IpAddr) -> bool {
        self.store.exist(ip)
    }

    pub fn is_in_pool(&self, ip: net::IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_broadcast() || v4.is_multicast() {
                    return false;
                }
                if let Some(pool) = &self.v4_pool {
                    let u = u32::from(v4);
                    u >= pool.min && u <= pool.max
                } else {
                    false
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_multicast() {
                    return false;
                }
                match &self.v6_pool {
                    Some(pool) => {
                        let u = u128::from(v6);
                        let mask = Self::v6_prefix_mask(pool.prefix_len);
                        if u & mask != u128::from_be_bytes(pool.prefix) & mask {
                            return false;
                        }
                        let host_id = u & !mask;
                        host_id >= pool.min_host && host_id <= pool.max_host
                    }
                    None => false,
                }
            }
        }
    }

    pub fn is_fake_ip(&self, ip: net::IpAddr) -> bool {
        if !self.is_in_pool(ip) {
            return false;
        }
        self.store.exist(ip)
    }

    #[allow(dead_code)]
    pub fn copy_from(&self, src: &Self) {
        src.store.copy_to(&self.store);
    }

    fn get(&self, host: &str) -> net::IpAddr {
        let pool = self.v4_pool.as_ref().expect("IPv4 subnet not configured");
        let mut offset = pool.offset.lock();
        if let Some(ip) = self.store.get_by_host(host) {
            return ip;
        }
        let pool_size = pool.max - pool.min + 1;
        let mut current_try = 0;
        let allocated_v4;
        loop {
            let candidate_offset = *offset;
            *offset = (candidate_offset + 1) % pool_size;
            let ip = Ipv4Addr::from(pool.min + candidate_offset);
            let ip_addr = IpAddr::V4(ip);
            if current_try >= pool_size {
                allocated_v4 = match self.store.evict_batch(ip_addr) {
                    Some(IpAddr::V4(victim)) => victim,
                    _ => ip,
                };
                break;
            }
            if !self.store.exist(ip_addr) {
                allocated_v4 = ip;
                break;
            }
            current_try += 1;
        }

        let ip = IpAddr::V4(allocated_v4);
        self.store.put_by_ip(ip, host);
        ip
    }

    /// ----------------------------------------
    /// 2. 仅分配/查询 IPv6 Fake IP (应对 AAAA 记录)
    /// ----------------------------------------
    pub fn getv6(&self, host: &str) -> IpAddr {
        let pool = self.v6_pool.as_ref().unwrap();
        let mut offset = pool.offset.lock();
        if let Some(ip) = self.store.get_v6_by_host(host) {
            return ip;
        }
        let pool_size = pool.max_host - pool.min_host + 1;
        let mut current_try = 0;
        let allocated_ip;
        loop {
            let candidate_offset = *offset;
            *offset = (candidate_offset + 1) % pool_size;
            let ip = Self::assemble_ipv6(
                &pool.prefix,
                pool.prefix_len,
                pool.min_host + candidate_offset,
            );
            let ip_addr = IpAddr::V6(ip);

            if current_try >= pool_size {
                // Evict a batch and reuse one of the freed addresses.
                allocated_ip = Some(match self.store.evict_batch(ip_addr) {
                    Some(IpAddr::V6(victim)) => victim,
                    _ => ip,
                });
                break;
            }
            if !self.store.exist(ip_addr) {
                allocated_ip = Some(ip);
                break;
            }
            current_try += 1;
        }

        // 3. 写入存储
        if let Some(ip) = allocated_ip {
            let ip_addr = IpAddr::V6(ip);
            self.store.put_by_ip(ip_addr, host);
            ip_addr
        } else {
            panic!("IPv6 subnet not configured");
        }
    }

    /// Network mask for an IPv6 prefix length. `u128::MAX << 128` would be an
    /// overflowing shift, so `/0` is special-cased.
    fn v6_prefix_mask(prefix_len: u8) -> u128 {
        if prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - prefix_len)
        }
    }

    // 辅助函数：IPv6 拼接
    fn assemble_ipv6(prefix: &[u8; 16], prefix_len: u8, host_id: u128) -> Ipv6Addr {
        let mut ip_u128 = u128::from_be_bytes(*prefix);
        let mask = Self::v6_prefix_mask(prefix_len);
        ip_u128 &= mask;
        ip_u128 |= host_id & !mask;
        Ipv6Addr::from(ip_u128)
    }
}

#[cfg(test)]
mod tests {
    use std::{net, sync::Arc};

    use tempfile::tempdir;

    use super::{
        FakeDns, FakeStore, FileStore, InMemStore, Opts, Store, cache_capacities,
    };
    use crate::{
        app::{dns::filters::DomainFilter, profile::ThreadSafeCacheFile},
        common::trie,
        config::def::FakeIpFilterMode,
    };

    #[test]
    fn concurrent_allocations_preserve_both_family_mappings() {
        let pool = FakeDns::new(Opts::new(
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        ))
        .unwrap();
        let barrier = std::sync::Barrier::new(16);
        let results = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        (pool.lookup("same.com"), pool.lookupv6("same.com"))
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        for &(v4, v6) in &results {
            assert_eq!((v4, v6), results[0]);
            assert_eq!(pool.reverse_lookup(v4).as_deref(), Some("same.com"));
            assert_eq!(pool.reverse_lookup(v6).as_deref(), Some("same.com"));
        }
        assert_eq!(pool.search_cache_limited("*", 0).0, 2);
    }

    #[test]
    fn allocation_rechecks_existing_mappings() {
        let pool = FakeDns::new(Opts::new(
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        ))
        .unwrap();
        let v4 = pool.lookup("same.com");
        let v6 = pool.lookupv6("same.com");
        assert_eq!(pool.get("same.com"), v4);
        assert_eq!(pool.getv6("same.com"), v6);
        assert_eq!(pool.lookup("next.com").to_string(), "198.18.0.3");
        assert_eq!(pool.lookupv6("next.com").to_string(), "fc00::2");
    }

    #[test]
    fn clearing_all_cache_rewinds_both_families() {
        let pool = FakeDns::new(Opts::new(
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        ))
        .unwrap();
        let first_v4 = pool.lookup("first.com");
        let first_v6 = pool.lookupv6("first.com");
        pool.lookup("second.com");
        pool.lookupv6("second.com");
        assert_eq!(pool.delete_cache(" * "), 4);
        assert_eq!(pool.search_cache_limited("*", 0).0, 0);
        assert_eq!(pool.lookup("new.com"), first_v4);
        assert_eq!(pool.lookupv6("new.com"), first_v6);
        assert_eq!(pool.reverse_lookup(first_v4).as_deref(), Some("new.com"));
        assert_eq!(pool.reverse_lookup(first_v6).as_deref(), Some("new.com"));
    }

    #[test]
    fn partial_deletion_keeps_allocation_cursors() {
        let pool = FakeDns::new(Opts::new(
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        ))
        .unwrap();
        pool.lookup("delete.com");
        pool.lookupv6("delete.com");
        let kept_v4 = pool.lookup("keep.org");
        let kept_v6 = pool.lookupv6("keep.org");
        assert_eq!(pool.delete_cache("*.com"), 2);
        assert_eq!(pool.delete_cache("missing.com"), 0);
        assert_eq!(pool.lookup("keep.org"), kept_v4);
        assert_eq!(pool.lookupv6("keep.org"), kept_v6);
        assert_eq!(pool.lookup("next.com").to_string(), "198.18.0.4");
        assert_eq!(pool.lookupv6("next.com").to_string(), "fc00::3");
    }

    #[test]
    fn clearing_an_empty_cache_still_rewinds_cursors() {
        let pool = FakeDns::new(Opts::new(
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        ))
        .unwrap();
        let first_v4 = pool.lookup("delete.com");
        let first_v6 = pool.lookupv6("delete.com");
        assert_eq!(pool.delete_cache("delete.com"), 2);
        assert_eq!(pool.delete_cache("*"), 0);
        assert_eq!(pool.lookup("new.com"), first_v4);
        assert_eq!(pool.lookupv6("new.com"), first_v6);
    }

    #[tokio::test]
    async fn clear_then_reallocate_preserves_persistence_order() {
        let dir = tempdir().unwrap();
        let file = ThreadSafeCacheFile::new(
            dir.path().join("clear-cursor.db").to_str().unwrap(),
            true,
        )
        .unwrap();
        let mut options = Opts::new(
            "198.18.0.0/16".parse().unwrap(),
            "fc00::/64".parse().unwrap(),
        );
        options.cache_file = Some(file.clone());
        let pool = FakeDns::new(options).unwrap();
        let v4 = pool.lookup("old.com");
        let v6 = pool.lookupv6("old.com");
        assert_eq!(pool.delete_cache("*"), 2);
        assert_eq!(pool.lookup("new.com"), v4);
        assert_eq!(pool.lookupv6("new.com"), v6);
        pool.lookup("flush.org");
        assert_eq!(pool.delete_cache("flush.org"), 1); // Flush the queued operations.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if file.get_fake_ip("new.com#v6").as_deref() == Some("fc00::1") {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(file.get_fake_ip("old.com#v4"), None);
        assert_eq!(file.get_fake_ip("old.com#v6"), None);
        let (hosts, ips) = file.get_fake_ip_tables().unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(ips.len(), 2);
        assert_eq!(
            file.get_fake_ip(&v4.to_string()).as_deref(),
            Some("new.com")
        );
        assert_eq!(
            file.get_fake_ip(&v6.to_string()).as_deref(),
            Some("new.com")
        );
    }

    #[tokio::test]
    async fn test_inmem_basic() {
        let ipnet = "192.168.0.0/29".parse::<ipnet::IpNet>().unwrap();
        let store = InMemStore::new(10);
        let pool = FakeDns::new(Opts {
            ipnet: match ipnet {
                ipnet::IpNet::V4(v4) => v4,
                _ => panic!(),
            },
            ipnet6: "fdfe:5a70:6451:982b::/64"
                .parse::<ipnet::Ipv6Net>()
                .unwrap(),
            domain_filter: None,
            filter_mode: FakeIpFilterMode::Blacklist,
            cache_file: None,
            store: Some(store.into()),
        })
        .unwrap();

        let first = pool.lookup("foo.com");
        let last = pool.lookup("bar.com");

        let bar = pool.reverse_lookup(last);

        assert_eq!(first, net::IpAddr::from([192, 168, 0, 2]));
        assert_eq!(pool.lookup("foo.com"), net::IpAddr::from([192, 168, 0, 2]));
        assert_eq!(last, net::IpAddr::from([192, 168, 0, 3]));
        assert!(bar.is_some());
        assert_eq!(bar, Some("bar.com".into()));
        assert!(pool.exist(net::IpAddr::from([192, 168, 0, 3])));
        assert!(!pool.exist(net::IpAddr::from([192, 168, 0, 4])));
        assert!(!pool.exist("::1".parse().unwrap()));
    }

    #[tokio::test]
    async fn test_inmem_cycle_used() {
        let store = InMemStore::new(10);

        let ipnet = "192.168.0.0/29".parse::<ipnet::IpNet>().unwrap();
        let pool = FakeDns::new(Opts {
            ipnet: match ipnet {
                ipnet::IpNet::V4(v4) => v4,
                _ => panic!(),
            },
            ipnet6: "fdfe:5a70:6451:982b::/64"
                .parse::<ipnet::Ipv6Net>()
                .unwrap(),
            domain_filter: None,
            filter_mode: FakeIpFilterMode::Blacklist,
            cache_file: None,
            store: Some(store.into()),
        })
        .unwrap();

        let foo = pool.lookup("foo.com");
        let bar = pool.lookup("bar.com");

        for i in 0..4 {
            pool.lookup(&format!("{}.com", i));
        }

        let baz = pool.lookup("baz.com");
        let next = pool.lookup("foo.com");
        assert_eq!(foo, baz);
        assert_eq!(next, bar);
    }

    #[tokio::test]
    async fn test_pool_skip() {
        let store = InMemStore::new(10);

        let ipnet = "192.168.0.0/30".parse::<ipnet::IpNet>().unwrap();
        let mut tree = trie::StringTrie::new();
        tree.insert("example.com", Arc::new(false));

        let pool = FakeDns::new(Opts {
            ipnet: match ipnet {
                ipnet::IpNet::V4(v4) => v4,
                _ => panic!(),
            },
            ipnet6: "fdfe:5a70:6451:982b::/64"
                .parse::<ipnet::Ipv6Net>()
                .unwrap(),
            domain_filter: Some(DomainFilter::new(vec!["example.com"])),
            filter_mode: FakeIpFilterMode::Blacklist,
            cache_file: None,
            store: Some(store.into()),
        })
        .unwrap();

        assert!(pool.should_skip("example.com"));
        // Repeated lookups must be stable.
        assert!(pool.should_skip("example.com"));

        assert!(!pool.should_skip("foo.com"));
        assert!(!pool.should_skip("foo.com"));

        // Binding an empty rule-set map must not change static verdicts.
        pool.add_rule_set(&std::collections::HashMap::new()).await;
        assert!(pool.should_skip("example.com"));
        assert!(!pool.should_skip("foo.com"));
    }

    #[tokio::test]
    async fn test_pool_skip_whitelist() {
        let store = InMemStore::new(10);

        let ipnet = "192.168.0.0/30".parse::<ipnet::IpNet>().unwrap();
        let pool = FakeDns::new(Opts {
            ipnet: match ipnet {
                ipnet::IpNet::V4(v4) => v4,
                _ => panic!(),
            },
            ipnet6: "fdfe:5a70:6451:982b::/64"
                .parse::<ipnet::Ipv6Net>()
                .unwrap(),
            domain_filter: Some(DomainFilter::new(vec!["example.com"])),
            filter_mode: FakeIpFilterMode::Whitelist,
            cache_file: None,
            store: Some(store.into()),
        })
        .unwrap();

        // In whitelist mode, domains in fake-ip-filter get fake-ip (should NOT skip)
        assert!(!pool.should_skip("example.com"));
        assert!(!pool.should_skip("example.com"));

        // Domains NOT in fake-ip-filter resolve real IP (SHOULD skip)
        assert!(pool.should_skip("foo.com"));
        assert!(pool.should_skip("foo.com"));

        pool.add_rule_set(&std::collections::HashMap::new()).await;
        assert!(!pool.should_skip("example.com"));
        assert!(pool.should_skip("foo.com"));
    }

    #[tokio::test]
    async fn test_pool_skip_empty_filters() {
        let store = InMemStore::new(10);
        let ipnet = "192.168.0.0/30".parse::<ipnet::IpNet>().unwrap();

        // Blacklist with no filter -> nothing is skipped (all fake IP)
        let blacklist_pool = FakeDns::new(Opts {
            ipnet: match ipnet {
                ipnet::IpNet::V4(v4) => v4,
                _ => panic!(),
            },
            ipnet6: "fdfe:5a70:6451:982b::/64"
                .parse::<ipnet::Ipv6Net>()
                .unwrap(),
            domain_filter: None,
            filter_mode: FakeIpFilterMode::Blacklist,
            cache_file: None,
            store: Some(store.into()),
        })
        .unwrap();

        assert!(!blacklist_pool.should_skip("example.com"));
        assert!(!blacklist_pool.should_skip("foo.com"));

        // Whitelist with no filter -> everything is skipped (all real IP)
        let store_wl = InMemStore::new(10);
        let whitelist_pool = FakeDns::new(Opts {
            ipnet: match ipnet {
                ipnet::IpNet::V4(v4) => v4,
                _ => panic!(),
            },
            ipnet6: "fdfe:5a70:6451:982b::/64"
                .parse::<ipnet::Ipv6Net>()
                .unwrap(),
            domain_filter: None,
            filter_mode: FakeIpFilterMode::Whitelist,
            cache_file: None,
            store: Some(store_wl.into()),
        })
        .unwrap();

        assert!(whitelist_pool.should_skip("example.com"));
        assert!(whitelist_pool.should_skip("foo.com"));
    }

    #[tokio::test]
    async fn test_pool_max_cache_size() {
        let store = InMemStore::new(2);

        let ipnet = "192.168.0.0/24".parse::<ipnet::IpNet>().unwrap();
        let pool = FakeDns::new(Opts {
            ipnet: match ipnet {
                ipnet::IpNet::V4(v4) => v4,
                _ => panic!(),
            },
            ipnet6: "fdfe:5a70:6451:982b::/64"
                .parse::<ipnet::Ipv6Net>()
                .unwrap(),
            domain_filter: None,
            filter_mode: FakeIpFilterMode::Blacklist,
            cache_file: None,
            store: Some(store.into()),
        })
        .unwrap();

        let first = pool.lookup("foo.com");

        for i in 0..10 {
            pool.lookup(&format!("domain{i}.com"));
        }
        let next = pool.lookup("foo.com");

        assert_ne!(first, next);
    }

    #[tokio::test]
    #[ignore = "copy not implemented"]
    async fn test_pool_clone() {
        let store = InMemStore::new(2);

        let ipnet = "192.168.0.0/24".parse::<ipnet::IpNet>().unwrap();
        let pool = FakeDns::new(Opts {
            ipnet: match ipnet {
                ipnet::IpNet::V4(v4) => v4,
                _ => panic!(),
            },
            ipnet6: "fdfe:5a70:6451:982b::/64"
                .parse::<ipnet::Ipv6Net>()
                .unwrap(),
            domain_filter: None,
            filter_mode: FakeIpFilterMode::Blacklist,
            cache_file: None,
            store: Some(store.into()),
        })
        .unwrap();

        let first = pool.lookup("foo.com");
        let last = pool.lookup("bar.com");
        assert_eq!(first, net::IpAddr::from([192, 168, 0, 2]));
        assert_eq!(last, net::IpAddr::from([192, 168, 0, 3]));

        let store = InMemStore::new(2);

        let new_pool = FakeDns::new(Opts {
            ipnet: match ipnet {
                ipnet::IpNet::V4(v4) => v4,
                _ => panic!(),
            },
            ipnet6: "fdfe:5a70:6451:982b::/64"
                .parse::<ipnet::Ipv6Net>()
                .unwrap(),
            domain_filter: None,
            filter_mode: FakeIpFilterMode::Blacklist,
            cache_file: None,
            store: Some(store.into()),
        })
        .unwrap();

        new_pool.copy_from(&pool);

        assert!(new_pool.reverse_lookup(first).is_some());
        assert!(new_pool.reverse_lookup(last).is_some());
    }

    #[tokio::test]
    async fn test_is_fake_ip_excludes_broadcast_and_unallocated() {
        let store = InMemStore::new(10);

        let ipnet = "198.18.0.0/16".parse::<ipnet::IpNet>().unwrap();
        let pool = FakeDns::new(Opts {
            ipnet: match ipnet {
                ipnet::IpNet::V4(v4) => v4,
                _ => panic!(),
            },
            ipnet6: "fdfe:5a70:6451:982b::/64"
                .parse::<ipnet::Ipv6Net>()
                .unwrap(),
            domain_filter: None,
            filter_mode: FakeIpFilterMode::Blacklist,
            cache_file: None,
            store: Some(store.into()),
        })
        .unwrap();

        // Allocate one real fake IP.
        let allocated = pool.lookup("foo.com");
        assert!(pool.is_fake_ip(allocated), "allocated IP must be fake");

        // Directed broadcast for the /24 TUN subnet (198.18.0.0/24) – never
        // allocated, yet it falls inside the /16 range.
        let directed_broadcast: net::IpAddr = "198.18.0.255".parse().unwrap();
        assert!(
            !pool.is_fake_ip(directed_broadcast),
            "directed broadcast must not be treated as a fake IP"
        );

        // Global broadcast must never be a fake IP.
        let global_broadcast: net::IpAddr = "255.255.255.255".parse().unwrap();
        assert!(
            !pool.is_fake_ip(global_broadcast),
            "255.255.255.255 must not be a fake IP"
        );

        // A multicast address must never be a fake IP.
        let multicast: net::IpAddr = "224.0.0.1".parse().unwrap();
        assert!(
            !pool.is_fake_ip(multicast),
            "multicast must not be a fake IP"
        );

        // An IP in the range that was never allocated must not be fake.
        let unallocated: net::IpAddr = "198.18.1.1".parse().unwrap();
        assert!(
            !pool.is_fake_ip(unallocated),
            "unallocated in-range IP must not be treated as a fake IP"
        );
    }

    #[test]
    fn invalid_ranges_do_not_prune_persisted_mappings() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let file = ThreadSafeCacheFile::new(path.to_str().unwrap(), true).unwrap();
        let mut opts = Opts::new("198.18.0.0/24".parse().unwrap(), "fc00::/64".parse().unwrap());
        opts.cache_file = Some(file.clone());
        let pool = FakeDns::new(opts).unwrap();
        pool.lookup("retained.test");
        pool.lookupv6("retained.test");
        drop(pool);
        let before = file.get_fake_ip_tables().unwrap();
        assert!(!before.0.is_empty());
        for (v4, v6) in [("192.0.2.0/31", "fd00::/64"), ("192.0.2.0/24", "fd00::/127")] {
            let mut opts = Opts::new(v4.parse().unwrap(), v6.parse().unwrap());
            assert!(FileStore::new(file.clone(), opts.ipnet, opts.ipnet6).is_err());
            opts.cache_file = Some(file.clone());
            assert!(FakeDns::new(opts).is_err());
            assert_eq!(file.get_fake_ip_tables().unwrap(), before);
        }
    }

    #[tokio::test]
    async fn test_file_store_basic() {
        let temp_dir = tempdir().unwrap();
        let cache_path = temp_dir.path().join("test_cache.db");
        let cache_store =
            ThreadSafeCacheFile::new(cache_path.to_str().unwrap(), true).unwrap();

        let ipnet = "192.168.0.0/29".parse::<ipnet::IpNet>().unwrap();
        let v4 = match ipnet {
            ipnet::IpNet::V4(v4) => v4,
            _ => panic!(),
        };
        let v6 = "fdfe:5a70:6451:982b::/64"
            .parse::<ipnet::Ipv6Net>()
            .unwrap();
        let pool = FakeDns::new(Opts {
            ipnet: v4,
            ipnet6: v6,
            domain_filter: None,
            filter_mode: FakeIpFilterMode::Blacklist,
            cache_file: Some(cache_store.clone()),
            store: None,
        })
        .unwrap();

        // 1. Resolve host and get IPv4
        let first = pool.lookup("foo.com");
        // 2. Resolve host and get IPv6
        let first_v6 = pool.lookupv6("foo.com");

        assert_eq!(first, net::IpAddr::from([192, 168, 0, 2]));
        assert!(first_v6.is_ipv6());

        // 3. Query back
        let ip_v4 = pool.store.get_by_host("foo.com");
        let ip_v6 = pool.store.get_v6_by_host("foo.com");

        assert_eq!(ip_v4, Some(first));
        assert_eq!(ip_v6, Some(first_v6));

        // 4. Reverse lookups should return original host
        assert_eq!(pool.reverse_lookup(first), Some("foo.com".to_string()));
        assert_eq!(pool.reverse_lookup(first_v6), Some("foo.com".to_string()));

        // 5. Test existence
        assert!(pool.exist(first));
        assert!(pool.exist(first_v6));

        // 6. Test delete
        pool.store.del_by_ip(first);
        assert!(!pool.exist(first));
        assert!(pool.exist(first_v6));

        // v4 lookup should be None now
        assert_eq!(pool.store.get_by_host("foo.com"), None);
        // v6 lookup should still be there
        assert_eq!(pool.store.get_v6_by_host("foo.com"), Some(first_v6));
    }

    #[test]
    fn exhausted_address_pools_also_evict_in_batches() {
        let pool = FakeDns::new(Opts::new(
            "198.18.0.0/28".parse().unwrap(),
            "fc00::/124".parse().unwrap(),
        ))
        .unwrap();
        // Each pool has 14 usable addresses, so overflow evicts ceil(14/10)=2.
        let first_v4 = pool.lookup("0.com");
        let first_v6 = pool.lookupv6("0.com");
        for i in 1..14 {
            pool.lookup(&format!("{i}.com"));
            pool.lookupv6(&format!("{i}.com"));
        }
        assert_eq!(pool.search_cache_limited("*", 0).0, 28);
        assert_eq!(pool.lookup("new.com"), first_v4);
        assert_eq!(pool.lookupv6("new.com"), first_v6);
        assert_eq!(pool.search_cache_limited("*", 0).0, 26);
        assert_eq!(pool.store.get_by_host("0.com"), None);
        assert_eq!(pool.store.get_by_host("1.com"), None);
        assert_eq!(pool.store.get_v6_by_host("0.com"), None);
        assert_eq!(pool.store.get_v6_by_host("1.com"), None);
        assert_eq!(pool.reverse_lookup(first_v4).as_deref(), Some("new.com"));
        assert_eq!(pool.reverse_lookup(first_v6).as_deref(), Some("new.com"));
        // The next insertion fills the headroom without another eviction.
        pool.lookup("next.com");
        pool.lookupv6("next.com");
        assert_eq!(pool.search_cache_limited("*", 0).0, 28);
    }

    #[test]
    fn cache_budget_is_capped_by_address_pool() {
        assert_eq!(
            cache_capacities(super::DEFAULT_CACHE_CAPACITY, 2, u128::MAX),
            (2, 10_000)
        );
        assert_eq!(cache_capacities(5, u128::MAX, u128::MAX), (3, 2));
        let pool = FakeDns::new(Opts::new(
            "198.18.0.0/30".parse().unwrap(),
            "fc00::/126".parse().unwrap(),
        ))
        .unwrap();
        let FakeStore::Memory(store) = &pool.store else {
            panic!("expected memory store");
        };
        for i in 0..10 {
            pool.lookup(&format!("{i}.com"));
            pool.lookupv6(&format!("{i}.com"));
        }
        let (_, entries) = store.search_by_wildcard_limited("*", usize::MAX);
        assert_eq!(entries.iter().filter(|(ip, _)| ip.is_ipv4()).count(), 2);
        assert_eq!(entries.iter().filter(|(ip, _)| ip.is_ipv6()).count(), 2);
    }

    #[test]
    fn test_file_store_pattern_delete_updates_both_indexes() {
        let temp_dir = tempdir().unwrap();
        let cache_path = temp_dir.path().join("test_pattern_delete.db");
        let cache_store =
            ThreadSafeCacheFile::new(cache_path.to_str().unwrap(), true).unwrap();
        let v4_net = "198.18.0.0/16".parse().unwrap();
        let v6_net = "fc00::/64".parse().unwrap();
        let store = FileStore::new(cache_store.clone(), v4_net, v6_net).unwrap();
        let v4: net::IpAddr = "198.18.0.2".parse().unwrap();
        let v6: net::IpAddr = "fc00::2".parse().unwrap();
        let other: net::IpAddr = "198.18.0.3".parse().unwrap();
        store.put_by_ip(v4, "example.com");
        store.put_by_ip(v6, "example.com");
        store.put_by_ip(other, "other.org");

        assert_eq!(store.del_by_wildcard("EXAMPLE.COM"), 2);
        assert_eq!(cache_store.get_fake_ip(&v4.to_string()), None);
        assert_eq!(cache_store.get_fake_ip(&v6.to_string()), None);
        assert_eq!(cache_store.get_fake_ip("example.com#v4"), None);
        assert_eq!(cache_store.get_fake_ip("example.com#v6"), None);
        assert_eq!(
            cache_store.get_fake_ip(&other.to_string()).as_deref(),
            Some("other.org")
        );

        let reloaded = FileStore::new(cache_store, v4_net, v6_net).unwrap();
        assert_eq!(reloaded.get_by_ip(v4), None);
        assert_eq!(reloaded.get_by_ip(v6), None);
        assert_eq!(reloaded.get_by_ip(other).as_deref(), Some("other.org"));
    }

    #[tokio::test]
    async fn test_file_store_pattern_delete_flushes_queued_puts() {
        let temp_dir = tempdir().unwrap();
        let cache_path = temp_dir.path().join("test_queued_pattern_delete.db");
        let cache_store =
            ThreadSafeCacheFile::new(cache_path.to_str().unwrap(), true).unwrap();
        let v4_net = "198.18.0.0/16".parse().unwrap();
        let v6_net = "fc00::/64".parse().unwrap();
        let store = FileStore::new(cache_store.clone(), v4_net, v6_net).unwrap();
        let deleted_ip: net::IpAddr = "198.18.0.2".parse().unwrap();
        let retained_ip: net::IpAddr = "198.18.0.3".parse().unwrap();
        store.put_by_ip(deleted_ip, "example.com");
        store.put_by_ip(retained_ip, "other.org");
        assert_eq!(store.del_by_wildcard("*.com"), 1);

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if cache_store.get_fake_ip(&retained_ip.to_string()).as_deref()
                    == Some("other.org")
                    && cache_store.get_fake_ip(&deleted_ip.to_string()).is_none()
                    && cache_store.get_fake_ip("example.com#v4").is_none()
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_file_store_legacy_format_load() {
        let temp_dir = tempdir().unwrap();
        let cache_path = temp_dir.path().join("test_cache_legacy.db");
        let cache_store =
            ThreadSafeCacheFile::new(cache_path.to_str().unwrap(), true).unwrap();

        // Manually write old format to the cache store (no suffix)
        let host = "old-style.com";
        let ip_v4_str = "192.168.0.2";

        // Insert directly using cache_store set_host_to_ip
        cache_store.set_host_to_ip(host, ip_v4_str);

        let v4_net = "192.168.0.0/24".parse().unwrap();
        let v6_net = "fdfe:5a70:6451:982b::/64".parse().unwrap();

        let store = FileStore::new(cache_store.clone(), v4_net, v6_net).unwrap();

        // Test lookup v4 from loaded legacy entry
        let res_v4 = store.get_by_host(host);
        assert_eq!(res_v4, Some(ip_v4_str.parse().unwrap()));

        // Lookup v6 for old-style.com should be None because the stored IP is v4
        let res_v6 = store.get_v6_by_host(host);
        assert_eq!(res_v6, None);

        // Test IPv6 legacy format load
        let host_v6 = "old-style-v6.com";
        let ip_v6_str = "fdfe:5a70:6451:982b::2";
        cache_store.set_host_to_ip(host_v6, ip_v6_str);

        let store_v6 = FileStore::new(cache_store.clone(), v4_net, v6_net).unwrap();
        let res_v6_new = store_v6.get_v6_by_host(host_v6);
        assert_eq!(res_v6_new, Some(ip_v6_str.parse().unwrap()));
        assert_eq!(store_v6.get_by_host(host_v6), None);
    }

    #[tokio::test]
    async fn test_file_store_persistence_restore() {
        let temp_dir = tempdir().unwrap();
        let cache_path = temp_dir.path().join("test_persist_restore.db");
        let cache_path_str = cache_path.to_str().unwrap();

        let v4_ip;
        let v6_ip;

        let v4_net: ipnet::Ipv4Net = "198.18.0.0/16".parse().unwrap();
        let v6_net: ipnet::Ipv6Net = "fdfe:5a70:6451:982b::/64".parse().unwrap();

        // 阶段 1：使用首个 FakeDns 实例分配 FakeIP 并持久化
        {
            let cache_store =
                ThreadSafeCacheFile::new(cache_path_str, true).unwrap();
            let pool = FakeDns::new(Opts {
                ipnet: v4_net,
                ipnet6: v6_net,
                domain_filter: None,
                filter_mode: FakeIpFilterMode::Blacklist,
                cache_file: Some(cache_store),
                store: None,
            })
            .unwrap();

            v4_ip = pool.lookup("google.com");
            v6_ip = pool.lookupv6("google.com");
            assert!(pool.exist(v4_ip));
            assert!(pool.exist(v6_ip));
        }

        // 阶段 2：重启并创建全新实例，验证启动时预热加载至内存
        {
            let cache_store =
                ThreadSafeCacheFile::new(cache_path_str, true).unwrap();
            let pool = FakeDns::new(Opts {
                ipnet: v4_net,
                ipnet6: v6_net,
                domain_filter: None,
                filter_mode: FakeIpFilterMode::Blacklist,
                cache_file: Some(cache_store),
                store: None,
            })
            .unwrap();

            // 内存中立即可查，无需重新分配
            assert_eq!(pool.lookup("google.com"), v4_ip);
            assert_eq!(pool.lookupv6("google.com"), v6_ip);
            assert_eq!(pool.reverse_lookup(v4_ip), Some("google.com".into()));
            assert_eq!(pool.reverse_lookup(v6_ip), Some("google.com".into()));
            assert!(pool.exist(v4_ip));
            assert!(pool.exist(v6_ip));
        }
    }

    #[tokio::test]
    async fn test_file_store_prune_on_subnet_change() {
        let temp_dir = tempdir().unwrap();
        let cache_path = temp_dir.path().join("test_prune.db");
        let cache_path_str = cache_path.to_str().unwrap();

        let old_v4: ipnet::Ipv4Net = "198.18.0.0/16".parse().unwrap();
        let old_v6: ipnet::Ipv6Net = "fdfe:5a70:6451:982b::/64".parse().unwrap();

        // 写入旧网段数据
        {
            let cache_store =
                ThreadSafeCacheFile::new(cache_path_str, true).unwrap();
            let pool = FakeDns::new(Opts {
                ipnet: old_v4,
                ipnet6: old_v6,
                domain_filter: None,
                filter_mode: FakeIpFilterMode::Blacklist,
                cache_file: Some(cache_store.clone()),
                store: None,
            })
            .unwrap();

            let old_ip = pool.lookup("stale.com");
            assert_eq!(old_ip, net::IpAddr::from([198, 18, 0, 2]));
        }

        tokio::time::sleep(std::time::Duration::from_millis(2100)).await;

        // 使用新网段启动
        let new_v4: ipnet::Ipv4Net = "198.19.0.0/16".parse().unwrap();
        let new_v6: ipnet::Ipv6Net = "fdfe:9999:6451:982b::/64".parse().unwrap();
        {
            let cache_store =
                ThreadSafeCacheFile::new(cache_path_str, true).unwrap();
            let pool = FakeDns::new(Opts {
                ipnet: new_v4,
                ipnet6: new_v6,
                domain_filter: None,
                filter_mode: FakeIpFilterMode::Blacklist,
                cache_file: Some(cache_store.clone()),
                store: None,
            })
            .unwrap();

            // 旧条目不应命中，应当在新网段分配新 IP
            let new_ip = pool.lookup("stale.com");
            assert_eq!(new_ip, net::IpAddr::from([198, 19, 0, 2]));
            assert_ne!(new_ip, net::IpAddr::from([198, 18, 0, 2]));

            // 旧 IP 在 redb 中应已被修剪删除
            assert_eq!(cache_store.get_fake_ip("198.18.0.2"), None);
        }
    }

    #[tokio::test]
    async fn test_file_store_offset_recovery() {
        let temp_dir = tempdir().unwrap();
        let cache_path = temp_dir.path().join("test_offset.db");
        let cache_path_str = cache_path.to_str().unwrap();

        let v4_net: ipnet::Ipv4Net = "198.18.0.0/16".parse().unwrap();
        let v6_net: ipnet::Ipv6Net = "fdfe:5a70:6451:982b::/64".parse().unwrap();

        // 阶段 1：分配 3 个 IP
        {
            let cache_store =
                ThreadSafeCacheFile::new(cache_path_str, true).unwrap();
            let pool = FakeDns::new(Opts {
                ipnet: v4_net,
                ipnet6: v6_net,
                domain_filter: None,
                filter_mode: FakeIpFilterMode::Blacklist,
                cache_file: Some(cache_store.clone()),
                store: None,
            })
            .unwrap();

            assert_eq!(pool.lookup("a.com"), net::IpAddr::from([198, 18, 0, 2]));
            assert_eq!(pool.lookup("b.com"), net::IpAddr::from([198, 18, 0, 3]));
            assert_eq!(pool.lookup("c.com"), net::IpAddr::from([198, 18, 0, 4]));
        }

        tokio::time::sleep(std::time::Duration::from_millis(2100)).await;

        // 阶段 2：重启后，offset 应恢复至 3（紧随 198.18.0.4 之后），分配新域名时直接得到 198.18.0.5
        {
            let cache_store =
                ThreadSafeCacheFile::new(cache_path_str, true).unwrap();
            let pool = FakeDns::new(Opts {
                ipnet: v4_net,
                ipnet6: v6_net,
                domain_filter: None,
                filter_mode: FakeIpFilterMode::Blacklist,
                cache_file: Some(cache_store.clone()),
                store: None,
            })
            .unwrap();

            let next_ip = pool.lookup("d.com");
            assert_eq!(next_ip, net::IpAddr::from([198, 18, 0, 5]));
        }
    }
}
