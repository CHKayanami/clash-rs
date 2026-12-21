#[cfg(test)]
use crate::app::dns::query::IngressProfile;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::oneshot;

use super::response::ResponseTemplate;

pub const NUM_SHARDS: usize = 32;
pub const MAX_ACTIVE_FLIGHTS: usize = 2048;
pub const MAX_WAITERS_PER_FLIGHT: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ScopeId(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FlightKind {
    Query,
    Refresh,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlightKey {
    scope: ScopeId,
    kind: FlightKind,
    wire: Arc<[u8]>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg(test)]
pub struct FlightCounters {
    pub leaders: u64,
    pub waiters: u64,
    pub refreshes: u64,
    pub rejections: u64,
    pub amplification_avoided: u64,
    pub aborts: u64,
    pub retries: u64,
}

#[cfg(test)]
#[derive(Default)]
struct CounterSet {
    leaders: AtomicU64,
    waiters: AtomicU64,
    refreshes: AtomicU64,
    rejections: AtomicU64,
    amplification_avoided: AtomicU64,
    aborts: AtomicU64,
    retries: AtomicU64,
}

type FlightResult = Result<Arc<ResponseTemplate>, Arc<str>>;

struct FlightEntry {
    refresh_flags: u8,
    waiters: Vec<oneshot::Sender<FlightResult>>,
    state: FlightState,
}

enum FlightState {
    Running,
    Published(FlightResult),
}

#[derive(Default)]
struct Shard {
    entries: Mutex<HashMap<FlightKey, FlightEntry>>,
}

struct SingleflightInner {
    shards: [Shard; NUM_SHARDS],
    next_scope: AtomicU64,
}

impl SingleflightInner {
    #[inline]
    fn shard_idx(&self, key: &FlightKey) -> usize {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        (hasher.finish() as usize) & (NUM_SHARDS - 1)
    }
}

#[derive(Clone)]
pub struct Singleflight {
    inner: Arc<SingleflightInner>,
    scope: ScopeId,
    active_count: Arc<AtomicUsize>,
    #[cfg(test)]
    counters: Arc<CounterSet>,
}

impl Default for Singleflight {
    fn default() -> Self {
        Self::new()
    }
}

pub enum FlightRole {
    Leader(FlightLeader),
    Waiter(FlightWaiter),
    Ready(Arc<ResponseTemplate>),
    Failed(Arc<str>),
    Rejected,
}

pub struct FlightWaiter {
    receiver: oneshot::Receiver<FlightResult>,
    #[cfg(test)]
    counters: Arc<CounterSet>,
}

pub struct FlightLeader {
    key: Option<FlightKey>,
    inner: Arc<SingleflightInner>,
    active_count: Arc<AtomicUsize>,
    #[cfg(test)]
    counters: Arc<CounterSet>,
    shard_idx: usize,
}

impl Singleflight {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(SingleflightInner {
                shards: std::array::from_fn(|_| Shard::default()),
                next_scope: AtomicU64::new(1),
            }),
            scope: ScopeId(0),
            active_count: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            counters: Arc::new(CounterSet::default()),
        }
    }

    /// Share the same shard table with an independent scope identity and active-flight quota.
    pub fn scoped(&self) -> Self {
        let scope = ScopeId(self.inner.next_scope.fetch_add(1, Ordering::Relaxed));
        Self {
            inner: Arc::clone(&self.inner),
            scope,
            active_count: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            counters: Arc::new(CounterSet::default()),
        }
    }

    pub fn acquire(&self, wire: Arc<[u8]>) -> FlightRole {
        let key = FlightKey {
            scope: self.scope,
            kind: FlightKind::Query,
            wire,
        };
        let shard_idx = self.inner.shard_idx(&key);
        let mut entries = lock(&self.inner.shards[shard_idx].entries);

        if let Some(entry) = entries.get_mut(&key) {
            match &entry.state {
                FlightState::Published(Ok(template)) => {
                    #[cfg(test)]
                    self.counters.waiters.fetch_add(1, Ordering::Relaxed);
                    return FlightRole::Ready(Arc::clone(template));
                }
                FlightState::Published(Err(error)) => {
                    return FlightRole::Failed(Arc::clone(error));
                }
                FlightState::Running => {}
            }
            if entry.waiters.len() >= MAX_WAITERS_PER_FLIGHT {
                #[cfg(test)]
                self.counters
                    .rejections
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    saturation = "waiters",
                    action = "reject",
                    "DNS singleflight saturated"
                );
                return FlightRole::Rejected;
            }
            let (tx, rx) = oneshot::channel();
            entry.waiters.push(tx);
            #[cfg(test)]
            {
                self.counters.waiters.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .amplification_avoided
                    .fetch_add(1, Ordering::Relaxed);
            }
            return FlightRole::Waiter(FlightWaiter {
                receiver: rx,
                #[cfg(test)]
                counters: Arc::clone(&self.counters),
            });
        }

        self.start(key, shard_idx, &mut entries, 0)
            .map_or(FlightRole::Rejected, FlightRole::Leader)
    }

    // Stale callers already have an answer and never wait for the refresh.
    pub fn try_acquire_refresh(&self, wire: Arc<[u8]>) -> Option<FlightLeader> {
        self.try_acquire_refresh_with_flags(wire, 0)
    }

    pub fn try_acquire_refresh_with_flags(
        &self,
        wire: Arc<[u8]>,
        flags: u8,
    ) -> Option<FlightLeader> {
        let key = FlightKey {
            scope: self.scope,
            kind: FlightKind::Refresh,
            wire,
        };
        let shard_idx = self.inner.shard_idx(&key);
        let mut entries = lock(&self.inner.shards[shard_idx].entries);
        if let Some(entry) = entries.get_mut(&key) {
            entry.refresh_flags |= flags;
            return None;
        }
        self.start(key, shard_idx, &mut entries, flags)
    }

    fn start(
        &self,
        key: FlightKey,
        shard_idx: usize,
        entries: &mut HashMap<FlightKey, FlightEntry>,
        refresh_flags: u8,
    ) -> Option<FlightLeader> {
        if self.active_count.try_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
            (active < MAX_ACTIVE_FLIGHTS).then_some(active + 1)
        }).is_err() {
            #[cfg(test)]
            self.counters
                .rejections
                .fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                saturation = "keys",
                action = "reject",
                "DNS singleflight saturated"
            );
            return None;
        }

        #[cfg(test)]
        let is_refresh = key.kind == FlightKind::Refresh;
        entries.insert(
            key.clone(),
            FlightEntry {
                refresh_flags,
                waiters: Vec::new(),
                state: FlightState::Running,
            },
        );

        #[cfg(test)]
        if is_refresh {
            self.counters.refreshes.fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters.leaders.fetch_add(1, Ordering::Relaxed);
        }

        Some(FlightLeader {
            key: Some(key),
            inner: Arc::clone(&self.inner),
            active_count: Arc::clone(&self.active_count),
            #[cfg(test)]
            counters: Arc::clone(&self.counters),
            shard_idx,
        })
    }

    #[cfg(test)]
    pub fn counters(&self) -> FlightCounters {
        FlightCounters {
            leaders: self.counters.leaders.load(Ordering::Relaxed),
            waiters: self.counters.waiters.load(Ordering::Relaxed),
            refreshes: self.counters.refreshes.load(Ordering::Relaxed),
            rejections: self.counters.rejections.load(Ordering::Relaxed),
            amplification_avoided: self
                .counters
                .amplification_avoided
                .load(Ordering::Relaxed),
            aborts: self.counters.aborts.load(Ordering::Relaxed),
            retries: self.counters.retries.load(Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    pub fn active_len(&self) -> usize {
        self.active_count.load(Ordering::Relaxed)
    }
}

impl FlightWaiter {
    pub async fn receive(self) -> Option<Arc<ResponseTemplate>> {
        self.receive_result().await?.ok()
    }

    pub async fn receive_result(self) -> Option<FlightResult> {
        match self.receiver.await {
            Ok(result) => Some(result),
            Err(_) => {
                #[cfg(test)]
                self.counters.retries.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(reason = "leader_unavailable", "DNS singleflight retry");
                None
            }
        }
    }
}

impl FlightLeader {
    pub fn publish(&mut self, template: Arc<ResponseTemplate>) {
        self.publish_result(Ok(template));
    }

    pub fn publish_error(&mut self, error: Arc<str>) {
        self.publish_result(Err(error));
    }

    fn publish_result(&mut self, result: FlightResult) {
        let Some(key) = self.key.as_ref() else {
            return;
        };
        let waiters = {
            let mut entries = lock(&self.inner.shards[self.shard_idx].entries);
            let Some(entry) = entries.get_mut(key) else {
                return;
            };
            entry.state = FlightState::Published(result.clone());
            std::mem::take(&mut entry.waiters)
        };
        for tx in waiters {
            let _ = tx.send(result.clone());
        }
    }

    // Removing the entry closes registration and snapshots all interests under
    // the same shard lock. Never wake cancelled waiters while holding the lock.
    fn remove_entry(&mut self) -> Option<FlightEntry> {
        let key = self.key.take()?;
        let mut entries = lock(&self.inner.shards[self.shard_idx].entries);
        let entry = entries.remove(&key)?;
        self.active_count.fetch_sub(1, Ordering::Relaxed);
        Some(entry)
    }

    pub fn finish_refresh(mut self) -> u8 {
        debug_assert!(self.key.as_ref().is_some_and(|k| k.kind == FlightKind::Refresh));
        self.remove_entry().expect("active refresh leader").refresh_flags
    }
}

impl Drop for FlightLeader {
    fn drop(&mut self) {
        if let Some(entry) = self.remove_entry() {
            if matches!(entry.state, FlightState::Running) {
                #[cfg(test)]
                self.counters.aborts.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(role = "leader", "DNS singleflight cancelled");
            }
            drop(entry);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use super::*;
    use crate::app::dns::query::{DnsName, QType, QueryContext, build_dns_query_wire_with_id};
    use crate::app::dns::response::build_dns_ip_response;

    fn make_test_template() -> (QueryContext, Arc<ResponseTemplate>) {
        let name = DnsName::from_domain("example.com").unwrap();
        let query_bytes = build_dns_query_wire_with_id(0x1234, &name, QType::A);
        let query = QueryContext::parse(Bytes::copy_from_slice(&query_bytes), IngressProfile::Internal).unwrap();
        let resp_bytes =
            build_dns_ip_response(&query, &["1.2.3.4".parse().unwrap()], 60).unwrap();
        let template = Arc::new(ResponseTemplate::validate(&query, &resp_bytes).unwrap());
        (query, template)
    }

    #[tokio::test]
    async fn failures_are_published_to_waiters_and_late_joiners() {
        let sf = Singleflight::new();
        let wire: Arc<[u8]> = Arc::from(b"failure" as &[u8]);
        let mut leader = match sf.acquire(Arc::clone(&wire)) {
            FlightRole::Leader(leader) => leader,
            _ => panic!("expected leader"),
        };
        let waiter = match sf.acquire(Arc::clone(&wire)) {
            FlightRole::Waiter(waiter) => waiter,
            _ => panic!("expected waiter"),
        };
        leader.publish_error(Arc::from("upstream failed"));
        assert_eq!(waiter.receive_result().await.unwrap().unwrap_err().as_ref(), "upstream failed");
        match sf.acquire(Arc::clone(&wire)) {
            FlightRole::Failed(error) => assert_eq!(error.as_ref(), "upstream failed"),
            _ => panic!("expected shared error"),
        }
        drop(leader);
        assert_eq!(sf.active_len(), 0);
        assert!(matches!(sf.acquire(wire), FlightRole::Leader(_)));
    }

    #[tokio::test]
    async fn test_singleflight_leader_waiter_coalesce_and_publish() {
        let sf = Singleflight::new();
        let (_query, template) = make_test_template();
        let wire: Arc<[u8]> = Arc::from(b"example.com" as &[u8]);

        let leader_role = sf.acquire(Arc::clone(&wire));
        let mut leader = match leader_role {
            FlightRole::Leader(leader) => leader,
            _ => panic!("expected leader"),
        };

        assert_eq!(sf.active_len(), 1);

        // 注册两个 Waiter
        let waiter1 = match sf.acquire(Arc::clone(&wire)) {
            FlightRole::Waiter(w) => w,
            _ => panic!("expected waiter1"),
        };
        let waiter2 = match sf.acquire(Arc::clone(&wire)) {
            FlightRole::Waiter(w) => w,
            _ => panic!("expected waiter2"),
        };

        // Leader 发布结果
        leader.publish(Arc::clone(&template));

        // 两个 Waiter 均应收到相同的 template
        let res1 = waiter1.receive().await.expect("waiter1 should receive");
        let res2 = waiter2.receive().await.expect("waiter2 should receive");
        assert!(Arc::ptr_eq(&res1, &template));
        assert!(Arc::ptr_eq(&res2, &template));

        // 发布后新来的请求应直接为 Ready
        match sf.acquire(wire) {
            FlightRole::Ready(ready_tmpl) => {
                assert!(Arc::ptr_eq(&ready_tmpl, &template));
            }
            _ => panic!("expected ready"),
        }

        // Leader 结束
        drop(leader);
        assert_eq!(sf.active_len(), 0);

        let counters = sf.counters();
        assert_eq!(counters.leaders, 1);
        assert_eq!(counters.waiters, 3); // 2 个 Waiter + 1 个 Ready
        assert_eq!(counters.amplification_avoided, 2);
        assert_eq!(counters.aborts, 0);
    }

    #[tokio::test]
    async fn test_singleflight_leader_abort() {
        let sf = Singleflight::new();
        let wire: Arc<[u8]> = Arc::from(b"abort.com" as &[u8]);

        let leader_role = sf.acquire(Arc::clone(&wire));
        let leader = match leader_role {
            FlightRole::Leader(leader) => leader,
            _ => panic!("expected leader"),
        };

        let waiter = match sf.acquire(wire) {
            FlightRole::Waiter(w) => w,
            _ => panic!("expected waiter"),
        };

        drop(leader);
        assert_eq!(sf.active_len(), 0);

        let res = waiter.receive().await;
        assert!(res.is_none());

        let counters = sf.counters();
        assert_eq!(counters.leaders, 1);
        assert_eq!(counters.waiters, 1);
        assert_eq!(counters.aborts, 1);
        assert_eq!(counters.retries, 1);
    }

    #[tokio::test]
    async fn test_singleflight_waiter_saturation() {
        let sf = Singleflight::new();
        let wire: Arc<[u8]> = Arc::from(b"saturated.com" as &[u8]);

        let leader_role = sf.acquire(Arc::clone(&wire));
        let _leader = match leader_role {
            FlightRole::Leader(leader) => leader,
            _ => panic!("expected leader"),
        };

        let mut waiters = Vec::new();
        for _ in 0..MAX_WAITERS_PER_FLIGHT {
            match sf.acquire(Arc::clone(&wire)) {
                FlightRole::Waiter(w) => waiters.push(w),
                _ => panic!("expected waiter"),
            }
        }

        // 超出最大 Waiter 数，应当被拒绝
        match sf.acquire(wire) {
            FlightRole::Rejected => {}
            _ => panic!("expected rejected on waiter saturation"),
        }

        assert_eq!(sf.counters().rejections, 1);
    }

    #[tokio::test]
    async fn test_singleflight_key_saturation() {
        let sf = Singleflight::new();
        let mut leaders = Vec::new();

        for i in 0..MAX_ACTIVE_FLIGHTS {
            let wire: Arc<[u8]> = Arc::from(format!("flight-{}.com", i).into_bytes());
            match sf.acquire(wire) {
                FlightRole::Leader(l) => leaders.push(l),
                _ => panic!("expected leader"),
            }
        }

        assert_eq!(sf.active_len(), MAX_ACTIVE_FLIGHTS);

        // 超出最大活跃 Flight 数，应当被拒绝
        let overflow_wire: Arc<[u8]> = Arc::from(b"overflow.com" as &[u8]);
        match sf.acquire(overflow_wire) {
            FlightRole::Rejected => {}
            _ => panic!("expected rejected on key saturation"),
        }

        assert_eq!(sf.counters().rejections, 1);
    }

    #[test]
    fn refresh_interests_are_scoped_and_cleared_on_finish_or_cancel() {
        let sf = Singleflight::new();
        let other = sf.scoped();
        let wire: Arc<[u8]> = Arc::from(&b"refresh.test"[..]);
        let leader = sf.try_acquire_refresh_with_flags(wire.clone(), 2).unwrap();
        let independent = other.try_acquire_refresh_with_flags(wire.clone(), 1).unwrap();
        assert!(sf.try_acquire_refresh_with_flags(wire.clone(), 4).is_none());
        assert!(sf.try_acquire_refresh_with_flags(wire.clone(), 4).is_none());
        assert_eq!(leader.finish_refresh(), 6);
        assert_eq!(sf.active_len(), 0);
        assert_eq!(sf.counters().aborts, 0);
        assert_eq!(independent.finish_refresh(), 1);

        drop(sf.try_acquire_refresh_with_flags(wire.clone(), 2).unwrap());
        assert_eq!(sf.active_len(), 0);
        assert_eq!(sf.counters().aborts, 1);
        assert_eq!(sf.try_acquire_refresh_with_flags(wire, 4).unwrap().finish_refresh(), 4);
    }

    #[tokio::test]
    async fn test_singleflight_refresh_counter() {
        let sf = Singleflight::new();
        let wire: Arc<[u8]> = Arc::from(&b"refresh.com"[..]);
        let leader = sf.try_acquire_refresh(wire.clone()).unwrap();
        for _ in 0..=MAX_WAITERS_PER_FLIGHT {
            assert!(sf.try_acquire_refresh(wire.clone()).is_none());
        }
        assert_eq!(sf.counters().waiters, 0);
        assert_eq!(sf.counters().rejections, 0);
        assert_eq!(sf.counters().refreshes, 1);
        assert_eq!(sf.counters().leaders, 0);
        drop(leader);
    }

    #[tokio::test]
    async fn test_singleflight_concurrent_shards() {
        let sf = Singleflight::new();
        let mut handles = Vec::new();

        for i in 0..64 {
            let sf_clone = sf.clone();
            handles.push(tokio::spawn(async move {
                let wire: Arc<[u8]> = Arc::from(format!("concurrent-{}.com", i % 8).into_bytes());
                match sf_clone.acquire(wire) {
                    FlightRole::Leader(leader) => {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        drop(leader);
                    }
                    FlightRole::Waiter(waiter) => {
                        let _ = waiter.receive().await;
                    }
                    FlightRole::Ready(_) | FlightRole::Failed(_) | FlightRole::Rejected => {}
                }
            }));
        }

        for h in handles {
            let _ = h.await;
        }

        assert_eq!(sf.active_len(), 0);
    }

    #[tokio::test]
    async fn scoped_singleflight_isolates_active_quota_and_entries_across_scopes() {
        let shared = Singleflight::new();
        let slow = shared.scoped();
        let healthy = shared.scoped();

        let mut leaders = Vec::with_capacity(MAX_ACTIVE_FLIGHTS);
        for i in 0..MAX_ACTIVE_FLIGHTS {
            let wire: Arc<[u8]> = Arc::from(format!("slow-{i}.test").into_bytes());
            match slow.acquire(wire) {
                FlightRole::Leader(l) => leaders.push(l),
                _ => panic!("expected leader for slow scope"),
            }
        }
        assert_eq!(slow.active_len(), MAX_ACTIVE_FLIGHTS);
        assert_eq!(healthy.active_len(), 0);

        // Slow scope is saturated.
        assert!(matches!(
            slow.acquire(Arc::from(b"slow-overflow.test" as &[u8])),
            FlightRole::Rejected
        ));

        // Healthy scope sharing the same shard table still has full independent quota
        // and does not collide with identical wire bytes in slow scope.
        let same_wire: Arc<[u8]> = Arc::from(b"slow-0.test" as &[u8]);
        let healthy_leader = match healthy.acquire(same_wire) {
            FlightRole::Leader(l) => l,
            _ => panic!("healthy scope must not be blocked or coalesced with slow scope"),
        };
        assert_eq!(healthy.active_len(), 1);
        drop(healthy_leader);
        assert_eq!(healthy.active_len(), 0);
        drop(leaders);
        assert_eq!(slow.active_len(), 0);
    }
}
