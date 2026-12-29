use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

const RECENT_PROBE_WINDOW: Duration = Duration::from_secs(10);
const RECENT_PROBE_MAX_ENTRIES: usize = 4096;

use super::{
    config::{
        EcmpOption, EcmpTransport, GlobalEcmpConfig, QUIC_PLAN, ResolvedEcmpConfig, TCP_PLAN,
    },
    pool::EcmpTarget,
    port_guard::LocalPortGuard,
    quality::round_ms,
    scheduler,
    scope::LocalIpCache,
    stats::{EcmpStatusResponse, EcmpSummarySnapshot, EcmpTargetSnapshot},
};
#[cfg(test)]
use crate::Error;
use crate::{app::dns::ThreadSafeDNSResolver, proxy::OutboundNode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TargetSource {
    Static,
    Provider(usize),
    #[cfg(test)]
    Manual,
}

struct RegisteredEntry {
    id: String,
    provider: String,
    target: Weak<EcmpTarget>,
}

#[derive(Default)]
struct RegistryState {
    sources: HashMap<TargetSource, Vec<RegisteredEntry>>,
    /// `(provider, name)` keys manually disabled by the user so provider
    /// refreshes keep those nodes disabled.
    disabled_keys: HashSet<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetestOutcome {
    Scheduled(String),
    Disabled(String),
    NotFound,
}

pub struct EcmpManager {
    pub(crate) global_cfg: GlobalEcmpConfig,
    default_resolved_cfg: [Option<Arc<ResolvedEcmpConfig>>; 2],
    tcp_guard: OnceLock<Arc<LocalPortGuard>>,
    quic_guard: OnceLock<Arc<LocalPortGuard>>,
    local_ip_cache: Arc<LocalIpCache>,
    registry: Mutex<RegistryState>,
    target_count: AtomicUsize,
    registry_version: AtomicU64,
    recent_launches: Mutex<VecDeque<Instant>>,
    pub(crate) global_inflight: Arc<AtomicUsize>,
    pub(crate) wake: Arc<Notify>,
}

impl std::fmt::Debug for EcmpManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcmpManager")
            .field("global_rate", &self.global_cfg.global_rate)
            .field("global_concurrency", &self.global_cfg.global_concurrency)
            .finish()
    }
}

impl EcmpManager {
    pub fn new(global_cfg: GlobalEcmpConfig) -> Arc<Self> {
        let default_opt = EcmpOption {
            enabled: true,
            ..Default::default()
        };
        let default_resolved_cfg = [TCP_PLAN, QUIC_PLAN].map(|plan| {
            default_opt.resolve_with_plan(&global_cfg, plan).ok().map(Arc::new)
        });
        Arc::new(Self {
            global_cfg,
            default_resolved_cfg,
            tcp_guard: OnceLock::new(),
            quic_guard: OnceLock::new(),
            local_ip_cache: Arc::new(LocalIpCache::new()),
            registry: Mutex::new(RegistryState::default()),
            target_count: AtomicUsize::new(0),
            registry_version: AtomicU64::new(1),
            recent_launches: Mutex::new(VecDeque::new()),
            global_inflight: Arc::new(AtomicUsize::new(0)),
            wake: Arc::new(Notify::new()),
        })
    }

    fn guard_for(&self, transport: EcmpTransport) -> &Arc<LocalPortGuard> {
        let slot = match transport {
            EcmpTransport::Tcp => &self.tcp_guard,
            EcmpTransport::Quic => &self.quic_guard,
        };
        slot.get_or_init(|| Arc::new(LocalPortGuard::new()))
    }

    pub fn local_ip_cache(&self) -> &Arc<LocalIpCache> {
        &self.local_ip_cache
    }

    /// Lock-free check used by the outbound reference tracker to skip ECMP
    /// selection traversal entirely when no ECMP targets are published.
    #[inline]
    pub fn has_registered_targets(&self) -> bool {
        self.target_count.load(Ordering::Relaxed) > 0
    }

    /// Monotonic version bumped whenever published target sources change or
    /// dead entries are pruned, allowing the scheduler to cache its live
    /// target snapshot across events.
    #[inline]
    pub(crate) fn registry_version(&self) -> u64 {
        self.registry_version.load(Ordering::Acquire)
    }

    #[inline]
    fn bump_registry_version(&self) {
        self.registry_version.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn record_probe_launch(&self, now: Instant) {
        let mut q = self.recent_launches.lock();
        let cutoff = now.checked_sub(RECENT_PROBE_WINDOW);
        if let Some(cutoff) = cutoff {
            while q.front().is_some_and(|&ts| ts < cutoff) {
                q.pop_front();
            }
        }
        if q.len() >= RECENT_PROBE_MAX_ENTRIES {
            q.pop_front();
        }
        q.push_back(now);
    }

    /// Actual probe launch rate (probes/sec) averaged over the last 10 seconds.
    pub fn recent_probe_rate_10s(&self) -> f64 {
        self.recent_probe_rate_10s_at(Instant::now())
    }

    pub(crate) fn recent_probe_rate_10s_at(&self, now: Instant) -> f64 {
        let mut q = self.recent_launches.lock();
        if let Some(cutoff) = now.checked_sub(RECENT_PROBE_WINDOW) {
            while q.front().is_some_and(|&ts| ts < cutoff) {
                q.pop_front();
            }
        }
        ((q.len() as f64 / RECENT_PROBE_WINDOW.as_secs_f64()) * 10.0).round() / 10.0
    }

    /// Create an ECMP target from an already-validated `ResolvedEcmpConfig`
    /// without registering it for background probing.
    ///
    /// Candidate outbounds built during config loading or provider refresh use
    /// this method so unvalidated/unpublished candidates never trigger DNS
    /// lookups, TCP probes, or `/ecmp` entries.
    pub fn create_target_with_resolved(
        &self,
        name: String,
        server: String,
        port: u16,
        resolved_raw: ResolvedEcmpConfig,
    ) -> Arc<EcmpTarget> {
        let resolved = self.default_resolved_cfg.iter().flatten()
            .find(|shared| shared.as_ref() == &resolved_raw)
            .cloned()
            .unwrap_or_else(|| Arc::new(resolved_raw));
        let guard = self.guard_for(resolved.plan.transport);
        EcmpTarget::new(
            name,
            server,
            port,
            resolved,
            Arc::clone(guard),
            Arc::clone(&self.local_ip_cache),
            Arc::clone(&self.wake),
        )
    }

    /// Publish (or replace) the active set of statically configured ECMP
    /// outbounds once the outbound graph has been validated and committed.
    pub fn replace_static_targets(&self, nodes: &[OutboundNode]) {
        self.replace_source_nodes(TargetSource::Static, nodes);
    }

    /// Retire all statically configured ECMP outbounds (e.g. on manager drop).
    pub fn remove_static_targets(&self) {
        self.remove_source(TargetSource::Static);
    }

    /// Atomically replace the active ECMP targets published by a proxy
    /// provider snapshot.
    ///
    /// Retired targets are immediately removed from scheduling even if
    /// existing long-lived connections still hold `EcmpPortLease` references;
    /// those leases continue releasing `LocalPortGuard` cleanly on close.
    pub fn replace_provider_targets(
        &self,
        provider_key: usize,
        nodes: &[OutboundNode],
    ) {
        self.replace_source_nodes(TargetSource::Provider(provider_key), nodes);
    }

    /// Retire all ECMP targets belonging to a dropped proxy provider.
    pub fn remove_provider_targets(&self, provider_key: usize) {
        self.remove_source(TargetSource::Provider(provider_key));
    }

    fn replace_source_nodes(&self, source: TargetSource, nodes: &[OutboundNode]) {
        let entries: Vec<_> = nodes
            .iter()
            .filter_map(|node| {
                let target = node.ecmp_target()?;
                Some(RegisteredEntry {
                    id: node.api_id(),
                    provider: node.provider_name().to_owned(),
                    target: Arc::downgrade(target),
                })
            })
            .collect();

        // Serialize publication and API toggles in registry -> target lock order.
        let should_wake = {
            let mut reg = self.registry.lock();
            if !reg.disabled_keys.is_empty() {
                for entry in &entries {
                    if let Some(target) = entry.target.upgrade()
                        && reg.disabled_keys.contains(&(
                            entry.provider.clone(), target.name.clone(),
                        ))
                    {
                        target.set_enabled(false);
                    }
                }
            }
            let had_prev = reg.sources.contains_key(&source);
            let has_new = !entries.is_empty();
            if has_new {
                reg.sources.insert(source, entries);
            } else {
                reg.sources.remove(&source);
            }
            let total: usize = reg.sources.values().map(Vec::len).sum();
            self.target_count.store(total, Ordering::Relaxed);
            if had_prev || has_new {
                self.bump_registry_version();
            }
            had_prev || has_new
        };

        if should_wake {
            self.wake.notify_one();
        }
    }

    fn remove_source(&self, source: TargetSource) {
        let removed = {
            let mut reg = self.registry.lock();
            let removed = reg.sources.remove(&source).is_some();
            if removed {
                let total: usize = reg.sources.values().map(Vec::len).sum();
                self.target_count.store(total, Ordering::Relaxed);
                self.bump_registry_version();
            }
            removed
        };
        if removed {
            self.wake.notify_one();
        }
    }

    #[cfg(test)]
    pub fn register_target(
        &self,
        name: String,
        server: String,
        port: u16,
        opt: &EcmpOption,
    ) -> Result<Arc<EcmpTarget>, Error> {
        use std::{
            hash::{BuildHasher, RandomState},
            sync::LazyLock,
        };

        static TEST_ID_HASHER: LazyLock<RandomState> =
            LazyLock::new(RandomState::new);

        let resolved_raw = opt.resolve_for_server(&server, TCP_PLAN, &self.global_cfg)?;
        let target = self.create_target_with_resolved(name, server, port, resolved_raw);
        let id = format!(
            "{:016x}",
            TEST_ID_HASHER.hash_one(Arc::as_ptr(&target) as usize)
        );
        {
            let mut reg = self.registry.lock();
            reg.sources
                .entry(TargetSource::Manual)
                .or_default()
                .push(RegisteredEntry {
                    id,
                    provider: String::new(),
                    target: Arc::downgrade(&target),
                });
            let total: usize = reg.sources.values().map(Vec::len).sum();
            self.target_count.store(total, Ordering::Relaxed);
            self.bump_registry_version();
        }
        self.wake.notify_one();
        Ok(target)
    }

    fn collect_live<T>(
        &self,
        mut map: impl FnMut(&RegisteredEntry, Arc<EcmpTarget>) -> T,
    ) -> Vec<T> {
        let mut reg = self.registry.lock();
        let mut alive = Vec::with_capacity(self.target_count.load(Ordering::Relaxed));
        let mut pruned = false;
        reg.sources.retain(|_, list| {
            list.retain(|entry| match entry.target.upgrade() {
                Some(t) => {
                    alive.push(map(entry, t));
                    true
                }
                None => {
                    pruned = true;
                    false
                }
            });
            !list.is_empty()
        });
        self.target_count.store(alive.len(), Ordering::Relaxed);
        if pruned {
            self.bump_registry_version();
        }
        alive
    }

    pub fn live_targets(&self) -> Vec<Arc<EcmpTarget>> {
        self.collect_live(|_, target| target)
    }

    fn live_entries(&self) -> Vec<(String, String, Arc<EcmpTarget>)> {
        self.collect_live(|entry, target| {
            (entry.id.clone(), entry.provider.clone(), target)
        })
    }

    #[cfg(test)]
    pub fn has_targets(&self) -> bool {
        !self.live_targets().is_empty()
    }

    pub fn notify_priority_changed(&self) {
        self.wake.notify_one();
    }

    /// Enable or disable ECMP probing and preferred-port dialing for the
    /// published target matching `id` (the node's `OutboundNode::api_id()`).
    /// Returns the target's display name when found.
    pub fn set_target_enabled(&self, id: &str, enabled: bool) -> Option<String> {
        let (target, changed) = {
            let mut reg = self.registry.lock();
            let (provider, target) = reg
                .sources
                .values()
                .flat_map(|list| list.iter())
                .find(|entry| entry.id == id)
                .and_then(|entry| {
                    entry
                        .target
                        .upgrade()
                        .map(|t| (entry.provider.clone(), t))
                })?;
            let key = (provider, target.name.clone());
            if enabled {
                reg.disabled_keys.remove(&key);
            } else {
                reg.disabled_keys.insert(key);
            }
            let changed = target.set_enabled(enabled);
            (target, changed)
        };
        if changed {
            self.wake.notify_one();
        }
        Some(target.name.clone())
    }

    /// Trigger an immediate retest for the published ECMP target matching
    /// `id` (the node's `OutboundNode::api_id()`).
    pub fn trigger_retest(&self, id: &str) -> RetestOutcome {
        let found = {
            let reg = self.registry.lock();
            reg.sources
                .values()
                .flat_map(|list| list.iter())
                .find(|entry| entry.id == id)
                .and_then(|entry| entry.target.upgrade())
        };
        let Some(target) = found else {
            return RetestOutcome::NotFound;
        };
        if !target.request_retest() {
            return RetestOutcome::Disabled(target.name.clone());
        }
        self.wake.notify_one();
        RetestOutcome::Scheduled(target.name.clone())
    }

    pub fn status_snapshot(&self) -> EcmpStatusResponse {
        let mut targets: Vec<EcmpTargetSnapshot> = self
            .live_entries()
            .into_iter()
            .map(|(id, provider, t)| t.snapshot_with_identity(id, provider))
            .collect();
        targets.sort_by(|a, b| {
            a.provider
                .cmp(&b.provider)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut selected_targets = 0usize;
        let mut active_targets = 0usize;
        let mut warming_targets = 0usize;
        let mut cooling_targets = 0usize;
        let mut paused_targets = 0usize;
        let mut observe_targets = 0usize;
        let mut disabled_targets = 0usize;
        let mut total_available = 0usize;
        let mut total_cooling = 0usize;
        let mut total_in_use = 0usize;
        let mut total_issued = 0u64;
        let mut total_fallback = 0u64;
        let mut total_preferred_failed = 0u64;
        let mut gain_sum = 0.0f64;
        let mut p95_sum = 0.0;
        let mut p95_count = 0usize;
        let mut gain_count = 0usize;

        for t in &targets {
            if t.enabled && t.selected {
                selected_targets += 1;
            }
            match t.state {
                "active" => active_targets += 1,
                "warming" => warming_targets += 1,
                "cooling" => cooling_targets += 1,
                "paused" => paused_targets += 1,
                "observe" => observe_targets += 1,
                "disabled" => disabled_targets += 1,
                _ => {}
            }
            if t.enabled {
                total_available += t.available;
                total_cooling += t.cooling;
                if let Some(g) = t.p95_gain_ms {
                    p95_sum += g;
                    p95_count += 1;
                }
                if let Some(g) = t.gain_ms {
                    gain_sum += g;
                    gain_count += 1;
                }
            }
            total_in_use += t.in_use;
            total_issued += t.issued;
            total_fallback += t.fallback_empty
                + t.fallback_inactive
                + t.fallback_bind_error
                + t.fallback_connect_error;
            total_preferred_failed += t.preferred_failed;
        }

        let total_outcomes = total_issued + total_fallback + total_preferred_failed;
        let hit_rate = if total_outcomes > 0 {
            Some(
                ((total_issued as f64 / total_outcomes as f64) * 10000.0).round()
                    / 10000.0,
            )
        } else {
            None
        };
        let avg_gain_ms = if gain_count > 0 {
            Some(round_ms(gain_sum / gain_count as f64))
        } else {
            None
        };

        let budgets = self.global_cfg.effective_budgets();
        let recent_probe_rate_10s = self.recent_probe_rate_10s();

        EcmpStatusResponse {
            enabled: !targets.is_empty(),
            summary: EcmpSummarySnapshot {
                total_targets: targets.len(),
                selected_targets,
                active_targets,
                warming_targets,
                cooling_targets,
                paused_targets,
                observe_targets,
                disabled_targets,
                total_available,
                total_cooling,
                total_in_use,
                total_issued,
                total_fallback,
                total_preferred_failed,
                hit_rate,
                avg_gain_ms,
                avg_p95_gain_ms: (p95_count > 0)
                    .then(|| round_ms(p95_sum / p95_count as f64)),
                global_inflight: self.global_inflight.load(Ordering::Relaxed),
                global_rate_limit: budgets.global_rate,
                global_concurrency_limit: budgets.global_concurrency,
                selected_rate_limit: budgets.selected_rate,
                selected_concurrency_limit: budgets.selected_concurrency,
                recent_probe_rate_10s,
            },
            targets,
        }
    }

    pub async fn run_scheduler(
        self: Arc<Self>,
        resolver: ThreadSafeDNSResolver,
        default_so_mark: Option<u32>,
        cancel: CancellationToken,
    ) {
        scheduler::run_scheduler(self, resolver, default_so_mark, cancel).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_probe_rate_10s_evicts_samples_outside_window() {
        let mgr = EcmpManager::new(GlobalEcmpConfig::default());
        let t0 = Instant::now();

        // 5 samples strictly outside the [t0 + 2s, t0 + 12s] window.
        for ms in [0u64, 200, 500, 1000, 1500] {
            mgr.record_probe_launch(t0 + Duration::from_millis(ms));
        }
        // 15 samples inside the 10-second window ending at t0 + 12s.
        for i in 0..15u64 {
            mgr.record_probe_launch(t0 + Duration::from_secs(3) + Duration::from_millis(i * 500));
        }

        let rate = mgr.recent_probe_rate_10s_at(t0 + Duration::from_secs(12));
        assert!(
            (rate - 1.5).abs() < 1e-6,
            "expected 15 launches / 10s = 1.5/s after evicting expired entries, got {rate}"
        );
        assert_eq!(mgr.recent_launches.lock().len(), 15);

        // After advancing past all samples, rate drops cleanly to 0.0 and queue empties.
        let rate_after = mgr.recent_probe_rate_10s_at(t0 + Duration::from_secs(30));
        assert_eq!(rate_after, 0.0);
        assert!(mgr.recent_launches.lock().is_empty());
    }

    #[test]
    fn duplicate_names_across_providers_have_distinct_ids_and_targeted_retest() {
        use arc_swap::ArcSwap;
        use crate::app::outbound::manager::OutboundManager;
        use crate::config::internal::proxy::OutboundProxyProtocol;

        let mgr = EcmpManager::new(GlobalEcmpConfig::default());
        let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
        let make_node = |provider: &str, port: u16| {
            let yaml = format!(
                "type: socks5\nname: HK 01\nserver: 127.0.0.1\nport: {port}\necmp: true\n"
            );
            let proto: OutboundProxyProtocol = yaml_serde::from_str(&yaml).unwrap();
            let mut nodes = OutboundManager::load_provider_outbounds_with_ecmp(
                vec![proto],
                &registry,
                None,
                Some(&mgr),
            )
            .unwrap();
            OutboundNode::attach_provider(&mut nodes, provider);
            nodes
        };

        let sub_a = make_node("Sub-A", 1080);
        let sub_b = make_node("Sub-B", 1081);

        // Creating candidate nodes must NOT register them yet.
        assert!(!mgr.has_registered_targets());
        assert!(mgr.live_targets().is_empty());

        mgr.replace_provider_targets(1, &sub_a);
        mgr.replace_provider_targets(2, &sub_b);

        let snap = mgr.status_snapshot();
        assert_eq!(snap.targets.len(), 2);
        let entry_a = snap.targets.iter().find(|t| t.provider == "Sub-A").unwrap();
        let entry_b = snap.targets.iter().find(|t| t.provider == "Sub-B").unwrap();
        assert_eq!(entry_a.name, "HK 01");
        assert_eq!(entry_b.name, "HK 01");
        assert_eq!(entry_a.id, sub_a[0].api_id());
        assert_eq!(entry_b.id, sub_b[0].api_id());
        assert_ne!(entry_a.id, entry_b.id);

        // Retest by display name must not match; retest by opaque ID targets only Sub-B.
        assert_eq!(mgr.trigger_retest("HK 01"), RetestOutcome::NotFound);
        assert_eq!(mgr.trigger_retest("nonexistent-id"), RetestOutcome::NotFound);
        assert_eq!(
            mgr.trigger_retest(&entry_b.id),
            RetestOutcome::Scheduled("HK 01".to_string())
        );

        let target_a = sub_a[0].ecmp_target().unwrap();
        let target_b = sub_b[0].ecmp_target().unwrap();
        assert!(!target_a.is_retest_requested());
        assert!(target_b.is_retest_requested());

        // Removing provider 1 leaves only Sub-B.
        mgr.remove_provider_targets(1);
        let snap2 = mgr.status_snapshot();
        assert_eq!(snap2.targets.len(), 1);
        assert_eq!(snap2.targets[0].id, entry_b.id);
    }

    #[test]
    fn disabled_state_persists_across_provider_refresh_and_updates_summary() {
        use arc_swap::ArcSwap;
        use crate::app::outbound::manager::OutboundManager;
        use crate::config::internal::proxy::OutboundProxyProtocol;

        let mgr = EcmpManager::new(GlobalEcmpConfig::default());
        let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
        let make_node = |provider: &str, port: u16| {
            let yaml = format!(
                "type: socks5\nname: HK 01\nserver: 127.0.0.1\nport: {port}\necmp: true\n"
            );
            let proto: OutboundProxyProtocol = yaml_serde::from_str(&yaml).unwrap();
            let mut nodes = OutboundManager::load_provider_outbounds_with_ecmp(
                vec![proto],
                &registry,
                None,
                Some(&mgr),
            )
            .unwrap();
            OutboundNode::attach_provider(&mut nodes, provider);
            nodes
        };

        let sub_a = make_node("Sub-A", 1080);
        let sub_b = make_node("Sub-B", 1081);
        sub_a[0].ecmp_target().unwrap().set_selected(true);
        sub_a[0].ecmp_target().unwrap().seed_ready_port(61200, 18.0);
        sub_b[0].ecmp_target().unwrap().seed_ready_port(61201, 20.0);

        mgr.replace_provider_targets(1, &sub_a);
        mgr.replace_provider_targets(2, &sub_b);

        assert_eq!(
            mgr.set_target_enabled(&sub_a[0].api_id(), false).as_deref(),
            Some("HK 01")
        );
        assert!(!sub_a[0].ecmp_target().unwrap().is_enabled());
        assert!(sub_b[0].ecmp_target().unwrap().is_enabled());
        assert_eq!(
            mgr.trigger_retest(&sub_a[0].api_id()),
            RetestOutcome::Disabled("HK 01".to_string())
        );

        let snap = mgr.status_snapshot();
        assert_eq!(snap.summary.disabled_targets, 1);
        assert_eq!(snap.summary.selected_targets, 0);
        assert_eq!(snap.summary.total_available, 1);
        let a_snap = snap.targets.iter().find(|t| t.provider == "Sub-A").unwrap();
        assert!(!a_snap.enabled);
        assert_eq!(a_snap.state, "disabled");
        assert_eq!(a_snap.next_probe_at, 0);

        // Provider refresh replaces Sub-A with a new instance; disabled state must persist.
        let sub_a_refreshed = make_node("Sub-A", 1080);
        mgr.replace_provider_targets(1, &sub_a_refreshed);
        assert!(!sub_a_refreshed[0].ecmp_target().unwrap().is_enabled());
        assert!(!sub_a_refreshed[0].ecmp_summary().unwrap().enabled);
        assert_eq!(sub_a_refreshed[0].ecmp_summary().unwrap().state, "disabled");

        // Re-enabling updates live target and clears the persisted disabled key.
        assert_eq!(
            mgr.set_target_enabled(&sub_a_refreshed[0].api_id(), true).as_deref(),
            Some("HK 01")
        );
        assert!(sub_a_refreshed[0].ecmp_target().unwrap().is_enabled());
        let sub_a_refreshed2 = make_node("Sub-A", 1080);
        mgr.replace_provider_targets(1, &sub_a_refreshed2);
        assert!(sub_a_refreshed2[0].ecmp_target().unwrap().is_enabled());
    }

    #[test]
    fn registry_and_target_agree_during_concurrent_toggles() {
        use std::{sync::Barrier, thread};

        let mgr = EcmpManager::new(GlobalEcmpConfig::default());
        let target = mgr.register_target(
            "node".into(), "127.0.0.1".into(), 443, &EcmpOption::default(),
        ).unwrap();
        let id = mgr.status_snapshot().targets.remove(0).id;
        let key = (String::new(), target.name.clone());
        let start = Barrier::new(3);
        thread::scope(|threads| {
            for initial in [true, false] {
                let (mgr, id, start) = (&mgr, &id, &start);
                threads.spawn(move || {
                    start.wait();
                    for i in 0..256 {
                        mgr.set_target_enabled(id, initial ^ (i % 2 == 0)).unwrap();
                    }
                });
            }
            start.wait();
            for _ in 0..512 {
                let reg = mgr.registry.lock();
                assert_eq!(target.is_enabled(), !reg.disabled_keys.contains(&key));
            }
        });
        assert_eq!(target.is_enabled(), !mgr.registry.lock().disabled_keys.contains(&key));
    }

    #[test]
    fn port_guards_initialize_lazily_per_transport() {
        let mgr = EcmpManager::new(GlobalEcmpConfig::default());
        assert!(mgr.tcp_guard.get().is_none());
        assert!(mgr.quic_guard.get().is_none());

        let tcp_cfg = EcmpOption {
            enabled: true,
            ..Default::default()
        }
        .resolve_with_plan(&mgr.global_cfg, TCP_PLAN)
        .unwrap();
        let _tcp = mgr.create_target_with_resolved(
            "tcp-node".to_owned(),
            "127.0.0.1".to_owned(),
            443,
            tcp_cfg,
        );
        assert!(mgr.tcp_guard.get().is_some());
        assert!(mgr.quic_guard.get().is_none());

        let quic_cfg = EcmpOption {
            enabled: true,
            ..Default::default()
        }
        .resolve_with_plan(&mgr.global_cfg, QUIC_PLAN)
        .unwrap();
        let _quic = mgr.create_target_with_resolved(
            "quic-node".to_owned(),
            "127.0.0.1".to_owned(),
            443,
            quic_cfg,
        );
        assert!(mgr.quic_guard.get().is_some());
    }
}
