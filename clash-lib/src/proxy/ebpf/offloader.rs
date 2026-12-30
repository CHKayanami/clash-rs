use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock, Weak};

use clash_ebpf::EbpfManager;
use parking_lot::Mutex;
use tokio::sync::{Notify, mpsc};
use tokio::task::AbortHandle;

use super::utils::is_reserved_ip;
use crate::app::api::handlers::ebpf::{
    DomainQueryResponse, IpQueryResponse, OffloadStatusCounts,
};
use crate::app::dispatcher::{Dispatcher, RouteOffloadEvent};
pub(crate) use crate::app::dispatcher::RouteOffloadAction as RoutingAction;
use crate::app::dns::{ClashResolver, ThreadSafeDNSResolver};
use crate::app::outbound::route_state::{DirectOutboundsState, RouteStateHub};
use crate::app::remote_content_manager::providers::rule_provider::CidrTrie;
use crate::common::domain::has_valid_domain_labels;
use crate::config::def::RunMode;
use crate::proxy::OutboundType;

mod dns_queue;
mod flush;
mod state;

use dns_queue::{DNS_QUEUE_CAPACITY, Pending};

use state::{
    DnsObservation, Observation, OffloadDesiredState, Policy,
    RouteDomainObservation, RouteIpObservation,
};

pub type DomainKey = Arc<str>;

impl RoutingAction {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Proxy => "proxy",
        }
    }
}

pub(super) fn run_mode_str(mode: RunMode) -> &'static str {
    match mode {
        RunMode::Rule => "rule",
        RunMode::Global => "global",
        RunMode::Direct => "direct",
    }
}

pub fn normalize_domain(domain: &str) -> Option<DomainKey> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.parse::<IpAddr>().is_ok()
        || !has_valid_domain_labels(trimmed)
    {
        return None;
    }
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(Arc::from(trimmed.to_ascii_lowercase()))
    } else {
        Some(Arc::from(trimmed))
    }
}

pub(crate) async fn evaluate_dns_offload(
    dispatcher: &Dispatcher,
    domain: &str,
    ips: &[IpAddr],
) -> (RoutingAction, Arc<str>, bool) {
    let router = dispatcher.router();
    let (sess, outbound, rule) = router.match_domain_probe(domain, ips).await;
    let rule_offloadable = router.is_match_offloadable(&sess, rule, true);
    let handler = dispatcher
        .outbound_manager()
        .get_outbound_or_direct(outbound);
    let action = if rule_offloadable
        && handler.effective_outbound_type() == OutboundType::Direct
    {
        RoutingAction::Direct
    } else {
        RoutingAction::Proxy
    };
    (action, Arc::from(handler.name()), rule_offloadable)
}

struct Runtime {
    state: OffloadDesiredState,
    mode: RunMode,
    snapshot: Arc<DirectOutboundsState>,
    uncertain: HashSet<IpAddr>,
    pending: HashMap<DomainKey, Pending>,
    dns_sequence: u64,
    affected: HashSet<IpAddr>,
}

impl Runtime {
    fn new(snapshot: Arc<DirectOutboundsState>) -> Self {
        Self {
            state: OffloadDesiredState::new(), mode: RunMode::Rule,
            snapshot, uncertain: HashSet::new(),
            pending: HashMap::new(), dns_sequence: 0, affected: HashSet::new(),
        }
    }

    fn reconcile(&mut self, snapshot: Arc<DirectOutboundsState>) -> bool {
        if snapshot.generation <= self.snapshot.generation {
            return false;
        }
        let previous = &self.snapshot.direct;
        let mut changes = HashMap::new();
        for name in previous.difference(&snapshot.direct) {
            changes.insert(name.clone(), RoutingAction::Proxy);
        }
        for name in snapshot.direct.difference(previous) {
            changes.insert(name.clone(), RoutingAction::Direct);
        }
        if !changes.is_empty() {
            self.state.reconcile_outbounds(&changes);
        }
        self.snapshot = snapshot;
        !self.state.dirty_ips.is_empty()
    }

    fn observe(&mut self, mut observation: Observation) {
        observation.reconcile(&self.snapshot.direct);
        self.state.observe(observation, &mut self.affected);
        self.state.recompute_ips(self.affected.iter().copied());
        // During kernel backoff, evicted addresses that never reached the
        // kernel must not accumulate. A concurrent flush rechecks its batch.
        for ip in self.affected.drain() {
            if !self.state.desired.contains(&ip) && !self.state.applied.contains(&ip)
                && !self.uncertain.contains(&ip)
            {
                self.state.dirty_ips.remove(&ip);
            }
        }
    }
}

pub struct DirectOffloader {
    runtime: Mutex<Runtime>,
    notify: Arc<Notify>,
    route_state: Arc<RouteStateHub>,
    dns_tx: mpsc::Sender<DomainKey>,
    resolver: Weak<dyn ClashResolver>,
    bypass_dst_trie: Arc<CidrTrie>,
    proxy_dst_trie: Arc<CidrTrie>,
    tasks: OnceLock<[AbortHandle; 3]>,
    #[cfg(test)]
    pub(crate) recorded_events: Mutex<Vec<RouteOffloadEvent>>,
    #[cfg(test)]
    pub(crate) recorded_modes: Mutex<Vec<RunMode>>,
}

impl Drop for DirectOffloader {
    fn drop(&mut self) { self.stop(); }
}

impl DirectOffloader {
    pub fn new(
        manager: Weak<EbpfManager>,
        resolver: ThreadSafeDNSResolver,
        bypass_dst_trie: Arc<CidrTrie>,
        proxy_dst_trie: Arc<CidrTrie>,
        dispatcher: &Arc<Dispatcher>,
    ) -> Arc<Self> {
        let outbound = dispatcher.outbound_manager();
        let hub = outbound.route_state().clone();
        let handle = Self::spawn(
            manager, resolver, bypass_dst_trie, proxy_dst_trie,
            Arc::downgrade(dispatcher), hub, outbound.direct_outbound_names(),
        );
        outbound.ensure_route_state_tracker();
        handle
    }

    fn spawn(
        manager: Weak<EbpfManager>,
        resolver: ThreadSafeDNSResolver,
        bypass_dst_trie: Arc<CidrTrie>,
        proxy_dst_trie: Arc<CidrTrie>,
        dispatcher: Weak<Dispatcher>,
        route_state: Arc<RouteStateHub>,
        initial_direct: HashSet<Arc<str>>,
    ) -> Arc<Self> {
        // Pin the subscription before seeding so a retiring worker cannot
        // clear the snapshot between initialization and the first read.
        let mut rx = route_state.subscribe_direct_outbounds();
        route_state.seed_direct_outbounds(initial_direct);
        let snapshot = rx.borrow().clone();
        let (dns_tx, dns_rx) = mpsc::channel(DNS_QUEUE_CAPACITY);
        let notify = Arc::new(Notify::new());
        let handle = Arc::new(Self {
            runtime: Mutex::new(Runtime::new(snapshot)),
            notify: notify.clone(),
            route_state,
            dns_tx,
            resolver: Arc::downgrade(&resolver),
            bypass_dst_trie,
            proxy_dst_trie,
            tasks: OnceLock::new(),
            #[cfg(test)]
            recorded_events: Mutex::default(),
            #[cfg(test)]
            recorded_modes: Mutex::default(),
        });
        let weak = Arc::downgrade(&handle);
        let dns = tokio::spawn(dns_queue::run(weak.clone(), dispatcher, dns_rx));
        let flush = tokio::spawn(flush::run(weak.clone(), manager, notify));
        let routes = tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                let Some(handle) = weak.upgrade() else {
                    break;
                };
                let snapshot = rx.borrow().clone();
                handle.apply_direct_snapshot(snapshot);
            }
        });
        handle.tasks.set([routes.abort_handle(), dns.abort_handle(), flush.abort_handle()])
            .expect("offload workers initialized once");
        handle
    }

    #[cfg(test)]
    pub(crate) fn recording() -> Arc<Self> {
        use crate::app::dns::MockClashResolver;
        Self::for_test(Arc::new(MockClashResolver::new()),
            Arc::new(CidrTrie::new()), Arc::new(CidrTrie::new()))
    }

    #[cfg(test)]
    fn for_test(
        resolver: ThreadSafeDNSResolver,
        bypass: Arc<CidrTrie>,
        proxy: Arc<CidrTrie>,
    ) -> Arc<Self> {
        let hub = Arc::new(RouteStateHub::new());
        Self::spawn(Weak::new(), resolver, bypass, proxy, Weak::new(), hub,
            HashSet::from(["DIRECT".into()]))
    }

    pub(super) fn is_direct_epoch_synced(&self) -> bool {
        self.route_state.is_direct_epoch_synced()
    }

    fn apply_direct_snapshot(&self, snapshot: Arc<DirectOutboundsState>) {
        let should_notify = {
            let mut runtime = self.runtime.lock();
            runtime.reconcile(snapshot)
        };
        if should_notify {
            self.notify.notify_one();
        }
    }

    /// Steady-state fast path uses a single lock-free atomic check on
    /// `direct_generation`, avoiding the `watch` channel's `RwLock` unless a
    /// newer authoritative DIRECT snapshot was published.
    fn sync_published_direct_snapshot_locked(&self, runtime: &mut Runtime) -> bool {
        let hub = &self.route_state;
        if hub.direct_generation() <= runtime.snapshot.generation {
            return false;
        }
        let snapshot = hub.direct_outbounds();
        runtime.reconcile(snapshot)
    }

    pub(super) fn sync_published_direct_snapshot(&self) {
        let should_notify = {
            let mut runtime = self.runtime.lock();
            self.sync_published_direct_snapshot_locked(&mut runtime)
        };
        if should_notify {
            self.notify.notify_one();
        }
    }

    fn update(&self, f: impl FnOnce(&mut Runtime)) {
        let mut runtime = self.runtime.lock();
        self.sync_published_direct_snapshot_locked(&mut runtime);
        f(&mut runtime);
        if !runtime.state.dirty_ips.is_empty() {
            self.notify.notify_one();
        }
    }

    fn apply_mode_transition(
        state: &mut OffloadDesiredState,
        active_mode: &mut RunMode,
        next_mode: RunMode,
    ) {
        if *active_mode == next_mode {
            return;
        }
        let was_global = *active_mode == RunMode::Global;
        *active_mode = next_mode;
        if next_mode == RunMode::Global {
            state.dirty_ips.extend(state.applied.iter().copied());
        } else if was_global {
            state.dirty_ips.extend(state.desired.iter().copied());
            state.dirty_ips.extend(state.applied.iter().copied());
        }
    }

    pub fn stop(&self) {
        if let Some(tasks) = self.tasks.get() {
            for task in tasks { task.abort(); }
        }
    }

    fn classify_static_ip(&self, ip: IpAddr) -> &'static str {
        if is_reserved_ip(ip) {
            return "reserved";
        }
        if self
            .resolver
            .upgrade()
            .is_some_and(|resolver| resolver.is_fake_ip(ip))
        {
            return "fake_ip";
        }
        if self.bypass_dst_trie.contains(ip) {
            return "static_bypass";
        }
        if self.proxy_dst_trie.contains(ip) {
            return "static_proxy";
        }
        "none"
    }

    fn should_skip_ip(&self, ip: IpAddr) -> bool {
        self.classify_static_ip(ip) != "none"
    }

    pub fn status(&self) -> (&'static str, OffloadStatusCounts) {
        let runtime = self.runtime.lock();
        (run_mode_str(runtime.mode), runtime.state.status_counts())
    }

    pub fn query_domain(&self, raw: &str) -> Option<DomainQueryResponse> {
        let normalized = normalize_domain(raw)?;
        let runtime = self.runtime.lock();
        let owner = runtime.state.query_domain(&normalized, runtime.mode);
        Some(DomainQueryResponse {
            query: raw.to_owned(),
            normalized: normalized.to_string(),
            found: owner.is_some(),
            active_mode: run_mode_str(runtime.mode).to_owned(),
            owner,
        })
    }

    pub fn query_ip(&self, ip: IpAddr) -> IpQueryResponse {
        let ip = ip.to_canonical();
        let static_match = self.classify_static_ip(ip);
        let runtime = self.runtime.lock();
        runtime.state.query_ip(ip, runtime.mode, static_match)
    }

    fn prepare_dns_by_family(&self, ips: &[IpAddr]) -> [Vec<IpAddr>; 2] {
        let mut by_family = [Vec::new(), Vec::new()];
        for ip in ips {
            let ip = ip.to_canonical();
            if !self.should_skip_ip(ip) {
                by_family[usize::from(ip.is_ipv6())].push(ip);
            }
        }
        by_family
    }

    fn build_route_observation(&self, event: RouteOffloadEvent) -> Option<Observation> {
        let ip = event.ip.to_canonical();
        if self.should_skip_ip(ip) {
            return None;
        }
        let policy = Policy::new(event.action, Some(event.outbound), event.rule_offloadable);
        if let Some(raw_domain) = event.domain {
            let domain = normalize_domain(&raw_domain)?;
            Some(Observation::RouteDomain(RouteDomainObservation { domain, ip, policy }))
        } else {
            Some(Observation::RouteIp(RouteIpObservation { ip, policy }))
        }
    }

    pub(crate) fn on_route(&self, event: RouteOffloadEvent) {
        #[cfg(test)]
        self.recorded_events.lock().push(event.clone());
        if let Some(observation) = self.build_route_observation(event) {
            self.update(|rt| {
                if let Observation::RouteDomain(obs) = &observation {
                    rt.pending.remove(&obs.domain);
                }
                rt.observe(observation);
            });
        }
    }

    pub(crate) fn on_mode_change(&self, mode: RunMode) {
        #[cfg(test)]
        self.recorded_modes.lock().push(mode);
        self.update(|rt| Self::apply_mode_transition(&mut rt.state, &mut rt.mode, mode));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use crate::app::dns::{MockClashResolver, ThreadSafeDNSResolver};
    use crate::proxy::selector::Handler as SelectorHandler;

    #[test]
    fn preparation_failure_veto_survives_shared_ip_and_global_reconciliation() {
        let ip: IpAddr = "203.0.113.51".parse().unwrap();
        let outbound = Arc::<str>::from("AUTO");
        let direct_outbound = Arc::<str>::from("DIRECT");
        for proxy_first in [false, true] {
            let mut state = OffloadDesiredState::new();
            let direct = Observation::Dns(DnsObservation {
                domain: "public-cdn.example".into(),
                family: 0,
                ips: vec![ip],
                policy: Policy::new(RoutingAction::Direct, Some(direct_outbound.clone()), true),
            });
            let veto = Observation::RouteDomain(RouteDomainObservation {
                domain: "restricted.example".into(),
                ip,
                policy: Policy::new(RoutingAction::Proxy, Some(outbound.clone()), false),
            });
            let observations =
                if proxy_first { [veto, direct] } else { [direct, veto] };
            for (index, observation) in observations.into_iter().enumerate() {
                let mut affected = HashSet::new();
                state.observe(observation, &mut affected);
                state.recompute_ips(affected);
                if index == 0 && !proxy_first {
                    assert!(state.desired.contains(&ip));
                }
            }
            assert!(!state.desired.contains(&ip));
            state.reconcile_outbounds(&HashMap::from([
                (outbound.clone(), RoutingAction::Direct),
            ]));
            assert!(!state.desired.contains(&ip));
        }
    }

    #[tokio::test]
    async fn restart_keeps_a_seeded_snapshot_across_subscription_handoff() {
        for overlap in [false, true] {
            let hub = Arc::new(RouteStateHub::new());
            let mut old = Some(hub.subscribe_direct_outbounds());
            hub.seed_direct_outbounds(HashSet::from(["AUTO".into()]));
            if !overlap { drop(old.take()); }
            let handle = DirectOffloader::spawn(
                Weak::new(), Arc::new(MockClashResolver::new()),
                Arc::new(CidrTrie::new()), Arc::new(CidrTrie::new()),
                Weak::new(), hub.clone(), HashSet::from(["DIRECT".into()]),
            );
            drop(old);
            let expected = if overlap { "AUTO" } else { "DIRECT" };
            assert!(hub.direct_outbounds().direct.contains(expected));
            assert!(handle.runtime.lock().snapshot.direct.contains(expected));
        }
    }

    #[tokio::test]
    async fn direct_offloader_does_not_retain_resolver() {
        use tokio::task::yield_now;
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let weak_resolver = Arc::downgrade(&resolver);
        let offloader = DirectOffloader::for_test(
            resolver.clone(),
            Arc::new(CidrTrie::new()),
            Arc::new(CidrTrie::new()),
        );
        drop(resolver);
        assert!(weak_resolver.upgrade().is_none());
        drop(offloader);
        yield_now().await;
    }

    #[test]
    fn mode_transition_global_clears_applied_and_rule_restores() {
        let mut state = OffloadDesiredState::new();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let mut affected = HashSet::new();
        state.observe(
            Observation::Dns(DnsObservation {
                domain: "a.com".into(),
                family: 0,
                ips: vec![ip],
                policy: Policy::new(RoutingAction::Direct, None, true),
            }),
            &mut affected,
        );
        state.recompute_ips(affected);
        state.applied.insert(ip);
        state.dirty_ips.clear();

        let mut mode = RunMode::Rule;
        DirectOffloader::apply_mode_transition(&mut state, &mut mode, RunMode::Global);
        assert_eq!(mode, RunMode::Global);
        assert!(state.dirty_ips.contains(&ip));
        // Simulate kernel flush under Global mode: applied cleared, desired retained.
        state.applied.clear();
        state.dirty_ips.clear();
        assert!(state.desired.contains(&ip));

        DirectOffloader::apply_mode_transition(&mut state, &mut mode, RunMode::Rule);
        assert_eq!(mode, RunMode::Rule);
        assert!(state.dirty_ips.contains(&ip));
    }

    #[test]
    fn normalize_domain_handles_case_trailing_dot_and_ip_literals() {
        assert_eq!(
            normalize_domain("Example.COM.").as_deref(),
            Some("example.com")
        );
        assert!(normalize_domain("1.2.3.4").is_none());
        assert!(normalize_domain("   ").is_none());
    }

    #[tokio::test]
    async fn static_bypass_and_proxy_tries_skip_offload_on_both_paths() {
        let mut mock_resolver = MockClashResolver::new();
        mock_resolver.expect_is_fake_ip().returning(|_| false);
        let resolver: ThreadSafeDNSResolver = Arc::new(mock_resolver);

        let mut bypass_trie = CidrTrie::new();
        bypass_trie.insert("192.0.2.0/24");
        let mut proxy_trie = CidrTrie::new();
        proxy_trie.insert("198.51.100.0/24");

        let offloader = DirectOffloader::for_test(
            resolver,
            Arc::new(bypass_trie),
            Arc::new(proxy_trie),
        );

        let bypass_ip: IpAddr = "192.0.2.10".parse().unwrap();
        let proxy_ip: IpAddr = "198.51.100.10".parse().unwrap();
        let normal_ip: IpAddr = "203.0.113.10".parse().unwrap();

        let [v4, v6] = offloader.prepare_dns_by_family(&[bypass_ip, proxy_ip, normal_ip]);
        assert_eq!(v4, vec![normal_ip]);
        assert!(v6.is_empty());

        assert!(offloader.prepare_dns_by_family(&[proxy_ip]).iter().all(Vec::is_empty));

        assert!(offloader
            .build_route_observation(RouteOffloadEvent {
                ip: bypass_ip,
                domain: Some("example.com".into()),
                outbound: "DIRECT".into(),
                action: RoutingAction::Direct,
                rule_offloadable: true,
            })
            .is_none());
        assert!(offloader
            .build_route_observation(RouteOffloadEvent {
                ip: proxy_ip,
                domain: Some("example.com".into()),
                outbound: "DIRECT".into(),
                action: RoutingAction::Direct,
                rule_offloadable: true,
            })
            .is_none());
        assert!(offloader
            .build_route_observation(RouteOffloadEvent {
                ip: proxy_ip,
                domain: None,
                outbound: "PROXY".into(),
                action: RoutingAction::Proxy,
                rule_offloadable: true,
            })
            .is_none());
        assert!(offloader
            .build_route_observation(RouteOffloadEvent {
                ip: normal_ip,
                domain: None,
                outbound: "DIRECT".into(),
                action: RoutingAction::Direct,
                rule_offloadable: true,
            })
            .is_some());

        offloader.stop();
    }

    #[tokio::test]
    async fn nested_group_version_reconciles_stale_observations_without_retaining_dispatcher() {
        use crate::app::{
            dispatcher::StatisticsManager,
            outbound::manager::OutboundManager,
            remote_content_manager::providers::proxy_provider::{
                GroupProvider, ProviderState, TestProviderSource,
            },
            router::Router,
        };
        use crate::proxy::{
            OutboundNode,
            direct::Handler as DirectHandler,
            group::selector::{self, SelectorControl},
            reject::Handler as RejectHandler,
        };

        use std::{env::temp_dir, sync::atomic::{AtomicUsize, Ordering}};
        use tokio::task::yield_now;
        use tokio::time::timeout;

        struct CountingSource {
            proxies: Arc<Vec<OutboundNode>>,
            lookups: Option<Arc<AtomicUsize>>,
        }
        impl TestProviderSource for CountingSource {
            fn proxies(&self) -> Arc<Vec<OutboundNode>> {
                if let Some(lookups) = &self.lookups {
                    lookups.fetch_add(1, Ordering::Relaxed);
                }
                self.proxies.clone()
            }
        }

        let direct = OutboundNode::protocol(Arc::new(DirectHandler::new("DIRECT")));
        let reject = OutboundNode::protocol(Arc::new(RejectHandler::new("REJECT")));
        let provider = |nodes: Vec<OutboundNode>, lookups: Option<Arc<AtomicUsize>>| -> GroupProvider {
            ProviderState::from_custom(
                Arc::new(CountingSource {
                    proxies: Arc::new(nodes),
                    lookups,
                }),
                None,
                None,
            )
            .into()
        };
        let other_lookups = Arc::new(AtomicUsize::new(0));
        let other = OutboundNode::group(Arc::new(
            selector::Handler::new(
                selector::HandlerOptions {
                    name: "OTHER".into(),
                    ..Default::default()
                },
                vec![provider(vec![reject.clone()], Some(other_lookups.clone()))],
                None,
            )
            .await,
        ));

        let group = Arc::new(
            selector::Handler::new(
                selector::HandlerOptions {
                    name: "INNER".into(),
                    ..Default::default()
                },
                vec![provider(vec![direct.clone(), reject.clone(), other.clone()], None)],
                Some("DIRECT".to_string()),
            )
            .await,
        );
        let inner = OutboundNode::group(group.clone());
        let outer = Arc::new(
            selector::Handler::new(
                selector::HandlerOptions {
                    name: "AUTO".into(),
                    ..Default::default()
                },
                vec![provider(vec![inner.clone()], None)],
                None,
            )
            .await,
        );

        let mut handlers = HashMap::new();
        handlers.insert("DIRECT".to_string(), direct);
        handlers.insert("REJECT".to_string(), reject);
        handlers.insert("OTHER".to_string(), other);
        handlers.insert("INNER".to_string(), inner);
        handlers.insert("AUTO".to_string(), OutboundNode::group(outer));
        let outbound_manager = Arc::new(OutboundManager::new_for_test(handlers));

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver.expect_is_fake_ip().returning(|_| false);
        mock_resolver.expect_resolve().returning(|_, _| Ok(None));
        let resolver: ThreadSafeDNSResolver = Arc::new(mock_resolver);

        let router = Arc::new(
            Router::new(
                vec![],
                HashMap::new(),
                resolver.clone(),
                None,
                None,
                None,
                None,
                None,
                temp_dir().to_str().unwrap().to_string(),
            )
            .await
            .unwrap(),
        );

        let dispatcher = Arc::new(Dispatcher::new(
            Default::default(),
            outbound_manager,
            router,
            resolver.clone(),
            RunMode::Rule,
            StatisticsManager::new(),
            None,
            None,
            true,
        ));
        let weak_disp = Arc::downgrade(&dispatcher);

        let offloader = DirectOffloader::new(
            Weak::new(), resolver, Arc::new(CidrTrie::new()), Arc::new(CidrTrie::new()),
            &dispatcher,
        );
        let ip = IpAddr::from([203, 0, 113, 77]);
        let event = |action| RouteOffloadEvent {
            domain: Some("queued.example".into()), ip, action,
            outbound: "AUTO".into(), rule_offloadable: true,
        };
        offloader.on_route(event(RoutingAction::Direct));
        assert!(offloader.query_ip(ip).desired);
        group.select("REJECT").unwrap();
        timeout(Duration::from_secs(2), async {
            while offloader.query_ip(ip).desired { yield_now().await; }
        }).await.unwrap();
        let lookups = other_lookups.load(Ordering::Relaxed);
        offloader.on_route(event(RoutingAction::Direct));
        assert!(!offloader.query_ip(ip).desired);
        assert_eq!(other_lookups.load(Ordering::Relaxed), lookups);
        group.select("DIRECT").unwrap();
        offloader.on_route(event(RoutingAction::Proxy));
        timeout(Duration::from_secs(2), async {
            while !offloader.query_ip(ip).desired { yield_now().await; }
        }).await.unwrap();
        assert_eq!(other_lookups.load(Ordering::Relaxed), lookups);
        group.select("OTHER").unwrap();
        timeout(Duration::from_secs(2), async {
            while offloader.query_ip(ip).desired { yield_now().await; }
        }).await.unwrap();
        offloader.stop();
        assert!(offloader.runtime.lock().pending.is_empty());
        drop(offloader);
        drop(dispatcher);
        yield_now().await;
        assert!(weak_disp.upgrade().is_none());
    }

    #[tokio::test]
    async fn offloader_queries_status_domain_and_ip() {
        let mut mock_resolver = MockClashResolver::new();
        let fake_ip: IpAddr = "198.18.0.10".parse().unwrap();
        mock_resolver
            .expect_is_fake_ip()
            .returning(move |ip| ip == fake_ip);
        let resolver: ThreadSafeDNSResolver = Arc::new(mock_resolver);

        let mut bypass_trie = CidrTrie::new();
        bypass_trie.insert("192.0.2.0/24");

        let offloader = DirectOffloader::for_test(
            resolver.clone(),
            Arc::new(bypass_trie),
            Arc::new(CidrTrie::new()),
        );

        let normal_ip: IpAddr = "203.0.113.20".parse().unwrap();
        let static_ip: IpAddr = "192.0.2.42".parse().unwrap();
        let [v4, _] = offloader.prepare_dns_by_family(&[normal_ip]);
        offloader.update(|rt| rt.observe(Observation::Dns(DnsObservation {
            domain: "example.com".into(),
            family: 0,
            ips: v4,
            policy: Policy::new(RoutingAction::Direct, Some("DIRECT".into()), true),
        })));

        let (mode, counts) = offloader.status();
        assert_eq!(mode, "rule");
        assert_eq!(counts.domain_owners, 1);
        assert_eq!(counts.desired, 1);

        let domain_resp = offloader
            .query_domain("Example.COM.")
            .expect("domain query should succeed");
        assert!(domain_resp.found);
        assert_eq!(domain_resp.normalized, "example.com");
        assert_eq!(domain_resp.owner.as_ref().unwrap().ips.len(), 1);
        assert_eq!(domain_resp.owner.as_ref().unwrap().ips[0].ip, normal_ip);

        assert!(offloader.query_domain("1.2.3.4").is_none());

        let static_resp = offloader.query_ip(static_ip);
        assert_eq!(static_resp.static_match, "static_bypass");
        assert_eq!(static_resp.effective_status, "static_bypass");

        let fake_resp = offloader.query_ip(fake_ip);
        assert_eq!(fake_resp.static_match, "fake_ip");
        assert_eq!(fake_resp.effective_status, "fake_ip");

        let normal_resp = offloader.query_ip(normal_ip);
        assert_eq!(normal_resp.static_match, "none");
        assert_eq!(normal_resp.domain_owner_count, 1);
        assert!(normal_resp.desired);

        offloader.stop();
    }
    #[tokio::test]
    async fn concurrent_queries_see_consistent_counts_and_shutdown_releases_workers() {
        use std::thread;
        use tokio::task::yield_now;
        use tokio::time::timeout;
        let handle = DirectOffloader::recording();
        let ip = IpAddr::from([203, 0, 113, 10]);
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..1000 {
                        let snapshot = handle.query_ip(ip);
                        assert_eq!(snapshot.desired,
                            snapshot.counts.direct > 0 && snapshot.counts.proxy == 0);
                        assert!(handle.status().1.domain_owners <= 1);
                    }
                });
            }
            for n in 0..1000 {
                let action = if n % 2 == 0 { RoutingAction::Direct }
                    else { RoutingAction::Proxy };
                handle.on_route(RouteOffloadEvent {
                    domain: Some("flip.example".into()), ip, action,
                    outbound: if n % 2 == 0 { "DIRECT" } else { "PROXY" }.into(),
                    rule_offloadable: true,
                });
            }
        });
        assert!(!handle.query_ip(ip).desired);
        let tasks = handle.tasks.get().unwrap().clone();
        let weak = Arc::downgrade(&handle);
        drop(handle);
        assert!(weak.upgrade().is_none());
        timeout(Duration::from_secs(2), async {
            while !tasks.iter().all(AbortHandle::is_finished) {
                yield_now().await;
            }
        }).await.unwrap();
    }

    #[tokio::test]
    async fn pure_proxy_urltest_fluctuation_does_not_publish_direct_or_rescan_other_groups() {
        use crate::app::{
            dispatcher::StatisticsManager,
            outbound::manager::OutboundManager,
            remote_content_manager::{
                ProxyManager,
                providers::proxy_provider::{
                    GroupProvider, ProviderState, TestProviderSource,
                },
            },
            router::Router,
        };
        use crate::proxy::{
            OutboundNode,
            direct::Handler as DirectHandler,
            group::{selector, urltest},
            reject::Handler as RejectHandler,
        };
        use std::{
            env::temp_dir,
            sync::atomic::{AtomicUsize, Ordering},
        };
        use tokio::time::sleep;

        struct CountingSource {
            proxies: Arc<Vec<OutboundNode>>,
            lookups: Option<Arc<AtomicUsize>>,
        }
        impl TestProviderSource for CountingSource {
            fn proxies(&self) -> Arc<Vec<OutboundNode>> {
                if let Some(lookups) = &self.lookups {
                    lookups.fetch_add(1, Ordering::Relaxed);
                }
                self.proxies.clone()
            }
        }

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver.expect_is_fake_ip().returning(|_| false);
        mock_resolver.expect_resolve().returning(|_, _| Ok(None));
        let resolver: ThreadSafeDNSResolver = Arc::new(mock_resolver);
        let pm = ProxyManager::new(resolver.clone(), None);

        let direct = OutboundNode::protocol(Arc::new(DirectHandler::new("DIRECT")));
        let p1 = OutboundNode::protocol(Arc::new(RejectHandler::new("P1")));
        let p2 = OutboundNode::protocol(Arc::new(RejectHandler::new("P2")));
        pm.report_delay(&p1, true, Duration::from_millis(40)).await;
        pm.report_delay(&p2, true, Duration::from_millis(100)).await;

        let provider = |nodes: Vec<OutboundNode>, lookups: Option<Arc<AtomicUsize>>| -> GroupProvider {
            ProviderState::from_custom(
                Arc::new(CountingSource {
                    proxies: Arc::new(nodes),
                    lookups,
                }),
                None,
                None,
            )
            .into()
        };

        let other_lookups = Arc::new(AtomicUsize::new(0));
        let other = OutboundNode::group(Arc::new(
            selector::Handler::new(
                selector::HandlerOptions {
                    name: "OTHER".into(),
                    ..Default::default()
                },
                vec![provider(vec![p1.clone()], Some(other_lookups.clone()))],
                None,
            )
            .await,
        ));
        let pure_auto = OutboundNode::group(Arc::new(urltest::Handler::new(
            urltest::HandlerOptions {
                name: "PURE_AUTO".into(),
                ..Default::default()
            },
            10,
            vec![provider(vec![p1.clone(), p2.clone()], None)],
            pm.health(),
        )));

        let mut handlers = HashMap::new();
        handlers.insert("DIRECT".to_string(), direct);
        handlers.insert("OTHER".to_string(), other);
        handlers.insert("PURE_AUTO".to_string(), pure_auto);
        let outbound_manager = Arc::new(
            OutboundManager::new_for_test_with_proxy_manager(handlers, pm.clone()),
        );
        let hub = outbound_manager.route_state().clone();

        let router = Arc::new(
            Router::new(
                vec![],
                HashMap::new(),
                resolver.clone(),
                None,
                None,
                None,
                None,
                None,
                temp_dir().to_str().unwrap().to_string(),
            )
            .await
            .unwrap(),
        );
        let dispatcher = Arc::new(Dispatcher::new(
            Default::default(),
            outbound_manager,
            router,
            resolver.clone(),
            RunMode::Rule,
            StatisticsManager::new(),
            None,
            None,
            true,
        ));

        let offloader = DirectOffloader::new(
            Weak::new(),
            resolver,
            Arc::new(CidrTrie::new()),
            Arc::new(CidrTrie::new()),
            &dispatcher,
        );
        // Wait for fallback tracker initial topology build to settle.
        sleep(Duration::from_millis(80)).await;
        let baseline_publishes = hub.direct_publish_count();
        let baseline_lookups = other_lookups.load(Ordering::Relaxed);

        // Repeated latency fluctuations in a pure-proxy UrlTest group must NOT
        // publish DIRECT snapshots or rescan unrelated groups.
        pm.report_delay(&p2, true, Duration::from_millis(15)).await;
        pm.report_delay(&p1, true, Duration::from_millis(10)).await;
        sleep(Duration::from_millis(100)).await;
        assert_eq!(hub.direct_publish_count(), baseline_publishes);
        assert_eq!(other_lookups.load(Ordering::Relaxed), baseline_lookups);

        offloader.stop();
    }

    async fn make_roundtrip_offloader(
        initial_member: &str,
    ) -> (
        Arc<DirectOffloader>,
        Arc<SelectorHandler>,
        Arc<Dispatcher>,
        Arc<RouteStateHub>,
    ) {
        use crate::app::{
            dispatcher::StatisticsManager,
            outbound::manager::OutboundManager,
            remote_content_manager::providers::proxy_provider::GroupProvider,
            router::Router,
        };
        use crate::proxy::{
            OutboundNode,
            direct::Handler as DirectHandler,
            group::selector,
            reject::Handler as RejectHandler,
        };
        use std::env::temp_dir;
        use tokio::time::{sleep, timeout};

        let direct = OutboundNode::protocol(Arc::new(DirectHandler::new("DIRECT")));
        let reject = OutboundNode::protocol(Arc::new(RejectHandler::new("REJECT")));

        let group = Arc::new(
            selector::Handler::new(
                selector::HandlerOptions {
                    name: "AUTO".into(),
                    ..Default::default()
                },
                vec![GroupProvider::from_proxies(vec![
                    direct.clone(),
                    reject.clone(),
                ])],
                Some(initial_member.to_owned()),
            )
            .await,
        );
        let mut handlers = HashMap::new();
        handlers.insert("DIRECT".to_owned(), direct);
        handlers.insert("REJECT".to_owned(), reject);
        handlers.insert("AUTO".to_owned(), OutboundNode::group(group.clone()));
        let outbound_manager = Arc::new(OutboundManager::new_for_test(handlers));
        let hub = outbound_manager.route_state().clone();

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver.expect_is_fake_ip().returning(|_| false);
        mock_resolver.expect_resolve().returning(|_, _| Ok(None));
        let resolver: ThreadSafeDNSResolver = Arc::new(mock_resolver);
        let router = Arc::new(
            Router::new(
                vec![],
                HashMap::new(),
                resolver.clone(),
                None,
                None,
                None,
                None,
                None,
                temp_dir().to_str().unwrap().to_string(),
            )
            .await
            .unwrap(),
        );
        let dispatcher = Arc::new(Dispatcher::new(
            Default::default(),
            outbound_manager,
            router,
            resolver.clone(),
            RunMode::Rule,
            StatisticsManager::new(),
            None,
            None,
            true,
        ));
        let offloader = DirectOffloader::new(
            Weak::new(),
            resolver,
            Arc::new(CidrTrie::new()),
            Arc::new(CidrTrie::new()),
            &dispatcher,
        );
        timeout(Duration::from_secs(2), async {
            while !hub.is_direct_epoch_synced() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("initial fallback tracker topology must sync");
        (offloader, group, dispatcher, hub)
    }

    #[tokio::test]
    async fn proxy_direct_proxy_roundtrip_never_leaves_stale_direct_and_recovers_sync() {
        use crate::proxy::group::selector::SelectorControl;
        use tokio::time::{sleep, timeout};

        let (offloader, group, _disp, hub) = make_roundtrip_offloader("REJECT").await;
        let ip = IpAddr::from([203, 0, 113, 88]);
        let event = |action| RouteOffloadEvent {
            domain: Some("roundtrip-pdp.example".into()),
            ip,
            action,
            outbound: "AUTO".into(),
            rule_offloadable: true,
        };

        // Initial state: non-DIRECT (REJECT), desired = false.
        offloader.on_route(event(RoutingAction::Proxy));
        assert!(!offloader.query_ip(ip).desired);

        // Switch PROXY -> DIRECT and receive one mid-window observation:
        // hot path consumes only the authoritative snapshot (no provisional
        // override), so desired stays false and epoch is marked stale.
        group.select("DIRECT").unwrap();
        offloader.on_route(event(RoutingAction::Direct));
        assert!(!offloader.query_ip(ip).desired);
        assert!(!offloader.is_direct_epoch_synced());

        // Immediately switch back DIRECT -> PROXY with NO follow-up observation.
        // Even though the authoritative DIRECT set is unchanged (no new
        // generation), the coordinator must advance synced_epoch and leave
        // desired = false permanently.
        group.select("REJECT").unwrap();
        timeout(Duration::from_secs(2), async {
            while !hub.is_direct_epoch_synced() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("synced_epoch must catch up after PROXY->DIRECT->PROXY");
        assert!(!offloader.query_ip(ip).desired);

        offloader.stop();
    }

    #[tokio::test]
    async fn direct_proxy_direct_roundtrip_recovers_sync_without_generation_change() {
        use crate::proxy::group::selector::SelectorControl;
        use tokio::time::{sleep, timeout};

        let (offloader, group, _disp, hub) = make_roundtrip_offloader("DIRECT").await;
        let ip = IpAddr::from([203, 0, 113, 89]);
        let event = |action| RouteOffloadEvent {
            domain: Some("roundtrip-dpd.example".into()),
            ip,
            action,
            outbound: "AUTO".into(),
            rule_offloadable: true,
        };

        // Initial state: DIRECT, desired = true.
        offloader.on_route(event(RoutingAction::Direct));
        assert!(offloader.query_ip(ip).desired);

        // Switch DIRECT -> PROXY then back PROXY -> DIRECT within one coalesce
        // window with no follow-up observation: authoritative DIRECT set stays
        // unchanged, yet synced_epoch must still advance so conservative add
        // gating resumes normal flushing.
        group.select("REJECT").unwrap();
        assert!(!offloader.is_direct_epoch_synced());
        group.select("DIRECT").unwrap();
        timeout(Duration::from_secs(2), async {
            while !hub.is_direct_epoch_synced() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("synced_epoch must recover after DIRECT->PROXY->DIRECT");
        assert!(offloader.query_ip(ip).desired);

        offloader.stop();
    }

    #[tokio::test]
    async fn stale_epoch_defers_new_offload_until_tracker_revokes_direct() {
        use crate::proxy::group::selector::SelectorControl;
        use tokio::time::{sleep, timeout};

        let (offloader, group, _disp, hub) = make_roundtrip_offloader("DIRECT").await;
        let ip = IpAddr::from([203, 0, 113, 90]);

        // Switch DIRECT -> REJECT: epoch becomes stale immediately while the
        // authoritative DIRECT snapshot is still awaiting the 50ms coalesce.
        group.select("REJECT").unwrap();
        assert!(!offloader.is_direct_epoch_synced());

        // An observation arriving during the stale window still matches the
        // previous authoritative snapshot locally, but flush's conservative add
        // gate defers kernel insertion while `is_direct_epoch_synced()` is false.
        offloader.on_route(RouteOffloadEvent {
            domain: Some("stale-add.example".into()),
            ip,
            action: RoutingAction::Direct,
            outbound: "AUTO".into(),
            rule_offloadable: true,
        });
        let (deferred, adds, dels) = {
            let mut rt = offloader.runtime.lock();
            flush::prepare_for_test(&mut rt, offloader.is_direct_epoch_synced())
        };
        assert!(deferred, "new offload addition must be deferred while epoch is stale");
        assert_eq!(adds, 0);
        assert_eq!(dels, 0);

        // Once the tracker publishes the updated DIRECT snapshot, desired is
        // actively revoked without requiring any follow-up traffic.
        timeout(Duration::from_secs(2), async {
            while offloader.query_ip(ip).desired || !hub.is_direct_epoch_synced() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("tracker must revoke desired DIRECT state without follow-up traffic");
        let (deferred, adds, dels) = {
            let mut rt = offloader.runtime.lock();
            flush::prepare_for_test(&mut rt, offloader.is_direct_epoch_synced())
        };
        assert!(!deferred);
        assert_eq!(adds, 0);
        assert_eq!(dels, 0);

        offloader.stop();
    }

    #[tokio::test]
    async fn removed_old_health_source_during_rebuild_restores_ebpf_add_gate() {
        use std::{
            env::temp_dir,
            sync::atomic::{AtomicBool, Ordering},
        };
        use arc_swap::ArcSwap;
        use tokio::time::{sleep, timeout};
        use crate::app::{
            dispatcher::StatisticsManager,
            outbound::manager::OutboundManager,
            remote_content_manager::{
                ProxyManager,
                providers::proxy_provider::{
                    ArcProxyProvider, ProviderState, TestProviderSource,
                    TestProxyProvider,
                },
            },
            router::Router,
        };
        use crate::proxy::{
            OutboundNode, RouteChange,
            direct::Handler as DirectHandler,
            group::fallback,
            reject::Handler as RejectHandler,
        };

        struct InjectSource {
            slot: Arc<ArcSwap<Vec<OutboundNode>>>,
            inject: Arc<AtomicBool>,
            old_alive_change: RouteChange,
        }
        impl TestProviderSource for InjectSource {
            fn proxies(&self) -> Arc<Vec<OutboundNode>> {
                let captured = self.slot.load_full();
                if self.inject.swap(false, Ordering::AcqRel) {
                    self.old_alive_change.notify();
                }
                captured
            }
        }

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver.expect_is_fake_ip().returning(|_| false);
        mock_resolver.expect_resolve().returning(|_, _| Ok(None));
        let resolver: ThreadSafeDNSResolver = Arc::new(mock_resolver);
        let pm = ProxyManager::new(resolver.clone(), None);

        let direct = OutboundNode::protocol(Arc::new(DirectHandler::new("DIRECT")));
        let old_node = OutboundNode::protocol(Arc::new(RejectHandler::new("OLD")));
        let new_node = OutboundNode::protocol(Arc::new(RejectHandler::new("NEW")));
        let old_alive_change = pm.health_handle_for(&old_node, None).route_changes(false);

        let slot = Arc::new(ArcSwap::from_pointee(vec![
            direct.clone(),
            old_node.clone(),
        ]));
        let prov_changes = RouteChange::default();
        let inject_old_fire = Arc::new(AtomicBool::new(false));
        let prov_state = ProviderState::from_custom(
            Arc::new(InjectSource {
                slot: slot.clone(),
                inject: inject_old_fire.clone(),
                old_alive_change: old_alive_change.clone(),
            }),
            Some(prov_changes.clone()),
            None,
        );
        let prov: ArcProxyProvider =
            TestProxyProvider::new("sub", prov_state.clone());

        let fb = Arc::new(fallback::Handler::new(
            fallback::HandlerOptions {
                name: "AUTO".into(),
                ..Default::default()
            },
            vec![prov_state.into()],
            pm.health(),
        ));
        let mut handlers = HashMap::new();
        handlers.insert("DIRECT".to_owned(), direct.clone());
        handlers.insert("AUTO".to_owned(), OutboundNode::group(fb));
        let mut providers = HashMap::new();
        providers.insert("sub".to_owned(), prov);

        let outbound_manager = Arc::new(
            OutboundManager::new_for_test_with_providers(handlers, providers, pm),
        );
        let hub = outbound_manager.route_state().clone();
        let router = Arc::new(
            Router::new(
                vec![],
                HashMap::new(),
                resolver.clone(),
                None,
                None,
                None,
                None,
                None,
                temp_dir().to_str().unwrap().to_string(),
            )
            .await
            .unwrap(),
        );
        let dispatcher = Arc::new(Dispatcher::new(
            Default::default(),
            outbound_manager,
            router,
            resolver.clone(),
            RunMode::Rule,
            StatisticsManager::new(),
            None,
            None,
            true,
        ));
        let offloader = DirectOffloader::new(
            Weak::new(),
            resolver,
            Arc::new(CidrTrie::new()),
            Arc::new(CidrTrie::new()),
            &dispatcher,
        );
        timeout(Duration::from_secs(2), async {
            while !hub.is_direct_epoch_synced() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("initial fallback tracker topology must sync");
        assert!(old_alive_change.has_epoch_subscription());

        // Remove `old_node` via provider refresh and inject `old_alive_change`
        // during rebuild before its receiver/subscription is removed.
        slot.store(Arc::new(vec![direct, new_node]));
        inject_old_fire.store(true, Ordering::Release);
        prov_changes.notify();

        // With NO subsequent external events and NO 60s maintenance tick on
        // the fallback tracker, catch-up must restore `is_direct_epoch_synced()`.
        timeout(Duration::from_secs(2), async {
            while inject_old_fire.load(Ordering::Acquire)
                || !offloader.is_direct_epoch_synced()
            {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("catch-up batch must restore eBPF add gate after removed source");

        let ip = IpAddr::from([203, 0, 113, 91]);
        offloader.on_route(RouteOffloadEvent {
            domain: Some("post-catchup.example".into()),
            ip,
            action: RoutingAction::Direct,
            outbound: "AUTO".into(),
            rule_offloadable: true,
        });
        let (deferred, adds, dels) = {
            let mut rt = offloader.runtime.lock();
            flush::prepare_for_test(&mut rt, offloader.is_direct_epoch_synced())
        };
        assert!(!deferred, "add gate must be open after catch-up");
        assert_eq!(adds, 1);
        assert_eq!(dels, 0);

        offloader.stop();
    }

}
