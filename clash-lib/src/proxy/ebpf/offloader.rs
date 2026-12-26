use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock, Weak};

use clash_ebpf::EbpfManager;
use parking_lot::Mutex;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::AbortHandle;

use super::utils::is_reserved_ip;
use crate::app::api::handlers::ebpf::{
    DomainQueryResponse, IpQueryResponse, OffloadStatusCounts,
};
use crate::app::dispatcher::{Dispatcher, RouteOffloadEvent};
pub(crate) use crate::app::dispatcher::RouteOffloadAction as RoutingAction;
use crate::app::dns::{ClashResolver, ThreadSafeDNSResolver};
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
    version: u64,
    direct: Option<HashSet<Arc<str>>>,
    uncertain: HashSet<IpAddr>,
    pending: HashMap<DomainKey, Pending>,
    dns_sequence: u64,
    affected: HashSet<IpAddr>,
}

impl Runtime {
    fn new(direct: Option<HashSet<Arc<str>>>) -> Self {
        Self {
            state: OffloadDesiredState::new(), mode: RunMode::Rule,
            version: 0, direct, uncertain: HashSet::new(), pending: HashMap::new(),
            dns_sequence: 0, affected: HashSet::new(),
        }
    }

    fn reconcile(&mut self, current: HashSet<Arc<str>>, version: u64) {
        if let Some(previous) = &self.direct {
            let changes = current.symmetric_difference(previous)
                .map(|name| {
                    let action = if current.contains(name) { RoutingAction::Direct }
                        else { RoutingAction::Proxy };
                    (name.clone(), action)
                }).collect::<HashMap<_, _>>();
            if !changes.is_empty() { self.state.reconcile_outbounds(&changes); }
        }
        self.direct = Some(current);
        self.version = version;
    }

    fn observe(&mut self, mut observation: Observation) {
        if let Some(direct) = &self.direct { observation.reconcile(direct); }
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
    version: Arc<watch::Sender<u64>>,
    dispatcher: Weak<Dispatcher>,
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
        dispatcher: Weak<Dispatcher>,
    ) -> Arc<Self> {
        let (tx, mut rx) = watch::channel(0);
        let version = Arc::new(tx);
        let direct = dispatcher.upgrade().map(|disp| {
            disp.outbound_manager().forward_route_changes(&version);
            disp.outbound_manager().direct_outbound_names()
        });
        let (dns_tx, dns_rx) = mpsc::channel(DNS_QUEUE_CAPACITY);
        let notify = Arc::new(Notify::new());
        let handle = Arc::new(Self {
            runtime: Mutex::new(Runtime::new(direct)),
            notify: notify.clone(), version, dispatcher: dispatcher.clone(), dns_tx,
            resolver: Arc::downgrade(&resolver), bypass_dst_trie, proxy_dst_trie,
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
                let Some(handle) = weak.upgrade() else { break; };
                handle.refresh_routes();
            }
        });
        handle.tasks.set([routes.abort_handle(), dns.abort_handle(), flush.abort_handle()])
            .expect("offload workers initialized once");
        handle
    }

    #[cfg(test)]
    pub(crate) fn recording() -> Arc<Self> {
        use crate::app::dns::MockClashResolver;
        Self::new(Weak::new(), Arc::new(MockClashResolver::new()),
            Arc::new(CidrTrie::new()), Arc::new(CidrTrie::new()), Weak::new())
    }

    fn refresh_routes(&self) {
        loop {
            let generation = *self.version.borrow();
            if self.runtime.lock().version == generation { return; }
            let Some(disp) = self.dispatcher.upgrade() else { return; };
            let manager = disp.outbound_manager();
            manager.forward_route_changes(&self.version);
            let current = manager.direct_outbound_names();
            let mut runtime = self.runtime.lock();
            if *self.version.borrow() != generation { continue; }
            if runtime.version != generation {
                runtime.reconcile(current, generation);
                self.notify.notify_one();
            }
            return;
        }
    }

    fn update(&self, f: impl FnOnce(&mut Runtime)) {
        loop {
            let mut runtime = self.runtime.lock();
            if runtime.version == *self.version.borrow() || self.dispatcher.strong_count() == 0 {
                f(&mut runtime);
                if !runtime.state.dirty_ips.is_empty() { self.notify.notify_one(); }
                return;
            }
            drop(runtime);
            self.refresh_routes();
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
    async fn direct_offloader_does_not_retain_resolver() {
        use tokio::task::yield_now;
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let weak_resolver = Arc::downgrade(&resolver);
        let offloader = DirectOffloader::new(
            Weak::new(),
            resolver.clone(),
            Arc::new(CidrTrie::new()),
            Arc::new(CidrTrie::new()),
            Weak::new(),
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

        let offloader = DirectOffloader::new(
            Weak::new(),
            resolver,
            Arc::new(bypass_trie),
            Arc::new(proxy_trie),
            Weak::new(),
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
            router::Router,
        };
        use crate::proxy::{
            OutboundNode,
            direct::Handler as DirectHandler,
            group::selector::{self, SelectorControl},
            mocks::MockDummyProxyProvider,
            reject::Handler as RejectHandler,
        };

        use std::{env::temp_dir, sync::atomic::{AtomicUsize, Ordering}};
        use tokio::task::yield_now;
        use tokio::time::timeout;

        let direct = OutboundNode::protocol(Arc::new(DirectHandler::new("DIRECT")));
        let reject = OutboundNode::protocol(Arc::new(RejectHandler::new("REJECT")));
        let provider = |nodes: Vec<OutboundNode>, lookups: Option<Arc<AtomicUsize>>| {
            let mut provider = MockDummyProxyProvider::new();
            let proxies = Arc::new(nodes);
            provider.expect_proxies().returning(move || {
                if let Some(lookups) = &lookups {
                    lookups.fetch_add(1, Ordering::Relaxed);
                }
                proxies.clone()
            });
            provider.expect_touch().return_const(());
            provider.expect_route_changes().return_const(None);
            Arc::new(provider)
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
            weak_disp.clone(),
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
        assert!(offloader.query_ip(ip).desired);
        group.select("OTHER").unwrap();
        offloader.on_route(event(RoutingAction::Proxy));
        assert!(!offloader.query_ip(ip).desired);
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

        let offloader = DirectOffloader::new(
            Weak::new(),
            resolver.clone(),
            Arc::new(bypass_trie),
            Arc::new(CidrTrie::new()),
            Weak::new(),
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
                    outbound: "AUTO".into(), rule_offloadable: true,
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

}
