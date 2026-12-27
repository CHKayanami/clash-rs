use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwap;
use fancy_regex::Regex;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::{
    NOTIFY_COALESCE_WINDOW, RouteStateHub,
    sources::SourceWaitSet,
    tracker::{
        RouteStateTracker, run_registry_publication_tracker,
        run_route_state_tracker,
    },
};
use crate::{
    app::{
        dispatcher::{Dispatcher, StatisticsManager},
        dns::Config as DnsConfig,
        ecmp::{EcmpManager, GlobalEcmpConfig},
        outbound::manager::OutboundManager,
        remote_content_manager::{
            ProxyManager,
            providers::proxy_provider::{ArcProxyProvider, FilteredProxyProvider},
        },
        router::Router,
    },
    config::{
        def::RunMode,
        internal::proxy::{OutboundProxyProtocol, PROXY_GLOBAL},
    },
    proxy::{
        AnyStream, HandlerCommonOptions, OutboundNode, OutboundType, RouteChange,
        anytls::{
            self, padding::PaddingFactory, pool::SessionPoolConfig,
            session::AnyTlsClientSession,
        },
        direct,
        group::{
            GroupHandler, fallback, loadbalance,
            selector::{self, SelectorControl},
            urltest,
        },
        mocks::{MockDummyOutboundHandler, MockDummyProxyProvider},
        socks::outbound::{
            Handler as SocksHandler, HandlerOptions as SocksHandlerOptions,
        },
        utils::{
            DialerProxyConnector, ProviderSnapshot, RemoteConnector,
            dial_trace::{PooledRoute, watch_change},
            test_utils::noop::NoopResolver,
        },
    },
    session::{Session, SocksAddr},
};

async fn sync_idle_keepers(
    outbound_manager: &OutboundManager,
    root_targets: &[String],
    prev_state: &mut HashMap<usize, bool>,
) {
    let (active_ids, all_protocols) =
        outbound_manager.snapshot_idle_keep_state(root_targets);

    let mut live_ids = HashSet::with_capacity(all_protocols.len());
    for node in all_protocols {
        let id = node.identity();
        live_ids.insert(id);
        let keep = active_ids.contains(&id);
        if prev_state.insert(id, keep) != Some(keep) {
            debug!(
                outbound = %node.name(),
                keep_idle = keep,
                "updating outbound idle connection policy"
            );
            node.set_keep_idle(keep);
        }
    }

    prev_state.retain(|id, _| live_ids.contains(id));
}

fn make_tracked_leaf(name: &str, keep_flag: Arc<AtomicBool>) -> OutboundNode {
    let mut mock = MockDummyOutboundHandler::new();
    let name_owned = name.to_owned();
    mock.expect_name().return_const(name_owned);
    mock.expect_proto().return_const(OutboundType::Hysteria2);
    mock.expect_support_udp().return_const(true);
    mock.expect_set_keep_idle().returning(move |keep| {
        keep_flag.store(keep, Ordering::SeqCst);
    });
    OutboundNode::protocol(Arc::new(mock))
}

#[tokio::test]
async fn topology_rebuild_reads_the_provider_snapshot_once() {
    let live = make_tracked_leaf("live", Arc::new(AtomicBool::new(false)));
    let nodes = Arc::new(vec![live.clone()]);
    let mut provider = MockDummyProxyProvider::new();
    provider.expect_proxies().once().returning(move || nodes.clone());
    provider.expect_route_changes().returning(|| None);
    let provider: ArcProxyProvider = Arc::new(provider);

    let proxy_manager = ProxyManager::new(Arc::new(NoopResolver), None);
    proxy_manager.report_alive(&live, false, None).await;
    let manager = OutboundManager::new_for_test_with_providers(
        HashMap::new(),
        HashMap::from([("provider".to_owned(), provider)]),
        proxy_manager.clone(),
    );

    let mut tracker = RouteStateTracker::default();
    tracker.rebuild_and_prune_health_states(
        &manager,
        &RouteChange::default(),
        &mut SourceWaitSet::default(),
        || (&[], &[], RunMode::Rule),
    );

    assert!(!proxy_manager.alive(&live));
}

#[tokio::test]
async fn sync_idle_keepers_tracks_selector_switch() {
    let keep_a = Arc::new(AtomicBool::new(true));
    let keep_b = Arc::new(AtomicBool::new(true));
    let node_a = make_tracked_leaf("node-a", keep_a.clone());
    let node_b = make_tracked_leaf("node-b", keep_b.clone());

    let members = Arc::new(vec![node_a.clone(), node_b.clone()]);
    let mut provider = MockDummyProxyProvider::new();
    provider.expect_proxies().returning(move || members.clone());

    let selector = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "PROXY".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(provider)],
            Some("node-a".to_owned()),
        )
        .await,
    );

    let mut handlers = HashMap::new();
    handlers.insert("node-a".to_owned(), node_a);
    handlers.insert("node-b".to_owned(), node_b);
    handlers.insert("PROXY".to_owned(), OutboundNode::group(selector.clone()));

    let manager = OutboundManager::new_for_test(handlers);
    let mut prev = HashMap::new();
    let roots = vec!["PROXY".to_owned()];

    sync_idle_keepers(&manager, &roots, &mut prev).await;
    assert!(keep_a.load(Ordering::SeqCst));
    assert!(!keep_b.load(Ordering::SeqCst));

    SelectorControl::select(selector.as_ref(), "node-b").unwrap();
    sync_idle_keepers(&manager, &roots, &mut prev).await;
    assert!(!keep_a.load(Ordering::SeqCst));
    assert!(keep_b.load(Ordering::SeqCst));

    sync_idle_keepers(&manager, &[], &mut prev).await;
    assert!(!keep_a.load(Ordering::SeqCst));
    assert!(!keep_b.load(Ordering::SeqCst));
}

#[tokio::test]
async fn sync_idle_keepers_does_not_commit_urltest_sticky_selection() {
    let keep_a = Arc::new(AtomicBool::new(true));
    let keep_b = Arc::new(AtomicBool::new(true));
    let node_a = make_tracked_leaf("node-a", keep_a.clone());
    let node_b = make_tracked_leaf("node-b", keep_b.clone());

    let members = Arc::new(vec![node_a.clone(), node_b.clone()]);
    let mut provider = MockDummyProxyProvider::new();
    provider.expect_proxies().returning(move || members.clone());
    provider.expect_touch().returning(|| {});

    let pm = ProxyManager::new(Arc::new(NoopResolver), None);
    pm.report_delay(&node_a, true, Duration::from_millis(100))
        .await;

    let group = Arc::new(urltest::Handler::new(
        urltest::HandlerOptions {
            name: "AUTO".to_owned(),
            ..Default::default()
        },
        50,
        vec![Arc::new(provider)],
        pm.clone(),
    ));

    let mut handlers = HashMap::new();
    handlers.insert("node-a".to_owned(), node_a);
    handlers.insert("node-b".to_owned(), node_b.clone());
    handlers.insert("AUTO".to_owned(), OutboundNode::group(group.clone()));

    let manager = OutboundManager::new_for_test(handlers);
    let mut prev = HashMap::new();
    let roots = vec!["AUTO".to_owned()];

    sync_idle_keepers(&manager, &roots, &mut prev).await;
    assert!(keep_a.load(Ordering::SeqCst));
    assert!(!keep_b.load(Ordering::SeqCst));

    pm.report_delay(&node_b, true, Duration::from_millis(70))
        .await;
    let selected = group
        .select(&Session::default(), &HashSet::new())
        .unwrap()
        .unwrap();
    assert_eq!(
        selected.name(),
        "node-b",
        "background idle tracking must not pollute url-test sticky selection"
    );
}

#[tokio::test]
async fn cached_roots_keep_explicit_dns_outbound_in_direct_mode() {
    let keep_dns = Arc::new(AtomicBool::new(false));
    let keep_other = Arc::new(AtomicBool::new(true));
    let dns_node = make_tracked_leaf("dns-proxy", keep_dns.clone());
    let other_node = make_tracked_leaf("other-proxy", keep_other.clone());

    let mut handlers = HashMap::new();
    handlers.insert("dns-proxy".to_owned(), dns_node);
    handlers.insert("other-proxy".to_owned(), other_node);

    let manager = OutboundManager::new_for_test(handlers);
    let dns_roots: HashSet<String> = ["dns-proxy".to_owned()].into_iter().collect();
    let direct_roots: Vec<String> = dns_roots.into_iter().collect();

    let mut prev = HashMap::new();
    sync_idle_keepers(&manager, &direct_roots, &mut prev).await;
    assert!(
        keep_dns.load(Ordering::SeqCst),
        "explicit DNS outbound must stay warm even in Direct mode"
    );
    assert!(!keep_other.load(Ordering::SeqCst));
}

#[test]
fn dns_configs_collect_explicit_outbounds() {
    use crate::app::dns::resolver::router::config::{
        RouterConfig, UpstreamConfig, UpstreamType,
    };

    let mut legacy = DnsConfig::default();
    legacy.nameserver = DnsConfig::parse_nameserver(&[
        "https://1.1.1.1/dns-query#proxy=DNS_PROXY".to_owned(),
    ])
    .unwrap();
    legacy.fallback = DnsConfig::parse_nameserver(&[
        "tls://8.8.8.8#proxy=FALLBACK_PROXY".to_owned(),
    ])
    .unwrap();
    legacy.nameserver_policy.insert(
        "example.com".to_owned(),
        DnsConfig::parse_nameserver(&[
            "udp://9.9.9.9#proxy=POLICY_PROXY".to_owned(),
        ])
        .unwrap(),
    );
    let legacy_refs = legacy.referenced_outbounds();
    assert!(legacy_refs.contains("DNS_PROXY"));
    assert!(legacy_refs.contains("FALLBACK_PROXY"));
    assert!(legacy_refs.contains("POLICY_PROXY"));

    let mut dns2 = RouterConfig::default();
    dns2.upstreams.push(UpstreamConfig {
        tag: "remote".to_owned(),
        upstream_type: UpstreamType::Remote,
        servers: DnsConfig::parse_nameserver(&[
            "https://1.1.1.1/dns-query#proxy=SERVER_PROXY".to_owned(),
        ])
        .unwrap(),
        proxy: Some("UPSTREAM_PROXY".to_owned()),
        client_subnet: None,
        inet4_range: "198.18.0.0/16".parse().unwrap(),
        inet6_range: "fc00::/18".parse().unwrap(),
        ttl: None,
    });
    let dns2_refs = dns2.referenced_outbounds();
    assert!(dns2_refs.contains("UPSTREAM_PROXY"));
    assert!(dns2_refs.contains("SERVER_PROXY"));
}

#[tokio::test(start_paused = true)]
async fn tracker_reacts_to_mode_switch_and_coalesces_burst_notifications() {
    let keep_a = Arc::new(AtomicBool::new(true));
    let set_calls = Arc::new(AtomicUsize::new(0));
    let mut mock = MockDummyOutboundHandler::new();
    mock.expect_name().return_const("node-a".to_owned());
    mock.expect_proto().return_const(OutboundType::Hysteria2);
    mock.expect_support_udp().return_const(true);
    {
        let keep_a = keep_a.clone();
        let set_calls = set_calls.clone();
        mock.expect_set_keep_idle().returning(move |keep| {
            keep_a.store(keep, Ordering::SeqCst);
            set_calls.fetch_add(1, Ordering::SeqCst);
        });
    }
    let node_a = OutboundNode::protocol(Arc::new(mock));

    let members = Arc::new(vec![node_a.clone()]);
    let mut provider = MockDummyProxyProvider::new();
    provider.expect_proxies().returning(move || members.clone());
    provider.expect_route_changes().returning(|| None);

    let global = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: PROXY_GLOBAL.to_owned(),
                ..Default::default()
            },
            vec![Arc::new(provider)],
            Some("node-a".to_owned()),
        )
        .await,
    );

    let mut handlers = HashMap::new();
    handlers.insert("node-a".to_owned(), node_a);
    handlers.insert(PROXY_GLOBAL.to_owned(), OutboundNode::group(global));
    let manager = Arc::new(OutboundManager::new_for_test(handlers));
    let router = Arc::new(
        Router::new(
            Vec::new(),
            HashMap::new(),
            Arc::new(NoopResolver),
            None,
            None,
            None,
            None,
            None,
            ".".to_owned(),
        )
        .await
        .unwrap(),
    );
    let dispatcher = Arc::new(Dispatcher::new(
        manager.clone(),
        router.clone(),
        Arc::new(NoopResolver),
        RunMode::Global,
        StatisticsManager::new(),
        None,
        None,
        true,
    ));
    let cancel = CancellationToken::new();
    let tracker = tokio::spawn(run_route_state_tracker(
        manager,
        router,
        dispatcher.clone(),
        Arc::new(NoopResolver),
        None,
        cancel.clone(),
    ));

    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(keep_a.load(Ordering::SeqCst));

    dispatcher.set_mode(RunMode::Direct);
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(60)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        !keep_a.load(Ordering::SeqCst),
        "mode switch must promptly disable keep_idle via explicit notification"
    );

    let calls_before = set_calls.load(Ordering::SeqCst);
    dispatcher.set_mode(RunMode::Global);
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    dispatcher.set_mode(RunMode::Direct);
    tokio::task::yield_now().await;
    dispatcher.set_mode(RunMode::Global);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(60)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(keep_a.load(Ordering::SeqCst));
    assert_eq!(
        set_calls.load(Ordering::SeqCst) - calls_before,
        1,
        "burst notifications within the coalesce window must merge into one sync"
    );

    cancel.cancel();
    tracker.await.unwrap();
}

#[tokio::test]
async fn incremental_tracker_reuses_fixed_snapshots_and_skips_unchanged_traversal() {
    let keep_a = Arc::new(AtomicBool::new(false));
    let keep_b = Arc::new(AtomicBool::new(false));
    let node_a = make_tracked_leaf("node-a", keep_a.clone());
    let node_b = make_tracked_leaf("node-b", keep_b.clone());

    let members = Arc::new(vec![node_a.clone(), node_b.clone()]);
    let proxies_reads = Arc::new(AtomicUsize::new(0));
    let mut provider = MockDummyProxyProvider::new();
    provider.expect_proxies().returning({
        let members = members.clone();
        let proxies_reads = proxies_reads.clone();
        move || {
            proxies_reads.fetch_add(1, Ordering::SeqCst);
            members.clone()
        }
    });
    provider.expect_route_changes().returning(|| None);

    let pm = ProxyManager::new(Arc::new(NoopResolver), None);
    pm.report_delay(&node_a, true, Duration::from_millis(20))
        .await;
    pm.report_delay(&node_b, true, Duration::from_millis(100))
        .await;

    let group = Arc::new(urltest::Handler::new(
        urltest::HandlerOptions {
            name: "AUTO".to_owned(),
            ..Default::default()
        },
        0,
        vec![Arc::new(provider)],
        pm.clone(),
    ));

    let mut handlers = HashMap::new();
    handlers.insert("node-a".to_owned(), node_a.clone());
    handlers.insert("node-b".to_owned(), node_b.clone());
    handlers.insert("AUTO".to_owned(), OutboundNode::group(group));

    let manager = OutboundManager::new_for_test(handlers);
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::default();
    let roots = vec!["AUTO".to_owned()];

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    assert_eq!(tracker.reachability.traversal_count, 1);
    assert!(keep_a.load(Ordering::SeqCst));
    assert!(!keep_b.load(Ordering::SeqCst));

    let reads_after_init = proxies_reads.load(Ordering::SeqCst);

    pm.report_delay(&node_b, true, Duration::from_millis(80))
        .await;
    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    assert!(!fired.is_empty());
    let traversed = tracker.handle_incremental_changes(&fired, &roots, RunMode::Rule);
    assert!(
        !traversed,
        "unchanged group selection must skip full reachability traversal"
    );
    assert_eq!(tracker.reachability.traversal_count, 1);
    assert_eq!(
        proxies_reads.load(Ordering::SeqCst),
        reads_after_init,
        "incremental update must not re-read live provider snapshots"
    );

    pm.report_delay(&node_b, true, Duration::from_millis(5))
        .await;
    fired.clear();
    waits.drain_ready(&mut fired).await;
    let traversed = tracker.handle_incremental_changes(&fired, &roots, RunMode::Rule);
    assert!(traversed);
    assert_eq!(tracker.reachability.traversal_count, 2);
    assert_eq!(proxies_reads.load(Ordering::SeqCst), reads_after_init);
    assert!(!keep_a.load(Ordering::SeqCst));
    assert!(keep_b.load(Ordering::SeqCst));
}

#[tokio::test]
async fn dialer_proxy_global_node_and_group_stay_warm() {
    let keep_front_leaf = Arc::new(AtomicBool::new(false));
    let keep_group_a = Arc::new(AtomicBool::new(false));
    let keep_group_b = Arc::new(AtomicBool::new(false));
    let front_leaf = make_tracked_leaf("front-leaf", keep_front_leaf.clone());
    let group_a = make_tracked_leaf("front-group-a", keep_group_a.clone());
    let group_b = make_tracked_leaf("front-group-b", keep_group_b.clone());

    let group_members = Arc::new(vec![group_a.clone(), group_b.clone()]);
    let mut group_provider = MockDummyProxyProvider::new();
    group_provider
        .expect_proxies()
        .returning(move || group_members.clone());
    group_provider.expect_route_changes().returning(|| None);

    let front_group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "FRONT_GROUP".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(group_provider)],
            Some("front-group-a".to_owned()),
        )
        .await,
    );

    let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let via_leaf_connector =
        DialerProxyConnector::new("front-leaf".to_owned(), &registry);
    let via_group_connector =
        DialerProxyConnector::new("FRONT_GROUP".to_owned(), &registry);
    let front_leaf_id = front_leaf.identity();

    let mut handlers = HashMap::new();
    handlers.insert("front-leaf".to_owned(), front_leaf);
    handlers.insert("front-group-a".to_owned(), group_a);
    handlers.insert("front-group-b".to_owned(), group_b);
    handlers.insert(
        "FRONT_GROUP".to_owned(),
        OutboundNode::group(front_group.clone()),
    );
    registry.store(Arc::new(handlers.clone()));

    assert_eq!(
        via_leaf_connector.outbound_dependency().unwrap().identity(),
        front_leaf_id
    );
    assert_eq!(
        via_group_connector.outbound_dependency().unwrap().name(),
        "FRONT_GROUP"
    );

    let chained_leaf = OutboundNode::protocol(Arc::new(SocksHandler::new(
        SocksHandlerOptions {
            name: "chained-to-leaf".to_owned(),
            server: "127.0.0.1".to_owned(),
            port: 1080,
            ..Default::default()
        },
        Some(Arc::new(RemoteConnector::DialerProxy(via_leaf_connector))),
    )));
    let chained_group = OutboundNode::protocol(Arc::new(SocksHandler::new(
        SocksHandlerOptions {
            name: "chained-to-group".to_owned(),
            server: "127.0.0.1".to_owned(),
            port: 1081,
            ..Default::default()
        },
        Some(Arc::new(RemoteConnector::DialerProxy(via_group_connector))),
    )));
    handlers.insert("chained-to-leaf".to_owned(), chained_leaf);
    handlers.insert("chained-to-group".to_owned(), chained_group);
    registry.store(Arc::new(handlers.clone()));

    let manager = OutboundManager::new_for_test(handlers);
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::default();
    let roots = vec![
        "chained-to-leaf".to_owned(),
        "chained-to-group".to_owned(),
    ];

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);

    assert!(keep_front_leaf.load(Ordering::SeqCst));
    assert!(keep_group_a.load(Ordering::SeqCst));
    assert!(!keep_group_b.load(Ordering::SeqCst));

    SelectorControl::select(front_group.as_ref(), "front-group-b").unwrap();
    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    tracker.handle_incremental_changes(&fired, &roots, RunMode::Rule);
    assert!(!keep_group_a.load(Ordering::SeqCst));
    assert!(keep_group_b.load(Ordering::SeqCst));
}

#[tokio::test]
async fn source_wait_set_collects_batch_and_cancels_removed_sources() {
    let sources: Vec<RouteChange> = (0..32).map(|_| RouteChange::default()).collect();
    let mut waits = SourceWaitSet::default();
    waits.sync(sources.clone());

    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    assert!(fired.is_empty());

    let expected: HashSet<usize> = sources[0..10]
        .iter()
        .map(|s| {
            s.notify();
            s.identity()
        })
        .collect();
    waits.wait_any(&mut fired).await;
    waits.drain_ready(&mut fired).await;
    assert_eq!(fired, expected);

    fired.clear();
    sources[3].notify();
    waits.wait_any(&mut fired).await;
    assert!(fired.contains(&sources[3].identity()));

    waits.sync(sources[16..32].to_vec());
    sources[0].notify();
    sources[20].notify();
    fired.clear();
    waits.wait_any(&mut fired).await;
    waits.drain_ready(&mut fired).await;
    assert!(!fired.contains(&sources[0].identity()));
    assert!(fired.contains(&sources[20].identity()));

    waits.sync(vec![sources[0].clone(), sources[20].clone()]);
    fired.clear();
    waits.drain_ready(&mut fired).await;
    sources[0].notify();
    waits.wait_any(&mut fired).await;
    assert!(fired.contains(&sources[0].identity()));
}

#[tokio::test]
async fn rebuild_reuses_unchanged_group_snapshots_and_updates_keep_idle_by_diff() {
    let make_counted_leaf = |name: &str, initial: bool| {
        let keep = Arc::new(AtomicBool::new(initial));
        let calls = Arc::new(AtomicUsize::new(0));
        let mut mock = MockDummyOutboundHandler::new();
        mock.expect_name().return_const(name.to_owned());
        mock.expect_proto().return_const(OutboundType::Hysteria2);
        mock.expect_support_udp().return_const(true);
        {
            let keep = keep.clone();
            let calls = calls.clone();
            mock.expect_set_keep_idle().returning(move |v| {
                keep.store(v, Ordering::SeqCst);
                calls.fetch_add(1, Ordering::SeqCst);
            });
        }
        (OutboundNode::protocol(Arc::new(mock)), keep, calls)
    };

    let (a1, keep_a1, calls_a1) = make_counted_leaf("HK-a1", true);
    let (a2, keep_a2, calls_a2) = make_counted_leaf("HK-a2", true);
    let (b1, keep_b1, calls_b1) = make_counted_leaf("US-b1", true);
    let (b2, keep_b2, calls_b2) = make_counted_leaf("US-b2", true);

    let slot_a = Arc::new(ArcSwap::from_pointee(vec![a1.clone(), a2.clone()]));
    let slot_b = Arc::new(ArcSwap::from_pointee(vec![b1.clone(), b2.clone()]));
    let changes_a = RouteChange::default();
    let changes_b = RouteChange::default();

    let mut prov_a_mock = MockDummyProxyProvider::new();
    prov_a_mock.expect_proxies().returning({
        let slot_a = slot_a.clone();
        move || slot_a.load_full()
    });
    prov_a_mock.expect_route_changes().returning({
        let changes_a = changes_a.clone();
        move || Some(changes_a.clone())
    });
    let prov_a: ArcProxyProvider = Arc::new(prov_a_mock);

    let mut prov_b_mock = MockDummyProxyProvider::new();
    prov_b_mock.expect_proxies().returning({
        let slot_b = slot_b.clone();
        move || slot_b.load_full()
    });
    prov_b_mock.expect_route_changes().returning({
        let changes_b = changes_b.clone();
        move || Some(changes_b.clone())
    });
    let prov_b: ArcProxyProvider = Arc::new(prov_b_mock);

    let filtered_a: ArcProxyProvider = Arc::new(FilteredProxyProvider::new(
        prov_a.clone(),
        Arc::new(Regex::new(r"^HK-").unwrap()),
        None,
    ));
    let filtered_b: ArcProxyProvider = Arc::new(FilteredProxyProvider::new(
        prov_b.clone(),
        Arc::new(Regex::new(r"^US-").unwrap()),
        None,
    ));

    let group_a = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "GROUP_A".to_owned(),
                ..Default::default()
            },
            vec![filtered_a],
            Some("HK-a1".to_owned()),
        )
        .await,
    );
    let group_b = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "GROUP_B".to_owned(),
                ..Default::default()
            },
            vec![filtered_b],
            Some("US-b1".to_owned()),
        )
        .await,
    );

    let group_a_node = OutboundNode::group(group_a.clone());
    let group_b_node = OutboundNode::group(group_b.clone());
    let group_a_id = group_a_node.identity();
    let group_b_id = group_b_node.identity();

    let mut handlers = HashMap::new();
    handlers.insert("GROUP_A".to_owned(), group_a_node);
    handlers.insert("GROUP_B".to_owned(), group_b_node);

    let mut providers_map = HashMap::new();
    providers_map.insert("prov_a".to_owned(), prov_a);
    providers_map.insert("prov_b".to_owned(), prov_b);

    let pm = ProxyManager::new(Arc::new(NoopResolver), None);
    let manager =
        OutboundManager::new_for_test_with_providers(handlers, providers_map, pm);
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::default();
    let roots = vec!["GROUP_A".to_owned(), "GROUP_B".to_owned()];

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    assert_eq!(tracker.topology.rebuilt_group_count, 2);
    assert!(keep_a1.load(Ordering::SeqCst));
    assert!(!keep_a2.load(Ordering::SeqCst));
    assert!(keep_b1.load(Ordering::SeqCst));
    assert!(!keep_b2.load(Ordering::SeqCst));
    assert_eq!(calls_a1.load(Ordering::SeqCst), 1);
    assert_eq!(calls_a2.load(Ordering::SeqCst), 1);
    assert_eq!(calls_b1.load(Ordering::SeqCst), 1);
    assert_eq!(calls_b2.load(Ordering::SeqCst), 1);

    let group_b_members_before = tracker.topology.groups[&group_b_id].members.clone();

    SelectorControl::select(group_a.as_ref(), "HK-a2").unwrap();
    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    assert!(tracker.handle_incremental_changes(&fired, &roots, RunMode::Rule));
    assert!(!keep_a1.load(Ordering::SeqCst));
    assert!(keep_a2.load(Ordering::SeqCst));
    assert_eq!(calls_a1.load(Ordering::SeqCst), 2);
    assert_eq!(calls_a2.load(Ordering::SeqCst), 2);
    assert_eq!(calls_b1.load(Ordering::SeqCst), 1);
    assert_eq!(calls_b2.load(Ordering::SeqCst), 1);

    let (a2_new, keep_a2_new, calls_a2_new) = make_counted_leaf("HK-a2", false);
    let (a3_new, keep_a3_new, calls_a3_new) = make_counted_leaf("HK-a3", true);
    slot_a.store(Arc::new(vec![a2_new, a3_new]));
    changes_a.notify();

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);

    assert_eq!(tracker.topology.rebuilt_group_count, 3);
    assert!(Arc::ptr_eq(
        &group_b_members_before,
        &tracker.topology.groups[&group_b_id].members
    ));
    assert_eq!(tracker.topology.groups[&group_a_id].members.len(), 2);

    assert!(keep_a2_new.load(Ordering::SeqCst));
    assert!(!keep_a3_new.load(Ordering::SeqCst));
    assert_eq!(calls_a2_new.load(Ordering::SeqCst), 1);
    assert_eq!(calls_a3_new.load(Ordering::SeqCst), 1);
    assert_eq!(calls_b1.load(Ordering::SeqCst), 1);
    assert_eq!(calls_b2.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dialer_dependency_outside_topology_turns_keep_idle_off_after_rebuild() {
    let keep_entry = Arc::new(AtomicBool::new(false));
    let calls_entry = Arc::new(AtomicUsize::new(0));
    let mut entry_mock = MockDummyOutboundHandler::new();
    entry_mock
        .expect_name()
        .return_const("local-entry".to_owned());
    entry_mock.expect_proto().return_const(OutboundType::Hysteria2);
    entry_mock.expect_support_udp().return_const(true);
    {
        let keep_entry = keep_entry.clone();
        let calls_entry = calls_entry.clone();
        entry_mock.expect_set_keep_idle().returning(move |v| {
            keep_entry.store(v, Ordering::SeqCst);
            calls_entry.fetch_add(1, Ordering::SeqCst);
        });
    }
    let entry = OutboundNode::protocol(Arc::new(entry_mock));

    let registry_swap = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let local_snap = Arc::new(ArcSwap::from_pointee(ProviderSnapshot::new(
        vec![entry.clone()],
    )));
    let cfg: OutboundProxyProtocol = yaml_serde::from_str(
        "type: socks5\nname: exit\nserver: 127.0.0.1\nport: 1080\n\
         dialer-proxy: local-entry\n",
    )
    .unwrap();
    let exit = OutboundManager::load_provider_outbounds(
        vec![cfg],
        &registry_swap,
        Some(&local_snap),
    )
    .unwrap()
    .remove(0);
    assert!(exit.dialer_dependency().unwrap().ptr_eq(&entry));

    let plain = make_tracked_leaf("plain", Arc::new(AtomicBool::new(true)));
    let members = Arc::new(vec![exit, plain]);
    let mut provider = MockDummyProxyProvider::new();
    provider.expect_proxies().returning(move || members.clone());
    provider.expect_route_changes().returning(|| None);
    let group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "PROXY".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(provider)],
            Some("exit".to_owned()),
        )
        .await,
    );

    let mut handlers = HashMap::new();
    handlers.insert("PROXY".to_owned(), OutboundNode::group(group.clone()));
    let manager = OutboundManager::new_for_test(handlers);
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::default();
    let roots = vec!["PROXY".to_owned()];

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    assert!(keep_entry.load(Ordering::SeqCst));
    assert_eq!(calls_entry.load(Ordering::SeqCst), 1);

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    assert!(keep_entry.load(Ordering::SeqCst));
    assert_eq!(calls_entry.load(Ordering::SeqCst), 1);

    SelectorControl::select(group.as_ref(), "plain").unwrap();
    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    assert!(!keep_entry.load(Ordering::SeqCst));
    assert_eq!(calls_entry.load(Ordering::SeqCst), 2);
    assert!(tracker.reachability.extra_protocols.is_empty());
}

#[tokio::test]
async fn ecmp_selected_priority_tracks_selector_and_excludes_direct_dns_and_lb() {
    let ecmp_manager = EcmpManager::new(GlobalEcmpConfig::default());
    let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));

    let make_ecmp_node = |name: &str| {
        let cfg: OutboundProxyProtocol = yaml_serde::from_str(&format!(
            "type: socks5\nname: {name}\nserver: 127.0.0.1\nport: 1080\necmp: true\n"
        ))
        .unwrap();
        let mut loaded = OutboundManager::load_plain_outbounds_with_ecmp(
            vec![cfg],
            &registry,
            Some(&ecmp_manager),
        )
        .unwrap();
        loaded.pop().unwrap()
    };

    let sel_a = make_ecmp_node("sel-a");
    let sel_b = make_ecmp_node("sel-b");
    let direct_rule = make_ecmp_node("direct-rule-node");
    let dns_only = make_ecmp_node("dns-only-node");
    let lb_a = make_ecmp_node("lb-a");
    let lb_b = make_ecmp_node("lb-b");
    ecmp_manager.replace_static_targets(&[
        sel_a.clone(),
        sel_b.clone(),
        direct_rule.clone(),
        dns_only.clone(),
        lb_a.clone(),
        lb_b.clone(),
    ]);

    let sel_members = Arc::new(vec![sel_a.clone(), sel_b.clone()]);
    let mut sel_prov = MockDummyProxyProvider::new();
    sel_prov.expect_proxies().returning(move || sel_members.clone());
    sel_prov.expect_route_changes().returning(|| None);
    let selector_group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "PROXY".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(sel_prov)],
            Some("sel-a".to_owned()),
        )
        .await,
    );

    let lb_members = Arc::new(vec![lb_a.clone(), lb_b.clone()]);
    let mut lb_prov = MockDummyProxyProvider::new();
    lb_prov.expect_proxies().returning(move || lb_members.clone());
    lb_prov.expect_route_changes().returning(|| None);
    let lb_group = Arc::new(loadbalance::Handler::new(
        loadbalance::HandlerOptions {
            name: "LB".to_owned(),
            ..Default::default()
        },
        vec![Arc::new(lb_prov)],
        ProxyManager::new(Arc::new(NoopResolver), None),
    ));

    let mut handlers = HashMap::new();
    handlers.insert("PROXY".to_owned(), OutboundNode::group(selector_group.clone()));
    handlers.insert("LB".to_owned(), OutboundNode::group(lb_group));
    handlers.insert("sel-a".to_owned(), sel_a.clone());
    handlers.insert("sel-b".to_owned(), sel_b.clone());
    handlers.insert("direct-rule-node".to_owned(), direct_rule.clone());
    handlers.insert("dns-only-node".to_owned(), dns_only.clone());
    handlers.insert("lb-a".to_owned(), lb_a.clone());
    handlers.insert("lb-b".to_owned(), lb_b.clone());

    let manager = OutboundManager::new_for_test(handlers);
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker =
        RouteStateTracker::new(Arc::new(RouteStateHub::new()), Some(ecmp_manager));

    let selected_roots = vec![
        "PROXY".to_owned(),
        "LB".to_owned(),
        "direct-rule-node".to_owned(),
    ];
    let all_roots = vec![
        "PROXY".to_owned(),
        "LB".to_owned(),
        "direct-rule-node".to_owned(),
        "dns-only-node".to_owned(),
    ];

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability_with_selected(&all_roots, &selected_roots, RunMode::Rule);

    assert!(sel_a.ecmp_target().unwrap().is_selected());
    assert!(!sel_b.ecmp_target().unwrap().is_selected());
    assert!(!direct_rule.ecmp_target().unwrap().is_selected());
    assert!(!dns_only.ecmp_target().unwrap().is_selected());
    assert!(!lb_a.ecmp_target().unwrap().is_selected());
    assert!(!lb_b.ecmp_target().unwrap().is_selected());

    SelectorControl::select(selector_group.as_ref(), "sel-b").unwrap();
    let proxy_id = manager.get_outbound("PROXY").unwrap().identity();
    let group_sources: HashSet<usize> = tracker
        .topology
        .groups
        .get(&proxy_id)
        .unwrap()
        .route_changes
        .iter()
        .map(RouteChange::identity)
        .collect();
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let batch_epoch = tracker.hub.direct_epoch_current();
    assert!(tracker.handle_incremental_changes_with_selected(
        &group_sources,
        &all_roots,
        &selected_roots,
        RunMode::Rule,
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        batch_epoch,
    ));
    assert!(!sel_a.ecmp_target().unwrap().is_selected());
    assert!(sel_b.ecmp_target().unwrap().is_selected());

    tracker.apply_reachability_with_selected(&all_roots, &[], RunMode::Direct);
    assert!(!sel_a.ecmp_target().unwrap().is_selected());
    assert!(!sel_b.ecmp_target().unwrap().is_selected());
}

#[tokio::test]
async fn ecmp_selection_traversal_skipped_when_no_ecmp_targets_registered() {
    let ecmp_manager = EcmpManager::new(GlobalEcmpConfig::default());
    assert!(!ecmp_manager.has_registered_targets());

    let node_a = make_tracked_leaf("node-a", Arc::new(AtomicBool::new(false)));
    let node_b = make_tracked_leaf("node-b", Arc::new(AtomicBool::new(false)));
    let members = Arc::new(vec![node_a.clone(), node_b.clone()]);
    let mut prov = MockDummyProxyProvider::new();
    prov.expect_proxies().returning(move || members.clone());
    prov.expect_route_changes().returning(|| None);
    let selector_group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "PROXY".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(prov)],
            Some("node-a".to_owned()),
        )
        .await,
    );

    let mut handlers = HashMap::new();
    handlers.insert("PROXY".to_owned(), OutboundNode::group(selector_group));
    handlers.insert("node-a".to_owned(), node_a);
    handlers.insert("node-b".to_owned(), node_b);

    let manager = OutboundManager::new_for_test(handlers);
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker =
        RouteStateTracker::new(Arc::new(RouteStateHub::new()), Some(ecmp_manager));

    let roots = vec!["PROXY".to_owned()];
    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability_with_selected(&roots, &roots, RunMode::Rule);

    assert_eq!(tracker.reachability.ecmp_traversal_count, 0);
    assert!(tracker.reachability.ecmp_selected.is_empty());
}

#[tokio::test]
async fn unreachable_group_switch_skips_reachability_bfs() {
    let keep_active = Arc::new(AtomicBool::new(false));
    let keep_u1 = Arc::new(AtomicBool::new(false));
    let keep_u2 = Arc::new(AtomicBool::new(false));
    let active_leaf = make_tracked_leaf("active-leaf", keep_active.clone());
    let u1 = make_tracked_leaf("u1", keep_u1.clone());
    let u2 = make_tracked_leaf("u2", keep_u2.clone());

    let active_members = Arc::new(vec![active_leaf.clone()]);
    let mut active_prov = MockDummyProxyProvider::new();
    active_prov
        .expect_proxies()
        .returning(move || active_members.clone());
    active_prov.expect_route_changes().returning(|| None);
    let active_group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "ACTIVE".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(active_prov)],
            Some("active-leaf".to_owned()),
        )
        .await,
    );

    let unused_members = Arc::new(vec![u1.clone(), u2.clone()]);
    let mut unused_prov = MockDummyProxyProvider::new();
    unused_prov
        .expect_proxies()
        .returning(move || unused_members.clone());
    unused_prov.expect_route_changes().returning(|| None);
    let unused_group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "UNUSED".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(unused_prov)],
            Some("u1".to_owned()),
        )
        .await,
    );

    let unused_node = OutboundNode::group(unused_group.clone());
    let mut handlers = HashMap::new();
    handlers.insert("ACTIVE".to_owned(), OutboundNode::group(active_group));
    handlers.insert("UNUSED".to_owned(), unused_node.clone());

    let manager = OutboundManager::new_for_test(handlers);
    let hub = Arc::new(RouteStateHub::new());
    let rx = hub.subscribe_group(&unused_node);
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::new(hub.clone(), None);
    let roots = vec!["ACTIVE".to_owned()];

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    assert_eq!(tracker.reachability.traversal_count, 1);
    assert!(keep_active.load(Ordering::SeqCst));
    assert!(!keep_u1.load(Ordering::SeqCst));

    // Switching an unreachable group must publish to its own subscribers,
    // while triggering 0 unrelated reachability BFS traversals.
    SelectorControl::select(unused_group.as_ref(), "u2").unwrap();
    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    let traversed = tracker.handle_incremental_changes(&fired, &roots, RunMode::Rule);
    assert!(
        !traversed,
        "switching an unreachable group must not trigger reachability BFS"
    );
    assert_eq!(tracker.reachability.traversal_count, 1);
    assert_eq!(rx.load().resolved.as_ref().unwrap().name(), "u2");
}

#[tokio::test]
async fn urltest_delay_change_with_same_winner_emits_zero_downstream_publications() {
    let a = make_tracked_leaf("a", Arc::new(AtomicBool::new(false)));
    let b = make_tracked_leaf("b", Arc::new(AtomicBool::new(false)));
    let members = Arc::new(vec![a.clone(), b.clone()]);
    let mut prov = MockDummyProxyProvider::new();
    prov.expect_proxies().returning(move || members.clone());
    prov.expect_route_changes().returning(|| None);

    let pm = ProxyManager::new(Arc::new(NoopResolver), None);
    pm.report_delay(&a, true, Duration::from_millis(20)).await;
    pm.report_delay(&b, true, Duration::from_millis(120)).await;

    let group = Arc::new(urltest::Handler::new(
        urltest::HandlerOptions {
            name: "AUTO".to_owned(),
            ..Default::default()
        },
        0,
        vec![Arc::new(prov)],
        pm.clone(),
    ));
    let group_node = OutboundNode::group(group);

    let mut handlers = HashMap::new();
    handlers.insert("AUTO".to_owned(), group_node.clone());
    let manager = OutboundManager::new_for_test_with_proxy_manager(handlers, pm.clone());
    let hub = Arc::new(RouteStateHub::new());
    let group_sub = hub.subscribe_group(&group_node);
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let mut direct_rx = hub.subscribe_direct_outbounds();
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::new(hub.clone(), None);
    let roots = vec!["AUTO".to_owned()];

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    let initial_group_gen = group_sub.load().generation;
    let initial_group_publishes = hub.group_publish_count();
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let initial_direct_publishes = {
        direct_rx.borrow_and_update();
        hub.direct_publish_count()
    };

    // Pure-proxy delay fluctuation that keeps winner `a` must emit 0 group and 0 DIRECT publications.
    pm.report_delay(&b, true, Duration::from_millis(90)).await;
    pm.report_delay(&a, true, Duration::from_millis(25)).await;
    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    assert!(!fired.is_empty());
    let traversed = tracker.handle_incremental_changes(&fired, &roots, RunMode::Rule);
    assert!(!traversed);
    assert_eq!(group_sub.load().generation, initial_group_gen);
    assert_eq!(hub.group_publish_count(), initial_group_publishes);
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        assert!(!direct_rx.has_changed().unwrap());
        assert_eq!(hub.direct_publish_count(), initial_direct_publishes);
    }

    // Winner changes to `b` (still pure proxy): group subscriber receives 1 update,
    // while DIRECT outbounds subscriber receives 0 updates.
    pm.report_delay(&b, true, Duration::from_millis(5)).await;
    fired.clear();
    waits.drain_ready(&mut fired).await;
    assert!(tracker.handle_incremental_changes(&fired, &roots, RunMode::Rule));
    let updated = group_sub.load();
    assert!(updated.generation > initial_group_gen);
    assert_eq!(updated.resolved.as_ref().unwrap().name(), "b");
    assert_eq!(hub.group_publish_count(), initial_group_publishes + 1);
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        assert!(!direct_rx.has_changed().unwrap());
        assert_eq!(hub.direct_publish_count(), initial_direct_publishes);
    }
}

#[tokio::test]
async fn nested_group_leaf_change_propagates_to_parent_and_direct_publication() {
    let direct_leaf = OutboundNode::protocol(Arc::new(direct::Handler::new("DIRECT")));
    let proxy_leaf = make_tracked_leaf("proxy-1", Arc::new(AtomicBool::new(false)));
    let pm = ProxyManager::new(Arc::new(NoopResolver), None);

    let child_members = Arc::new(vec![direct_leaf.clone(), proxy_leaf.clone()]);
    let mut child_prov = MockDummyProxyProvider::new();
    child_prov
        .expect_proxies()
        .returning(move || child_members.clone());
    child_prov.expect_route_changes().returning(|| None);
    let child_group = Arc::new(fallback::Handler::new(
        fallback::HandlerOptions {
            name: "CHILD".to_owned(),
            udp: true,
            ..Default::default()
        },
        vec![Arc::new(child_prov)],
        pm.clone(),
    ));
    let child_node = OutboundNode::group(child_group);

    let parent_members = Arc::new(vec![child_node.clone()]);
    let mut parent_prov = MockDummyProxyProvider::new();
    parent_prov
        .expect_proxies()
        .returning(move || parent_members.clone());
    parent_prov.expect_route_changes().returning(|| None);
    let parent_group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "PARENT".to_owned(),
                udp: true,
                ..Default::default()
            },
            vec![Arc::new(parent_prov)],
            Some("CHILD".to_owned()),
        )
        .await,
    );
    let parent_node = OutboundNode::group(parent_group);

    let mut handlers = HashMap::new();
    handlers.insert("PARENT".to_owned(), parent_node.clone());
    handlers.insert("CHILD".to_owned(), child_node);
    handlers.insert("DIRECT".to_owned(), direct_leaf.clone());
    let manager = OutboundManager::new_for_test_with_proxy_manager(handlers, pm.clone());
    let hub = Arc::new(RouteStateHub::new());
    let parent_sub = hub.subscribe_group(&parent_node);
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let mut direct_rx = hub.subscribe_direct_outbounds();
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::new(hub.clone(), None);
    let roots = vec!["PARENT".to_owned()];

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    let initial_parent = parent_sub.load();
    assert_eq!(initial_parent.resolved.as_ref().unwrap().name(), "DIRECT");
    assert!(initial_parent.urltests.is_none());
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    assert!(direct_rx.borrow_and_update().direct.contains("PARENT"));

    // Child fallback flips from DIRECT -> proxy-1: parent's direct_selected is
    // still CHILD, yet its effective resolved leaf and DIRECT set must update.
    pm.report_alive(&direct_leaf, false, None).await;
    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    assert!(tracker.handle_incremental_changes(&fired, &roots, RunMode::Rule));
    let parent_state = parent_sub.load();
    assert!(parent_state.generation > initial_parent.generation);
    assert_eq!(
        tracker.topology.groups[&parent_node.identity()]
            .direct_selected
            .as_ref()
            .unwrap()
            .name(),
        "CHILD"
    );
    assert_eq!(parent_state.resolved.as_ref().unwrap().name(), "proxy-1");
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        assert!(direct_rx.has_changed().unwrap());
        assert!(!direct_rx.borrow_and_update().direct.contains("PARENT"));
    }
}

#[tokio::test]
async fn provider_same_name_replacement_publishes_new_group_state() {
    let n1 = make_tracked_leaf("HK-1", Arc::new(AtomicBool::new(false)));
    let n1_id = n1.identity();
    let slot = Arc::new(ArcSwap::from_pointee(vec![n1]));
    let prov_changes = RouteChange::default();
    let mut prov_mock = MockDummyProxyProvider::new();
    prov_mock.expect_proxies().returning({
        let slot = slot.clone();
        move || slot.load_full()
    });
    prov_mock.expect_route_changes().returning({
        let prov_changes = prov_changes.clone();
        move || Some(prov_changes.clone())
    });
    let prov: ArcProxyProvider = Arc::new(prov_mock);

    let group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "PROXY".to_owned(),
                udp: true,
                ..Default::default()
            },
            vec![prov.clone()],
            Some("HK-1".to_owned()),
        )
        .await,
    );
    let group_node = OutboundNode::group(group);
    let mut handlers = HashMap::new();
    handlers.insert("PROXY".to_owned(), group_node.clone());
    let mut providers_map = HashMap::new();
    providers_map.insert("sub".to_owned(), prov);

    let manager = OutboundManager::new_for_test_with_providers(
        handlers,
        providers_map,
        ProxyManager::new(Arc::new(NoopResolver), None),
    );
    let hub = Arc::new(RouteStateHub::new());
    let sub = hub.subscribe_group(&group_node);
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::new(hub, None);
    let roots = vec!["PROXY".to_owned()];

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    let initial = sub.load();
    assert_eq!(initial.resolved.as_ref().unwrap().identity(), n1_id);

    // Replace HK-1 with a brand new instance of the exact same name.
    let n2 = make_tracked_leaf("HK-1", Arc::new(AtomicBool::new(false)));
    let n2_id = n2.identity();
    assert_ne!(n1_id, n2_id);
    slot.store(Arc::new(vec![n2]));
    prov_changes.notify();

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    let updated = sub.load();
    assert!(
        updated.generation > initial.generation,
        "provider replacing a node with same-named new instance must publish update"
    );
    assert_eq!(updated.resolved.as_ref().unwrap().identity(), n2_id);
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[tokio::test]
async fn pure_proxy_health_fluctuation_skips_epoch_watchers_and_direct_publication() {
    let pm = ProxyManager::new(Arc::new(NoopResolver), None);
    let p1 = make_tracked_leaf("proxy-1", Arc::new(AtomicBool::new(false)));
    let p2 = make_tracked_leaf("proxy-2", Arc::new(AtomicBool::new(false)));
    let direct_leaf = OutboundNode::protocol(Arc::new(direct::Handler::new("DIRECT")));

    pm.report_delay(&p1, true, Duration::from_millis(40)).await;
    pm.report_delay(&p2, true, Duration::from_millis(100)).await;
    pm.report_alive(&direct_leaf, true, None).await;
    pm.report_alive(&p1, true, None).await;

    let pure_members = Arc::new(vec![p1.clone(), p2.clone()]);
    let mut pure_prov = MockDummyProxyProvider::new();
    pure_prov.expect_proxies().returning(move || pure_members.clone());
    pure_prov.expect_route_changes().returning(|| None);
    let pure_proxy_group = Arc::new(urltest::Handler::new(
        urltest::HandlerOptions {
            name: "PURE_AUTO".to_owned(),
            udp: true,
            ..Default::default()
        },
        10,
        vec![Arc::new(pure_prov)],
        pm.clone(),
    ));

    let fb_members = Arc::new(vec![direct_leaf.clone(), p1.clone()]);
    let mut fb_prov = MockDummyProxyProvider::new();
    fb_prov.expect_proxies().returning(move || fb_members.clone());
    fb_prov.expect_route_changes().returning(|| None);
    let direct_fallback = Arc::new(fallback::Handler::new(
        fallback::HandlerOptions {
            name: "DIRECT_FB".to_owned(),
            udp: true,
            ..Default::default()
        },
        vec![Arc::new(fb_prov)],
        pm.clone(),
    ));

    let pure_node = OutboundNode::group(pure_proxy_group);
    let direct_fb_node = OutboundNode::group(direct_fallback);
    let mut handlers = HashMap::new();
    handlers.insert("DIRECT".to_owned(), direct_leaf.clone());
    handlers.insert("PURE_AUTO".to_owned(), pure_node.clone());
    handlers.insert("DIRECT_FB".to_owned(), direct_fb_node.clone());

    let manager = OutboundManager::new_for_test_with_proxy_manager(handlers, pm.clone());
    let hub = Arc::new(RouteStateHub::new());
    let mut direct_rx = hub.subscribe_direct_outbounds();
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::new(hub.clone(), None);
    let roots = vec!["PURE_AUTO".to_owned(), "DIRECT_FB".to_owned()];

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    assert!(direct_rx.borrow_and_update().direct.contains("DIRECT_FB"));
    let initial_direct_publishes = hub.direct_publish_count();

    // Pure-proxy group sources must NOT attach epoch subscriptions, whereas the
    // DIRECT-capable fallback group's alive source MUST attach one.
    let pure_entry = tracker.topology.groups.get(&pure_node.identity()).unwrap();
    assert!(
        pure_entry
            .route_changes
            .iter()
            .all(|src| !src.has_epoch_subscription()),
        "pure-proxy group health sources must not bump hub direct_epoch"
    );
    let direct_entry = tracker
        .topology
        .groups
        .get(&direct_fb_node.identity())
        .unwrap();
    assert!(
        direct_entry
            .route_changes
            .iter()
            .any(RouteChange::has_epoch_subscription),
        "DIRECT-capable fallback health source must bump hub direct_epoch"
    );

    // Pure-proxy latency swap (winner changes proxy-1 -> proxy-2) must cause
    // 0 direct_epoch bumps and 0 DIRECT publications.
    let epoch_before_pure = hub.direct_epoch_current();
    pm.report_delay(&p2, true, Duration::from_millis(10)).await;
    assert_eq!(hub.direct_epoch_current(), epoch_before_pure);
    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    let batch_epoch = hub.direct_epoch_current();
    tracker.handle_incremental_changes_at_epoch(
        &fired,
        &roots,
        RunMode::Rule,
        batch_epoch,
    );
    assert_eq!(hub.direct_publish_count(), initial_direct_publishes);
    assert!(!direct_rx.has_changed().unwrap());

    // DIRECT-capable fallback flips DIRECT -> proxy-1: bumps this hub's epoch
    // and publishes updated DIRECT set.
    let epoch_before = hub.direct_epoch_current();
    pm.report_alive(&direct_leaf, false, None).await;
    assert!(
        hub.direct_epoch_current() > epoch_before,
        "DIRECT-capable health flip must advance hub direct_epoch"
    );
    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    let batch_epoch = hub.direct_epoch_current();
    tracker.handle_incremental_changes_at_epoch(
        &fired,
        &roots,
        RunMode::Rule,
        batch_epoch,
    );
    assert_eq!(hub.direct_publish_count(), initial_direct_publishes + 1);
    assert!(direct_rx.has_changed().unwrap());
    assert!(!direct_rx.borrow_and_update().direct.contains("DIRECT_FB"));
    assert_eq!(hub.direct_synced_epoch(), batch_epoch);
    assert!(hub.is_direct_epoch_synced());
}

#[tokio::test]
async fn dialer_proxy_switch_prunes_active_dependent_stale_idle_connections_and_preserves_active_streams() {
    use std::io;
    use tokio::io::duplex;

    let relay1 = make_tracked_leaf("relay-1", Arc::new(AtomicBool::new(false)));
    let relay2 = make_tracked_leaf("relay-2", Arc::new(AtomicBool::new(false)));
    let relay_members = Arc::new(vec![relay1.clone(), relay2.clone()]);
    let mut relay_prov = MockDummyProxyProvider::new();
    relay_prov
        .expect_proxies()
        .returning(move || relay_members.clone());
    relay_prov.expect_route_changes().returning(|| None);
    let relay_group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "RELAY".to_owned(),
                udp: true,
                ..Default::default()
            },
            vec![Arc::new(relay_prov)],
            Some("relay-1".to_owned()),
        )
        .await,
    );
    let relay_node = OutboundNode::group(relay_group.clone());
    let mut relay_sources = Vec::new();
    relay_node.as_group().unwrap().route_changes(&mut relay_sources);
    let relay_change = relay_sources.pop().expect("selector exposes route change");

    let registry = Arc::new(ArcSwap::from_pointee(HashMap::from([(
        "RELAY".to_owned(),
        relay_node.clone(),
    )])));
    let make_exit = |name: &str| {
        Arc::new(anytls::Handler::new(
            anytls::HandlerOptions {
                name: name.to_owned(),
                common_opts: HandlerCommonOptions::default(),
                server: "127.0.0.1".to_owned(),
                port: 443,
                password: "secret".to_owned(),
                udp: true,
                pool_config: SessionPoolConfig {
                    min_connections: 2,
                    max_connections: 4,
                    ..Default::default()
                },
                tls: None,
                transport: None,
            },
            Some(Arc::new(RemoteConnector::DialerProxy(
                DialerProxyConnector::new("RELAY".to_owned(), &registry),
            ))),
        ))
    };

    let active_exit = make_exit("EXIT");
    let exit_node = OutboundNode::protocol(active_exit.clone());

    let make_session = |change: Option<&RouteChange>| {
        let change = change.cloned();
        async move {
            let (client, _server) = duplex(4096);
            let (transport, route) = PooledRoute::record(true, async {
                if let Some(src) = &change {
                    watch_change(src);
                }
                Ok::<_, io::Error>(AnyStream::new(client))
            })
            .await
            .unwrap();
            AnyTlsClientSession::with_route(
                transport,
                "secret",
                PaddingFactory::default_factory(),
                route,
            )
            .await
            .unwrap()
        }
    };

    let stale_idle = make_session(Some(&relay_change)).await;
    let stale_active = make_session(Some(&relay_change)).await;
    let current_idle = make_session(None).await;
    let pool = active_exit.session_pool_for_test();
    pool.add_session(stale_idle.clone()).await;
    pool.add_session(stale_active.clone()).await;
    pool.add_session(current_idle.clone()).await;

    let dst = SocksAddr::try_from(("1.1.1.1".to_owned(), 80)).unwrap();
    assert!(stale_active.try_reserve_stream(8));
    let active_stream = stale_active.open_stream(&dst).await.unwrap();

    let mut handlers = HashMap::new();
    handlers.insert("relay-1".to_owned(), relay1);
    handlers.insert("relay-2".to_owned(), relay2);
    handlers.insert("RELAY".to_owned(), relay_node);
    handlers.insert("EXIT".to_owned(), exit_node);

    let manager = OutboundManager::new_for_test(handlers);
    let hub = Arc::new(RouteStateHub::new());
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::new(hub, None);
    let roots = vec!["EXIT".to_owned()];

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    assert_eq!(pool.session_count_for_test(), 3);

    // Switch RELAY: EXIT remains active (`keep_idle == true`), yet the
    // coordinator must proactively prune its stale idle session while keeping
    // both the active stream on the stale session and the current idle session.
    SelectorControl::select(relay_group.as_ref(), "relay-2").unwrap();
    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    assert!(tracker.handle_incremental_changes(&fired, &roots, RunMode::Rule));

    assert!(
        stale_idle.is_closed(),
        "stale idle session must be closed immediately on dialer-proxy switch"
    );
    assert!(
        !stale_active.is_closed(),
        "stale session carrying an active stream must not be interrupted"
    );
    assert!(
        !current_idle.is_closed(),
        "current-route idle session must remain open"
    );
    assert_eq!(pool.session_count_for_test(), 2);

    // Dropping the last active stream finishes retiring the stale session.
    drop(active_stream);
    assert!(stale_active.is_closed());
    assert!(!current_idle.is_closed());
    assert_eq!(pool.session_count_for_test(), 1);
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[tokio::test]
async fn incremental_batch_does_not_acknowledge_switch_after_drain() {
    let direct_leaf = OutboundNode::protocol(Arc::new(direct::Handler::new("DIRECT")));
    let proxy_leaf = make_tracked_leaf("proxy-1", Arc::new(AtomicBool::new(false)));

    let make_sel = |name: &str, members: Vec<OutboundNode>, initial: &str| {
        let name = name.to_owned();
        let initial = initial.to_owned();
        async move {
            let members = Arc::new(members);
            let mut prov = MockDummyProxyProvider::new();
            prov.expect_proxies().returning(move || members.clone());
            prov.expect_route_changes().returning(|| None);
            Arc::new(
                selector::Handler::new(
                    selector::HandlerOptions {
                        name,
                        udp: true,
                        ..Default::default()
                    },
                    vec![Arc::new(prov)],
                    Some(initial),
                )
                .await,
            )
        }
    };

    let group_a = make_sel(
        "GROUP_A",
        vec![direct_leaf.clone(), proxy_leaf.clone()],
        "DIRECT",
    )
    .await;
    let group_b = make_sel(
        "GROUP_B",
        vec![direct_leaf.clone(), proxy_leaf.clone()],
        "DIRECT",
    )
    .await;

    let mut handlers = HashMap::new();
    handlers.insert("DIRECT".to_owned(), direct_leaf);
    handlers.insert("proxy-1".to_owned(), proxy_leaf);
    handlers.insert("GROUP_A".to_owned(), OutboundNode::group(group_a.clone()));
    handlers.insert("GROUP_B".to_owned(), OutboundNode::group(group_b.clone()));

    let manager = OutboundManager::new_for_test(handlers);
    let hub = Arc::new(RouteStateHub::new());
    let mut direct_rx = hub.subscribe_direct_outbounds();
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::new(hub.clone(), None);
    let roots = vec!["GROUP_A".to_owned(), "GROUP_B".to_owned()];

    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    assert!(hub.is_direct_epoch_synced());
    assert!(direct_rx.borrow_and_update().direct.contains("GROUP_B"));

    // T1: Group-A switches, is drained into `fired`, and batch_epoch is sampled.
    SelectorControl::select(group_a.as_ref(), "proxy-1").unwrap();
    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    let batch_epoch = hub.direct_epoch_current();

    // T2: After sampling batch_epoch and BEFORE tracker processes `fired`,
    // Group-B switches DIRECT -> proxy-1, bumping `current` past `batch_epoch`.
    SelectorControl::select(group_b.as_ref(), "proxy-1").unwrap();
    assert!(hub.direct_epoch_current() > batch_epoch);

    // T3: Processing only the Group-A batch MUST NOT acknowledge Group-B's epoch.
    tracker.handle_incremental_changes_at_epoch(
        &fired,
        &roots,
        RunMode::Rule,
        batch_epoch,
    );
    assert!(
        !hub.is_direct_epoch_synced(),
        "batch containing only Group-A must not confirm Group-B's later switch"
    );
    assert_eq!(hub.direct_synced_epoch(), batch_epoch);
    let after_a = direct_rx.borrow_and_update().clone();
    assert!(!after_a.direct.contains("GROUP_A"));
    assert!(after_a.direct.contains("GROUP_B"));

    // T4: Next batch drains and processes Group-B, then epoch catches up.
    fired.clear();
    waits.drain_ready(&mut fired).await;
    let next_epoch = hub.direct_epoch_current();
    tracker.handle_incremental_changes_at_epoch(
        &fired,
        &roots,
        RunMode::Rule,
        next_epoch,
    );
    assert!(hub.is_direct_epoch_synced());
    assert!(!direct_rx.borrow_and_update().direct.contains("GROUP_B"));
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[tokio::test]
async fn provider_refresh_after_snapshot_capture_is_not_acknowledged_by_stale_rebuild() {
    let direct_leaf = OutboundNode::protocol(Arc::new(direct::Handler::new("DIRECT")));
    let proxy_leaf = make_tracked_leaf("proxy-1", Arc::new(AtomicBool::new(false)));

    let slot = Arc::new(ArcSwap::from_pointee(vec![direct_leaf.clone()]));
    let prov_changes = RouteChange::default();
    let inject_refresh_on_capture = Arc::new(AtomicBool::new(false));

    let mut prov_mock = MockDummyProxyProvider::new();
    prov_mock.expect_proxies().returning({
        let slot = slot.clone();
        let prov_changes = prov_changes.clone();
        let inject = inject_refresh_on_capture.clone();
        let proxy_leaf = proxy_leaf.clone();
        move || {
            let captured = slot.load_full();
            // Simulate a concurrent provider refresh committed right after
            // `capture_outbound_snapshots()` grabbed the old snapshot.
            if inject.swap(false, Ordering::AcqRel) {
                slot.store(Arc::new(vec![proxy_leaf.clone()]));
                prov_changes.notify();
            }
            captured
        }
    });
    prov_mock.expect_route_changes().returning({
        let prov_changes = prov_changes.clone();
        move || Some(prov_changes.clone())
    });
    let prov: ArcProxyProvider = Arc::new(prov_mock);

    let group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "AUTO".to_owned(),
                udp: true,
                ..Default::default()
            },
            vec![prov.clone()],
            None,
        )
        .await,
    );
    let mut handlers = HashMap::new();
    handlers.insert("DIRECT".to_owned(), direct_leaf);
    handlers.insert("AUTO".to_owned(), OutboundNode::group(group));
    let mut providers_map = HashMap::new();
    providers_map.insert("sub".to_owned(), prov);

    let manager = OutboundManager::new_for_test_with_providers(
        handlers,
        providers_map,
        ProxyManager::new(Arc::new(NoopResolver), None),
    );
    let hub = Arc::new(RouteStateHub::new());
    let mut direct_rx = hub.subscribe_direct_outbounds();
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::new(hub.clone(), None);
    let roots = vec!["AUTO".to_owned()];

    // Initial build establishes provider epoch subscription.
    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    tracker.apply_reachability(&roots, RunMode::Rule);
    assert!(hub.is_direct_epoch_synced());
    assert!(direct_rx.borrow_and_update().direct.contains("AUTO"));

    // Arm concurrent provider refresh to fire during the next rebuild's
    // snapshot capture: stale rebuild must NOT confirm the new refresh epoch.
    inject_refresh_on_capture.store(true, Ordering::Release);
    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    assert!(
        !hub.is_direct_epoch_synced(),
        "rebuild built from pre-refresh snapshot must not confirm post-capture refresh"
    );
    assert!(direct_rx.borrow_and_update().direct.contains("AUTO"));

    // The concurrent refresh must still be queued in `waits`, and rebuilding
    // again adopts the new snapshot and advances `direct_synced_epoch`.
    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    assert!(fired.contains(&prov_changes.identity()));
    tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
    assert!(hub.is_direct_epoch_synced());
    assert!(!direct_rx.borrow_and_update().direct.contains("AUTO"));
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[tokio::test]
async fn independent_route_state_hubs_do_not_couple_direct_epochs() {
    let make_instance = || async {
        let direct_leaf = OutboundNode::protocol(Arc::new(direct::Handler::new("DIRECT")));
        let proxy_leaf = make_tracked_leaf("proxy-1", Arc::new(AtomicBool::new(false)));
        let members = Arc::new(vec![direct_leaf.clone(), proxy_leaf.clone()]);
        let mut prov = MockDummyProxyProvider::new();
        prov.expect_proxies().returning(move || members.clone());
        prov.expect_route_changes().returning(|| None);
        let group = Arc::new(
            selector::Handler::new(
                selector::HandlerOptions {
                    name: "AUTO".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![Arc::new(prov)],
                Some("DIRECT".to_owned()),
            )
            .await,
        );
        let mut handlers = HashMap::new();
        handlers.insert("DIRECT".to_owned(), direct_leaf);
        handlers.insert("AUTO".to_owned(), OutboundNode::group(group.clone()));
        let manager = OutboundManager::new_for_test(handlers);
        let hub = Arc::new(RouteStateHub::new());
        let _rx = hub.subscribe_direct_outbounds();
        let mode_changes = RouteChange::default();
        let mut waits = SourceWaitSet::default();
        let mut tracker = RouteStateTracker::new(hub.clone(), None);
        tracker.rebuild_topology(&manager, &mode_changes, &mut waits);
        (group, hub, tracker, waits, mode_changes, _rx)
    };

    let (group_a, hub_a, _tracker_a, _waits_a, _mode_a, _rx_a) =
        make_instance().await;
    let (_group_b, hub_b, _tracker_b, _waits_b, _mode_b, _rx_b) =
        make_instance().await;

    assert!(hub_a.is_direct_epoch_synced());
    assert!(hub_b.is_direct_epoch_synced());
    let b_epoch_before = hub_b.direct_epoch_current();

    // Switching Hub-A's group must mark only Hub-A stale and leave Hub-B
    // completely synced and unaffected.
    SelectorControl::select(group_a.as_ref(), "proxy-1").unwrap();
    assert!(!hub_a.is_direct_epoch_synced());
    assert!(
        hub_b.is_direct_epoch_synced(),
        "independent Hub-B must not be blocked by Hub-A's route changes"
    );
    assert_eq!(hub_b.direct_epoch_current(), b_epoch_before);
}

#[tokio::test]
async fn source_wait_set_drain_ready_collects_more_than_coop_budget() {
    // 1300 sources exceeds both Tokio's default 128-poll coop budget and one
    // 1024-outcome unconstrained chunk, verifying bounded chunked draining
    // collects the full burst in a single batch.
    let count = 1300usize;
    let sources: Vec<RouteChange> = (0..count).map(|_| RouteChange::default()).collect();
    let mut waits = SourceWaitSet::default();
    waits.ensure(sources.clone());

    for src in &sources {
        src.notify();
    }

    let mut fired = HashSet::new();
    waits.drain_ready(&mut fired).await;
    assert_eq!(
        fired.len(),
        count,
        "drain_ready must collect full bursts larger than Tokio's 128-poll coop budget"
    );

    // Subsequent notifications on re-armed sources must still be delivered.
    fired.clear();
    sources[0].notify();
    sources[count - 1].notify();
    waits.drain_ready(&mut fired).await;
    assert_eq!(fired.len(), 2);
    assert!(fired.contains(&sources[0].identity()));
    assert!(fired.contains(&sources[count - 1].identity()));
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[tokio::test(start_paused = true)]
async fn removed_old_health_source_during_rebuild_recovers_epoch_via_catchup_batch() {
    let direct_leaf = OutboundNode::protocol(Arc::new(direct::Handler::new("DIRECT")));
    let old_leaf = make_tracked_leaf("old-node", Arc::new(AtomicBool::new(false)));
    let new_leaf = make_tracked_leaf("new-node", Arc::new(AtomicBool::new(false)));
    let pm = ProxyManager::new(Arc::new(NoopResolver), None);
    let old_alive_change = pm.health_handle_for(&old_leaf, None).route_changes(false);

    let slot = Arc::new(ArcSwap::from_pointee(vec![
        direct_leaf.clone(),
        old_leaf.clone(),
    ]));
    let prov_changes = RouteChange::default();
    let inject_old_fire = Arc::new(AtomicBool::new(false));

    let mut prov_mock = MockDummyProxyProvider::new();
    prov_mock.expect_proxies().returning({
        let slot = slot.clone();
        let inject = inject_old_fire.clone();
        let old_alive_change = old_alive_change.clone();
        move || {
            let captured = slot.load_full();
            // Fires between `pre_snapshot_epoch` sampling and dropping the old
            // source's epoch subscription + receiver in `waits.sync()`.
            if inject.swap(false, Ordering::AcqRel) {
                old_alive_change.notify();
            }
            captured
        }
    });
    prov_mock.expect_route_changes().returning({
        let prov_changes = prov_changes.clone();
        move || Some(prov_changes.clone())
    });
    let prov: ArcProxyProvider = Arc::new(prov_mock);

    let fb = Arc::new(fallback::Handler::new(
        fallback::HandlerOptions {
            name: "AUTO".to_owned(),
            udp: true,
            ..Default::default()
        },
        vec![prov],
        pm,
    ));
    let registry = Arc::new(ArcSwap::from_pointee(HashMap::from([
        ("DIRECT".to_owned(), direct_leaf.clone()),
        ("AUTO".to_owned(), OutboundNode::group(fb)),
    ])));
    let hub = Arc::new(RouteStateHub::new());
    let _direct_rx = hub.subscribe_direct_outbounds();
    let cancel = CancellationToken::new();

    // `run_registry_publication_tracker` has NO 60s maintenance tick, so epoch
    // recovery relies strictly on the catch-up batch after topology rebuild.
    let task = tokio::spawn(run_registry_publication_tracker(
        registry,
        hub.clone(),
        cancel.clone(),
    ));
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(hub.is_direct_epoch_synced());
    assert!(
        old_alive_change.has_epoch_subscription(),
        "old health source must be epoch-tracked before removal"
    );
    let epoch_before = hub.direct_epoch_current();

    // Remove `old_leaf` via provider refresh and inject an `old_alive_change`
    // notification during the rebuild before its receiver/subscription is dropped.
    slot.store(Arc::new(vec![direct_leaf, new_leaf]));
    inject_old_fire.store(true, Ordering::Release);
    prov_changes.notify();

    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(5)).await;
    // Allow rebuild + catch-up batch to complete without any further events.
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }

    assert!(
        !inject_old_fire.load(Ordering::Acquire),
        "test hook must have injected the removed health source notification"
    );
    assert!(
        !old_alive_change.has_epoch_subscription(),
        "removed health source must be detached from RouteEpoch"
    );
    assert!(
        hub.direct_epoch_current() >= epoch_before + 2,
        "both provider refresh and removed health source must have bumped epoch"
    );
    assert_eq!(
        hub.direct_synced_epoch(),
        hub.direct_epoch_current(),
        "catch-up batch must converge synced == current without follow-up events"
    );
    assert!(hub.is_direct_epoch_synced());

    cancel.cancel();
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn shared_group_subscription_shares_arc_snapshot_and_cleans_up_on_drop() {
    let a = make_tracked_leaf("a", Arc::new(AtomicBool::new(false)));
    let b = make_tracked_leaf("b", Arc::new(AtomicBool::new(false)));
    let members = Arc::new(vec![a.clone(), b.clone()]);
    let mut prov = MockDummyProxyProvider::new();
    prov.expect_proxies().returning(move || members.clone());
    prov.expect_route_changes().returning(|| None);
    let group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "DNS_SEL".to_owned(),
                udp: true,
                ..Default::default()
            },
            vec![Arc::new(prov)],
            Some("a".to_owned()),
        )
        .await,
    );
    let group_node = OutboundNode::group(group.clone());
    let registry = Arc::new(ArcSwap::from_pointee(HashMap::from([(
        "DNS_SEL".to_owned(),
        group_node.clone(),
    )])));
    let hub = Arc::new(RouteStateHub::new());
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_registry_publication_tracker(
        registry,
        hub.clone(),
        cancel.clone(),
    ));
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!hub.has_group_subscribers());

    let sub1 = hub.subscribe_group(&group_node);
    let sub2 = hub.subscribe_group(&group_node);
    assert!(hub.has_group_subscribers());

    let snap1 = sub1.load();
    let snap2 = sub2.load();
    assert!(
        Arc::ptr_eq(&snap1, &snap2),
        "multiple subscribers for the same group must share the exact Arc snapshot"
    );
    assert!(snap1.urltests.is_none());
    assert_eq!(snap1.resolved.as_ref().unwrap().name(), "a");

    SelectorControl::select(group.as_ref(), "b").unwrap();
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(10)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    let next1 = sub1.load();
    let next2 = sub2.load();
    assert!(Arc::ptr_eq(&next1, &next2));
    assert_eq!(next1.resolved.as_ref().unwrap().name(), "b");
    assert!(next1.generation > snap1.generation);

    drop(sub1);
    assert!(hub.has_group_subscribers());
    drop(sub2);
    assert!(!hub.has_group_subscribers());

    cancel.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn dialer_reverse_indices_are_built_on_demand_and_traverse_multihop_chains() {
    // 1. Plain configuration without any `dialer-proxy` builds zero dialer
    //    reverse indices (including zero `proto_to_parent_groups` entries).
    let plain_a = make_tracked_leaf("plain-a", Arc::new(AtomicBool::new(false)));
    let plain_b = make_tracked_leaf("plain-b", Arc::new(AtomicBool::new(false)));
    let plain_members = Arc::new(vec![plain_a.clone(), plain_b.clone()]);
    let mut plain_prov = MockDummyProxyProvider::new();
    plain_prov
        .expect_proxies()
        .returning(move || plain_members.clone());
    plain_prov.expect_route_changes().returning(|| None);
    let plain_group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "PLAIN".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(plain_prov)],
            Some("plain-a".to_owned()),
        )
        .await,
    );
    let plain_mgr = OutboundManager::new_for_test(HashMap::from([
        ("plain-a".to_owned(), plain_a.clone()),
        ("plain-b".to_owned(), plain_b.clone()),
        ("PLAIN".to_owned(), OutboundNode::group(plain_group)),
    ]));
    let mode_changes = RouteChange::default();
    let mut waits = SourceWaitSet::default();
    let mut plain_tracker = RouteStateTracker::default();
    plain_tracker.rebuild_topology(&plain_mgr, &mode_changes, &mut waits);
    assert!(!plain_tracker.topology.has_dialer_dependents());
    assert!(plain_tracker.topology.group_to_dialer_dependents.is_empty());
    assert!(plain_tracker.topology.proto_to_dialer_dependents.is_empty());
    assert!(plain_tracker.topology.proto_to_parent_groups.is_empty());

    // 2. Multi-hop chain:
    //    G0 -> mid_proto (dialer: G0) -> G1 (contains mid_proto & noise)
    //       -> G2 (contains G1) -> outer_proto (dialer: G2)
    //       -> tail_proto (dialer: outer_proto)
    //    Only dialer-client protocols are indexed in `proto_to_parent_groups`,
    //    excluding unrelated plain members (`noise`).
    let hop_a = make_tracked_leaf("hop-a", Arc::new(AtomicBool::new(false)));
    let hop_b = make_tracked_leaf("hop-b", Arc::new(AtomicBool::new(false)));
    let noise = make_tracked_leaf("noise", Arc::new(AtomicBool::new(false)));
    let g0_members = Arc::new(vec![hop_a.clone(), hop_b.clone()]);
    let mut g0_prov = MockDummyProxyProvider::new();
    g0_prov.expect_proxies().returning(move || g0_members.clone());
    g0_prov.expect_route_changes().returning(|| None);
    let g0 = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "G0".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(g0_prov)],
            Some("hop-a".to_owned()),
        )
        .await,
    );
    let g0_node = OutboundNode::group(g0);

    let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let make_socks = |name: &str, dialer: &str| {
        OutboundNode::protocol(Arc::new(SocksHandler::new(
            SocksHandlerOptions {
                name: name.to_owned(),
                server: "127.0.0.1".to_owned(),
                port: 1080,
                ..Default::default()
            },
            Some(Arc::new(RemoteConnector::DialerProxy(
                DialerProxyConnector::new(dialer.to_owned(), &registry),
            ))),
        )))
    };

    let mid_proto = make_socks("mid", "G0");
    let g1_members = Arc::new(vec![mid_proto.clone(), noise.clone()]);
    let mut g1_prov = MockDummyProxyProvider::new();
    g1_prov.expect_proxies().returning(move || g1_members.clone());
    g1_prov.expect_route_changes().returning(|| None);
    let g1 = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "G1".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(g1_prov)],
            Some("mid".to_owned()),
        )
        .await,
    );
    let g1_node = OutboundNode::group(g1);

    let g2_members = Arc::new(vec![g1_node.clone()]);
    let mut g2_prov = MockDummyProxyProvider::new();
    g2_prov.expect_proxies().returning(move || g2_members.clone());
    g2_prov.expect_route_changes().returning(|| None);
    let g2 = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "G2".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(g2_prov)],
            Some("G1".to_owned()),
        )
        .await,
    );
    let g2_node = OutboundNode::group(g2);

    let outer_proto = make_socks("outer", "G2");
    let tail_proto = make_socks("tail", "outer");

    let handlers = HashMap::from([
        ("hop-a".to_owned(), hop_a),
        ("hop-b".to_owned(), hop_b),
        ("noise".to_owned(), noise.clone()),
        ("G0".to_owned(), g0_node.clone()),
        ("mid".to_owned(), mid_proto.clone()),
        ("G1".to_owned(), g1_node),
        ("G2".to_owned(), g2_node),
        ("outer".to_owned(), outer_proto.clone()),
        ("tail".to_owned(), tail_proto.clone()),
    ]);
    registry.store(Arc::new(handlers.clone()));

    let chain_mgr = OutboundManager::new_for_test(handlers);
    let mut chain_waits = SourceWaitSet::default();
    let mut chain_tracker = RouteStateTracker::default();
    chain_tracker.rebuild_topology(&chain_mgr, &mode_changes, &mut chain_waits);

    assert!(chain_tracker.topology.has_dialer_dependents());
    assert!(
        !chain_tracker
            .topology
            .proto_to_parent_groups
            .contains_key(&noise.identity()),
        "plain protocol nodes without dialer-proxy must not bloat proto_to_parent_groups"
    );
    assert!(
        chain_tracker
            .topology
            .proto_to_parent_groups
            .contains_key(&mid_proto.identity())
    );

    let affected = chain_tracker
        .topology
        .dialer_dependents_for_groups(&[g0_node.identity()]);
    assert_eq!(
        affected,
        HashSet::from([
            mid_proto.identity(),
            outer_proto.identity(),
            tail_proto.identity(),
        ])
    );
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[tokio::test(start_paused = true)]
async fn direct_tracking_and_epoch_subscriptions_activate_and_cleanup_on_demand() {
    let direct_leaf = OutboundNode::protocol(Arc::new(direct::Handler::new("DIRECT")));
    let proxy_leaf = make_tracked_leaf("proxy-1", Arc::new(AtomicBool::new(false)));
    let members = Arc::new(vec![direct_leaf.clone(), proxy_leaf.clone()]);
    let mut prov = MockDummyProxyProvider::new();
    prov.expect_proxies().returning(move || members.clone());
    prov.expect_route_changes().returning(|| None);
    let group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "AUTO".to_owned(),
                udp: true,
                ..Default::default()
            },
            vec![Arc::new(prov)],
            Some("DIRECT".to_owned()),
        )
        .await,
    );
    let group_node = OutboundNode::group(group.clone());
    let mut sources = Vec::new();
    group_node.as_group().unwrap().route_changes(&mut sources);
    let group_change = sources.pop().expect("selector exposes route change");

    let registry = Arc::new(ArcSwap::from_pointee(HashMap::from([
        ("DIRECT".to_owned(), direct_leaf),
        ("proxy-1".to_owned(), proxy_leaf),
        ("AUTO".to_owned(), group_node),
    ])));
    let hub = Arc::new(RouteStateHub::new());
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_registry_publication_tracker(
        registry,
        hub.clone(),
        cancel.clone(),
    ));
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    // Without any DIRECT subscriber, even a DIRECT-capable group must NOT have
    // any RouteEpoch subscription attached.
    assert!(!hub.has_direct_subscribers());
    assert!(
        !group_change.has_epoch_subscription(),
        "RouteEpoch must stay detached when no DIRECT subscriber exists"
    );

    // Subscribing dynamically marks epoch unsynced immediately and activates
    // DIRECT tracking + epoch subscriptions on the next coordinator batch.
    let mut direct_sub = hub.subscribe_direct_outbounds();
    assert!(!hub.is_direct_epoch_synced());
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(10)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(hub.is_direct_epoch_synced());
    assert!(group_change.has_epoch_subscription());
    assert!(direct_sub.borrow_and_update().direct.contains("AUTO"));

    // Dropping the last DIRECT subscriber wakes the tracker to detach epoch
    // subscriptions and clear DIRECT state.
    drop(direct_sub);
    assert!(!hub.has_direct_subscribers());
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(10)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(
        !group_change.has_epoch_subscription(),
        "dropping last DIRECT subscriber must detach RouteEpoch subscriptions"
    );

    // Re-subscribing after cleanup must conservatively unsync epoch again
    // until the coordinator rebuilds and publishes the fresh DIRECT snapshot.
    SelectorControl::select(group.as_ref(), "proxy-1").unwrap();
    let mut resub = hub.subscribe_direct_outbounds();
    assert!(
        !hub.is_direct_epoch_synced(),
        "re-subscribing after cleanup must start unsynced until re-synced"
    );
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(NOTIFY_COALESCE_WINDOW + Duration::from_millis(10)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(hub.is_direct_epoch_synced());
    assert!(group_change.has_epoch_subscription());
    assert!(!resub.borrow_and_update().direct.contains("AUTO"));

    cancel.cancel();
    task.await.unwrap();
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[tokio::test]
async fn pre_registered_main_tracker_prevents_fallback_tracker_during_startup() {
    let direct_leaf = OutboundNode::protocol(Arc::new(direct::Handler::new("DIRECT")));
    let members = Arc::new(vec![direct_leaf.clone()]);
    let reads = Arc::new(AtomicUsize::new(0));
    let mut prov = MockDummyProxyProvider::new();
    prov.expect_proxies().returning({
        let members = members.clone();
        let reads = reads.clone();
        move || {
            reads.fetch_add(1, Ordering::SeqCst);
            members.clone()
        }
    });
    prov.expect_route_changes().returning(|| None);
    let group = Arc::new(
        selector::Handler::new(
            selector::HandlerOptions {
                name: "AUTO".to_owned(),
                udp: true,
                ..Default::default()
            },
            vec![Arc::new(prov)],
            Some("DIRECT".to_owned()),
        )
        .await,
    );
    let manager = Arc::new(OutboundManager::new_for_test(HashMap::from([
        ("DIRECT".to_owned(), direct_leaf),
        ("AUTO".to_owned(), OutboundNode::group(group)),
    ])));
    let hub = manager.route_state().clone();

    // Claiming main-tracker ownership before subsystem init stops
    // `ensure_route_state_tracker` from spawning a redundant fallback tracker.
    let reads_after_init = reads.load(Ordering::SeqCst);
    let registration = hub.register_main_tracker();
    let _direct_sub = hub.subscribe_direct_outbounds();
    manager.ensure_route_state_tracker();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        reads.load(Ordering::SeqCst),
        reads_after_init,
        "fallback tracker must not run once main tracker ownership is claimed"
    );

    let router = Arc::new(
        Router::new(
            Vec::new(),
            HashMap::new(),
            Arc::new(NoopResolver),
            None,
            None,
            None,
            None,
            None,
            ".".to_owned(),
        )
        .await
        .unwrap(),
    );
    let dispatcher = Arc::new(Dispatcher::new(
        manager.clone(),
        router.clone(),
        Arc::new(NoopResolver),
        RunMode::Rule,
        StatisticsManager::new(),
        None,
        None,
        true,
    ));
    let cancel = CancellationToken::new();
    let task = tokio::spawn(super::run_route_state_tracker_with_registration(
        manager,
        router,
        dispatcher,
        Arc::new(NoopResolver),
        None,
        cancel.clone(),
        registration,
    ));
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(hub.is_direct_epoch_synced());
    assert_eq!(
        reads.load(Ordering::SeqCst),
        reads_after_init + 1,
        "startup with pre-registered main tracker must build topology exactly once"
    );

    cancel.cancel();
    task.await.unwrap();
}
