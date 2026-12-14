use super::{GroupHandler, GroupProxyAPIResponse, UdpPolicy, selector};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    proxy::{
        AnyOutboundDatagram, OutboundNode, AnyStream,
        DialWithConnector, OutboundHandler, OutboundType,
        mocks::MockDummyProxyProvider,
        utils::test_utils::noop::NoopResolver,
    },
    session::Session,
};
use std::{collections::HashSet, io, sync::{Arc, atomic::{AtomicUsize, Ordering}}, time::Duration};

#[derive(Debug)]
pub struct Leaf {
    name: &'static str,
    fail: bool,
    calls: AtomicUsize,
}
impl DialWithConnector for Leaf {}
impl OutboundHandler for Leaf {
    fn name(&self) -> &str { self.name }
    fn proto(&self) -> OutboundType { OutboundType::Direct }
    fn support_udp(&self) -> bool { true }


    async fn connect_stream(&self, sess: &Session, _resolver: ThreadSafeDNSResolver) -> io::Result<AnyStream> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.fail { return Err(io::Error::other("test connection failure")); }
        sess.push_chain(self.name);
        let (stream, _) = tokio::io::duplex(64);
        Ok(stream.into())
    }
    async fn connect_datagram(&self, _sess: &Session, _resolver: ThreadSafeDNSResolver) -> io::Result<AnyOutboundDatagram> {
        Err(io::Error::other("not used"))
    }
}

#[derive(Debug)]
pub struct RetryGroup {
    name: &'static str,
    members: Vec<OutboundNode>,
    selections: AtomicUsize,
    results: AtomicUsize,
}
impl RetryGroup {
    pub(crate) fn new(name: &'static str, members: Vec<OutboundNode>) -> Self {
        Self { name, members, selections: AtomicUsize::new(0), results: AtomicUsize::new(0) }
    }
}

impl GroupHandler for RetryGroup {
    fn name(&self) -> &str { self.name }
    fn proto(&self) -> OutboundType { OutboundType::Smart }
    fn udp_policy(&self) -> UdpPolicy { UdpPolicy::Enabled }


    fn select(&self, _sess: &Session, excluded: &HashSet<usize>) -> io::Result<Option<OutboundNode>> {
        self.selections.fetch_add(1, Ordering::Relaxed);
        Ok(self.members.iter().find(|h| !excluded.contains(&h.identity())).cloned())
    }
    fn attempts(&self, _sess: &Session) -> u32 { 2 }
    fn record_result(
        &self, _sess: &Session, _proxy: &str, _elapsed: Duration, _success: bool,
    ) {
        self.results.fetch_add(1, Ordering::Relaxed);
    }
}
impl GroupProxyAPIResponse for RetryGroup {
    async fn get_proxies(&self) -> Vec<OutboundNode> { self.members.clone() }
    async fn get_active_proxy(&self) -> Option<OutboundNode> { self.members.first().cloned() }
    fn get_latency_test_url(&self) -> Option<String> { None }
}

async fn selector(name: &str, members: Vec<OutboundNode>) -> selector::Handler {
    let snapshot = Arc::new(members);
    let mut provider = MockDummyProxyProvider::new();
    provider.expect_proxies().returning(move || snapshot.clone());
    provider.expect_touch().return_const(());
    selector::Handler::new(selector::HandlerOptions {
        name: name.to_owned(), udp: true, ..Default::default()
    }, vec![Arc::new(provider)], None).await
}

#[tokio::test]
async fn nested_groups_select_once_and_preserve_chain_order() {
    let leaf = Arc::new(Leaf { name: "leaf", fail: false, calls: AtomicUsize::new(0) });
    let inner = Arc::new(RetryGroup {
        name: "inner", members: vec![OutboundNode::protocol(leaf.clone())],
        selections: AtomicUsize::new(0), results: AtomicUsize::new(0),
    });
    let outer = selector("outer", vec![OutboundNode::group(inner.clone())]).await;
    let sess = Session::default();
    OutboundNode::group(Arc::new(outer)).connect_stream(&sess, Arc::new(NoopResolver)).await.unwrap();
    assert_eq!(inner.selections.load(Ordering::Relaxed), 1);
    assert_eq!(inner.results.load(Ordering::Relaxed), 1);
    assert_eq!(leaf.calls.load(Ordering::Relaxed), 1);
    assert_eq!(sess.proxy_chain.snapshot(), vec!["leaf", "inner", "outer"]);
}

#[tokio::test]
async fn nested_retry_finishes_before_parent_reselects() {
    let bad = Arc::new(Leaf { name: "bad", fail: true, calls: AtomicUsize::new(0) });
    let good = Arc::new(Leaf { name: "good", fail: false, calls: AtomicUsize::new(0) });
    let inner = Arc::new(RetryGroup {
        name: "inner", members: vec![OutboundNode::protocol(bad.clone()), OutboundNode::protocol(good.clone())],
        selections: AtomicUsize::new(0), results: AtomicUsize::new(0),
    });
    let outer = Arc::new(RetryGroup {
        name: "outer", members: vec![OutboundNode::group(inner.clone())],
        selections: AtomicUsize::new(0), results: AtomicUsize::new(0),
    });
    let sess = Session::default();
    let node = OutboundNode::group(outer.clone());
    let prepared = node.prepare_stream(&sess).await.unwrap();
    assert_eq!(prepared.first_outbound().name(), "bad");
    assert_eq!(bad.calls.load(Ordering::Relaxed), 0);
    assert_eq!(outer.selections.load(Ordering::Relaxed), 1);
    assert_eq!(inner.selections.load(Ordering::Relaxed), 1);
    assert_eq!(inner.results.load(Ordering::Relaxed), 0);

    prepared.connect_stream(Arc::new(NoopResolver)).await.unwrap();
    assert_eq!(bad.calls.load(Ordering::Relaxed), 1);
    assert_eq!(good.calls.load(Ordering::Relaxed), 1);
    assert_eq!(outer.selections.load(Ordering::Relaxed), 1);
    assert_eq!(inner.selections.load(Ordering::Relaxed), 2);
    assert_eq!(inner.results.load(Ordering::Relaxed), 2);
    assert_eq!(sess.proxy_chain.snapshot(), vec!["good", "inner", "outer"]);
}

#[tokio::test]
async fn prepared_round_robin_connects_without_advancing_the_cursor_again() {
    use super::loadbalance;
    use crate::{
        app::remote_content_manager::ProxyManager,
        config::internal::proxy::LoadBalanceStrategy,
    };

    let a = Arc::new(Leaf { name: "a", fail: false, calls: AtomicUsize::new(0) });
    let b = Arc::new(Leaf { name: "b", fail: false, calls: AtomicUsize::new(0) });
    let members = Arc::new(vec![
        OutboundNode::protocol(a.clone()), OutboundNode::protocol(b.clone()),
    ]);
    let mut provider = MockDummyProxyProvider::new();
    provider.expect_proxies().returning(move || members.clone());
    let resolver = Arc::new(NoopResolver);
    let node = OutboundNode::group(Arc::new(loadbalance::Handler::new(
        loadbalance::HandlerOptions {
            name: "round-robin".into(),
            strategy: LoadBalanceStrategy::RoundRobin,
            ..Default::default()
        },
        vec![Arc::new(provider)],
        ProxyManager::new(resolver.clone(), None),
    )));
    let sess = Session::default();

    for expected in ["a", "b"] {
        let prepared = node.prepare_stream(&sess).await.unwrap();
        assert_eq!(prepared.first_outbound().name(), expected);
        prepared.connect_stream(resolver.clone()).await.unwrap();
    }
    assert_eq!(a.calls.load(Ordering::Relaxed), 1);
    assert_eq!(b.calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        sess.proxy_chain.snapshot(),
        vec!["a", "round-robin", "b", "round-robin"],
    );
}

#[tokio::test]
async fn udp_capability_preserves_group_selection_policies() {
    use super::{fallback, urltest};
    use crate::{
        app::remote_content_manager::{ProxyManager, providers::proxy_provider::ArcProxyProvider},
        proxy::{direct, reject},
    };
    let providers = |members: Vec<OutboundNode>| -> Vec<ArcProxyProvider> {
        let snapshot = Arc::new(members);
        let mut provider = MockDummyProxyProvider::new();
        provider.expect_proxies().returning(move || snapshot.clone());
        vec![Arc::new(provider)]
    };
    let manager = ProxyManager::new(Arc::new(NoopResolver), None);
    let direct = OutboundNode::protocol(Arc::new(direct::Handler::new("direct")));
    let reject = OutboundNode::protocol(Arc::new(reject::Handler::new("reject")));

    for (leaf, supported) in [(direct, true), (reject, false)] {
        let nested = OutboundNode::group(Arc::new(selector("nested", vec![leaf.clone()]).await));
        let outer = OutboundNode::group(Arc::new(selector("outer", vec![nested]).await));
        assert_eq!(outer.support_udp().await, supported);
        for udp in [false, true] {
            let fallback = OutboundNode::group(Arc::new(fallback::Handler::new(
                fallback::HandlerOptions { name: "fallback".to_owned(), udp, ..Default::default() },
                providers(vec![leaf.clone()]), manager.clone(),
            )));
            let urltest = OutboundNode::group(Arc::new(urltest::Handler::new(
                urltest::HandlerOptions { name: "urltest".to_owned(), udp, ..Default::default() },
                0, providers(vec![leaf.clone()]), manager.clone(),
            )));
            assert_eq!(fallback.support_udp().await, udp || supported);
            assert_eq!(urltest.support_udp().await, udp || supported);
            let selector = OutboundNode::group(Arc::new(selector::Handler::new(
                selector::HandlerOptions { name: "selector".to_owned(), udp, ..Default::default() },
                providers(vec![leaf.clone()]), None,
            ).await));
            assert_eq!(selector.support_udp().await, udp && supported);
        }
    }
    let empty = OutboundNode::group(Arc::new(selector("empty", Vec::new()).await));
    assert!(!empty.support_udp().await);
}

#[tokio::test]
async fn dialer_group_retry_discards_failed_branch_and_its_subscriptions() {
    use crate::proxy::{
        RouteChange, mocks::MockDummyOutboundHandler,
        utils::dial_trace::{self, PooledRoute},
    };

    let change = RouteChange::default();
    let failed = change.clone();
    let mut bad = MockDummyOutboundHandler::new();
    bad.expect_name().return_const("bad".to_owned());
    bad.expect_connect_stream().times(1).return_once(move |sess, _| {
        dial_trace::watch_change(&failed);
        sess.push_chain("partial");
        Err(io::Error::other("handshake failed"))
    });
    let good = Leaf { name: "good", fail: false, calls: AtomicUsize::new(0) };
    let group = OutboundNode::group(Arc::new(RetryGroup::new("retry", vec![
        OutboundNode::protocol(Arc::new(bad)), OutboundNode::protocol(Arc::new(good)),
    ])));
    let (_, route) = PooledRoute::record(true, async {
        let sess = Session::with_chain(dial_trace::chain());
        sess.push_chain("parent");
        group.connect_stream(&sess, Arc::new(NoopResolver)).await
    }).await.unwrap();
    change.notify();
    assert!(route.current());
    let sess = Session::default();
    dial_trace::connect(true, &sess, async {
        route.replay();
        Ok(())
    }).await.unwrap();
    assert_eq!(sess.proxy_chain.snapshot(), ["parent", "good", "retry"]);
}

#[tokio::test]
async fn dialer_group_rolls_back_selection_failure_cancellation_and_exhaustion() {
    use super::loadbalance;
    use crate::{
        app::remote_content_manager::ProxyManager,
        config::internal::proxy::LoadBalanceStrategy,
        proxy::{
            ProtocolOperation, ProtocolOutbound, RouteChange,
            utils::dial_trace::{self, PooledRoute},
        },
    };
    use futures::poll;
    use std::future::pending;

    struct PartialDial<'a> {
        change: &'a RouteChange,
        cancel: bool,
    }

    impl ProtocolOperation for PartialDial<'_> {
        type Output = ();

        async fn execute<'a>(
            &'a self, _: &'a ProtocolOutbound, sess: &'a Session,
        ) -> io::Result<()> {
            sess.push_chain("partial");
            dial_trace::watch_change(self.change);
            if self.cancel { pending::<()>().await; }
            Err(io::Error::other("handshake failed"))
        }
    }

    let leaf = |name| OutboundNode::protocol(Arc::new(Leaf {
        name, fail: false, calls: AtomicUsize::new(0),
    }));
    let members = RouteChange::default();
    let partial = RouteChange::default();
    let dynamic = |nodes: Vec<OutboundNode>| {
        let mut provider = MockDummyProxyProvider::new();
        let snapshot = Arc::new(nodes);
        provider.expect_proxies().returning(move || snapshot.clone());
        let source = members.clone();
        provider.expect_route_changes().returning(move || Some(source.clone()));
        OutboundNode::group(Arc::new(loadbalance::Handler::new(
            loadbalance::HandlerOptions {
                name: "dynamic".into(), strategy: LoadBalanceStrategy::RoundRobin,
                ..Default::default()
            },
            vec![Arc::new(provider)],
            ProxyManager::new(Arc::new(NoopResolver), None),
        )))
    };

    let (_, route) = PooledRoute::record(true, async {
        let sess = Session::with_chain(dial_trace::chain());
        sess.push_chain("parent");
        let group = dynamic(vec![leaf("a")]);
        let mut dial = Box::pin(group.execute_protocol(
            &sess, PartialDial { change: &partial, cancel: true },
        ));
        assert!(poll!(&mut dial).is_pending());
        assert_eq!(members.subscribers(), 1);
        assert_eq!(partial.subscribers(), 1);
        assert_eq!(sess.proxy_chain.snapshot(), ["parent", "partial"]);
        drop(dial);
        assert_eq!(members.subscribers(), 0);
        assert_eq!(partial.subscribers(), 0);
        assert_eq!(sess.proxy_chain.snapshot(), ["parent"]);

        let prepared = group.prepare_datagram(&sess).unwrap();
        assert_eq!(members.subscribers(), 1);
        drop(prepared);
        assert_eq!(members.subscribers(), 0);

        // No selection, one attempt, no remaining candidates, exhausted budget.
        let retry = |nodes| OutboundNode::group(Arc::new(RetryGroup::new("retry", nodes)));
        for node in [dynamic(vec![]), group, retry(vec![leaf("a")]),
            retry(vec![leaf("a"), leaf("b")])] {
            let op = PartialDial { change: &partial, cancel: false };
            assert!(node.execute_protocol(&sess, op).await.is_err());
            assert_eq!(members.subscribers(), 0);
            assert_eq!(partial.subscribers(), 0);
            assert_eq!(sess.proxy_chain.snapshot(), ["parent"]);
        }
        Ok::<_, io::Error>(())
    }).await.unwrap();
    members.notify();
    partial.notify();
    assert!(route.current());
}
