//! Opt-in internal hook for the isolated dispatch allocation test.

pub use crate::common::io::measurement::measure_copy_runtime;

use std::{collections::{HashMap, HashSet}, future::Future, mem::{size_of, size_of_val}, sync::{Arc, atomic::AtomicBool}, time::Duration};
use arc_swap::ArcSwap;
use tokio::sync::{mpsc, Semaphore};
use futures::future::BoxFuture;
use crate::{
    common::io::{copy_bidirectional, copy_buf_bidirectional, copy_state_layout},
    app::{
        dns::{SystemResolver, ThreadSafeDNSResolver},
        net::OutboundInterface,
        remote_content_manager::{
            ProxyHealth, ProxyManager,
            healthcheck::HealthCheck,
            providers::proxy_provider::{PlainProvider, ProxyProvider},
        },
    },
    config::internal::proxy::LoadBalanceStrategy,
    proxy::{
        AnyStream, OutboundHandler, OutboundNode, ProtocolOutbound, direct::{self, datagram::OutboundDatagramImpl, native::NativeDatagram}, socks, selector, loadbalance, reject,
        group::{GroupHandler, smart}, utils::{DialerProxyConnector, dial_trace::{self, PooledRoute}, provider_helper::Providers},
    },
    session::{Session, SocksAddr},
    app::sniffer::{Sniffer, SnifferConfig},
    app::dispatcher::{Manager as StatisticsManager, TrackerInfo, TrafficTracker},
    app::dispatcher::udp::replies,
    app::dispatcher::udp::association::{UdpConnectContext, AssociationConfig, UdpAssociationPool},
};

struct Measurement<S, F> { start: S, finish: F }
impl<S: Fn(), F: Fn(&str, usize, Option<usize>) -> usize> Measurement<S, F> {
    fn measure<T: Future + Send>(&self, name: &str, create: impl FnOnce() -> T, expected: usize) {
        (self.start)();
        let future = create();
        (self.finish)(name, size_of_val(&future), Some(expected));
    }

    fn measure_boxed<'a, T>(&self, name: &str, create: impl FnOnce() -> BoxFuture<'a, T>) {
        (self.start)();
        let future = create();
        assert_eq!(size_of_val(&future), 2 * size_of::<usize>());
        // Report the actual heap state as well as the pointer measured below.
        (self.finish)(name, size_of_val(future.as_ref().get_ref()), Some(1));
    }
}

/// Measure future construction and deterministic local dispatch execution.
/// Callbacks delimit allocation tracking in the caller's executable; the library
/// installs no allocator and performs no network I/O in this fixture.
pub async fn measure_dispatch_futures(start: impl Fn(), finish: impl Fn(&str, usize, Option<usize>) -> usize) {
    let measurement = Measurement { start, finish };
    let handler = Arc::new(direct::Handler::new("shared"));
    let mut members = [OutboundNode::protocol(handler.clone())];
    OutboundNode::attach_provider(&mut members, "source");
    let [member] = members;
    let weak = member.downgrade();
    (measurement.start)();
    let cloned = member.clone();
    (measurement.finish)("provider node clone", size_of_val(&cloned), Some(0));
    // The outer protocol/group discriminant takes another word on 64-bit.
    assert!(size_of::<ProtocolOutbound>() <= 2 * size_of::<usize>());
    assert!(size_of_val(&cloned) <= 3 * size_of::<usize>());
    assert_eq!(Arc::strong_count(&handler), 2);
    assert_eq!(cloned.identity(), weak.identity());
    drop(member);
    assert!(weak.is_alive());
    drop(cloned);
    assert!(!weak.is_alive());
    assert_eq!(Arc::strong_count(&handler), 1);
    for (name, bytes) in [("native UDP I/O state", size_of::<NativeDatagram>()),
        ("domain UDP I/O state", size_of::<OutboundDatagramImpl>())] {
        (measurement.start)();
        (measurement.finish)(name, bytes, Some(0));
    }
    for (name, bytes) in copy_state_layout() {
        (measurement.start)();
        (measurement.finish)(name, bytes, Some(0));
    }
    let shared_iface = Arc::new(OutboundInterface {
        name: "test-interface".to_owned(), ..Default::default()
    });
    let interface_session = Session {
        iface: Some(shared_iface.clone()), ..Default::default()
    };
    (measurement.start)();
    let cloned_session = interface_session.clone();
    (measurement.finish)("Session shared interface clone", size_of_val(&cloned_session), Some(0));
    assert!(Arc::ptr_eq(cloned_session.iface.as_ref().unwrap(), &shared_iface));
    let sess = Session::default();
    // Measure replay separately from allocating the destination vector.
    let (_, route) = PooledRoute::record(true, async {
        let chain = dial_trace::chain();
        chain.push("entry".to_owned());
        chain.push("group".to_owned());
        Ok::<_, ()>(())
    }).await.unwrap();
    let replay = || dial_trace::connect(true, &sess, async {
        route.replay();
        Ok(())
    });
    replay().await.unwrap();
    let future = replay();
    (measurement.start)();
    future.await.unwrap();
    (measurement.finish)("pooled chain replay with capacity", 0, Some(0));
    assert_eq!(sess.proxy_chain.snapshot(), ["entry", "group"]);

    let sess = Session::default();
    let sniffer = Sniffer::new(SnifferConfig { enable: true, ..Default::default() });
    let sniff_session = Session { destination: "192.0.2.1:443".parse().unwrap(), ..Default::default() };
    let (stream, _) = tokio::io::duplex(64);
    measurement.measure("TCP sniff", || sniffer.sniff_stream(&sniff_session, stream.into()), 0);
    // Warm the failure-cache entry before counting an empty prefetch.
    let (stream, _) = tokio::io::duplex(64);
    sniffer.sniff_stream(&sniff_session, stream.into()).await;
    let (stream, _) = tokio::io::duplex(64);
    let future = sniffer.sniff_stream(&sniff_session, stream.into());
    let bytes = size_of_val(&future);
    (measurement.start)();
    let (domain, stream, _) = future.await;
    (measurement.finish)("empty TCP sniff execution", bytes, Some(1));
    assert!(domain.is_none());
    assert!(matches!(stream, AnyStream::Duplex(_)));
    let resolver: ThreadSafeDNSResolver = Arc::new(SystemResolver::new(false).unwrap());
    let direct = Arc::new(direct::Handler::new("direct"));
    let protocol = OutboundNode::protocol(direct.clone());
    let socks = socks::outbound::Handler::new(socks::outbound::HandlerOptions {
        name: "socks".to_owned(), server: "127.0.0.1".to_owned(), port: 9,
        ..Default::default()
    }, None);
    let group = OutboundNode::group(Arc::new(selector::Handler::new(
        selector::HandlerOptions { name: "group".to_owned(), ..Default::default() },
        Vec::new(), None,
    ).await));
    let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let dialer = DialerProxyConnector::new("direct".to_owned(), &registry);
    let excluded = HashSet::new();
    for (name, bytes) in OutboundNode::executor_layout(
        group.as_group().unwrap(), &sess, resolver.clone(),
    ) {
        (measurement.start)();
        (measurement.finish)(name, bytes, Some(0));
    }

    let manager = ProxyManager::new(resolver.clone(), None);
    let slow = OutboundNode::protocol(Arc::new(direct::Handler::new("slow")));
    let fast = OutboundNode::protocol(Arc::new(direct::Handler::new("fast")));
    let probe_url = "http://probe.example.test/";
    manager.register_probe_url(probe_url);
    let smart_session = Session {
        destination: SocksAddr::Domain("site.example.test".into(), 443),
        ..Default::default()
    };
    let provider = Arc::new(PlainProvider::new(
        "smart-probes".into(), vec![slow.clone(), fast.clone()],
        HealthCheck::new(vec![], probe_url.into(), 0, true, manager.clone()),
    ).unwrap());
    let state = provider.state();
    let merged = Providers::new(vec![state.clone().into(), state.clone().into()]);
    let initial = merged.get_proxies(false);
    (measurement.start)();
    let cached = merged.get_proxies(false);
    (measurement.finish)("merged provider cache hit", size_of_val(&cached), Some(0));
    assert!(Arc::ptr_eq(&initial, &cached));

    let smart = smart::Handler::measurement_fixture(manager.health(), vec![state.into()]);
    for (node, delay) in [(&slow, 100), (&fast, 10)] {
        let delay = Duration::from_millis(delay);
        manager.report_probe_delay(node, probe_url, delay).await;
        smart.record_result(&smart_session, node.stats_key(), delay, true);
    }
    assert!(smart.select(&smart_session, &excluded).unwrap().unwrap().ptr_eq(&fast));
    (measurement.start)();
    let health = manager.health().health_metrics_for(&fast, Some(probe_url));
    (measurement.finish)("borrowed probe health lookup", size_of_val(&health), Some(0));
    assert_eq!(health, (true, Some(Duration::from_millis(10)), Some((0.0, 10.0))));

    (measurement.start)();
    let result = smart.select(&smart_session, &excluded);
    let allocations = (measurement.finish)(
        "Smart concrete selection execution", size_of_val(&result), None,
    );
    assert!(result.unwrap().unwrap().ptr_eq(&fast));

    let smart_group = OutboundNode::group(Arc::new(smart));
    let smart_group = smart_group.as_group().unwrap();
    (measurement.start)();
    let result = smart_group.select(&smart_session, &excluded);
    (measurement.finish)(
        "Smart enum selection execution", size_of_val(&result), Some(allocations),
    );
    assert!(result.unwrap().unwrap().ptr_eq(&fast));

    #[cfg(feature = "shadowsocks")]
    {
        use crate::proxy::transport::{Shadowtls, Transport, TransportLayer};
        let shadow = Shadowtls::new("example.test".to_owned(), "test-only".to_owned(), false);
        let (stream, _) = tokio::io::duplex(64);
        measurement.measure("ShadowTLS concrete", || shadow.proxy_stream(stream.into()), 0);
        let layer = TransportLayer::ShadowTls(shadow);
        let (stream, _) = tokio::io::duplex(64);
        measurement.measure("transport enum", || layer.wrap(stream.into()), 0);
    }

    let (lhs, _) = tokio::io::duplex(64);
    let (rhs, _) = tokio::io::duplex(64);
    let tracker = TrafficTracker::new(
        Arc::new(TrackerInfo::new(sess.clone(), None)), StatisticsManager::new(),
    );
    measurement.measure("TCP bidirectional copy", || copy_bidirectional(
        lhs.into(), rhs.into(), 1024, tracker,
    ), 0);

    let (mut lhs, _) = tokio::io::duplex(64);
    let (mut rhs, _) = tokio::io::duplex(64);
    let tracker = TrafficTracker::new(
        Arc::new(TrackerInfo::new(sess.clone(), None)), StatisticsManager::new(),
    );
    measurement.measure("TCP buffered copy", || copy_buf_bidirectional(
        &mut lhs, &mut rhs, 1024, tracker,
    ), 0);

    measurement.measure("direct", || direct.connect_stream(&sess, resolver.clone()), 0);
    measurement.measure("socks", || socks.connect_stream(&sess, resolver.clone()), 0);
    let concrete = protocol.as_protocol().unwrap();
    measurement.measure("boxed protocol TCP handle", || concrete.connect_stream(&sess, resolver.clone()), 1);
    measurement.measure("boxed protocol UDP handle", || concrete.connect_datagram(&sess, resolver.clone()), 1);
    measurement.measure_boxed("Direct TCP heap state", || concrete.connect_stream(&sess, resolver.clone()));
    measurement.measure_boxed("Direct UDP heap state", || concrete.connect_datagram(&sess, resolver.clone()));
    let socks_protocol = OutboundNode::protocol(Arc::new(socks::outbound::Handler::new(
        socks::outbound::HandlerOptions { name: "boxed-socks".to_owned(), server: "127.0.0.1".to_owned(), port: 9, ..Default::default() }, None,
    )));
    let concrete = socks_protocol.as_protocol().unwrap();
    measurement.measure_boxed("SOCKS5 TCP heap state", || concrete.connect_stream(&sess, resolver.clone()));
    measurement.measure_boxed("SOCKS5 UDP heap state", || concrete.connect_datagram(&sess, resolver.clone()));
    measurement.measure("protocol enum", || protocol.connect_stream(&sess, resolver.clone()), 0);
    measurement.measure("protocol UDP enum", || protocol.connect_datagram(&sess, resolver.clone()), 0);
    measurement.measure("group enum", || group.connect_stream(&sess, resolver.clone()), 0);
    measurement.measure("dialer recursion boundary", || dialer.connect_stream(
        resolver.clone(), "127.0.0.1", 9, false, None,
        #[cfg(target_os = "linux")] None,
    ), 1);

    // Poll warmed, local policies and a deterministic protocol failure. Compare
    // group execution against the same protocol to isolate dispatch allocations.
    let rejected = OutboundNode::protocol(Arc::new(reject::Handler::new("REJECT")));
    let hc = HealthCheck::new(vec![], "invalid-url".to_owned(), 0, true, ProxyManager::new(resolver.clone(), None));
    let provider = Arc::new(PlainProvider::new("fixed".to_owned(), vec![rejected.clone()], hc).unwrap());
    let state = provider.state();
    let selected = OutboundNode::group(Arc::new(selector::Handler::new(
        selector::HandlerOptions { name: "fixed-selector".to_owned(), ..Default::default() },
        vec![state.clone().into()], None,
    ).await));
    let balanced = loadbalance::Handler::new(
        loadbalance::HandlerOptions { name: "fixed-rr".to_owned(), strategy: LoadBalanceStrategy::RoundRobin, ..Default::default() },
        vec![state.into()], ProxyHealth::new(),
    );
    // ArcSwap initializes its thread-local read slots on the first load.
    // Warm the actual selection path before counting steady-state execution.
    assert!(selected.as_group().unwrap().select(&sess, &excluded).unwrap().is_some());
    assert!(balanced.select(&sess, &excluded).unwrap().is_some());
    let baseline = rejected.connect_stream(&sess, resolver.clone());
    let bytes = size_of_val(&baseline);
    (measurement.start)();
    let result = baseline.await;
    let allocations = (measurement.finish)("protocol execution", bytes, None);
    assert!(result.is_err());
    // Exclude the already measured boxed boundary. A single IP hop shares
    // the caller's chain and needs no heap storage beyond leaf execution.
    registry.store(Arc::new(HashMap::from([("direct".to_owned(), rejected.clone())])));
    let hop = dialer.connect_stream(resolver.clone(), "2001:db8::1", 443, false, None,
        #[cfg(target_os = "linux")] None,
    );
    let hop = dial_trace::connect(true, &sess, hop);
    (measurement.start)();
    let result = hop.await;
    (measurement.finish)("single IP dialer hop execution", 0, Some(allocations));
    assert!(result.is_err());

    let future = selected.connect_stream(&sess, resolver.clone());
    let bytes = size_of_val(&future);
    (measurement.start)();
    let result = future.await;
    (measurement.finish)("single-group execution", bytes, Some(allocations));
    assert!(result.is_err());
    (measurement.start)();
    let result = balanced.select(&sess, &excluded);
    (measurement.finish)("round robin execution", size_of_val(&result), Some(0));
    assert!(result.unwrap().unwrap().ptr_eq(&rejected));

    let manager = StatisticsManager::new();
    let (replies, _reply_rx) = replies::channel(1);
    let (closed_flows, _closed_rx) = mpsc::unbounded_channel();
    let pool = UdpAssociationPool::new(AssociationConfig {
            #[cfg(feature = "tun")] direct: None,
        replies: replies.into(), closed_flows, manager, timeout: Duration::from_secs(60),
        allow_quic: Arc::new(AtomicBool::new(true)),
        capacity: Arc::new(Semaphore::new(1)),
    });
    let context = UdpConnectContext { pool: &pool, rule: None };
    let prepared = protocol.prepare_datagram(&sess).unwrap();
    measurement.measure(
        "pooled UDP enum",
        || prepared.connect_datagram_using(resolver.clone(), &context),
        0,
    );
    let prepared = selected.prepare_datagram(&sess).unwrap();
    let future = prepared.connect_datagram_using(resolver, &context);
    let bytes = size_of_val(&future);
    (measurement.start)();
    let result = future.await;
    (measurement.finish)("prepared UDP reject", bytes, Some(0));
    assert!(matches!(result, Ok(None)));

}

// Type-only measurements: no dispatcher or DNS query is constructed or polled.
pub fn dispatch_future_sizes() -> [(&'static str, usize); 3] {
    use crate::app::{
        dispatcher::Dispatcher,
        dns::{
            query::QueryContext,
            upstream_pool::{UpstreamEntry, UpstreamPool},
        },
    };
    fn dispatch_size<A, B, F: Future>(_: impl FnOnce(&'static Dispatcher, A, B) -> F) -> usize {
        size_of::<F>()
    }
    fn query_size<F: Future>(_: impl FnOnce(&'static UpstreamPool, &'static UpstreamEntry,
        &'static QueryContext, Option<&'static str>) -> F,
    ) -> usize { size_of::<F>() }
    [
        ("TCP dispatch_stream", dispatch_size(Dispatcher::dispatch_stream)),
        ("UDP dispatch_datagram", dispatch_size(Dispatcher::dispatch_datagram)),
        ("DNS query_entry", query_size(UpstreamPool::query_entry)),
    ]
}
