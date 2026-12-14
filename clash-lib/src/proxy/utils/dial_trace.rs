//! A physical dial records its own hops. Only successful logical streams
//! inherit those hops, including when the carrier came from a pool.
#[cfg(test)]
use crate::proxy::RouteChange;
use super::{ProviderRegistry, ProviderSnapshot};
use arc_swap::ArcSwap;
use crate::{
    proxy::{OutboundNode, WeakOutboundNode, group::{ProxyGroup, WeakProxyGroup}},
    session::{ProxyChain, Session},
};
use futures::future::BoxFuture;
use std::{cell::RefCell, future::Future, io, sync::{Arc, Weak}};
use tokio::sync::watch;

tokio::task_local! {
    static CHAIN: ProxyChain;
    static CHANGES: RefCell<Vec<Dependency>>;
}

#[derive(Clone, Debug)]
enum Dependency {
    Selected(WeakProxyGroup, WeakOutboundNode),
    Members(watch::Receiver<()>),
    Provider(Weak<ArcSwap<ProviderSnapshot>>, Weak<ProviderSnapshot>),
}

pub(super) fn watch_provider(local: &ProviderRegistry, snapshot: &Arc<ProviderSnapshot>) {
    let _ = CHANGES.try_with(|changes| {
        changes.borrow_mut().push(Dependency::Provider(
            Arc::downgrade(local), Arc::downgrade(snapshot),
        ));
    });
}

pub(crate) fn watch_group(group: &ProxyGroup, selected: &OutboundNode) {
    let _ = CHANGES.try_with(|changes| {
        if group.stable_selection() {
            changes.borrow_mut().push(Dependency::Selected(
                group.downgrade(), selected.downgrade(),
            ));
        }
    });
}

// Dynamic policies have no stable winner. Subscribe before choosing a member.
pub(crate) fn watch_members(group: &ProxyGroup) {
    let _ = CHANGES.try_with(|changes| {
        if group.stable_selection() { return; }
        let mut sources = Vec::new();
        group.provider_route_changes(&mut sources);
        changes.borrow_mut().extend(sources.iter().map(|s| Dependency::Members(s.subscribe())));
    });
}

#[cfg(test)]
pub(crate) fn watch_change(source: &RouteChange) {
    CHANGES.with(|changes| {
        changes.borrow_mut().push(Dependency::Members(source.subscribe()));
    });
}

pub(crate) fn chain() -> ProxyChain {
    CHAIN.try_with(Clone::clone).unwrap_or_default()
}

pub(crate) fn connect<'a, T: 'a>(
    chained: bool, sess: &'a Session,
    future: impl Future<Output = io::Result<T>> + Send + 'a,
) -> BoxFuture<'a, io::Result<T>> {
    if !chained { return Box::pin(future); }
    Box::pin(async move {
        // Session clones share the logical flow's chain. A new outer dial
        // replaces the previous attempt, nested hops append to the same path.
        let start = if CHAIN.try_with(|_| ()).is_ok() {
            sess.proxy_chain.len()
        } else {
            sess.proxy_chain.truncate(0);
            0
        };
        let result = CHAIN.scope(sess.proxy_chain.clone(), future).await;
        if result.is_err() {
            sess.proxy_chain.truncate(start);
        }
        result
    })
}

#[derive(Default, Debug)]
pub(crate) struct PooledRoute {
    names: Vec<Arc<str>>,
    changes: Vec<Dependency>,
}

impl PooledRoute {
    pub(crate) async fn dial<T, E>(
        future: impl Future<Output = Result<T, E>>,
    ) -> Result<(T, Self), E> {
        Self::record(CHAIN.try_with(|_| ()).is_ok(), future).await
    }

    pub(crate) async fn record<T, E>(
        enabled: bool, future: impl Future<Output = Result<T, E>>,
    ) -> Result<(T, Self), E> {
        if !enabled {
            return future.await.map(|value| (value, Self::default()));
        }
        let chain = ProxyChain::new();
        let scoped = CHANGES.scope(RefCell::default(), CHAIN.scope(chain.clone(), future));
        tokio::pin!(scoped);
        let value = scoped.as_mut().await?;
        let changes = scoped.take_value().unwrap().into_inner();
        Ok((value, Self { names: chain.into_names(), changes }))
    }

    pub(crate) fn current(&self) -> bool {
        self.changes.iter().all(|dep| match dep {
            Dependency::Selected(group, selected) => group.upgrade()
                .and_then(|g| g.peek_stable_selected())
                .is_some_and(|node| selected.identity() == node.identity()),
            Dependency::Members(rx) => matches!(rx.has_changed(), Ok(false)),
            // An in-flight reader may still hold the previous snapshot.
            Dependency::Provider(local, snapshot) => local.upgrade().is_some_and(|registry| {
                Arc::as_ptr(&registry.load()) == snapshot.as_ptr()
            }),
        })
    }

    pub(crate) fn replay(&self) {
        if !self.names.is_empty() {
            let _ = CHAIN.try_with(|chain| chain.extend(&self.names));
        }
        if !self.changes.is_empty() {
            let _ = CHANGES.try_with(|deps| deps.borrow_mut().extend_from_slice(&self.changes));
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn dialer_tracks_selection_instead_of_each_probe() {
    use crate::{
        app::remote_content_manager::ProxyManager,
        proxy::{
            fallback, mocks::MockDummyProxyProvider, urltest,
            utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        },
    };
    use std::time::Duration;

    let node = |name: &str| OutboundNode::protocol(Arc::new(NoopOutboundHandler {
        name: name.into(),
    }));
    let nodes = Arc::new(vec![node("a"), node("b")]);
    let mut provider = MockDummyProxyProvider::new();
    let members = nodes.clone();
    provider.expect_proxies().returning(move || members.clone());
    let provider = Arc::new(provider);
    let pm = ProxyManager::new(Arc::new(NoopResolver), None);
    pm.report_delay(&nodes[0], true, Duration::from_millis(50)).await;
    pm.report_delay(&nodes[1], true, Duration::from_millis(100)).await;
    let fastest = ProxyGroup::UrlTest(Arc::new(urltest::Handler::new(
        Default::default(), 20, vec![provider.clone()], pm.clone(),
    )));
    let fallback = ProxyGroup::Fallback(Arc::new(fallback::Handler::new(
        Default::default(), vec![provider], pm.clone(),
    )));
    let (_, route) = PooledRoute::record(true, async {
        for group in [&fastest, &fallback] {
            let selected = group.select_cached().unwrap();
            assert!(selected.ptr_eq(&nodes[0]));
            watch_group(group, &selected);
        }
        Ok::<_, io::Error>(())
    }).await.unwrap();
    assert_eq!(route.changes.len(), 2);
    pm.report_delay(&nodes[1], false, Duration::ZERO).await;
    assert!(route.current());
    pm.report_delay(&nodes[1], true, Duration::from_millis(40)).await;
    assert!(route.current());
    pm.report_delay(&nodes[1], true, Duration::from_millis(10)).await;
    assert!(!route.current());
    pm.report_delay(&nodes[0], false, Duration::ZERO).await;
    assert!(fallback.select_cached().unwrap().ptr_eq(&nodes[1]));
}
