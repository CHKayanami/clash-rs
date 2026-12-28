use super::*;
use super::super::expansion::COOLDOWN;
use futures::poll;
use std::{future::pending, sync::atomic::AtomicUsize};
use tokio::{io::duplex, task::yield_now, time::advance};

async fn warm_pool(
    limit: usize,
) -> (Arc<XudpPool>, Vec<XudpChildDatagram>, DuplexStream) {
    let pool = XudpPool::new(4, limit);
    let target = SocksAddr::any_ipv4();
    let (client, peer) = duplex(4096);
    let client = Mutex::new(Some(client));
    let mut held = Vec::new();
    for _ in 0..SCALE_OUT_THRESHOLD {
        held.push(pool.open_stream(&target, || {
            let client = client.lock().take().unwrap();
            async move { Ok(AnyStream::new(client)) }
        }).await.unwrap());
    }
    (pool, held, peer)
}

#[tokio::test(start_paused = true)]
async fn slow_expansion_returns_warm_child_then_publishes_in_background() {
    let (pool, held, _peer) = warm_pool(256).await;
    let target = SocksAddr::any_ipv4();
    let start = Instant::now();
    let release = Arc::new(Notify::new());
    let (client, _new_peer) = duplex(4096);
    let client = Mutex::new(Some(client));
    let child = timeout(Duration::from_millis(20), pool.open_stream(&target, || {
        let release = release.clone();
        let client = client.lock().take().unwrap();
        async move {
            release.notified().await;
            Ok(AnyStream::new(client))
        }
    })).await.unwrap().unwrap();
    assert!(start.elapsed().is_zero());
    assert!(Arc::ptr_eq(&child.carrier, &held[0].carrier));
    let next = pool.open_stream(&target, || async { panic!("duplicate dial") })
        .await.unwrap();
    assert!(Arc::ptr_eq(&next.carrier, &child.carrier));
    assert_eq!(pool.inner.dials.in_flight(), 1);
    release.notify_one();
    timeout(Duration::from_secs(1), async {
        while pool.inner.dials.in_flight() > 0 { yield_now().await; }
    }).await.unwrap();
    let after = pool.open_stream(&target, || async { panic!("must reuse") })
        .await.unwrap();
    assert!(!Arc::ptr_eq(&after.carrier, &child.carrier));
    assert_eq!(after.carrier.active_streams(), 1);
}

#[tokio::test(start_paused = true)]
async fn failed_expansion_cools_down_and_success_resets() {
    let (pool, mut held, _peer) = warm_pool(256).await;
    let target = SocksAddr::any_ipv4();
    let attempts = AtomicUsize::new(0);
    let fail = || {
        attempts.fetch_add(1, Ordering::SeqCst);
        async { Err(io::ErrorKind::ConnectionRefused.into()) }
    };
    for _ in 0..32 {
        held.push(pool.open_stream(&target, fail).await.unwrap());
    }
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert!(pool.inner.expansion.cooling_down());

    for expected in [2, 3] {
        advance(COOLDOWN - Duration::from_millis(1)).await;
        held.push(pool.open_stream(&target, fail).await.unwrap());
        assert_eq!(attempts.load(Ordering::SeqCst), expected - 1);

        advance(Duration::from_millis(1)).await;
        held.push(pool.open_stream(&target, fail).await.unwrap());
        assert_eq!(attempts.load(Ordering::SeqCst), expected);
        assert!(pool.inner.expansion.cooling_down());
    }

    advance(COOLDOWN).await;
    let (client, _second_peer) = duplex(4096);
    let client = Mutex::new(Some(client));
    let child = pool.open_stream(&target, || {
        let client = client.lock().take().unwrap();
        async move { Ok(AnyStream::new(client)) }
    }).await.unwrap();
    assert!(!Arc::ptr_eq(&child.carrier, &held[0].carrier));
    assert!(!pool.inner.expansion.cooling_down());
}

#[tokio::test(start_paused = true)]
async fn mandatory_dial_bypasses_cooldown() {
    let (pool, _held, _peer) = warm_pool(65).await;
    let target = SocksAddr::any_ipv4();
    let last = pool.open_stream(&target, || async {
        Err(io::ErrorKind::ConnectionRefused.into())
    }).await.unwrap();
    assert!(pool.inner.expansion.cooling_down());
    let (client, _second_peer) = duplex(4096);
    let client = Mutex::new(Some(client));
    let next = pool.open_stream(&target, || {
        let client = client.lock().take().unwrap();
        async move { Ok(AnyStream::new(client)) }
    }).await.unwrap();
    assert!(!Arc::ptr_eq(&last.carrier, &next.carrier));
    assert!(!pool.inner.expansion.cooling_down());
}

#[tokio::test(start_paused = true)]
async fn dropping_pool_cancels_pending_expansion() {
    let (pool, _held, _peer) = warm_pool(256).await;
    let target = SocksAddr::any_ipv4();
    let (tx, rx) = oneshot::channel::<()>();
    let tx = Mutex::new(Some(tx));
    let _child = pool.open_stream(&target, || {
        let tx = tx.lock().take().unwrap();
        async move {
            let _tx = tx;
            pending().await
        }
    }).await.unwrap();
    let dials = pool.inner.dials.clone();
    assert_eq!(dials.in_flight(), 1);
    drop(pool);
    assert!(timeout(Duration::from_millis(50), rx).await.unwrap().is_err());
    assert_eq!(dials.in_flight(), 0);
}

#[tokio::test(start_paused = true)]
async fn set_keep_idle_false_cancels_pending_expansion_and_reselect_resumes() {
    let (pool, _held, _peer) = warm_pool(256).await;
    let target = SocksAddr::any_ipv4();
    let (tx, rx) = oneshot::channel::<()>();
    let tx = Mutex::new(Some(tx));
    let _child = pool.open_stream(&target, || {
        let tx = tx.lock().take().unwrap();
        async move {
            let _tx = tx;
            pending().await
        }
    }).await.unwrap();
    assert_eq!(pool.inner.dials.in_flight(), 1);

    pool.set_keep_idle(false);
    assert!(timeout(Duration::from_millis(50), rx).await.unwrap().is_err());
    assert_eq!(pool.inner.dials.in_flight(), 0);

    // Re-selecting the node must allow future background expansions to run.
    pool.set_keep_idle(true);
    let release = Arc::new(Notify::new());
    let (client, _second_peer) = duplex(4096);
    let client = Mutex::new(Some(client));
    let _child2 = pool.open_stream(&target, || {
        let release = release.clone();
        let client = client.lock().take().unwrap();
        async move {
            release.notified().await;
            Ok(AnyStream::new(client))
        }
    }).await.unwrap();
    assert_eq!(pool.inner.dials.in_flight(), 1);
    release.notify_one();
    timeout(Duration::from_secs(1), async {
        while pool.inner.dials.in_flight() > 0 { yield_now().await; }
    }).await.unwrap();
    assert_eq!(pool.carrier_count_for_test(), 2);
}

#[tokio::test(start_paused = true)]
async fn background_timeout_releases_permit_and_starts_cooldown() {
    let (pool, _held, _peer) = warm_pool(256).await;
    let target = SocksAddr::any_ipv4();
    let _child = pool.open_stream(&target, pending).await.unwrap();
    assert_eq!(pool.inner.dials.in_flight(), 1);
    yield_now().await;
    advance(Duration::from_secs(30)).await;
    yield_now().await;
    assert_eq!(pool.inner.dials.in_flight(), 0);
    assert!(pool.inner.expansion.cooling_down());
}

#[tokio::test(start_paused = true)]
async fn stale_expansion_is_not_published_after_route_switch() {
    use crate::proxy::{RouteChange, utils::dial_trace::watch_change};

    let (pool, _held, _peer) = warm_pool(256).await;
    let target = SocksAddr::any_ipv4();
    let change = Arc::new(RouteChange::default());
    let release = Arc::new(Notify::new());
    let (client, _second_peer) = duplex(4096);
    let client = Mutex::new(Some(client));
    let open = pool.open_stream(&target, || {
        let change = change.clone();
        let release = release.clone();
        let client = client.lock().take().unwrap();
        async move {
            watch_change(&change);
            release.notified().await;
            Ok(AnyStream::new(client))
        }
    });
    let (_child, _) = PooledRoute::record(true, open).await.unwrap();
    assert_eq!(pool.inner.dials.in_flight(), 1);
    change.notify();
    release.notify_one();
    yield_now().await;
    assert_eq!(pool.inner.dials.in_flight(), 0);
    assert_eq!(pool.carrier_count_for_test(), 1);
}

#[tokio::test(start_paused = true)]
async fn cold_dual_dial_partial_failure_reuses_warm_carrier_and_cools_down() {
    let pool = XudpPool::new(4, 256);
    let target = SocksAddr::any_ipv4();
    let first = Arc::new(Notify::new());
    let second = Arc::new(Notify::new());
    let attempts = AtomicUsize::new(0);
    let servers = Mutex::new(Vec::new());
    let dial = || {
        let idx = attempts.fetch_add(1, Ordering::SeqCst);
        let first = first.clone();
        let second = second.clone();
        let client = if idx == 0 {
            let (client, server) = duplex(4096);
            servers.lock().push(server);
            Some(client)
        } else {
            None
        };
        async move {
            if idx == 0 {
                first.notified().await;
                Ok(AnyStream::new(client.unwrap()))
            } else {
                second.notified().await;
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            }
        }
    };

    let mut requests = Vec::new();
    for _ in 0..65 {
        let mut req = Box::pin(pool.open_stream(&target, dial));
        assert!(poll!(&mut req).is_pending());
        requests.push(req);
    }
    assert_eq!(pool.inner.dials.in_flight(), 2);

    first.notify_one();
    let mut children = Vec::new();
    for req in &mut requests[..64] {
        children.push(req.await.unwrap());
    }
    second.notify_one();
    let reused = (&mut requests[64]).await.unwrap();
    assert!(Arc::ptr_eq(&reused.carrier, &children[0].carrier));
    assert!(pool.inner.expansion.cooling_down());
    assert_eq!(pool.inner.dials.in_flight(), 0);
}

#[tokio::test(start_paused = true)]
async fn failed_background_dial_sets_cooldown_before_waking_waiter() {
    use std::task::{Wake, Waker};

    struct ObserveCooldown(Arc<XudpPool>, AtomicBool);
    impl Wake for ObserveCooldown {
        fn wake(self: Arc<Self>) {
            self.1.store(self.0.inner.expansion.cooling_down(), Ordering::SeqCst);
        }
    }

    let (pool, mut held, _peer) = warm_pool(65).await;
    let target = SocksAddr::any_ipv4();
    let fail_gate = Arc::new(Notify::new());
    held.push(pool.open_stream(&target, || {
        let fail_gate = fail_gate.clone();
        async move {
            fail_gate.notified().await;
            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
        }
    }).await.unwrap());
    assert_eq!(held[0].carrier.active_streams(), 65);

    // Observe the cooldown synchronously when permit release wakes the queue.
    let observer = Arc::new(ObserveCooldown(pool.clone(), AtomicBool::new(false)));
    let waker = Waker::from(observer.clone());
    let (client, _second_peer) = duplex(4096);
    let client = Mutex::new(Some(client));
    let mut waiter = Box::pin(pool.open_stream(&target, || {
        let client = client.lock().take().unwrap();
        async move { Ok(AnyStream::new(client)) }
    }));
    assert!(waiter.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
    assert_eq!(pool.inner.dials.waiters(), 1);

    fail_gate.notify_one();
    yield_now().await;
    assert!(observer.1.load(Ordering::SeqCst));

    assert!(pool.inner.expansion.cooling_down());
    assert_eq!(pool.inner.dials.in_flight(), 0);

    let Poll::Ready(result) = poll!(&mut waiter) else {
        panic!("mandatory dial waited for the expansion cooldown");
    };
    let child = result.unwrap();
    assert!(!Arc::ptr_eq(&child.carrier, &held[0].carrier));
    assert!(!pool.inner.expansion.cooling_down());
    assert_eq!(pool.inner.dials.waiters(), 0);
}

#[tokio::test(start_paused = true)]
async fn failed_dial_preserves_original_error_when_warm_carrier_fills() {
    let (pool, held, _peer) = warm_pool(65).await;
    let target = SocksAddr::any_ipv4();
    let carrier = held[0].carrier.clone();
    let last = Mutex::new(None);
    let fail = Arc::new(Notify::new());
    let mut open = Box::pin(pool.open_stream(&target, || {
        // Take the last slot between admission and the warm fallback.
        *last.lock() = Some(carrier.open_child(target.clone()).unwrap());
        let fail = fail.clone();
        async move {
            fail.notified().await;
            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
        }
    }));
    assert!(poll!(&mut open).is_pending());
    assert_eq!(carrier.active_streams(), 65);
    fail.notify_one();
    assert_eq!(open.await.err().unwrap().kind(), io::ErrorKind::ConnectionRefused);
    assert!(pool.inner.expansion.cooling_down());
    assert_eq!(pool.inner.dials.in_flight(), 0);
}

#[tokio::test]
async fn disabled_keep_idle_skips_soft_expansion_but_allows_mandatory_dial() {
    let (pool, _held, _peer) = warm_pool(65).await;
    pool.set_keep_idle(false);
    assert!(!pool.scan_carriers().prefer_dial);
    let target = SocksAddr::any_ipv4();
    let _last = pool.open_stream(&target, || async { panic!("soft dial") })
        .await.unwrap();
    assert!(pool.scan_carriers().prefer_dial);
    let (client, _second_peer) = duplex(4096);
    let client = Mutex::new(Some(client));
    let _next = pool.open_stream(&target, || {
        let client = client.lock().take().unwrap();
        async move { Ok(AnyStream::new(client)) }
    }).await.unwrap();
    assert_eq!(pool.carrier_count_for_test(), 2);
}
