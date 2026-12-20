use super::*;
use super::super::super::frame::{SessionStatus, decode_xudp_frame_from_buf};
use bytes::{Bytes, BytesMut};
use futures::SinkExt;
use std::sync::atomic::AtomicUsize;
use tokio::{
    io::{AsyncReadExt, duplex},
    sync::{Notify, oneshot},
    task::yield_now,
    time::{Duration, timeout},
};

#[tokio::test]
async fn test_xudp_pool_carrier_limit_enforced() {
    let (client_stream, _server_stream) = duplex(64 * 1024);
    // max 1 carrier, 1 stream per carrier
    let pool = XudpPool::new(1, 1);

    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let client_holder =
        Arc::new(tokio::sync::Mutex::new(Some(AnyStream::new(client_stream))));

    // 1. Open child 1 (takes the only slot on the only carrier)
    let _dgram1 = pool
        .open_stream(&target, {
            let holder = client_holder.clone();
            move || {
                let holder = holder.clone();
                async move {
                    let mut guard = holder.lock().await;
                    guard
                        .take()
                        .ok_or_else(|| io::Error::other("already dialed"))
                }
            }
        })
        .await
        .expect("open child 1");

    // 2. Open child 2: carrier is full and max_carriers is reached.
    // It must fail without dialing a new carrier.
    let result = pool
        .open_stream(&target, || async {
            panic!("should not attempt to dial new carrier when limit reached");
        })
        .await;

    assert!(
        result.is_err(),
        "should return error when carrier limit reached and carriers are full"
    );
}

#[tokio::test]
async fn test_xudp_concurrent_dial_limit() {
    // max 1 carrier, 4 streams per carrier
    let pool = XudpPool::new(1, 4);
    let dial_count = Arc::new(AtomicUsize::new(0));
    let servers_holder = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();

    let mut handles = Vec::new();
    for _ in 0..10 {
        let pool = pool.clone();
        let dial_count = dial_count.clone();
        let servers = servers_holder.clone();
        let target = target.clone();
        handles.push(tokio::spawn(async move {
            pool.open_stream(&target, move || {
                let dial_count = dial_count.clone();
                let servers = servers.clone();
                async move {
                    dial_count.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let (client, server) = duplex(64 * 1024);
                    servers.lock().await.push(server);
                    Ok(AnyStream::new(client))
                }
            })
            .await
        }));
    }

    let mut successes = 0;
    let mut dgrams = Vec::new();
    for h in handles {
        if let Ok(Ok(dgram)) = h.await {
            successes += 1;
            dgrams.push(dgram);
        }
    }

    // Must NEVER dial more than max_carriers (1)
    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        1,
        "must not dial more than max_carriers times concurrently"
    );
    // Successes should be at most 4 (max_streams_per_carrier)
    assert!(successes <= 4, "successes must not exceed max streams");
    assert!(successes >= 1, "at least one stream must succeed");
}

#[tokio::test]
async fn test_xudp_carrier_stream_limit_race() {
    let (client, _server) = duplex(64 * 1024);
    // max 2 streams
    let carrier = XudpCarrier::new(AnyStream::new(client), 1, 2);
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();

    let mut handles = Vec::new();
    for _ in 0..10 {
        let carrier = carrier.clone();
        let target = target.clone();
        handles.push(tokio::spawn(async move { carrier.open_child(target) }));
    }

    let mut success_count = 0;
    let mut err_count = 0;
    let mut dgrams = Vec::new();
    for h in handles {
        match h.await.unwrap() {
            Ok(dgram) => {
                success_count += 1;
                dgrams.push(dgram);
            }
            Err(_) => err_count += 1,
        }
    }

    assert_eq!(success_count, 2, "exactly max_streams children must succeed");
    assert_eq!(err_count, 8, "remaining children must fail due to limit");
    assert_eq!(
        carrier.active_streams(),
        2,
        "active streams must not exceed max_streams"
    );
}

#[tokio::test(start_paused = true)]
async fn test_xudp_wait_carrier_dial_does_not_timeout_prematurely() {
    let pool = Arc::new(XudpPool::new(1, 4));
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();

    let servers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let servers_clone = servers.clone();

    // Task 1 dials slowly (takes 2 seconds)
    let pool_1 = pool.clone();
    let target_1 = target.clone();
    let h1 = tokio::spawn(async move {
        pool_1
            .open_stream(&target_1, || {
                let servers_clone = servers_clone.clone();
                async move {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let (client, server) = duplex(64 * 1024);
                    servers_clone.lock().unwrap().push(server);
                    Ok(AnyStream::new(client))
                }
            })
            .await
    });

    // Yield to allow Task 1 to start dialing and register in_flight
    yield_now().await;

    // Task 2 concurrently tries to open stream, must wait for Task 1's dial without failing prematurely
    let pool_2 = pool.clone();
    let target_2 = target.clone();
    let h2 = tokio::spawn(async move {
        pool_2
            .open_stream(&target_2, || async {
                panic!("task 2 should not dial since max_carriers is 1");
            })
            .await
    });

    let (res1, res2) = tokio::join!(h1, h2);
    assert!(res1.unwrap().is_ok());
    assert!(res2.unwrap().is_ok());
}

#[tokio::test]
async fn test_xudp_concurrent_dial_finish_after_scan_does_not_falsely_report_full() {
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let pool = XudpPool::new(1, 4);
    let dial_count = Arc::new(AtomicUsize::new(0));
    let dial_started = Arc::new(Notify::new());
    let dial_release = Arc::new(Notify::new());
    let servers = Arc::new(Mutex::new(Vec::new()));

    let pool1 = pool.clone();
    let target1 = target.clone();
    let dial_count1 = dial_count.clone();
    let dial_started1 = dial_started.clone();
    let dial_release1 = dial_release.clone();
    let servers1 = servers.clone();
    let task1 = tokio::spawn(async move {
        pool1
            .open_stream(&target1, || {
                let dial_count = dial_count1.clone();
                let dial_started = dial_started1.clone();
                let dial_release = dial_release1.clone();
                let servers = servers1.clone();
                async move {
                    dial_count.fetch_add(1, Ordering::SeqCst);
                    dial_started.notify_one();
                    dial_release.notified().await;
                    let (client, server) = duplex(64 * 1024);
                    servers.lock().push(server);
                    Ok(AnyStream::new(client))
                }
            })
            .await
    });

    dial_started.notified().await;

    // Pause task2 right after it releases the coordinator lock having observed
    // `in_flight == 1`, before it awaits notification.
    let (scan_done_tx, scan_done_rx) = oneshot::channel();
    let (resume_task2_tx, resume_task2_rx) = oneshot::channel();
    pool.set_after_scan_gate_for_test(scan_done_tx, resume_task2_rx);

    let pool2 = pool.clone();
    let target2 = target.clone();
    let task2 = tokio::spawn(async move {
        pool2
            .open_stream(&target2, || async {
                panic!("task2 must reuse the carrier published by task1");
            })
            .await
    });

    timeout(Duration::from_secs(2), scan_done_rx)
        .await
        .expect("task2 must complete lock scan")
        .unwrap();

    // Let task1 finish dialing, publish the carrier with spare stream capacity,
    // decrement `in_flight` to 0, and notify waiters.
    dial_release.notify_one();
    let c1 = timeout(Duration::from_secs(2), task1)
        .await
        .expect("task1 must finish dialing")
        .unwrap()
        .unwrap();

    // Now resume task2: it must neither falsely fail with pool-full nor miss
    // the wakeup, and must reuse the newly published carrier.
    let _ = resume_task2_tx.send(());
    let c2 = timeout(Duration::from_secs(2), task2)
        .await
        .expect("task2 must wake and reuse carrier instead of hanging")
        .unwrap()
        .expect("task2 must not falsely report pool full after dial finishes");

    assert_eq!(dial_count.load(Ordering::SeqCst), 1);
    assert_eq!(pool.carrier_count_for_test(), 1);
    drop((c1, c2));
}

#[tokio::test]
async fn test_xudp_cold_start_dials_on_demand_without_overdialing() {
    for (requests, expected_dials) in [
        (1, 1), (16, 1), (64, 1), (65, 2), (128, 2), (129, 3), (256, 4), (300, 4),
    ] {
        let pool = XudpPool::new(4, 256);
        let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
        let dial_count = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let servers = Arc::new(Mutex::new(Vec::new()));

        let mut tasks = Vec::with_capacity(requests);
        for _ in 0..requests {
            let pool = pool.clone();
            let target = target.clone();
            let dial_count = dial_count.clone();
            let release = release.clone();
            let servers = servers.clone();
            tasks.push(tokio::spawn(async move {
                pool.open_stream(&target, || {
                    let dial_count = dial_count.clone();
                    let release = release.clone();
                    let servers = servers.clone();
                    async move {
                        dial_count.fetch_add(1, Ordering::SeqCst);
                        release.notified().await;
                        let (client, server) = duplex(64 * 1024);
                        servers.lock().push(server);
                        Ok(AnyStream::new(client))
                    }
                })
                .await
            }));
        }

        timeout(Duration::from_secs(2), async {
            loop {
                let active = pool.inner.dials.in_flight();
                let waiting = pool.inner.dials.waiters();
                if active + waiting == requests {
                    break;
                }
                yield_now().await;
            }
        })
        .await
        .expect("all cold-start XUDP requests must enter dial or wait state");

        assert_eq!(
            dial_count.load(Ordering::SeqCst),
            expected_dials,
            "XUDP cold start over-dialed for {requests} concurrent requests"
        );
        assert_eq!(pool.inner.dials.in_flight(), expected_dials);
        assert_eq!(pool.inner.dials.waiters(), requests - expected_dials);

        release.notify_waiters();
        let mut children = Vec::with_capacity(requests);
        for task in tasks {
            children.push(task.await.unwrap().unwrap());
        }
        assert_eq!(pool.carrier_count_for_test(), expected_dials);
        assert_eq!(pool.inner.dials.in_flight(), 0);
        assert_eq!(pool.inner.dials.waiters(), 0);
        drop(children);
    }
}

#[tokio::test]
async fn test_xudp_publish_wakes_precisely_and_rejects_overflow_after_full() {
    let pool = XudpPool::new(2, 2); // total capacity = 4, extra = 1
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let dial_seq = Arc::new(AtomicUsize::new(0));
    let release_first = Arc::new(Notify::new());
    let release_second = Arc::new(Notify::new());
    let servers = Arc::new(Mutex::new(Vec::new()));

    let mut tasks = Vec::new();
    for _ in 0..5 {
        let pool = pool.clone();
        let target = target.clone();
        let dial_seq = dial_seq.clone();
        let r1 = release_first.clone();
        let r2 = release_second.clone();
        let servers = servers.clone();
        tasks.push(tokio::spawn(async move {
            pool.open_stream(&target, || {
                let n = dial_seq.fetch_add(1, Ordering::SeqCst);
                let r1 = r1.clone();
                let r2 = r2.clone();
                let servers = servers.clone();
                async move {
                    if n == 0 {
                        r1.notified().await;
                    } else {
                        r2.notified().await;
                    }
                    let (client, server) = duplex(16 * 1024);
                    servers.lock().push(server);
                    Ok(AnyStream::new(client))
                }
            })
            .await
        }));
    }

    timeout(Duration::from_secs(2), async {
        while pool.inner.dials.in_flight() != 2 || pool.inner.dials.waiters() != 3 {
            yield_now().await;
        }
    })
    .await
    .unwrap();

    // First carrier fills 2 streams (dialer + 1 precisely woken waiter);
    // the remaining 2 waiters stay parked for the second dial.
    release_first.notify_one();
    timeout(Duration::from_secs(2), async {
        while pool.inner.dials.in_flight() != 1 || pool.inner.dials.waiters() != 2 {
            yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(pool.carrier_count_for_test(), 1);
    assert_eq!(pool.carriers_for_test()[0].active_streams(), 2);

    release_second.notify_one();
    let mut ok_children = Vec::new();
    let mut err_count = 0;
    for task in tasks {
        match timeout(Duration::from_secs(2), task).await.unwrap().unwrap() {
            Ok(child) => ok_children.push(child),
            Err(_) => err_count += 1,
        }
    }
    assert_eq!(ok_children.len(), 4);
    assert_eq!(err_count, 1);
    assert_eq!(pool.inner.dials.in_flight(), 0);
    assert_eq!(pool.inner.dials.waiters(), 0);
    drop(ok_children);
}

#[tokio::test]
async fn test_xudp_dial_cancellation_and_failure_handoff() {
    let pool = XudpPool::new(1, 4);
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let started = Arc::new(Notify::new());
    let servers = Arc::new(Mutex::new(Vec::new()));

    let p1 = pool.clone();
    let t1 = target.clone();
    let s1 = started.clone();
    let stalled = tokio::spawn(async move {
        p1.open_stream(&t1, || {
            let s1 = s1.clone();
            async move {
                s1.notify_one();
                futures::future::pending::<io::Result<AnyStream>>().await
            }
        })
        .await
    });
    started.notified().await;

    let p2 = pool.clone();
    let t2 = target.clone();
    let fail_first = tokio::spawn(async move {
        p2.open_stream(&t2, || async {
            Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
        })
        .await
    });

    timeout(Duration::from_secs(2), async {
        while pool.inner.dials.waiters() != 1 {
            yield_now().await;
        }
    })
    .await
    .unwrap();

    let p3 = pool.clone();
    let t3 = target.clone();
    let servers3 = servers.clone();
    let succeed_second = tokio::spawn(async move {
        p3.open_stream(&t3, || {
            let servers3 = servers3.clone();
            async move {
                let (client, server) = duplex(16 * 1024);
                servers3.lock().push(server);
                Ok(AnyStream::new(client))
            }
        })
        .await
    });

    timeout(Duration::from_secs(2), async {
        while pool.inner.dials.waiters() != 2 {
            yield_now().await;
        }
    })
    .await
    .unwrap();

    // Cancel the stalled dial; waiter 1 takes over and fails, handing off to waiter 2.
    stalled.abort();
    let _ = stalled.await;
    assert!(
        timeout(Duration::from_secs(2), fail_first)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    let child = timeout(Duration::from_secs(2), succeed_second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(pool.carrier_count_for_test(), 1);
    assert_eq!(pool.inner.dials.in_flight(), 0);
    assert_eq!(pool.inner.dials.waiters(), 0);
    drop(child);
}

#[tokio::test]
async fn test_xudp_slot_release_wakes_waiter_during_slow_dial() {
    let pool = XudpPool::new(2, 1);
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let servers = Arc::new(Mutex::new(Vec::new()));

    let first = pool
        .open_stream(&target, || {
            let servers = servers.clone();
            async move {
                let (client, server) = duplex(16 * 1024);
                servers.lock().push(server);
                Ok(AnyStream::new(client))
            }
        })
        .await
        .unwrap();

    let slow_started = Arc::new(Notify::new());
    let p_slow = pool.clone();
    let t_slow = target.clone();
    let s_slow = slow_started.clone();
    let slow = tokio::spawn(async move {
        p_slow
            .open_stream(&t_slow, || {
                let s_slow = s_slow.clone();
                async move {
                    s_slow.notify_one();
                    futures::future::pending::<io::Result<AnyStream>>().await
                }
            })
            .await
    });
    slow_started.notified().await;

    let p_wait = pool.clone();
    let t_wait = target.clone();
    let waiting = tokio::spawn(async move {
        p_wait
            .open_stream(&t_wait, || async {
                panic!("waiter should reuse released slot instead of dialing")
            })
            .await
    });
    timeout(Duration::from_secs(2), async {
        while pool.inner.dials.waiters() != 1 {
            yield_now().await;
        }
    })
    .await
    .unwrap();

    drop(first);
    let reused = timeout(Duration::from_secs(2), waiting)
        .await
        .expect("releasing warm slot must wake waiter")
        .unwrap()
        .unwrap();
    slow.abort();
    let _ = slow.await;
    assert_eq!(pool.carrier_count_for_test(), 1);
    assert_eq!(pool.inner.dials.in_flight(), 0);
    assert_eq!(pool.inner.dials.waiters(), 0);
    drop(reused);
}

#[tokio::test]
async fn test_xudp_route_switch_during_dial_keeps_first_child_writable_and_drains_on_drop() {
    use crate::proxy::{RouteChange, utils::dial_trace::watch_change};

    let pool = XudpPool::new(2, 4);
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let change = RouteChange::default();
    let (client, mut server) = duplex(64 * 1024);
    let (drop_tx, drop_rx) = oneshot::channel();
    let stream = Mutex::new(Some(AnyStream::Dynamic(Box::new(NotifyDropStream {
        inner: client,
        dropped: Some(drop_tx),
    }))));

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let p1 = pool.clone();
    let t1 = target.clone();
    let c1 = change.clone();
    let s1 = started.clone();
    let r1 = release.clone();
    let dial_task = tokio::spawn(async move {
        PooledRoute::record(true, async {
            p1.open_stream(&t1, || {
                let c1 = c1.clone();
                let s1 = s1.clone();
                let r1 = r1.clone();
                let stream = stream.lock().take();
                async move {
                    watch_change(&c1);
                    s1.notify_one();
                    r1.notified().await;
                    Ok(stream.unwrap())
                }
            })
            .await
        })
        .await
    });

    started.notified().await;
    // Switch route while carrier setup is in flight so publication declines pooling.
    change.notify();
    release.notify_one();

    let (mut child, _) = timeout(Duration::from_secs(2), dial_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Carrier was declined by the pool and retired from accepting new children.
    assert_eq!(pool.carrier_count_for_test(), 0);
    assert!(child.carrier.is_closing());
    assert!(child.carrier.open_child(target.clone()).is_err());

    // First child must still be able to send its packets without BrokenPipe.
    child
        .send(UdpPacket {
            data: Bytes::from_static(b"first-packet-after-switch"),
            dst_addr: target,
            ..Default::default()
        })
        .await
        .expect("first child on retired carrier must remain writable");

    let sid = child.session_id;
    let weak_carrier = Arc::downgrade(&child.carrier);

    // Dropping the last child triggers Release::Drained -> graceful drain and teardown.
    drop(child);

    let mut buf = BytesMut::new();
    let mut frames = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = timeout(Duration::from_secs(2), server.read(&mut tmp))
            .await
            .expect("retired carrier must flush and reach EOF after last child drops")
            .unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        while let Some(frame) = decode_xudp_frame_from_buf(&mut buf).unwrap() {
            if frame.session_id == sid {
                frames.push((frame.status, frame.payload));
            }
        }
    }
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].0, SessionStatus::New);
    assert_eq!(
        frames[0].1.as_deref(),
        Some(&b"first-packet-after-switch"[..])
    );
    assert_eq!(frames[1].0, SessionStatus::End);

    timeout(Duration::from_secs(2), drop_rx)
        .await
        .expect("declined carrier transport must be dropped after drain")
        .unwrap();
    timeout(Duration::from_secs(2), async {
        while weak_carrier.upgrade().is_some() {
            yield_now().await;
        }
    })
    .await
    .expect("declined carrier Arc must be reclaimed");
}

#[tokio::test]
async fn soft_limit_scales_out_then_uses_all_hard_slots() {
    let pool = XudpPool::new(4, 256);
    let target = SocksAddr::any_ipv4();
    let servers = Mutex::new(Vec::new());
    let dial = || {
        let (client, server) = duplex(4096);
        servers.lock().push(server);
        async move { Ok(AnyStream::new(client)) }
    };
    let mut children = Vec::new();
    for count in 1usize..=1024 {
        children.push(pool.open_stream(&target, dial).await.unwrap());
        assert_eq!(pool.carrier_count_for_test(), count.div_ceil(64).min(4));
    }
    assert!(pool.open_stream(&target, dial).await.is_err());
    assert_eq!(servers.lock().len(), 4);
    let freed = children.pop().unwrap().carrier.carrier_id;
    let child = pool.open_stream(&target, dial).await.unwrap();
    assert_eq!(child.carrier.carrier_id, freed);
}

#[tokio::test]
async fn failed_expansion_reuses_capacity_but_cold_failure_propagates() {
    let pool = XudpPool::new(4, 256);
    let target = SocksAddr::any_ipv4();
    let attempts = AtomicUsize::new(0);
    let fail = || {
        attempts.fetch_add(1, Ordering::SeqCst);
        async { Err(io::Error::from(io::ErrorKind::ConnectionRefused)) }
    };
    assert_eq!(
        pool.open_stream(&target, fail).await.err().unwrap().kind(),
        io::ErrorKind::ConnectionRefused,
    );
    let (client, _peer) = duplex(4096);
    let client = Mutex::new(Some(client));
    let mut children = Vec::new();
    for _ in 0..64 {
        children.push(pool.open_stream(&target, || {
            let client = client.lock().take().unwrap();
            async move { Ok(AnyStream::new(client)) }
        }).await.unwrap());
    }
    let child = pool.open_stream(&target, fail).await.unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(child.carrier.active_streams(), 65);
    assert_eq!(pool.inner.dials.in_flight(), 0);
}

#[tokio::test(start_paused = true)]
async fn staggered_dials_balance_but_slow_expansion_does_not_block_reuse() {
    use futures::poll;
    use tokio::time::advance;

    for slow in [false, true] {
        let pool = XudpPool::new(4, 256);
        let target = SocksAddr::any_ipv4();
        let first = Arc::new(Notify::new());
        let second = Arc::new(Notify::new());
        let attempts = AtomicUsize::new(0);
        let servers = Mutex::new(Vec::new());
        let dial = || {
            let start = match attempts.fetch_add(1, Ordering::SeqCst) {
                0 => first.clone(),
                1 => second.clone(),
                _ => panic!("unexpected dial"),
            };
            let (client, server) = duplex(4096);
            servers.lock().push(server);
            async move {
                start.notified().await;
                Ok(AnyStream::new(client))
            }
        };
        let mut requests = Vec::new();
        for _ in 0..128 {
            let mut request = Box::pin(pool.open_stream(&target, dial));
            assert!(poll!(&mut request).is_pending());
            requests.push(request);
        }
        assert_eq!(pool.inner.dials.in_flight(), 2);
        first.notify_one();
        let mut children = Vec::new();
        for request in &mut requests[..64] {
            children.push(request.await.unwrap());
        }
        // The 65th caller owns the second dial.
        for request in &mut requests[65..] {
            assert!(poll!(request).is_pending());
        }
        if slow {
            // Replace one queued request so the new arrival stays within
            // the estimated capacity of two dials (129 would start a third).
            drop(requests.pop().unwrap());
            let mut late = Box::pin(pool.open_stream(&target, dial));
            let Poll::Ready(result) = poll!(&mut late) else {
                panic!("a warm arrival must not wait for the slow dial");
            };
            children.push(result.unwrap());
            advance(SCALE_OUT_GRACE + Duration::from_millis(1)).await;
        } else {
            advance(Duration::from_millis(3)).await;
            second.notify_one();
            children.push((&mut requests[64]).await.unwrap());
        }
        for request in &mut requests[65..] {
            children.push(request.await.unwrap());
        }
        drop(requests);
        let carriers = pool.carriers_for_test();
        assert_eq!(carriers.len(), if slow { 1 } else { 2 });
        for carrier in carriers {
            assert_eq!(carrier.active_streams(), if slow { 127 } else { 64 });
        }
        assert_eq!(pool.inner.dials.in_flight(), 0);
        assert_eq!(pool.inner.dials.waiters(), 0);
    }
}
