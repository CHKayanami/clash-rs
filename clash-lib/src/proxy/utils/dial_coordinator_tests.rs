use super::*;
use futures::poll;
use std::{
    future::{Future, pending},
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::{sync::Notify, time::timeout};

struct TestPool {
    max_conns: usize,
    cap_per_conn: usize,
    allow_overflow: bool,
    conns: Mutex<Vec<usize>>,
    dials: DialCoordinator,
}

impl TestPool {
    fn new(
        max_conns: usize,
        cap_per_conn: usize,
        allow_overflow: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            max_conns,
            cap_per_conn,
            allow_overflow,
            conns: Mutex::new(Vec::new()),
            dials: DialCoordinator::default(),
        })
    }

    fn try_reserve(&self) -> Result<usize, usize> {
        let mut conns = self.conns.lock();
        let live = conns.len();
        let limit = if self.allow_overflow && live >= self.max_conns {
            usize::MAX
        } else {
            self.cap_per_conn
        };
        if let Some((idx, used)) = conns
            .iter_mut()
            .enumerate()
            .filter(|(_, u)| **u < limit)
            .min_by_key(|(_, u)| **u)
        {
            *used += 1;
            Ok(idx)
        } else {
            Err(live)
        }
    }

    fn release(&self, idx: usize) {
        {
            let mut conns = self.conns.lock();
            conns[idx] -= 1;
        }
        self.dials.wake_waiter();
    }

    async fn acquire<F>(
        &self,
        dial: impl FnOnce() -> F,
    ) -> Result<usize, &'static str>
    where
        F: Future<Output = Result<(), &'static str>>,
    {
        self.acquire_with_threshold(self.cap_per_conn, dial).await
    }

    async fn acquire_with_threshold<F>(
        &self,
        threshold: usize,
        dial: impl FnOnce() -> F,
    ) -> Result<usize, &'static str>
    where
        F: Future<Output = Result<(), &'static str>>,
    {
        let extra = threshold.saturating_sub(1);
        let outcome = self
            .dials
            .acquire(
                extra,
                || self.try_reserve().ok(),
                |admission| {
                    let live = match self.try_reserve() {
                        Ok(idx) => return (DialDecision::Ready(idx), ()),
                        Err(live) => live,
                    };
                    if admission.should_dial(live, self.max_conns, extra) {
                        (DialDecision::Dial, ())
                    } else if admission.in_flight() > 0 {
                        (DialDecision::Wait, ())
                    } else {
                        (DialDecision::Exhausted("full"), ())
                    }
                },
                |()| {},
            )
            .await?;
        match outcome {
            AcquireOutcome::Ready(idx) => Ok(idx),
            AcquireOutcome::Dial(permit) => {
                dial().await?;
                let mut created = 0;
                permit.publish(
                    self.max_conns,
                    self.cap_per_conn.saturating_sub(1),
                    || {
                        let mut conns = self.conns.lock();
                        if conns.len() >= self.max_conns {
                            return (None, ());
                        }
                        created = conns.len();
                        conns.push(1);
                        (Some(conns.len()), ())
                    },
                    |_, ()| {},
                );
                Ok(created)
            }
        }
    }
}

#[tokio::test]
async fn cold_start_dials_proportionally_to_waiting_demand() {
    for (requests, expected_dials) in [
        (1, 1),
        (4, 1),
        (16, 1),
        (128, 1),
        (256, 1),
        (300, 2),
        (1024, 4),
    ] {
        let pool = TestPool::new(4, 256, false);
        let dial_started = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());

        let mut handles = Vec::with_capacity(requests);
        for _ in 0..requests {
            let pool = pool.clone();
            let dial_started = dial_started.clone();
            let release = release.clone();
            handles.push(tokio::spawn(async move {
                pool.acquire(|| {
                    let dial_started = dial_started.clone();
                    let release = release.clone();
                    async move {
                        dial_started.fetch_add(1, Ordering::SeqCst);
                        release.notified().await;
                        Ok(())
                    }
                })
                .await
            }));
        }

        // Wait until all requests have either started dialing or entered the wait set.
        timeout(Duration::from_secs(2), async {
            loop {
                let active = pool.dials.in_flight();
                let waiting = pool.dials.waiters();
                if active + waiting == requests {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all tasks should reach dial or wait state");

        assert_eq!(
            dial_started.load(Ordering::SeqCst),
            expected_dials,
            "unexpected dial count for {requests} concurrent requests"
        );
        assert_eq!(pool.dials.in_flight(), expected_dials);
        assert_eq!(pool.dials.waiters(), requests - expected_dials);

        release.notify_waiters();
        for handle in handles {
            assert!(handle.await.unwrap().is_ok());
        }
        assert_eq!(pool.dials.in_flight(), 0);
        assert_eq!(pool.dials.waiters(), 0);
        assert_eq!(pool.conns.lock().len(), expected_dials);
    }
}

#[tokio::test]
async fn publish_wakes_only_extra_waiters_while_other_dials_are_in_flight() {
    let pool = TestPool::new(4, 3, false); // extra = 2
    let release_first = Arc::new(Notify::new());
    let release_second = Arc::new(Notify::new());
    let dial_seq = Arc::new(AtomicUsize::new(0));

    // 6 requests -> 2 in-flight dials (2 * 3 = 6 capacity), 4 waiters.
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let pool = pool.clone();
        let dial_seq = dial_seq.clone();
        let r1 = release_first.clone();
        let r2 = release_second.clone();
        tasks.push(tokio::spawn(async move {
            pool.acquire(|| {
                let n = dial_seq.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        r1.notified().await;
                    } else {
                        r2.notified().await;
                    }
                    Ok(())
                }
            })
            .await
        }));
    }

    timeout(Duration::from_secs(2), async {
        while pool.dials.in_flight() != 2 || pool.dials.waiters() != 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Completing the first dial (cap=3, extra=2) should resolve 3 tasks total
    // (dialer + 2 waiters) and leave 2 waiters parked for the second dial.
    release_first.notify_one();
    timeout(Duration::from_secs(2), async {
        while pool.dials.in_flight() != 1 || pool.dials.waiters() != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(*pool.conns.lock(), vec![3]);

    release_second.notify_one();
    for task in tasks {
        assert!(task.await.unwrap().is_ok());
    }
    assert_eq!(*pool.conns.lock(), vec![3, 3]);
    assert_eq!(pool.dials.in_flight(), 0);
    assert_eq!(pool.dials.waiters(), 0);
}

#[tokio::test]
async fn atomic_handoff_does_not_double_count_published_carrier() {
    let pool = TestPool::new(3, 1, false);
    let mut slow = Box::pin(pool.acquire(pending));
    assert!(poll!(&mut slow).is_pending());

    let idx = pool.acquire(|| async { Ok(()) }).await.unwrap();
    assert_eq!(idx, 0);
    assert_eq!(*pool.conns.lock(), vec![1]);
    assert_eq!(pool.dials.in_flight(), 1);

    // One slot remains (live=1 + in_flight=1 < max_conns=3), so a third
    // caller must be admitted immediately instead of seeing live+in_flight=3.
    let mut third = Box::pin(pool.acquire(|| async { Err("dial_ran") }));
    assert_eq!(poll!(&mut third), Poll::Ready(Err("dial_ran")));
    drop(slow);
    assert_eq!(pool.dials.in_flight(), 0);
}

#[tokio::test]
async fn cancellation_and_failure_handoff_to_next_waiter() {
    let pool = TestPool::new(1, 4, false);
    let mut blocked = Box::pin(pool.acquire(pending));
    assert!(poll!(&mut blocked).is_pending());

    let mut cancelled = Box::pin(pool.acquire(|| async { Err("dial_failed") }));
    let mut first = Box::pin(pool.acquire(|| async { Err("dial_failed") }));
    let mut second = Box::pin(pool.acquire(|| async { Err("dial_failed") }));
    assert!(poll!(&mut cancelled).is_pending());
    assert!(poll!(&mut first).is_pending());
    assert!(poll!(&mut second).is_pending());

    drop(blocked);
    drop(cancelled);
    assert_eq!(poll!(&mut first), Poll::Ready(Err("dial_failed")));
    assert_eq!(poll!(&mut second), Poll::Ready(Err("dial_failed")));
    assert_eq!(pool.dials.in_flight(), 0);
    assert_eq!(pool.dials.waiters(), 0);
}

#[tokio::test]
async fn exhausted_pool_relays_wakeup_to_remaining_waiters() {
    let pool = TestPool::new(1, 1, false);
    // Simulate one carrier already full while an external dial fails with
    // two waiters queued.
    let mut first_dial = Box::pin(pool.acquire(pending));
    assert!(poll!(&mut first_dial).is_pending());
    let mut w1 = Box::pin(pool.acquire(pending));
    let mut w2 = Box::pin(pool.acquire(pending));
    assert!(poll!(&mut w1).is_pending());
    assert!(poll!(&mut w2).is_pending());

    // Fill capacity externally, then cancel the in-flight dial.
    pool.conns.lock().push(1);
    drop(first_dial);

    // Both waiters must exit with "full" rather than stalling the second waiter.
    assert_eq!(poll!(&mut w1), Poll::Ready(Err("full")));
    assert_eq!(poll!(&mut w2), Poll::Ready(Err("full")));
    assert_eq!(pool.dials.in_flight(), 0);
    assert_eq!(pool.dials.waiters(), 0);
}

#[tokio::test]
async fn broadcast_fast_path_does_not_contend_on_gate_lock() {
    let pool = TestPool::new(1, 4, false);
    let release = Arc::new(Notify::new());
    let r1 = release.clone();
    let mut dialer = Box::pin(pool.acquire(|| async move {
        r1.notified().await;
        Ok(())
    }));
    assert!(poll!(&mut dialer).is_pending());

    let mut w1 = Box::pin(pool.acquire(pending));
    let mut w2 = Box::pin(pool.acquire(pending));
    assert!(poll!(&mut w1).is_pending());
    assert!(poll!(&mut w2).is_pending());

    release.notify_one();
    assert_eq!(poll!(&mut dialer), Poll::Ready(Ok(0)));

    // Hold the coordinator gate lock while polling the woken waiters: their
    // fast path must succeed without ever attempting to lock `gate`.
    let _hold_gate = pool.dials.gate.lock();
    assert_eq!(poll!(&mut w1), Poll::Ready(Ok(0)));
    assert_eq!(poll!(&mut w2), Poll::Ready(Ok(0)));
    drop(_hold_gate);

    assert_eq!(pool.dials.in_flight(), 0);
    assert_eq!(pool.dials.waiters(), 0);
}

#[tokio::test]
async fn before_wait_publish_does_not_lose_wakeup() {
    let pool = TestPool::new(1, 2, false);
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let p1 = pool.clone();
    let s1 = started.clone();
    let r1 = release.clone();
    let dialer = tokio::spawn(async move {
        p1.acquire(|| async move {
            s1.notify_one();
            r1.notified().await;
            Ok(())
        })
        .await
    });
    started.notified().await;

    let (entered_tx, entered_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    pool.dials.set_before_wait_gate_for_test(entered_tx, resume_rx);

    let p2 = pool.clone();
    let waiter = tokio::spawn(async move {
        p2.acquire(|| async { panic!("must reuse published connection") })
            .await
    });

    timeout(Duration::from_secs(2), entered_rx)
        .await
        .unwrap()
        .unwrap();

    // Complete dial and send notification while waiter is parked before `.await`.
    release.notify_one();
    assert_eq!(dialer.await.unwrap(), Ok(0));

    let _ = resume_tx.send(());
    let idx = timeout(Duration::from_secs(2), waiter)
        .await
        .expect("waiter must not miss wakeup")
        .unwrap();
    assert_eq!(idx, Ok(0));
    assert_eq!(*pool.conns.lock(), vec![2]);
}

#[tokio::test]
async fn slot_release_wakes_waiter_during_slow_dial() {
    let pool = TestPool::new(2, 1, false);
    let first = pool.acquire(|| async { Ok(()) }).await.unwrap();
    assert_eq!(first, 0);

    let mut slow = Box::pin(pool.acquire(pending));
    assert!(poll!(&mut slow).is_pending());
    let mut waiting = Box::pin(pool.acquire(|| async {
        panic!("should reuse released slot instead of dialing")
    }));
    assert!(poll!(&mut waiting).is_pending());

    pool.release(first);
    assert_eq!(poll!(&mut waiting), Poll::Ready(Ok(0)));
    drop(slow);
    assert_eq!(pool.dials.in_flight(), 0);
    assert_eq!(pool.dials.waiters(), 0);
}

#[tokio::test]
async fn publish_wake_capacity_can_exceed_admission_extra() {
    // Admission scale-out threshold is 4 (extra_per_dial = 3), while actual
    // carrier capacity is 64 (wake_capacity = 63). With 2 dials (1 fast, 1 slow)
    // and 4 waiters, completing the fast dial must wake all 4 waiters instead of
    // leaving 1 parked behind the slow dial.
    let pool = TestPool::new(2, 64, false);
    let fast_release = Arc::new(Notify::new());
    let dial_seq = Arc::new(AtomicUsize::new(0));

    let mut tasks = Vec::new();
    for _ in 0..6 {
        let pool = pool.clone();
        let dial_seq = dial_seq.clone();
        let fast_release = fast_release.clone();
        tasks.push(tokio::spawn(async move {
            pool.acquire_with_threshold(4, || async {
                match dial_seq.fetch_add(1, Ordering::SeqCst) {
                    0 => fast_release.notified().await,
                    _ => pending::<()>().await,
                }
                Ok(())
            }).await
        }));
    }

    timeout(Duration::from_secs(2), async {
        while pool.dials.in_flight() != 2 || pool.dials.waiters() != 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    fast_release.notify_one();

    // All 4 waiters + 1 fast dialer must finish promptly even though the 2nd dial is hung.
    timeout(Duration::from_secs(2), async {
        while pool.dials.waiters() != 0 || *pool.conns.lock() != vec![5] {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("all 4 waiters must be woken by actual carrier spare capacity");

    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    assert_eq!(pool.dials.in_flight(), 0);
    assert_eq!(pool.dials.waiters(), 0);
}

#[tokio::test]
async fn publish_with_lower_than_expected_capacity_wakes_scale_out_waiter() {
    // Admission expects 4 streams per dial (extra_per_dial = 3), max_conns = 4.
    // 6 concurrent callers start 2 dials + 4 waiters. If dial 1 completes with
    // actual spare capacity = 0 (already full at 1/1), the remaining 1 in-flight
    // dial only covers 3 of the 4 waiters, so 1 waiter must be woken to start
    // dial 3 while the pool still has room.
    let pool = TestPool::new(4, 1, false);
    let first_release = Arc::new(Notify::new());
    let third_release = Arc::new(Notify::new());
    let dial_seq = Arc::new(AtomicUsize::new(0));

    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let pool = pool.clone();
        let dial_seq = dial_seq.clone();
        let first_release = first_release.clone();
        let third_release = third_release.clone();
        tasks.spawn(async move {
            pool.acquire_with_threshold(4, || async {
                match dial_seq.fetch_add(1, Ordering::SeqCst) {
                    0 => first_release.notified().await,
                    1 => pending::<()>().await,
                    _ => third_release.notified().await,
                }
                Ok(())
            }).await
        });
    }

    timeout(Duration::from_secs(2), async {
        while pool.dials.in_flight() != 2 || pool.dials.waiters() != 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Dial 1 publishes with 0 spare capacity: must wake 1 waiter to start dial 3.
    first_release.notify_one();
    assert_eq!(
        timeout(Duration::from_secs(2), tasks.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        Ok(0)
    );

    timeout(Duration::from_secs(2), async {
        while dial_seq.load(Ordering::SeqCst) != 3
            || pool.dials.in_flight() != 2
            || pool.dials.waiters() != 3
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("shortfall on dial 1 must wake a waiter to start dial 3");

    third_release.notify_one();
    assert_eq!(
        timeout(Duration::from_secs(2), tasks.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        Ok(1)
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    assert_eq!(pool.dials.in_flight(), 0);
    assert_eq!(pool.dials.waiters(), 0);
}
