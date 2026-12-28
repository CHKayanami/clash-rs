use std::{
    collections::{HashMap, HashSet},
    future::pending,
    sync::{Arc, atomic::{AtomicBool, Ordering}},
    time::Duration,
};

use parking_lot::{Mutex, RwLock};
use tokio::{
    sync::{Mutex as AsyncMutex, watch},
    time::{Instant, MissedTickBehavior, interval_at},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::internal::proxy::HealthCheck as HealthCheckConfig,
    proxy::OutboundNode,
};

use super::ProxyManager;

/// Small jitter margin so a timer waking a few milliseconds early does not
/// skip a scheduled periodic probe.
const PERIODIC_TIMER_JITTER: Duration = Duration::from_millis(50);

struct ScheduleState {
    completed_pass: u64,
    running_pass: u64,
    requested_pass: u64,
}

struct HealthCheckInner {
    proxies: Vec<OutboundNode>,
    /// Per-instance probe start timestamps owned by this `HealthCheck` so
    /// independent groups (different URLs/intervals) or same-named nodes from
    /// distinct providers never suppress each other's periodic schedules.
    last_probe_started: HashMap<usize, Instant>,
}

pub struct HealthCheck {
    enabled: bool,
    url: String,
    interval: u64,
    proxy_manager: ProxyManager,
    /// Only lazy periodic checks need to know about traffic since the last tick.
    activity: Option<Arc<AtomicBool>>,
    inner: RwLock<HealthCheckInner>,
    schedule: Mutex<ScheduleState>,
    wake: watch::Sender<()>,
    completed_tx: watch::Sender<u64>,
    pass_lock: AsyncMutex<()>,
}

impl HealthCheck {
    pub(crate) fn for_provider(
        config: HealthCheckConfig,
        manager: ProxyManager,
    ) -> Self {
        let mut check = Self::new(
            Vec::new(),
            config.url,
            config.interval,
            config.enable && config.lazy.unwrap_or_default(),
            manager,
        );
        check.enabled = config.enable;
        check
    }

    pub fn new(
        proxies: Vec<OutboundNode>,
        url: String,
        interval: u64,
        lazy: bool,
        proxy_manager: ProxyManager,
    ) -> Self {
        if !url.is_empty() {
            proxy_manager.register_probe_url(&url);
        }
        let (completed_tx, _) = watch::channel(0u64);
        Self {
            enabled: true,
            url,
            interval,
            proxy_manager,
            activity: (lazy && interval != 0).then(|| Arc::new(AtomicBool::new(false))),
            inner: RwLock::new(HealthCheckInner {
                proxies,
                last_probe_started: HashMap::new(),
            }),
            schedule: Mutex::new(ScheduleState {
                completed_pass: 0,
                running_pass: 0,
                requested_pass: 0,
            }),
            wake: watch::channel(()).0,
            completed_tx,
            pass_lock: AsyncMutex::new(()),
        }
    }

    pub(crate) fn activity(&self) -> Option<Arc<AtomicBool>> {
        self.activity.clone()
    }

    fn is_due_for_periodic_probe(
        last_started: Option<Instant>,
        now: Instant,
        interval_secs: u64,
    ) -> bool {
        let Some(last_started) = last_started else {
            return true;
        };
        let min_elapsed = Duration::from_secs(interval_secs)
            .saturating_sub(PERIODIC_TIMER_JITTER);
        now.saturating_duration_since(last_started) >= min_elapsed
    }

    async fn execute_pass(&self, periodic_interval: Option<u64>) {
        let now = Instant::now();
        let targets: Vec<OutboundNode> = {
            let mut inner_guard = self.inner.write();
            let selected: Vec<OutboundNode> =
                if let Some(interval_secs) = periodic_interval
                    && interval_secs > 0
                {
                    inner_guard
                        .proxies
                        .iter()
                        .filter(|proxy| {
                            Self::is_due_for_periodic_probe(
                                inner_guard
                                    .last_probe_started
                                    .get(&proxy.identity())
                                    .copied(),
                                now,
                                interval_secs,
                            )
                        })
                        .cloned()
                        .collect()
                } else {
                    inner_guard.proxies.clone()
                };

            for proxy in &selected {
                inner_guard.last_probe_started.insert(proxy.identity(), now);
            }
            selected
        };

        if !targets.is_empty() {
            self.proxy_manager.check(&targets, &self.url, None).await;
        }
    }

    // The runner and manual-only providers use the same pass numbers. A waiter
    // takes over if the caller driving a standalone pass was dropped.
    async fn run_pass(&self, target: u64, periodic: bool) {
        let _guard = self.pass_lock.lock().await;
        let interval = {
            let mut sched = self.schedule.lock();
            if sched.completed_pass >= target {
                return;
            }
            let forced = sched.requested_pass >= target;
            sched.running_pass = target;
            (periodic && !forced).then_some(self.interval)
        };
        self.execute_pass(interval).await;
        let mut sched = self.schedule.lock();
        sched.completed_pass = target;
        self.completed_tx.send_replace(target);
    }

    pub async fn run(&self, cancel: CancellationToken) {
        let mut wake = self.wake.subscribe();
        let mut ticker = self.auto().then(|| {
            let period = Duration::from_secs(self.interval);
            let mut iv = interval_at(Instant::now() + period, period);
            iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
            iv
        });

        loop {
            let requested = {
                let sched = self.schedule.lock();
                (sched.requested_pass > sched.completed_pass)
                    .then_some(sched.requested_pass)
            };
            let (target, periodic) = if let Some(target) = requested {
                (target, false)
            } else {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = wake.changed() => continue,
                    _ = async {
                        match &mut ticker {
                            Some(t) => { t.tick().await; }
                            None => pending().await,
                        }
                    } => {}
                }
                // Consume activity before probing. Traffic during a slow probe
                // belongs to the next tick.
                if let Some(activity) = &self.activity
                    && !activity.swap(false, Ordering::Relaxed)
                {
                    continue;
                }
                (self.schedule.lock().completed_pass + 1, true)
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                () = self.run_pass(target, periodic) => {}
            }
        }
    }

    /// Requests a forced healthcheck pass without blocking the caller.
    /// Multiple refreshes during an in-flight pass coalesce into one follow-up pass.
    pub fn notify_refresh(&self) {
        let mut sched = self.schedule.lock();
        let target = sched.running_pass + 1;
        if sched.requested_pass < target {
            sched.requested_pass = target;
        }
        drop(sched);
        self.wake.send_replace(());
    }

    /// Runs or schedules a forced healthcheck pass and waits for it to complete.
    /// When `run()` is active, cancelling a caller does not cancel the runner
    /// or other waiters.
    pub async fn check(&self) {
        let target = {
            let mut sched = self.schedule.lock();
            // Join an existing forced pass. A periodic pass may have skipped
            // some nodes, so in that case request one full follow-up.
            let target = if sched.requested_pass > sched.completed_pass {
                sched.requested_pass
            } else {
                sched.running_pass + 1
            };
            sched.requested_pass = target;
            target
        };
        // Only the background runner subscribes. Without one the first
        // caller drives the same pass, and a queued caller can take over.
        if self.wake.send(()).is_err() {
            self.run_pass(target, false).await;
            return;
        }
        let mut completed = self.completed_tx.subscribe();
        tokio::select! {
            _ = completed.wait_for(|pass| *pass >= target) => {}
            _ = self.wake.closed() => {}
        }
    }

    pub fn update(&self, proxies: Vec<OutboundNode>) {
        let mut inner = self.inner.write();
        let live_ids: HashSet<usize> =
            proxies.iter().map(OutboundNode::identity).collect();
        inner.last_probe_started.retain(|id, _| live_ids.contains(id));
        inner.proxies = proxies;
        drop(inner);
        if self.enabled {
            self.notify_refresh();
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn auto(&self) -> bool {
        self.enabled && self.interval != 0
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{
        AnyStream, mocks::MockDummyOutboundHandler,
        utils::test_utils::noop::NoopResolver,
    };
    use futures::poll;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        sync::Notify,
    };

    #[tokio::test]
    async fn manual_checks_share_a_pass_and_can_take_over_after_cancellation() {
        let hc = HealthCheck::new(
            vec![], String::new(), 0, true,
            ProxyManager::new(Arc::new(NoopResolver), None),
        );
        assert!(hc.activity().is_none());
        let lock = hc.pass_lock.lock().await;
        let mut first = Box::pin(hc.check());
        let mut second = Box::pin(hc.check());
        let mut third = Box::pin(hc.check());
        assert!(poll!(&mut first).is_pending());
        assert!(poll!(&mut second).is_pending());
        assert!(poll!(&mut third).is_pending());
        drop(first);
        drop(lock);
        tokio::join!(second, third);
        assert_eq!(hc.schedule.lock().completed_pass, 1);
        hc.check().await;
        assert_eq!(hc.schedule.lock().completed_pass, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn lazy_checks_require_activity_between_ticks() {
        use tokio::{task::yield_now, time::advance};

        let hc = Arc::new(HealthCheck::new(
            vec![], String::new(), 10, true,
            ProxyManager::new(Arc::new(NoopResolver), None),
        ));
        let activity = hc.activity().unwrap();
        let cancel = CancellationToken::new();
        let runner = tokio::spawn({
            let hc = hc.clone();
            let cancel = cancel.clone();
            async move { hc.run(cancel).await }
        });
        yield_now().await;
        for (touched, expected) in [(false, 0), (true, 1), (true, 2), (false, 2)] {
            if touched {
                activity.store(true, Ordering::Relaxed);
            }
            advance(Duration::from_secs(10)).await;
            yield_now().await;
            assert_eq!(hc.schedule.lock().completed_pass, expected);
        }
        cancel.cancel();
        runner.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_probe_uses_start_time_for_short_and_long_intervals() {
        let started = Instant::now();

        assert!(!HealthCheck::is_due_for_periodic_probe(
            Some(started),
            started,
            1
        ));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(HealthCheck::is_due_for_periodic_probe(
            Some(started),
            Instant::now(),
            1
        ));

        let batch_start = Instant::now();
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(!HealthCheck::is_due_for_periodic_probe(
            Some(batch_start),
            Instant::now(),
            60
        ));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(HealthCheck::is_due_for_periodic_probe(
            Some(batch_start),
            Instant::now(),
            60
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn independent_healthchecks_with_different_urls_do_not_suppress_each_other() {
        let pm = ProxyManager::new(Arc::new(NoopResolver), None);
        let calls = Arc::new(AtomicUsize::new(0));
        let mut mock = MockDummyOutboundHandler::new();
        mock.expect_name().return_const("shared".to_owned());
        {
            let calls = calls.clone();
            mock.expect_connect_stream().returning(move |_, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                let (client, mut server) = duplex(1024);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = server.read(&mut buf).await;
                    let _ = server
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = server.shutdown().await;
                });
                Ok(AnyStream::new(client))
            });
        }
        let shared_node = OutboundNode::protocol(Arc::new(mock));

        let hc_fast = HealthCheck::new(
            vec![shared_node.clone()],
            "http://fast.example/generate_204".to_owned(),
            30,
            false,
            pm.clone(),
        );
        let hc_slow = HealthCheck::new(
            vec![shared_node],
            "http://slow.example/generate_204".to_owned(),
            300,
            false,
            pm,
        );

        hc_fast.check().await;
        hc_slow.check().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        tokio::time::advance(Duration::from_secs(290)).await;
        hc_fast.execute_pass(Some(30)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        tokio::time::advance(Duration::from_secs(10)).await;
        hc_slow.execute_pass(Some(300)).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            4,
            "30s group's probe must not suppress 300s group's periodic schedule"
        );
    }

    #[tokio::test]
    async fn refresh_check_during_inflight_batch_runs_followup() {
        let pm = ProxyManager::new(Arc::new(NoopResolver), None);
        let first_started = Arc::new(Notify::new());
        let allow_first_finish = Arc::new(Notify::new());
        let second_calls = Arc::new(AtomicUsize::new(0));

        let mut old_mock = MockDummyOutboundHandler::new();
        old_mock.expect_name().return_const("old-node".to_owned());
        {
            let first_started = first_started.clone();
            let allow_first_finish = allow_first_finish.clone();
            old_mock.expect_connect_stream().returning(move |_, _| {
                let (client, mut server) = duplex(1024);
                let first_started = first_started.clone();
                let allow_first_finish = allow_first_finish.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = server.read(&mut buf).await;
                    first_started.notify_one();
                    allow_first_finish.notified().await;
                    let _ = server
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = server.shutdown().await;
                });
                Ok(AnyStream::new(client))
            });
        }

        let mut new_mock = MockDummyOutboundHandler::new();
        new_mock.expect_name().return_const("new-node".to_owned());
        {
            let second_calls = second_calls.clone();
            new_mock.expect_connect_stream().returning(move |_, _| {
                second_calls.fetch_add(1, Ordering::SeqCst);
                let (client, mut server) = duplex(1024);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = server.read(&mut buf).await;
                    let _ = server
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = server.shutdown().await;
                });
                Ok(AnyStream::new(client))
            });
        }

        let hc = Arc::new(HealthCheck::new(
            vec![OutboundNode::protocol(Arc::new(old_mock))],
            "http://example.com/generate_204".to_owned(),
            0,
            false,
            pm,
        ));

        let cancel = CancellationToken::new();
        let runner = tokio::spawn({
            let hc = hc.clone();
            let cancel = cancel.clone();
            async move { hc.run(cancel).await }
        });
        tokio::task::yield_now().await;

        let first_task = tokio::spawn({
            let hc = hc.clone();
            async move { hc.check().await }
        });
        first_started.notified().await;

        hc.update(vec![OutboundNode::protocol(Arc::new(new_mock))]);
        // Multiple refresh notifications coalesce with the queued manual check.
        hc.notify_refresh();
        hc.notify_refresh();
        let second_task = tokio::spawn({
            let hc = hc.clone();
            async move { hc.check().await }
        });
        tokio::task::yield_now().await;
        assert!(
            !second_task.is_finished(),
            "manual/refresh check must wait for its queued follow-up pass to complete"
        );

        allow_first_finish.notify_one();
        first_task.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), second_task)
            .await
            .expect("queued check waiter must finish once follow-up pass completes")
            .unwrap();

        assert_eq!(second_calls.load(Ordering::SeqCst), 1);

        cancel.cancel();
        runner.await.unwrap();
    }

    #[tokio::test]
    async fn cancelling_manual_waiter_does_not_cancel_submitted_or_followup_checks() {
        let pm = ProxyManager::new(Arc::new(NoopResolver), None);
        let first_started = Arc::new(Notify::new());
        let allow_first_finish = Arc::new(Notify::new());
        let second_done = Arc::new(Notify::new());
        let second_calls = Arc::new(AtomicUsize::new(0));

        let mut old_mock = MockDummyOutboundHandler::new();
        old_mock.expect_name().return_const("old-node".to_owned());
        {
            let first_started = first_started.clone();
            let allow_first_finish = allow_first_finish.clone();
            old_mock.expect_connect_stream().returning(move |_, _| {
                let (client, mut server) = duplex(1024);
                let first_started = first_started.clone();
                let allow_first_finish = allow_first_finish.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = server.read(&mut buf).await;
                    first_started.notify_one();
                    allow_first_finish.notified().await;
                    let _ = server
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = server.shutdown().await;
                });
                Ok(AnyStream::new(client))
            });
        }

        let mut new_mock = MockDummyOutboundHandler::new();
        new_mock.expect_name().return_const("new-node".to_owned());
        {
            let second_calls = second_calls.clone();
            let second_done = second_done.clone();
            new_mock.expect_connect_stream().returning(move |_, _| {
                second_calls.fetch_add(1, Ordering::SeqCst);
                let (client, mut server) = duplex(1024);
                let second_done = second_done.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = server.read(&mut buf).await;
                    let _ = server
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = server.shutdown().await;
                    second_done.notify_one();
                });
                Ok(AnyStream::new(client))
            });
        }

        let hc = Arc::new(HealthCheck::new(
            vec![OutboundNode::protocol(Arc::new(old_mock))],
            "http://example.com/generate_204".to_owned(),
            0,
            false,
            pm.clone(),
        ));

        let cancel = CancellationToken::new();
        let runner = tokio::spawn({
            let hc = hc.clone();
            let cancel = cancel.clone();
            async move { hc.run(cancel).await }
        });
        tokio::task::yield_now().await;

        let first_waiter = tokio::spawn({
            let hc = hc.clone();
            async move { hc.check().await }
        });
        first_started.notified().await;

        let replacement = OutboundNode::protocol(Arc::new(new_mock));
        hc.update(vec![replacement.clone()]);
        let second_waiter = tokio::spawn({
            let hc = hc.clone();
            async move { hc.check().await }
        });
        tokio::task::yield_now().await;

        // Abort the first waiter; the single executor continues undisturbed.
        first_waiter.abort();
        let _ = first_waiter.await;

        allow_first_finish.notify_one();

        tokio::time::timeout(Duration::from_secs(2), second_done.notified())
            .await
            .expect("queued refresh must run after waiter cancellation");
        tokio::time::timeout(Duration::from_secs(2), second_waiter)
            .await
            .expect("second waiter must finish after follow-up pass completes")
            .unwrap();
        assert_eq!(second_calls.load(Ordering::SeqCst), 1);
        assert!(pm.alive(&replacement));
        assert!(pm.last_delay(&replacement).is_some());

        cancel.cancel();
        runner.await.unwrap();
    }

    #[tokio::test]
    async fn cancelling_runner_aborts_inflight_probes_and_unblocks_waiters() {
        let pm = ProxyManager::new(Arc::new(NoopResolver), None);
        let started = Arc::new(Notify::new());
        let aborted = Arc::new(Notify::new());

        let mut mock = MockDummyOutboundHandler::new();
        mock.expect_name().return_const("slow-node".to_owned());
        {
            let started = started.clone();
            let aborted = aborted.clone();
            mock.expect_connect_stream().returning(move |_, _| {
                let (client, mut server) = duplex(1024);
                let started = started.clone();
                let aborted = aborted.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = server.read(&mut buf).await;
                    started.notify_one();
                    let _ = server.read(&mut buf).await;
                    aborted.notify_one();
                });
                Ok(AnyStream::new(client))
            });
        }

        let hc = Arc::new(HealthCheck::new(
            vec![OutboundNode::protocol(Arc::new(mock))],
            "http://example.com/generate_204".to_owned(),
            0,
            false,
            pm,
        ));

        let cancel = CancellationToken::new();
        let runner = tokio::spawn({
            let hc = hc.clone();
            let cancel = cancel.clone();
            async move { hc.run(cancel).await }
        });
        tokio::task::yield_now().await;

        let waiter = tokio::spawn({
            let hc = hc.clone();
            async move { hc.check().await }
        });
        started.notified().await;

        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), aborted.notified())
            .await
            .expect("runner cancellation must abort in-flight probe subtasks");
        tokio::time::timeout(Duration::from_secs(2), runner)
            .await
            .expect("runner must exit promptly on cancel")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter must unblock when runner stops")
            .unwrap();

        // A refresh supersedes the aborted pass when the runner resumes.
        hc.notify_refresh();
        let cancel = CancellationToken::new();
        let mut resumed = Box::pin(hc.run(cancel.clone()));
        assert!(poll!(&mut resumed).is_pending());
        assert_eq!(hc.schedule.lock().running_pass, 2);
        cancel.cancel();
        resumed.await;
    }
}
