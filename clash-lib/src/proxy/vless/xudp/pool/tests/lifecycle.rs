use super::*;
use super::super::super::frame::{SessionStatus, decode_xudp_frame_from_buf};
use crate::proxy::datagram::batch::{MAX_BATCH_BYTES, MAX_BATCH_PACKETS};
use bytes::{Bytes, BytesMut};
use futures::SinkExt;
use std::{
    collections::VecDeque,
    sync::{atomic::AtomicUsize, mpsc as std_mpsc},
    thread,
};
use tokio::{
    io::{AsyncReadExt, duplex},
    sync::{Notify, oneshot},
    task::yield_now,
    time::{Duration, advance, timeout},
};

#[tokio::test]
async fn dialer_switch_prunes_idle_carrier_before_timeout() {
    use crate::proxy::{RouteChange, utils::dial_trace::watch_change};

    let pool = XudpPool::new(1, 4);
    let change = Arc::new(RouteChange::default());
    let target = "127.0.0.1:53".parse().unwrap();
    let (client, _server) = duplex(4096);
    let stream = Mutex::new(Some(AnyStream::new(client)));
    let open = pool.open_stream(&target, || {
        let change = change.clone();
        let stream = stream.lock().take().unwrap();
        async move {
            watch_change(&change);
            Ok(stream)
        }
    });
    drop(PooledRoute::record(true, open).await.unwrap());
    pool.inner.prune_carriers(PruneMode::Expired);
    assert_eq!(pool.carrier_count_for_test(), 1);
    change.notify();
    pool.inner.prune_carriers(PruneMode::Expired);
    assert_eq!(pool.carrier_count_for_test(), 0);
}

#[tokio::test]
async fn prune_stale_idle_connections_evicts_only_stale_idle_and_keeps_active_and_current() {
    use crate::proxy::{RouteChange, utils::dial_trace::watch_change};

    let pool = XudpPool::new(3, 1);
    let stale_change = Arc::new(RouteChange::default());
    let current_change = Arc::new(RouteChange::default());
    let target: SocksAddr = "127.0.0.1:53".parse().unwrap();

    let open_with = |change: &Arc<RouteChange>| {
        let change = change.clone();
        let pool = pool.clone();
        let target = target.clone();
        async move {
            let (client, _server) = duplex(4096);
            let stream = Mutex::new(Some(AnyStream::new(client)));
            PooledRoute::record(
                true,
                pool.open_stream(&target, || {
                    let change = change.clone();
                    let stream = stream.lock().take().unwrap();
                    async move {
                        watch_change(&change);
                        Ok(stream)
                    }
                }),
            )
            .await
            .unwrap()
        }
    };

    let d_stale_idle = open_with(&stale_change).await;
    let d_stale_active = open_with(&stale_change).await;
    let d_current_idle = open_with(&current_change).await;
    assert_eq!(pool.carrier_count_for_test(), 3);
    let carriers = pool.carriers_for_test();
    let c_stale_idle = carriers[0].clone();
    let c_stale_active = carriers[1].clone();
    let c_current_idle = carriers[2].clone();

    drop(d_stale_idle);
    drop(d_current_idle);

    stale_change.notify();
    pool.prune_stale_idle_connections();

    assert!(c_stale_idle.is_closing());
    assert!(!c_stale_active.is_closing());
    assert!(!c_current_idle.is_closing());
    assert_eq!(pool.carrier_count_for_test(), 2);

    // Dropping the last active datagram closes and removes the stale carrier.
    drop(d_stale_active);
    assert!(c_stale_active.is_closing());
    assert!(!c_current_idle.is_closing());
    assert_eq!(pool.carrier_count_for_test(), 1);
}

#[tokio::test]
async fn test_xudp_keep_idle_false_health_check_and_ordered_drain_on_drop() {
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let pool = XudpPool::new(2, 16);

    // 1. Health check only (keep_idle = false): drains & closes carrier on drop.
    pool.set_keep_idle(false);
    let (client1, mut server1) = duplex(64 * 1024);
    let (drop_tx1, drop_rx1) = oneshot::channel();
    let stream1 = Arc::new(Mutex::new(Some(AnyStream::Dynamic(Box::new(
        NotifyDropStream {
            inner: client1,
            dropped: Some(drop_tx1),
        },
    )))));
    let mut probe = pool
        .open_stream(&target, || {
            let stream1 = stream1.clone();
            async move { Ok(stream1.lock().take().unwrap()) }
        })
        .await
        .unwrap();
    assert_eq!(pool.carrier_count_for_test(), 1);
    probe
        .send(UdpPacket {
            data: Bytes::from_static(b"probe"),
            dst_addr: target.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    drop(probe);

    let mut buf = BytesMut::new();
    let mut got = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = timeout(Duration::from_secs(2), server1.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        while let Some(frame) = decode_xudp_frame_from_buf(&mut buf).unwrap() {
            got.push((frame.status, frame.payload));
        }
    }
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].0, SessionStatus::New);
    assert_eq!(got[0].1.as_deref(), Some(&b"probe"[..]));
    assert_eq!(got[1].0, SessionStatus::End);
    timeout(Duration::from_secs(2), drop_rx1)
        .await
        .unwrap()
        .unwrap();

    // 2. Active session with pending data + channel pressure: switching away
    // keeps session alive until last child drops, then flushes data & End in order.
    pool.set_keep_idle(true);
    let (client2, mut server2) = duplex(64 * 1024);
    let (drop_tx2, drop_rx2) = oneshot::channel();
    let stream2 = Arc::new(Mutex::new(Some(AnyStream::Dynamic(Box::new(
        NotifyDropStream {
            inner: client2,
            dropped: Some(drop_tx2),
        },
    )))));
    let mut child = pool
        .open_stream(&target, || {
            let stream2 = stream2.clone();
            async move { Ok(stream2.lock().take().unwrap()) }
        })
        .await
        .unwrap();
    assert_eq!(pool.carrier_count_for_test(), 1);
    let sid = child.session_id;

    pool.set_keep_idle(false);
    assert_eq!(pool.carrier_count_for_test(), 1);
    Pin::new(&mut child)
        .start_send(UdpPacket {
            data: Bytes::from_static(b"last-word"),
            dst_addr: target.clone(),
            ..Default::default()
        })
        .unwrap();
    drop(child);

    let mut buf2 = BytesMut::new();
    let mut got2 = Vec::new();
    loop {
        let n = timeout(Duration::from_secs(2), server2.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        if n == 0 {
            break;
        }
        buf2.extend_from_slice(&tmp[..n]);
        while let Some(frame) = decode_xudp_frame_from_buf(&mut buf2).unwrap() {
            if frame.session_id == sid {
                got2.push((frame.status, frame.payload));
            }
        }
    }
    assert_eq!(got2.len(), 2);
    assert_eq!(got2[0].0, SessionStatus::New);
    assert_eq!(got2[0].1.as_deref(), Some(&b"last-word"[..]));
    assert_eq!(got2[1].0, SessionStatus::End);
    timeout(Duration::from_secs(2), drop_rx2)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pool.carrier_count_for_test(), 0);
}

#[tokio::test]
async fn test_xudp_idle_eviction_reselect_concurrent_dial_and_bounded_drain() {
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let pool = XudpPool::new(2, 16);

    // 1. Idle carrier evicted immediately on set_keep_idle(false) and rebuilt on reselect.
    let (client1, mut server1) = duplex(64 * 1024);
    let (drop_tx1, drop_rx1) = oneshot::channel();
    let stream1 = Arc::new(Mutex::new(Some(AnyStream::Dynamic(Box::new(
        NotifyDropStream {
            inner: client1,
            dropped: Some(drop_tx1),
        },
    )))));
    let c1 = pool
        .open_stream(&target, || {
            let stream1 = stream1.clone();
            async move { Ok(stream1.lock().take().unwrap()) }
        })
        .await
        .unwrap();
    drop(c1);
    assert_eq!(pool.carrier_count_for_test(), 1);
    pool.set_keep_idle(false);
    assert_eq!(pool.carrier_count_for_test(), 0);
    let mut tmp = [0u8; 64];
    while timeout(Duration::from_secs(2), server1.read(&mut tmp))
        .await
        .unwrap()
        .unwrap()
        > 0
    {}
    timeout(Duration::from_secs(2), drop_rx1)
        .await
        .unwrap()
        .unwrap();

    // 2. Concurrent dial while keep_idle flips to false: must not retain carrier.
    pool.set_keep_idle(true);
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (client2, mut server2) = duplex(64 * 1024);
    let (drop_tx2, drop_rx2) = oneshot::channel();
    let stream2 = Arc::new(Mutex::new(Some(AnyStream::Dynamic(Box::new(
        NotifyDropStream {
            inner: client2,
            dropped: Some(drop_tx2),
        },
    )))));
    let pool_dial = pool.clone();
    let target_dial = target.clone();
    let started_tx = started.clone();
    let release_rx = release.clone();
    let dial = tokio::spawn(async move {
        pool_dial
            .open_stream(&target_dial, || {
                let started = started_tx.clone();
                let release = release_rx.clone();
                let stream2 = stream2.clone();
                async move {
                    started.notify_one();
                    release.notified().await;
                    Ok(stream2.lock().take().unwrap())
                }
            })
            .await
    });
    started.notified().await;
    pool.set_keep_idle(false);
    release.notify_one();
    let c2 = dial.await.unwrap().unwrap();
    assert_eq!(pool.carrier_count_for_test(), 1);
    drop(c2);
    while timeout(Duration::from_secs(2), server2.read(&mut tmp))
        .await
        .unwrap()
        .unwrap()
        > 0
    {}
    timeout(Duration::from_secs(2), drop_rx2)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pool.carrier_count_for_test(), 0);

    // 3. Stalled writer is bounded by drain_timeout and releases stream.
    pool.set_keep_idle(true);
    let (drop_tx3, drop_rx3) = oneshot::channel();
    let stream3 = Arc::new(Mutex::new(Some(AnyStream::Dynamic(Box::new(
        StalledWriter(Some(drop_tx3)),
    )))));
    let mut c3 = pool
        .open_stream(&target, || {
            let stream3 = stream3.clone();
            async move { Ok(stream3.lock().take().unwrap()) }
        })
        .await
        .unwrap();
    pool.carriers_for_test()[0]
        .set_drain_timeout_for_test(Duration::from_millis(50));
    c3.send(UdpPacket {
        data: Bytes::from_static(b"blocked"),
        dst_addr: target,
        ..Default::default()
    })
    .await
    .unwrap();
    pool.set_keep_idle(false);
    drop(c3);
    timeout(Duration::from_secs(2), drop_rx3)
        .await
        .expect("stalled XUDP carrier must close within drain timeout")
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn test_xudp_120s_idle_policy_actively_reclaims_when_selected() {
    let mut pool = XudpPool::new(2, 16);
    pool.set_idle_policy_for_test(
        Duration::from_secs(IDLE_CARRIER_TIMEOUT_MS / 1000),
        Duration::from_secs(10),
    );
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let (client, mut server) = duplex(4096);
    let (drop_tx, drop_rx) = oneshot::channel();
    let stream = Arc::new(Mutex::new(Some(AnyStream::Dynamic(Box::new(
        NotifyDropStream {
            inner: client,
            dropped: Some(drop_tx),
        },
    )))));
    let child = pool
        .open_stream(&target, || {
            let stream = stream.clone();
            async move { Ok(stream.lock().take().unwrap()) }
        })
        .await
        .unwrap();
    drop(child);
    assert_eq!(pool.carrier_count_for_test(), 1);

    // Before 120s, carrier remains kept alive.
    advance(Duration::from_secs(110)).await;
    yield_now().await;
    assert_eq!(pool.carrier_count_for_test(), 1);

    // Past 120s + cleanup interval tick, background cleanup closes idle carrier.
    advance(Duration::from_secs(25)).await;
    for _ in 0..10 {
        yield_now().await;
    }
    assert_eq!(pool.carrier_count_for_test(), 0);
    let mut tmp = [0u8; 64];
    while timeout(Duration::from_secs(1), server.read(&mut tmp))
        .await
        .unwrap()
        .unwrap()
        > 0
    {}
    timeout(Duration::from_secs(1), drop_rx)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_xudp_keep_idle_false_respects_carrier_and_stream_limits() {
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let pool = XudpPool::new(1, 2);
    pool.set_keep_idle(false);

    let dial_count = Arc::new(AtomicUsize::new(0));
    let (client, mut server) = duplex(64 * 1024);
    let (drop_tx, drop_rx) = oneshot::channel();
    let holder = Arc::new(Mutex::new(Some(AnyStream::Dynamic(Box::new(
        NotifyDropStream {
            inner: client,
            dropped: Some(drop_tx),
        },
    )))));

    let dial = || {
        let dial_count = dial_count.clone();
        let holder = holder.clone();
        async move {
            dial_count.fetch_add(1, Ordering::SeqCst);
            Ok(holder
                .lock()
                .take()
                .expect("must not dial past max_carriers"))
        }
    };

    let c1 = pool.open_stream(&target, dial).await.unwrap();
    let c2 = pool.open_stream(&target, dial).await.unwrap();
    assert_eq!(dial_count.load(Ordering::SeqCst), 1);
    assert_eq!(pool.carrier_count_for_test(), 1);

    // Third overlapping child must fail capacity check instead of bypassing max_carriers=1.
    assert!(pool.open_stream(&target, dial).await.is_err());
    assert_eq!(dial_count.load(Ordering::SeqCst), 1);

    drop(c1);
    yield_now().await;
    assert_eq!(pool.carrier_count_for_test(), 1);

    drop(c2);
    let mut tmp = [0u8; 64];
    while timeout(Duration::from_secs(2), server.read(&mut tmp))
        .await
        .unwrap()
        .unwrap()
        > 0
    {}
    timeout(Duration::from_secs(2), drop_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pool.carrier_count_for_test(), 0);
}

#[tokio::test]
async fn test_xudp_publish_new_carrier_gracefully_closes_expired_stalled_carrier() {
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let mut pool = XudpPool::new(2, 1);
    // Short idle timeout with long cleanup interval so expiration is handled
    // specifically when publishing the newly dialed carrier.
    pool.set_idle_policy_for_test(
        Duration::from_millis(30),
        Duration::from_secs(60),
    );

    let (drop_tx1, drop_rx1) = oneshot::channel();
    let stream1 = Arc::new(Mutex::new(Some(AnyStream::Dynamic(Box::new(
        StalledWriter(Some(drop_tx1)),
    )))));
    let mut c1 = pool
        .open_stream(&target, || {
            let stream1 = stream1.clone();
            async move { Ok(stream1.lock().take().unwrap()) }
        })
        .await
        .unwrap();
    let carrier1 = pool.carriers_for_test()[0].clone();
    carrier1.set_drain_timeout_for_test(Duration::from_millis(50));
    c1.send(UdpPacket {
        data: Bytes::from_static(b"stalled-last-batch"),
        dst_addr: target.clone(),
        ..Default::default()
    })
    .await
    .unwrap();
    // Let the carrier pick up the batch and block on the write.
    yield_now().await;

    // Start dialing a second carrier while carrier1 is full (max_streams=1).
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (client2, _server2) = duplex(4096);
    let stream2 = Arc::new(Mutex::new(Some(AnyStream::new(client2))));
    let dial_pool = pool.clone();
    let dial_target = target.clone();
    let started_tx = started.clone();
    let release_rx = release.clone();
    let dial_task = tokio::spawn(async move {
        dial_pool
            .open_stream(&dial_target, || {
                let started = started_tx.clone();
                let release = release_rx.clone();
                let stream2 = stream2.clone();
                async move {
                    started.notify_one();
                    release.notified().await;
                    Ok(stream2.lock().take().unwrap())
                }
            })
            .await
    });
    started.notified().await;

    // While carrier2 is dialing, carrier1 becomes idle and exceeds idle_timeout
    // while its writer is still blocked.
    drop(c1);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(carrier1.open_stream_count(), Some(0));
    assert!(carrier1.idle_timeout_elapsed());
    drop(carrier1);

    // Publishing carrier2 must put expired carrier1 through bounded graceful close.
    release.notify_one();
    let _c2 = dial_task.await.unwrap().unwrap();
    assert_eq!(pool.carrier_count_for_test(), 1);
    timeout(Duration::from_secs(2), drop_rx1)
        .await
        .expect("expired stalled carrier must enter bounded close when publishing new carrier")
        .unwrap();
}

#[tokio::test]
async fn test_xudp_closing_carrier_not_yet_removed_does_not_reject_new_stream() {
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    let pool = XudpPool::new(1, 2);
    pool.set_keep_idle(false);

    let dial_count = Arc::new(AtomicUsize::new(0));
    let (client1, mut server1) = duplex(64 * 1024);
    let (drop_tx1, drop_rx1) = oneshot::channel();
    let (client2, mut server2) = duplex(64 * 1024);
    let (drop_tx2, drop_rx2) = oneshot::channel();
    let streams = Arc::new(Mutex::new(VecDeque::from([
        AnyStream::Dynamic(Box::new(NotifyDropStream {
            inner: client1,
            dropped: Some(drop_tx1),
        })),
        AnyStream::Dynamic(Box::new(NotifyDropStream {
            inner: client2,
            dropped: Some(drop_tx2),
        })),
    ])));

    let dial = || {
        let dial_count = dial_count.clone();
        let streams = streams.clone();
        async move {
            dial_count.fetch_add(1, Ordering::SeqCst);
            Ok(streams
                .lock()
                .pop_front()
                .expect("test stream available for dial"))
        }
    };

    let c1 = pool.open_stream(&target, dial).await.unwrap();
    assert_eq!(dial_count.load(Ordering::SeqCst), 1);
    assert_eq!(pool.carrier_count_for_test(), 1);

    // Pause `release_lease` after claiming idle close and before calling
    // `pool.remove_carrier`, freezing the exact race window.
    let (entered_tx, entered_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = std_mpsc::channel();
    let carrier1 = pool.carriers_for_test()[0].clone();
    carrier1.set_before_remove_hook_for_test(move || {
        let _ = entered_tx.send(());
        let _ = resume_rx.recv();
    });

    let drop_thread = thread::spawn(move || drop(c1));
    timeout(Duration::from_secs(2), entered_rx)
        .await
        .expect("release_lease must reach before-remove synchronization point")
        .unwrap();

    // Carrier1 is now marked CLOSING while still present in `pool.carriers`.
    assert!(carrier1.is_closing());
    assert_eq!(pool.carrier_count_for_test(), 1);

    // A new stream request with max_carriers=1 must NOT falsely fail as full;
    // it must evict the closing carrier and dial a replacement.
    let c2 = pool
        .open_stream(&target, dial)
        .await
        .expect("closing carrier still in pool must not block replacement dial");
    assert_eq!(dial_count.load(Ordering::SeqCst), 2);
    assert_eq!(pool.carrier_count_for_test(), 1);

    // Release the paused old lease drop and verify both carriers clean up.
    let _ = resume_tx.send(());
    drop_thread.join().unwrap();
    drop(carrier1);
    let mut tmp = [0u8; 64];
    while timeout(Duration::from_secs(2), server1.read(&mut tmp))
        .await
        .unwrap()
        .unwrap()
        > 0
    {}
    timeout(Duration::from_secs(2), drop_rx1)
        .await
        .unwrap()
        .unwrap();

    drop(c2);
    while timeout(Duration::from_secs(2), server2.read(&mut tmp))
        .await
        .unwrap()
        .unwrap()
        > 0
    {}
    timeout(Duration::from_secs(2), drop_rx2)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pool.carrier_count_for_test(), 0);
}

enum WriteStep {
    Ready {
        on_write: Option<Box<dyn FnOnce() + Send + Sync>>,
    },
    Gated {
        entered: Option<oneshot::Sender<()>>,
        release: oneshot::Receiver<()>,
        on_write: Option<Box<dyn FnOnce() + Send + Sync>>,
        on_flush: Option<Box<dyn FnOnce() + Send + Sync>>,
    },
    Stall {
        entered: Option<oneshot::Sender<()>>,
    },
}

struct ScriptedDrainWriter {
    steps: VecDeque<WriteStep>,
    frame_len: usize,
    pending_flush_hook: Option<Box<dyn FnOnce() + Send + Sync>>,
    writes_completed: Arc<AtomicUsize>,
    dropped: Option<oneshot::Sender<()>>,
}

impl ProxyStream for ScriptedDrainWriter {}

impl AsyncRead for ScriptedDrainWriter {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for ScriptedDrainWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let frames = if self.writes_completed.load(Ordering::SeqCst) == 0 {
            1
        } else {
            MAX_BATCH_PACKETS
        };
        assert_eq!(buf.len(), self.frame_len * frames);
        let Some(step) = self.steps.front_mut() else {
            return Poll::Pending;
        };
        match step {
            WriteStep::Ready { on_write } => {
                if let Some(hook) = on_write.take() {
                    hook();
                }
                self.steps.pop_front();
                self.writes_completed.fetch_add(1, Ordering::SeqCst);
                Poll::Ready(Ok(buf.len()))
            }
            WriteStep::Gated {
                entered,
                release,
                on_write,
                on_flush,
            } => {
                if let Some(tx) = entered.take() {
                    let _ = tx.send(());
                }
                match Pin::new(release).poll(cx) {
                    Poll::Ready(_) => {
                        if let Some(hook) = on_write.take() {
                            hook();
                        }
                        self.pending_flush_hook = on_flush.take();
                        self.steps.pop_front();
                        self.writes_completed.fetch_add(1, Ordering::SeqCst);
                        Poll::Ready(Ok(buf.len()))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
            WriteStep::Stall { entered } => {
                if let Some(tx) = entered.take() {
                    let _ = tx.send(());
                }
                Poll::Pending
            }
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(hook) = self.pending_flush_hook.take() {
            hook();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl Drop for ScriptedDrainWriter {
    fn drop(&mut self) {
        if let Some(tx) = self.dropped.take() {
            let _ = tx.send(());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn test_xudp_drain_deadline_starts_on_signal_during_ready_backlog() {
    let target: SocksAddr = "1.1.1.1:53".parse().unwrap();
    // A full packet batch must stay together even above the shared byte limit.
    let frame = Bytes::from(vec![0u8; MAX_BATCH_BYTES / MAX_BATCH_PACKETS + 1]);

    // Case 1: drain arrives while the write select! is ready to resume.
    {
        let pool = XudpPool::new(1, 4);
        let (entered0_tx, entered0_rx) = oneshot::channel();
        let (gate0_tx, gate0_rx) = oneshot::channel();
        let (entered2_tx, entered2_rx) = oneshot::channel();
        let (gate2_tx, gate2_rx) = oneshot::channel();
        let (entered3_tx, entered3_rx) = oneshot::channel();
        let (drop_tx, mut drop_rx) = oneshot::channel();
        let writes_completed = Arc::new(AtomicUsize::new(0));
        let timeout_slot: Arc<Mutex<Option<Arc<AtomicU64>>>> =
            Arc::new(Mutex::new(None));
        let bump_timeout = timeout_slot.clone();

        let stream = Arc::new(Mutex::new(Some(AnyStream::Dynamic(Box::new(
            ScriptedDrainWriter {
                frame_len: frame.len(),
                steps: VecDeque::from([
                    WriteStep::Gated {
                        entered: Some(entered0_tx),
                        release: gate0_rx,
                        on_write: Some(Box::new(move || {
                            if let Some(ms) = bump_timeout.lock().as_ref() {
                                ms.store(10_000, Ordering::Relaxed);
                            }
                        })),
                        on_flush: None,
                    },
                    WriteStep::Ready { on_write: None },
                    WriteStep::Gated {
                        entered: Some(entered2_tx),
                        release: gate2_rx,
                        on_write: None,
                        on_flush: None,
                    },
                    WriteStep::Stall {
                        entered: Some(entered3_tx),
                    },
                ]),
                pending_flush_hook: None,
                writes_completed: writes_completed.clone(),
                dropped: Some(drop_tx),
            },
        )))));

        let child = pool
            .open_stream(&target, || {
                let stream = stream.clone();
                async move { Ok(stream.lock().take().unwrap()) }
            })
            .await
            .unwrap();
        let carrier = pool.carriers_for_test()[0].clone();
        carrier.set_drain_timeout_for_test(Duration::from_millis(100));
        *timeout_slot.lock() = Some(carrier.drain_timeout_ms.clone());

        carrier
            .writer_tx
            .send(OutgoingFrame::Raw(frame.clone()))
            .await
            .unwrap();
        entered0_rx.await.unwrap();

        for _ in 0..3 * MAX_BATCH_PACKETS {
            carrier
                .writer_tx
                .try_send(OutgoingFrame::Raw(frame.clone()))
                .unwrap();
        }
        drop(carrier);

        let t0 = Instant::now();
        pool.set_keep_idle(false);
        drop(child);
        let _ = gate0_tx.send(());

        entered2_rx.await.unwrap();
        assert_eq!(Instant::now(), t0);

        advance(Duration::from_millis(60)).await;
        yield_now().await;
        assert!(
            drop_rx.try_recv().is_err(),
            "carrier must not time out at 60ms"
        );

        let _ = gate2_tx.send(());
        entered3_rx.await.unwrap();

        advance(Duration::from_millis(35)).await;
        yield_now().await;
        assert!(
            drop_rx.try_recv().is_err(),
            "carrier must still respect 100ms deadline at 95ms"
        );

        advance(Duration::from_millis(10)).await;
        timeout(Duration::from_millis(1), &mut drop_rx)
            .await
            .expect("write-branch drain must expire at the original 100ms deadline")
            .unwrap();
        assert_eq!(writes_completed.load(Ordering::SeqCst), 3);
    }

    // Case 2: drain arrives during step 0 flush while a ready backlog is queued.
    {
        let pool = XudpPool::new(1, 4);
        let (entered0_tx, entered0_rx) = oneshot::channel();
        let (gate0_tx, gate0_rx) = oneshot::channel();
        let (entered2_tx, entered2_rx) = oneshot::channel();
        let (gate2_tx, gate2_rx) = oneshot::channel();
        let (entered3_tx, entered3_rx) = oneshot::channel();
        let (drop_tx, mut drop_rx) = oneshot::channel();
        let writes_completed = Arc::new(AtomicUsize::new(0));
        let timeout_slot: Arc<Mutex<Option<Arc<AtomicU64>>>> =
            Arc::new(Mutex::new(None));
        let bump_timeout = timeout_slot.clone();
        let child_slot: Arc<Mutex<Option<XudpChildDatagram>>> =
            Arc::new(Mutex::new(None));
        let drop_child = child_slot.clone();
        let pool_for_flush = pool.clone();

        let stream = Arc::new(Mutex::new(Some(AnyStream::Dynamic(Box::new(
            ScriptedDrainWriter {
                frame_len: frame.len(),
                steps: VecDeque::from([
                    WriteStep::Gated {
                        entered: Some(entered0_tx),
                        release: gate0_rx,
                        on_write: None,
                        on_flush: Some(Box::new(move || {
                            pool_for_flush.set_keep_idle(false);
                            drop(drop_child.lock().take());
                        })),
                    },
                    WriteStep::Ready {
                        on_write: Some(Box::new(move || {
                            if let Some(ms) = bump_timeout.lock().as_ref() {
                                ms.store(10_000, Ordering::Relaxed);
                            }
                        })),
                    },
                    WriteStep::Gated {
                        entered: Some(entered2_tx),
                        release: gate2_rx,
                        on_write: None,
                        on_flush: None,
                    },
                    WriteStep::Stall {
                        entered: Some(entered3_tx),
                    },
                ]),
                pending_flush_hook: None,
                writes_completed: writes_completed.clone(),
                dropped: Some(drop_tx),
            },
        )))));

        let child = pool
            .open_stream(&target, || {
                let stream = stream.clone();
                async move { Ok(stream.lock().take().unwrap()) }
            })
            .await
            .unwrap();
        let carrier = pool.carriers_for_test()[0].clone();
        carrier.set_drain_timeout_for_test(Duration::from_millis(100));
        *timeout_slot.lock() = Some(carrier.drain_timeout_ms.clone());

        carrier
            .writer_tx
            .send(OutgoingFrame::Raw(frame.clone()))
            .await
            .unwrap();
        entered0_rx.await.unwrap();

        for _ in 0..3 * MAX_BATCH_PACKETS {
            carrier
                .writer_tx
                .try_send(OutgoingFrame::Raw(frame.clone()))
                .unwrap();
        }
        drop(carrier);
        *child_slot.lock() = Some(child);

        let t0 = Instant::now();
        let _ = gate0_tx.send(());

        entered2_rx.await.unwrap();
        assert_eq!(Instant::now(), t0);

        advance(Duration::from_millis(60)).await;
        yield_now().await;
        assert!(
            drop_rx.try_recv().is_err(),
            "carrier must not time out at 60ms"
        );

        let _ = gate2_tx.send(());
        entered3_rx.await.unwrap();

        advance(Duration::from_millis(35)).await;
        yield_now().await;
        assert!(
            drop_rx.try_recv().is_err(),
            "carrier must still respect 100ms deadline at 95ms"
        );

        advance(Duration::from_millis(10)).await;
        timeout(Duration::from_millis(1), &mut drop_rx)
            .await
            .expect("recv-branch drain must expire at the original 100ms deadline")
            .unwrap();
        assert_eq!(writes_completed.load(Ordering::SeqCst), 3);
    }
}
