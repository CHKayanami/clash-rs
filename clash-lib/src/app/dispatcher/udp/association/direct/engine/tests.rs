use super::*;
use std::{net::SocketAddr, sync::{Weak, atomic::{AtomicBool, AtomicUsize, Ordering}}, time::Duration};
use futures::{task::noop_waker};
use tokio::{net::UdpSocket, sync::{Semaphore, oneshot}, time::timeout};
use crate::{app::dispatcher::Manager, proxy::{AnyOutboundDatagram, direct::native::NativeDatagram, datagram::batch::MAX_BATCH_PACKETS}};
use super::super::super::{AssociationConfig, DirectLifetime, Outgoing, WorkerGuard, state::AssociationState, task::{DirectStatus, Task}};
use super::super::super::super::replies;

struct Fixture {
    sender: Sender,
    engine: Engine,
    manager: Arc<Manager>,
    cold: Vec<mpsc::Sender<Outgoing>>,
    tasks: Vec<Task>,
    polled: Arc<AtomicUsize>,
}
impl Fixture {
    fn new() -> Self {
        let (sender, engine) = channel(None);
        Self { sender, engine, manager: Manager::new(), cold: Vec::new(), tasks: Vec::new(), polled: Arc::new(AtomicUsize::new(0)) }
    }
    fn schedule_local(&mut self, id: u64) {
        let key = self.engine.entries[&id].ready.key;
        let entry = self.engine.entries.get_mut(key).unwrap();
        entry.schedule_local(&mut self.engine.local);
    }

    async fn socket(&mut self, id: u64) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let (outgoing, cold) = mpsc::channel(64);
        let (_control, commands) = mpsc::channel(64);
        let (reply, _replies) = replies::channel(64);
        let (events, _events) = mpsc::unbounded_channel();
        let capacity = Arc::new(Semaphore::new(1));
        let config = AssociationConfig { replies: reply.into(), direct: None, closed_flows: events,
            manager: self.manager.clone(), allow_quic: Arc::new(AtomicBool::new(true)),
            timeout: Duration::from_secs(60), capacity: capacity.clone() };
        let state = AssociationState::new(commands, &config, "192.0.2.2:1234".parse().unwrap(), None, None, true);
        let (task, owner) = Task::owned();
        let cancel = owner.cancel.clone();
        let (close, closed) = oneshot::channel();
        let guard = self.manager.register_udp_association(id, close);
        let mut closed = Box::pin(async move { tokio::select! { _ = cancel.cancelled() => {}, _ = closed => {} } });
        let polled = self.polled.clone();
        let closed = Box::pin(poll_fn(move |cx| { polled.fetch_add(1, Ordering::Relaxed); closed.as_mut().poll(cx) }));
        let datagram = AnyOutboundDatagram::new(Box::new(NativeDatagram::new(socket).unwrap()));
        let lifetime = DirectLifetime { _permit: capacity.acquire_owned().await.unwrap(), _guard: guard,
            _cleanup: WorkerGuard(Weak::new(), id), _owner: owner };
        self.sender.install(Session::new(id, datagram, state, cold, closed, lifetime, false)).unwrap();
        self.cold.push(outgoing); self.tasks.push(task);
        address
    }

    #[cfg(target_os = "linux")]
    async fn ready_flows<const N: usize>(&mut self, packets: usize) {
        let mut addresses = Vec::with_capacity(N);
        for id in 1..=N {
            addresses.push(self.socket(id as u64).await);
        }
        let waker = noop_waker();
        self.engine.poll(&mut Context::from_waker(&waker), Instant::now());
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (flow, address) in addresses.into_iter().enumerate() {
            for _ in 0..packets {
                peer.send_to(&[flow as u8; 1472], address).await.unwrap();
            }
        }
        // Generation advances before enqueue. Wait for all N distinct entries
        // and leave the first refill to poll_with_output.
        timeout(Duration::from_secs(2), poll_fn(|cx| {
            self.engine.ready.waker.register(cx.waker());
            if self.engine.ready.len() == N {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })).await.unwrap();
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn borrowed_output_rotates_four_busy_flows_after_one_batch_each() {
    let mut fixture = Fixture::new();
    fixture.ready_flows::<4>(20).await;
    let mut sent = [0; 4];
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(!fixture.engine.received_in_pass());
    // The initial receive budget is eight. All four sockets must run before
    // any one of them consumes its second batch, without a new external wake.
    for expected in [8, 20] {
        let mut visited = [false; 4];
        assert!(fixture.engine.poll_with_output(&mut cx, Instant::now(), &mut |replies| {
            let flow = usize::from(replies[0].payload[0]);
            assert!(!visited[flow]);
            visited[flow] = true;
            sent[flow] += replies.len();
            Ok(replies.len())
        }));
        assert_eq!(sent, [expected; 4]);
        assert!(fixture.engine.received_in_pass());
        assert!(!fixture.engine.has_reply());
    }
    fixture.engine.poll(&mut cx, Instant::now());
    assert!(!fixture.engine.received_in_pass());
    assert!(!fixture.engine.needs_poll());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn partial_borrowed_write_queues_only_its_suffix_and_defers_other_flows() {
    let mut fixture = Fixture::new();
    fixture.ready_flows::<4>(4).await;
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut first = None;
    assert!(fixture.engine.poll_with_output(&mut cx, Instant::now(), &mut |replies| {
        assert!(first.replace(replies[0].payload[0]).is_none());
        assert_eq!(replies.len(), 4);
        Ok(1)
    }));
    assert_eq!(fixture.engine.pending_frames, 3);
    assert_eq!(fixture.engine.blocked.len(), 3);
    for _ in 0..3 {
        let reply = fixture.engine.take_reply().unwrap();
        assert_eq!(Some(reply.group.packet.data[0]), first);
    }
    assert!(!fixture.engine.has_reply());

    let mut sent = [0; 4];
    fixture.engine.poll_with_output(&mut cx, Instant::now(), &mut |replies| {
        for reply in replies {
            sent[usize::from(reply.payload[0])] += 1;
        }
        Ok(replies.len())
    });
    let mut expected = [4; 4];
    expected[usize::from(first.unwrap())] = 0;
    assert_eq!(sent, expected);
    assert!(!fixture.engine.has_reply());
}

#[tokio::test]
async fn busy_direct_io_leaves_the_parent_budget_available_for_tun_output() {
    let mut fixture = Fixture::new();
    let address = fixture.socket(1).await;
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for _ in 0..32 { peer.send_to(&[0x5a; 512], address).await.unwrap(); }
    let (ready, mut output) = mpsc::channel(1);
    ready.try_send(1u8).unwrap();
    tokio::spawn(async move {
        timeout(Duration::from_secs(2), poll_fn(|cx| {
            fixture.engine.poll(cx, Instant::now());
            if fixture.engine.pending_frames == 0 { return Poll::Pending; }
            assert!(tokio::task::coop::has_budget_remaining());
            assert_eq!(output.poll_recv(cx), Poll::Ready(Some(1)));
            assert!(fixture.engine.pending_frames <= MAX_BATCH_PACKETS);
            let group = fixture.engine.take_reply().unwrap().group;
            assert_eq!(group.packet.data.as_ref(), &[0x5a; 512]);
            assert_eq!(group.packet.dst_addr.to_string(), "192.0.2.2:1234");
            Poll::Ready(())
        })).await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn reply_backpressure_is_bounded_and_cancellation_releases_paused_owners() {
    let mut fixture = Fixture::new();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Each session retains one native receive batch. Its initial size is
    // adaptive on Linux, so populate sessions until the real watermark fills.
    timeout(Duration::from_secs(2), async {
        let mut id = 1;
        while fixture.engine.pending_frames < PENDING_FRAMES {
            let address = fixture.socket(id).await;
            for _ in 0..MAX_BATCH_PACKETS { peer.send_to(&[0x5a; 64], address).await.unwrap(); }
            poll_fn(|cx| {
                fixture.engine.poll(cx, Instant::now());
                if fixture.engine.entries[&id].session.replies.is_empty() { return Poll::Pending; }
                Poll::Ready(())
            }).await;
            id += 1;
        }
        // Install another ready socket after filling the watermark. It must
        // be paused rather than consuming more receive storage.
        let address = fixture.socket(id).await;
        peer.send_to(&[0x5a; 64], address).await.unwrap();
        poll_fn(|cx| {
            fixture.engine.poll(cx, Instant::now());
            if !fixture.engine.blocked.iter().any(|key| key.id == id) { return Poll::Pending; }
            Poll::Ready(())
        }).await;
    }).await.unwrap();
    assert_eq!(fixture.engine.pending_frames, PENDING_FRAMES);
    assert!(fixture.engine.pending_bytes <= PENDING_BYTES);
    assert!(!fixture.engine.blocked.is_empty() || !fixture.engine.ready.is_empty() || !fixture.engine.local.is_empty());
    for task in &fixture.tasks { task.abort(); }
    timeout(Duration::from_secs(2), poll_fn(|cx| {
        fixture.engine.poll(cx, Instant::now());
        if fixture.engine.entries.len() != 0 { cx.waker().wake_by_ref(); return Poll::Pending; }
        Poll::Ready(())
    })).await.unwrap();
    assert_eq!(fixture.engine.pending_frames, 0);
    assert_eq!(fixture.engine.pending_bytes, 0);
    assert!(fixture.engine.take_reply().is_none());
    assert!(fixture.engine.outputs.is_empty());
    assert!(fixture.engine.blocked.is_empty());
    assert!(fixture.tasks.iter().all(Task::is_finished));
}

#[test]
fn an_idle_engine_arms_events_without_consuming_work_or_spinning() {
    let (_sender, mut engine) = channel(None);
    let wake = noop_waker();
    let mut cx = Context::from_waker(&wake);
    for _ in 0..8 { assert!(!engine.poll(&mut cx, Instant::now())); }
}

#[tokio::test]
async fn replies_keep_one_native_batch_contiguous_then_rotate_to_the_next_flow() {
    let mut fixture = Fixture::new();
    let first = fixture.socket(1).await;
    let second = fixture.socket(2).await;
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (address, marker) in [(first, 1u8), (second, 2u8)] {
        for _ in 0..MAX_BATCH_PACKETS { peer.send_to(&[marker; 64], address).await.unwrap(); }
    }
    timeout(Duration::from_secs(2), poll_fn(|cx| {
        fixture.engine.poll(cx, Instant::now());
        if fixture.engine.outputs.len() < 2 { return Poll::Pending; }
        Poll::Ready(())
    })).await.unwrap();
    let first_id = fixture.engine.outputs.front().unwrap().id;
    let first_count = fixture.engine.entries[&first_id].session.replies.len().min(MAX_BATCH_PACKETS);
    assert!(first_count > 0);
    let first = fixture.engine.take_reply().unwrap().group.packet.data[0];
    for _ in 1..first_count {
        assert_eq!(fixture.engine.take_reply().unwrap().group.packet.data[0], first);
    }
    let second_id = fixture.engine.outputs.front().unwrap().id;
    assert_ne!(first_id, second_id);
    let second_count = fixture.engine.entries[&second_id].session.replies.len().min(MAX_BATCH_PACKETS);
    assert!(second_count > 0);
    for _ in 0..second_count {
        assert_ne!(fixture.engine.take_reply().unwrap().group.packet.data[0], first);
    }
    assert!(fixture.engine.take_reply().is_none());
}

#[test]
fn external_wakes_notify_on_each_distinct_enqueue() {
    use std::task::{Wake, Waker};

    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
    }

    let queue = Arc::new(Queue::default());
    let hits = Arc::new(Counter(AtomicUsize::new(0)));
    let waker = Waker::from(hits.clone());
    let first = Ready::new(EntryKey { slot: 0, id: 1 }, &queue);
    let second = Ready::new(EntryKey { slot: 1, id: 2 }, &queue);
    queue.waker.register(&waker);
    first.schedule();
    assert_eq!(hits.0.load(Ordering::Relaxed), 1);
    queue.waker.register(&waker);
    second.schedule();
    assert_eq!(hits.0.load(Ordering::Relaxed), 2);
    assert_eq!(queue.len(), 2);

    let mut external = VecDeque::new();
    queue.refill(&mut external);
    assert_eq!(external.len(), 2);
    external.pop_front().unwrap().mark_dequeued();
    queue.waker.register(&waker);
    first.schedule();
    assert_eq!(hits.0.load(Ordering::Relaxed), 3);
    queue.waker.register(&waker);
    second.schedule();
    assert_eq!(hits.0.load(Ordering::Relaxed), 3);
    assert_eq!(second.generation(), 2);
    assert_eq!(external.front().unwrap().key, second.key);
}

#[tokio::test]
async fn external_backlog_precedes_new_wakes_across_passes() {
    let (_sender, mut engine) = channel(None);
    let wake = noop_waker();
    let mut cx = Context::from_waker(&wake);
    // Stale entries consume visits without generating any new socket events.
    for slot in 0..ASSOCIATIONS {
        Ready::new(EntryKey { slot, id: slot as u64 }, &engine.ready).schedule();
    }
    let tail = Ready::new(EntryKey { slot: ASSOCIATIONS, id: 100 }, &engine.ready);
    tail.schedule();
    engine.poll(&mut cx, Instant::now());
    assert_eq!(engine.external.len(), 1);
    assert!(engine.ready.is_empty());
    assert!(engine.needs_poll());

    tail.schedule();
    assert_eq!(tail.generation(), 2);
    assert!(engine.ready.is_empty());
    let next = Ready::new(EntryKey { slot: 0, id: 101 }, &engine.ready);
    next.schedule();
    engine.poll(&mut cx, Instant::now());
    assert!(engine.external.is_empty());
    assert!(!engine.ready.is_empty());
    assert!(engine.needs_poll());
    engine.poll(&mut cx, Instant::now());
    assert!(!engine.needs_poll());
}

#[tokio::test]
async fn local_service_covers_an_already_queued_external_event() {
    let mut fixture = Fixture::new(); fixture.socket(1).await;
    let wake = noop_waker(); let mut cx = Context::from_waker(&wake);
    fixture.engine.poll(&mut cx, Instant::now());
    fixture.polled.store(0, Ordering::Relaxed);
    fixture.engine.entries[&1].ready.schedule();
    fixture.schedule_local(1);
    fixture.engine.poll(&mut cx, Instant::now());
    assert_eq!(fixture.polled.load(Ordering::Relaxed), 1);
    assert!(fixture.engine.local.is_empty());
    assert!(fixture.engine.external.is_empty());
    assert!(fixture.engine.ready.is_empty());
}

#[tokio::test]
async fn recycled_slot_rejects_the_previous_association() {
    let mut fixture = Fixture::new(); fixture.socket(1).await;
    let wake = noop_waker(); let mut cx = Context::from_waker(&wake);
    fixture.engine.poll(&mut cx, Instant::now());
    let direct = fixture.engine.entries[&1].session.direct.clone();
    let old = fixture.engine.entries[&1].ready.key;
    assert_eq!(direct.status(), DirectStatus::Active(old.slot));
    fixture.engine.entries[&1].ready.schedule();
    fixture.schedule_local(1);
    fixture.engine.remove(old);
    assert_eq!(direct.status(), DirectStatus::Finished);
    fixture.socket(2).await;
    fixture.engine.poll(&mut cx, Instant::now());
    let current = fixture.engine.entries[&2].ready.key;
    assert_eq!(current.slot, old.slot);
    assert!(!fixture.engine.entries.contains(old));
    assert!(fixture.engine.entries.contains(current));
    assert!(fixture.engine.entries.get_mut(old).is_none());
    assert!(fixture.engine.entries.remove(old).is_none());
    assert!(fixture.engine.entries.get_mut(current).is_some());
}

#[tokio::test]
async fn control_is_rechecked_only_after_a_new_event() {
    let mut fixture = Fixture::new(); fixture.socket(1).await;
    let wake = noop_waker(); let mut cx = Context::from_waker(&wake);
    fixture.engine.poll(&mut cx, Instant::now());
    fixture.polled.store(0, Ordering::Relaxed);
    fixture.schedule_local(1);
    fixture.engine.poll(&mut cx, Instant::now());
    assert_eq!(fixture.polled.load(Ordering::Relaxed), 0);
    fixture.engine.entries[&1].ready.schedule();
    fixture.engine.poll(&mut cx, Instant::now());
    assert_eq!(fixture.polled.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn remove_skips_stale_output_and_local_entries_without_scanning() {
    let mut fixture = Fixture::new();
    let address = fixture.socket(1).await;
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    peer.send_to(b"reply", address).await.unwrap();
    timeout(Duration::from_secs(2), poll_fn(|cx| {
        fixture.engine.poll(cx, Instant::now());
        if fixture.engine.pending_frames == 0 { return Poll::Pending; }
        Poll::Ready(())
    })).await.unwrap();
    fixture.schedule_local(1);
    fixture.engine.remove(fixture.engine.entries[&1].ready.key);
    assert!(!fixture.engine.outputs.is_empty());
    assert!(fixture.engine.take_reply().is_none());
    assert!(fixture.engine.outputs.is_empty());
    let wake = noop_waker();
    let mut cx = Context::from_waker(&wake);
    assert!(!fixture.engine.poll(&mut cx, Instant::now()));
    assert!(fixture.engine.local.is_empty());
}

#[tokio::test]
async fn blocked_queue_stays_bounded_during_churn_and_resumes_live_sessions() {
    let mut fixture = Fixture::new();
    let wake = noop_waker();
    let mut cx = Context::from_waker(&wake);
    fixture.engine.set_output_blocked(true);
    fixture.socket(1).await;
    for id in 2..=12 {
        fixture.socket(id).await;
        fixture.engine.poll(&mut cx, Instant::now());
        let key = fixture.engine.entries[&id].ready.key;
        assert!(fixture.engine.blocked.contains(&key));
        fixture.engine.remove(key);
        assert!(fixture.engine.blocked.len() <= 2);
        fixture.schedule_local(1);
    }
    let live = fixture.engine.entries[&1].ready.key;
    assert_eq!(fixture.engine.blocked.iter().filter(|&&key| key == live).count(), 1);
    fixture.engine.set_output_blocked(false);
    fixture.engine.poll(&mut cx, Instant::now());
    assert!(fixture.engine.blocked.is_empty());
    assert!(!fixture.engine.entries[&1].blocked_queued);
    assert!(fixture.engine.local.is_empty());
}

#[tokio::test]
async fn retained_uploads_are_compacted_once_per_wait_and_can_requeue() {
    let mut fixture = Fixture::new();
    fixture.socket(1).await;
    let wake = noop_waker();
    fixture.engine.poll(&mut Context::from_waker(&wake), Instant::now());
    let engine = &mut fixture.engine;
    let key = engine.entries[&1].ready.key;
    for _ in 0..2 {
        let slab = Bytes::from(vec![7; 4096]);
        let entry = engine.entries.get_mut(key).unwrap();
        entry.session.defer_upload(slab.slice(..64));
        entry.schedule_compact(&mut engine.compact, false);
        entry.schedule_compact(&mut engine.compact, false);
        assert_eq!(engine.compact, [key]);
        assert!(!slab.is_unique());
        engine.compact_pending();
        assert!(slab.is_unique());
        assert!(engine.compact.is_empty());
    }
}
