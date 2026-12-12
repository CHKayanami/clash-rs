use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun"))]
use std::mem::MaybeUninit;
use futures::{Stream, stream::FuturesUnordered};
use tokio::{sync::{mpsc, oneshot}, time::{Instant, Sleep, sleep}};
#[cfg(feature = "tun")]
use tokio::time::sleep_until;
#[cfg(feature = "tun")]
use std::slice::from_mut;
use tracing::warn;

use crate::{proxy::datagram::{UdpPacket, batch::MAX_BATCH_PACKETS}, session::SocksAddr};
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun"))]
use crate::proxy::direct::recv::BorrowedPacket;
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun"))]
use super::direct::BorrowedUdpReply;
use super::{AssociationConfig, Registration, Outgoing, flow::FlowState, traffic::UdpTraffic, peer::PeerTable};

const CONTROL_BUDGET: usize = 32;

struct ClosingFlow {
    id: u64,
    rx: oneshot::Receiver<()>,
}

impl Future for ClosingFlow {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.rx).poll(cx) {
            Poll::Ready(_) => Poll::Ready(self.id),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub(super) struct AssociationState {
    commands: mpsc::Receiver<Registration>,
    flows: HashMap<u64, Arc<FlowState>>,
    peers: PeerTable,
    closing: FuturesUnordered<ClosingFlow>,
    sending: VecDeque<(Arc<FlowState>, usize)>,
    last_sender: Option<Arc<FlowState>>,
    selected_peer_owner: Option<u64>,
    source: SocketAddr,
    allow_quic: Arc<AtomicBool>,
    traffic: UdpTraffic,
    // Reply address projection, not a peer-admission filter.
    force_source: Option<SocksAddr>,
    user: Option<Arc<str>>,
    native: bool,
    timeout: Duration,
    last_active: Instant,
    timer: Pin<Box<Sleep>>,
}

impl AssociationState {
    pub(super) fn new(commands: mpsc::Receiver<Registration>, config: &AssociationConfig,
        source: SocketAddr, user: Option<Arc<str>>, force_source: Option<SocksAddr>, native: bool,
    ) -> Self {
        Self {
            commands, flows: HashMap::new(), peers: PeerTable::default(),
            closing: FuturesUnordered::new(), sending: VecDeque::with_capacity(MAX_BATCH_PACKETS + 1),
            last_sender: None, selected_peer_owner: None,
            source, allow_quic: config.allow_quic.clone(),
            traffic: UdpTraffic::new(config.manager.clone(), user.as_ref()), force_source, user, native,
            timeout: config.timeout, last_active: Instant::now(), timer: Box::pin(sleep(config.timeout)),
        }
    }

    #[cfg(feature = "tun")]
    pub(super) fn rebind_timer(&mut self) {
        self.timer = Box::pin(sleep_until(self.last_active + self.timeout));
    }

    // A run shares the physical peer, projected source and accounting owner.
    fn map_run(
        &self, packets: &mut [UdpPacket], now: Instant, allow_quic: bool,
    ) -> (usize, bool) {
        let (first, rest) = packets.split_first_mut().unwrap();
        let src = &mut first.src_addr;
        if let SocksAddr::Ip(addr) = src { addr.set_ip(addr.ip().to_canonical()); }
        // Unknown peers are admitted too. Count bytes even for filtered packets.
        let (owner, original) = self.peers.reply(src);
        if let Some(original) = self.force_source.as_ref().or(original) && src != original {
            *src = original.clone();
        }
        let admitted = allow_quic || src.port() != 443;
        if admitted {
            first.dst_addr = self.source.into();
            first.inbound_user = self.user.clone();
        }
        let mut bytes = first.data.len();
        for packet in rest {
            bytes += packet.data.len();
            if packet.src_addr != *src { packet.src_addr = src.clone(); }
            if admitted {
                packet.dst_addr = self.source.into();
                packet.inbound_user = self.user.clone();
            }
        }
        if let Some(flow) = owner.and_then(|id| self.flows.get(&id))
            .filter(|flow| !flow.is_closed())
        {
            flow.tracker.record_download(bytes);
            if admitted { flow.activity.record_at(now); }
        }
        (bytes, admitted)
    }

    pub(super) fn map_replies(&mut self, packets: &mut Vec<UdpPacket>, now: Instant) {
        if packets.is_empty() { return; }
        self.last_active = now;
        let allow_quic = self.allow_quic.load(Ordering::Relaxed);
        let mut total = 0;
        let mut filtered = false;
        for run in packets.chunk_by_mut(|a, b| a.src_addr == b.src_addr) {
            let (bytes, admitted) = self.map_run(run, now, allow_quic);
            total += bytes;
            filtered |= !admitted;
        }
        self.traffic.push_download(total);
        if filtered { packets.retain(|packet| packet.src_addr.port() != 443); }
    }

    #[cfg(feature = "tun")]
    pub(super) fn map_received(&mut self, packet: &mut UdpPacket, now: Instant) -> bool {
        self.last_active = now;
        let (bytes, admitted) = self.map_run(from_mut(packet), now, self.allow_quic.load(Ordering::Relaxed));
        self.traffic.push_download(bytes);
        admitted
    }

    #[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun"))]
    pub(super) fn map_received_batch<'a>(
        &mut self,
        packets: &[BorrowedPacket<'a>],
        now: Instant,
        out: &mut [MaybeUninit<BorrowedUdpReply<'a>>],
        orig_indices: &mut [usize],
    ) -> (usize, usize) {
        if packets.is_empty() {
            return (0, 0);
        }
        assert!(out.len() >= packets.len() && orig_indices.len() >= packets.len());
        self.last_active = now;
        let allow_quic = self.allow_quic.load(Ordering::Relaxed);
        let mut last_peer: Option<SocketAddr> = None;
        let mut last_mapped_src: Option<SocketAddr> = None;
        let mut last_flow_id: Option<u64> = None;
        let mut run_bytes = 0usize;
        let mut run_admitted = false;
        let mut total_bytes = 0usize;
        let mut mapped_count = 0usize;

        let flush_flow = |flows: &HashMap<u64, Arc<FlowState>>, flow_id: Option<u64>, bytes: usize, admitted: bool| {
            if let Some(flow) = flow_id.and_then(|id| flows.get(&id)).filter(|flow| !flow.is_closed()) {
                if bytes > 0 {
                    flow.tracker.record_download(bytes);
                }
                if admitted {
                    flow.activity.record_at(now);
                }
            }
        };

        for (idx, pkt) in packets.iter().enumerate() {
            let mut peer = pkt.peer;
            peer.set_ip(peer.ip().to_canonical());
            let len = pkt.data.len();
            total_bytes += len;
            if last_peer == Some(peer) {
                run_bytes += len;
            } else {
                flush_flow(&self.flows, last_flow_id, run_bytes, run_admitted);
                let mut src = SocksAddr::Ip(peer);
                let (owner, original) = self.peers.reply(&src);
                if let Some(original) = self.force_source.as_ref().or(original)
                    && src != *original
                {
                    src = original.clone();
                }
                let admitted = allow_quic || src.port() != 443;
                let mapped_src = if admitted {
                    match src {
                        SocksAddr::Ip(addr) => Some(addr),
                        SocksAddr::Domain(..) => None,
                    }
                } else {
                    None
                };
                last_peer = Some(peer);
                last_mapped_src = mapped_src;
                last_flow_id = owner;
                run_bytes = len;
                run_admitted = admitted;
            }
            if let Some(src) = last_mapped_src {
                out[mapped_count].write(BorrowedUdpReply {
                    src,
                    dst: self.source,
                    payload: pkt.data,
                    size: pkt.size,
                });
                orig_indices[mapped_count] = idx;
                mapped_count += 1;
            }
        }
        flush_flow(&self.flows, last_flow_id, run_bytes, run_admitted);
        self.traffic.push_download(total_bytes);
        (mapped_count, total_bytes)
    }

    #[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun"))]
    pub(super) fn user(&self) -> Option<&Arc<str>> {
        self.user.as_ref()
    }

    fn remove(&mut self, id: u64) {
        if let Some(flow) = self.flows.remove(&id) {
            flow.close();
            self.last_sender = None;
            self.selected_peer_owner = None;
            self.peers.remove(&flow, &self.flows);
        }
    }

    fn register(&mut self, state: Arc<FlowState>, close_rx: oneshot::Receiver<()>) -> io::Result<()> {
        self.peers.register(&state)?;
        self.last_sender = None;
        self.selected_peer_owner = None;
        let id = state.id;
        self.flows.insert(id, state);
        self.closing.push(ClosingFlow { id, rx: close_rx });
        Ok(())
    }
}

impl Drop for AssociationState {
    fn drop(&mut self) {
        for flow in self.flows.values() { flow.close(); }
        for (flow, _) in &self.sending { flow.close(); }
    }
}

impl AssociationState {
    fn poll_closing(&mut self, cx: &mut Context<'_>) {
        for index in 0..CONTROL_BUDGET {
            match Pin::new(&mut self.closing).poll_next(cx) {
                Poll::Ready(Some(id)) => {
                    self.remove(id);
                    if index + 1 == CONTROL_BUDGET {
                        cx.waker().wake_by_ref();
                    }
                }
                _ => break,
            }
        }
    }

    pub(super) fn poll_control(&mut self, cx: &mut Context<'_>) -> bool {
        if self.timer.as_mut().poll(cx).is_ready() {
            let deadline = self.last_active + self.timeout;
            if deadline <= Instant::now() { return false; }
            self.timer.as_mut().reset(deadline);
            let _ = self.timer.as_mut().poll(cx);
        }
        self.poll_closing(cx);
        let mut added = false;
        let mut exhausted = true;
        for _ in 0..CONTROL_BUDGET {
            match self.commands.poll_recv(cx) {
                Poll::Ready(Some(Registration { state, close_rx, reply })) => {
                    let id = state.id;
                    let result = self.register(state, close_rx);
                    if result.is_ok() {
                        added = true;
                    }
                    if reply.send(result).is_err() {
                        self.remove(id);
                    }
                }
                _ => {
                    exhausted = false;
                    break;
                }
            }
        }
        if added {
            // Subscribe newly pushed ClosingFlow futures in the same poll cycle.
            self.poll_closing(cx);
        }
        if exhausted {
            cx.waker().wake_by_ref();
        }
        true
    }

    fn select_flow(&mut self, id: u64) -> bool {
        if !self.last_sender.as_ref().is_some_and(|flow| flow.id == id) {
            self.last_sender = self.flows.get(&id).cloned();
        }
        let Some(flow) = self.last_sender.as_ref() else { return false; };
        if flow.is_closed() { self.remove(id); return false; }
        true
    }

    #[cfg(feature = "tun")]
    pub(super) fn direct_flow(&mut self, id: u64, now: Instant) -> Option<Arc<FlowState>> {
        if !self.select_flow(id) { return None; }
        self.last_active = now;
        self.last_sender.clone()
    }

    #[cfg(feature = "tun")]
    pub(super) fn sent_direct(&mut self, flow: &FlowState, bytes: usize, now: Instant) {
        self.last_active = now;
        self.traffic.push_upload(bytes);
        if !flow.is_closed() && self.selected_peer_owner != Some(flow.id) {
            self.peers.select_sender(flow);
            self.selected_peer_owner = Some(flow.id);
        }
        flow.tracker.record_upload(bytes);
    }

    fn queue_sending(sending: &mut VecDeque<(Arc<FlowState>, usize)>, flow: &Arc<FlowState>) {
        if let Some((previous, count)) = sending.back_mut() && previous.id == flow.id {
            *count += 1;
        } else { sending.push_back((flow.clone(), 1)); }
    }

    #[cfg(feature = "tun")]
    pub(super) fn retain_direct(&mut self, flow: &Arc<FlowState>, now: Instant) {
        // This owner passed admission before the syscall. New cold packets or
        // concurrent flow closure cannot revoke an already submitted suffix.
        Self::queue_sending(&mut self.sending, flow);
        self.last_active = now;
    }

    pub(super) fn outgoing(&mut self, outgoing: Outgoing, now: Instant) -> Option<UdpPacket> {
        if !self.select_flow(outgoing.id) { return None; }
        let flow = self.last_sender.as_ref().unwrap();
        let mut packet = outgoing.packet;
        if packet.dst_addr != flow.target { packet.dst_addr = flow.target.clone(); }
        Self::queue_sending(&mut self.sending, flow);
        self.last_active = now;
        Some(packet)
    }

    #[cfg(feature = "tun")]
    pub(super) fn sent_part(&mut self, len: usize, now: Instant) {
        let (flow, _) = self.sending.front().expect("queued UDP flow completion");
        self.last_active = now;
        self.traffic.push_upload(len);
        if !flow.is_closed() && self.selected_peer_owner != Some(flow.id) {
            self.peers.select_sender(flow);
            self.selected_peer_owner = Some(flow.id);
        }
        flow.tracker.record_upload(len);
    }
    pub(super) fn sent_batch(&mut self, lengths: impl IntoIterator<Item = usize>, now: Instant) {
        let mut lengths = lengths.into_iter().peekable();
        let mut total = 0;
        while lengths.peek().is_some() {
            let emptied = {
                let (flow, remaining) = self.sending.front_mut().expect("queued UDP flow completion");
                let mut bytes = 0;
                while *remaining > 0 {
                    let Some(length) = lengths.next() else { break; };
                    bytes += length;
                    *remaining -= 1;
                }
                self.last_active = now;
                total += bytes;
                if !flow.is_closed() && self.selected_peer_owner != Some(flow.id) {
                    self.peers.select_sender(flow);
                    self.selected_peer_owner = Some(flow.id);
                }
                flow.tracker.record_upload(bytes);
                *remaining == 0
            };
            if emptied { self.sending.pop_front(); }
        }
        if total != 0 { self.traffic.push_upload(total); }
    }
    pub(super) fn finish_send(&mut self) {
        let (_, remaining) = self.sending.front_mut().expect("queued UDP flow completion");
        *remaining -= 1;
        if *remaining == 0 { self.sending.pop_front(); }
    }
    pub(super) fn send_error(&mut self, error: io::Error) -> bool {
        warn!("UDP association send failed: {error}");
        self.native || matches!(error.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData)
    }
    pub(super) fn failed(&mut self, error: io::Error) -> bool {
        let keep = self.send_error(error);
        self.finish_send();
        keep
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Semaphore;
    use crate::{app::dispatcher::{Manager, TrackGuard, TrackerInfo}, session::Session};
    use super::super::{flow::ReplyActivity, super::replies};

    #[tokio::test]
    async fn partial_batch_and_failed_datagram_keep_completion_owners_aligned() {
        let manager = Manager::new();
        let (events, _events) = mpsc::unbounded_channel();
        let flow = |id| {
            let sess = Session::default();
            Arc::new(FlowState { id, source: "192.0.2.1:1234".parse().unwrap(),
                original: "192.0.2.2:4321".parse::<SocketAddr>().unwrap().into(),
                target: "192.0.2.2:4321".parse::<SocketAddr>().unwrap().into(), aliases: Vec::new(),
                tracker: Arc::new(TrackerInfo::new(&sess, None)), activity: Arc::new(ReplyActivity::new()),
                events: events.clone(), _guard: TrackGuard::new(id, manager.clone()) })
        };
        let a = flow(1);
        let b = flow(2);
        let (sender, _receiver) = replies::channel(16);
        let config = AssociationConfig { replies: sender.into(), #[cfg(feature = "tun")] direct: None, closed_flows: events,
            manager: manager.clone(), allow_quic: Arc::new(AtomicBool::new(true)),
            timeout: Duration::from_secs(60), capacity: Arc::new(Semaphore::new(1)) };
        let (_commands, commands) = mpsc::channel(1);
        let mut state = AssociationState::new(commands, &config, a.source, None, None, true);
        state.sending.extend([(a.clone(), 3), (b.clone(), 2), (a.clone(), 1)]);
        state.sent_batch([4, 5], Instant::now());
        assert_eq!(a.tracker.upload_total(), 9);
        assert_eq!(state.sending.front().unwrap().1, 1);
        assert!(state.failed(io::Error::from(io::ErrorKind::InvalidInput)));
        state.sent_batch([6, 7, 8], Instant::now());
        assert_eq!(a.tracker.upload_total(), 17);
        assert_eq!(b.tracker.upload_total(), 13);
        assert!(state.sending.is_empty());
        assert_eq!(manager.traffic_summary().2, 30);
    }

    #[tokio::test]
    async fn map_replies_accounts_before_filtering_and_preserves_fullcone() {
        check_replies(false);
    }

    #[cfg(all(feature = "tun", any(target_os = "linux", target_os = "android")))]
    #[tokio::test]
    async fn map_received_batch_merges_consecutive_peer_accounting_and_preserves_fullcone() {
        check_replies(true);
    }

    fn check_replies(borrowed: bool) {
        let manager = Manager::new();
        let (events, _events) = mpsc::unbounded_channel();
        let client: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let real_peer: SocketAddr = "198.51.100.10:5000".parse().unwrap();
        let fake_ip: SocketAddr = "198.18.0.5:5000".parse().unwrap();
        let unknown_peer: SocketAddr = "203.0.113.9:8000".parse().unwrap();
        let quic_peer: SocketAddr = "198.51.100.11:443".parse().unwrap();

        let make_flow = |id, original: SocketAddr, target: SocketAddr| {
            let sess = Session::default();
            Arc::new(FlowState {
                id,
                source: client,
                original: original.into(),
                target: target.into(),
                aliases: vec![target.into()],
                tracker: Arc::new(TrackerInfo::new(&sess, None)),
                activity: Arc::new(ReplyActivity::new()),
                events: events.clone(),
                _guard: TrackGuard::new(id, manager.clone()),
            })
        };
        let registered = make_flow(1, fake_ip, real_peer);
        let quic_flow = make_flow(2, quic_peer, quic_peer);

        let allow_quic = Arc::new(AtomicBool::new(false));
        let (sender, _receiver) = replies::channel(16);
        let config = AssociationConfig {
            replies: sender.into(),
            #[cfg(feature = "tun")]
            direct: None,
            closed_flows: events,
            manager: manager.clone(),
            allow_quic: allow_quic.clone(),
            timeout: Duration::from_secs(60),
            capacity: Arc::new(Semaphore::new(1)),
        };
        let (_commands, commands) = mpsc::channel(1);
        let mut state = AssociationState::new(commands, &config, client, None, None, true);
        let (_tx1, rx1) = oneshot::channel();
        let (_tx2, rx2) = oneshot::channel();
        state.register(registered.clone(), rx1).unwrap();
        state.register(quic_flow.clone(), rx2).unwrap();

        let now = Instant::now();
        let later = now + Duration::from_millis(1);
        if !borrowed {
            let packet = |peer: SocketAddr, len| UdpPacket {
                src_addr: peer.into(), data: vec![0; len].into(), ..Default::default()
            };
            let mut packets = vec![
                packet(real_peer, 3), packet(real_peer, 4), packet(unknown_peer, 2),
                packet(quic_peer, 5), packet(real_peer, 1),
            ];
            state.map_replies(&mut packets, now);
            assert_eq!(packets.len(), 4);
            for (reply, peer) in packets.iter().zip([fake_ip, fake_ip, unknown_peer, fake_ip]) {
                assert_eq!(reply.src_addr, SocksAddr::Ip(peer));
                assert_eq!(reply.dst_addr, SocksAddr::Ip(client));
            }
            assert_eq!(registered.activity.latest(), Some(now));
            packets.clear();
            packets.push(packet(real_peer, 0));
            state.map_replies(&mut packets, later);
            assert_eq!(packets.len(), 1);
        }
        #[cfg(all(feature = "tun", any(target_os = "linux", target_os = "android")))]
        if borrowed {
            let packets = [
                BorrowedPacket { data: b"aaa", peer: real_peer, size: None },
                BorrowedPacket { data: b"bbbb", peer: real_peer, size: None },
                BorrowedPacket { data: b"cc", peer: unknown_peer, size: None },
                BorrowedPacket { data: b"ddddd", peer: quic_peer, size: None },
                BorrowedPacket { data: b"e", peer: real_peer, size: None },
            ];
            let mut out = [const { MaybeUninit::<BorrowedUdpReply<'_>>::uninit() }; 8];
            let mut indices = [0usize; 8];
            let (count, total_bytes) = state.map_received_batch(&packets, now, &mut out, &mut indices);
            assert_eq!(total_bytes, 3 + 4 + 2 + 5 + 1);
            assert_eq!(count, 4);
            assert_eq!(&indices[..count], &[0, 1, 2, 4]);

            // SAFETY: `map_received_batch` initialized `out[..count]`.
            let replies = unsafe {
                std::slice::from_raw_parts(out.as_ptr().cast::<BorrowedUdpReply<'_>>(), count)
            };
            assert_eq!(replies[0].src, fake_ip);
            assert_eq!(replies[1].src, fake_ip);
            assert_eq!(replies[2].src, unknown_peer);
            assert_eq!(replies[3].src, fake_ip);
            assert!(replies.iter().all(|r| r.dst == client));

            let empty_reply = [BorrowedPacket { data: b"", peer: real_peer, size: None }];
            assert_eq!(state.map_received_batch(&empty_reply, later, &mut out, &mut indices), (1, 0));
        }
        assert_eq!(manager.traffic_summary().3, 15);
        assert_eq!(registered.tracker.download_total(), 8);
        assert_eq!(registered.activity.latest(), Some(later));
        assert_eq!(quic_flow.tracker.download_total(), 5);
        assert!(quic_flow.activity.latest().is_none());
    }
}
