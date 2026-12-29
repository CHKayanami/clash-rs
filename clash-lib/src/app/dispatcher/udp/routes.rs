//! Route caches own leases, never protocol I/O or forwarding tasks.
use super::*;
use crate::app::dispatcher::{
    dispatcher_impl::apply_sniffed_domain, udp::association::FlowClosed,
};
#[cfg(feature = "tun")]
use crate::{app::net::subscribe_network_changes, session::Type};
use std::{
    hash::{Hash, Hasher, RandomState},
    mem::take,
    ops::ControlFlow::{Break, Continue},
    task::{Context, Poll},
};
use futures::future::poll_fn;
use crate::proxy::datagram::batch::MAX_BATCH_PACKETS;
use hashbrown::{Equivalent, HashMap as RouteMap, hash_map::Entry};
use tokio::sync::{mpsc, watch};
use tokio::task::consume_budget;
use tracing::{trace, warn};

#[derive(Clone, Copy)]
struct SessionLookup<'a> {
    source: SocketAddr,
    destination: &'a SocksAddr,
    user: Option<&'a str>,
}

impl Hash for SessionLookup<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.source, self.destination, self.user).hash(state);
    }
}

impl Equivalent<SessionKey> for SessionLookup<'_> {
    fn equivalent(&self, key: &SessionKey) -> bool {
        self.source == key.0 && self.destination == &key.1 && self.user == key.2.as_deref()
    }
}

struct UdpRoutes {
    sess: Session,
    ctx: UdpDispatchContext,
    sniffer: Option<ArcSniffer>,
    allow_quic: Arc<AtomicBool>,
    force_dns_mapping: bool,
    has_explicit_timeout: bool,
    timeout_duration: Duration,
    sessions: RouteMap<SessionKey, OutboundSession, RandomState>,
    connecting_sessions: RouteMap<SessionKey, ConnectingSession, RandomState>,
    pending_sniff_sessions: RouteMap<SessionKey, PendingSniffSession, RandomState>,
    delay_queue: DelayQueue<UdpQueueEvent>,
    session_established_tx: mpsc::Sender<EstablishOutcome>,
}

const PACKET_BATCH_TIME: Duration = Duration::from_millis(1);

pub(super) trait RouteInput {
    fn poll_batch(&mut self, cx: &mut Context<'_>) -> Poll<Option<()>>;
    // Dropping the iterator at the time budget must retain the unread suffix.
    fn packets(&mut self) -> impl Iterator<Item = UdpPacket>;
}

pub(super) async fn run(
    sess: Session, ctx: UdpDispatchContext, sniffer: Option<ArcSniffer>,
    allow_quic: Arc<AtomicBool>,
    mut incoming: impl RouteInput,
    mut closed: mpsc::UnboundedReceiver<FlowClosed>,
) {
    #[cfg(feature = "tun")]
    let mut network_changes: Option<watch::Receiver<u64>> =
        (sess.typ == Type::Tun).then(subscribe_network_changes);
    #[cfg(not(feature = "tun"))]
    let mut network_changes: Option<watch::Receiver<u64>> = None;
    let (session_established_tx, mut established) = mpsc::channel(64);
    let mut routes = UdpRoutes {
        force_dns_mapping: sniffer.as_ref().is_some_and(|s| s.config.force_dns_mapping),
        has_explicit_timeout: sess.udp_timeout.is_some(),
        timeout_duration: sess.udp_timeout.unwrap_or_else(|| Duration::from_secs(DEFAULT_UDP_SESSION_TIMEOUT_SECS)),
        sess, ctx, sniffer, allow_quic, session_established_tx,
        sessions: RouteMap::with_hasher(RandomState::new()),
        connecting_sessions: RouteMap::with_hasher(RandomState::new()),
        pending_sniff_sessions: RouteMap::with_hasher(RandomState::new()),
        delay_queue: DelayQueue::new(),
    };
    loop {
        tokio::select! {
            biased;
            _ = routes.ctx.replies.closed() => break,
            _ = async {
                network_changes.as_mut().expect("enabled TUN subscription").changed().await
            }, if network_changes.is_some() => {
                routes.reset_network();
            },
            Some(outcome) = established.recv() => routes.established(outcome),
            Some(closed) = closed.recv() => routes.closed(closed),
            Some(expired) = routes.delay_queue.next() => routes.expired(expired.into_inner()),
            result = poll_fn(|cx| incoming.poll_batch(cx)) => {
                if result.is_none() { break; }
                routes.batch(incoming.packets());
                consume_budget().await;
            }
        }
    }
}

impl UdpRoutes {
    fn batch(&mut self, packets: impl Iterator<Item = UdpPacket>) {
        let started = Instant::now();
        let mut now = started;
        for (index, packet) in packets.take(MAX_BATCH_PACKETS).enumerate() {
            self.packet(packet, now);
            if index % 4 == 3 {
                now = Instant::now();
                if now.saturating_duration_since(started) >= PACKET_BATCH_TIME {
                    break;
                }
            }
        }
    }

    fn reset_network(&mut self) {
        // Dropping leases closes old flows; dropping connecting tasks aborts
        // their establishment. Late results cannot resurrect removed entries.
        self.sessions.clear();
        self.connecting_sessions.clear();
        self.pending_sniff_sessions.clear();
        self.delay_queue.clear();
    }

    fn start_connecting(
        &mut self,
        session_key: SessionKey,
        sess: Session,
        packets: Vec<UdpPacket>,
        override_dest: bool,
    ) {
        if self.connecting_sessions.len() >= MAX_CONNECTING_SESSIONS {
            debug!(
                "too many UDP outbound connections in progress, dropping flow {} -> {}",
                sess.source, sess.destination
            );
            return;
        }
        let Ok(capacity_permit) = self.ctx.session_semaphore.clone().try_acquire_owned()
        else {
            debug!(
                "global UDP outbound session limit reached, dropping flow {} -> {}",
                sess.source, sess.destination
            );
            return;
        };

        let sess_id = sess.id;
        let delay_key = self.delay_queue.insert(
            UdpQueueEvent::Connecting(session_key.clone(), sess_id),
            CONNECTING_SESSION_TIMEOUT,
        );
        let establish_handle = spawn_establish_session(
            session_key.clone(),
            sess,
            override_dest,
            &self.ctx,
            &self.session_established_tx,
            capacity_permit,
        );

        self.connecting_sessions.insert(
            session_key,
            ConnectingSession {
                id: sess_id,
                delay_key,
                packets,
                establish_handle,
            },
        );
    }

    fn closed(&mut self, closed: FlowClosed) {
        let key = (closed.source, closed.original, closed.user);
        if let Entry::Occupied(entry) = self.sessions.entry(key)
            && entry.get().id == closed.id
        {
            self.delay_queue.remove(&entry.remove().delay_key);
        }
    }

    // Late results must never remove a newer attempt for the same route.
    fn take_connecting(
        &mut self, key: SessionKey, id: u64,
    ) -> Option<(SessionKey, ConnectingSession)> {
        match self.connecting_sessions.entry(key) {
            Entry::Occupied(entry) if entry.get().id == id => Some(entry.remove_entry()),
            _ => None,
        }
    }

    fn established(&mut self, outcome: EstablishOutcome) {
        match outcome {
            EstablishOutcome::Success(established, capacity_permit) => {
                let EstablishedSession { session_key, sess_id, dest, flow } = established;
                let Some((session_key, mut connecting)) =
                    self.take_connecting(session_key, sess_id)
                else {
                    return;
                };
                self.delay_queue.remove(&connecting.delay_key);
                let buffered_packets = take(&mut connecting.packets);

                if flow.is_closed() { return; }
                let initial_upload_count = (buffered_packets.len() as u32).max(1);
                for packet in buffered_packets {
                    let _ = forward_to_remote(&flow, packet, sess_id);
                }
                #[cfg(feature = "tun")]
                flow.enable_direct_upload();
                let is_short_flow = !self.has_explicit_timeout
                    && initial_upload_count <= 2
                    && is_short_flow_port(session_key.1.port());
                let initial_timeout = if is_short_flow {
                    SHORT_FLOW_INIT_TIMEOUT
                } else {
                    self.timeout_duration
                };

                let last_upload = Instant::now();
                let idle_deadline = last_upload + initial_timeout;
                // A first reply can shorten a short flow's timeout.
                // Check at the earliest possible deadline without
                // sending per-packet activity messages to the actor.
                let scheduled_deadline = if is_short_flow {
                    last_upload + FAST_RESPONSE_TIMEOUT
                } else {
                    idle_deadline
                };
                let delay_key = self.delay_queue.insert_at(
                    UdpQueueEvent::SessionIdle(session_key.clone()),
                    scheduled_deadline,
                );

                self.sessions.insert(
                    session_key,
                    OutboundSession {
                        id: sess_id,
                        dest,
                        flow,
                        delay_key,
                        idle_deadline,
                        scheduled_deadline,
                        last_upload,
                        _capacity_permit: capacity_permit,
                        upload_count: initial_upload_count,
                        is_short_flow,
                    },
                );
            }
            EstablishOutcome::Failed(session_key, sess_id) => {
                if let Some((_, connecting)) = self.take_connecting(session_key, sess_id)
                {
                    self.delay_queue.remove(&connecting.delay_key);
                }
            }
        }
    }

    fn expired(&mut self, event: UdpQueueEvent) {
        match event {
            UdpQueueEvent::SessionIdle(key) => {
                if let Some(session) = self.sessions.get_mut(&key) {
                    let deadline = session.latest_idle_deadline(self.timeout_duration);
                    if deadline > Instant::now() {
                        session.delay_key = self.delay_queue.insert_at(
                            UdpQueueEvent::SessionIdle(key.clone()),
                            deadline,
                        );
                        session.scheduled_deadline = deadline;
                    } else {
                        trace!("UDP session expired for src: {}, dst: {}", key.0, key.1);
                        self.sessions.remove(&key);
                    }
                }
            }
            UdpQueueEvent::PendingSniff(key) => {
                if let Some(pending) = self.pending_sniff_sessions.remove(&key) {
                    trace!(
                        "UDP pending sniff timed out for src: {}, dst: {}, flushing buffered packets",
                        key.0, key.1
                    );
                    self.start_connecting(
                        key,
                        pending.sess,
                        pending.packets,
                        false,
                    );
                }
            }
            UdpQueueEvent::Connecting(key, sess_id) => {
                if let Some((key, _)) = self.take_connecting(key, sess_id) {
                    trace!(
                        "UDP outbound connection timed out for src: {}, dst: {}",
                        key.0, key.1
                    );
                }
            }
        }
    }

    fn packet(&mut self, mut packet: UdpPacket, now: Instant) {
        if let SocksAddr::Ip(addr) = &mut packet.dst_addr {
            addr.set_ip(addr.ip().to_canonical());
        }

        if !self.allow_quic.load(Ordering::Relaxed) && packet.dst_addr.port() == 443 {
            trace!(
                "QUIC packet dropped (UDP 443) from {} to {}",
                packet.src_addr, packet.dst_addr
            );
            return;
        }

        let Some(src_addr) = (match packet.src_addr {
            SocksAddr::Ip(addr) => Some(addr),
            SocksAddr::Domain(..) => None,
        }) else {
            warn!(
                "dropping inbound udp packet with non-ip source {}",
                packet.src_addr
            );
            return;
        };

        let mut lookup = SessionLookup {
            source: src_addr, destination: &packet.dst_addr,
            user: packet.inbound_user.as_deref().or(self.sess.inbound_user.as_deref()),
        };

        // Fast-path: Check if an active session already exists for this exact flow
        if let Some(session) = self.sessions.get_mut(&lookup) {
            trace!("reusing session #{} sent to remote {}", session.id, session.dest);
            if session.is_short_flow {
                session.upload_count += 1;
                if session.upload_count > 2 {
                    session.is_short_flow = false;
                }
            }
            let next_timeout = if session.is_short_flow {
                SHORT_FLOW_INIT_TIMEOUT
            } else {
                self.timeout_duration
            };
            session.refresh_idle(&mut self.delay_queue, next_timeout, now);
            if let Some(returned_packet) = forward_to_remote(
                &session.flow,
                packet,
                session.id,
            ) {
                packet = returned_packet;
                lookup = SessionLookup {
                    source: src_addr, destination: &packet.dst_addr,
                    user: packet.inbound_user.as_deref().or(self.sess.inbound_user.as_deref()),
                };
                let dead_session = self.sessions.remove(&lookup).unwrap();
                self.delay_queue.remove(&dead_session.delay_key);
            } else {
                return;
            }
        }

        // If this flow is currently establishing an outbound session, buffer the packet
        if let Some(buf) = self.connecting_sessions.get_mut(&lookup) {
            if buf.packets.len() < MAX_CONNECTING_PACKETS {
                buf.packets.push(packet);
            } else {
                debug!("UDP dial buffer limit reached for session #{}", buf.id);
            }
            return;
        }

        // Check if this flow is currently in the pending sniff buffer
        if let Some(sniffer) = &self.sniffer
            && let Some(pending) = self.pending_sniff_sessions.get_mut(&lookup)
        {
            let outcome = sniffer.sniff_datagram(
                packet.dst_addr.port(), &packet.data, &mut pending.sniffer,
            );
            if outcome.is_continue() && pending.packets.len() < MAX_PENDING_SNIFF_PACKETS {
                pending.packets.push(packet);
                return;
            }
            let (session_key, mut pending) = self.pending_sniff_sessions.remove_entry(&lookup).unwrap();
            self.delay_queue.remove(&pending.delay_key);
            let override_dest = match outcome {
                Break(Some((domain, should_override))) => {
                    apply_quic_domain(&mut pending.sess, domain, should_override)
                }
                _ => false,
            };
            let mut packets = pending.packets;
            packets.push(packet);

            self.start_connecting(
                session_key,
                pending.sess,
                packets,
                override_dest,
            );
            return;
        }

        // Fresh flow (first packet):
        // 1. DNS / Fake-IP reverse lookup to resolve destination (Fake-IP > original target)
        let Some(target_dest) = reverse_lookup(
            &self.ctx.resolver,
            &packet.dst_addr,
            self.force_dns_mapping,
        ) else {
            warn!("failed to resolve UDP destination {}", packet.dst_addr);
            return;
        };
        let mapped_domain = if !packet.dst_addr.is_domain() {
            target_dest.domain().map(|d| d.to_string())
        } else {
            None
        };

        // 2. Determine if sniffing is needed
        let sniffer = self.sniffer.as_ref().filter(|s| {
            if target_dest.is_domain() {
                s.should_force_sniff(&target_dest) || s.should_force_sniff(&packet.dst_addr)
            } else {
                s.parse_pure_ip()
            }
        });

        let user = packet.inbound_user.clone().or_else(|| self.sess.inbound_user.clone());
        let session_key = (src_addr, packet.dst_addr.clone(), user);
        let mut flow_sess = make_udp_flow_session(
            &self.sess,
            src_addr,
            packet.dst_addr.clone(),
            target_dest,
            mapped_domain,
            packet.inbound_user.clone(),
        );

        let mut override_dest = false;
        if let Some(sniffer) = sniffer {
            let mut state = QuicSniffer::default();
            match sniffer.sniff_datagram(packet.dst_addr.port(), &packet.data, &mut state) {
                Continue(()) if self.pending_sniff_sessions.len() < MAX_CONNECTING_SESSIONS => {
                    trace!("buffering incomplete QUIC packet for {} -> {}", src_addr, packet.dst_addr);
                    let delay_key = self.delay_queue.insert(
                        UdpQueueEvent::PendingSniff(session_key.clone()),
                        PENDING_SNIFF_TIMEOUT,
                    );
                    self.pending_sniff_sessions.insert(session_key, PendingSniffSession {
                        sniffer: Box::new(state),
                        delay_key,
                        packets: vec![packet],
                        sess: flow_sess,
                    });
                    return;
                }
                Break(Some((domain, should_override))) => {
                    override_dest = apply_quic_domain(
                        &mut flow_sess, domain, should_override,
                    );
                }
                _ => {}
            }
        }

        self.start_connecting(
            session_key,
            flow_sess,
            vec![packet],
            override_dest,
        );
    }
}

fn apply_quic_domain(sess: &mut Session, domain: String, should_override: bool) -> bool {
    debug!("sniffed QUIC SNI `{}` for {} -> {}", domain, sess.source, sess.destination);
    apply_sniffed_domain(sess, domain, should_override)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::sniffer::{
        DomainMatcher, Sniffer, SnifferConfig,
        quic::tests::{build_tls_client_hello, v2_initial},
    };
    use crate::proxy::OutboundType;
    use bytes::Bytes;
    use tokio::net::UdpSocket;
    use super::super::{tests::test_dispatcher, replies};

    async fn test_routes() -> (
        UdpRoutes, mpsc::Receiver<EstablishOutcome>, replies::Receiver,
        mpsc::UnboundedReceiver<FlowClosed>,
    ) {
        let dispatcher = test_dispatcher(OutboundType::Direct).await;
        let (replies, reply_rx) = replies::channel(UDP_CHANNEL_CAPACITY);
        let (closed_flows, closed) = mpsc::unbounded_channel();
        let associations = UdpAssociationPool::new(AssociationConfig {
            #[cfg(feature = "tun")] direct: None,
            replies: replies.clone().into(), closed_flows, manager: dispatcher.manager.clone(),
            allow_quic: dispatcher.allow_quic.clone(), timeout: Duration::from_secs(60),
            capacity: dispatcher.udp_association_semaphore.clone(),
        });
        let ctx = UdpDispatchContext {
            outbound_manager: dispatcher.outbound_manager.clone(), router: dispatcher.router.clone(),
            resolver: dispatcher.resolver.clone(), mode: dispatcher.mode.clone(),
            replies: replies.into(), session_semaphore: dispatcher.udp_session_semaphore.clone(), associations,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            route_offload: dispatcher.route_offload.clone(),
        };
        let (session_established_tx, established) = mpsc::channel(64);
        let routes = UdpRoutes {
            sess: Session::default(), ctx, sniffer: None, allow_quic: dispatcher.allow_quic.clone(),
            force_dns_mapping: false, has_explicit_timeout: false, timeout_duration: Duration::from_secs(60),
            sessions: RouteMap::with_hasher(RandomState::new()),
            connecting_sessions: RouteMap::with_hasher(RandomState::new()),
            pending_sniff_sessions: RouteMap::with_hasher(RandomState::new()),
            delay_queue: DelayQueue::new(),
            session_established_tx,
        };
        (routes, established, reply_rx, closed)
    }

    #[tokio::test(start_paused = true)]
    async fn pending_quic_state_follows_route_until_completion_or_timeout() {
        let (mut routes, _established, _replies, _closed) = test_routes().await;
        routes.sniffer = Some(Arc::new(Sniffer::new(SnifferConfig {
            enable: true, ..Default::default()
        })));
        routes.allow_quic.store(true, Ordering::Relaxed);
        let source = SocketAddr::from(([127, 0, 0, 1], 54321));
        let destination = SocksAddr::Ip(SocketAddr::from(([127, 0, 0, 1], 443)));
        let packet = |offset, bytes: &[u8]| UdpPacket::new(
            Bytes::from(v2_initial(offset, bytes)), source.into(), destination.clone(),
        );
        routes.packet(packet(0, &[1, 0]), Instant::now());
        assert_eq!(routes.pending_sniff_sessions.len(), 1);
        let event = routes.delay_queue.next().await.unwrap().into_inner();
        assert!(matches!(event, UdpQueueEvent::PendingSniff(_)));
        routes.expired(event);
        assert!(routes.pending_sniff_sessions.is_empty());
        assert_eq!(routes.connecting_sessions.values().next().unwrap().packets.len(), 1);
        routes.connecting_sessions.clear();

        // The previous prefix must not complete this flow's out-of-order tail.
        routes.packet(packet(2, &[0, 0]), Instant::now());
        assert_eq!(routes.pending_sniff_sessions.len(), 1);
        routes.packet(packet(0, &[1, 0]), Instant::now());
        assert!(routes.pending_sniff_sessions.is_empty());
        assert_eq!(routes.connecting_sessions.values().next().unwrap().packets.len(), 2);
    }

    #[tokio::test]
    async fn forced_domain_reassembles_quic_and_dials_the_sniffed_destination() {
        let (mut routes, mut established, _replies, _closed) = test_routes().await;
        routes.sniffer = Some(Arc::new(Sniffer::new(SnifferConfig {
            enable: true,
            override_destination: true,
            force_domains: DomainMatcher::try_new("force-domain", &["old.example".into()])
                .unwrap(),
            ..Default::default()
        })));
        routes.allow_quic.store(true, Ordering::Relaxed);
        let src = SocketAddr::from(([127, 0, 0, 1], 54321));
        let dst: SocksAddr = "old.example:443".parse().unwrap();
        let hello = build_tls_client_hello("new.example");
        let head = v2_initial(0, &hello[5..8]);
        let mut early = head.clone();
        early[0] = 0xe0;
        for data in [head, early, v2_initial(3, &hello[8..])] {
            routes.packet(UdpPacket::new(data.into(), src.into(), dst.clone()), Instant::now());
        }
        assert!(routes.pending_sniff_sessions.is_empty());
        let flow = routes.connecting_sessions.values().next().unwrap();
        assert_eq!(flow.packets.len(), 3);
        let outcome = tokio::time::timeout(Duration::from_secs(2), established.recv())
            .await.unwrap().unwrap();
        let EstablishOutcome::Success(session, _) = outcome else {
            panic!("expected an established UDP session");
        };
        assert_eq!(session.session_key.1, dst);
        assert_eq!(session.dest, SocksAddr::Domain("new.example".into(), 443));
    }

    #[tokio::test]
    async fn full_pending_queue_falls_back_to_connecting() {
        let (mut routes, _established, _replies, _closed) = test_routes().await;
        routes.sniffer = Some(Arc::new(Sniffer::new(SnifferConfig {
            enable: true, ..Default::default()
        })));
        routes.allow_quic.store(true, Ordering::Relaxed);
        let dst = SocksAddr::Ip(SocketAddr::from(([127, 0, 0, 1], 443)));
        let head = Bytes::from(v2_initial(0, &[1]));
        for port in 1..=MAX_CONNECTING_SESSIONS + 1 {
            let src = SocketAddr::from(([127, 0, 0, 1], port as u16));
            routes.packet(UdpPacket::new(head.clone(), src.into(), dst.clone()), Instant::now());
        }
        assert_eq!(routes.pending_sniff_sessions.len(), MAX_CONNECTING_SESSIONS);
        assert_eq!(routes.connecting_sessions.len(), 1);
    }

    #[tokio::test]
    async fn late_dial_events_preserve_the_replacement_and_its_timer() {
        let (mut routes, mut established, _replies, _closed) = test_routes().await;
        let source: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let destination = SocksAddr::Ip("127.0.0.1:30001".parse().unwrap());
        let key = (source, destination.clone(), None);
        let packet = || UdpPacket::new(Bytes::from_static(b"test"), source.into(), destination.clone());
        routes.packet(packet(), Instant::now());
        let old_id = routes.connecting_sessions[&key].id;
        let outcome = tokio::time::timeout(Duration::from_secs(2), established.recv())
            .await.unwrap().unwrap();
        assert!(matches!(&outcome, EstablishOutcome::Success(..)));
        routes.reset_network();
        routes.packet(packet(), Instant::now());
        let new_id = routes.connecting_sessions[&key].id;
        assert_ne!(old_id, new_id);

        routes.established(outcome);
        routes.established(EstablishOutcome::Failed(key.clone(), old_id));
        routes.expired(UdpQueueEvent::Connecting(key.clone(), old_id));
        assert_eq!(routes.connecting_sessions[&key].id, new_id);
        assert_eq!(routes.delay_queue.len(), 1);
        assert!(routes.sessions.is_empty());
        routes.established(EstablishOutcome::Failed(key, new_id));
        assert!(routes.connecting_sessions.is_empty());
        assert!(routes.delay_queue.is_empty());
    }

    #[tokio::test]
    async fn first_udp_burst_survives_outbound_establishment() {
        let (mut routes, mut established, _replies, _closed) = test_routes().await;
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination: SocksAddr = server.local_addr().unwrap().into();
        let source: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        // This current-thread test does not yield while delivering the burst:
        // the spawned dial cannot complete until all 32 packets are admitted.
        let now = Instant::now();
        for index in 0..32u8 {
            routes.packet(UdpPacket::new(Bytes::from(vec![index; 1024]),
                source.into(), destination.clone()), now);
        }
        assert_eq!(routes.connecting_sessions.len(), 1);
        assert_eq!(routes.connecting_sessions.values().next().unwrap().packets.len(), 32);
        let outcome = tokio::time::timeout(Duration::from_secs(2), established.recv())
            .await.unwrap().unwrap();
        assert!(matches!(&outcome, EstablishOutcome::Success(..)));
        routes.established(outcome);
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut buffer = [0; 2048];
            for index in 0..32u8 {
                let (size, _) = server.recv_from(&mut buffer).await.unwrap();
                assert_eq!(size, 1024);
                assert!(buffer[..size].iter().all(|byte| *byte == index));
            }
        }).await.unwrap();
    }

    #[test]
    fn udp_sniffed_ip_preserves_mapped_destination() {
        let original: SocksAddr = "[2001:db8::2]:443".parse().unwrap();
        let mapped: SocksAddr = "mapped.example:443".parse().unwrap();
        for host in ["192.0.2.1", "2001:db8::1", "2402"] {
            let mut sess = make_udp_flow_session(
                &Session::default(),
                SocketAddr::from(([192, 0, 2, 3], 12345)),
                original.clone(), mapped.clone(),
                Some("mapped.example".to_string()), None,
            );
            assert!(!apply_sniffed_domain(&mut sess, host.to_string(), true));
            assert_eq!(sess.destination, mapped);
            assert_eq!(sess.orig_destination.as_ref(), Some(&original));
            assert_eq!(sess.sniffed_domain.as_deref(), Some(host));
        }
    }

    #[test]
    fn borrowed_route_keys_match_owned_addresses_and_user_identity() {
        let source = SocketAddr::from(([127, 0, 0, 1], 23456));
        let mut routes = RouteMap::with_hasher(RandomState::new());
        for destination in [SocksAddr::Ip(SocketAddr::from(([192, 0, 2, 1], 80))),
            SocksAddr::Domain("example.test".into(), 80)] {
            routes.insert((source, destination.clone(), Some(Arc::from("user-a"))), 1);
            routes.insert((source, destination.clone(), Some(Arc::from("user-b"))), 2);
            routes.insert((source, destination.clone(), None), 3);
            for (user, expected) in [(Some("user-a"), 1), (Some("user-b"), 2), (None, 3)] {
                let lookup = SessionLookup { source, destination: &destination, user };
                assert_eq!(routes.get(&lookup), Some(&expected));
                *routes.get_mut(&lookup).unwrap() += 10;
                assert_eq!(routes.remove(&lookup), Some(expected + 10));
            }
            let lookup = SessionLookup { source, destination: &destination, user: Some("missing") };
            assert!(routes.get(&lookup).is_none());
        }
    }
}
