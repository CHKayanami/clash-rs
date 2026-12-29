//! UDP ingress dispatch, route caches and physical associations.
//!
//! Each destination is routed as a logical flow. Multi-target transports share
//! an endpoint-independent mapping within the same source/outbound security
//! scope; fixed-target transports and ambiguous reply projections stay private.
//! Reply filtering is endpoint-independent at the relay layer: unknown peers
//! are forwarded without assigning them to a guessed flow. Peer aliases restore
//! logical addresses and attribute traffic, independently of protocol policy.
//! These local guarantees do not imply that an upstream server or outer NAT
//! provides an endpoint-independent public mapping or filtering policy.
use inbound::InboundIo;
use replies::ReplyTarget;
#[cfg(feature = "tun")]
use association::direct::DirectPath;
#[cfg(feature = "tun")]
use crate::proxy::tun::TunDatagram;
#[cfg(feature = "tun")]
use tokio_util::sync::CancellationToken;
pub(crate) mod association;
mod routes;
mod inbound;
mod shards;
pub(crate) mod replies;
#[cfg(all(target_os = "linux", any(feature = "tproxy", feature = "ebpf")))]
mod transparent;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub(crate) use shards::UdpRouteIngress;
#[cfg(test)]
mod tests;

use std::{
    future::Future,
    hash::RandomState,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};
use futures::StreamExt;
use hashbrown::HashMap as RouteMap;
use shards::RouteShards;
use tokio::{
    sync::{
        Semaphore,
        mpsc::{self, error::TrySendError},
        oneshot,
    },
    task::JoinHandle,
    time::Instant,
};
use tokio_util::time::DelayQueue;
use tracing::{Instrument, Span, debug, error, info, info_span, warn};
use crate::{
    app::{
        dns::ThreadSafeDNSResolver,
        outbound::manager::ThreadSafeOutboundManager,
        router::ArcRouter,
        sniffer::{ArcSniffer, quic::QuicSniffer},
    },
    proxy::{AnyInboundDatagram, datagram::UdpPacket, reject::is_reject_error},
    session::{ProxyChain, Session, SocksAddr, generate_session_id},
};
use super::Dispatcher;
use super::dispatcher_impl::{ResolvedRoute, decode_mode, resolve_route, reverse_lookup};
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use super::dispatcher_impl::RouteOffloadSlot;
use association::{
    AssociationConfig, FlowClosed, ReplyActivity, UdpAssociationPool,
    UdpConnectContext, UdpFlow,
};
#[cfg(feature = "tun")]
use crate::{app::net::get_default_outbound_interface, session::Type};

const DEFAULT_UDP_SESSION_TIMEOUT_SECS: u64 = 60;
const UDP_CHANNEL_CAPACITY: usize = 64;
const UDP_ROUTE_SHARDS: usize = 4;
const MAX_PENDING_SNIFF_PACKETS: usize = 4;
const MAX_CONNECTING_PACKETS: usize = 64;
const MAX_CONNECTING_SESSIONS: usize = 256;
/// Bound all resident UDP outbound state, not just concurrent connection
/// attempts. A permit is retained by an established session until it is
/// expired or otherwise removed.
const MAX_UDP_SESSIONS_PER_ACTOR: usize = 4096;
pub(super) const MAX_GLOBAL_UDP_SESSIONS: usize = 4096;
const PENDING_SNIFF_TIMEOUT: Duration = Duration::from_millis(100);
const CONNECTING_SESSION_TIMEOUT: Duration = Duration::from_secs(10);
const SHORT_FLOW_INIT_TIMEOUT: Duration = Duration::from_secs(5);
const FAST_RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
struct UdpQueueLimits {
    per_route_shard: usize,
    warn_on_drop: bool,
}

const DEFAULT_QUEUE_LIMITS: UdpQueueLimits = UdpQueueLimits {
    per_route_shard: UDP_CHANNEL_CAPACITY,
    warn_on_drop: false,
};

#[derive(Default)]
struct QueueDrops(AtomicU64);

impl QueueDrops {
    fn report(&self, queue: &str, dropped: usize) {
        let previous = self.0.fetch_add(dropped as u64, Ordering::Relaxed);
        let total = previous.wrapping_add(dropped as u64);
        if total.leading_zeros() != previous.leading_zeros() {
            warn!(queue, dropped, total, "transparent UDP queue full");
        }
    }
}

pub(super) fn mix_u32(mut x: u32) -> u32 {
    x ^= x >> 16;
    x = x.wrapping_mul(0x85EB_CA6B);
    x ^= x >> 13;
    x = x.wrapping_mul(0xC2B2_AE35);
    x ^ (x >> 16)
}

pub(super) fn socket_addr_hash(addr: SocketAddr) -> u32 {
    let ip = match addr.ip() {
        IpAddr::V4(ip) => u32::from(ip),
        IpAddr::V6(ip) => ip
            .segments()
            .iter()
            .fold(0u32, |hash, value| hash.rotate_left(5) ^ u32::from(*value)),
    };
    let port = u32::from(addr.port());
    // Mix all IP bits and high port bits, while Gray-coding the low port bits
    // so both consecutive ports and even-only ports (e.g. RTP) spread evenly.
    mix_u32(ip ^ (port >> 3)) ^ (port ^ (port >> 1))
}

#[inline]
fn is_short_flow_port(port: u16) -> bool {
    matches!(port, 53 | 123 | 5353)
}

type SessionKey = (SocketAddr, SocksAddr, Option<Arc<str>>);

struct OutboundSession {
    id: u64,
    dest: SocksAddr,
    flow: UdpFlow,
    delay_key: tokio_util::time::delay_queue::Key,
    idle_deadline: Instant,
    scheduled_deadline: Instant,
    last_upload: Instant,
    reply_activity: Arc<ReplyActivity>,
    _capacity_permit: tokio::sync::OwnedSemaphorePermit,
    upload_count: u32,
    is_short_flow: bool,
}

impl OutboundSession {
    fn refresh_idle(
        &mut self,
        delay_queue: &mut DelayQueue<UdpQueueEvent>,
        timeout: Duration,
        now: Instant,
    ) {
        self.last_upload = now;
        self.idle_deadline = now + timeout;
        // Keep an earlier timer in place. When it fires, the actor will check
        // the latest activity and reschedule only if the flow is still active.
        if self.idle_deadline < self.scheduled_deadline {
            delay_queue.reset_at(&self.delay_key, self.idle_deadline);
            self.scheduled_deadline = self.idle_deadline;
        }
    }

    fn latest_idle_deadline(&self, timeout: Duration) -> Instant {
        let last_upload = self.last_upload;
        let idle_deadline = self.idle_deadline;
        #[cfg(feature = "tun")]
        let (last_upload, idle_deadline) = match self.reply_activity.latest_upload() {
            Some(upload) if upload > last_upload => (upload, upload + timeout),
            _ => (last_upload, idle_deadline),
        };
        match self.reply_activity.latest() {
            Some(reply) if reply > last_upload => {
                let reply_timeout = if self.is_short_flow {
                    FAST_RESPONSE_TIMEOUT
                } else {
                    timeout
                };
                reply + reply_timeout
            }
            _ => idle_deadline,
        }
    }
}

struct EstablishedSession {
    session_key: SessionKey,
    sess_id: u64,
    dest: SocksAddr,
    flow: UdpFlow,
    reply_activity: Arc<ReplyActivity>,
}

enum EstablishOutcome {
    Success(EstablishedSession, tokio::sync::OwnedSemaphorePermit),
    Failed(SessionKey, u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UdpQueueEvent {
    SessionIdle(SessionKey),
    PendingSniff(SessionKey),
    Connecting(SessionKey, u64),
}

struct PendingSniffSession {
    sniffer: Box<QuicSniffer>,
    delay_key: tokio_util::time::delay_queue::Key,
    packets: Vec<UdpPacket>,
    sess: Session,
}

struct ConnectingSession {
    id: u64,
    delay_key: tokio_util::time::delay_queue::Key,
    packets: Vec<UdpPacket>,
    establish_handle: JoinHandle<()>,
}

impl Drop for ConnectingSession {
    fn drop(&mut self) {
        self.establish_handle.abort();
    }
}

#[derive(Clone)]
struct UdpDispatchContext {
    outbound_manager: ThreadSafeOutboundManager,
    router: ArcRouter,
    resolver: ThreadSafeDNSResolver,
    mode: Arc<AtomicU8>,
    replies: ReplyTarget,
    session_semaphore: Arc<Semaphore>,
    associations: Arc<UdpAssociationPool>,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    route_offload: Option<RouteOffloadSlot>,
}

fn make_udp_flow_session(
    sess_base: &Session,
    src_addr: SocketAddr,
    orig_inbound_dst: SocksAddr,
    dest: SocksAddr,
    mapped_domain: Option<String>,
    inbound_user: Option<Arc<str>>,
) -> Session {
    #[cfg(feature = "tun")]
    let iface = if sess_base.typ == Type::Tun {
        get_default_outbound_interface()
    } else {
        sess_base.iface.clone()
    };
    #[cfg(not(feature = "tun"))]
    let iface = sess_base.iface.clone();

    Session {
        id: generate_session_id(),
        network: sess_base.network,
        typ: sess_base.typ,
        source: src_addr,
        destination: dest,
        resolved_ip: None,
        so_mark: sess_base.so_mark,
        iface,
        country: None,
        asn: None,
        asn_number: None,
        process_name: if sess_base.source.port() != 0 {
            sess_base.process_name.clone()
        } else {
            None
        },
        inbound_user: inbound_user.or_else(|| sess_base.inbound_user.clone()),
        sniffed_domain: None,
        mapped_domain,
        orig_destination: Some(orig_inbound_dst),
        udp_timeout: sess_base.udp_timeout,
        proxy_chain: ProxyChain::new(),
    }
}

impl Dispatcher {
    pub fn dispatch_datagram(
        &self, sess: Session, udp_inbound: AnyInboundDatagram,
    ) -> impl Future<Output = oneshot::Sender<u8>> + Send + '_ {
        let span = info_span!("dispatch_datagram", trace_id = sess.id);
        async move {
            let (replies, reply_rx) = replies::channel(UDP_CHANNEL_CAPACITY);
            let (ctx, closed_rx) =
                self.udp_dispatch_context(&sess, replies.into(), #[cfg(feature = "tun")] None);
            let (close_sender, mut close_receiver) = oneshot::channel();
            let sniffer = self.sniffer.clone();
            let allow_quic = self.allow_quic.clone();
            // A connected inbound already isolates one client; wide UDP listeners
            // partition their route caches so different clients progress in parallel.
            let sharded = sess.source.port() == 0;
            self.connections.spawn_connection(async move {
                let mut local = InboundIo::new(udp_inbound, reply_rx);
                if !sharded {
                    tokio::select! {
                        _ = &mut close_receiver => {},
                        _ = routes::run(sess, ctx, sniffer, allow_quic, local, closed_rx) => {},
                    }
                    return;
                }
                let shards = RouteShards::spawn(sess, ctx, sniffer, allow_quic, DEFAULT_QUEUE_LIMITS);
                tokio::select! {
                    _ = &mut close_receiver => {},
                    _ = shards.receive(closed_rx, |cx, batch| local.poll_recv_batch(cx, batch)) => {},
                }
            }.instrument(Span::current()));
            close_sender
        }.instrument(span)
    }

    #[cfg(feature = "tun")]
    pub(crate) async fn dispatch_tun_datagram(&self, sess: Session,
        mut inbound: TunDatagram, direct: Arc<DirectPath>,
    ) {
        let span = info_span!("dispatch_datagram", trace_id = sess.id);
        async move {
            let writer = inbound.reply_writer();
            let closed = CancellationToken::new();
            let _close_workers = closed.clone().drop_guard();
            let replies = ReplyTarget::Tun { writer: writer.clone(), closed };
            let (ctx, closed_flows) = self.udp_dispatch_context(&sess, replies, Some(direct));
            let shards = RouteShards::spawn(
                sess, ctx, self.sniffer.clone(), self.allow_quic.clone(), DEFAULT_QUEUE_LIMITS,
            );
            tokio::select! {
                biased;
                _ = writer.closed() => {},
                _ = shards.receive(closed_flows, |cx, batch| inbound.receive(cx, batch)) => {},
            }
        }.instrument(span).await
    }

    fn udp_dispatch_context(
        &self, sess: &Session, replies: ReplyTarget,
        #[cfg(feature = "tun")] direct: Option<Arc<DirectPath>>,
    ) -> (UdpDispatchContext, mpsc::UnboundedReceiver<FlowClosed>) {
        let (closed_flows, closed_rx) = mpsc::unbounded_channel();
        let associations = UdpAssociationPool::with_tracker(AssociationConfig {
            replies: replies.clone(), #[cfg(feature = "tun")] direct, closed_flows, manager: self.manager.clone(),
            allow_quic: self.allow_quic.clone(),
            timeout: sess.udp_timeout.unwrap_or_else(|| Duration::from_secs(DEFAULT_UDP_SESSION_TIMEOUT_SECS)),
            capacity: self.udp_association_semaphore.clone(),
        }, self.connections.tracker().clone());
        let ctx = UdpDispatchContext {
            outbound_manager: self.outbound_manager.clone(), router: self.router.clone(),
            resolver: self.resolver.clone(), mode: self.mode.clone(),
            replies, session_semaphore: self.udp_session_semaphore.clone(), associations,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            route_offload: self.route_offload.clone(),
        };
        (ctx, closed_rx)
    }

}

fn start_connecting_session(
    session_key: SessionKey,
    sess: Session,
    packets: Vec<UdpPacket>,
    override_dest: bool,
    ctx: &UdpDispatchContext,
    established_tx: &mpsc::Sender<EstablishOutcome>,
    active_session_count: usize,
    connecting_sessions: &mut RouteMap<SessionKey, ConnectingSession, RandomState>,
    delay_queue: &mut DelayQueue<UdpQueueEvent>,
) {
    if connecting_sessions.len() >= MAX_CONNECTING_SESSIONS {
        debug!(
            "too many UDP outbound connections in progress, dropping flow {} -> {}",
            sess.source, sess.destination
        );
        return;
    }
    if active_session_count + connecting_sessions.len() >= MAX_UDP_SESSIONS_PER_ACTOR
    {
        debug!(
            "UDP outbound session limit reached for actor, dropping flow {} -> {}",
            sess.source, sess.destination
        );
        return;
    }
    let Ok(capacity_permit) = ctx.session_semaphore.clone().try_acquire_owned()
    else {
        debug!(
            "global UDP outbound session limit reached, dropping flow {} -> {}",
            sess.source, sess.destination
        );
        return;
    };

    let sess_id = sess.id;
    let delay_key = delay_queue.insert(
        UdpQueueEvent::Connecting(session_key.clone(), sess_id),
        CONNECTING_SESSION_TIMEOUT,
    );
    let establish_handle = spawn_establish_session(
        session_key.clone(),
        sess,
        override_dest,
        ctx,
        established_tx,
        capacity_permit,
    );

    connecting_sessions.insert(
        session_key,
        ConnectingSession {
            id: sess_id,
            delay_key,
            packets,
            establish_handle,
        },
    );
}

fn spawn_establish_session(
    session_key: SessionKey,
    sess: Session,
    override_dest: bool,
    ctx: &UdpDispatchContext,
    established_tx: &mpsc::Sender<EstablishOutcome>,
    capacity_permit: tokio::sync::OwnedSemaphorePermit,
) -> JoinHandle<()> {
    let ctx = ctx.clone();
    let established_tx = established_tx.clone();
    let sess_id = sess.id;

    let tracker = ctx.associations.tracker.clone();
    tracker.spawn(async move {
        let outcome = match establish_outbound_session(
            session_key,
            sess,
            override_dest,
            &ctx,
        )
        .await
        {
            Ok(established) => {
                EstablishOutcome::Success(established, capacity_permit)
            }
            Err(session_key) => EstablishOutcome::Failed(session_key, sess_id),
        };
        let _ = established_tx.send(outcome).await;
    }.instrument(info_span!("udp_outbound", trace_id = sess_id)))
}

async fn establish_outbound_session(
    session_key: SessionKey,
    mut sess: Session,
    override_dest: bool,
    ctx: &UdpDispatchContext,
) -> Result<EstablishedSession, SessionKey> {
    let orig_inbound_dst = &session_key.1;
    let mode = decode_mode(ctx.mode.load(Ordering::Relaxed));
    let ResolvedRoute {
        rule,
        handler,
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        offload,
        ..
    } = resolve_route(
        &ctx.router,
        &ctx.resolver,
        &ctx.outbound_manager,
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        ctx.route_offload.as_ref(),
        &mut sess,
        orig_inbound_dst,
        mode,
        override_dest,
    )
    .await;

    let flow = match async {
        let prepared = handler.prepare_datagram(&sess);
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        if let Some(offload) = offload {
            offload.emit(handler.name(), prepared.as_ref().ok());
        }
        let prepared = prepared?;
        debug!(
            outbound = prepared.first_outbound().name(),
            "building {} outbound datagram connecting to {}", sess, sess.destination,
        );
        let connector = UdpConnectContext { pool: &ctx.associations, rule };
        prepared.connect_datagram_using(ctx.resolver.clone(), &connector).await
    }.await {
        Ok(Some(flow)) => flow,
        Ok(None) => {
            info!("[UDP Short-Circuit] Drop packet immediately for sess: {}", sess);
            return Err(session_key);
        }
        Err(err) => {
            if is_reject_error(&err) {
                info!(
                    "[UDP Short-Circuit] Drop packet immediately for sess: {}",
                    sess
                );
            } else {
                error!("failed to connect outbound: sess = {} ,err = {}", sess, err);
            }
            return Err(session_key);
        }
    };

    let reply_activity = flow.reply_activity();
    Ok(EstablishedSession {
        session_key,
        sess_id: sess.id,
        dest: sess.destination,
        flow,
        reply_activity,
    })
}

/// Hand a packet directly to its association without awaiting.
///
/// A packet is returned only when the route or association is closed, allowing
/// the actor to remove the stale session and route that packet through a new
/// outbound association.
fn forward_to_remote(
    flow: &UdpFlow,
    packet: UdpPacket,
    sess_id: u64,
) -> Option<UdpPacket> {
    match flow.try_send(packet) {
        Ok(_) => None,
        Err(TrySendError::Full(_)) => {
            debug!(
                "[UDP] outbound queue full, dropping packet for session #{}",
                sess_id
            );
            None
        }
        Err(TrySendError::Closed(packet)) => {
            debug!("[UDP] outbound relay gone, rebuilding session #{}", sess_id);
            Some(packet)
        }
    }
}
