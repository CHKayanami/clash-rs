//! UDP routes are leases; one worker owns each physical client association.
mod flow;
mod peer;
mod semantics;
mod lifecycle;
mod traffic;
mod worker;
mod state;
mod task;
use task::Task;
#[cfg(feature = "tun")]
use task::{DirectState, Owner};
#[cfg(feature = "tun")]
use state::AssociationState;
#[cfg(feature = "tun")]
pub(crate) mod direct;
#[cfg(feature = "tun")]
use direct::{DirectPath, engine::session::Session as DirectSession};

pub(crate) use lifecycle::{AssociationGuard, AssociationRegistry};
pub(crate) use traffic::UserTrafficCounters;

pub(crate) use flow::{FlowClosed, ReplyActivity, UdpFlow};
use flow::FlowState;
use worker::AssociationRelay;
use super::replies::ReplyTarget;
use super::{mix_u32, socket_addr_hash};
#[cfg(feature = "tun")]
use crate::app::net::{network_generation, subscribe_network_changes};
use semantics::{FlowIsolation, IsolationReason};

use std::{
    collections::HashMap,
    hash::{Hash, Hasher},
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use futures::future::BoxFuture;
use tokio_util::task::TaskTracker;
use parking_lot::Mutex;
use tokio::{sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot}};

use crate::{
    app::{
        dns::ThreadSafeDNSResolver,
        dispatcher::{Manager, TrackGuard, TrackerInfo},
        net::OutboundInterface,
        router::Rule,
    },
    session::{Session, SocksAddr, Type, generate_session_id},
};
use crate::common::io::datagram_relay::relay;
use crate::proxy::{DatagramConnector, AnyOutboundDatagram, ProtocolOutbound, datagram::UdpPacket,
    dispatch_datagram};

const QUEUE_CAPACITY: usize = 64;
const POOL_SHARDS: usize = 16;

#[derive(Clone)]
struct InterfaceKey(Arc<OutboundInterface>);

impl PartialEq for InterfaceKey {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
            || (self.0.index == other.0.index
                && self.0.addr_v4 == other.0.addr_v4
                && self.0.addr_v6 == other.0.addr_v6
                && self.0.name == other.0.name)
    }
}

impl Eq for InterfaceKey {}

impl Hash for InterfaceKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.name.hash(state);
        self.0.index.hash(state);
        self.0.addr_v4.hash(state);
        self.0.addr_v6.hash(state);
    }
}

/// Endpoint-independent mapping within one inbound/outbound security scope.
/// Destinations belong to logical flows and are deliberately absent here.
#[derive(Clone, Hash, PartialEq, Eq)]
struct AssociationKey {
    outbound: usize,
    source: SocketAddr,
    inbound: Type,
    user: Option<Arc<str>>,
    // Retain the configured interface scope even when loopback skips binding.
    interface: Option<(InterfaceKey, bool)>,
    #[cfg(feature = "tun")]
    network_generation: u64,
    mark: Option<u32>,
    direct_ipv6: Option<bool>,
    isolated: Option<FlowIsolation>,
}

pub(crate) struct AssociationConfig {
    pub replies: ReplyTarget,
    #[cfg(feature = "tun")]
    pub direct: Option<Arc<DirectPath>>,
    pub closed_flows: mpsc::UnboundedSender<FlowClosed>,
    pub manager: Arc<Manager>,
    pub allow_quic: Arc<AtomicBool>,
    pub timeout: Duration,
    pub capacity: Arc<Semaphore>,
}

/// Scoped to an inbound namespace. Shards affect establishment only; packet
/// processing uses neither the pool lock nor a shared routing-table lock.
pub(crate) struct UdpAssociationPool {
    pub(super) tracker: TaskTracker,
    slots: [Mutex<HashMap<AssociationKey, Arc<Slot>>>; POOL_SHARDS],
    config: AssociationConfig,
}

struct Slot {
    generation: AtomicU64,
    association: AsyncMutex<Option<Arc<Association>>>,
    key: AssociationKey,
    pool: Weak<UdpAssociationPool>,
    _outbound: ProtocolOutbound,
}

struct WorkerGuard(Weak<Slot>, u64);

#[cfg(feature = "tun")]
struct DirectLifetime {
    _permit: OwnedSemaphorePermit,
    _guard: AssociationGuard,
    _cleanup: WorkerGuard,
    _owner: Owner,
}

#[cfg(feature = "tun")]
impl DirectLifetime {
    pub(super) fn direct_state(&self) -> Arc<DirectState> {
        self._owner.direct_state()
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if let Some(slot) = self.0.upgrade()
            && slot.generation.load(Ordering::Relaxed) == self.1
            && let Some(pool) = slot.pool.upgrade()
        {
            let mut slots = pool.shard(&slot.key).lock();
            if slot.generation.load(Ordering::Relaxed) == self.1
                && slots.get(&slot.key).is_some_and(|current| Arc::ptr_eq(current, &slot)) {
                slots.remove(&slot.key);
            }
        }
    }
}

/// A cancelled or failed dial must not leave an empty slot in the pool.
struct EmptySlotGuard(Arc<Slot>);
impl Drop for EmptySlotGuard {
    fn drop(&mut self) {
        if let Ok(association) = self.0.association.try_lock()
            && association.is_none()
            && let Some(pool) = self.0.pool.upgrade()
        {
            let mut slots = pool.shard(&self.0.key).lock();
            if slots.get(&self.0.key).is_some_and(|slot| Arc::ptr_eq(slot, &self.0)) {
                slots.remove(&self.0.key);
            }
        }
    }
}

impl UdpAssociationPool {
    #[cfg(any(test, feature = "allocation-tests"))]
    pub(crate) fn new(config: AssociationConfig) -> Arc<Self> {
        Self::with_tracker(config, TaskTracker::new())
    }

    pub(super) fn with_tracker(config: AssociationConfig, tracker: TaskTracker) -> Arc<Self> {
        Arc::new(Self { tracker, slots: std::array::from_fn(|_| Mutex::new(HashMap::new())), config })
    }

    fn shard(&self, key: &AssociationKey) -> &Mutex<HashMap<AssociationKey, Arc<Slot>>> {
        let mixed = mix_u32(socket_addr_hash(key.source) ^ (key.outbound as u32));
        &self.slots[(mixed as usize) % POOL_SHARDS]
    }

    fn slot(self: &Arc<Self>, key: &AssociationKey, outbound: &ProtocolOutbound) -> Arc<Slot> {
        let mut slots = self.shard(key).lock();
        if let Some(slot) = slots.get(key) {
            return slot.clone();
        }
        let slot = Arc::new(Slot {
            generation: AtomicU64::new(0),
            association: AsyncMutex::new(None),
            key: key.clone(),
            pool: Arc::downgrade(self),
            _outbound: outbound.clone(),
        });
        slots.insert(key.clone(), slot.clone());
        slot
    }

    /// Keep the establishment state behind a single cold-path allocation.
    pub(crate) fn connect<'a>(
        self: &'a Arc<Self>, outbound: &'a ProtocolOutbound, sess: &'a Session,
        resolver: ThreadSafeDNSResolver, tracker: Arc<TrackerInfo>,
    ) -> BoxFuture<'a, io::Result<UdpFlow>> {
        Box::pin(self.connect_inner(outbound, sess, resolver, tracker, None))
    }

    async fn connect_inner(
        self: &Arc<Self>, outbound: &ProtocolOutbound, sess: &Session,
        resolver: ThreadSafeDNSResolver, tracker: Arc<TrackerInfo>, isolation: Option<IsolationReason>,
    ) -> io::Result<UdpFlow> {
        let chain_len = sess.proxy_chain.len();
        let original = sess.orig_destination.as_ref().unwrap_or(&sess.destination);
        let fake = original.ip().is_some_and(|ip| resolver.is_fake_ip(ip));
        let direct = outbound.direct().is_some();
        let mut resolved = sess.resolved_ip;
        if direct && let SocksAddr::Domain(host, _) = &sess.destination {
            resolved = Some(resolver.resolve(host, false).await.map_err(io::Error::other)?
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "UDP target has no address"))?);
        }
        if resolved.is_some_and(|ip| resolver.is_fake_ip(ip))
            || (direct && resolved.is_none() && sess.destination.ip().is_some_and(|ip| resolver.is_fake_ip(ip))) {
            return Err(io::Error::new(io::ErrorKind::InvalidData,
                "UDP target resolution returned a Fake-IP"));
        }
        let target_ip = resolved.or_else(|| sess.destination.ip()).map(|ip| ip.to_canonical());
        let direct_target_ipv6 = direct.then(|| target_ip.is_some_and(|ip| ip.is_ipv6()));
        let bind_iface = !(direct && target_ip.is_some_and(|ip| ip.is_loopback()));
        let unresolved_fake = fake && resolved.is_none() && !direct;
        let key = AssociationKey {
            outbound: outbound.identity(), source: sess.source, inbound: sess.typ,
            user: sess.inbound_user.clone(),
            interface: sess.iface.clone().map(|iface| (InterfaceKey(iface), bind_iface)),
            #[cfg(feature = "tun")]
            network_generation: if sess.typ == Type::Tun { network_generation() } else { 0 },
            mark: sess.so_mark,
            direct_ipv6: direct_target_ipv6,
            isolated: FlowIsolation::select(sess.id, isolation, unresolved_fake, sess.source.port()),
        };
        let (association, reused) = loop {
            let slot = self.slot(&key, outbound);
            let _empty = EmptySlotGuard(slot.clone());
            let mut current = slot.association.lock().await;
            // A waiter may hold a slot removed while it awaited the dial lock.
            // Claim the generation under the same shard lock as worker cleanup.
            let live = current.as_ref().filter(|a| !a.outgoing.is_closed());
            let Some(generation) = self.claim(&slot, live.map(|a| a.id)) else { continue; };
            if let Some(association) = live {
                break (association.clone(), true);
            }
            current.take();
            let permit = self.config.capacity.clone().try_acquire_owned()
                .map_err(|_| io::Error::new(ErrorKind::OutOfMemory, "UDP association limit reached"))?;
            let datagram = match outbound.direct() {
                Some(handler) => {
                    handler.connect_native_datagram(
                        sess, direct_target_ipv6.unwrap_or(true),
                        sess.iface.as_deref().filter(|_| bind_iface),
                    )?
                }
                None => outbound.connect_datagram(sess, resolver.clone()).await?,
            };
            if !datagram.supports_multi_target() && slot.key.isolated.is_none() {
                let mut private_key = slot.key.clone();
                private_key.isolated = Some(FlowIsolation::new(sess.id, IsolationReason::FixedTarget));
                self.retire(&slot, generation);
                drop(current);
                let private_slot = self.slot(&private_key, outbound);
                return self.install_private(private_slot, datagram, sess, tracker, resolved, unresolved_fake, permit).await;
            }
            let association = self.start(&slot, generation, datagram, sess, unresolved_fake, permit)?;
            *current = Some(association.clone());
            break (association, false);
        };
        let result = self.register(&association, sess, tracker.clone(), resolved, fake || direct).await;
        match result {
            Ok(flow) => {
                if reused { sess.proxy_chain.extend(&association.chain); }
                Ok(flow)
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists && isolation.is_none() => {
                if !reused {
                    sess.proxy_chain.truncate(chain_len);
                }
                Box::pin(self.connect_inner(outbound, sess, resolver, tracker, Some(IsolationReason::ConflictingReplyAlias))).await
            }
            Err(err) if err.kind() == ErrorKind::OutOfMemory && isolation.is_none() => {
                if !reused {
                    sess.proxy_chain.truncate(chain_len);
                }
                Box::pin(self.connect_inner(outbound, sess, resolver, tracker, Some(IsolationReason::PeerCapacityReached))).await
            }
            Err(err) => Err(err),
        }
    }

    async fn install_private(
        self: &Arc<Self>, slot: Arc<Slot>, datagram: AnyOutboundDatagram,
        sess: &Session, tracker: Arc<TrackerInfo>, resolved: Option<IpAddr>,
        unresolved_fake: bool, permit: OwnedSemaphorePermit,
    ) -> io::Result<UdpFlow> {
        let mut slot = slot;
        loop {
            let _empty = EmptySlotGuard(slot.clone());
            let mut current = slot.association.lock().await;
            let Some(generation) = self.claim(&slot, None) else {
                drop(current);
                let replacement = self.slot(&slot.key, &slot._outbound);
                drop(_empty);
                slot = replacement;
                continue;
            };
            current.take();
            let association = self.start(&slot, generation, datagram, sess, unresolved_fake, permit)?;
            *current = Some(association.clone());
            drop(current);
            return self.register(&association, sess, tracker, resolved, false).await;
        }
    }

    fn claim(&self, slot: &Arc<Slot>, live_generation: Option<u64>) -> Option<u64> {
        let slots = self.shard(&slot.key).lock();
        if !slots.get(&slot.key).is_some_and(|current| Arc::ptr_eq(current, slot)) { return None; }
        let generation = live_generation.unwrap_or_else(generate_session_id);
        slot.generation.store(generation, Ordering::Relaxed);
        Some(generation)
    }

    fn retire(&self, slot: &Arc<Slot>, generation: u64) {
        let mut slots = self.shard(&slot.key).lock();
        if slot.generation.load(Ordering::Relaxed) == generation
            && slots.get(&slot.key).is_some_and(|current| Arc::ptr_eq(current, slot)) {
            slots.remove(&slot.key);
        }
    }

    fn start(self: &Arc<Self>, slot: &Arc<Slot>, id: u64, datagram: AnyOutboundDatagram,
        sess: &Session, unresolved_fake: bool, permit: OwnedSemaphorePermit) -> io::Result<Arc<Association>> {
        let (close_tx, close_rx) = oneshot::channel();
        let guard = self.config.manager.register_udp_association(id, close_tx);
        let (outgoing, packets) = mpsc::channel(QUEUE_CAPACITY);
        let (control, commands) = mpsc::channel(QUEUE_CAPACITY);
        let force_source = (unresolved_fake || !datagram.reports_peer_source()).then(||
            sess.orig_destination.clone().unwrap_or_else(|| sess.destination.clone()));
        #[cfg(feature = "tun")]
        let direct = (sess.typ == Type::Tun && slot._outbound.direct().is_some()
            && datagram.physical_socket().is_some() && self.config.direct.is_some())
            .then_some(slot.key.network_generation);
        let native = datagram.physical_socket().is_some()
            || matches!(&datagram, AnyOutboundDatagram::Socks5(inner) if inner.has_native_send());
        let cleanup = WorkerGuard(Arc::downgrade(slot), id);
        #[cfg(feature = "tun")]
        if let Some(generation) = direct {
            let executor = self.config.direct.as_ref().expect("DIRECT TUN owner").executor();
            let state = AssociationState::new(commands, &self.config,
                sess.source, sess.inbound_user.clone(), force_source, native);
            let (task, owner) = Task::owned();
            let cancel = owner.cancel.clone();
            let closed: BoxFuture<'static, ()> = Box::pin(async move {
                let mut changes = subscribe_network_changes();
                tokio::select! {
                    _ = cancel.cancelled() => {},
                    _ = close_rx => {},
                    _ = changes.wait_for(|current| *current != generation) => {},
                }
            });
            let session = DirectSession::new(id, datagram, state, packets,
                closed, DirectLifetime { _permit: permit, _guard: guard, _cleanup: cleanup, _owner: owner }, executor.offload());
            let direct = Some(direct::Lease { generation, state: session.direct.clone() });
            executor.install(session)?;
            return Ok(Arc::new(Association { id, outgoing, control, direct,
                chain: sess.proxy_chain.shared_names(), task }));
        }
        let context = AssociationRelay::new(packets, commands, &self.config,
            sess.source, sess.inbound_user.clone(), force_source, native);
        let replies = self.config.replies.clone();
        let future: BoxFuture<'static, ()> = dispatch_datagram!(datagram, |inner| Box::pin(async move {
            let (_permit, _guard, _cleanup) = (permit, guard, cleanup);
            tokio::select! {
                biased;
                _ = replies.closed() => {},
                _ = close_rx => {},
                _ = relay(inner, context) => {},
            }
        }));
        let task = self.tracker.spawn(future).into();
        Ok(Arc::new(Association { id, outgoing, control, #[cfg(feature = "tun")] direct: None, chain: sess.proxy_chain.shared_names(), task }))
    }

    async fn register(&self, association: &Arc<Association>, sess: &Session,
        tracker: Arc<TrackerInfo>, resolved: Option<IpAddr>, use_resolved: bool,
    ) -> io::Result<UdpFlow> {
        let target = match (use_resolved, resolved) {
            (true, Some(ip)) => SocksAddr::Ip(SocketAddr::new(ip, sess.destination.port())),
            _ => sess.destination.clone(),
        };
        let mut aliases = vec![target.clone()];
        if sess.destination != target { aliases.push(sess.destination.clone()); }
        if let Some(ip) = resolved {
            let address = SocksAddr::Ip(SocketAddr::new(ip, sess.destination.port()));
            if !aliases.contains(&address) { aliases.push(address); }
        }
        let state = Arc::new(FlowState {
            id: sess.id, source: sess.source, target,
            original: sess.orig_destination.clone().unwrap_or_else(|| sess.destination.clone()),
            aliases, tracker: tracker.clone(), activity: Arc::new(ReplyActivity::new()),
            events: self.config.closed_flows.clone(),
            _guard: TrackGuard::new(sess.id, self.config.manager.clone()),
        });
        let (close_tx, close_rx) = oneshot::channel();
        let (tx, rx) = oneshot::channel();
        association.control.send(Registration { state: state.clone(), close_rx, reply: tx })
            .await.map_err(|_| closed())?;
        rx.await.map_err(|_| closed())??;
        self.config.manager.track(sess.id, tracker, close_tx);
        #[cfg(feature = "tun")]
        let direct_registration = association.direct.as_ref().and_then(|lease|
            self.config.direct.as_ref().and_then(|path| path.registration(&state, lease.generation, &self.config.allow_quic)));
        Ok(UdpFlow { state, association: association.clone(), #[cfg(feature = "tun")] _direct_registration: direct_registration })
    }
}

struct Association {
    id: u64,
    #[cfg(feature = "tun")]
    direct: Option<direct::Lease>,
    outgoing: mpsc::Sender<Outgoing>, control: mpsc::Sender<Registration>,
    chain: Vec<Arc<str>>, task: Task,
}
impl Drop for Association { fn drop(&mut self) { self.task.abort(); } }
struct Outgoing { id: u64, packet: UdpPacket }
struct Registration {
    state: Arc<FlowState>, close_rx: oneshot::Receiver<()>, reply: oneshot::Sender<io::Result<()>>,
}
fn closed() -> io::Error { io::Error::new(io::ErrorKind::BrokenPipe, "UDP association closed") }

#[cfg(test)]
pub(crate) mod tests;


pub(crate) struct UdpConnectContext<'a> {
    pub pool: &'a Arc<UdpAssociationPool>,
    pub rule: Option<&'a Rule>,
}

impl DatagramConnector for UdpConnectContext<'_> {
    type Datagram = UdpFlow;

    fn connect<'a>(&'a self, handler: &'a ProtocolOutbound, sess: &'a Session,
        resolver: ThreadSafeDNSResolver,
    ) -> BoxFuture<'a, io::Result<UdpFlow>> {
        let tracker = Arc::new(TrackerInfo::new(sess.clone(), self.rule));
        self.pool.connect(handler, sess, resolver, tracker)
    }
}
