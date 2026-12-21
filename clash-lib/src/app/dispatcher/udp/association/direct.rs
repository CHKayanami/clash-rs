//! TUN-owned data shortcuts retain the association's routing and mapping lease.
use std::{collections::{HashMap, hash_map::Entry}, net::SocketAddr, num::NonZeroU16, ops::Range, sync::{Arc, Weak, atomic::{AtomicBool, AtomicU64, Ordering}}};
use bytes::Bytes;
use dashmap::DashMap;
use tokio::time::Instant;
use clash_netstack::Packet;
#[cfg(test)]
use clash_netstack::parse_udp_packet;
use crate::{app::net::network_generation, proxy::datagram::{UdpPacket, segments::DatagramSegments}, session::SocksAddr};
use super::{Association, Outgoing, flow::{FlowState, ReplyActivity}, task::{DirectState, DirectStatus}};
use parking_lot::Mutex;
pub(crate) mod engine;
use super::super::is_short_flow_port;

#[cfg_attr(not(all(any(target_os = "linux", target_os = "android"), feature = "tun")), allow(dead_code))]
#[derive(Clone, Copy)]
pub(crate) struct BorrowedUdpReply<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: &'a [u8],
    pub size: Option<NonZeroU16>,
}

pub(crate) struct DirectReply {
    pub group: DatagramSegments,
    pub compact: bool,
}

pub(crate) struct Upload {
    association: u64,
    slot: usize,
    id: u64,
    source: SocketAddr,
    destination: SocketAddr,
    frame: Packet,
    payload: Range<usize>,
    segmentation: Option<u16>,
}

impl Upload {
    fn data(&self) -> &[u8] { &self.frame.data()[self.payload.clone()] }
    // Only retained Pending data crosses into the ordinary owned queue.
    fn retain(&self) -> Outgoing { self.retain_from(0) }
    fn retain_from(&self, offset: usize) -> Outgoing {
        Outgoing { id: self.id, packet: UdpPacket { data: Bytes::copy_from_slice(&self.data()[offset..]),
            src_addr: self.source.into(), dst_addr: self.destination.into(), inbound_user: None } }
    }
}

const INVALIDATION_LOG_CAP: usize = 256;
type FlowKey = (SocketAddr, SocketAddr);

struct InvalidationLog {
    ring: [Option<FlowKey>; INVALIDATION_LOG_CAP],
}

#[derive(Default)]
pub(crate) struct UploadCache {
    revision: u64,
    entries: HashMap<FlowKey, Live>,
    stale: Vec<FlowKey>,
}
struct Live {
    id: u64,
    generation: u64,
    allow_quic: Arc<AtomicBool>,
    activity: Arc<ReplyActivity>,
    association: u64,
    direct: Arc<DirectState>,
}
struct Cached {
    id: u64,
    generation: u64,
    allow_quic: Arc<AtomicBool>,
    state: Weak<FlowState>,
    association: Weak<Association>,
}

pub(crate) struct DirectPath {
    executor: engine::Sender,
    revision: AtomicU64,
    invalidations: Mutex<InvalidationLog>,
    uploads: DashMap<FlowKey, Cached>,
}

pub(super) struct Lease {
    pub generation: u64,
    pub state: Arc<DirectState>,
}

pub(super) struct Registration {
    path: Weak<DirectPath>,
    key: FlowKey,
    id: u64,
    generation: u64,
    allow_quic: Arc<AtomicBool>,
}

impl DirectPath {
    pub(crate) fn integrated(mtu: Option<usize>) -> (Arc<Self>, engine::Engine) {
        let (executor, engine) = engine::channel(mtu);
        let path = Arc::new(Self {
            executor,
            revision: AtomicU64::new(0),
            invalidations: Mutex::new(InvalidationLog {
                ring: [None; INVALIDATION_LOG_CAP],
            }),
            uploads: DashMap::new(),
        });
        (path, engine)
    }

    fn invalidate(&self, key: FlowKey) {
        let mut log = self.invalidations.lock();
        let next = self.revision.load(Ordering::Relaxed).wrapping_add(1);
        log.ring[(next as usize) % INVALIDATION_LOG_CAP] = Some(key);
        self.revision.store(next, Ordering::Release);
    }

    fn sync_cache(&self, cache: &mut UploadCache, observed: u64) {
        if cache.entries.is_empty() {
            cache.revision = observed;
            return;
        }
        cache.stale.clear();
        let current = {
            let log = self.invalidations.lock();
            let current = self.revision.load(Ordering::Acquire);
            let delta = current.wrapping_sub(cache.revision);
            if delta == 0 {
                return;
            }
            if delta <= INVALIDATION_LOG_CAP as u64 {
                for offset in 1..=delta {
                    let rev = cache.revision.wrapping_add(offset);
                    if let Some(key) = log.ring[(rev as usize) % INVALIDATION_LOG_CAP] {
                        cache.stale.push(key);
                    }
                }
            }
            current
        };
        if current.wrapping_sub(cache.revision) > INVALIDATION_LOG_CAP as u64 {
            cache.entries.clear();
            if cache.entries.capacity() > INVALIDATION_LOG_CAP {
                cache.entries.shrink_to(INVALIDATION_LOG_CAP);
            }
        } else {
            for key in cache.stale.drain(..) {
                cache.entries.remove(&key);
            }
        }
        cache.revision = current;
    }
    pub(super) fn executor(&self) -> &engine::Sender { &self.executor }

    pub(super) fn registration(self: &Arc<Self>, state: &Arc<FlowState>, generation: u64, allow_quic: &Arc<AtomicBool>) -> Option<Registration> {
        let SocksAddr::Ip(destination) = state.original else { return None; };
        // Short-flow promotion and sniff decisions stay in the route owner.
        if is_short_flow_port(destination.port()) || is_short_flow_port(state.target.port()) { return None; }
        let key = (state.source, destination);
        Some(Registration { path: Arc::downgrade(self), key, id: state.id,
            generation, allow_quic: allow_quic.clone() })
    }

    /// A cache hit preserves the established route and only skips packet
    /// transport. The cache is scoped to one TUN inbound/security namespace.
    /// Registration is enabled only after TunDatagram applied the full DNS
    /// hijack/route policy and routing completed sniffing. Hijacked queries on
    /// custom ports never reach registration; this does not rely on port 53.
    #[cfg(test)]
    pub(crate) fn upload_frame(&self, packet: Packet, cache: &mut UploadCache, now: Instant) -> Result<Option<Upload>, Packet> {
        let Some(parsed) = parse_udp_packet(&packet) else { return Err(packet); };
        self.upload_parsed(packet, parsed, cache, now)
    }

    pub(crate) fn upload_parsed(&self, packet: Packet,
        (mut source, destination, payload): (SocketAddr, SocketAddr, Range<usize>),
        cache: &mut UploadCache, now: Instant) -> Result<Option<Upload>, Packet> {
        source.set_ip(source.ip().to_canonical());
        let key = (source, destination);
        let revision = self.revision.load(Ordering::Acquire);
        if cache.revision != revision { self.sync_cache(cache, revision); }
        let live = match cache.entries.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(slot) => {
                let Some(entry) = self.uploads.get(&key) else { return Err(packet); };
                let Some((state, association)) = entry.state.upgrade().zip(entry.association.upgrade()) else { return Err(packet); };
                let direct = association.direct.as_ref().expect("DIRECT lease").state.clone();
                slot.insert(Live {
                    id: entry.id,
                    generation: entry.generation,
                    allow_quic: entry.allow_quic.clone(),
                    activity: state.activity.clone(),
                    association: association.id,
                    direct,
                })
            }
        };
        let valid = live.generation == network_generation() && !live.activity.is_closed();
        let slot = match (valid, live.direct.status()) {
            (true, DirectStatus::Active(slot)) => slot,
            // Keep the registration warm until the owner publishes its slot.
            (true, DirectStatus::Pending) => return Err(packet),
            (false, _) | (_, DirectStatus::Finished) => {
                let id = live.id;
                cache.entries.remove(&key);
                self.uploads.remove_if(&key, |_, entry| entry.id == id);
                return Err(packet);
            }
        };
        if destination.port() == 443 && !live.allow_quic.load(Ordering::Relaxed) { return Ok(None); }
        let (id, association) = (live.id, live.association);
        // Activity is observed even on congestion drops, as in routes.packet.
        live.activity.record_upload_at(now);
        let segmentation = packet.udp_segmentation().filter(|&size| size > 0 && payload.len() > usize::from(size));
        Ok(Some(Upload { association, slot, id, source, destination, payload, segmentation, frame: packet }))
    }
}

impl Registration {
    /// Route establishment flushes its buffered first burst before enabling
    /// direct admission. Creating a lease alone must not bypass that handoff.
    pub(super) fn enable(&self, state: &Arc<FlowState>, association: &Arc<Association>) {
        if let Some(path) = self.path.upgrade() {
            let replaced = path.uploads.insert(self.key, Cached { id: self.id, generation: self.generation,
                allow_quic: self.allow_quic.clone(), state: Arc::downgrade(state),
                association: Arc::downgrade(association) });
            if replaced.is_some() {
                path.invalidate(self.key);
            }
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(path) = self.path.upgrade()
            && path.uploads.remove_if(&self.key, |_, entry| entry.id == self.id).is_some() {
            path.invalidate(self.key);
        }
    }
}

#[cfg(test)]
mod tests;
