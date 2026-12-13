//! Atomic activity reads and serialized lifecycle changes, including collection.
use core::{
    mem::{align_of, size_of},
    ptr::{addr_of, null, read_volatile},
};
use aya_ebpf_bindings::{bindings::BPF_NOEXIST, helpers::bpf_ktime_get_ns};
use clash_ebpf_common::{DaeEventType, FlowTrackEntry, RedirectEntry, RedirectTuple,
    TrackingGcRequest, tracking::{self, ACTIVE, DIRECT, CLOSING, TCP_PHASE,
        Event, MAX_GENERATION, expired, gc_transition,
        token, word, transition, Transition, load_activity, store_activity, gate::try_lock}};
use crate::{gate, maps::FLOW_TRACK, send_dae_event};

#[derive(Clone, Copy, Default)]
pub struct Decision {
    pub activity: u64,
    pub generation: u64,
    route: RedirectEntry,
    _pad: [u8; 4],
}
impl Decision {
    pub fn is_direct(&self) -> bool { token(self.activity) & DIRECT != 0 }
    pub fn is_redirect(&self) -> bool { self.activity != 0 && !self.is_direct() }
    pub fn matches_route(&self, route: &RedirectEntry) -> bool { self.is_redirect() && self.route == *route }
}

#[repr(C)]
pub struct Scratch {
    pub observed: Decision,
    pub result: Decision,
    pub packet_now: u64,
}

#[inline(always)]
fn now() -> u32 { (unsafe { bpf_ktime_get_ns() } / 1_000_000_000) as u32 }

pub const FOUND: u32 = 1;
pub const BUSY: u32 = 4;
pub const DIRECT_HIT: u32 = DIRECT;

#[derive(Clone, Copy)]
pub enum Path { Forward, DirectReply, ProxyReply }

/// Copy only when a caller needs an owned decision for publication. The
/// allocation is RCU protected for this invocation; route/generation never
/// change in place, and activity must be read with one aligned atomic load.
///
/// # Safety
/// `ptr` must be a non-null FLOW_TRACK allocation borrowed by this invocation.
#[inline(always)]
pub unsafe fn read_into(ptr: *const FlowTrackEntry, out: &mut Decision) {
    unsafe {
        out.activity = load_activity(ptr);
        out.generation = read_volatile(addr_of!((*ptr).generation));
        out.route = if token(out.activity) & DIRECT != 0 { RedirectEntry::default() }
            else { read_volatile(addr_of!((*ptr).route)) };
        out._pad = [0; 4];
    }
}

/// # Safety
/// `ptr` must be a non-null FLOW_TRACK allocation borrowed by this invocation.
#[inline(always)]
pub unsafe fn route_matches(ptr: *const FlowTrackEntry, route: &RedirectEntry) -> bool {
    unsafe { route_words_match(addr_of!((*ptr).route), route) }
}

/// # Safety
/// `ptr` must point to an immutable route in a live map allocation for this
/// invocation. All 20 bytes are initialized, including the explicit padding.
#[inline(always)]
pub unsafe fn route_words_match(ptr: *const RedirectEntry, route: &RedirectEntry) -> bool {
    const {
        assert!(size_of::<RedirectEntry>() == 5 * size_of::<u32>());
        assert!(align_of::<RedirectEntry>() >= align_of::<u32>());
    }
    let stored = ptr.cast::<u32>();
    let candidate = (route as *const RedirectEntry).cast::<u32>();
    unsafe {
        read_volatile(stored) == *candidate
            && read_volatile(stored.add(1)) == *candidate.add(1)
            && read_volatile(stored.add(2)) == *candidate.add(2)
            && read_volatile(stored.add(3)) == *candidate.add(3)
            && read_volatile(stored.add(4)) == *candidate.add(4)
    }
}

/// # Safety
/// Same invocation-scoped RCU lifetime as route_matches. No pointer is retained.
#[inline(always)]
pub unsafe fn route(ptr: *const FlowTrackEntry) -> RedirectEntry {
    unsafe { read_volatile(addr_of!((*ptr).route)) }
}

/// Return only a borrowed map pointer and compact status on the hot path.
/// No pointer may escape this BPF invocation or be written through by a caller.
/// Misses and BUSY both return null; callers must check status before treating
/// null as permission to classify a new flow. DIRECT_HIT belongs to this
/// allocation, whose decision is immutable even if the map key is replaced.
#[inline(never)]
pub fn lookup_ref(tuple: &RedirectTuple, event: Event, path: Path, packet_now: u64,
    status: &mut u32,
) -> *const FlowTrackEntry {
    *status = 0;
    let Some(ptr) = FLOW_TRACK.get_ptr_mut(tuple) else { return null(); };
    let activity = unsafe { load_activity(ptr) };
    let id = token(activity);
    // Check ownership before a reply can enter the writer path. Replacements
    // are fenced by the generation check inside transition.
    match path {
        Path::DirectReply if id & DIRECT == 0 => return null(),
        Path::ProxyReply if id & DIRECT != 0 => return null(),
        _ => {}
    }
    let udp = event == Event::Udp;
    if id & TCP_PHASE == 0 && matches!(event, Event::Ack | Event::Other) {
        if id & (DIRECT | ACTIVE) == DIRECT {
            return lookup_slow(tuple, ptr, Event::Mark, 0, status);
        }
        *status = FOUND | (id & DIRECT);
        return ptr;
    }
    let change = event.changes_state(id);
    let stamp = if udp { (packet_now / 1_000_000_000) as u32 }
        else if id & TCP_PHASE != 0 || change { now() } else { 0 };
    let due = (udp || id & CLOSING != 0)
        && stamp.wrapping_sub(tracking::seconds(activity)) as i32 > 0;
    if !change && !due && !expired(activity, stamp, udp) {
        *status = FOUND | (id & DIRECT);
        return ptr;
    }
    lookup_slow(tuple, ptr, event, stamp, status)
}

#[inline(never)]
fn lookup_slow(tuple: &RedirectTuple, observed: *const FlowTrackEntry, event: Event,
    stamp: u32, status: &mut u32,
) -> *const FlowTrackEntry {
    let expected = unsafe { read_volatile(addr_of!((*observed).generation)) };
    let activity = unsafe { load_activity(observed) };
    *status = BUSY;
    let Some(epoch) = gate::word(gate::bucket(tuple)) else { return null(); };
    let mut guard = try_lock(epoch);
    if guard.is_none() && (event == Event::Mark
        || matches!(event, Event::FinReverse | Event::RstReverse))
    {
        // Recheck the immutable route identity after contention. A replacement
        // must never receive this packet's mark or supply a fallback route.
        let Some(current) = FLOW_TRACK.get_ptr_mut(tuple) else { return null(); };
        if unsafe { read_volatile(addr_of!((*current).generation)) } != expected {
            return null();
        }
        let live = unsafe { load_activity(current) };
        let id = token(live);
        if event != Event::Mark {
            // Forward a proxy FIN/RST even if its phase update must be skipped.
            if id & DIRECT != 0 || expired(live, stamp, false) { return null(); }
            *status = FOUND;
            return current;
        }
        if id & TCP_PHASE != 0 { return null(); }
        if id & ACTIVE != 0 {
            *status = FOUND | (id & DIRECT);
            return current;
        }
        // Only the first unmarked packet retries, never spin on a busy bucket.
        guard = try_lock(epoch);
        if guard.is_none() { guard = try_lock(epoch); }
        // Never use the original RCU pointer after a failed mark. A collector
        // may already own the gate and be retiring this direct flow.
        if guard.is_none() { return null(); }
    }
    let Some(_guard) = guard else {
        // Optional activity refresh may defer; identity changes fail closed.
        if !event.changes_state(token(activity))
            && !expired(activity, stamp, event == Event::Udp) {
            *status = FOUND | (token(activity) & DIRECT);
            return observed;
        }
        return null();
    };
    let Some(ptr) = FLOW_TRACK.get_ptr_mut(tuple) else {
        *status = 0;
        return null();
    };
    let generation = unsafe { read_volatile(addr_of!((*ptr).generation)) };
    let mut activity = unsafe { load_activity(ptr) };
    match transition(activity, generation, expected, stamp, event) {
        Transition::Keep => {}
        Transition::Retire => {
            if FLOW_TRACK.remove(tuple).is_err() { return null(); }
            *status = 0;
            return null();
        }
        Transition::Activity(next) => {
            unsafe { store_activity(ptr, next); }
            activity = next;
        }
    }
    *status = FOUND | (token(activity) & DIRECT);
    ptr
}

/// Cold/full-parser callers still need an owned snapshot for publication.
#[inline(never)]
pub fn lookup_into(tuple: &RedirectTuple, event: Event, packet_now: u64, out: &mut Decision) -> u32 {
    let mut status = 0;
    let ptr = lookup_ref(tuple, event, Path::Forward, packet_now, &mut status);
    if ptr.is_null() { *out = Decision::default(); }
    else { unsafe { read_into(ptr, out); } }
    status
}

#[inline(never)]
pub fn publish_into(tuple: &RedirectTuple, observed: &Decision, route: Option<&RedirectEntry>, event: Event, out: &mut Decision) -> bool {
    *out = Decision::default();
    let Some(epoch) = gate::word(gate::bucket(tuple)) else { return false; };
    let Some(guard) = try_lock(epoch) else { return false; };
    let current = FLOW_TRACK.get_ptr_mut(tuple);
    if let Some(ptr) = current {
        unsafe { read_into(ptr, out); }
        // NOEXIST losers and delayed publishers adopt the winner; they cannot
        // replace a newer incarnation with a decision made from an old one.
        if observed.generation == 0 || out.generation != observed.generation { return true; }
    }
    // A route refresh racing GC must never resurrect a retired TCP tuple.
    if current.is_none() && !event.can_create() { return false; }
    let stamp = now();
    let generation = guard.generation();
    let id = ((generation as u32) & MAX_GENERATION as u32).max(1)
        | if route.is_none() { DIRECT } else { 0 }
        | event.publication_phase(token(out.activity), route.is_none());
    let initial = FlowTrackEntry { last_seen_seconds: stamp, state: id,
        route: route.copied().unwrap_or_default(), _pad: [0; 4], generation };
    let flags = if current.is_none() { BPF_NOEXIST as u64 } else { 0 };
    if FLOW_TRACK.insert(tuple, &initial, flags).is_ok() {
        out.activity = word(id, stamp);
        out.generation = generation;
        out.route = initial.route;
        true
    } else {
        send_dae_event(if tuple.proto == 6 { DaeEventType::TcpConnOverflow as u32 }
            else { DaeEventType::UdpConnOverflow as u32 }, 0, None, 0, tuple.proto,
            None, None, 0, 0);
        false
    }
}

#[inline(never)]
pub fn collect(request: &TrackingGcRequest) -> i32 {
    let Some(epoch) = gate::word(gate::bucket(&request.tuple)) else { return 0; };
    let Some(_guard) = try_lock(epoch) else { return 0; };
    let Some(ptr) = FLOW_TRACK.get_ptr_mut(&request.tuple) else { return 0; };
    let generation = unsafe { read_volatile(addr_of!((*ptr).generation)) };
    let activity = unsafe { load_activity(ptr) };
    if generation != request.generation || activity != request.activity {
        return 0;
    }
    match gc_transition(activity, now(), request.tuple.proto == 17) {
        Transition::Keep => 0,
        Transition::Activity(next) => {
            // Same gate and aligned 64-bit store as packet writers. Only
            // deletions set a result bit in the collector's occupancy mask.
            unsafe { store_activity(ptr, next); }
            0
        }
        Transition::Retire => FLOW_TRACK.remove(&request.tuple).is_ok() as i32,
    }
}
