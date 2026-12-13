//! Client return routing uses the same bucket protocol as its collector.
use core::ptr::{addr_of, addr_of_mut, read_volatile};
use aya_ebpf_bindings::{bindings::BPF_NOEXIST, helpers::bpf_ktime_get_ns};
use clash_ebpf_bpf::policy::udp_reply_refresh_due;
use clash_ebpf_common::{DaeEventType, RedirectEntry, RedirectTuple, TrackingGcRequest,
    UdpReplyEntry, UdpReplyKey, tracking::{udp_reply_expired,
        gate::{load_u64, store_u64, try_lock}}};
use crate::{gate, maps::UDP_REPLY_TRACK, send_dae_event, tracking::route_words_match};

#[inline(always)]
unsafe fn refresh(ptr: *mut UdpReplyEntry, observed: u64, now: u64) {
    if udp_reply_refresh_due(observed, now) {
        // Every mutation and deletion holds the client bucket. A stale clock
        // sample can neither rewind activity nor touch a replacement instance.
        unsafe { store_u64(addr_of_mut!((*ptr).last_seen_ns), now); }
    }
}

/// Only the atomic timestamp changes in place. Route and generation
/// are immutable for this RCU-protected allocation. No pointer escapes the
/// invocation, and mutations always re-lookup under the writer gate.
#[inline(never)]
pub fn publish(tuple: &RedirectTuple, route: &RedirectEntry, now: u64) -> bool {
    let key = UdpReplyKey::from_request(tuple);
    // Only activity is mutable in this invocation-scoped RCU allocation.
    // Generation belongs to writers/GC and is not read on a stable hit.
    let refresh_only = if let Some(ptr) = UDP_REPLY_TRACK.get_ptr_mut(&key) {
        let activity = unsafe { load_u64(addr_of!((*ptr).last_seen_ns)) };
        if !udp_reply_expired(activity, now)
            && unsafe { route_words_match(addr_of!((*ptr).route), route) }
        {
            if !udp_reply_refresh_due(activity, now) {
                return true;
            }
            true
        } else {
            false
        }
    } else {
        false
    };
    let Some(epoch) = gate::word(gate::reply_bucket(&key)) else {
        return false;
    };
    let Some(guard) = try_lock(epoch) else {
        return refresh_only;
    };
    let ptr = UDP_REPLY_TRACK.get_ptr_mut(&key);
    if let Some(ptr) = ptr {
        let old_ts = unsafe { load_u64(addr_of!((*ptr).last_seen_ns)) };
        if !udp_reply_expired(old_ts, now) {
            if !unsafe { route_words_match(addr_of!((*ptr).route), route) } {
                return false;
            }
            unsafe {
                refresh(ptr, old_ts, now);
            }
            return true;
        }
    }
    let state = UdpReplyEntry {
        last_seen_ns: now,
        route: *route,
        _pad: [0; 4],
        generation: guard.generation(),
    };
    let flags = if ptr.is_some() { 0 } else { BPF_NOEXIST as u64 };
    if UDP_REPLY_TRACK.insert(&key, &state, flags).is_ok() {
        return true;
    }
    send_dae_event(
        DaeEventType::UdpConnOverflow as u32,
        0,
        None,
        0,
        17,
        None,
        None,
        0,
        0,
    );
    false
}

/// Scalar status avoids Rust aggregate-return pointers in the BPF ABI.
/// 1 = found (out initialized), 0 = missing/expired, -1 = gate unavailable.
#[inline(never)]
pub fn lookup_into(key: &UdpReplyKey, now: u64, out: &mut RedirectEntry) -> i32 {
    let Some(ptr) = UDP_REPLY_TRACK.get_ptr_mut(key) else { return 0; };
    let activity = unsafe { load_u64(addr_of!((*ptr).last_seen_ns)) };
    if udp_reply_expired(activity, now) { return 0; }
    let ptr = if udp_reply_refresh_due(activity, now) {
        let Some(epoch) = gate::word(gate::reply_bucket(key)) else { return -1; };
        if let Some(_guard) = try_lock(epoch) {
            let Some(current) = UDP_REPLY_TRACK.get_ptr_mut(key) else { return 0; };
            let activity = unsafe { load_u64(addr_of!((*current).last_seen_ns)) };
            // Recheck expiry against the current entry after taking the gate.
            let now = unsafe { bpf_ktime_get_ns() };
            if udp_reply_expired(activity, now) { return 0; }
            unsafe { refresh(current, activity, now); }
            current
        } else {
            ptr
        }
    } else {
        ptr
    };
    // The selected route is immutable for the lifetime of this invocation.
    *out = unsafe { read_volatile(addr_of!((*ptr).route)) };
    1
}

#[inline(never)]
pub fn collect(request: &TrackingGcRequest) -> i32 {
    let key = UdpReplyKey::from_request(&request.tuple);
    let Some(epoch) = gate::word(gate::reply_bucket(&key)) else { return 0; };
    let Some(_guard) = try_lock(epoch) else { return 0; };
    let Some(ptr) = UDP_REPLY_TRACK.get_ptr_mut(&key) else { return 0; };
    let generation = unsafe { read_volatile(addr_of!((*ptr).generation)) };
    let activity = unsafe { load_u64(addr_of!((*ptr).last_seen_ns)) };
    if generation != request.generation || activity != request.activity
        || !udp_reply_expired(activity, unsafe { bpf_ktime_get_ns() }) { return 0; }
    UDP_REPLY_TRACK.remove(&key).is_ok() as i32
}
