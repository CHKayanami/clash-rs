//! Shared flow state and timeout interpretation for BPF and userspace cleanup.
use crate::FlowTrackEntry;

pub mod gate;
pub const DIRECT: u32 = 1 << 31;
pub const PENDING: u32 = 1 << 30;
pub const FIN_FWD: u32 = 1 << 29;
pub const FIN_REV: u32 = 1 << 28;
// Established TCP has no phase bits. Only direct TCP records traffic since the
// collector last folded the mark into the timestamp.
pub const ACTIVE: u32 = 1 << 27;
pub const CLOSING: u32 = FIN_FWD | FIN_REV;
pub const TCP_PHASE: u32 = PENDING | CLOSING;
// Only the compact activity token shrinks. Writers and GC compare all 64
// bits of FlowTrackEntry.generation under the bucket gate.
pub const MAX_GENERATION: u64 = ACTIVE as u64 - 1;
pub const TCP_ACTIVITY_INTERVAL: u32 = 30;
// Give an established socket time to reach accept(). Only unowned proxy
// entries are eligible for GC, regardless of how long a relay stays idle.
pub const TCP_ACCEPT_TIMEOUT: u32 = 60;
pub const TCP_DIRECT_IDLE: u32 = 240;
pub const TCP_PENDING_TIMEOUT: u32 = 60;
pub const TCP_HALF_CLOSE_TIMEOUT: u32 = 180;
const UDP_IDLE_SECONDS: u32 = 120;
const UDP_REFRESH_SECONDS: u32 = 1;
pub const UDP_TIMEOUT: u32 = UDP_IDLE_SECONDS + UDP_REFRESH_SECONDS;
pub const UDP_REFRESH_NS: u64 = UDP_REFRESH_SECONDS as u64 * 1_000_000_000;
pub const UDP_TIMEOUT_NS: u64 = UDP_TIMEOUT as u64 * 1_000_000_000;
pub const TCP_CLOSING_TIMEOUT: u32 = 10;

#[inline(always)]
pub fn udp_reply_expired(last_seen_ns: u64, now: u64) -> bool {
    now.saturating_sub(last_seen_ns) > UDP_TIMEOUT_NS
}

#[inline(always)]
pub fn word(token: u32, seconds: u32) -> u64 { ((token as u64) << 32) | seconds as u64 }
#[inline(always)]
pub fn token(value: u64) -> u32 { (value >> 32) as u32 }
#[inline(always)]
pub fn seconds(value: u64) -> u32 { value as u32 }
#[inline(always)]
pub fn incarnation(value: u64) -> u32 { token(value) & MAX_GENERATION as u32 }

/// Packet paths expire timed phases only. Established TCP idle expiry
/// belongs to the collector so that a packet can renew an unmarked flow.
#[inline(always)]
pub fn expired(value: u64, stamp: u32, udp: bool) -> bool {
    // Signed modular age handles the seconds counter wrapping after 136 years
    // and a packet timestamp sampled before another CPU's newer refresh.
    let age = stamp.wrapping_sub(seconds(value)) as i32;
    if udp { age > UDP_TIMEOUT as i32 }
    else {
        match token(value) & TCP_PHASE {
            0 => false,
            PENDING => age > TCP_PENDING_TIMEOUT as i32,
            CLOSING => age > TCP_CLOSING_TIMEOUT as i32,
            // Only the collector knows whether a proxy relay is still alive.
            _ => token(value) & DIRECT != 0 && age > TCP_HALF_CLOSE_TIMEOUT as i32,
        }
    }
}

/// The first eight bytes of FlowTrackEntry are an aligned atomic activity
/// word. All live BPF accesses must use this width; userspace fixture writes
/// are permitted only while packet execution is stopped.
///
/// # Safety
/// `ptr` must address a live, eight-byte aligned FlowTrackEntry allocation.
#[inline(always)]
pub unsafe fn load_activity(ptr: *const FlowTrackEntry) -> u64 {
    let raw = unsafe { gate::load_u64(ptr.cast()) };
    if cfg!(target_endian = "little") { raw } else { raw.rotate_left(32) }
}

/// # Safety
/// `ptr` must address a live, eight-byte aligned FlowTrackEntry allocation.
/// The caller must own its writer gate and preserve the record's generation.
#[inline(always)]
pub unsafe fn store_activity(ptr: *mut FlowTrackEntry, activity: u64) {
    let raw = if cfg!(target_endian = "little") { activity } else { activity.rotate_left(32) };
    unsafe { gate::store_u64(ptr.cast(), raw); }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transition { Keep, Retire, Activity(u64) }

/// A single FIN still permits traffic in the opposite direction.
#[inline(always)]
pub fn needs_owner_check(id: u32) -> bool {
    id & (DIRECT | PENDING) == 0 && id & CLOSING != CLOSING
}

/// Both the userspace scan and the gated BPF recheck use the same policy.
/// An observed mark always takes priority, even after a delayed sweep.
#[inline(always)]
pub fn gc_transition(activity: u64, stamp: u32, udp: bool) -> Transition {
    let id = token(activity);
    let age = stamp.wrapping_sub(seconds(activity)) as i32;
    if !udp && needs_owner_check(id) {
        let timeout = if id & CLOSING == 0 { TCP_ACCEPT_TIMEOUT }
            else { TCP_HALF_CLOSE_TIMEOUT };
        return if age > timeout as i32 { Transition::Retire } else { Transition::Keep };
    }
    if udp || id & TCP_PHASE != 0 {
        return if expired(activity, stamp, udp) { Transition::Retire }
            else { Transition::Keep };
    }
    if id & ACTIVE != 0 {
        return if age >= TCP_ACTIVITY_INTERVAL as i32 {
            Transition::Activity(word(id & !ACTIVE, stamp))
        } else { Transition::Keep };
    }
    if age > TCP_DIRECT_IDLE as i32 { Transition::Retire } else { Transition::Keep }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event { Udp, Syn, Ack, FinForward, FinReverse, Rst, RstReverse, Other, Mark }

impl Event {
    #[inline(always)]
    pub fn tcp(flags: u8, reverse: bool) -> Self {
        if flags & 0x04 != 0 {
            return if reverse { Self::RstReverse } else { Self::Rst };
        }
        if flags & 0x01 != 0 {
            return if reverse { Self::FinReverse } else { Self::FinForward };
        }
        if !reverse {
            match flags & 0x12 {
                0x02 => return Self::Syn,
                0x10 => return Self::Ack,
                _ => {}
            }
        }
        Self::Other
    }

    #[inline(always)]
    pub fn can_create(self) -> bool {
        matches!(self, Self::Udp | Self::Syn)
    }

    #[inline(always)]
    pub fn initial_phase(self) -> u32 {
        match self {
            Self::Syn => PENDING,
            Self::FinForward => FIN_FWD,
            Self::FinReverse => FIN_REV,
            Self::Rst | Self::RstReverse => CLOSING,
            _ => 0,
        }
    }

    /// Only a route refresh within the same decision preserves TCP progress.
    #[inline(always)]
    pub fn publication_phase(self, previous: u32, direct: bool) -> u32 {
        if previous == 0 || self == Self::Syn || (previous & DIRECT != 0) != direct {
            self.initial_phase()
        } else {
            previous & (TCP_PHASE | ACTIVE)
        }
    }

    #[inline(always)]
    pub fn changes_state(self, id: u32) -> bool {
        match self {
            Self::Syn => true,
            Self::Ack => id & PENDING != 0,
            Self::FinForward => id & FIN_FWD == 0,
            Self::FinReverse => id & FIN_REV == 0,
            Self::Rst | Self::RstReverse => id & CLOSING != CLOSING,
            _ => false,
        }
    }
}

/// Called only after re-reading the entry under its writer gate. An operation
/// that observed an older incarnation must not refresh, close or retire it.
#[inline(always)]
pub fn transition(activity: u64, generation: u64, observed: u64,
    stamp: u32, event: Event,
) -> Transition {
    if generation != observed { return Transition::Keep; }
    if event == Event::Mark {
        // A concurrent FIN may have changed phase without replacing the entry.
        return if token(activity) & (DIRECT | TCP_PHASE | ACTIVE) == DIRECT {
            Transition::Activity(word(token(activity) | ACTIVE, seconds(activity)))
        } else { Transition::Keep };
    }
    if event == Event::Syn || expired(activity, stamp, event == Event::Udp) {
        return Transition::Retire;
    }
    let mut id = token(activity);
    if event.changes_state(id) {
        id = (id & !(PENDING | ACTIVE)) | event.initial_phase();
        if event == Event::Ack && id & DIRECT != 0 { id |= ACTIVE; }
    } else if event != Event::Udp && id & CLOSING == 0 {
        // Neither SYN+ACK nor unrelated packets extend the handshake window.
        return Transition::Keep;
    }
    let latest = if stamp.wrapping_sub(seconds(activity)) as i32 > 0 {
        stamp
    } else { seconds(activity) };
    let next = word(id, latest);
    if next == activity { Transition::Keep } else { Transition::Activity(next) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn activity_atomic_access_preserves_the_public_field_layout() {
        let mut entry = FlowTrackEntry { last_seen_seconds: 100, state: 7 | DIRECT,
            ..FlowTrackEntry::default() };
        assert_eq!(unsafe { load_activity(&entry) }, entry.activity());
        let next = word(9 | CLOSING, 200);
        unsafe { store_activity(&mut entry, next); }
        assert_eq!(entry.activity(), next);
        assert_eq!(unsafe { load_activity(&entry) }, next);
        assert_eq!(entry.generation, 0);
    }

    #[test]
    fn age_handles_stale_samples_and_seconds_wrap() {
        assert!(!expired(word(1, 100), 99, true));
        assert!(!expired(word(1, u32::MAX - 10), 20, true));
        assert!(expired(word(1, u32::MAX - 200), 20, true));
    }
    #[test]
    fn tcp_active_survives_and_closing_expires() {
        assert!(!expired(word(1 | DIRECT, 10), 100000, false));
        assert!(!expired(word(1 | CLOSING, 10), 20, false));
        assert!(expired(word(1 | CLOSING, 10), 21, false));
    }
    #[test]
    fn only_syn_can_start_tcp_tracking() {
        for flags in 0..=u8::MAX {
            assert_eq!(Event::tcp(flags, false).can_create(), flags & 0x17 == 2);
            assert!(!Event::tcp(flags, true).can_create());
        }
        assert!(Event::Udp.can_create());
    }

    #[test]
    fn established_activity_is_folded_before_idle_expiry() {
        let idle = TCP_DIRECT_IDLE;
        let id = 1 | DIRECT;
        let start = u32::MAX - 10;
        let refresh = start.wrapping_add(30);
        let marked = word(id | ACTIVE, start);
        assert_eq!(gc_transition(marked, start - 1, false), Transition::Keep);
        assert_eq!(gc_transition(marked, refresh - 1, false), Transition::Keep);
        let clean = word(id, refresh);
        assert_eq!(gc_transition(marked, refresh, false), Transition::Activity(clean));
        let boundary = refresh + idle;
        assert_eq!(gc_transition(clean, boundary, false), Transition::Keep);
        assert_eq!(gc_transition(clean, boundary + 1, false), Transition::Retire);
        assert_eq!(transition(clean, 2, 2, 0, Event::Mark),
            Transition::Activity(word(id | ACTIVE, refresh)));
        assert_eq!(gc_transition(marked, boundary + 1, false),
            Transition::Activity(word(id, boundary + 1)));
        assert_eq!(transition(word(id | FIN_REV, refresh), 2, 2, 0, Event::Mark),
            Transition::Keep);
    }

    #[test]
    fn proxy_activity_is_owned_by_the_relay_even_after_one_fin() {
        let established = word(1, 10);
        assert_eq!(transition(word(1 | PENDING, 1), 2, 2, 10, Event::Ack),
            Transition::Activity(established));
        for phase in [0, FIN_FWD, FIN_REV] {
            let activity = word(1 | phase, 10);
            assert!(needs_owner_check(token(activity)));
            assert!(!expired(activity, 100000, false));
            assert_eq!(transition(activity, 2, 2, 0, Event::Mark), Transition::Keep);
            assert_eq!(gc_transition(activity, 100000, false), Transition::Retire);
        }
        assert_eq!(gc_transition(established, 10 + TCP_ACCEPT_TIMEOUT, false), Transition::Keep);
        for phase in [DIRECT, PENDING, CLOSING] {
            assert!(!needs_owner_check(1 | phase));
        }
    }

    #[test]
    fn publication_keeps_phase_only_for_route_refreshes() {
        let old = 1 | DIRECT | ACTIVE;
        assert_eq!(Event::Syn.publication_phase(old, false), PENDING);
        assert_eq!(Event::Syn.publication_phase(1 | CLOSING, false), PENDING);
        assert_eq!(Event::Ack.publication_phase(old, false), 0);
        assert_eq!(Event::Ack.publication_phase(1 | FIN_REV, false), FIN_REV);
        assert_eq!(Event::Ack.publication_phase(old, true), ACTIVE);
        assert_eq!(Event::Udp.publication_phase(0, false), 0);
    }

    #[test]
    fn state_flags_do_not_change_the_generation() {
        assert_eq!(incarnation(word(1, 10)), incarnation(word(1 | CLOSING | DIRECT | ACTIVE, 11)));
        assert_ne!(incarnation(word(1, 10)), incarnation(word(2, 10)));
    }

    #[test]
    fn delayed_fin_reset_and_expiry_cannot_change_a_new_incarnation() {
        let active = word(2 | DIRECT, 100);
        for event in [Event::Syn, Event::FinForward, Event::FinReverse,
            Event::Rst, Event::RstReverse, Event::Ack, Event::Mark, Event::Udp] {
            assert_eq!(transition(active, 4, 2, 200, event), Transition::Keep);
            assert_eq!(transition(word(2 | CLOSING, 1), 4, 2, 200, event), Transition::Keep);
        }
    }

    #[test]
    fn handshake_and_directional_close_have_distinct_timeouts() {
        let pending = word(1 | DIRECT | PENDING, 10);
        assert!(!expired(pending, 70, false));
        assert!(expired(pending, 71, false));
        assert_eq!(transition(pending, 2, 2, 12, Event::tcp(0x12, true)), Transition::Keep);
        let active = word(1 | DIRECT | ACTIVE, 15);
        assert_eq!(transition(pending, 2, 2, 15, Event::tcp(0x10, false)),
            Transition::Activity(active));
        for reverse in [true, false] {
            let half = word(1 | DIRECT | if reverse { FIN_REV } else { FIN_FWD }, 16);
            assert_eq!(transition(active, 2, 2, 16, Event::tcp(0x11, reverse)),
                Transition::Activity(half));
            assert!(!expired(half, 196, false));
            assert!(expired(half, 197, false));
            assert_eq!(transition(half, 2, 2, 40, Event::tcp(0x11, !reverse)),
                Transition::Activity(word(1 | DIRECT | CLOSING, 40)));
            assert_eq!(transition(pending, 2, 2, 18, Event::tcp(0x14, reverse)),
                Transition::Activity(word(1 | DIRECT | CLOSING, 18)));
        }
    }

    #[test]
    fn current_incarnation_closes_refreshes_and_expires_without_rewinding() {
        let active = word(1 | DIRECT, 100);
        let closing = word(1 | DIRECT | CLOSING, 101);
        assert_eq!(transition(active, 2, 2, 101, Event::Rst), Transition::Activity(closing));
        assert_eq!(transition(closing, 2, 2, 100, Event::Rst), Transition::Keep);
        assert_eq!(transition(closing, 2, 2, 112, Event::Other), Transition::Retire);
        assert_eq!(transition(active, 2, 2, 101, Event::Syn), Transition::Retire);
        assert_eq!(transition(word(1, 100), 2, 2, 101, Event::Udp),
            Transition::Activity(word(1, 101)));
    }
}
