//! Owner-local receive slots. A slot is writable only after every Bytes view
//! has gone away; retained datagrams never borrow the next receive operation.
use std::{mem::MaybeUninit, sync::Arc};
use bytes::Bytes;
use super::MAX_DATAGRAM_SIZE;
#[cfg(any(all(any(target_os = "linux", target_os = "android"), feature = "tun"), test))]
use super::MAX_GRO_PACKETS;
#[cfg(any(target_os = "linux", all(target_os = "android", feature = "tun")))]
use super::native::RecvWorkspace;

const MAX_CACHED_SLOTS: usize = 128;

struct Slot(Box<[MaybeUninit<u8>]>);
pub(crate) struct Loan(Arc<Slot>);
struct View { slot: Arc<Slot>, length: usize }
impl AsRef<[u8]> for View {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: freeze exposes only the prefix initialized by the receive
        // syscall. Shared ownership prevents reuse until the final view drops.
        unsafe { std::slice::from_raw_parts(self.slot.0.as_ptr().cast(), self.length) }
    }
}
impl Loan {
    pub fn pointer(&mut self) -> *mut MaybeUninit<u8> {
        Arc::get_mut(&mut self.0).expect("exclusive UDP receive slot").0.as_mut_ptr()
    }
    /// Returns a borrowed slice over the initialized prefix without cloning Arc.
    ///
    /// # Safety
    /// The caller must have initialized `..length` through `pointer()`.
    #[cfg(any(all(any(target_os = "linux", target_os = "android"), feature = "tun"), test))]
    pub unsafe fn as_bytes(&self, length: usize) -> &[u8] {
        assert!(length <= MAX_DATAGRAM_SIZE);
        // SAFETY: caller guarantees `..length` was initialized by the receive syscall.
        unsafe { std::slice::from_raw_parts(self.0.0.as_ptr().cast(), length) }
    }
    /// The caller must have initialized this entire prefix through pointer().
    pub unsafe fn freeze(&self, length: usize) -> Bytes {
        assert!(length <= MAX_DATAGRAM_SIZE);
        Bytes::from_owner(View { slot: self.0.clone(), length })
    }
}
#[derive(Default)]
pub(crate) struct ReceiveSlots {
    pool: Vec<Loan>,
    #[cfg(any(all(any(target_os = "linux", target_os = "android"), feature = "tun"), test))]
    active: Vec<Loan>,
    #[cfg(any(target_os = "linux", all(target_os = "android", feature = "tun")))]
    workspace: Box<RecvWorkspace>,
}
impl ReceiveSlots {
    #[cfg(any(target_os = "linux", all(target_os = "android", feature = "tun")))]
    pub(super) fn workspace_mut(&mut self) -> &mut RecvWorkspace {
        &mut self.workspace
    }

    #[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun"))]
    pub(super) fn workspace(&self) -> &RecvWorkspace {
        &self.workspace
    }

    fn take_free_slot(&mut self) -> Loan {
        // LIFO scan for an exclusively owned slot so retained views on one
        // flow never force another flow to discard and reallocate slots.
        let mut i = self.pool.len();
        while i > 0 {
            i -= 1;
            if Arc::strong_count(&self.pool[i].0) == 1 {
                return self.pool.swap_remove(i);
            }
        }
        Loan(Arc::new(Slot(Box::new_uninit_slice(MAX_DATAGRAM_SIZE))))
    }

    #[cfg(any(all(any(target_os = "linux", target_os = "android"), feature = "tun"), test))]
    pub(super) fn prepare_active_ptrs(
        &mut self,
        limit: usize,
        ptrs: &mut [*mut MaybeUninit<u8>; MAX_GRO_PACKETS],
    ) {
        assert!(limit <= MAX_GRO_PACKETS);
        while self.active.len() < limit {
            let slot = self.take_free_slot();
            self.active.push(slot);
        }
        for i in 0..limit {
            if Arc::strong_count(&self.active[i].0) != 1 {
                let replacement = self.take_free_slot();
                let old = std::mem::replace(&mut self.active[i], replacement);
                self.keep(old);
            }
            ptrs[i] = self.active[i].pointer();
        }
    }

    #[cfg(any(all(any(target_os = "linux", target_os = "android"), feature = "tun"), test))]
    pub(super) fn active_slot(&self, index: usize) -> &Loan {
        &self.active[index]
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn acquire<const N: usize>(&mut self, limit: usize) -> [Option<Loan>; N] {
        assert!(limit <= N);
        let mut slots = std::array::from_fn(|_| None);
        for slot in &mut slots[..limit] {
            *slot = Some(self.take_free_slot());
        }
        slots
    }

    pub fn keep(&mut self, slot: Loan) {
        if self.pool.len() < MAX_CACHED_SLOTS {
            self.pool.push(slot);
            return;
        }
        if Arc::strong_count(&slot.0) == 1
            && let Some(pos) = self.pool.iter().position(|entry| Arc::strong_count(&entry.0) > 1)
        {
            self.pool[pos] = slot;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn released_slots_are_reused_and_retained_views_survive_replacement() {
        let mut pool = ReceiveSlots::default();
        let mut first = pool.acquire::<1>(1)[0].take().unwrap();
        let pointer = first.pointer();
        // SAFETY: the exclusive loan initializes its first byte before exposing it.
        unsafe { pointer.write(MaybeUninit::new(7)); }
        assert_eq!(unsafe { first.as_bytes(1) }, &[7]);
        let view = unsafe { first.freeze(1) };
        pool.keep(first);
        drop(view);
        let mut reused = pool.acquire::<1>(1)[0].take().unwrap();
        assert_eq!(reused.pointer(), pointer);
        // SAFETY: the initialized prefix remains intact across reuse.
        let retained = unsafe { reused.freeze(1) };
        pool.keep(reused);
        let mut replacement = pool.acquire::<1>(1)[0].take().unwrap();
        assert_ne!(replacement.pointer(), pointer);
        pool.keep(replacement);
        drop(pool);
        assert_eq!(&retained[..], &[7]);
    }
    #[test]
    fn cache_follows_batch_demand_instead_of_accumulating_retained_owners() {
        let mut pool = ReceiveSlots::default();
        let mut views = Vec::new();
        for _ in 0..20 {
            for slot in pool.acquire::<8>(8) {
                let mut slot = slot.unwrap();
                // SAFETY: initialize the complete prefix before retaining it.
                unsafe { slot.pointer().write(MaybeUninit::new(9)); }
                views.push(unsafe { slot.freeze(1) });
                pool.keep(slot);
            }
            assert!(pool.pool.len() <= MAX_CACHED_SLOTS);
        }
        // Returning idle slots evicts retained owners rather than growing unboundedly.
        for slot in pool.acquire::<8>(8) {
            pool.keep(slot.unwrap());
        }
        assert_eq!(pool.pool.len(), MAX_CACHED_SLOTS);
        assert_eq!(
            pool.pool.iter().filter(|entry| Arc::strong_count(&entry.0) == 1).count(),
            8
        );
        drop(pool);
        assert!(views.iter().all(|view| view.as_ref() == [9]));
    }
    #[test]
    fn concurrent_flows_reuse_freed_slots_without_thrashing() {
        let mut pool = ReceiveSlots::default();
        let mut flow_a_views = Vec::new();
        for slot in pool.acquire::<4>(4) {
            let mut slot = slot.unwrap();
            unsafe { slot.pointer().write(MaybeUninit::new(1)); }
            flow_a_views.push(unsafe { slot.freeze(1) });
            pool.keep(slot);
        }
        // Flow B allocates 4 fresh slots while flow A still holds views.
        let mut flow_b_ptrs = Vec::new();
        for slot in pool.acquire::<4>(4) {
            let mut slot = slot.unwrap();
            flow_b_ptrs.push(slot.pointer());
            pool.keep(slot);
        }
        assert_eq!(pool.pool.len(), 8);
        // Drop flow A's views; next acquire should reuse existing slots (no new allocations).
        flow_a_views.clear();
        let mut reused_ptrs = Vec::new();
        for slot in pool.acquire::<8>(8) {
            let mut slot = slot.unwrap();
            reused_ptrs.push(slot.pointer());
            pool.keep(slot);
        }
        assert_eq!(pool.pool.len(), 8);
        for ptr in &flow_b_ptrs {
            assert!(reused_ptrs.contains(ptr));
        }
    }

    #[test]
    fn inplace_active_slots_reuse_ptrs_and_replace_only_frozen_slots() {
        let mut pool = ReceiveSlots::default();
        let mut ptrs_first = [std::ptr::null_mut(); MAX_GRO_PACKETS];
        let mut ptrs_second = [std::ptr::null_mut(); MAX_GRO_PACKETS];

        pool.prepare_active_ptrs(4, &mut ptrs_first);
        pool.prepare_active_ptrs(4, &mut ptrs_second);
        assert_eq!(&ptrs_first[..4], &ptrs_second[..4]);

        for (i, &ptr) in ptrs_first[..4].iter().enumerate() {
            // SAFETY: exclusive active slot owns its uninitialized buffer.
            unsafe { ptr.write(MaybeUninit::new(i as u8 + 10)); }
        }
        // SAFETY: slot 1's first byte was initialized above.
        let retained = unsafe { pool.active_slot(1).freeze(1) };
        let mut ptrs_after = [std::ptr::null_mut(); MAX_GRO_PACKETS];
        pool.prepare_active_ptrs(4, &mut ptrs_after);
        assert_eq!(ptrs_after[0], ptrs_first[0]);
        assert_ne!(ptrs_after[1], ptrs_first[1]);
        assert_eq!(ptrs_after[2], ptrs_first[2]);
        assert_eq!(ptrs_after[3], ptrs_first[3]);

        // SAFETY: active[1] is exclusively owned replacement storage.
        unsafe { ptrs_after[1].write(MaybeUninit::new(99)); }
        assert_eq!(retained.as_ref(), &[11]);

        drop(retained);
        let mut ptrs_reused = [std::ptr::null_mut(); MAX_GRO_PACKETS];
        pool.prepare_active_ptrs(5, &mut ptrs_reused);
        assert_eq!(ptrs_reused[4], ptrs_first[1]);
    }
}
