//! An owner-only FIFO with O(1) deduplication and removal. Removed connections
//! leave no tombstones behind, including while the output link is blocked.
use super::super::connections::SocketHandle;

const NONE: u32 = u32::MAX;

struct Node {
    handle: SocketHandle,
    previous: u32,
    next: u32,
}

pub(super) struct ReadyList {
    slots: Vec<Option<Node>>,
    first: u32,
    last: u32,
    len: usize,
}

impl Default for ReadyList {
    fn default() -> Self {
        Self { slots: Vec::new(), first: NONE, last: NONE, len: 0 }
    }
}

impl ReadyList {
    pub fn is_empty(&self) -> bool { self.first == NONE }

    fn contains(&self, handle: SocketHandle) -> bool {
        self.slots.get(handle.index())
            .and_then(Option::as_ref)
            .is_some_and(|node| node.handle == handle)
    }

    pub fn can_dispatch(&self, handle: SocketHandle) -> bool {
        self.first == NONE || self.slots[self.first as usize].as_ref().unwrap().handle == handle
    }

    pub fn has_other(&self, handle: SocketHandle) -> bool {
        self.len > usize::from(self.contains(handle))
    }

    pub fn push_back(&mut self, handle: SocketHandle) {
        if self.contains(handle) { return; }
        let index = handle.index();
        if index >= self.slots.len() { self.slots.resize_with(index + 1, || None); }
        debug_assert!(self.slots[index].is_none(), "stale TCP handle occupies ready slot");
        let slot = u32::try_from(index).expect("TCP slot index fits u32");
        if self.last != NONE {
            self.slots[self.last as usize].as_mut().unwrap().next = slot;
        } else {
            self.first = slot;
        }
        self.slots[index] = Some(Node { handle, previous: self.last, next: NONE });
        self.last = slot;
        self.len += 1;
    }

    pub fn push_front(&mut self, handle: SocketHandle) {
        if self.contains(handle) { return; }
        let index = handle.index();
        if index >= self.slots.len() { self.slots.resize_with(index + 1, || None); }
        debug_assert!(self.slots[index].is_none(), "stale TCP handle occupies ready slot");
        let slot = u32::try_from(index).expect("TCP slot index fits u32");
        if self.first != NONE {
            self.slots[self.first as usize].as_mut().unwrap().previous = slot;
        } else {
            self.last = slot;
        }
        self.slots[index] = Some(Node { handle, previous: NONE, next: self.first });
        self.first = slot;
        self.len += 1;
    }

    pub fn remove(&mut self, handle: SocketHandle) {
        let index = handle.index();
        let Some(slot) = self.slots.get_mut(index) else { return; };
        let Some(node) = slot.as_ref() else { return; };
        if node.handle != handle { return; }
        let node = slot.take().unwrap();
        if node.previous != NONE {
            self.slots[node.previous as usize].as_mut().unwrap().next = node.next;
        } else {
            self.first = node.next;
        }
        if node.next != NONE {
            self.slots[node.next as usize].as_mut().unwrap().previous = node.previous;
        } else {
            self.last = node.previous;
        }
        self.len -= 1;
    }

    pub fn pop_front(&mut self) -> Option<SocketHandle> {
        if self.first == NONE { return None; }
        let handle = self.slots[self.first as usize].as_ref().unwrap().handle;
        self.remove(handle);
        Some(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn removal_and_requeue_match_fifo_model_without_tombstones() {
        let mut ready = ReadyList::default();
        let mut expected = VecDeque::new();
        let mut seed = 1u64;
        for _ in 0..20000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let handle = SocketHandle::for_test(((seed >> 32) % 64) as u32);
            match seed % 4 {
                0 => {
                    ready.push_back(handle);
                    if !expected.contains(&handle) { expected.push_back(handle); }
                }
                1 => {
                    ready.push_front(handle);
                    if !expected.contains(&handle) { expected.push_front(handle); }
                }
                2 => { ready.remove(handle); expected.retain(|entry| *entry != handle); }
                _ => assert_eq!(ready.pop_front(), expected.pop_front()),
            }
            assert_eq!(ready.len, expected.len());
            assert_eq!(ready.is_empty(), expected.is_empty());
        }
        while let Some(handle) = expected.pop_front() { assert_eq!(ready.pop_front(), Some(handle)); }
        assert_eq!(ready.len, 0);
        assert!(ready.slots.iter().all(Option::is_none));
    }
}
