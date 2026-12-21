//! Delayed wakes and queued packets must not address a recycled slot.
use std::sync::Arc;
use super::{Entry, Queue, Ready, Session};
#[cfg(test)]
use std::ops::Index;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EntryKey {
    pub slot: usize,
    pub id: u64,
}

#[derive(Default)]
pub(super) struct Entries {
    slots: Vec<Option<Entry>>,
    free: Vec<usize>,
}
impl Entries {
    pub fn insert(&mut self, session: Session, queue: &Arc<Queue>) -> &mut Entry {
        let slot = self.free.pop().unwrap_or_else(|| {
            self.slots.push(None);
            self.slots.len() - 1
        });
        let key = EntryKey { slot, id: session.id };
        let entry = self.slots[slot].insert(Entry {
            session, ready: Ready::new(key, queue),
            output_queued: false, output_frames: 0, output_bytes: 0,
            upload_head: usize::MAX, upload_tail: usize::MAX,
            control_generation: None, local_queued: false, compact_queued: false,
            blocked_queued: false, serviced: 0,
        });
        entry.session.direct.publish(slot);
        entry
    }
    pub fn contains(&self, key: EntryKey) -> bool {
        self.slots.get(key.slot).and_then(Option::as_ref)
            .is_some_and(|entry| entry.session.id == key.id)
    }
    pub fn get_mut(&mut self, key: EntryKey) -> Option<&mut Entry> {
        self.slots.get_mut(key.slot)?.as_mut().filter(|entry| entry.session.id == key.id)
    }
    pub fn remove(&mut self, key: EntryKey) -> Option<Entry> {
        self.get_mut(key)?.session.direct.unpublish();
        self.free.push(key.slot);
        self.slots[key.slot].take()
    }
    pub fn len(&self) -> usize { self.slots.len() - self.free.len() }
}
#[cfg(test)]
impl Index<&u64> for Entries {
    type Output = Entry;
    fn index(&self, id: &u64) -> &Entry {
        self.slots.iter().flatten().find(|entry| entry.session.id == *id).unwrap()
    }
}
