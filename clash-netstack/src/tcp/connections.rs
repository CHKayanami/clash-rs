//! One authoritative flow index. Handles are monotonic and never reused, so
//! delayed application wakes cannot address a replacement connection.
use std::{collections::HashMap, net::SocketAddr};
use super::protocol::Socket;

pub(crate) type Flow = (SocketAddr, SocketAddr);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SocketHandle {
    generation: u64,
    index: u32,
}

impl SocketHandle {
    pub const fn new(index: u32, generation: u64) -> Self {
        Self { generation, index }
    }

    pub const fn index(self) -> usize { self.index as usize }

    #[cfg(test)]
    pub const fn for_test(id: u32) -> Self { Self { generation: id as u64, index: id } }
}

pub(crate) struct Entry {
    pub socket: Socket<'static>,
    flow: Flow,
    handle: SocketHandle,
    started: bool,
}

impl Entry {
    pub fn started(&self) -> bool { self.started }
    pub fn mark_started(&mut self) { self.started = true; }
}

pub(crate) struct SocketTable {
    entries: Vec<Option<Entry>>,
    free: Vec<u32>,
    flows: HashMap<Flow, SocketHandle>,
    next_generation: u64,
}

impl SocketTable {
    pub fn new() -> Self {
        Self { entries: Vec::new(), free: Vec::new(), flows: HashMap::new(), next_generation: 0 }
    }

    pub fn find(&self, flow: &Flow) -> Option<SocketHandle> { self.flows.get(flow).copied() }

    pub fn add(&mut self, socket: Socket<'static>, flow: Flow) -> SocketHandle {
        assert!(!self.flows.contains_key(&flow), "duplicate TCP flow");
        self.next_generation = self.next_generation.checked_add(1).expect("TCP connection ID exhausted");
        let index = self.free.pop().unwrap_or_else(|| {
            let slot = u32::try_from(self.entries.len()).expect("TCP slot index exhausted");
            self.entries.push(None);
            slot
        });
        let handle = SocketHandle::new(index, self.next_generation);
        self.flows.insert(flow, handle);
        self.entries[index as usize] = Some(Entry { socket, flow, handle, started: false });
        handle
    }

    pub fn entry_mut(&mut self, handle: SocketHandle) -> &mut Entry {
        self.entries.get_mut(handle.index())
            .and_then(Option::as_mut)
            .filter(|entry| entry.handle == handle)
            .expect("live TCP handle")
    }

    pub fn get_mut(&mut self, handle: SocketHandle) -> &mut Socket<'static> {
        &mut self.entry_mut(handle).socket
    }

    pub fn remove(&mut self, handle: SocketHandle) {
        let entry = self.entries.get_mut(handle.index())
            .and_then(Option::take)
            .filter(|entry| entry.handle == handle)
            .expect("live TCP handle");
        self.flows.remove(&entry.flow);
        self.free.push(handle.index);
    }

    #[cfg(test)]
    pub fn contains(&self, handle: SocketHandle) -> bool {
        self.entries.get(handle.index())
            .and_then(Option::as_ref)
            .is_some_and(|entry| entry.handle == handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::protocol::SocketBuffer;

    #[test]
    fn replacing_a_flow_never_reuses_a_stale_connection_id() {
        let mut table = SocketTable::new();
        let flow = ("192.0.2.2:49152".parse().unwrap(), "198.51.100.2:80".parse().unwrap());
        let socket = || Socket::new(SocketBuffer::new(vec![0; 64]), SocketBuffer::new(vec![0; 64]));
        let old = table.add(socket(), flow);
        assert_eq!(table.find(&flow), Some(old));
        table.remove(old);
        assert_eq!(table.find(&flow), None);
        let new = table.add(socket(), flow);
        assert_ne!(old, new);
        assert_eq!(old.index(), new.index());
        assert!(!table.contains(old));
        assert!(table.contains(new));
        assert_eq!(table.find(&flow), Some(new));
    }
}
