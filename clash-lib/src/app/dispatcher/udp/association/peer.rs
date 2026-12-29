use std::{
    collections::{HashMap, hash_map::Entry},
    io,
    net::SocketAddr,
    sync::Arc,
};
use lru::LruCache;
use crate::session::SocksAddr;
use super::flow::FlowState;

#[cfg(test)]
#[path = "peer_tests.rs"]
mod tests;

pub(super) const MAX_PEERS: usize = 16384;

struct Peer {
    original: SocksAddr,
    flow: Option<u64>,
    other_flows: Vec<u64>,
}

/// Keep address restoration for late replies, but compact ordinary IP history.
/// IP tombstones prevent a later FakeIP alias from claiming an old real peer.
pub(super) struct PeerTable {
    peers: HashMap<SocksAddr, Peer>,
    real_history: LruCache<SocketAddr, u64>,
    inactive_peers: LruCache<SocksAddr, u64>,
    active_peers: usize,
    contested_peers: usize,
    history_seq: u64,
}

impl Default for PeerTable {
    fn default() -> Self {
        Self {
            peers: HashMap::new(),
            real_history: LruCache::unbounded(),
            inactive_peers: LruCache::unbounded(),
            active_peers: 0,
            contested_peers: 0,
            history_seq: 0,
        }
    }
}

impl PeerTable {
    /// Each alias must be unique so a flow claims each peer exactly once.
    pub(super) fn register(&mut self, state: &FlowState) -> io::Result<()> {
        debug_assert!(state.aliases.iter().enumerate()
            .all(|(i, alias)| !state.aliases[..i].contains(alias)));
        if state.aliases.iter().any(|alias| self.peers.get(alias)
            .is_some_and(|peer| peer.original != state.original)
            || matches!(alias, SocksAddr::Ip(addr) if self.real_history.contains(addr)
                && state.original != *alias)) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "ambiguous UDP reply address"));
        }
        let new_active = state.aliases.iter()
            .filter(|alias| self.peers.get(*alias).is_none_or(|peer| peer.flow.is_none()))
            .count();
        if self.active_peers + new_active > MAX_PEERS {
            return Err(io::Error::new(io::ErrorKind::OutOfMemory, "UDP reply mapping limit reached"));
        }
        for alias in &state.aliases {
            if let SocksAddr::Ip(addr) = alias {
                self.real_history.pop(addr);
            }
            self.inactive_peers.pop(alias);
            match self.peers.entry(alias.clone()) {
                Entry::Occupied(mut entry) => {
                    let peer = entry.get_mut();
                    if peer.flow.is_none() {
                        self.active_peers += 1;
                    }
                    if let Some(previous) = peer.flow.replace(state.id) {
                        if peer.other_flows.is_empty() {
                            self.contested_peers += 1;
                        }
                        peer.other_flows.push(previous);
                    }
                }
                Entry::Vacant(entry) => {
                    self.active_peers += 1;
                    entry.insert(Peer {
                        original: state.original.clone(),
                        flow: Some(state.id),
                        other_flows: Vec::new(),
                    });
                }
            }
        }
        self.evict_stale_history();
        Ok(())
    }

    pub(super) fn remove(&mut self, state: &FlowState, flows: &HashMap<u64, Arc<FlowState>>) {
        for alias in &state.aliases {
            let Some(peer) = self.peers.get_mut(alias) else { continue; };
            let was_active = peer.flow.is_some();
            let was_contested = !peer.other_flows.is_empty();
            peer.other_flows.retain(|owner| *owner != state.id
                && flows.get(owner).is_some_and(|flow| !flow.is_closed()));
            if peer.flow == Some(state.id)
                || peer.flow.is_some_and(|owner| !flows.get(&owner).is_some_and(|flow| !flow.is_closed())) {
                peer.flow = peer.other_flows.pop();
            }
            if was_contested && peer.other_flows.is_empty() {
                self.contested_peers -= 1;
            }
            if was_active && peer.flow.is_none() {
                self.active_peers -= 1;
                self.history_seq = self.history_seq.wrapping_add(1);
                let seq = self.history_seq;
                if peer.original == *alias
                    && let SocksAddr::Ip(addr) = alias
                {
                    self.real_history.put(*addr, seq);
                    self.peers.remove(alias);
                } else {
                    self.inactive_peers.put(alias.clone(), seq);
                }
            }
        }
        self.evict_stale_history();
        self.shrink_peers();
    }

    fn evict_stale_history(&mut self) {
        while self.peers.len() + self.real_history.len() > MAX_PEERS {
            let oldest_real = self.real_history.peek_lru().map(|(_, seq)| *seq);
            let oldest_inactive = self.inactive_peers.peek_lru().map(|(_, seq)| *seq);
            match (oldest_real, oldest_inactive) {
                (Some(r), Some(i)) if r <= i => {
                    self.real_history.pop_lru();
                }
                (_, Some(_)) => {
                    if let Some((addr, _)) = self.inactive_peers.pop_lru() {
                        self.peers.remove(&addr);
                    }
                }
                (Some(_), None) => {
                    self.real_history.pop_lru();
                }
                (None, None) => break,
            }
        }
    }

    fn shrink_peers(&mut self) {
        // Reclaim the heavier buckets after a substantial contraction, without
        // resizing for every flow close. All of this runs on the control path.
        if self.peers.capacity() > 64 && self.peers.len() < self.peers.capacity() / 4 {
            self.peers.shrink_to((self.peers.len() * 2).max(64));
        }
    }

    pub(super) fn select_sender(&mut self, state: &FlowState) {
        if self.contested_peers == 0 {
            return;
        }
        for alias in &state.aliases {
            if let Some(peer) = self.peers.get_mut(alias) && peer.flow != Some(state.id)
                && let Some(index) = peer.other_flows.iter().position(|&owner| owner == state.id) {
                match peer.flow.replace(state.id) {
                    Some(previous) => peer.other_flows[index] = previous,
                    None => {
                        peer.other_flows.swap_remove(index);
                        if peer.other_flows.is_empty() {
                            self.contested_peers -= 1;
                        }
                    }
                }
            }
        }
    }

    pub(super) fn reply(&self, address: &SocksAddr) -> (Option<u64>, Option<&SocksAddr>) {
        self.peers.get(address).map_or((None, None), |peer| (peer.flow, Some(&peer.original)))
    }
}
