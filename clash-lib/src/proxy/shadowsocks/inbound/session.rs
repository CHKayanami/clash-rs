use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    net::SocketAddr,
    task::{Context, Poll},
    time::Duration,
};

use shadowsocks::{
    relay::udprelay::options::{DecodedControl, UdpSocketControlData},
    security::replay::PacketWindow,
};
use tokio::time::Instant;
use tokio_util::time::DelayQueue;
use tracing::{debug, error};

/// Cap on tracked sessions. SS2022 entries are only added after authentication.
pub(super) const MAX_TRACKED_CLIENTS: usize = 65_536;

/// Idle time after which a client's control block may be reclaimed. Well beyond
/// any reasonable UDP session, so an active client is never evicted.
pub(super) const CLIENT_CONTROL_TTL: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum ClientSessionKey {
    Aead2022 {
        client_session_id: u64,
        user_hash: Option<[u8; 16]>,
    },
    Legacy(SocketAddr),
}

pub(super) struct PendingResponse {
    pub(super) session: ClientSessionKey,
    pub(super) generation: u64,
}

pub(super) struct AeadSession {
    pub(super) ctrl: UdpSocketControlData,
    window: PacketWindow,
}

pub(super) struct ClientControl {
    pub(super) aead: Option<Box<AeadSession>>,
    // SS2022 uses its server ID. Legacy only needs a local generation
    // to discard queued responses after an address is reused.
    pub(super) generation: u64,
    pub(super) logical_addr: SocketAddr,
    pub(super) client_addr: SocketAddr,
    pub(super) last_seen: Instant,
}

/// Per-client session table keyed by authenticated SS2022 identity or legacy
/// peer address.
///
/// SS2022 multi-user UDP: each response must be encrypted with the same uPSK
/// and echo the client's session ID. A single shared control block would be
/// overwritten by concurrent packets from other clients.
#[derive(Default)]
pub(super) struct SessionTable {
    pub(super) client_controls: HashMap<ClientSessionKey, ClientControl>,
    pub(super) address_sessions: HashMap<SocketAddr, ClientSessionKey>,
    pub(super) server_session_ids: HashSet<u64>,
    legacy_generation: u64,
    pub(super) expirations: DelayQueue<ClientSessionKey>,
}

impl SessionTable {
    fn new_server_session_id(server_session_ids: &mut HashSet<u64>) -> u64 {
        loop {
            let id = rand::random::<u64>();
            if server_session_ids.insert(id) {
                return id;
            }
        }
    }

    pub(super) fn new_logical_addr(
        client_addr: SocketAddr,
        address_sessions: &HashMap<SocketAddr, ClientSessionKey>,
    ) -> Option<SocketAddr> {
        if !address_sessions.contains_key(&client_addr) {
            return Some(client_addr);
        }
        // Visit each nonzero port at most once, even if this IP is full.
        let start = rand::random::<u16>().max(1);
        (start..=u16::MAX)
            .chain(1..start)
            .map(|port| SocketAddr::new(client_addr.ip(), port))
            .find(|addr| !address_sessions.contains_key(addr))
    }

    // Each session has one timer. Only reschedule when it fires, keeping
    // time-wheel updates off the per-packet path.
    pub(super) fn poll_expirations(&mut self, cx: &mut Context<'_>) {
        for _ in 0..128 {
            let Poll::Ready(Some(expired)) = self.expirations.poll_expired(cx) else {
                return;
            };
            let key = expired.into_inner();
            let Entry::Occupied(entry) = self.client_controls.entry(key) else {
                continue;
            };
            let deadline = entry.get().last_seen + CLIENT_CONTROL_TTL;
            if deadline > Instant::now() {
                self.expirations.insert_at(key, deadline);
                continue;
            }
            let client = entry.remove();
            self.address_sessions.remove(&client.logical_addr);
            if client.aead.is_some() {
                self.server_session_ids.remove(&client.generation);
            }
        }
        // Bound cleanup work without leaving ready timers stranded on idle UDP.
        cx.waker().wake_by_ref();
    }

    pub(super) fn accept_packet(
        &mut self,
        src: SocketAddr,
        ctrl: Option<DecodedControl<'_>>,
        now: Instant,
    ) -> Option<&ClientControl> {
        let key = match ctrl {
            Some(control) => ClientSessionKey::Aead2022 {
                client_session_id: control.client_session_id,
                user_hash: control.user.map(|user| user.identity_hash_bytes()),
            },
            None => ClientSessionKey::Legacy(src),
        };
        let at_capacity = self.client_controls.len() >= MAX_TRACKED_CLIENTS;
        let client = match self.client_controls.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                if at_capacity {
                    error!("shadowsocks udp session limit reached; dropping new session");
                    return None;
                }
                let Some(logical_addr) = Self::new_logical_addr(src, &self.address_sessions) else {
                    debug!("no free Shadowsocks UDP logical port");
                    return None;
                };
                let (generation, aead) = if let Some(control) = ctrl {
                    let mut response = UdpSocketControlData::default();
                    response.server_session_id =
                        Self::new_server_session_id(&mut self.server_session_ids);
                    response.client_session_id = control.client_session_id;
                    response.user = control.user.cloned();
                    let state = AeadSession {
                        ctrl: response,
                        window: PacketWindow::new(),
                    };
                    (state.ctrl.server_session_id, Some(Box::new(state)))
                } else {
                    self.legacy_generation = self.legacy_generation.wrapping_add(1);
                    (self.legacy_generation, None)
                };
                self.expirations.insert_at(key, now + CLIENT_CONTROL_TTL);
                self.address_sessions.insert(logical_addr, key);
                entry.insert(ClientControl {
                    aead,
                    generation,
                    logical_addr,
                    client_addr: src,
                    last_seen: now,
                })
            }
        };
        if let (Some(control), Some(state)) = (ctrl, &mut client.aead)
            && state.window.check_and_set(control.packet_id)
        {
            debug!(
                "shadowsocks inbound udp replay detected: client_session_id={}, packet_id={}",
                control.client_session_id, control.packet_id
            );
            return None;
        }
        client.client_addr = src;
        client.last_seen = now;
        Some(client)
    }

    pub(super) fn resolve_by_logical_mut(
        &mut self,
        logical_addr: SocketAddr,
    ) -> Option<(ClientSessionKey, &mut ClientControl)> {
        let &session = self.address_sessions.get(&logical_addr)?;
        let client = self
            .client_controls
            .get_mut(&session)
            .expect("logical address indexes an active client");
        Some((session, client))
    }

    #[inline]
    pub(super) fn live_addr(&self, pending: &PendingResponse) -> Option<SocketAddr> {
        self.client_controls
            .get(&pending.session)
            .filter(|client| client.generation == pending.generation)
            .map(|client| client.client_addr)
    }

    #[inline]
    pub(super) fn touch(&mut self, pending: &PendingResponse, now: Instant) {
        if let Some(client) = self
            .client_controls
            .get_mut(&pending.session)
            .filter(|client| client.generation == pending.generation)
        {
            client.last_seen = now;
        }
    }
}
