use crate::proxy::datagram::batch::DatagramBatch;
use crate::{
    common::errors::new_io_error,
    proxy::{datagram::UdpPacket, utils::ToCanonical},
    session::SocksAddr,
};
use bytes::{Bytes, BytesMut};
use futures::ready;
use shadowsocks::{
    ProxySocket, net::UdpSocket as SsUdpSocket,
    relay::{Address, AddressRef, udprelay::options::UdpSocketControlData},
    security::replay::PacketWindow,
};
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{io::ReadBuf, time::Instant};
use tokio_util::time::DelayQueue;
use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use tracing::{debug, error, trace};

pub(crate) struct InboundShadowsocksDatagram {
    // Per-client control data keyed by the authenticated SS2022 session.
    //
    // SS2022 multi-user UDP: the server must encrypt each response with the
    // same uPSK (user key) that was used to authenticate the corresponding
    // request, and must echo the client's session ID.  Because this single
    // socket receives packets from *all* clients, a single shared
    // `UdpSocketControlData` field is insufficient: in a concurrent setting
    // the field would be overwritten by the most-recently-received packet,
    // causing responses for earlier clients to be encrypted with the wrong
    // key (MAC failure on the client side).
    //
    client_controls: HashMap<ClientSessionKey, ClientControl>,
    address_sessions: HashMap<SocketAddr, ClientSessionKey>,
    server_session_ids: HashSet<u64>,
    expirations: DelayQueue<ClientSessionKey>,
    allowed_sources: Option<HashSet<IpAddr>>,

    socket: ProxySocket<SsUdpSocket>,

    // Keep the encoded bytes unchanged across Pending, then reuse the allocation.
    send_buf: BytesMut,
    pending_send: Option<PendingResponse>,

    // for Stream
    buf: BytesMut,
    consecutive_recv_errors: usize,
}

struct PendingResponse {
    session: ClientSessionKey,
    server_session_id: u64,
}

/// A client's control block and last authenticated activity.
struct ClientControl {
    // Allocated once for this authenticated client session, shared by its packets.
    inbound_user: Option<Arc<str>>,
    ctrl: UdpSocketControlData,
    logical_addr: SocketAddr,
    client_addr: SocketAddr,
    last_seen: Instant,
    window: PacketWindow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ClientSessionKey {
    Aead2022 {
        client_session_id: u64,
        user_hash: Option<[u8; 16]>,
    },
    Legacy(SocketAddr),
}

/// Cap on tracked sessions. SS2022 entries are only added after authentication.
const MAX_TRACKED_CLIENTS: usize = 65_536;

/// Idle time after which a client's control block may be reclaimed. Well beyond
/// any reasonable UDP session, so an active client is never evicted.
const CLIENT_CONTROL_TTL: Duration = Duration::from_secs(600);

/// How many consecutive receive failures to tolerate before ending the stream,
/// so a permanently failing socket cannot spin this loop forever.
const MAX_CONSECUTIVE_RECV_ERRORS: usize = 32;

impl std::fmt::Debug for InboundShadowsocksDatagram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundShadowsocksDatagram")
            .field("socket", &self.socket)
            .finish()
    }
}

impl InboundShadowsocksDatagram {
    pub fn new(
        socket: ProxySocket<SsUdpSocket>,
        allow_lan: bool,
    ) -> io::Result<Self> {
        let local_ip = socket.local_addr()?.ip().to_canonical();
        let allowed_sources = if allow_lan {
            None
        } else if local_ip.is_unspecified() {
            // Wildcard UDP sockets have no per-packet local endpoint. Resolve
            // local interface addresses once instead of allowing remote hosts.
            let interfaces = NetworkInterface::show().map_err(new_io_error)?;
            Some(interfaces.into_iter()
                .flat_map(|iface| iface.addr)
                .map(|addr| addr.ip().to_canonical())
                .collect())
        } else {
            Some(HashSet::from([local_ip]))
        };
        Ok(Self {
            buf: BytesMut::with_capacity(65535),
            socket,
            client_controls: HashMap::new(),
            address_sessions: HashMap::new(),
            server_session_ids: HashSet::new(),
            expirations: DelayQueue::new(),
            allowed_sources,
            consecutive_recv_errors: 0,

            send_buf: BytesMut::new(),
            pending_send: None,
        })
    }

    fn new_server_session_id(server_session_ids: &HashSet<u64>) -> u64 {
        loop {
            let id = rand::random::<u64>();
            if !server_session_ids.contains(&id) {
                return id;
            }
        }
    }

    fn new_logical_addr(
        client_addr: SocketAddr,
        address_sessions: &HashMap<SocketAddr, ClientSessionKey>,
    ) -> Option<SocketAddr> {
        if !address_sessions.contains_key(&client_addr) {
            return Some(client_addr);
        }
        // Visit each nonzero port at most once, even if this IP is full.
        let start = rand::random::<u16>().max(1);
        (start..=u16::MAX).chain(1..start)
            .map(|port| SocketAddr::new(client_addr.ip(), port))
            .find(|addr| !address_sessions.contains_key(addr))
    }

    // Each session has one timer. Only reschedule when it fires, keeping
    // time-wheel updates off the per-packet path.
    fn poll_expirations(&mut self, cx: &mut Context<'_>) {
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
            self.server_session_ids.remove(&client.ctrl.server_session_id);
        }
        // Bound cleanup work without leaving ready timers stranded on idle UDP.
        cx.waker().wake_by_ref();
    }

    fn accept_packet(
        &mut self,
        src: SocketAddr,
        ctrl: Option<UdpSocketControlData>,
    ) -> Option<&ClientControl> {
        let key = match &ctrl {
            Some(control) => ClientSessionKey::Aead2022 {
                client_session_id: control.client_session_id,
                user_hash: control.user.as_ref().map(|user| {
                    user.identity_hash().try_into().expect("16-byte user identity")
                }),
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
                let Some(logical_addr) =
                    Self::new_logical_addr(src, &self.address_sessions)
                else {
                    debug!("no free Shadowsocks UDP logical port");
                    return None;
                };
                let mut response = UdpSocketControlData::default();
                response.server_session_id =
                    Self::new_server_session_id(&self.server_session_ids);
                let mut window = PacketWindow::new();
                // The session key fixes the user and client ID. Keep the first
                // authenticated user and a separate server packet counter.
                if let Some(control) = ctrl {
                    window.check_and_set(control.packet_id);
                    response.client_session_id = control.client_session_id;
                    response.user = control.user;
                }
                let now = Instant::now();
                self.expirations.insert_at(key, now + CLIENT_CONTROL_TTL);
                self.address_sessions.insert(logical_addr, key);
                self.server_session_ids.insert(response.server_session_id);
                return Some(entry.insert(ClientControl {
                    inbound_user: response.user.as_ref().map(|u| Arc::from(u.name())),
                    ctrl: response,
                    logical_addr,
                    client_addr: src,
                    last_seen: now,
                    window,
                }));
            }
        };
        if let Some(control) = ctrl
            && client.window.check_and_set(control.packet_id)
        {
            debug!(
                "shadowsocks inbound udp replay detected: client_session_id={}, packet_id={}",
                control.client_session_id, control.packet_id
            );
            return None;
        }
        client.client_addr = src;
        client.last_seen = Instant::now();
        Some(client)
    }
}

impl futures::Stream for InboundShadowsocksDatagram {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.poll_expirations(cx);

        loop {
            this.buf.resize(this.buf.capacity(), 0);
            let mut read_buf = ReadBuf::new(&mut this.buf);
            let rv = ready!(this.socket.poll_recv_from_range(cx, &mut read_buf));
            trace!("recv udp packet from inbound: {:?}", rv);

            match rv {
                Ok((src, (range, target, ctrl))) => {
                    this.consecutive_recv_errors = 0;
                    // Match the dispatcher's canonical IPv4-mapped source keys.
                    let src = src.to_canonical();
                    if this.allowed_sources.as_ref()
                        .is_some_and(|ips| !ips.contains(&src.ip()))
                    {
                        debug!("dropping non-local shadowsocks UDP source {}", src);
                        continue;
                    }
                    let filled = read_buf.filled().len();
                    let Some(client) = this.accept_packet(src, ctrl) else {
                        continue;
                    };
                    let src_addr = client.logical_addr.into();
                    let inbound_user = client.inbound_user.clone();
                    return Poll::Ready(Some(UdpPacket {
                        data: Bytes::copy_from_slice(&this.buf[..filled][range]),
                        src_addr,
                        dst_addr: match target {
                            Address::SocketAddress(a) => a.into(),
                            Address::DomainNameAddress(domain, port) => {
                                SocksAddr::Domain(domain.into(), port)
                            }
                        },
                        inbound_user,
                    }));
                }
                Err(e) => {
                    if e.is_packet_error() {
                        // Authentication, replay and malformed-packet errors
                        // consume exactly one datagram. They are untrusted
                        // network input, not evidence that the socket is bad.
                        this.consecutive_recv_errors = 0;
                        debug!("dropping invalid shadowsocks udp packet: {}", e);
                        continue;
                    }
                    // Log the error but keep the stream alive. Without looping
                    // here, returning Poll::Pending would leave the task without
                    // a registered waker (the waker was consumed when data
                    // arrived), permanently suspending the UDP dispatch loop.
                    //
                    // Bounded, though: an error that does not consume a
                    // datagram would otherwise spin this loop at 100% CPU.
                    this.consecutive_recv_errors += 1;
                    if this.consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                        error!(
                            "shadowsocks inbound udp recv failed {} times in a \
                             row, ending stream: {}",
                            this.consecutive_recv_errors, e
                        );
                        return Poll::Ready(None);
                    }
                    error!("failed to receive udp packet from socket: {}", e);
                    // Fall through to the next loop iteration: if the socket
                    // is empty, poll_recv_from_with_ctrl will re-register the
                    // waker and return Poll::Pending via ready!().
                }
            }
        }
    }
}

impl futures::Sink<UdpPacket> for InboundShadowsocksDatagram {
    type Error = std::io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.poll_flush(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let this = self.get_mut();
        let SocksAddr::Ip(logical_addr) = item.dst_addr else {
            debug!("dropping Shadowsocks UDP response to non-IP destination {}", item.dst_addr);
            return Ok(());
        };
        let Some(&session) = this.address_sessions.get(&logical_addr) else {
            debug!("dropping Shadowsocks UDP response to expired session {logical_addr}");
            return Ok(());
        };
        let client = this.client_controls.get_mut(&session)
            .expect("logical address indexes an active client");
        let (_, codec) = this.socket.split_mut();
        this.send_buf.clear();
        codec.encode_next_packet_into(
            AddressRef::from(&item.src_addr),
            &mut client.ctrl,
            &item.data,
            &mut this.send_buf,
        )?;
        this.pending_send = Some(PendingResponse {
            session,
            server_session_id: client.ctrl.server_session_id,
        });
        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        let Some(pending) = &this.pending_send else { return Poll::Ready(Ok(())); };
        // A validated packet may move an active session while a response is pending.
        let result = match this.client_controls.get_mut(&pending.session) {
            Some(client) if client.ctrl.server_session_id == pending.server_session_id => {
                let sent = ready!(this.socket.poll_send_encoded(
                    client.client_addr, &this.send_buf, cx,
                ));
                if sent.is_ok() {
                    client.last_seen = Instant::now();
                }
                sent
            }
            _ => Ok(()),
        };
        this.pending_send = None;
        Poll::Ready(result.map_err(Into::into))
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        ready!(self.poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
#[path = "datagram_tests.rs"]
mod tests;

impl DatagramBatch for InboundShadowsocksDatagram {}
