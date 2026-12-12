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
    relay::{Address, udprelay::options::UdpSocketControlData},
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
use tokio::io::ReadBuf;
use tokio_util::time::{DelayQueue, delay_queue::Key};
use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use tracing::{debug, error};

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

    // for Sink
    pending_send: Option<PendingResponse>,

    // for Stream
    buf: BytesMut,
    consecutive_recv_errors: usize,
}

struct PendingResponse {
    packet: Bytes,
    session: ClientSessionKey,
    server_session_id: u64,
}

/// A client's control block and its idle expiration timer.
struct ClientControl {
    // Allocated once for this authenticated client session, shared by its packets.
    inbound_user: Option<Arc<str>>,
    ctrl: UdpSocketControlData,
    logical_addr: SocketAddr,
    client_addr: SocketAddr,
    expiry: Key,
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
}

impl futures::Stream for InboundShadowsocksDatagram {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let Self {
            ref mut buf,
            ref socket,
            ref mut client_controls,
            ref mut address_sessions,
            ref mut server_session_ids,
            ref mut consecutive_recv_errors,
            ref mut expirations,
            ref allowed_sources,
            ..
        } = *self.get_mut();

        // Bound work per poll when many sessions expire together. Each removal
        // touches only that session's indexes; no full-map scans or rebuilds.
        let mut exhausted = true;
        for _ in 0..128 {
            match expirations.poll_expired(cx) {
                Poll::Ready(Some(expired)) => {
                    if let Some(client) = client_controls.remove(expired.get_ref()) {
                        address_sessions.remove(&client.logical_addr);
                        server_session_ids.remove(&client.ctrl.server_session_id);
                    }
                }
                _ => {
                    exhausted = false;
                    break;
                }
            }
        }
        if exhausted {
            // A remaining ready timer must be polled again even if UDP is idle.
            cx.waker().wake_by_ref();
        }

        loop {
            buf.resize(buf.capacity(), 0);
            let mut read_buf = ReadBuf::new(buf);

            let rv = ready!(socket.poll_recv_from_range(cx, &mut read_buf));
            debug!("recv udp packet from inbound: {:?}", rv);

            match rv {
                Ok((src, (range, target, ctrl))) => {
                    *consecutive_recv_errors = 0;
                    // Canonicalize IPv4-mapped IPv6 source addresses (e.g.
                    // ::ffff:x.x.x.x → x.x.x.x) so the key stored here
                    // matches the canonical sess.source the dispatcher assigns
                    // after commit 6783909.  Without this, the Sink's
                    // client_controls lookup uses the canonical address
                    // (from pkt.dst_addr = sess.source) but finds no entry
                    // because it was stored under the raw IPv4-mapped form,
                    // producing "no control entry" and dropping all IPv4 UDP
                    // replies.
                    let src = src.to_canonical();
                    if allowed_sources.as_ref()
                        .is_some_and(|ips| !ips.contains(&src.ip()))
                    {
                        debug!("dropping non-local shadowsocks UDP source {}", src);
                        continue;
                    }

                    // Upsert the per-client control entry so responses to this
                    // client are encrypted with the correct uPSK and echo the
                    // correct client_session_id.  packet_id is kept per-client
                    // for monotonic replay protection at each individual client.

                    let session_key = match ctrl.as_ref() {
                        Some(control) => ClientSessionKey::Aead2022 {
                            client_session_id: control.client_session_id,
                            user_hash: control.user.as_ref().map(|user| {
                                user.identity_hash().try_into()
                                    .expect("16-byte user identity")
                            }),
                        },
                        None => ClientSessionKey::Legacy(src),
                    };
                    if !client_controls.contains_key(&session_key)
                        && client_controls.len() >= MAX_TRACKED_CLIENTS
                    {
                        error!(
                            "shadowsocks udp session limit reached; dropping new session"
                        );
                        continue;
                    }
                    let entry = match client_controls.entry(session_key) {
                        Entry::Occupied(entry) => entry.into_mut(),
                        Entry::Vacant(entry) => {
                            let Some(new_logical_addr) =
                                Self::new_logical_addr(src, address_sessions)
                            else {
                                debug!("no free Shadowsocks UDP logical port");
                                continue;
                            };
                            address_sessions
                                .insert(new_logical_addr, *entry.key());
                            let server_session_id =
                                Self::new_server_session_id(server_session_ids);
                            server_session_ids.insert(server_session_id);
                            let mut d = UdpSocketControlData::default();
                            d.server_session_id = server_session_id;
                            entry.insert(ClientControl {
                                inbound_user: ctrl
                                    .as_ref()
                                    .and_then(|c| c.user.as_ref())
                                    .map(|u| Arc::from(u.name())),
                                ctrl: d,
                                logical_addr: new_logical_addr,
                                client_addr: src,
                                expiry: expirations.insert(
                                    session_key, CLIENT_CONTROL_TTL,
                                ),
                                window: PacketWindow::new(),
                            })
                        }
                    };
                    if let Some(ref c) = ctrl {
                        if entry.window.check_and_set(c.packet_id) {
                            debug!(
                                "shadowsocks inbound udp replay detected: client_session_id={}, packet_id={}",
                                c.client_session_id, c.packet_id
                            );
                            continue;
                        }
                        entry.ctrl.client_session_id = c.client_session_id;
                        entry.ctrl.user = c.user.clone();
                    }
                    entry.client_addr = src;
                    expirations.reset(&entry.expiry, CLIENT_CONTROL_TTL);
                    let logical_addr = entry.logical_addr;

                    return Poll::Ready(Some(UdpPacket {
                        data: Bytes::copy_from_slice(&read_buf.filled()[range]),
                        src_addr: logical_addr.into(),
                        dst_addr: match target {
                            shadowsocks::relay::Address::SocketAddress(a) => {
                                a.into()
                            }
                            shadowsocks::relay::Address::DomainNameAddress(
                                domain,
                                port,
                            ) => SocksAddr::Domain(domain.into(), port),
                        },
                        inbound_user: entry.inbound_user.clone(),
                    }));
                }
                Err(e) => {
                    if e.is_packet_error() {
                        // Authentication, replay and malformed-packet errors
                        // consume exactly one datagram. They are untrusted
                        // network input, not evidence that the socket is bad.
                        *consecutive_recv_errors = 0;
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
                    *consecutive_recv_errors += 1;
                    if *consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                        error!(
                            "shadowsocks inbound udp recv failed {} times in a \
                             row, ending stream: {}",
                            consecutive_recv_errors, e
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
        let Some(logical_addr) = item.dst_addr.clone().try_into_socket_addr() else {
            debug!("dropping Shadowsocks UDP response to non-IP destination {}", item.dst_addr);
            return Ok(());
        };
        let Some(&session) = this.address_sessions.get(&logical_addr) else {
            debug!("dropping Shadowsocks UDP response to expired session {logical_addr}");
            return Ok(());
        };
        let client = this.client_controls.get_mut(&session)
            .expect("logical address indexes an active client");
        let addr = Address::from(&item.src_addr);
        let packet = this.socket.encode_next_packet(&addr, &mut client.ctrl, &item.data)?;
        this.pending_send = Some(PendingResponse {
            packet,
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
        let result = match this.client_controls.get(&pending.session) {
            Some(client) if client.ctrl.server_session_id == pending.server_session_id => {
                let sent = ready!(this.socket.poll_send_encoded(
                    client.client_addr, &pending.packet, cx,
                ));
                if sent.is_ok() {
                    this.expirations.reset(&client.expiry, CLIENT_CONTROL_TTL);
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
