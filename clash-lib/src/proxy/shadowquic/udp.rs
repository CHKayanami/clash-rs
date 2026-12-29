use std::{
    collections::{HashMap, hash_map::Entry},
    io,
    sync::{Arc, Once},
    time::Duration,
};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::{BufMut, Bytes, BytesMut};
use futures::{StreamExt, stream::FuturesUnordered};
use quinn_jls::{Connection, RecvStream, SendStream};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    runtime::Handle,
    sync::mpsc::{self, Receiver, Sender},
    task::JoinSet,
    time::{Instant, interval, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::proxy::utils::quic_cache::{CacheEntry, CachedConnection, ConnectionLease};
use crate::{
    common::errors::new_io_error,
    proxy::{
        datagram::UdpPacket,
        utils::quic_stream::{QUIC_STREAM_DRAIN_TIMEOUT, close_after_grace},
    },
    session::SocksAddr,
};

use super::{
    endpoint::ClientEndpoint,
    protocol::{ASSOCIATE_DATAGRAM, ASSOCIATE_STREAM, encode_addr, payload_len, write_request},
    registry::{Packet, REGISTER_TIMEOUT, Registry, Route},
};

pub(super) type ShadowQuicLease = ConnectionLease<ClientConnection>;

pub(super) struct ClientConnection {
    conn: Connection,
    registry: Arc<Registry>,
    cancel: CancellationToken,
    receiver_started: Once,
    entry: CacheEntry<ClientConnection>,
    runtime: Handle,
    endpoint: Option<Arc<ClientEndpoint>>,
    #[cfg(test)]
    udp_drain_timeout_ms: AtomicU64,
}

impl Drop for ClientConnection {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl CachedConnection for ClientConnection {
    fn entry(&self) -> &CacheEntry<Self> {
        &self.entry
    }

    fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }

    fn close_with_grace(self: &Arc<Self>) {
        self.cancel.cancel();
        close_after_grace(
            &self.runtime,
            &self.entry.upload_grace,
            &self.conn,
            b"idle",
            self.endpoint.clone(),
        );
    }
}

impl ClientConnection {
    #[cfg(test)]
    pub(super) fn endpoint_for_test(&self) -> Option<Arc<ClientEndpoint>> {
        self.endpoint.clone()
    }

    fn udp_drain_timeout(&self) -> Duration {
        #[cfg(test)]
        {
            Duration::from_millis(self.udp_drain_timeout_ms.load(Ordering::Relaxed))
        }
        #[cfg(not(test))]
        {
            QUIC_STREAM_DRAIN_TIMEOUT
        }
    }

    #[cfg(test)]
    pub fn new(conn: Connection) -> Arc<Self> {
        Self::new_managed(
            conn,
            None,
            CacheEntry::detached(),
        )
    }

    pub(super) fn new_managed(
        conn: Connection,
        endpoint: Option<Arc<ClientEndpoint>>,
        entry: CacheEntry<ClientConnection>,
    ) -> Arc<Self> {
        let registry = Arc::new(Registry::default());
        let cancel = CancellationToken::new();
        let state = Arc::new(ClientConnection {
            conn: conn.clone(),
            registry,
            cancel: cancel.clone(),
            receiver_started: Once::new(),
            entry,
            runtime: Handle::current(),
            endpoint,
            #[cfg(test)]
            udp_drain_timeout_ms: AtomicU64::new(
                QUIC_STREAM_DRAIN_TIMEOUT.as_millis() as u64,
            ),
        });
        let weak = Arc::downgrade(&state);
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = conn.closed() => {
                    if let Some(state) = weak.upgrade() {
                        state.cancel.cancel();
                        state.evict_from_cache();
                    }
                }
                _ = cancel.cancelled() => {
                    if let Some(state) = weak.upgrade()
                        && state.conn.close_reason().is_some()
                    {
                        state.evict_from_cache();
                    }
                }
            }
        });
        state
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    #[cfg(test)]
    pub(super) fn active_streams_for_test(&self) -> usize {
        self.entry.leases().count()
    }

    #[cfg(test)]
    pub(super) fn set_udp_drain_timeout_for_test(&self, drain_timeout: Duration) {
        self.udp_drain_timeout_ms.store(
            drain_timeout.as_millis().max(1) as u64,
            Ordering::Relaxed,
        );
    }

    #[cfg(test)]
    pub async fn associate(
        self: &Arc<Self>, addr: SocksAddr, over_stream: bool,
    ) -> io::Result<(Sender<UdpPacket>, Receiver<Packet>)> {
        let lease = self.try_acquire_lease().unwrap();
        self.associate_with_lease(addr, over_stream, lease, CancellationToken::new()).await
    }

    pub(super) async fn associate_with_lease(
        &self,
        addr: SocksAddr,
        over_stream: bool,
        lease: ShadowQuicLease,
        upload_closed: CancellationToken,
    ) -> io::Result<(Sender<UdpPacket>, Receiver<Packet>)> {
        self.receiver_started.call_once(|| {
            tokio::spawn(receive_packets(
                self.conn.clone(), self.registry.clone(), self.cancel.clone(),
            ));
        });
        let (mut send, recv) = self.conn.open_bi().await.map_err(new_io_error)?;
        let command = if over_stream { ASSOCIATE_STREAM } else { ASSOCIATE_DATAGRAM };
        write_request(&mut send, command, &addr).await?;
        let (outgoing, input) = mpsc::channel(32);
        let (output, incoming) = mpsc::channel(32);
        let session = Association {
            id: self.registry.session(),
            registry: self.registry.clone(),
            send_ids: Vec::new(),
            cancel: self.cancel.child_token(),
            lease,
        };
        tokio::spawn(async move {
            let result = session.run(
                (send, recv), input, output, UdpSenderState::new(over_stream),
                upload_closed,
            ).await;
            if let Err(err) = result {
                tracing::debug!("shadowquic UDP association closed: {err}");
            }
        });
        Ok((outgoing, incoming))
    }
}

struct Association {
    id: u64,
    registry: Arc<Registry>,
    send_ids: Vec<u16>,
    cancel: CancellationToken,
    lease: ShadowQuicLease,
}

impl Drop for Association {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.registry.remove_session(self.id, &self.send_ids);
    }
}

enum UdpSenderState {
    Stream {
        destinations: HashMap<SocksAddr, SendStream>,
    },
    Datagram {
        destinations: HashMap<SocksAddr, u16>,
        sent_any: bool,
    },
}

impl UdpSenderState {
    fn new(over_stream: bool) -> Self {
        if over_stream {
            Self::Stream {
                destinations: HashMap::new(),
            }
        } else {
            Self::Datagram {
                destinations: HashMap::new(),
                sent_any: false,
            }
        }
    }

    async fn send_packet(
        &mut self,
        conn: &Connection,
        control: &mut SendStream,
        session: &mut Association,
        packet: UdpPacket,
    ) -> io::Result<()> {
        match self {
            Self::Stream { destinations } => {
                let len = payload_len(packet.data.len())?;
                let stream = match destinations.entry(packet.dst_addr) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => {
                        let id =
                            register_destination(control, session, entry.key()).await?;
                        let mut stream = conn.open_uni().await.map_err(new_io_error)?;
                        stream.write_u16(id).await?;
                        entry.insert(stream)
                    }
                };
                stream.write_u16(len).await?;
                stream.write_all(&packet.data).await?;
                Ok(())
            }
            Self::Datagram {
                destinations,
                sent_any,
            } => {
                payload_len(packet.data.len())?;
                let id = match destinations.entry(packet.dst_addr) {
                    Entry::Occupied(entry) => *entry.get(),
                    Entry::Vacant(entry) => {
                        let id =
                            register_destination(control, session, entry.key()).await?;
                        *entry.insert(id)
                    }
                };
                let mut data = BytesMut::with_capacity(2 + packet.data.len());
                data.put_u16(id);
                data.extend_from_slice(&packet.data);
                conn.send_datagram(data.freeze()).map_err(new_io_error)?;
                *sent_any = true;
                Ok(())
            }
        }
    }

    async fn finish_streams(self, mut control: SendStream, lease: &ShadowQuicLease) {
        let datagrams_sent = match self {
            Self::Stream { destinations } => {
                let mut pending = FuturesUnordered::new();
                for mut stream in destinations.into_values() {
                    if stream.finish().is_ok() {
                        pending.push(stream.stopped());
                    }
                }
                while let Some(result) = pending.next().await {
                    if matches!(result, Ok(None)) {
                        lease.record_upload_ack_grace();
                    }
                }
                false
            }
            Self::Datagram { sent_any, .. } => sent_any,
        };
        // Datagrams have no per-packet FIN. Only that mode uses the address
        // registration stream as a best-effort drain barrier.
        if control.finish().is_ok()
            && matches!(control.stopped().await, Ok(None))
            && datagrams_sent
        {
            lease.record_upload_ack_grace();
        }
    }
}

impl Association {
    async fn run(
        mut self,
        (mut send, mut recv): (SendStream, RecvStream),
        mut input: Receiver<UdpPacket>,
        output: Sender<Packet>,
        mut sender: UdpSenderState,
        upload_closed: CancellationToken,
    ) -> io::Result<()> {
        let state = self.lease.conn().clone();
        let drain_timeout = state.udp_drain_timeout();
        let registry = self.registry.clone();
        let cancel = self.cancel.clone();
        let receive = receive_control(&mut recv, &registry, self.id, &output, &cancel);
        let upload = async {
            let closed = output.closed();
            tokio::pin!(closed);
            loop {
                let packet = tokio::select! {
                    biased;
                    _ = &mut closed, if !input.is_closed() => {
                        input.close();
                        continue;
                    }
                    packet = input.recv() => packet,
                };
                let Some(packet) = packet else { break };
                sender.send_packet(&state.conn, &mut send, &mut self, packet).await?;
            }
            let _ = timeout(drain_timeout, sender.finish_streams(send, &self.lease)).await;
            Ok(())
        };
        // Either half closing starts the same deadline, including time spent
        // blocked on stream credit. Keep processing control frames on half-close.
        tokio::pin!(upload, receive);
        let mut downlink = true;
        let mut draining = false;
        let deadline = sleep(drain_timeout);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                biased;
                _ = state.cancel.cancelled() => return Ok(()),
                _ = &mut deadline, if draining => return Ok(()),
                _ = output.closed(), if downlink => downlink = false,
                _ = upload_closed.cancelled(), if !draining => {}
                result = &mut receive, if downlink => return result,
                result = &mut upload => return result,
            }
            if !draining {
                draining = true;
                deadline.as_mut().reset(Instant::now() + drain_timeout);
            }
        }
    }
}

async fn register_destination(
    send: &mut SendStream, session: &mut Association, addr: &SocksAddr,
) -> io::Result<u16> {
    let mut header = encode_addr(addr)?;
    let id = session.registry.allocate()?;
    session.send_ids.push(id);
    header.put_u16(id);
    send.write_all(&header).await?;
    Ok(id)
}

async fn receive_packets(
    conn: Connection, registry: Arc<Registry>, cancel: CancellationToken,
) {
    let mut streams = JoinSet::new();
    let mut expiry = interval(REGISTER_TIMEOUT);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = expiry.tick() => registry.expire(),
            Some(_) = streams.join_next() => {},
            packet = conn.read_datagram() => {
                let Ok(packet) = packet else { break };
                if packet.len() >= 2 {
                    let id = u16::from_be_bytes([packet[0], packet[1]]);
                    registry.deliver(id, packet.slice(2..));
                } else {
                    tracing::debug!("discarding shadowquic datagram without context ID");
                }
            }
            stream = conn.accept_uni(), if streams.len() < 500 => {
                let Ok(stream) = stream else { break };
                let registry = registry.clone();
                streams.spawn(async move {
                    if let Err(err) = receive_stream(stream, registry).await {
                        tracing::debug!("shadowquic UDP stream closed: {err}");
                    }
                });
            }
        }
    }
    cancel.cancel();
    // JoinSet aborts all outstanding receive tasks on drop.
}

async fn receive_stream(mut stream: RecvStream, registry: Arc<Registry>) -> io::Result<()> {
    let route: Route = timeout(REGISTER_TIMEOUT, async {
        let id = stream.read_u16().await?;
        loop {
            // Register before checking the table to avoid a lost notification.
            let changed = registry.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(route) = registry.route(id) {
                return Ok::<Route, io::Error>(route);
            }
            changed.await;
        }
    }).await.map_err(new_io_error)??;
    let receive = receive_payload(&mut stream, &route);
    tokio::select! {
        _ = route.cancel.cancelled() => Ok(()),
        result = receive => result,
    }
}

async fn receive_control(
    recv: &mut RecvStream, registry: &Registry, session: u64,
    output: &Sender<Packet>, cancel: &CancellationToken,
) -> io::Result<()> {
    loop {
        let addr = SocksAddr::read_from(recv).await?;
        let id = recv.read_u16().await?;
        registry.register(session, id, addr, output.clone(), cancel.clone())?;
    }
}

async fn receive_payload(stream: &mut RecvStream, route: &Route) -> io::Result<()> {
    loop {
        let len = stream.read_u16().await? as usize;
        let mut packet = vec![0; len];
        AsyncReadExt::read_exact(stream, &mut packet).await?;
        route.sender.send((Bytes::from(packet), route.addr.clone())).await
            .map_err(new_io_error)?;
    }
}
