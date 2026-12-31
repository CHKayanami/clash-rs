use std::{
    collections::{HashMap, hash_map::Entry},
    io, mem::take,
    sync::{Arc, Once},
    time::Duration,
};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::{BufMut, Bytes, BytesMut};
use futures::{StreamExt, stream::FuturesUnordered};
use parking_lot::Mutex;
use quinn_jls::{Connection, RecvStream, SendStream};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    runtime::Handle,
    sync::{mpsc::{self, Receiver, Sender}, oneshot},
    task::JoinSet,
    time::{Instant, interval, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::proxy::utils::{
    quic_cache::{CacheEntry, CachedConnection, ConnectionLease},
    quic_datagram::QuicDatagramBatch,
};
use crate::{
    common::errors::new_io_error,
    proxy::{
        datagram::UdpPacket,
        utils::quic_stream::{QUIC_STREAM_DRAIN_TIMEOUT, close_after_grace},
    },
    session::SocksAddr,
};

use super::{
    compat::UploadSender,
    direct::{Control, DirectSender},
    endpoint::ClientEndpoint,
    protocol::{ASSOCIATE_DATAGRAM, ASSOCIATE_STREAM, encode_addr, payload_len, write_request},
    registry::{Packet, REGISTER_TIMEOUT, Registry, Route},
};

const UDP_SESSION_QUEUE_CAP: usize = 256;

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
    ) -> io::Result<(UploadSender, Receiver<Packet>)> {
        let lease = self.try_acquire_lease().unwrap();
        self.associate_with_lease(addr, over_stream, lease, CancellationToken::new()).await
    }

    pub(super) async fn associate_with_lease(
        &self,
        addr: SocksAddr,
        over_stream: bool,
        lease: ShadowQuicLease,
        upload_closed: CancellationToken,
    ) -> io::Result<(UploadSender, Receiver<Packet>)> {
        self.receiver_started.call_once(|| {
            tokio::spawn(receive_packets(
                self.conn.clone(), self.registry.clone(), self.cancel.clone(),
            ));
        });
        let (mut send, recv) = self.conn.open_bi().await.map_err(new_io_error)?;
        let command = if over_stream { ASSOCIATE_STREAM } else { ASSOCIATE_DATAGRAM };
        write_request(&mut send, command, &addr).await?;
        let (outgoing, upload) = if over_stream {
            let (tx, rx) = mpsc::channel(32);
            (UploadSender::stream(tx), Upload::Stream(send, rx, Vec::new()))
        } else {
            let control = Arc::new(Mutex::new(Control {
                stream: Some(send), ids: Vec::new(), sent: false,
            }));
            let (done, finished) = oneshot::channel();
            let direct = DirectSender::new(
                self.conn.clone(), self.registry.clone(), control.clone(), done,
            );
            (UploadSender::Direct(Box::new(direct)), Upload::Datagram(control, finished))
        };
        let (output, incoming) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let session = Association {
            id: self.registry.session(),
            registry: self.registry.clone(),
            upload,
            cancel: self.cancel.child_token(),
            lease,
        };
        tokio::spawn(async move {
            let result = session.run(
                recv, output, upload_closed,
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
    upload: Upload,
    cancel: CancellationToken,
    lease: ShadowQuicLease,
}

enum Upload {
    Stream(SendStream, Receiver<UdpPacket>, Vec<u16>),
    Datagram(Arc<Mutex<Control>>, oneshot::Receiver<()>),
}

impl Upload {
    async fn run(
        &mut self, lease: &ShadowQuicLease, registry: &Registry, output: &Sender<Packet>,
    ) -> io::Result<()> {
        let state = lease.conn();
        match self {
            Upload::Stream(send, input, ids) => {
                let mut destinations = HashMap::new();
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
                    let len = payload_len(packet.data.len())?;
                    let stream = match destinations.entry(packet.dst_addr) {
                        Entry::Occupied(entry) => entry.into_mut(),
                        Entry::Vacant(entry) => {
                            let (id, header) = registration(registry, ids, entry.key())?;
                            send.write_all(&header).await?;
                            let mut stream = state.conn.open_uni().await
                                .map_err(new_io_error)?;
                            stream.write_u16(id).await?;
                            entry.insert(stream)
                        }
                    };
                    stream.write_u16(len).await?;
                    stream.write_all(&packet.data).await?;
                }
                let drain = async {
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
                    if send.finish().is_ok() { let _ = send.stopped().await; }
                };
                let _ = timeout(state.udp_drain_timeout(), drain).await;
            }
            Upload::Datagram(control, finished) => {
                tokio::select! {
                    biased;
                    _ = &mut *finished => {}
                    // Wake blocked registrations before waiting for the FIN ACK.
                    _ = output.closed() => finished.close(),
                }
                // The registration stream is a best-effort drain barrier.
                let (mut send, sent) = {
                    let mut control = control.lock();
                    let Some(send) = control.stream.take() else { return Ok(()) };
                    (send, control.sent)
                };
                if send.finish().is_ok() {
                    let ack = timeout(state.udp_drain_timeout(), send.stopped()).await;
                    if sent && matches!(ack, Ok(Ok(None))) {
                        lease.record_upload_ack_grace();
                    }
                }
            }
        }
        Ok(())
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        self.cancel.cancel();
        let ids = match &mut self.upload {
            Upload::Stream(_, _, ids) => take(ids),
            Upload::Datagram(control, finished) => {
                finished.close();
                let mut control = control.lock();
                control.stream.take();
                take(&mut control.ids)
            }
        };
        self.registry.remove_session(self.id, &ids);
    }
}

impl Association {
    async fn run(
        mut self, mut recv: RecvStream, output: Sender<Packet>,
        upload_closed: CancellationToken,
    ) -> io::Result<()> {
        let state = self.lease.conn().clone();
        let drain_timeout = state.udp_drain_timeout();
        let registry = self.registry.clone();
        let cancel = self.cancel.clone();
        let receive = receive_control(&mut recv, &registry, self.id, &output, &cancel);
        let upload = self.upload.run(&self.lease, &registry, &output);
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

pub(super) fn registration(
    registry: &Registry, ids: &mut Vec<u16>, addr: &SocksAddr,
) -> io::Result<(u16, BytesMut)> {
    let mut header = encode_addr(addr)?;
    let id = registry.allocate()?;
    ids.push(id);
    header.put_u16(id);
    Ok((id, header))
}

async fn receive_packets(
    conn: Connection, registry: Arc<Registry>, cancel: CancellationToken,
) {
    let mut streams = JoinSet::new();
    let mut expiry = interval(REGISTER_TIMEOUT);
    let mut batch = QuicDatagramBatch::default();
    let mut deliver = registry.datagram_handler();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = expiry.tick() => registry.expire(),
            Some(_) = streams.join_next() => {},
            result = conn.read_datagrams(&mut batch.packets) => {
                let Ok(count) = result else { break };
                batch.dispatch(count, |packet| {
                    if packet.len() >= 2 {
                        let id = u16::from_be_bytes([packet[0], packet[1]]);
                        deliver(id, packet.slice(2..));
                    } else {
                        tracing::debug!("discarding shadowquic datagram without context ID");
                    }
                }).await;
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
