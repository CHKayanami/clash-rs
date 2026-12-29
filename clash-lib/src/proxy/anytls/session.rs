//! AnyTLS Client Session Implementation
//!
//! Provides AnyTLS client session management for multiplexed outbound connections.

use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::{Mutex, RwLock};
#[cfg(test)]
use arc_swap::ArcSwap;
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, OnceLock, Weak};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc::{self, error::TrySendError}, oneshot};
use tokio::time::{Instant, timeout};
use tracing::{debug, trace, warn};

use crate::proxy::{
    AnyStream,
    utils::{dial_trace::PooledRoute, lease::{LeaseState, Release}},
};
use crate::session::SocksAddr;

use super::driver::{self, DrainRequest};
use super::padding::{PaddingFactory, SharedPaddingFactory};
use super::pool::SessionPoolInner;
use super::stream::{AnyTlsStream, STREAM_CHANNEL_BUFFER};
use super::types::{
    Command, FRAME_HEADER_SIZE, Frame, MAX_FRAME_DATA_SIZE, StringMap,
};

const OUTGOING_CHANNEL_BUFFER: usize = STREAM_CHANNEL_BUFFER * 8;

pub(super) const PEER_VERSION_UNKNOWN: u8 = 0;
pub(super) const PEER_VERSION_V2: u8 = 2;

/// Upper bound for draining already-queued outgoing frames before forcing
/// transport shutdown during graceful idle reclamation.
const GRACEFUL_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Outgoing message types for the unified writer channel
pub(super) enum OutgoingMessage {
    /// SYN and opening PSH, prefixed by Settings on the first open.
    Open { data: Bytes },
    /// Pre-encoded frame.
    Buffered { data: Bytes },
    /// FIN frame for a stream
    Fin { stream_id: u32 },
}

pub(super) const STREAM_FLAG_PEER_CLOSED: u8 = 1 << 0;
pub(super) const STREAM_FLAG_HAS_ERROR: u8 = 1 << 1;

/// Shared per-stream status flags and lazy remote rejection message.
/// Replaces the separate `Arc<AtomicBool>` and `oneshot::channel`.
pub(super) struct StreamShared {
    flags: AtomicU8,
    error: OnceLock<String>,
}

impl StreamShared {
    #[inline]
    pub(super) fn new() -> Self {
        Self {
            flags: AtomicU8::new(0),
            error: OnceLock::new(),
        }
    }

    #[inline]
    pub(super) fn set_peer_closed(&self) {
        self.flags.fetch_or(STREAM_FLAG_PEER_CLOSED, Ordering::Release);
    }

    #[inline]
    pub(super) fn set_error(&self, msg: String) {
        let _ = self.error.set(msg);
        self.flags.fetch_or(STREAM_FLAG_HAS_ERROR, Ordering::Release);
    }

    #[inline]
    pub(super) fn flags(&self) -> u8 {
        self.flags.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn error_message(&self) -> Option<&str> {
        self.error.get().map(String::as_str)
    }
}

/// Active stream entry maintained in the session
pub(super) struct StreamEntry {
    pub(super) data_tx: mpsc::Sender<Bytes>,
    pub(super) ack_tx: Option<oneshot::Sender<Result<(), String>>>,
    pub(super) shared: Arc<StreamShared>,
}

impl StreamEntry {
    fn try_deliver(&self, data: Bytes) -> Option<(mpsc::Sender<Bytes>, Bytes)> {
        match self.data_tx.try_send(data) {
            Err(TrySendError::Full(data)) => Some((self.data_tx.clone(), data)),
            Ok(()) | Err(TrySendError::Closed(_)) => None,
        }
    }
}

/// Before registration we own the lease directly. After registration only
/// removing the stream entry can release it (including peer FIN or rejection).
#[derive(Debug)]
enum OpenState {
    Reserved,
    Opening { stream_id: u32, syn_sent: bool },
    Finished,
}

#[derive(Debug)]
pub(super) struct Reservation {
    pub(super) session: Arc<AnyTlsClientSession>,
    state: OpenState,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        match self.state {
            OpenState::Reserved => self.session.release_lease(),
            OpenState::Opening { stream_id, syn_sent } => {
                self.session.enqueue_fin_and_unregister(stream_id, syn_sent);
            }
            OpenState::Finished => {}
        }
    }
}

/// AnyTLS client session - manages multiplexed streams over a connection
pub struct AnyTlsClientSession {
    pub(super) route: PooledRoute,
    /// Active streams mapping (stream_id -> StreamEntry)
    streams: RwLock<HashMap<u32, StreamEntry>>,
    leases: LeaseState,
    stream_id_counter: AtomicU32,
    read_epoch: AtomicU64,

    /// Channel for all outgoing messages (control and data).
    /// Bounded to provide backpressure when the writer cannot keep up.
    outgoing_tx: mpsc::Sender<OutgoingMessage>,

    /// Session closure flag
    transport_closed: AtomicBool,

    /// Shared padding handle pointing to the Client/Handler's latest scheme.
    /// Updated when receiving Command::UpdatePaddingScheme so that subsequent
    /// new sessions adopt the updated scheme.
    shared_padding: SharedPaddingFactory,

    /// Negotiated protocol version
    peer_version: AtomicU8,

    /// Monotonic origin for the session's relative timestamps.
    clock_origin: Instant,
    /// Idle start in nanoseconds since clock_origin, published before a zero count.
    idle_since: AtomicU64,

    /// Notify handle to break loops on session drop or hard close
    close_notify: Arc<Notify>,

    /// Graceful close state: driver drains queued messages and shuts down the
    /// transport before tearing down the session.
    drain_tx: Mutex<Option<oneshot::Sender<DrainRequest>>>,
    #[cfg(test)]
    drain_timeout_ms: AtomicU64,
    runtime: Handle,
    pool: OnceLock<Weak<SessionPoolInner>>,
}

impl std::fmt::Debug for AnyTlsClientSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsClientSession")
            .field("transport_closed", &self.transport_closed.load(Ordering::Relaxed))
            .field("peer_version", &self.peer_version.load(Ordering::Relaxed))
            .finish()
    }
}

impl Drop for AnyTlsClientSession {
    fn drop(&mut self) {
        self.close_notify.notify_waiters();
    }
}

impl AnyTlsClientSession {
    #[cfg(test)]
    pub async fn new(
        transport: AnyStream,
        password: &str,
        padding: Arc<PaddingFactory>,
    ) -> io::Result<Arc<Self>> {
        Self::with_route(transport, password, padding, PooledRoute::default()).await
    }

    #[cfg(test)]
    pub(crate) async fn with_route(
        transport: AnyStream,
        password: &str,
        padding: Arc<PaddingFactory>,
        route: PooledRoute,
    ) -> io::Result<Arc<Self>> {
        let password_hash: [u8; 32] = Sha256::digest(password.as_bytes()).into();
        Self::with_route_and_hash(
            transport, password_hash, Arc::new(ArcSwap::from(padding)), route,
        ).await
    }

    pub(super) async fn with_route_and_hash(
        mut transport: AnyStream,
        password_hash: [u8; 32],
        shared_padding: SharedPaddingFactory,
        route: PooledRoute,
    ) -> io::Result<Arc<Self>> {
        let session_padding = shared_padding.load_full();

        // Send authentication packet (packet 0)
        Self::send_auth(&mut transport, &password_hash, &session_padding).await?;

        let (outgoing_tx, outgoing_rx) = mpsc::channel(OUTGOING_CHANNEL_BUFFER);
        let initial_settings = session_padding.settings_frame();

        let (drain_tx, drain_rx) = oneshot::channel();
        let session = Arc::new(Self {
            route,
            streams: RwLock::new(HashMap::new()),
            leases: LeaseState::default(),
            stream_id_counter: AtomicU32::new(0),
            read_epoch: AtomicU64::new(0),
            outgoing_tx,
            transport_closed: AtomicBool::new(false),
            shared_padding,
            peer_version: AtomicU8::new(PEER_VERSION_UNKNOWN),
            clock_origin: Instant::now(),
            idle_since: AtomicU64::new(0),
            close_notify: Arc::new(Notify::new()),
            drain_tx: Mutex::new(Some(drain_tx)),
            #[cfg(test)]
            drain_timeout_ms: AtomicU64::new(
                GRACEFUL_CLOSE_DRAIN_TIMEOUT.as_millis() as u64,
            ),
            runtime: Handle::current(),
            pool: OnceLock::new(),
        });

        Self::spawn_driver(
            &session, transport, outgoing_rx, initial_settings, session_padding, drain_rx,
        );

        Ok(session)
    }

    pub fn is_closed(&self) -> bool {
        self.leases.is_closing()
    }

    pub(super) fn is_transport_closed(&self) -> bool {
        self.transport_closed.load(Ordering::Acquire)
    }

    fn pool(&self) -> Option<Arc<SessionPoolInner>> {
        self.pool.get().and_then(Weak::upgrade)
    }

    fn notify_pool(&self) {
        if let Some(pool) = self.pool() {
            pool.slot_released();
        }
    }

    pub fn mark_closed(&self) {
        self.leases.mark_closing();
        if self.transport_closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.close_notify.notify_waiters();
        self.drain_tx.lock().take();
        // Only entries still in the map belong to us. Pending opens and
        // deferred FINs release their own leases independently.
        let mut streams = self.streams.write();
        for _ in streams.drain() {
            self.leases.release(false, || false);
        }
        drop(streams);
        self.notify_pool();
    }

    pub(super) fn begin_graceful_close(self: &Arc<Self>) {
        self.leases.mark_closing();
        // The driver owns the last reference during drain. Cancelling the
        // task drops even an unread request, without a session self-cycle.
        let tx = self.drain_tx.lock().take();
        if let Some(tx) = tx {
            let _ = tx.send((self.clone(), self.drain_timeout()));
            self.notify_pool();
        }
    }

    pub(super) fn try_claim_idle_close(&self) -> bool {
        self.leases.try_close_if_idle()
    }

    pub(super) fn attach_pool(&self, pool: Weak<SessionPoolInner>) {
        self.pool.set(pool).expect("session published twice");
    }

    pub(super) fn retire_when_idle(self: &Arc<Self>) {
        if self.leases.mark_closing() {
            self.begin_graceful_close();
        }
        self.notify_pool();
    }

    fn keep_idle(&self) -> bool {
        self.pool.get().is_none_or(|weak| {
            weak.upgrade().is_some_and(|pool| pool.keep_idle())
        })
    }

    fn release_lease(self: &Arc<Self>) {
        let action = self.leases.release_with_idle_hook(
            self.keep_idle(),
            || self.route.can_keep_idle(self.keep_idle()),
            || {
                let elapsed = self.clock_origin.elapsed().as_nanos() as u64;
                self.idle_since.fetch_max(elapsed, Ordering::Relaxed);
            },
        );
        if matches!(action, Release::Close | Release::Drained) {
            if !self.is_transport_closed() {
                self.begin_graceful_close();
            }
            if let Some(pool) = self.pool() {
                pool.prune_closed_sessions();
            }
        } else if !self.is_closed() {
            self.notify_pool();
        }
    }

    #[inline]
    pub(super) fn drain_timeout(&self) -> Duration {
        #[cfg(test)]
        return Duration::from_millis(self.drain_timeout_ms.load(Ordering::Relaxed));
        #[cfg(not(test))]
        GRACEFUL_CLOSE_DRAIN_TIMEOUT
    }

    #[cfg(test)]
    pub(crate) fn set_drain_timeout_for_test(&self, timeout: Duration) {
        self.drain_timeout_ms
            .store(timeout.as_millis().max(1) as u64, Ordering::Relaxed);
    }

    pub(super) fn unregister_stream(self: &Arc<Self>, stream_id: u32) {
        let removed = self.streams.write().remove(&stream_id);
        if removed.is_some() {
            self.release_lease();
        }
    }

    /// Queue a FIN frame (when requested) and unregister the stream. If the
    /// outgoing channel is full, keep the active stream slot held until the
    /// FIN enters the channel (or times out) so graceful idle drain cannot
    /// finish and close the transport before the FIN is queued.
    pub(super) fn enqueue_fin_and_unregister(
        self: &Arc<Self>, stream_id: u32, send_fin: bool,
    ) {
        // Only the owner that removes the entry may send FIN. A peer FIN,
        // rejection or a completed local shutdown may have removed it first.
        if self.streams.write().remove(&stream_id).is_none() {
            return;
        }
        if !send_fin || self.is_transport_closed() {
            self.release_lease();
            return;
        }
        match self.outgoing_tx.try_send(OutgoingMessage::Fin { stream_id }) {
            Ok(()) | Err(TrySendError::Closed(_)) => self.release_lease(),
            Err(TrySendError::Full(msg)) => {
                // Keep ownership across cancellation of the deferred send.
                let pending = Reservation::new(self.clone());
                self.runtime.spawn(async move {
                    let session = &pending.session;
                    if timeout(session.drain_timeout(), session.outgoing_tx.send(msg))
                        .await.is_err()
                    {
                        warn!("AnyTLS FIN enqueue timed out, retiring session");
                        session.retire_when_idle();
                    }
                    drop(pending);
                });
            }
        }
    }

    pub(super) fn reserve(self: &Arc<Self>, limit: usize) -> Option<Reservation> {
        self.leases.try_acquire_below(|| limit).ok()?;
        Some(Reservation::new(self.clone()))
    }

    #[cfg(test)]
    pub fn total_streams_count(&self) -> usize {
        self.leases.count()
    }

    pub(super) fn available_stream_count(&self) -> Option<usize> {
        self.leases.open_count()
    }

    #[inline]
    pub(super) fn record_read_epoch(&self, epoch: u64) {
        self.read_epoch.store(epoch, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn outgoing_sender(&self) -> &mpsc::Sender<OutgoingMessage> {
        &self.outgoing_tx
    }

    #[cfg(test)]
    pub(crate) fn set_peer_version(&self, v: u8) {
        self.peer_version.store(v, Ordering::Relaxed);
    }

    /// Returns None while any active or reserved stream keeps the session busy.
    pub fn idle_duration(&self) -> Option<Duration> {
        if self.leases.open_count()? != 0 {
            return None;
        }
        let since = self.idle_since.load(Ordering::Relaxed);
        Some(self.clock_origin.elapsed().saturating_sub(Duration::from_nanos(since)))
    }

    #[cfg(test)]
    pub(crate) fn peer_version(&self) -> u8 {
        self.peer_version.load(Ordering::Relaxed)
    }

    /// Send authentication packet (packet 0: password_hash + padding_len + padding)
    async fn send_auth<W>(
        writer: &mut W,
        password_hash: &[u8],
        padding: &PaddingFactory,
    ) -> io::Result<()>
    where
        W: AsyncWrite + Send + Unpin,
    {
        // The authentication padding length is written as a u16.
        let padding_size = (padding.generate_record_payload_sizes(0)
            .next().unwrap_or(0).max(0) as usize).min(MAX_FRAME_DATA_SIZE);
        let mut buf =
            BytesMut::with_capacity(password_hash.len() + 2 + padding_size);

        buf.extend_from_slice(password_hash);
        buf.put_u16(padding_size as u16);
        if padding_size > 0 {
            buf.put_bytes(0, padding_size);
        }

        writer.write_all(&buf).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Spawn the single lockless I/O driver task for both reading and writing.
    fn spawn_driver(
        session: &Arc<Self>,
        transport: AnyStream,
        outgoing_rx: mpsc::Receiver<OutgoingMessage>,
        settings: Bytes,
        padding: Arc<PaddingFactory>,
        drain_rx: oneshot::Receiver<DrainRequest>,
    ) {
        struct DriverExitGuard {
            session_weak: Weak<AnyTlsClientSession>,
        }

        impl Drop for DriverExitGuard {
            fn drop(&mut self) {
                if let Some(session) = self.session_weak.upgrade() {
                    session.mark_closed();
                }
            }
        }

        let session_weak = Arc::downgrade(session);
        let close_notify = Arc::clone(&session.close_notify);
        // Construct guard synchronously before spawning so its Drop runs
        // even if the Tokio runtime shuts down while draining or before the
        // spawned task is ever polled.
        let driver_exit_guard = DriverExitGuard {
            session_weak: session_weak.clone(),
        };
        tokio::spawn(async move {
            let _driver_exit_guard = driver_exit_guard;
            if let Err(e) = driver::run(
                session_weak,
                transport,
                outgoing_rx,
                close_notify,
                drain_rx,
                settings,
                padding,
            )
            .await
            {
                debug!("AnyTLS client I/O driver ended: {}", e);
            }
        });
    }

    /// Handle a received frame synchronously.
    ///
    /// Returns `Some((tx, data))` only when a `Command::Psh` hits a full stream
    /// receive queue so the single-task driver can park delivery without
    /// blocking the outbound write direction.
    pub(super) fn handle_frame_sync(
        self: &Arc<Self>,
        frame: Frame,
    ) -> io::Result<Option<(mpsc::Sender<Bytes>, Bytes)>> {
        match frame.cmd {
            Command::Psh => {
                if frame.data.is_empty() {
                    return Ok(None);
                }

                let streams = self.streams.read();
                let Some(entry) = streams.get(&frame.stream_id) else {
                    trace!("Data for unknown stream {}", frame.stream_id);
                    return Ok(None);
                };
                if entry.ack_tx.is_none() {
                    return Ok(entry.try_deliver(frame.data));
                }
                drop(streams);

                // First payload can implicitly acknowledge an open. Recheck
                // membership after upgrading, as cancellation may remove it.
                let mut streams = self.streams.write();
                if let Some(entry) = streams.get_mut(&frame.stream_id) {
                    if let Some(sender) = entry.ack_tx.take() {
                        let _ = sender.send(Ok(()));
                    }
                    return Ok(entry.try_deliver(frame.data));
                }
            }

            Command::Fin => {
                let entry = self.streams.write().remove(&frame.stream_id);
                if let Some(entry) = entry {
                    entry.shared.set_peer_closed();
                    self.release_lease();
                    if let Some(sender) = entry.ack_tx {
                        let _ = sender.send(Err("peer closed stream before SynAck".into()));
                    }
                    // Closing the channel delivers EOF after all queued payloads.
                    drop(entry.data_tx);
                }
            }

            Command::SynAck => {
                if self.peer_version.load(Ordering::Relaxed) < PEER_VERSION_V2 {
                    self.peer_version.store(PEER_VERSION_V2, Ordering::Relaxed);
                }

                let error = if frame.data.is_empty() {
                    None
                } else {
                    Some(String::from_utf8_lossy(&frame.data).to_string())
                };

                if let Some(err_msg) = error {
                    let entry = self.streams.write().remove(&frame.stream_id);
                    if let Some(StreamEntry { data_tx, ack_tx, shared }) = entry {
                        shared.set_error(err_msg.clone());
                        self.release_lease();
                        if let Some(sender) = ack_tx {
                            let _ = sender.send(Err(err_msg));
                        }
                        drop(data_tx);
                    }
                } else {
                    let ack_tx = {
                        let mut streams = self.streams.write();
                        streams
                            .get_mut(&frame.stream_id)
                            .and_then(|entry| entry.ack_tx.take())
                    };
                    if let Some(sender) = ack_tx {
                        let _ = sender.send(Ok(()));
                    }
                }
            }

            Command::ServerSettings => {
                let settings = StringMap::from_bytes(&frame.data);
                let v = settings
                    .get("v")
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(1);
                self.peer_version.store(v, Ordering::Relaxed);
                debug!("AnyTLS server version: {}", v);
                if v < 2 {
                    let mut streams = self.streams.write();
                    for entry in streams.values_mut() {
                        if let Some(sender) = entry.ack_tx.take() {
                            let _ = sender.send(Ok(()));
                        }
                    }
                }
            }

            Command::Alert => {
                let msg = String::from_utf8_lossy(&frame.data);
                warn!("AnyTLS server alert: {msg}");
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, msg.into_owned()));
            }

            // Keep-alive. Silently dropping these left servers that use
            // heartbeats for liveness tearing sessions down under us.
            Command::HeartRequest => {
                trace!("AnyTLS heartbeat request, replying");
                if self
                    .outgoing_tx
                    .try_send(OutgoingMessage::Buffered {
                        data: Bytes::copy_from_slice(&Frame::encode_header(
                            Command::HeartResponse, frame.stream_id, 0,
                        )),
                    })
                    .is_err()
                {
                    trace!("AnyTLS writer gone, cannot answer heartbeat");
                }
            }

            // 按 AnyTLS 协议规范：当收到服务端下发的 cmdUpdatePaddingScheme 时，
            // 客户端应在 Client 对象存储新的 paddingScheme，后续新建会话必须使用该方案。
            // 正在运行的当前会话必须固定使用创建时的方案，不得中途切换。
            Command::UpdatePaddingScheme => {
                match PaddingFactory::new(&frame.data) {
                    Ok(new_factory) => {
                        debug!(
                            "AnyTLS updated padding scheme from server (md5: {}, stop: {})",
                            new_factory.md5(),
                            new_factory.stop()
                        );
                        self.shared_padding.store(Arc::new(new_factory));
                    }
                    Err(e) => {
                        warn!(
                            "AnyTLS failed to parse server padding scheme ({} bytes): {}",
                            frame.data.len(),
                            e
                        );
                    }
                }
            }

            Command::Waste | Command::HeartResponse => {}

            Command::Syn | Command::Settings => {}
        }
        Ok(None)
    }

    #[cfg(test)]
    pub async fn open_stream(
        self: &Arc<Self>,
        destination: &SocksAddr,
    ) -> io::Result<AnyTlsStream> {
        self.reserve(usize::MAX).ok_or(io::ErrorKind::NotConnected)?
            .open_stream(destination).await
    }
}

impl Reservation {
    fn new(session: Arc<AnyTlsClientSession>) -> Self {
        Self { session, state: OpenState::Reserved }
    }

    #[cfg(test)]
    pub(super) async fn open_stream(
        self, destination: &SocksAddr,
    ) -> io::Result<AnyTlsStream> {
        self.open_stream_with_initial_data(destination, &[]).await
    }

    pub(super) async fn open_stream_with_initial_data(
        mut self,
        destination: &SocksAddr,
        initial_data: &[u8],
    ) -> io::Result<AnyTlsStream> {
        let payload_len = destination.size().saturating_add(initial_data.len());
        if payload_len > MAX_FRAME_DATA_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AnyTLS opening data exceeds frame capacity",
            ));
        }

        let session = &self.session;
        let stream_id = session.stream_id_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let (data_tx, data_rx) = mpsc::channel(STREAM_CHANNEL_BUFFER);
        let received = session.read_epoch.load(Ordering::Relaxed);
        let (ack_tx, ack_rx) = if initial_data.is_empty()
            && session.peer_version.load(Ordering::Acquire) >= PEER_VERSION_V2
        {
            let (tx, rx) = oneshot::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let shared = Arc::new(StreamShared::new());

        {
            let mut streams = session.streams.write();
            if session.is_transport_closed() {
                return Err(io::ErrorKind::NotConnected.into());
            }
            streams.insert(
                stream_id,
                StreamEntry {
                    data_tx,
                    ack_tx,
                    shared: Arc::clone(&shared),
                },
            );
            self.state = OpenState::Opening { stream_id, syn_sent: false };
        }

        let mut open_buf = BytesMut::with_capacity(FRAME_HEADER_SIZE * 2 + payload_len);
        open_buf.extend_from_slice(&Frame::encode_header(Command::Syn, stream_id, 0));
        open_buf.extend_from_slice(&Frame::encode_header(
            Command::Psh, stream_id, payload_len as u16,
        ));
        destination.write_buf(&mut open_buf);
        open_buf.extend_from_slice(initial_data);

        if session.outgoing_tx.send(OutgoingMessage::Open {
            data: open_buf.freeze(),
        }).await.is_err() {
            session.mark_closed();
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Session writer closed while opening stream",
            ));
        }
        self.state = OpenState::Opening { stream_id, syn_sent: true };

        // UoT routing can read the first datagram before acknowledging the stream.
        // Return after setup so the caller can send it; remote rejection still
        // reaches the stream through the shared status and is checked on reads and writes.
        if let Some(ack_rx) = ack_rx {
            // 确认是 v2 后，普通 TCP 流等待 SynAck
            match timeout(Duration::from_secs(10), ack_rx).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(err_msg))) => {
                    // The reader already removed the entry and released its lease.
                    self.state = OpenState::Finished;
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("AnyTLS remote rejected stream: {err_msg}"),
                    ));
                }
                Ok(Err(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "Session closed while waiting for stream SynAck",
                    ));
                }
                Err(_) => {
                    // A blackholed transport can stay writable after a network
                    // change. Retire it instead of reusing it for every request.
                    // Keep the entry pinned until the claim so a concurrent
                    // FIN cannot leave another caller as the sole lease.
                    let retire = {
                        let streams = session.streams.read();
                        streams.contains_key(&stream_id)
                            && session.read_epoch.load(Ordering::Relaxed) == received
                            && session.leases.try_close_if_sole_lease()
                    };
                    if retire {
                        session.mark_closed();
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Timeout waiting for AnyTLS stream SynAck",
                    ));
                }
            }
        }

        // 首流请求入队后即可返回；版本仍标为“未知”，不要因超时永久判定为 v1。
        // 若随后收到 v2 设置和拒绝，错误已写入 shared，后续读和写都能看到它。
        self.state = OpenState::Finished;

        let stream = AnyTlsStream::new(
            stream_id,
            data_rx,
            session.outgoing_tx.clone(),
            session.clone(),
            shared,
        );

        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn hard_close_before_first_poll_cancels_drain_and_stops_driver() {
        let (client, _server) = duplex(4096);
        let session = AnyTlsClientSession::new(
            AnyStream::new(client), "secret", PaddingFactory::default_factory(),
        ).await.unwrap();
        let closed = session.close_notify.notified();
        session.mark_closed();
        assert!(session.drain_tx.lock().is_none());
        session.begin_graceful_close();
        timeout(Duration::from_secs(1), async {
            closed.await;
            session.outgoing_tx.closed().await;
        }).await.unwrap();
    }
}
