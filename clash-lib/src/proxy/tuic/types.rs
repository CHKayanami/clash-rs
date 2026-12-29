use crate::app::ecmp::pool::EcmpPortLease;
use crate::proxy::utils::quic_cache::{CacheEntry, CachedConnection, ConnectionLease};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    proxy::utils::quic_stream::{
        QUIC_STREAM_DRAIN_TIMEOUT,
        UdpSessionTable, close_after_grace,
    },
};
use anyhow::{Result, anyhow};
use parking_lot::RwLock;
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{runtime::Handle, sync::mpsc::Sender, task::consume_budget};
use uuid::Uuid;

use super::proto::ParsedPacket;

pub struct TuicEndpoint {
    pub ep: quinn::Endpoint,
    pub(super) _lease: Option<EcmpPortLease>,
    pub server: ServerAddr,
    pub uuid: Uuid,
    pub password: Arc<[u8]>,
    pub udp_relay_mode: UdpRelayMode,
    pub zero_rtt_handshake: bool,
    pub heartbeat: Duration,
    pub gc_interval: Duration,
    pub gc_lifetime: Duration,
}

impl TuicEndpoint {
    pub(super) async fn connect(
        self: &Arc<Self>,
        resolver: &ThreadSafeDNSResolver,
        entry: CacheEntry<TuicConnection>,
    ) -> Result<Arc<TuicConnection>> {
        let remote_addr = self.server.resolve(resolver).await?;

        tracing::trace!(
            "connecting to {} {} from {}",
            remote_addr,
            self.server.server_name(),
            self.ep.local_addr().unwrap()
        );

        let conn = self.ep.connect(remote_addr, self.server.server_name())?;
        let (conn, zero_rtt_accepted) = if self.zero_rtt_handshake {
            match conn.into_0rtt() {
                Ok((conn, zero_rtt_accepted)) => (conn, Some(zero_rtt_accepted)),
                Err(conn) => (conn.await?, None),
            }
        } else {
            (conn.await?, None)
        };

        Ok(self.wrap_connection(conn, zero_rtt_accepted, entry))
    }

    pub(super) fn wrap_connection(
        self: &Arc<Self>,
        conn: quinn::Connection,
        zero_rtt_accepted: Option<quinn::ZeroRttAccepted>,
        entry: CacheEntry<TuicConnection>,
    ) -> Arc<TuicConnection> {
        TuicConnection::new(
            conn,
            zero_rtt_accepted,
            self.udp_relay_mode,
            self.uuid,
            self.password.clone(),
            self.heartbeat,
            self.gc_interval,
            self.gc_lifetime,
            entry,
            Some(self.clone()),
        )
    }
}

pub(super) type TuicStreamLease = ConnectionLease<TuicConnection>;

pub struct TuicConnection {
    pub conn: quinn::Connection,
    pub uuid: Uuid,
    pub password: Arc<[u8]>,
    pub udp_relay_mode: UdpRelayMode,
    pub(crate) udp_sessions: RwLock<UdpSessionTable<u16, ParsedPacket>>,
    pub gc_interval: Duration,
    pub gc_lifetime: Duration,
    entry: CacheEntry<TuicConnection>,
    init_exited: AtomicBool,
    runtime: Handle,
    #[cfg(test)]
    drain_timeout_ms: AtomicU64,
    endpoint: Option<Arc<TuicEndpoint>>,
}

impl CachedConnection for TuicConnection {
    fn entry(&self) -> &CacheEntry<Self> {
        &self.entry
    }

    fn is_alive(&self) -> bool {
        self.check_open().is_ok() && !self.init_exited.load(Ordering::SeqCst)
    }

    fn close_with_grace(self: &Arc<Self>) {
        close_after_grace(
            &self.runtime,
            &self.entry.upload_grace,
            &self.conn,
            b"idle",
            self.endpoint.clone(),
        );
    }
}

impl TuicConnection {
    pub fn check_open(&self) -> Result<()> {
        self.conn
            .close_reason()
            .map_or(Ok(()), |err| Err(err.into()))
    }

    pub(super) fn drain_timeout(&self) -> Duration {
        #[cfg(test)]
        {
            Duration::from_millis(self.drain_timeout_ms.load(Ordering::Relaxed))
        }
        #[cfg(not(test))]
        {
            QUIC_STREAM_DRAIN_TIMEOUT
        }
    }

    #[cfg(test)]
    pub(super) fn endpoint_for_test(&self) -> Option<Arc<TuicEndpoint>> {
        self.endpoint.clone()
    }

    #[cfg(test)]
    pub(super) fn active_streams_for_test(&self) -> usize {
        self.entry.leases().count()
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        conn: quinn::Connection,
        zero_rtt_accepted: Option<quinn::ZeroRttAccepted>,
        udp_relay_mode: UdpRelayMode,
        uuid: Uuid,
        password: Arc<[u8]>,
        heartbeat: Duration,
        gc_interval: Duration,
        gc_lifetime: Duration,
        entry: CacheEntry<TuicConnection>,
        endpoint: Option<Arc<TuicEndpoint>>,
    ) -> Arc<Self> {
        let conn = Self {
            conn,
            uuid,
            password,
            udp_relay_mode,
            udp_sessions: RwLock::new(UdpSessionTable::default()),
            gc_interval,
            gc_lifetime,
            entry,
            init_exited: AtomicBool::new(false),
            runtime: Handle::current(),
            #[cfg(test)]
            drain_timeout_ms: AtomicU64::new(
                QUIC_STREAM_DRAIN_TIMEOUT.as_millis() as u64,
            ),
            endpoint,
        };
        let conn = Arc::new(conn);
        tokio::spawn(conn.clone().init(zero_rtt_accepted, heartbeat));

        conn
    }

    pub(super) fn register_udp_session(
        &self,
        start: u16,
        tx: Sender<ParsedPacket>,
    ) -> Result<u16> {
        let mut sessions = self.udp_sessions.write();
        if self.conn.close_reason().is_some() {
            let senders = sessions.close();
            drop(sessions);
            drop(senders);
            return Err(io::Error::from(io::ErrorKind::NotConnected).into());
        }
        Ok(sessions.insert_available(start, tx)?)
    }

    async fn init(
        self: Arc<Self>,
        zero_rtt_accepted: Option<quinn::ZeroRttAccepted>,
        heartbeat: Duration,
    ) {
        tracing::info!("connection established");

        tokio::spawn(self.clone().tuic_auth(zero_rtt_accepted));
        tokio::spawn(self.clone().cyclical_tasks(heartbeat));

        let aux_conn = self.clone();
        let (aux_task, err) = match self.udp_relay_mode {
            UdpRelayMode::Native => {
                let aux_task = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            res = aux_conn.accept_uni_stream() => match res {
                                Ok(recv) => {
                                    drop(recv);
                                    tracing::warn!("[relay] received uni stream in non-quic relay mode");
                                    consume_budget().await;
                                }
                                Err(_) => break,
                            },
                            res = aux_conn.reject_bi_stream() => match res {
                                Ok(()) => consume_budget().await,
                                Err(_) => break,
                            },
                        }
                    }
                });
                let err = loop {
                    match self.accept_datagram().await {
                        Ok(dg) => {
                            self.handle_datagram(dg);
                            consume_budget().await;
                        }
                        Err(err) => break err,
                    }
                };
                (aux_task, err)
            }
            UdpRelayMode::Quic => {
                let aux_task = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            res = aux_conn.accept_datagram() => match res {
                                Ok(dg) => {
                                    aux_conn.handle_datagram(dg);
                                    consume_budget().await;
                                }
                                Err(_) => break,
                            },
                            res = aux_conn.reject_bi_stream() => match res {
                                Ok(()) => consume_budget().await,
                                Err(_) => break,
                            },
                        }
                    }
                });
                let err = loop {
                    match self.accept_uni_stream().await {
                        Ok(recv) => {
                            tokio::spawn(self.clone().handle_uni_stream(recv));
                            consume_budget().await;
                        }
                        Err(err) => break err,
                    }
                };
                (aux_task, err)
            }
        };

        let senders = self.udp_sessions.write().close();
        drop(senders);
        self.init_exited.store(true, Ordering::SeqCst);
        self.evict_from_cache();
        let _ = aux_task.await;
        tracing::warn!("connection error: {err:?}");
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        conn: quinn::Connection,
        udp_relay_mode: UdpRelayMode,
    ) -> Arc<Self> {
        Self::new_for_test_with_gc(
            conn,
            udp_relay_mode,
            Duration::from_secs(10),
            Duration::from_secs(10),
        )
    }

    #[cfg(test)]
    pub(crate) fn new_for_test_with_gc(
        conn: quinn::Connection,
        udp_relay_mode: UdpRelayMode,
        gc_interval: Duration,
        gc_lifetime: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            conn,
            uuid: Uuid::nil(),
            password: Arc::from([]),
            udp_relay_mode,
            udp_sessions: RwLock::new(UdpSessionTable::default()),
            gc_interval,
            gc_lifetime,
            entry: CacheEntry::detached(),
            init_exited: AtomicBool::new(false),
            runtime: Handle::current(),
            drain_timeout_ms: AtomicU64::new(
                QUIC_STREAM_DRAIN_TIMEOUT.as_millis() as u64,
            ),
            endpoint: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn set_drain_timeout_for_test(&self, timeout: Duration) {
        self.drain_timeout_ms
            .store(timeout.as_millis().max(1) as u64, Ordering::Relaxed);
    }
}

pub struct ServerAddr {
    domain: String,
    port: u16,
    ip: Option<IpAddr>,
    sni: Option<String>,
}

impl ServerAddr {
    pub fn new(
        domain: String,
        port: u16,
        ip: Option<IpAddr>,
        sni: Option<String>,
    ) -> Self {
        Self {
            domain,
            port,
            ip,
            sni,
        }
    }

    #[inline]
    pub fn server_name(&self) -> &str {
        self.sni.as_ref().unwrap_or(&self.domain)
    }

    pub async fn resolve(
        &self,
        resolver: &ThreadSafeDNSResolver,
    ) -> Result<SocketAddr> {
        if let Some(ip) = self.ip {
            Ok(SocketAddr::from((ip, self.port)))
        } else if let Ok(ip) = self.domain.parse::<IpAddr>() {
            Ok(SocketAddr::from((ip, self.port)))
        } else {
            let ip = resolver
                .resolve(self.domain.as_str(), false)
                .await?
                .ok_or(anyhow!("Resolve failed: unknown hostname"))?;
            Ok(SocketAddr::from((ip, self.port)))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpRelayMode {
    Native,
    Quic,
}

impl From<&str> for UdpRelayMode {
    #[inline]
    fn from(s: &str) -> Self {
        if s.eq_ignore_ascii_case("native") {
            Self::Native
        } else {
            Self::Quic
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub enum CongestionControl {
    Cubic,
    NewReno,
    #[default]
    Bbr,
    Bbr3,
}

impl From<&str> for CongestionControl {
    #[inline]
    fn from(s: &str) -> Self {
        if s.eq_ignore_ascii_case("cubic") {
            Self::Cubic
        } else if s.eq_ignore_ascii_case("new_reno")
            || s.eq_ignore_ascii_case("newreno")
        {
            Self::NewReno
        } else if s.eq_ignore_ascii_case("bbr") {
            Self::Bbr
        } else if s.eq_ignore_ascii_case("bbr3") {
            Self::Bbr3
        } else {
            tracing::warn!(
                "Unknown congestion controller {s}. Use default controller"
            );
            Self::default()
        }
    }
}
