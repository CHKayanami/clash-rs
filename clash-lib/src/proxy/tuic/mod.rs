#[cfg(test)]
use crate::proxy::utils::quic_cache::CachedConnection;
mod compat;
mod handle_stream;
mod handle_task;
pub(crate) mod proto;
pub(crate) mod stream;
pub(crate) mod types;

use crate::{
    common::quic::QuicTlsOptions,
    proxy::utils::{DialEndpointGuard, new_udp_socket, quic_cache::ConnectionCache},
};
use anyhow::Result;
use futures::{StreamExt, stream::FuturesUnordered};

use quinn::{
    Connection, IdleTimeout, ClientConfig as QuinnConfig, Endpoint as QuinnEndpoint, EndpointConfig,
    TransportConfig as QuinnTransportConfig, VarInt,
};
use quinn_proto::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
use tracing::debug;

use erased_serde::Serialize as ErasedSerialize;
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use uuid::Uuid;

use crate::{
    app::ecmp::{pool::EcmpPortLease, quic::{self, QuicDial, QuicSocket}},
    proxy::utils::{HandshakeMetrics, RemoteConnector},
    app::dns::ThreadSafeDNSResolver,
    proxy::{
        AnyOutboundDatagram, AnyStream, DialWithConnector,
        tuic::types::{ServerAddr, TuicEndpoint},
    },
    session::Session,
};

use crate::session::SocksAddr as ClashSocksAddr;
use tokio::{
    runtime::Handle,
    sync::{
        OnceCell,
        mpsc::{self, error::TryRecvError},
    },
    time::{Instant, Sleep, sleep, sleep_until, timeout_at},
};
use tokio_util::sync::{CancellationToken, PollSender};

use self::{
    proto::{ParsedPacket, fragment::FragmentReassembler},
    types::{
        CongestionControl, TUIC_HALF_CLOSED_DRAIN_GRACE, TuicConnection,
        TuicStreamLease, UdpRelayMode,
    },
};

use super::{
    HandlerCommonOptions, OutboundHandler, OutboundType, PlainProxyAPIResponse,
    datagram::{UdpPacket, receiver::DatagramReceiver},
};

#[derive(Debug, Clone)]
pub struct HandlerOptions {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub uuid: Uuid,
    pub password: String,
    pub udp_relay_mode: UdpRelayMode,
    pub disable_sni: bool,
    pub alpn: Vec<Vec<u8>>,
    pub heartbeat_interval: Duration,
    pub reduce_rtt: bool,
    pub request_timeout: Duration,
    pub idle_timeout: IdleTimeout,
    pub congestion_controller: CongestionControl,
    pub max_open_stream: VarInt,
    pub gc_interval: Duration,
    pub gc_lifetime: Duration,
    pub send_window: u64,
    pub receive_window: VarInt,
    pub skip_cert_verify: bool,
    pub fingerprint: Option<String>,

    #[allow(dead_code)]
    pub common_opts: HandlerCommonOptions,

    /// not used
    #[allow(dead_code)]
    pub max_udp_relay_packet_size: u64,
    pub ip: Option<String>,
    pub sni: Option<String>,
    /// File path or inline PEM client certificate for mTLS.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    pub tls_key: Option<String>,
}

pub struct Handler {
    pub(crate) connector: Option<Arc<RemoteConnector>>,
    opts: HandlerOptions,
    client_config: OnceCell<QuinnConfig>,
    cache: ConnectionCache<TuicConnection>,
    next_assoc_id: AtomicU16,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tuic")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl QuicDial for Handler {
    type Transport = (QuinnEndpoint, Connection);

    async fn handshake(
        &self, socket: QuicSocket, dst: SocketAddr,
    ) -> io::Result<(Self::Transport, HandshakeMetrics)> {
        let config = self.client_config
            .get_or_try_init(|| async { Self::build_client_config(&self.opts) })
            .await.map_err(io::Error::other)?;
        let guard = DialEndpointGuard::new(Self::endpoint(socket, config.clone())?, |ep| {
            ep.close(0u32.into(), b"dial aborted");
        });
        let name = self.opts.sni.as_deref().unwrap_or(&self.opts.server);
        let conn = guard.endpoint().connect(dst, name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
            .await.map_err(quic::connection_error)?;
        let metrics = quic::metrics(conn.rtt(), conn.stats().path.lost_packets);
        Ok(((guard.disarm(), conn), metrics))
    }

    fn close_probe((ep, conn): Self::Transport) {
        conn.close(0u32.into(), b"");
        ep.close(0u32.into(), b"");
    }
}

impl DialWithConnector for Handler {
    fn dialer_connector(&self) -> Option<&RemoteConnector> {
        self.connector.as_deref()
    }
}

impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Tuic
    }

    fn support_udp(&self) -> bool {
        true
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<AnyStream> {
        self.do_connect_stream(sess, resolver).await.map_err(|e| {
            tracing::error!("{:?}", e);
            std::io::Error::other(e.to_string())
        })
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<AnyOutboundDatagram> {
        self.do_connect_datagram(sess, resolver).await.map_err(|e| {
            tracing::error!("{:?}", e);
            std::io::Error::other(e.to_string())
        })
    }

    fn set_keep_idle(&self, keep: bool) {
        self.cache.set_keep_idle(keep);
    }

    fn close_idle_connections(&self) {
        self.cache.close_idle();
    }

}

impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.opts.port) as _);
        m.insert("uuid".to_owned(), Box::new(self.opts.uuid.to_string()) as _);
        m.insert(
            "password".to_owned(),
            Box::new(self.opts.password.clone()) as _,
        );
        let udp_relay_mode = match &self.opts.udp_relay_mode {
            crate::proxy::tuic::types::UdpRelayMode::Native => "native",
            crate::proxy::tuic::types::UdpRelayMode::Quic => "quic",
        };
        m.insert(
            "udp-relay-mode".to_owned(),
            Box::new(udp_relay_mode.to_string()) as _,
        );
        if self.opts.skip_cert_verify {
            m.insert("skip-cert-verify".to_owned(), Box::new(true) as _);
        }
        if let Some(sni) = self.opts.sni.as_ref() {
            m.insert("sni".to_owned(), Box::new(sni.clone()) as _);
        }
        if self.opts.disable_sni {
            m.insert("disable-sni".to_owned(), Box::new(true) as _);
        }
        m
    }
}

impl Handler {
    pub fn new(opts: HandlerOptions) -> Self {
        Self {
            opts,
            connector: None,
            client_config: OnceCell::new(),
            cache: ConnectionCache::new(),
            next_assoc_id: AtomicU16::new(0),
        }
    }

    fn build_client_config(opts: &HandlerOptions) -> Result<QuinnConfig> {
        let mut transport_config = QuinnTransportConfig::default();
        transport_config
            .max_concurrent_bidi_streams(opts.max_open_stream)
            .max_concurrent_uni_streams(opts.max_open_stream)
            .send_window(opts.send_window)
            .stream_receive_window(opts.receive_window)
            .max_idle_timeout(Some(opts.idle_timeout));
        match opts.congestion_controller {
            CongestionControl::Cubic => transport_config
                .congestion_controller_factory(Arc::new(CubicConfig::default())),
            CongestionControl::NewReno => transport_config
                .congestion_controller_factory(Arc::new(NewRenoConfig::default())),
            CongestionControl::Bbr => transport_config
                .congestion_controller_factory(Arc::new(BbrConfig::default())),
            CongestionControl::Bbr3 => {
                tracing::warn!(
                    "TUIC BBR3 is unavailable with Quinn 0.11; using BBR"
                );
                transport_config
                    .congestion_controller_factory(Arc::new(BbrConfig::default()))
            }
        };

        QuicTlsOptions {
            alpn: opts.alpn.clone(),
            fingerprint: opts.fingerprint.as_deref(),
            skip_cert_verify: opts.skip_cert_verify,
            tls_cert: opts.tls_cert.as_deref(),
            tls_key: opts.tls_key.as_deref(),
            disable_sni: opts.disable_sni,
            early_data: true,
        }
        .build(transport_config)
        .map_err(|e| anyhow::anyhow!("tuic TLS: {e}"))
    }

    async fn init_endpoint(
        &self,
        quinn_config: QuinnConfig,
        resolver: &ThreadSafeDNSResolver,
        sess: &Session,
    ) -> Result<Arc<TuicEndpoint>> {
        let socket = if resolver.ipv6() {
            new_udp_socket(
                Some((Ipv6Addr::UNSPECIFIED, 0).into()),
                sess.iface.as_deref(),
                #[cfg(target_os = "linux")]
                sess.so_mark,
                None,
            )
            .await?
        } else {
            new_udp_socket(
                Some((Ipv4Addr::UNSPECIFIED, 0).into()),
                sess.iface.as_deref(),
                #[cfg(target_os = "linux")]
                sess.so_mark,
                None,
            )
            .await?
        };

        debug!("binding socket to: {:?}", socket.local_addr()?);

        let endpoint = Self::endpoint(socket.into_std()?.into(), quinn_config)?;
        Ok(Arc::new(self.wrap_endpoint(endpoint, None)))
    }

    fn endpoint(socket: QuicSocket, quinn_config: QuinnConfig) -> io::Result<QuinnEndpoint> {
        let mut endpoint = QuinnEndpoint::new(
            EndpointConfig::default(),
            None,
            socket.socket,
            socket.runtime,
        )?;

        endpoint.set_default_client_config(quinn_config);

        Ok(endpoint)
    }

    fn wrap_endpoint(
        &self, endpoint: QuinnEndpoint, lease: Option<EcmpPortLease>,
    ) -> TuicEndpoint {
        let ip_addr = self
            .opts
            .ip
            .as_ref()
            .and_then(|ip_str| ip_str.parse().ok())
            .or_else(|| self.opts.server.parse().ok());

        TuicEndpoint {
            _lease: lease,
            ep: endpoint,
            server: ServerAddr::new(
                self.opts.server.clone(),
                self.opts.port,
                ip_addr,
                self.opts.sni.clone(),
            ),
            uuid: self.opts.uuid,
            password: Arc::from(self.opts.password.as_bytes()),
            udp_relay_mode: self.opts.udp_relay_mode,
            zero_rtt_handshake: self.opts.reduce_rtt,
            heartbeat: self.opts.heartbeat_interval,
            gc_interval: self.opts.gc_interval,
            gc_lifetime: self.opts.gc_lifetime,
        }
    }

    async fn get_conn(
        &self,
        resolver: &ThreadSafeDNSResolver,
        sess: &Session,
    ) -> Result<TuicStreamLease> {
        self.cache.get_or_connect(self.opts.request_timeout, |deadline| {
            self.dial(resolver, sess, deadline)
        }).await
    }

    async fn dial(
        &self,
        resolver: &ThreadSafeDNSResolver,
        sess: &Session,
        deadline: Instant,
    ) -> Result<Arc<TuicConnection>> {
        if let Some(target) = self.active_ecmp_target() {
            let ((ep, conn), mut lease) = Box::pin(quic::dial(
                self, target, sess, resolver, deadline,
            )).await?;
            if let Some(lease) = &mut lease {
                lease.commit_quic(true);
            }
            let endpoint = Arc::new(self.wrap_endpoint(ep, lease));
            return Ok(endpoint.wrap_connection(conn, None, self.cache.entry()));
        }
        let config = self.client_config
            .get_or_try_init(|| async { Self::build_client_config(&self.opts) })
            .await?
            .clone();
        let guard = DialEndpointGuard::new(
            self.init_endpoint(config, resolver, sess).await?,
            |ep| ep.ep.close(0u32.into(), b"dial aborted"),
        );
        let conn = guard.endpoint().connect(resolver, self.cache.entry()).await?;
        guard.disarm();
        Ok(conn)
    }

    #[cfg(test)]
    pub(crate) fn cached_endpoint_for_test(&self) -> Option<Arc<TuicEndpoint>> {
        self.cache.cached().and_then(|c| c.endpoint_for_test())
    }

    #[cfg(test)]
    pub(crate) fn cached_conn_for_test(&self) -> Option<Arc<TuicConnection>> {
        self.cache.cached()
    }

    #[cfg(test)]
    pub(crate) fn has_client_config_for_test(&self) -> bool {
        self.client_config.get().is_some()
    }

    async fn do_connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> Result<AnyStream> {
        let lease = self.get_conn(&resolver, sess).await?;
        let tuic_tcp = TuicConnection::connect_tcp(lease, &sess.destination).await?;
        sess.push_chain(self.name());
        Ok(AnyStream::new(tuic_tcp))
    }

    async fn do_connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> Result<AnyOutboundDatagram> {
        let lease = self.get_conn(&resolver, sess).await?;
        let conn = lease.conn().clone();
        let assos_id = self.next_assoc_id.fetch_add(1, Ordering::SeqCst);
        let quic_udp = TuicDatagramOutbound::new_with_lease(
            assos_id,
            conn,
            sess.source.into(),
            Some(lease),
        );
        sess.push_chain(self.name());
        Ok(AnyOutboundDatagram::new(quic_udp))
    }
}

const UDP_SESSION_QUEUE_CAP: usize = 256;

// Packet IDs are scoped to one UDP association and owned by its sender.
#[derive(Default)]
struct PacketId(u16);

impl PacketId {
    fn take(&mut self) -> u16 {
        let id = self.0;
        self.0 = id.wrapping_add(1);
        id
    }
}

pub struct TuicDatagramOutbound {
    native_pkt_id: PacketId,
    send_tx: Option<PollSender<UdpPacket>>,
    cancel: Option<CancellationToken>,
    conn: Arc<TuicConnection>,
    runtime: Handle,
    assoc_id: u16,
    local_addr: ClashSocksAddr,
    closed: bool,
    fragments: FragmentReassembler,
    gc_interval: Duration,
    gc_timer: Option<Pin<Box<Sleep>>>,
    #[cfg(test)]
    gc_timer_allocs: usize,
    receiver: DatagramReceiver<ParsedPacket>,
    _lease: Option<TuicStreamLease>,
}

impl TuicDatagramOutbound {
    #[cfg(test)]
    pub fn new(
        assoc_id: u16,
        conn: Arc<TuicConnection>,
        local_addr: ClashSocksAddr,
    ) -> Self {
        let lease = conn.try_acquire_lease();
        Self::new_with_lease(assoc_id, conn, local_addr, lease)
    }

    fn new_with_lease(
        assoc_id: u16,
        conn: Arc<TuicConnection>,
        local_addr: ClashSocksAddr,
        lease: Option<TuicStreamLease>,
    ) -> Self {
        let (recv_tx, recv_rx) =
            mpsc::channel::<ParsedPacket>(UDP_SESSION_QUEUE_CAP);
        let registered = conn.register_udp_session(assoc_id, recv_tx);
        let (send_tx, cancel, outbound_lease) = if !registered {
            (None, None, None)
        } else if conn.udp_relay_mode == UdpRelayMode::Quic {
            let (send_tx, send_rx) = mpsc::channel::<UdpPacket>(32);
            let cancel = CancellationToken::new();
            let task_cancel = cancel.clone();
            let conn = conn.clone();
            // Move the stream lease into the background sender task so the QUIC
            // connection stays alive until every queued UDP packet, all
            // in-flight uni-streams, and the trailing dissociate frame complete
            // (bounded by a single shared `drain_timeout()` started as soon as
            // the outbound closes or drops).
            tokio::spawn(async move {
                async fn wait_stopped(send: quinn::SendStream) {
                    let _ = send.stopped().await;
                }

                let _lease = lease;
                let mut send_rx = send_rx;
                let mut pkt_id = PacketId::default();
                let mut in_flight = FuturesUnordered::new();
                let mut drain_deadline: Option<Instant> = None;

                'send_loop: loop {
                    let next_send = if let Some(deadline) = drain_deadline {
                        if Instant::now() >= deadline {
                            break;
                        }
                        match send_rx.try_recv() {
                            Ok(pkt) => Some(pkt),
                            Err(
                                TryRecvError::Empty
                                | TryRecvError::Disconnected,
                            ) => None,
                        }
                    } else {
                        tokio::select! {
                            biased;
                            Some(()) = in_flight.next(), if !in_flight.is_empty() => continue,
                            pkt = send_rx.recv() => pkt,
                            _ = task_cancel.cancelled() => {
                                conn.remove_udp_session(assoc_id);
                                drain_deadline = Some(
                                    Instant::now() + conn.drain_timeout(),
                                );
                                continue;
                            }
                        }
                    };

                    let Some(next_send) = next_send else {
                        break;
                    };

                    let send_fut = conn.send_stream_packet(
                        next_send.data,
                        &next_send.dst_addr,
                        assoc_id,
                        pkt_id.take(),
                    );
                    tokio::pin!(send_fut);

                    let send = loop {
                        if let Some(deadline) = drain_deadline {
                            tokio::select! {
                                res = &mut send_fut => match res {
                                    Ok(send) => break send,
                                    Err(_) => break 'send_loop,
                                },
                                Some(()) = in_flight.next(), if !in_flight.is_empty() => {}
                                _ = sleep_until(deadline) => break 'send_loop,
                            }
                        } else {
                            tokio::select! {
                                res = &mut send_fut => match res {
                                    Ok(send) => break send,
                                    Err(_) => break 'send_loop,
                                },
                                Some(()) = in_flight.next(), if !in_flight.is_empty() => {}
                                _ = task_cancel.cancelled() => {
                                    conn.remove_udp_session(assoc_id);
                                    drain_deadline = Some(
                                        Instant::now() + conn.drain_timeout(),
                                    );
                                }
                            }
                        }
                    };

                    in_flight.push(wait_stopped(send));
                }

                // TuicDatagramOutbound dropped or outgoing_udp occurs error.
                // Remove the session immediately even if `open_uni()` blocks,
                // and always wait for in-flight ACKs + grace window so a
                // concurrent `set_keep_idle(false)` cannot truncate writes.
                tracing::info!(
                    "[udp] [dissociate] closing UDP session [{assoc_id:#06x}]"
                );
                conn.remove_udp_session(assoc_id);
                let deadline = drain_deadline.unwrap_or_else(|| {
                    Instant::now() + conn.drain_timeout()
                });
                let _ = timeout_at(deadline, async {
                    if conn.conn.close_reason().is_none()
                        && let Ok(send) = conn.send_dissociate(assoc_id).await
                    {
                        in_flight.push(wait_stopped(send));
                    }
                    while in_flight.next().await.is_some() {}
                    if conn.conn.close_reason().is_none() {
                        tokio::select! {
                            _ = sleep(TUIC_HALF_CLOSED_DRAIN_GRACE) => {}
                            _ = conn.conn.closed() => {}
                        }
                    }
                })
                .await;
                anyhow::Ok(())
            });

            (
                Some(PollSender::new(send_tx)),
                Some(cancel),
                None,
            )
        } else {
            (None, None, lease)
        };

        let gc_interval = conn.gc_interval;
        let fragments = FragmentReassembler::new(conn.gc_lifetime);
        Self {
            native_pkt_id: PacketId::default(),
            send_tx,
            cancel,
            conn,
            runtime: Handle::current(),
            assoc_id,
            local_addr,
            closed: !registered,
            fragments,
            gc_interval,
            gc_timer: None,
            #[cfg(test)]
            gc_timer_allocs: 0,
            receiver: DatagramReceiver::new(recv_rx),
            _lease: outbound_lease,
        }
    }
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod cache_tests;
