mod datagram;
mod destination;
mod state;

pub(crate) use datagram::TailscaleDatagramOutbound;
use destination::DestinationResolver;
use state::prepare_key_state_file;

use std::{
    collections::{HashMap, HashSet},
    fmt::Debug,
    io,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use erased_serde::Serialize as ErasedSerialize;
use tailscale::config::{BadFormatBehavior, load_key_file};
use tailscale::{AuthState, Config, Device as TailscaleDevice, Error as DeviceError};
use tokio::{sync::OnceCell, time::timeout};

use crate::{
    app::dns::ThreadSafeDNSResolver,
    config::internal::proxy::TailscaleIpVersion,
    proxy::{AnyOutboundDatagram, AnyStream},
    session::Session,
};

use super::{
    DialWithConnector, OutboundHandler, OutboundType,
    PlainProxyAPIResponse,
};

impl crate::proxy::ProxyStream for tailscale::netstack::TcpStream {}

const TAILSCALE_CLIENT_NAME: &str = "clash-rs";
const TAILSCALE_STATE_FILE_NAME: &str = "tailscale_state.json";
const UDP_PORT_START: u16 = 49152;

#[derive(Debug)]
struct UdpPortReservation {
    ports: Arc<StdMutex<HashSet<u16>>>,
    port: u16,
}

impl Drop for UdpPortReservation {
    fn drop(&mut self) {
        self.ports.lock().unwrap().remove(&self.port);
    }
}

fn reserve_udp_port(
    ports: &Arc<StdMutex<HashSet<u16>>>,
) -> io::Result<UdpPortReservation> {
    let mut used = ports.lock().unwrap();
    let start = rand::random_range(UDP_PORT_START..=u16::MAX);
    for offset in 0..=(u16::MAX - UDP_PORT_START) {
        let port = UDP_PORT_START
            + (start - UDP_PORT_START + offset) % (u16::MAX - UDP_PORT_START + 1);
        if used.insert(port) {
            return Ok(UdpPortReservation {
                ports: Arc::clone(ports),
                port,
            });
        }
    }
    Err(io::Error::other("no tailscale UDP ports available"))
}

const DEVICE_TIMEOUT: Duration = Duration::from_secs(30);

fn check_authorization(result: Result<AuthState, DeviceError>) -> io::Result<()> {
    match result {
        Ok(AuthState::Authorized) => Ok(()),
        Ok(AuthState::NotAuthorized(_)) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "tailscale device requires interactive authorization, see the \
             ts_runtime login URL in the local logs",
        )),
        Err(DeviceError::AuthKeyRejected) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "tailscale auth key rejected",
        )),
        Err(e) => Err(io::Error::other(e)),
    }
}

async fn with_timeout<T>(
    operation: &str,
    future: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    timeout(DEVICE_TIMEOUT, future).await.map_err(|_| {
        let message = format!("tailscale {operation} timed out");
        io::Error::new(io::ErrorKind::TimedOut, message)
    })?
}

#[derive(Clone)]
pub struct HandlerOptions {
    pub name: String,
    pub state_dir: Option<PathBuf>,
    pub auth_key: Option<String>,
    pub hostname: Option<String>,
    pub control_url: Option<String>,
    pub client_name: Option<String>,
    pub udp: bool,
    pub accept_routes: bool,
    pub ip_version: TailscaleIpVersion,
}

pub struct Handler {
    opts: HandlerOptions,
    device: OnceCell<Arc<TailscaleDevice>>,
    auth_status: StdMutex<&'static str>,
    udp_ports: Arc<StdMutex<HashSet<u16>>>,
}

impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tailscale")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(opts: HandlerOptions) -> Self {
        Self {
            opts,
            device: OnceCell::new(),
            auth_status: StdMutex::new("not-started"),
            udp_ports: Arc::new(StdMutex::new(HashSet::new())),
        }
    }

    async fn get_device(&self) -> io::Result<Arc<TailscaleDevice>> {
        let result = with_timeout("device startup and authorization", async {
            // Keep interactive registration alive across connection attempts.
            let device = self.device
                .get_or_try_init(|| async {
                    self.initialize_device().await.map(Arc::new)
                })
                .await?;
            let auth = device.is_authorized().await;
            *self.auth_status.lock().unwrap() = match &auth {
                Ok(AuthState::Authorized) => "authorized",
                Ok(AuthState::NotAuthorized(_)) => "interactive-required",
                Err(DeviceError::AuthKeyRejected) => "key-rejected",
                Err(_) => "error",
            };
            check_authorization(auth)?;
            Ok(device.clone())
        })
        .await;
        if let Err(err) = &result {
            if err.kind() == io::ErrorKind::TimedOut {
                *self.auth_status.lock().unwrap() = "timeout";
            } else if self.device.get().is_none() {
                *self.auth_status.lock().unwrap() = "error";
            }
        }
        result
    }

    async fn device_config(&self) -> io::Result<Config> {
        let key_state = if let Some(dir) = &self.opts.state_dir {
            let path = prepare_key_state_file(&dir.join(TAILSCALE_STATE_FILE_NAME))
                .await?;
            load_key_file(path, BadFormatBehavior::Error)
                .await
                .map_err(|e| {
                    io::Error::other(format!(
                        "failed to initialize tailscale key state: {e}"
                    ))
                })?
        } else {
            Default::default()
        };

        let mut config = Config {
            ephemeral: self.opts.state_dir.is_none(),
            key_state,
            ..Default::default()
        };
        config.client_name = Some(
            self.opts
                .client_name
                .as_deref()
                .unwrap_or(TAILSCALE_CLIENT_NAME)
                .to_owned(),
        );
        config.requested_hostname = self.opts.hostname.clone();

        if let Some(control_url) = self.opts.control_url.as_ref() {
            config.control_server_url = control_url.parse().map_err(|e| {
                io::Error::other(format!("invalid tailscale control-url: {e}"))
            })?;
        }

        Ok(config)
    }

    async fn initialize_device(&self) -> io::Result<TailscaleDevice> {
        if std::env::var("TS_RS_EXPERIMENT").as_deref()
            != Ok("this_is_unstable_software")
        {
            return Err(io::Error::other(
                "set TS_RS_EXPERIMENT=this_is_unstable_software before starting the process",
            ));
        }

        let config = self.device_config().await?;
        TailscaleDevice::new(&config, self.opts.auth_key.clone())
            .await
            .map_err(io::Error::other)
    }
}

impl DialWithConnector for Handler {}

impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Tailscale
    }

    fn support_udp(&self) -> bool {
        self.opts.udp
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<AnyStream> {
        let device = self.get_device().await?;
        let remote = DestinationResolver::new(
            device.clone(), resolver, self.opts.accept_routes,
        )
        .resolve(&sess.destination, self.opts.ip_version)
        .await?;
        let s = with_timeout("TCP connect", async {
            device.tcp_connect(remote).await.map_err(|e| {
                io::Error::other(format!("tailscale TCP connect to {remote}: {e}"))
            })
        })
        .await?;

        sess.push_chain(self.name());
        Ok(AnyStream::new(s))
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<AnyOutboundDatagram> {
        if !self.opts.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported, "tailscale UDP disabled",
            ));
        }
        let device = self.get_device().await?;
        let resolver = DestinationResolver::new(
            device.clone(), resolver, self.opts.accept_routes,
        );
        let remote = resolver.resolve(&sess.destination, self.opts.ip_version).await?;
        let port_reservation = reserve_udp_port(&self.udp_ports)?;
        let udp = with_timeout("UDP bind", async {
            let local_ip = match remote.ip() {
                IpAddr::V6(_) => device.ipv6_addr().await.map(IpAddr::V6),
                IpAddr::V4(_) => device.ipv4_addr().await.map(IpAddr::V4),
            }
            .map_err(io::Error::other)?;
            device
                .udp_bind((local_ip, port_reservation.port).into())
                .await
                .map_err(|e| {
                    io::Error::other(format!("tailscale UDP bind on {local_ip}: {e}"))
                })
        })
        .await?;

        let d = TailscaleDatagramOutbound::new(
            udp,
            resolver,
            port_reservation,
            sess.destination.clone(),
            remote,
        );
        sess.push_chain(self.name());
        Ok(AnyOutboundDatagram::new(d))
    }
}

impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        if let Some(state_dir) = &self.opts.state_dir {
            m.insert("state-dir".to_owned(), Box::new(state_dir.clone()) as _);
        }
        if let Some(hostname) = &self.opts.hostname {
            m.insert("hostname".to_owned(), Box::new(hostname.clone()) as _);
        }
        if let Some(control_url) = &self.opts.control_url {
            m.insert("control-url".to_owned(), Box::new(control_url.clone()) as _);
        }
        m.insert(
            "client-name".to_owned(),
            Box::new(
                self.opts
                    .client_name
                    .as_deref()
                    .unwrap_or(TAILSCALE_CLIENT_NAME)
                    .to_owned(),
            ) as _,
        );
        m.insert("ephemeral".to_owned(), Box::new(self.opts.state_dir.is_none()) as _);
        m.insert("accept-routes".to_owned(), Box::new(self.opts.accept_routes) as _);
        m.insert("ip-version".to_owned(), Box::new(self.opts.ip_version) as _);
        m.insert(
            "auth-status".to_owned(),
            Box::new(*self.auth_status.lock().unwrap()) as _,
        );
        m.insert(
            "auth-key-set".to_owned(),
            Box::new(self.opts.auth_key.is_some()) as _,
        );
        m
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AuthState, DeviceError, Handler, HandlerOptions, TAILSCALE_STATE_FILE_NAME,
        check_authorization, reserve_udp_port, with_timeout,
    };
    use std::{fs, future::pending, io::ErrorKind};
    use tempfile::tempdir;
    use crate::proxy::{OutboundHandler, PlainProxyAPIResponse};
    use std::{
        collections::HashSet,
        sync::{Arc, Mutex},
    };

    #[cfg(target_os = "linux")]
    use std::net::SocketAddr;
    #[cfg(target_os = "linux")]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[cfg(target_os = "linux")]
    use {
        crate::{proxy::datagram::UdpPacket, session::SocksAddr},
        futures::{SinkExt, StreamExt},
    };

    #[cfg(target_os = "linux")]
    const DNS_TEST_TXID: u16 = 0xBEEF;

    #[test]
    fn tailscale_authorization_errors_are_distinct() {
        check_authorization(Ok(AuthState::Authorized)).unwrap();
        let rejected = check_authorization(Err(DeviceError::AuthKeyRejected))
            .unwrap_err();
        assert_eq!(rejected.kind(), ErrorKind::PermissionDenied);
        let url = "https://example.test/login".parse().unwrap();
        let interactive = check_authorization(Ok(AuthState::NotAuthorized(url)))
            .unwrap_err();
        assert_eq!(interactive.kind(), ErrorKind::PermissionDenied);
        assert_ne!(interactive.to_string(), rejected.to_string());
        assert!(!interactive.to_string().contains("example.test"));
    }

    #[tokio::test(start_paused = true)]
    async fn tailscale_unresponsive_device_times_out() {
        let err = with_timeout::<()>("authorization", pending()).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn tailscale_ephemeral_and_persistent_registration() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(TAILSCALE_STATE_FILE_NAME);
        let mut handler = Handler::new(HandlerOptions {
            name: "ts".to_owned(),
            state_dir: None,
            auth_key: None,
            hostname: None,
            control_url: None,
            client_name: None,
            udp: true,
            accept_routes: true,
            ip_version: Default::default(),
        });
        assert!(handler.device_config().await.unwrap().ephemeral);
        assert!(!path.exists());

        handler.opts.state_dir = Some(dir.path().to_owned());
        let (a, b) = tokio::join!(handler.device_config(), handler.device_config());
        let a = a.unwrap();
        let b = b.unwrap();
        assert!(!a.ephemeral);
        assert!(
            serde_json::to_vec(&a.key_state).unwrap()
                == serde_json::to_vec(&b.key_state).unwrap()
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        fs::write(&path, b"invalid").unwrap();
        assert!(handler.device_config().await.is_err());
        assert_eq!(fs::read(path).unwrap(), b"invalid");
    }

    #[test]
    fn tailscale_udp_ports_do_not_collide() {
        let ports = Arc::new(Mutex::new(HashSet::new()));
        let reservations: Vec<_> = (0..1024)
            .map(|_| reserve_udp_port(&ports).unwrap())
            .collect();
        assert_eq!(ports.lock().unwrap().len(), reservations.len());
        drop(reservations);
        assert!(ports.lock().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tailscale_state_file_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        super::prepare_key_state_file(&path).await.unwrap();
        let metadata = tokio::fs::metadata(&path).await.unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let _state = tailscale::config::load_key_file(
            &path,
            tailscale::config::BadFormatBehavior::Error,
        )
        .await
        .unwrap();

        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .await
            .unwrap();
        super::prepare_key_state_file(&path).await.unwrap();
        assert_eq!(
            tokio::fs::metadata(&path)
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[cfg(target_os = "linux")]
    fn build_dns_query(host: &str, txid: u16) -> Vec<u8> {
        let mut q = Vec::with_capacity(64);
        q.extend_from_slice(&txid.to_be_bytes());
        q.extend_from_slice(&0x0100u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&0u16.to_be_bytes());
        q.extend_from_slice(&0u16.to_be_bytes());
        q.extend_from_slice(&0u16.to_be_bytes());
        for label in host.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    #[tokio::test]
    async fn tailscale_support_udp_is_enabled() {
        let h = Handler::new(HandlerOptions {
            name: "ts".to_owned(),
            state_dir: None,
            auth_key: None,
            hostname: None,
            control_url: None,
            client_name: None,
            udp: true,
            accept_routes: true,
            ip_version: Default::default(),
        });
        assert!(h.support_udp());
    }

    #[tokio::test]
    async fn tailscale_api_response_redacts_auth_key() {
        let h = Handler::new(HandlerOptions {
            name: "ts".to_owned(),
            state_dir: None,
            auth_key: Some("tskey-auth-xxxx".to_owned()),
            hostname: None,
            control_url: None,
            client_name: None,
            udp: true,
            accept_routes: true,
            ip_version: Default::default(),
        });
        let map = h.as_map().await;
        assert!(
            map.contains_key("auth-key-set"),
            "auth-key-set should be present"
        );
        assert!(
            !map.contains_key("auth-key"),
            "raw auth-key must not be present"
        );
    }

    // tailscale-rs's userspace runtime works on Linux only in CI; the macOS
    // GitHub Actions sandbox blocks the control-plane connections it needs.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread")]
    async fn tailscale_live_auth_key_supports_real_tcp_and_udp_traffic() {
        crate::setup_default_crypto_provider();

        // Surface tailscale-rs internal logs so CI can show exactly why
        // the control actor fails if the test does not pass.
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| {
                        "ts_control=debug,ts_runtime=debug".parse().unwrap()
                    }),
            )
            .try_init();

        let auth_key = match std::env::var("TS_AUTH_KEY") {
            Ok(v) if !v.is_empty() => v,
            _ => return,
        };

        // Homelab services reachable via tailnet subnet router.
        let tcp_addr: SocketAddr = "10.1.0.5:5380".parse().unwrap();
        let udp_addr: SocketAddr = "10.1.0.5:53".parse().unwrap();

        let h = Handler::new(HandlerOptions {
            name: "ts-live-auth".to_owned(),
            state_dir: None,
            auth_key: Some(auth_key),
            hostname: None,
            control_url: None,
            client_name: None,
            udp: true,
            accept_routes: true,
            ip_version: Default::default(),
        });

        let device = h.get_device().await.expect("tailscale device init failed");

        let addr = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            device.ipv4_addr(),
        )
        .await
        .expect("timed out waiting for tailscale IPv4 address")
        .expect("tailscale device failed to acquire IPv4 address");

        assert!(
            !addr.is_unspecified(),
            "tailscale device returned an unspecified IPv4 address"
        );

        // Wait for subnet routes from the netmap to propagate into the
        // smoltcp routing table. ipv4_addr() resolves as soon as self_node
        // is set, but the RouteUpdater processes routes asynchronously from
        // the same StateUpdate message, so a brief pause is required before
        // packets to subnet IPs (10.1.0.0/24 via the subnet router) can route.
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;

        // TCP: connect to homelab server via tailnet subnet router.
        let mut tcp_stream = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            device.tcp_connect(tcp_addr),
        )
        .await
        .expect("timed out connecting tcp over tailscale")
        .expect("tcp connect over tailscale failed");

        let req = "HEAD / HTTP/1.1\r\nHost: 10.1.0.5\r\nConnection: close\r\n\r\n";
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tcp_stream.write_all(req.as_bytes()),
        )
        .await
        .expect("timed out writing tcp request over tailscale")
        .expect("tcp write over tailscale failed");

        tcp_stream.flush().await.ok();

        let mut tcp_resp = [0u8; 256];
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            tcp_stream.read(&mut tcp_resp),
        )
        .await
        .expect("timed out reading tcp response over tailscale")
        .expect("tcp read over tailscale failed");

        assert!(n > 0, "expected non-empty tcp response over tailscale");

        // UDP via TailscaleDatagramOutbound: exercise connect_datagram and the
        // Sink/Stream wrappers by sending a real DNS query to the homelab.
        let resolver =
            std::sync::Arc::new(crate::proxy::utils::test_utils::noop::NoopResolver);
        let sess = crate::session::Session {
            destination: SocksAddr::Ip(udp_addr),
            ..Default::default()
        };
        let mut dgram = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            h.connect_datagram(&sess, resolver),
        )
        .await
        .expect("timed out creating tailscale datagram outbound")
        .expect("connect_datagram over tailscale failed");

        let query = build_dns_query("login.tailscale.com", DNS_TEST_TXID);
        let pkt = UdpPacket {
            data: query.into(),
            src_addr: SocksAddr::Ip(std::net::SocketAddr::new(addr.into(), 0)),
            dst_addr: SocksAddr::Ip(udp_addr),
            inbound_user: None,
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), dgram.send(pkt))
            .await
            .expect("timed out sending datagram over tailscale")
            .expect("datagram send over tailscale failed");

        let resp =
            tokio::time::timeout(std::time::Duration::from_secs(20), dgram.next())
                .await
                .expect("timed out receiving datagram over tailscale")
                .expect("datagram stream ended without a response");

        assert!(
            resp.data.len() >= 2,
            "expected non-empty datagram response over tailscale"
        );
        let resp_txid = u16::from_be_bytes([resp.data[0], resp.data[1]]);
        assert_eq!(
            resp_txid, DNS_TEST_TXID,
            "unexpected DNS transaction id in datagram response"
        );
    }
}
