#[cfg(all(test, docker_test))]
use crate::proxy::OutboundNode;

pub(crate) use stream::VlessStream;
pub(crate) use vision::VisionStream;
use self::encryption::{EncryptionClient, EncryptionOptions};
use self::stream::{VLESS_COMMAND_MUX, VLESS_COMMAND_TCP};
use super::{
    AnyOutboundDatagram, AnyStream, DialWithConnector,
    HandlerCommonOptions, OutboundHandler, OutboundType, PlainProxyAPIResponse,
    transport::{TransportDialer, TransportLayer, VisionOptions},
    utils::RemoteConnector,
};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    session::{Session, SocksAddr},
};
use erased_serde::Serialize as ErasedSerialize;
use uuid::Uuid;
use std::{collections::HashMap, io, sync::Arc};

pub mod encryption;
mod stream;
mod vision;

#[cfg(test)]
mod memory_tests;
pub mod xudp;

#[cfg(test)]
mod interop_tests;

use crate::proxy::transport::mux::{MuxManager, MuxOption, MuxOutbound};

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub uuid: Uuid,
    pub(crate) encryption: Option<Arc<EncryptionOptions>>,
    pub udp: bool,
    pub transport: Option<TransportLayer>,
    pub tls: Option<TransportLayer>,
    pub flow: Option<String>,
    pub smux: Option<MuxOption>,
}

pub struct Handler {
    dial: Arc<DialConfig>,
    connector: Option<Arc<RemoteConnector>>,
    mux: MuxManager,
    xudp_pool: Arc<xudp::XudpPool>,
}

struct DialConfig {
    opts: HandlerOptions,
    vision: bool,
    encryption: Option<Arc<EncryptionClient>>,
}

#[cfg(test)]
mod config_tests {
    use super::{Handler, Uuid};
    use crate::config::internal::proxy::OutboundVless;

    #[test]
    fn vision_udp443_normalizes_and_validates_transport() {
        crate::tests::initialize();
        let mut config = OutboundVless {
            uuid: Uuid::nil(),
            tls: Some(true),
            flow: Some("xtls-rprx-vision-udp443".into()),
            ..Default::default()
        };
        config.common_opts.server = "localhost".into();
        for network in [None, Some("tcp"), Some("raw")] {
            config.network = network.map(str::to_owned);
            let handler = Handler::try_from(&config).unwrap();
            assert_eq!(handler.dial.opts.flow.as_deref(), Some("xtls-rprx-vision"));
            assert!(handler.dial.opts.udp);
        }
        for flow in ["xtls-rprx-vision", "xtls-rprx-vision-udp443"] {
            config.flow = Some(flow.into());
            for network in ["ws", "grpc", "h2", "http", "xhttp"] {
                config.network = Some(network.into());
                let error = Handler::try_from(&config).unwrap_err();
                assert!(error.to_string().contains("requires VLESS Encryption"));
            }
        }
    }
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vless")
            .field("name", &self.dial.opts.name)
            .finish()
    }
}

impl DialWithConnector for Handler {
    fn dialer_connector(&self) -> Option<&RemoteConnector> {
        self.connector.as_deref()
    }

    fn support_dialer(&self) -> Option<&str> {
        self.dial.opts.common_opts.connector.as_deref()
    }
}

impl Handler {
    pub fn new(
        opts: HandlerOptions,
        connector: Option<Arc<RemoteConnector>>,
    ) -> Self {
        let mux = MuxManager::new(opts.smux.as_ref());
        let xudp_pool = xudp::XudpPool::new(4, 256);

        let encryption = opts.encryption.clone().map(EncryptionClient::new);
        let vision = opts.flow.as_deref() == Some("xtls-rprx-vision");

        Self {
            dial: Arc::new(DialConfig { opts, vision, encryption }),
            connector,
            mux,
            xudp_pool,
        }
    }

    fn connector(&self) -> &RemoteConnector {
        RemoteConnector::resolve_or_direct(self.connector.as_ref(), self)
    }
}

impl DialConfig {
    async fn dial_proxy_stream(
        &self,
        connector: &RemoteConnector,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        destination: &SocksAddr,
        command: u8,
    ) -> io::Result<AnyStream> {
        let dialer = TransportDialer {
            server: &self.opts.server,
            port: self.opts.port,
            common: &self.opts.common_opts,
            session: sess,
            tls: self.opts.tls.as_ref(),
            resolver,
            connector,
        };
        let (s, mut vision_opts) = match &self.opts.transport {
            Some(TransportLayer::XHttp(client)) => (client.dial(&dialer).await?, None),
            None if command == VLESS_COMMAND_TCP
                && self.encryption.is_none() && self.vision =>
            {
                dialer.dial_spliced().await?
            }
            transport => (dialer.dial(transport.as_ref()).await?, None),
        };
        let s = if let Some(client) = &self.encryption {
            let mut encrypted = client.handshake(s).await?;
            if self.vision {
                let flags = VisionOptions::default();
                encrypted.set_vision(flags.clone());
                vision_opts = Some(flags);
            }
            AnyStream::new(encrypted)
        } else {
            s
        };

        let uuid = self.opts.uuid;
        let vless_stream = VlessStream::new(s, uuid, destination, command, self.vision);

        if self.vision {
            Ok(AnyStream::new(VisionStream::new(vless_stream, uuid, vision_opts)))
        } else {
            Ok(AnyStream::new(vless_stream))
        }
    }
}

impl MuxOutbound for Handler {
    async fn dial_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        destination: &SocksAddr,
    ) -> io::Result<AnyStream> {
        self.dial.dial_proxy_stream(
            self.connector(), sess, resolver, destination, VLESS_COMMAND_TCP,
        ).await
    }

    async fn dial_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyOutboundDatagram> {
        // A slow expansion may outlive this request. Capture the named
        // dialer's route and recursion guard only when a dial is admitted.
        let dial_carrier = || {
            let dial = self.dial.clone();
            let connector = self.connector().clone_connector();
            let sess = sess.clone();
            let resolver = resolver.clone();
            async move {
                dial.dial_proxy_stream(
                    &connector, &sess, resolver, &sess.destination, VLESS_COMMAND_MUX,
                ).await
            }
        };
        let child = self.xudp_pool.open_stream(&sess.destination, dial_carrier).await?;
        Ok(AnyOutboundDatagram::new(child))
    }
}

impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.dial.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.dial.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Vless
    }

    fn support_udp(&self) -> bool {
        self.dial.opts.udp || self.mux.supports_udp()
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyStream> {
        self.mux.connect_stream(self, sess, resolver).await
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyOutboundDatagram> {
        self.mux.connect_datagram(self, sess, resolver).await
    }

    fn set_keep_idle(&self, keep: bool) {
        self.mux.set_keep_idle(keep);
        self.xudp_pool.set_keep_idle(keep);
        if let Some(transport) = &self.dial.opts.transport {
            transport.set_keep_idle(keep);
        }
    }

    fn close_idle_connections(&self) {
        self.mux.close_idle_connections();
        self.xudp_pool.close_idle_connections();
        if let Some(transport) = &self.dial.opts.transport {
            transport.close_idle_connections();
        }
    }

    fn prune_stale_idle_connections(&self) {
        self.mux.prune_stale_idle_connections();
        self.xudp_pool.prune_stale_idle_connections();
        if let Some(transport) = &self.dial.opts.transport {
            transport.prune_stale_idle_connections();
        }
    }
}

impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.dial.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.dial.opts.port) as _);
        m.insert("uuid".to_owned(), Box::new(self.dial.opts.uuid) as _);
        if self.dial.opts.tls.is_some() {
            m.insert("tls".to_owned(), Box::new(true) as _);
        }
        m
    }
}

#[cfg(all(test, docker_test))]
mod tests {
    use std::{collections::HashMap, io::Write};

    use super::*;
    use crate::{
        proxy::{
            transport::{TlsClient, WsClient},
            utils::test_utils::{
                Suite,
                docker_utils::{
                    config_helper::test_config_base_dir,
                    consts::*,
                    docker_runner::{
                        DockerTestRunner, DockerTestRunnerBuilder, alloc_docker_port,
                    },
                },
                run_test_suites_and_cleanup,
            },
        },
        tests::initialize,
    };

    const VLESS_WS_TLS_SERVER_CONFIG: &str = r#"{
    "log": {
        "loglevel": "debug"
    },
    "inbounds": [
        {
            "port": 8443,
            "protocol": "vless",
            "settings": {
                "clients": [
                    {
                        "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "level": 0,
                        "email": "love@v2fly.org"
                    }
                ],
                "decryption": "none",
                "fallbacks": [
                    {
                        "dest": 80
                    },
                    {
                        "path": "/websocket",
                        "dest": 1234,
                        "xver": 1
                    }
                ]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "alpn": [
                        "http/1.1"
                    ],
                    "certificates": [
                        {
                            "certificateFile": "/etc/ssl/v2ray/fullchain.pem",
                            "keyFile": "/etc/ssl/v2ray/privkey.pem"
                        }
                    ]
                }
            }
        },
        {
            "port": 1234,
            "listen": "127.0.0.1",
            "protocol": "vless",
            "settings": {
                "clients": [
                    {
                        "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "level": 0,
                        "email": "love@v2fly.org"
                    }
                ],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "ws",
                "security": "none",
                "wsSettings": {
                    "acceptProxyProtocol": true,
                    "path": "/websocket"
                }
            }
        }
    ],
    "outbounds": [
        {
            "protocol": "freedom"
        }
    ]
}"#;

    fn tls_client(alpn: Option<Vec<String>>) -> Option<TransportLayer> {
        Some(TransportLayer::Tls(
            TlsClient::new(true, "example.org".to_owned(), alpn, None, None, None)
                .expect("failed to create TLS client"),
        ))
    }

    async fn get_ws_runner(host_port: u16) -> anyhow::Result<DockerTestRunner> {
        let test_config_dir = test_config_base_dir();
        let cert = test_config_dir.join("certs/example.org.pem");
        let key = test_config_dir.join("certs/example.org-key.pem");

        let mut tmp = tempfile::NamedTempFile::new()?;
        tmp.write_all(VLESS_WS_TLS_SERVER_CONFIG.as_bytes())?;

        let result = DockerTestRunnerBuilder::new()
            .image(IMAGE_VLESS)
            .host_port(host_port, 8443)
            .mounts(&[
                (tmp.path().to_str().unwrap(), "/etc/v2ray/config.json"),
                (cert.to_str().unwrap(), "/etc/ssl/v2ray/fullchain.pem"),
                (key.to_str().unwrap(), "/etc/ssl/v2ray/privkey.pem"),
            ])
            .build()
            .await;
        drop(tmp);
        result
    }

    #[tokio::test]
    async fn test_vless_ws() -> anyhow::Result<()> {
        initialize();
        let span = tracing::info_span!("test_vless_ws");
        let _enter = span.enter();
        let host_port = alloc_docker_port();
        let ws_client = WsClient::new(
            "".to_owned(),
            8443,
            "/websocket".to_owned(),
            [("Host".to_owned(), "example.org".to_owned())]
                .into_iter()
                .collect::<HashMap<_, _>>(),
            None,
            0,
            "".to_owned(),
        );
        let runner = get_ws_runner(host_port).await?;
        let opts = HandlerOptions {
            name: "test-vless-ws".into(),
            common_opts: Default::default(),
            server: runner.container_ip().unwrap_or(LOCAL_ADDR.to_owned()),
            port: 8443,
            encryption: None,
            uuid: UUID.parse().unwrap(),
            udp: true,
            tls: tls_client(None),
            transport: Some(TransportLayer::Ws(ws_client)),
            flow: None,
            smux: None,
        };
        let handler = Arc::new(Handler::new(opts, None));

        run_test_suites_and_cleanup(OutboundNode::protocol(handler), runner, Suite::all()).await
    }
}

#[cfg(all(test, docker_test, throughput_test))]
mod e2e {
    use crate::{
        proxy::utils::test_utils::{
            config_helper,
            consts::*,
            docker_runner::{
                DockerTestRunner, DockerTestRunnerBuilder, RunAndCleanup,
            },
            docker_utils::{
                alloc_port, clash_process_e2e_throughput, find_clash_rs_binary,
            },
        },
        tests::initialize,
    };

    // Outer TLS inbound on port 8443; WS fallback on 127.0.0.1:1234
    const CONTAINER_PORT: u16 = 8443;
    const CONTAINER_PORT_XRAY: u16 = 10002;
    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    const E2E_PAYLOAD_BYTES: usize = 32 * 1024 * 1024; // 32 MB

    const VLESS_WS_TLS_SERVER_CONFIG: &str = r#"{
    "inbounds": [
        {
            "port": 8443,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "level": 0}],
                "decryption": "none",
                "fallbacks": [
                    {"dest": 80},
                    {"path": "/websocket", "dest": 1234, "xver": 1}
                ]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "alpn": ["http/1.1"],
                    "certificates": [{"certificateFile": "/etc/ssl/v2ray/fullchain.pem", "keyFile": "/etc/ssl/v2ray/privkey.pem"}]
                }
            }
        },
        {
            "port": 1234,
            "listen": "127.0.0.1",
            "protocol": "vless",
            "settings": {
                "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "level": 0}],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "ws",
                "security": "none",
                "wsSettings": {"acceptProxyProtocol": true, "path": "/websocket"}
            }
        }
    ],
    "outbounds": [{"protocol": "freedom"}]
}"#;

    async fn get_ws_runner() -> anyhow::Result<DockerTestRunner> {
        let test_config_dir = config_helper::test_config_base_dir();
        let cert = test_config_dir.join("certs/example.org.pem");
        let key = test_config_dir.join("certs/example.org-key.pem");
        let mut tmp = tempfile::NamedTempFile::new()?;
        use std::io::Write as _;
        tmp.write_all(VLESS_WS_TLS_SERVER_CONFIG.as_bytes())?;
        let result = DockerTestRunnerBuilder::new()
            .image(IMAGE_VLESS)
            .no_port()
            .mounts(&[
                (tmp.path().to_str().unwrap(), "/etc/v2ray/config.json"),
                (cert.to_str().unwrap(), "/etc/ssl/v2ray/fullchain.pem"),
                (key.to_str().unwrap(), "/etc/ssl/v2ray/privkey.pem"),
            ])
            .build()
            .await;
        drop(tmp);
        result
    }

    const VLESS_GRPC_SERVER_CONFIG: &str = r#"{
    "inbounds": [{"port": 10002, "listen": "0.0.0.0", "protocol": "vless",
        "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": ""}], "decryption": "none"},
        "streamSettings": {"network": "grpc", "security": "tls",
            "tlsSettings": {"certificates": [{"certificateFile": "/etc/ssl/v2ray/fullchain.pem", "keyFile": "/etc/ssl/v2ray/privkey.pem"}]},
            "grpcSettings": {"serviceName": "grpc"}}}],
    "outbounds": [{"protocol": "freedom"}]
}"#;

    const VLESS_H2_SERVER_CONFIG: &str = r#"{
    "inbounds": [{"port": 10002, "listen": "0.0.0.0", "protocol": "vless",
        "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": ""}], "decryption": "none"},
        "streamSettings": {"network": "h2", "security": "tls",
            "tlsSettings": {"certificates": [{"certificateFile": "/etc/ssl/v2ray/fullchain.pem", "keyFile": "/etc/ssl/v2ray/privkey.pem"}]},
            "httpSettings": {"host": ["example.org"], "path": "/"}}}],
    "outbounds": [{"protocol": "freedom"}]
}"#;

    async fn get_grpc_runner() -> anyhow::Result<DockerTestRunner> {
        let test_config_dir = config_helper::test_config_base_dir();
        let cert = test_config_dir.join("certs/example.org.pem");
        let key = test_config_dir.join("certs/example.org-key.pem");
        let mut tmp = tempfile::NamedTempFile::new()?;
        use std::io::Write as _;
        tmp.write_all(VLESS_GRPC_SERVER_CONFIG.as_bytes())?;
        let result = DockerTestRunnerBuilder::new()
            .image(IMAGE_XRAY)
            .no_port()
            .mounts(&[
                (tmp.path().to_str().unwrap(), "/etc/xray/config.json"),
                (cert.to_str().unwrap(), "/etc/ssl/v2ray/fullchain.pem"),
                (key.to_str().unwrap(), "/etc/ssl/v2ray/privkey.pem"),
            ])
            .build()
            .await;
        drop(tmp);
        result
    }

    async fn get_h2_runner() -> anyhow::Result<DockerTestRunner> {
        let test_config_dir = config_helper::test_config_base_dir();
        let cert = test_config_dir.join("certs/example.org.pem");
        let key = test_config_dir.join("certs/example.org-key.pem");
        let mut tmp = tempfile::NamedTempFile::new()?;
        use std::io::Write as _;
        tmp.write_all(VLESS_H2_SERVER_CONFIG.as_bytes())?;
        let result = DockerTestRunnerBuilder::new()
            .image(IMAGE_XRAY)
            .no_port()
            .mounts(&[
                (tmp.path().to_str().unwrap(), "/etc/xray/config.json"),
                (cert.to_str().unwrap(), "/etc/ssl/v2ray/fullchain.pem"),
                (key.to_str().unwrap(), "/etc/ssl/v2ray/privkey.pem"),
            ])
            .build()
            .await;
        drop(tmp);
        result
    }

    #[tokio::test]
    async fn e2e_throughput_vless_ws() -> anyhow::Result<()> {
        initialize();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let container = get_ws_runner().await?;
        let server = container
            .container_ip()
            .ok_or_else(|| anyhow::anyhow!("vless container has no IP"))?;
        let gateway_ip = container.docker_gateway_ip();

        let mmdb = config_helper::test_config_base_dir()
            .join("Country.mmdb")
            .to_str()
            .unwrap()
            .to_owned();
        let config = format!(
            r#"
socks-port: {socks_port}
bind-address: 127.0.0.1
mmdb: "{mmdb}"
mode: global
log-level: error
proxies:
  - name: proxy
    type: vless
    server: {server}
    port: {port}
    uuid: {uuid}
    udp: false
    tls: true
    skip-cert-verify: true
    network: ws
    ws-opts:
      path: /websocket
      headers:
        Host: example.org
rules:
  - MATCH,proxy
"#,
            socks_port = socks_port,
            mmdb = mmdb,
            server = server,
            port = CONTAINER_PORT,
            uuid = UUID,
        );
        let binary = find_clash_rs_binary();

        container
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "vless-ws",
                    socks_port,
                    echo_port,
                    gateway_ip,
                    E2E_PAYLOAD_BYTES,
                )
                .await
                .map(|_| ())
            })
            .await
    }

    #[tokio::test]
    async fn e2e_throughput_vless_tcp() -> anyhow::Result<()> {
        initialize();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let container = get_ws_runner().await?;
        let server = container
            .container_ip()
            .ok_or_else(|| anyhow::anyhow!("vless container has no IP"))?;
        let gateway_ip = container.docker_gateway_ip();

        let mmdb = config_helper::test_config_base_dir()
            .join("Country.mmdb")
            .to_str()
            .unwrap()
            .to_owned();
        let config = format!(
            r#"
socks-port: {socks_port}
bind-address: 127.0.0.1
mmdb: "{mmdb}"
mode: global
log-level: error
proxies:
  - name: proxy
    type: vless
    server: {server}
    port: {port}
    uuid: {uuid}
    udp: false
    tls: true
    skip-cert-verify: true
rules:
  - MATCH,proxy
"#,
            socks_port = socks_port,
            mmdb = mmdb,
            server = server,
            port = CONTAINER_PORT,
            uuid = UUID,
        );
        let binary = find_clash_rs_binary();

        container
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "vless-tcp",
                    socks_port,
                    echo_port,
                    gateway_ip,
                    E2E_PAYLOAD_BYTES,
                )
                .await
                .map(|_| ())
            })
            .await
    }

    #[tokio::test]
    async fn e2e_throughput_vless_grpc() -> anyhow::Result<()> {
        initialize();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let container = get_grpc_runner().await?;
        let server = container
            .container_ip()
            .ok_or_else(|| anyhow::anyhow!("vless container has no IP"))?;
        let gateway_ip = container.docker_gateway_ip();

        let mmdb = config_helper::test_config_base_dir()
            .join("Country.mmdb")
            .to_str()
            .unwrap()
            .to_owned();
        let config = format!(
            r#"
socks-port: {socks_port}
bind-address: 127.0.0.1
mmdb: "{mmdb}"
mode: global
log-level: error
proxies:
  - name: proxy
    type: vless
    server: {server}
    port: {port}
    uuid: {uuid}
    udp: false
    tls: true
    skip-cert-verify: true
    network: grpc
    grpc-opts:
      grpc-service-name: grpc
rules:
  - MATCH,proxy
"#,
            socks_port = socks_port,
            mmdb = mmdb,
            server = server,
            port = CONTAINER_PORT_XRAY,
            uuid = UUID,
        );
        let binary = find_clash_rs_binary();

        container
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "vless-grpc",
                    socks_port,
                    echo_port,
                    gateway_ip,
                    E2E_PAYLOAD_BYTES,
                )
                .await
                .map(|_| ())
            })
            .await
    }

    #[tokio::test]
    async fn e2e_throughput_vless_h2() -> anyhow::Result<()> {
        initialize();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let container = get_h2_runner().await?;
        let server = container
            .container_ip()
            .ok_or_else(|| anyhow::anyhow!("vless container has no IP"))?;
        let gateway_ip = container.docker_gateway_ip();

        let mmdb = config_helper::test_config_base_dir()
            .join("Country.mmdb")
            .to_str()
            .unwrap()
            .to_owned();
        let config = format!(
            r#"
socks-port: {socks_port}
bind-address: 127.0.0.1
mmdb: "{mmdb}"
mode: global
log-level: error
proxies:
  - name: proxy
    type: vless
    server: {server}
    port: {port}
    uuid: {uuid}
    udp: false
    tls: true
    skip-cert-verify: true
    network: h2
    h2-opts:
      host:
        - example.org
      path: /
rules:
  - MATCH,proxy
"#,
            socks_port = socks_port,
            mmdb = mmdb,
            server = server,
            port = CONTAINER_PORT_XRAY,
            uuid = UUID,
        );
        let binary = find_clash_rs_binary();

        container
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "vless-h2",
                    socks_port,
                    echo_port,
                    gateway_ip,
                    E2E_PAYLOAD_BYTES,
                )
                .await
                .map(|_| ())
            })
            .await
    }
}
