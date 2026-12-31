use crate::{
    Error,
    app::ecmp::{
        EcmpOption, GlobalEcmpConfig, ResolvedEcmpConfig,
        config::{ProbePlan, QUIC_PLAN, TCP_PLAN},
    },
    common::utils::default_bool_true,
    config::utils::{self, deserialize_opt_bandwidth_mbps},
};
use serde::{Deserialize, de::value::MapDeserializer};
use yaml_serde::{Error as YamlError, Value};
#[cfg(feature = "shadowquic")]
use crate::proxy::shadowquic::config::CongestionControl as SQCongestionControl;
use std::{
    collections::HashMap,
    path::Path,
    fmt::{Display, Formatter},
};
#[cfg(feature = "tailscale")]
use std::path::PathBuf;
#[cfg(feature = "tuic")]
use std::net::IpAddr;
use uuid::Uuid;

pub const PROXY_DIRECT: &str = "DIRECT";
pub const PROXY_REJECT: &str = "REJECT";
pub const PROXY_GLOBAL: &str = "GLOBAL";

#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum OutboundProxy {
    ProxyServer(OutboundProxyProtocol),
    ProxyGroup(OutboundGroupProtocol),
}

pub fn map_serde_error(
    name: String,
) -> impl FnOnce(YamlError) -> Error {
    move |x| {
        if let Some(loc) = x.location() {
            Error::InvalidConfig(format!(
                "error while parsing {name} at line {}, column {}: {x}",
                loc.line(),
                loc.column()
            ))
        } else {
            Error::InvalidConfig(format!("error while parsing {name}: {x}"))
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type")]
pub enum OutboundProxyProtocol {
    #[serde(rename = "direct")]
    Direct(OutboundDirect),
    #[serde(rename = "reject")]
    Reject(OutboundReject),
    #[cfg(feature = "shadowsocks")]
    #[serde(rename = "ss", alias = "shadowsocks")]
    Ss(OutboundShadowsocks),
    #[serde(rename = "socks5")]
    Socks5(OutboundSocks5),
    #[serde(rename = "http")]
    Http(OutboundHttp),
    #[serde(rename = "anytls")]
    Anytls(OutboundAnytls),
    #[serde(rename = "trojan")]
    Trojan(OutboundTrojan),
    #[serde(rename = "vmess")]
    Vmess(OutboundVmess),
    #[serde(rename = "vless")]
    Vless(OutboundVless),
    #[cfg(feature = "wireguard")]
    #[serde(rename = "wireguard")]
    Wireguard(OutboundWireguard),
    #[cfg(feature = "onion")]
    #[serde(rename = "tor")]
    Tor(OutboundTor),
    #[cfg(feature = "tuic")]
    #[serde(rename = "tuic")]
    Tuic(OutboundTuic),
    #[serde(rename = "hysteria2")]
    Hysteria2(OutboundHysteria2),
    #[serde(rename = "ssh")]
    #[cfg(feature = "ssh")]
    Ssh(OutboundSsh),
    #[serde(rename = "shadowquic")]
    #[cfg(feature = "shadowquic")]
    ShadowQuic(OutboundShadowQuic),
    #[serde(rename = "tailscale")]
    #[cfg(feature = "tailscale")]
    Tailscale(OutboundTailscale),
}

impl OutboundProxyProtocol {
    pub(crate) fn resolve_paths(
        self,
        _cwd: &Path,
        _provider: Option<&str>,
    ) -> Self {
        #[cfg(feature = "tailscale")]
        if let Self::Tailscale(mut ts) = self {
            if !ts.ephemeral || ts.state_dir.is_some() {
                let dir = ts.state_path(_provider);
                ts.state_dir = Some(_cwd.join(dir).to_string_lossy().into_owned());
            }
            return Self::Tailscale(ts);
        }
        self
    }

    pub fn name(&self) -> &str {
        match &self {
            OutboundProxyProtocol::Direct(direct) => &direct.name,
            OutboundProxyProtocol::Reject(reject) => &reject.name,
            #[cfg(feature = "shadowsocks")]
            OutboundProxyProtocol::Ss(ss) => &ss.common_opts.name,
            OutboundProxyProtocol::Http(http) => &http.common_opts.name,
            OutboundProxyProtocol::Socks5(socks5) => &socks5.common_opts.name,
            OutboundProxyProtocol::Anytls(anytls) => &anytls.common_opts.name,
            OutboundProxyProtocol::Trojan(trojan) => &trojan.common_opts.name,
            OutboundProxyProtocol::Vmess(vmess) => &vmess.common_opts.name,
            OutboundProxyProtocol::Vless(vless) => &vless.common_opts.name,
            #[cfg(feature = "wireguard")]
            OutboundProxyProtocol::Wireguard(wireguard) => {
                &wireguard.common_opts.name
            }
            #[cfg(feature = "onion")]
            OutboundProxyProtocol::Tor(tor) => &tor.name,
            #[cfg(feature = "tuic")]
            OutboundProxyProtocol::Tuic(tuic) => &tuic.common_opts.name,
            OutboundProxyProtocol::Hysteria2(hysteria2) => &hysteria2.name,
            #[cfg(feature = "ssh")]
            OutboundProxyProtocol::Ssh(ssh) => &ssh.common_opts.name,
            #[cfg(feature = "shadowquic")]
            OutboundProxyProtocol::ShadowQuic(sq) => &sq.common_opts.name,
            #[cfg(feature = "tailscale")]
            OutboundProxyProtocol::Tailscale(ts) => &ts.name,
        }
    }

    pub fn dialer_proxy(&self) -> Option<&str> {
        match &self {
            OutboundProxyProtocol::Direct(_) | OutboundProxyProtocol::Reject(_) => None,
            #[cfg(feature = "shadowsocks")]
            OutboundProxyProtocol::Ss(ss) => ss.common_opts.connect_via.as_deref(),
            OutboundProxyProtocol::Http(http) => http.common_opts.connect_via.as_deref(),
            OutboundProxyProtocol::Socks5(socks5) => {
                socks5.common_opts.connect_via.as_deref()
            }
            OutboundProxyProtocol::Anytls(anytls) => {
                anytls.common_opts.connect_via.as_deref()
            }
            OutboundProxyProtocol::Trojan(trojan) => {
                trojan.common_opts.connect_via.as_deref()
            }
            OutboundProxyProtocol::Vmess(vmess) => {
                vmess.common_opts.connect_via.as_deref()
            }
            OutboundProxyProtocol::Vless(vless) => {
                vless.common_opts.connect_via.as_deref()
            }
            #[cfg(feature = "wireguard")]
            OutboundProxyProtocol::Wireguard(wireguard) => {
                wireguard.common_opts.connect_via.as_deref()
            }
            #[cfg(feature = "onion")]
            OutboundProxyProtocol::Tor(_) => None,
            #[cfg(feature = "tuic")]
            OutboundProxyProtocol::Tuic(tuic) => {
                tuic.common_opts.connect_via.as_deref()
            }
            OutboundProxyProtocol::Hysteria2(h) => h.connect_via.as_deref(),
            #[cfg(feature = "ssh")]
            OutboundProxyProtocol::Ssh(ssh) => ssh.common_opts.connect_via.as_deref(),
            #[cfg(feature = "shadowquic")]
            OutboundProxyProtocol::ShadowQuic(sq) => {
                sq.common_opts.connect_via.as_deref()
            }
            #[cfg(feature = "tailscale")]
            OutboundProxyProtocol::Tailscale(_) => None,
        }
    }

    pub fn ecmp(&self) -> Option<&EcmpOption> {
        let opt = match self {
            OutboundProxyProtocol::Direct(_) | OutboundProxyProtocol::Reject(_) => None,
            #[cfg(feature = "shadowsocks")]
            OutboundProxyProtocol::Ss(ss) => ss.common_opts.ecmp.as_ref(),
            OutboundProxyProtocol::Http(http) => http.common_opts.ecmp.as_ref(),
            OutboundProxyProtocol::Socks5(socks5) => socks5.common_opts.ecmp.as_ref(),
            OutboundProxyProtocol::Anytls(anytls) => anytls.common_opts.ecmp.as_ref(),
            OutboundProxyProtocol::Trojan(trojan) => trojan.common_opts.ecmp.as_ref(),
            OutboundProxyProtocol::Vmess(vmess) => vmess.common_opts.ecmp.as_ref(),
            OutboundProxyProtocol::Vless(vless) => vless.common_opts.ecmp.as_ref(),
            #[cfg(feature = "wireguard")]
            OutboundProxyProtocol::Wireguard(wg) => wg.common_opts.ecmp.as_ref(),
            #[cfg(feature = "onion")]
            OutboundProxyProtocol::Tor(_) => None,
            #[cfg(feature = "tuic")]
            OutboundProxyProtocol::Tuic(tuic) => tuic.common_opts.ecmp.as_ref(),
            OutboundProxyProtocol::Hysteria2(h) => h.ecmp.as_ref(),
            #[cfg(feature = "ssh")]
            OutboundProxyProtocol::Ssh(ssh) => ssh.common_opts.ecmp.as_ref(),
            #[cfg(feature = "shadowquic")]
            OutboundProxyProtocol::ShadowQuic(sq) => sq.common_opts.ecmp.as_ref(),
            #[cfg(feature = "tailscale")]
            OutboundProxyProtocol::Tailscale(_) => None,
        };
        opt.filter(|o| o.enabled)
    }

    fn ecmp_endpoint(&self) -> Option<(&str, u16, &'static ProbePlan)> {
        let tcp = match self {
            #[cfg(feature = "shadowsocks")]
            Self::Ss(s) => &s.common_opts,
            Self::Http(h) => &h.common_opts,
            Self::Socks5(s) => &s.common_opts,
            Self::Anytls(a) => &a.common_opts,
            Self::Trojan(t) => &t.common_opts,
            Self::Vmess(v) => &v.common_opts,
            Self::Vless(v) => &v.common_opts,
            #[cfg(feature = "ssh")]
            Self::Ssh(s) => &s.common_opts,
            Self::Hysteria2(h) => return Some((&h.server, h.port, QUIC_PLAN)),
            #[cfg(feature = "tuic")]
            Self::Tuic(t) => return Some((
                t.ip.as_deref().unwrap_or(&t.common_opts.server),
                t.common_opts.port,
                QUIC_PLAN,
            )),
            #[cfg(feature = "shadowquic")]
            Self::ShadowQuic(s) => {
                return Some((&s.common_opts.server, s.common_opts.port, QUIC_PLAN));
            }
            _ => return None,
        };
        Some((&tcp.server, tcp.port, TCP_PLAN))
    }

    /// Validate and resolve per-outbound ECMP settings against the global ECMP
    /// config. Shared by static config validation (`-t`), static outbound
    /// construction, and proxy provider parsing so all paths enforce identical
    /// rules.
    pub fn validate_ecmp(
        &self,
        global: &GlobalEcmpConfig,
    ) -> Result<Option<(&str, u16, ResolvedEcmpConfig)>, Error> {
        let Some(opt) = self.ecmp() else {
            return Ok(None);
        };
        let name = self.name();
        if self.dialer_proxy().is_some() {
            return Err(Error::InvalidConfig(format!(
                "ecmp cannot be combined with dialer-proxy on {name}; enable ecmp on the dialer-proxy outbound instead"
            )));
        }
        if let Self::Hysteria2(h) = self
            && h.ports.as_deref().is_some_and(|ports| !ports.is_empty())
        {
            return Err(Error::InvalidConfig(format!(
                "ecmp requires a fixed Hysteria2 port on {name}, remove ports"
            )));
        }
        #[cfg(feature = "tuic")]
        if let Self::Tuic(t) = self
            && t.ip.as_ref().is_some_and(|ip| ip.parse::<IpAddr>().is_err())
        {
            return Err(Error::InvalidConfig(format!("invalid TUIC ip on {name}")));
        }
        let Some((server, port, plan)) = self.ecmp_endpoint() else {
            return Err(Error::InvalidConfig(format!(
                "ecmp is unsupported for {name}"
            )));
        };
        let resolved = opt.resolve_for_server(server, plan, global).map_err(|e| {
            Error::InvalidConfig(format!(
                "invalid ecmp config on outbound '{name}': {e}"
            ))
        })?;
        Ok(Some((server, port, resolved)))
    }
}

impl TryFrom<HashMap<String, Value>> for OutboundProxyProtocol {
    type Error = crate::Error;

    fn try_from(mapping: HashMap<String, Value>) -> Result<Self, Self::Error> {
        let name = mapping
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or(Error::InvalidConfig(
                "missing field `name` in outbound proxy protocol".to_owned(),
            ))?
            .to_owned();
        OutboundProxyProtocol::deserialize(MapDeserializer::new(mapping.into_iter()))
            .map_err(map_serde_error(name))
    }
}

impl Display for OutboundProxyProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(feature = "shadowsocks")]
            OutboundProxyProtocol::Ss(_) => write!(f, "Shadowsocks"),
            OutboundProxyProtocol::Http(_) => write!(f, "Http"),
            OutboundProxyProtocol::Socks5(_) => write!(f, "Socks5"),
            OutboundProxyProtocol::Anytls(_) => write!(f, "AnyTLS"),
            OutboundProxyProtocol::Direct(_) => write!(f, "{PROXY_DIRECT}"),
            OutboundProxyProtocol::Reject(_) => write!(f, "{PROXY_REJECT}"),
            OutboundProxyProtocol::Trojan(_) => write!(f, "Trojan"),
            OutboundProxyProtocol::Vmess(_) => write!(f, "Vmess"),
            OutboundProxyProtocol::Vless(_) => write!(f, "Vless"),
            #[cfg(feature = "wireguard")]
            OutboundProxyProtocol::Wireguard(_) => write!(f, "Wireguard"),
            #[cfg(feature = "onion")]
            OutboundProxyProtocol::Tor(_) => write!(f, "Tor"),
            #[cfg(feature = "tuic")]
            OutboundProxyProtocol::Tuic(_) => write!(f, "Tuic"),
            OutboundProxyProtocol::Hysteria2(_) => write!(f, "Hysteria2"),
            #[cfg(feature = "ssh")]
            OutboundProxyProtocol::Ssh(_) => write!(f, "Ssh"),
            #[cfg(feature = "shadowquic")]
            OutboundProxyProtocol::ShadowQuic(_) => write!(f, "ShadowQUIC"),
            #[cfg(feature = "tailscale")]
            OutboundProxyProtocol::Tailscale(_) => write!(f, "Tailscale"),
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct CommonConfigOptions {
    pub name: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub tfo: bool,
    /// this can be a proxy name or a group name
    /// can't be a name in a proxy provider
    /// only applies to raw proxy, i.e. applying this to a proxy group does
    /// nothing
    #[serde(alias = "dialer-proxy")]
    pub connect_via: Option<String>,
    #[serde(default)]
    pub ecmp: Option<EcmpOption>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundDirect {
    pub name: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundReject {
    pub name: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
#[cfg(feature = "shadowsocks")]
pub struct OutboundShadowsocks {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub cipher: String,
    pub password: String,
    #[serde(default = "default_bool_true")]
    pub udp: bool,
    pub plugin: Option<String>,
    pub plugin_opts: Option<HashMap<String, Value>>,
    #[serde(default, alias = "uot", alias = "udp-over-tcp")]
    pub udp_over_tcp: bool,
    #[serde(default, alias = "multiplex")]
    pub smux: Option<crate::proxy::transport::mux::MuxOption>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundSocks5 {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(default = "Default::default")]
    pub tls: bool,
    pub sni: Option<String>,
    #[serde(default = "Default::default")]
    pub skip_cert_verify: bool,
    #[serde(default = "default_bool_true")]
    pub udp: bool,
    #[serde(default, alias = "multiplex")]
    pub smux: Option<crate::proxy::transport::mux::MuxOption>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundHttp {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub tls: bool,
    pub sni: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct WsOpt {
    pub path: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub max_early_data: Option<i32>,
    pub early_data_header_name: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct HttpOpt {
    pub method: Option<String>,
    #[serde(default, deserialize_with = "crate::config::utils::deserialize_opt_string_or_seq")]
    pub path: Option<Vec<String>>,
    #[serde(default, deserialize_with = "crate::config::utils::deserialize_map_string_or_seq")]
    pub headers: Option<HashMap<String, Vec<String>>>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
pub struct H2Opt {
    pub host: Option<Vec<String>>,
    pub path: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct GrpcOpt {
    pub grpc_service_name: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct XHttpOpt {
    pub host: Option<String>,
    pub path: Option<String>,
    pub mode: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub no_grpc_header: Option<bool>,
    pub x_padding_bytes: Option<String>,
    pub sc_max_each_post_bytes: Option<String>,
    pub sc_min_posts_interval_ms: Option<String>,
    pub x_padding_obfs_mode: Option<bool>,
    pub x_padding_key: Option<String>,
    pub x_padding_header: Option<String>,
    pub x_padding_placement: Option<String>,
    pub x_padding_method: Option<String>,
    pub uplink_http_method: Option<String>,
    pub session_placement: Option<String>,
    pub session_key: Option<String>,
    pub session_table: Option<String>,
    pub session_length: Option<String>,
    pub seq_placement: Option<String>,
    pub seq_key: Option<String>,
    pub uplink_data_placement: Option<String>,
    pub uplink_data_key: Option<String>,
    pub uplink_chunk_size: Option<String>,
    pub reuse_settings: Option<XHttpReuseSettings>,
    pub download_settings: Option<XHttpDownloadSettings>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct XHttpReuseSettings {
    pub max_concurrency: Option<String>,
    pub max_connections: Option<String>,
    pub c_max_reuse_times: Option<String>,
    pub h_max_request_times: Option<String>,
    pub h_max_reusable_secs: Option<String>,
    pub h_keep_alive_period: Option<i64>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct XHttpDownloadSettings {
    pub path: Option<String>,
    pub host: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub reuse_settings: Option<XHttpReuseSettings>,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub tls: Option<bool>,
    pub alpn: Option<Vec<String>>,
    #[serde(alias = "servername")]
    pub server_name: Option<String>,
    pub reality_opts: Option<RealityOpt>,
    pub skip_cert_verify: Option<bool>,
    pub fingerprint: Option<String>,
    pub client_fingerprint: Option<String>,
    pub certificate: Option<String>,
    pub private_key: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct RealityOpt {
    pub public_key: String,
    #[serde(default, alias = "short_id")]
    pub short_id: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundAnytls {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub password: String,
    pub alpn: Option<Vec<String>>,
    pub sni: Option<String>,
    pub skip_cert_verify: Option<bool>,
    /// Parsed for config compatibility; currently not applied by the runtime.
    pub fingerprint: Option<String>,
    /// Parsed for config compatibility; currently not applied by the runtime.
    pub client_fingerprint: Option<String>,
    pub udp: Option<bool>,
    pub idle_session_check_interval: Option<u64>,
    pub idle_session_timeout: Option<u64>,
    pub min_idle_session: Option<u64>,
    pub max_connections: Option<usize>,
    pub max_streams: Option<usize>,
    /// File path or inline PEM client certificate for mTLS.
    /// Must be set together with `tls-key`.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    /// Must be set together with `tls-cert`.
    pub tls_key: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundTrojan {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub password: String,
    pub alpn: Option<Vec<String>>,
    pub sni: Option<String>,
    pub skip_cert_verify: Option<bool>,
    pub fingerprint: Option<String>,
    pub client_fingerprint: Option<String>,
    pub udp: Option<bool>,
    pub network: Option<String>,
    pub grpc_opts: Option<GrpcOpt>,
    pub ws_opts: Option<WsOpt>,
    /// File path or inline PEM client certificate for mTLS.
    /// Must be set together with `tls-key`.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    /// Must be set together with `tls-cert`.
    pub tls_key: Option<String>,
    #[serde(default, alias = "multiplex")]
    pub smux: Option<crate::proxy::transport::mux::MuxOption>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundVmess {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub uuid: String,
    #[serde(alias = "alterId")]
    pub alter_id: u16,
    pub cipher: Option<String>,
    pub udp: Option<bool>,
    pub tls: Option<bool>,
    pub skip_cert_verify: Option<bool>,
    pub fingerprint: Option<String>,
    pub client_fingerprint: Option<String>,
    #[serde(alias = "servername")]
    pub server_name: Option<String>,
    pub network: Option<String>,
    pub ws_opts: Option<WsOpt>,
    pub http_opts: Option<HttpOpt>,
    pub h2_opts: Option<H2Opt>,
    pub grpc_opts: Option<GrpcOpt>,
    /// File path or inline PEM client certificate for mTLS.
    /// Must be set together with `tls-key`.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    /// Must be set together with `tls-cert`.
    pub tls_key: Option<String>,
    #[serde(default, alias = "multiplex")]
    pub smux: Option<crate::proxy::transport::mux::MuxOption>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundVless {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub uuid: Uuid,
    /// Xray VLESS Encryption string; omitted or `none` disables encryption.
    pub encryption: Option<String>,
    pub udp: Option<bool>,
    pub tls: Option<bool>,
    pub skip_cert_verify: Option<bool>,
    #[serde(alias = "servername")]
    pub server_name: Option<String>,
    pub alpn: Option<Vec<String>>,
    pub network: Option<String>,
    pub xhttp_opts: Option<Box<XHttpOpt>>,
    pub ws_opts: Option<WsOpt>,
    pub http_opts: Option<HttpOpt>,
    pub h2_opts: Option<H2Opt>,
    pub grpc_opts: Option<GrpcOpt>,
    pub reality_opts: Option<RealityOpt>,
    pub flow: Option<String>,
    pub client_fingerprint: Option<String>,
    /// File path or inline PEM client certificate for mTLS.
    /// Must be set together with `tls-key`.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    /// Must be set together with `tls-cert`.
    pub tls_key: Option<String>,
    #[serde(default, alias = "multiplex")]
    pub smux: Option<crate::proxy::transport::mux::MuxOption>,
}

#[cfg(feature = "wireguard")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundWireguard {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub private_key: String,
    pub public_key: String,
    #[serde(alias = "preshared-key")]
    pub pre_shared_key: Option<String>,
    pub mtu: Option<u16>,
    pub udp: Option<bool>,
    pub ip: String,
    pub ipv6: Option<String>,
    pub remote_dns_resolve: Option<bool>,
    pub dns: Option<Vec<String>>,
    pub allowed_ips: Option<Vec<String>>,
    pub reserved_bits: Option<Vec<u8>>,
}

#[cfg(feature = "onion")]
#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundTor {
    pub name: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
#[cfg(feature = "tuic")]
pub struct OutboundTuic {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub uuid: Uuid,
    pub password: String,
    /// override field 'server' dns record
    pub ip: Option<String>,
    pub heartbeat_interval: Option<u64>,
    /// h3
    pub alpn: Option<Vec<String>>,
    pub disable_sni: Option<bool>,
    pub reduce_rtt: Option<bool>,
    /// millis
    pub request_timeout: Option<u64>,
    pub udp_relay_mode: Option<String>,
    pub congestion_controller: Option<String>,
    /// bytes
    pub max_udp_relay_packet_size: Option<u64>,
    pub fast_open: Option<bool>,
    pub skip_cert_verify: Option<bool>,
    pub fingerprint: Option<String>,
    pub max_open_stream: Option<u64>,
    pub sni: Option<String>,
    /// millis
    pub gc_interval: Option<u64>,
    /// millis
    pub gc_lifetime: Option<u64>,
    pub send_window: Option<u64>,
    pub receive_window: Option<u64>,
    /// File path or inline PEM client certificate for mTLS.
    /// Must be set together with `tls-key`.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    /// Must be set together with `tls-cert`.
    pub tls_key: Option<String>,
}

#[cfg(feature = "shadowquic")]
#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundShadowQuic {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    /// jls password, must be the same as the server
    pub password: String,
    /// jls username, must be the same as the server
    pub username: String,
    /// server name, must be the same as the server jls_upstream
    /// domain name
    pub server_name: String,
    /// alpn, default to "h3"
    pub alpn: Option<Vec<String>>,
    /// initial mtu, must be larger than min mtu, at least to be 1200.
    /// 1400 is recommended for high packet loss network. default to be 1300
    pub initial_mtu: Option<u16>,
    /// congestion control, default to "bbr"
    pub congestion_control: Option<SQCongestionControl>, // bbr, new-reno, cubic
    /// set to true to enable zero rtt, default to true
    pub zero_rtt: Option<bool>,
    /// if true, use quic stream to send UDP, otherwise use quic datagram
    /// extension, similar to native UDP in TUIC
    pub over_stream: Option<bool>,
    /// minimum mtu, must be smaller than initial mtu, at least to be 1200.
    /// 1400 is recommended for high packet loss network. default to be 1290
    pub min_mtu: Option<u16>,
    /// keep alive interval in milliseconds
    /// 0 means disable keep alive, should be smaller than 30_000(idle time)
    pub keep_alive_interval: Option<u32>,
    /// Generalized Segmentation Offload for QUIC udp connection, default to
    /// true.
    pub gso: Option<bool>,
    /// MTU discovery for QUIC connection, default to true. If false, will use
    /// initial mtu as fixed mtu. This is useful for network with stable MTU
    /// and high packet loss.
    pub mtu_discovery: Option<bool>,
}

#[cfg(feature = "ssh")]
#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundSsh {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub username: String,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub private_key_passphrase: Option<String>,
    pub host_key: Option<Vec<String>>,
    pub host_key_algorithms: Option<Vec<String>>,
    pub totp_opt: Option<TotpOption>,
}

#[cfg(feature = "tailscale")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TailscaleIpVersion {
    #[default]
    Dual,
    Ipv4,
    Ipv6,
    Ipv4Prefer,
    Ipv6Prefer,
}

#[cfg(feature = "tailscale")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct OutboundTailscale {
    pub name: String,
    pub state_dir: Option<String>,
    pub auth_key: Option<String>,
    pub hostname: Option<String>,
    pub control_url: Option<String>,
    pub client_name: Option<String>,
    #[serde(default)]
    pub ephemeral: bool,
    pub udp: Option<bool>,
    pub accept_routes: Option<bool>,
    #[serde(default)]
    pub ip_version: TailscaleIpVersion,
}

#[cfg(feature = "tailscale")]
impl OutboundTailscale {
    pub(crate) fn state_path(&self, provider: Option<&str>) -> PathBuf {
        use blake3::Hasher;

        if let Some(dir) = self.state_dir.as_deref().filter(|s| !s.is_empty()) {
            return PathBuf::from(dir);
        }
        // Never use untrusted provider or proxy names as path components.
        let mut hash = Hasher::new();
        for part in [provider, Some(self.name.as_str()), self.control_url.as_deref()] {
            if let Some(value) = part {
                hash.update(&(value.len() as u64).to_le_bytes());
                hash.update(value.as_bytes());
            } else {
                hash.update(&u64::MAX.to_le_bytes());
            }
        }
        PathBuf::from("tailscale").join(&hash.finalize().to_hex()[..32])
    }
}

#[cfg(feature = "ssh")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "kebab-case")]
pub enum TotpOption {
    OtpAuth(String),
    Common(Totp),
}

#[cfg(feature = "ssh")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct Totp {
    pub secret: String,
    pub screw: u8,
    pub step: u64,
    pub digits: usize,
    pub algorithm: totp_rs::Algorithm,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundHysteria2 {
    #[serde(alias = "dialer-proxy")]
    pub connect_via: Option<String>,
    pub ecmp: Option<EcmpOption>,
    pub name: String,
    pub server: String,
    pub port: u16,
    /// port hopping
    pub ports: Option<String>,
    pub password: String,
    pub obfs: Option<Hysteria2Obfs>,
    pub obfs_password: Option<String>,
    pub obfs_min_packet_size: Option<u16>,
    pub obfs_max_packet_size: Option<u16>,
    pub alpn: Option<Vec<String>>,
    /// set brutal congestion control, need compare with tx which is received by
    /// auth request
    #[serde(default, deserialize_with = "deserialize_opt_bandwidth_mbps")]
    pub up: Option<u64>,
    /// receive_bps: send by auth request
    #[serde(default, deserialize_with = "deserialize_opt_bandwidth_mbps")]
    pub down: Option<u64>,
    pub sni: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    pub ca: Option<String>,
    pub ca_str: Option<String>,
    pub fingerprint: Option<String>,
    pub udp_mtu: Option<u32>,
    pub disable_mtu_discovery: Option<bool>,
    /// Maximum receive window per QUIC stream, in bytes.
    pub max_stream_receive_window: Option<u64>,
    /// Maximum receive window for the QUIC connection, in bytes.
    pub max_connection_receive_window: Option<u64>,
    /// File path or inline PEM client certificate for mTLS.
    /// Must be set together with `tls-key`.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    /// Must be set together with `tls-cert`.
    pub tls_key: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Hysteria2Obfs {
    Salamander,
    Gecko,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(tag = "type")]
pub enum OutboundGroupProtocol {
    #[serde(rename = "url-test")]
    UrlTest(OutboundGroupUrlTest),
    #[serde(rename = "fallback")]
    Fallback(OutboundGroupFallback),
    #[serde(rename = "load-balance")]
    LoadBalance(OutboundGroupLoadBalance),
    #[serde(rename = "smart")]
    Smart(OutboundGroupSmart),
    #[serde(rename = "select")]
    Select(OutboundGroupSelect),
}

/// Only used statically in config parsing.
/// Runtime group access is provided by `OutboundNode::as_group`.
impl OutboundGroupProtocol {
    /// Returns the name of the group.
    pub fn name(&self) -> &str {
        match &self {
            OutboundGroupProtocol::UrlTest(g) => &g.name,
            OutboundGroupProtocol::Fallback(g) => &g.name,
            OutboundGroupProtocol::LoadBalance(g) => &g.name,
            OutboundGroupProtocol::Smart(g) => &g.name,
            OutboundGroupProtocol::Select(g) => &g.name,
        }
    }

    /// Returns the latency test URL of the group, if configured.
    pub fn url(&self) -> Option<&str> {
        match self {
            OutboundGroupProtocol::UrlTest(g) => Some(g.url.as_str()),
            OutboundGroupProtocol::Fallback(g) => Some(g.url.as_str()),
            OutboundGroupProtocol::LoadBalance(g) => Some(g.url.as_str()),
            OutboundGroupProtocol::Smart(g) => g.url.as_deref(),
            OutboundGroupProtocol::Select(g) => g.url.as_deref(),
        }
    }

    /// Returns the proxies in the group, if any.
    pub fn proxies(&self) -> Option<&Vec<String>> {
        match &self {
            OutboundGroupProtocol::UrlTest(g) => g.proxies.as_ref(),
            OutboundGroupProtocol::Fallback(g) => g.proxies.as_ref(),
            OutboundGroupProtocol::LoadBalance(g) => g.proxies.as_ref(),
            OutboundGroupProtocol::Smart(g) => g.proxies.as_ref(),
            OutboundGroupProtocol::Select(g) => g.proxies.as_ref(),
        }
    }

    /// Returns the proxy providers used in the group, if any.
    pub fn use_provider(&self) -> Option<&Vec<String>> {
        match &self {
            OutboundGroupProtocol::UrlTest(g) => g.use_provider.as_ref(),
            OutboundGroupProtocol::Fallback(g) => g.use_provider.as_ref(),
            OutboundGroupProtocol::LoadBalance(g) => g.use_provider.as_ref(),
            OutboundGroupProtocol::Smart(g) => g.use_provider.as_ref(),
            OutboundGroupProtocol::Select(g) => g.use_provider.as_ref(),
        }
    }

    /// Returns whether include-all is set for the group.
    pub fn include_all(&self) -> Option<bool> {
        match &self {
            OutboundGroupProtocol::UrlTest(g) => g.include_all,
            OutboundGroupProtocol::Fallback(g) => g.include_all,
            OutboundGroupProtocol::LoadBalance(g) => g.include_all,
            OutboundGroupProtocol::Smart(g) => g.include_all,
            OutboundGroupProtocol::Select(g) => g.include_all,
        }
    }

    /// Returns the filter regex string for the group, if any.
    pub fn filter(&self) -> Option<&str> {
        match &self {
            OutboundGroupProtocol::UrlTest(g) => g.filter.as_deref(),
            OutboundGroupProtocol::Fallback(g) => g.filter.as_deref(),
            OutboundGroupProtocol::LoadBalance(g) => g.filter.as_deref(),
            OutboundGroupProtocol::Smart(g) => g.filter.as_deref(),
            OutboundGroupProtocol::Select(g) => g.filter.as_deref(),
        }
    }

    /// Returns the empty-fallback proxy name for the group, if any.
    pub fn empty_fallback(&self) -> Option<&str> {
        match &self {
            OutboundGroupProtocol::UrlTest(g) => g.empty_fallback.as_deref(),
            OutboundGroupProtocol::Fallback(g) => g.empty_fallback.as_deref(),
            OutboundGroupProtocol::LoadBalance(g) => g.empty_fallback.as_deref(),
            OutboundGroupProtocol::Smart(g) => g.empty_fallback.as_deref(),
            OutboundGroupProtocol::Select(g) => g.empty_fallback.as_deref(),
        }
    }
}

impl Display for OutboundGroupProtocol {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            OutboundGroupProtocol::UrlTest(g) => write!(f, "{}", g.name),
            OutboundGroupProtocol::Fallback(g) => write!(f, "{}", g.name),
            OutboundGroupProtocol::LoadBalance(g) => write!(f, "{}", g.name),
            OutboundGroupProtocol::Select(g) => write!(f, "{}", g.name),
            OutboundGroupProtocol::Smart(g) => write!(f, "{}", g.name),
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct OutboundGroupUrlTest {
    pub name: String,

    pub proxies: Option<Vec<String>>,
    #[serde(rename = "use")]
    pub use_provider: Option<Vec<String>>,
    #[serde(rename = "include-all")]
    pub include_all: Option<bool>,

    pub url: String,
    #[serde(deserialize_with = "utils::deserialize_u64")]
    pub interval: u64,
    pub lazy: Option<bool>,
    pub tolerance: Option<u16>,
    pub icon: Option<String>,
    pub filter: Option<String>,
    #[serde(rename = "empty-fallback")]
    pub empty_fallback: Option<String>,
}
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct OutboundGroupFallback {
    pub name: String,

    pub proxies: Option<Vec<String>>,
    #[serde(rename = "use")]
    pub use_provider: Option<Vec<String>>,
    #[serde(rename = "include-all")]
    pub include_all: Option<bool>,

    pub url: String,
    #[serde(deserialize_with = "utils::deserialize_u64")]
    pub interval: u64,
    pub lazy: Option<bool>,
    pub icon: Option<String>,
    pub filter: Option<String>,
    #[serde(rename = "empty-fallback")]
    pub empty_fallback: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct OutboundGroupLoadBalance {
    pub name: String,

    pub proxies: Option<Vec<String>>,
    #[serde(rename = "use")]
    pub use_provider: Option<Vec<String>>,
    #[serde(rename = "include-all")]
    pub include_all: Option<bool>,

    pub url: String,
    #[serde(deserialize_with = "utils::deserialize_u64")]
    pub interval: u64,
    pub lazy: Option<bool>,
    pub strategy: Option<LoadBalanceStrategy>,
    pub icon: Option<String>,
    pub filter: Option<String>,
    #[serde(rename = "empty-fallback")]
    pub empty_fallback: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, Default)]
pub enum LoadBalanceStrategy {
    #[default]
    #[serde(rename = "consistent-hashing")]
    ConsistentHashing,
    #[serde(rename = "round-robin")]
    RoundRobin,
    #[serde(rename = "sticky-session")]
    StickySession,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct OutboundGroupSmart {
    pub name: String,

    pub proxies: Option<Vec<String>>,
    pub udp: Option<bool>,
    #[serde(rename = "use")]
    pub use_provider: Option<Vec<String>>,
    #[serde(rename = "include-all")]
    pub include_all: Option<bool>,

    pub lazy: Option<bool>,
    pub icon: Option<String>,
    pub url: Option<String>,
    pub filter: Option<String>,
    #[serde(rename = "empty-fallback")]
    pub empty_fallback: Option<String>,

    /// Maximum retries for failed connections (default: 3)
    #[serde(rename = "max-retries")]
    pub max_retries: Option<u32>,

    /// Site stickiness factor (0.0-1.0, default: 0.8)
    /// Higher values make the same site more likely to use the same proxy
    #[serde(rename = "site-stickiness")]
    pub site_stickiness: Option<f64>,

    /// Bandwidth consideration weight (default: 0.0 - disabled)
    /// When > 0, bandwidth metrics are included in selection algorithm
    #[serde(rename = "bandwidth-weight")]
    pub bandwidth_weight: Option<f64>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct OutboundGroupSelect {
    pub name: String,

    pub proxies: Option<Vec<String>>,
    #[serde(rename = "use")]
    pub use_provider: Option<Vec<String>>,
    #[serde(rename = "include-all")]
    pub include_all: Option<bool>,
    pub udp: Option<bool>,

    pub url: Option<String>,
    pub icon: Option<String>,
    pub filter: Option<String>,
    #[serde(rename = "empty-fallback")]
    pub empty_fallback: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type")]
#[serde(rename_all = "kebab-case")]
pub enum OutboundProxyProviderDef {
    Http(OutboundHttpProvider),
    File(OutboundFileProvider),
}

impl OutboundProxyProviderDef {
    pub fn set_name(&mut self, name: String) {
        match self {
            OutboundProxyProviderDef::Http(p) => p.name = name,
            OutboundProxyProviderDef::File(p) => p.name = name,
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundHttpProvider {
    #[serde(skip)]
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub interval: u64,
    #[serde(default)]
    pub path: Option<String>,
    pub health_check: HealthCheck,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(
        default,
        alias = "headers",
        deserialize_with = "utils::deserialize_map_string_or_seq"
    )]
    pub header: Option<HashMap<String, Vec<String>>>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundFileProvider {
    #[serde(skip)]
    pub name: String,
    pub path: String,
    pub interval: Option<u64>,
    pub health_check: HealthCheck,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct HealthCheck {
    pub enable: bool,
    pub url: String,
    pub interval: u64,
    pub lazy: Option<bool>,
}

impl TryFrom<HashMap<String, Value>> for OutboundProxyProviderDef {
    type Error = crate::Error;

    fn try_from(mapping: HashMap<String, Value>) -> Result<Self, Self::Error> {
        let name = mapping
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or(Error::InvalidConfig(
                "missing field `name` in outbound proxy provider".to_owned(),
            ))?
            .to_owned();
        OutboundProxyProviderDef::deserialize(MapDeserializer::new(
            mapping.into_iter(),
        ))
        .map_err(map_serde_error(name))
    }
}

#[cfg(all(test, feature = "tailscale"))]
mod tailscale_tests {
    use super::{OutboundProxyProtocol, OutboundTailscale, TailscaleIpVersion};
    use yaml_serde::Value;
    use std::collections::HashMap;

    #[test]
    fn tailscale_default_state_is_stable_and_isolated() {
        use std::path::Path;

        let mut ts = OutboundTailscale {
            name: "../node".into(),
            ..Default::default()
        };
        let dir = ts.state_path(None);
        assert_eq!(dir.parent(), Some(Path::new("tailscale")));
        assert_ne!(dir, ts.state_path(Some("provider")));
        ts.auth_key = Some("dummy".into());
        assert_eq!(dir, ts.state_path(None));
        ts.name = "other".into();
        assert_ne!(dir, ts.state_path(None));
    }

    #[test]
    fn tailscale_parses_policy_and_rejects_unsupported_options() {
        let yaml = "type: tailscale\nname: node\nudp: false\naccept-routes: false\n";
        let parse = |extra: &str| {
            yaml_serde::from_str::<OutboundProxyProtocol>(&format!("{yaml}{extra}"))
        };
        let OutboundProxyProtocol::Tailscale(ts) =
            parse("ip-version: ipv6-prefer").unwrap()
        else {
            panic!("expected tailscale");
        };
        assert_eq!(ts.ip_version, TailscaleIpVersion::Ipv6Prefer);
        assert_eq!(ts.udp, Some(false));
        assert_eq!(ts.accept_routes, Some(false));
        for extra in [
            "exit-node: auto:any",
            "exit-node-allow-lan-access: true",
            "dialer-proxy: ss1",
            "interface-name: eth0",
            "routing-mark: 42",
            "ip-version: invalid",
        ] {
            assert!(parse(extra).is_err(), "{extra}");
        }
    }

    #[test]
    fn tailscale_state_dir_respects_working_directory() {
        use tempfile::tempdir;

        let base = tempdir().unwrap();
        let cwd = base.path().join("config");
        let expected = cwd.join("state");
        for path in ["state".into(), expected.clone()] {
            let proxy = OutboundProxyProtocol::Tailscale(OutboundTailscale {
                state_dir: Some(path.to_string_lossy().into_owned()),
                ..Default::default()
            });
            let OutboundProxyProtocol::Tailscale(ts) = proxy.resolve_paths(&cwd, None)
            else {
                panic!("expected tailscale");
            };
            assert_eq!(ts.state_dir.as_deref(), expected.to_str());
        }
    }

    #[test]
    fn parse_tailscale_outbound_proxy_protocol() {
        let mapping = HashMap::from([
            ("name".to_owned(), Value::String("ts-out".to_owned())),
            ("type".to_owned(), Value::String("tailscale".to_owned())),
            ("state-dir".to_owned(), Value::String("/tmp/ts".to_owned())),
            (
                "auth-key".to_owned(),
                Value::String("tskey-auth-xxxx".to_owned()),
            ),
            ("hostname".to_owned(), Value::String("clash-rs".to_owned())),
            (
                "control-url".to_owned(),
                Value::String("https://controlplane.tailscale.com".to_owned()),
            ),
            ("ephemeral".to_owned(), Value::Bool(true)),
        ]);

        let protocol = OutboundProxyProtocol::try_from(mapping)
            .expect("tailscale proxy should parse");
        let OutboundProxyProtocol::Tailscale(OutboundTailscale {
            name,
            state_dir,
            auth_key,
            hostname,
            control_url,
            ephemeral,
            ..
        }) = protocol
        else {
            panic!("expected tailscale variant")
        };

        assert_eq!(name, "ts-out");
        assert_eq!(state_dir.as_deref(), Some("/tmp/ts"));
        assert_eq!(auth_key.as_deref(), Some("tskey-auth-xxxx"));
        assert_eq!(hostname.as_deref(), Some("clash-rs"));
        assert_eq!(
            control_url.as_deref(),
            Some("https://controlplane.tailscale.com")
        );
        assert!(ephemeral);
    }
}

#[cfg(all(test, feature = "wireguard"))]
mod tests {
    use super::*;

    #[test]
    fn test_wireguard_pre_shared_key_field_name() {
        // Test the new standard field name "pre-shared-key"
        let yaml_new = r#"
            name: wg-test
            type: wireguard
            server: example.com
            port: 51820
            private-key: KIlDUePHyYwzjgn18przw/ZwPioJhh2aEyhxb/dtCXI=
            public-key: INBZyvB715sA5zatkiX8Jn3Dh5tZZboZ09x4pkr66ig=
            pre-shared-key: +JmZErvtDT4ZfQequxWhZSydBV+ItqUcPMHUWY1j2yc=
            ip: 10.0.0.2/32
        "#;

        let config: OutboundWireguard = yaml_serde::from_str(yaml_new)
            .expect("should parse with pre-shared-key");
        assert!(config.pre_shared_key.is_some());
        assert_eq!(
            config.pre_shared_key.unwrap(),
            "+JmZErvtDT4ZfQequxWhZSydBV+ItqUcPMHUWY1j2yc="
        );
    }

    #[test]
    fn test_wireguard_preshared_key_legacy_alias() {
        // Test the legacy field name "preshared-key" for backward compatibility
        let yaml_legacy = r#"
            name: wg-test
            type: wireguard
            server: example.com
            port: 51820
            private-key: KIlDUePHyYwzjgn18przw/ZwPioJhh2aEyhxb/dtCXI=
            public-key: INBZyvB715sA5zatkiX8Jn3Dh5tZZboZ09x4pkr66ig=
            preshared-key: +JmZErvtDT4ZfQequxWhZSydBV+ItqUcPMHUWY1j2yc=
            ip: 10.0.0.2/32
        "#;

        let config: OutboundWireguard = yaml_serde::from_str(yaml_legacy)
            .expect("should parse with preshared-key (legacy)");
        assert!(config.pre_shared_key.is_some());
        assert_eq!(
            config.pre_shared_key.unwrap(),
            "+JmZErvtDT4ZfQequxWhZSydBV+ItqUcPMHUWY1j2yc="
        );
    }

    #[test]
    fn test_wireguard_without_pre_shared_key() {
        // Test config without pre-shared-key (should be optional)
        let yaml_no_psk = r#"
            name: wg-test
            type: wireguard
            server: example.com
            port: 51820
            private-key: KIlDUePHyYwzjgn18przw/ZwPioJhh2aEyhxb/dtCXI=
            public-key: INBZyvB715sA5zatkiX8Jn3Dh5tZZboZ09x4pkr66ig=
            ip: 10.0.0.2/32
        "#;

        let config: OutboundWireguard = yaml_serde::from_str(yaml_no_psk)
            .expect("should parse without pre-shared-key");
        assert!(config.pre_shared_key.is_none());
    }
}

#[cfg(test)]
mod anytls_tests {
    use super::{OutboundProxyProtocol, OutboundProxyProtocol::Anytls};

    #[test]
    fn test_anytls_deserialize() {
        let yaml = r#"
            name: anytls-test
            type: anytls
            server: example.com
            port: 443
            password: example-password
            sni: sni.example.com
            skip-cert-verify: true
            udp: true
            idle-session-check-interval: 30
            idle-session-timeout: 300
            min-idle-session: 2
        "#;

        let config: OutboundProxyProtocol =
            yaml_serde::from_str(yaml).expect("should parse anytls");

        let Anytls(config) = config else {
            panic!("expected anytls config");
        };

        assert_eq!(config.common_opts.name, "anytls-test");
        assert_eq!(config.common_opts.server, "example.com");
        assert_eq!(config.common_opts.port, 443);
        assert_eq!(config.password, "example-password");
        assert_eq!(config.sni.as_deref(), Some("sni.example.com"));
        assert_eq!(config.skip_cert_verify, Some(true));
        assert_eq!(config.udp, Some(true));
        assert_eq!(config.idle_session_check_interval, Some(30));
        assert_eq!(config.idle_session_timeout, Some(300));
        assert_eq!(config.min_idle_session, Some(2));
    }
}

#[cfg(test)]
mod proxy_group_tests {
    use super::OutboundGroupProtocol;

    #[test]
    fn test_proxy_group_include_all_deserialize() {
        let yaml = r#"
            name: Auto Group
            type: url-test
            include-all: true
            url: http://www.gstatic.com/generate_204
            interval: 300
        "#;

        let group: OutboundGroupProtocol =
            yaml_serde::from_str(yaml).expect("should parse url-test with include-all");

        assert_eq!(group.name(), "Auto Group");
        assert_eq!(group.include_all(), Some(true));
    }

    #[test]
    fn test_hysteria2_bandwidth_deserialize() {
        use crate::config::internal::proxy::OutboundProxyProtocol;

        let yaml = r#"
            name: hy2-test
            type: hysteria2
            server: 1.2.3.4
            port: 443
            password: test-pass
            up: "1000 Mbps"
            down: "50 MB/s"
            max-stream-receive-window: 16777216
            max-connection-receive-window: 33554432
        "#;

        let proto: OutboundProxyProtocol = yaml_serde::from_str(yaml).unwrap();
        if let OutboundProxyProtocol::Hysteria2(h2) = proto {
            assert_eq!(h2.up, Some(1000));
            assert_eq!(h2.down, Some(400));
            assert_eq!(h2.max_stream_receive_window, Some(16 * 1024 * 1024));
            assert_eq!(h2.max_connection_receive_window, Some(32 * 1024 * 1024));
        } else {
            panic!("expected Hysteria2 variant");
        }
    }

    #[test]
    fn test_trojan_smux_string_deserialize() {
        use crate::config::internal::proxy::OutboundProxyProtocol;

        let yaml = r#"
            name: trojan-test
            type: trojan
            server: 1.2.3.4
            port: 443
            password: test-pass
            smux:
              enabled: true
              max-streams: "8"
              min-streams: "2"
              max-connections: "4"
        "#;

        let proto: OutboundProxyProtocol = yaml_serde::from_str(yaml).unwrap();
        if let OutboundProxyProtocol::Trojan(trojan) = proto {
            let smux = trojan.smux.unwrap();
            assert!(smux.enable);
            assert_eq!(smux.max_streams, 8);
            assert_eq!(smux.min_streams, 2);
            assert_eq!(smux.max_connections, 4);
        } else {
            panic!("expected Trojan variant");
        }

        let yaml_null = r#"
            name: trojan-test
            type: trojan
            server: 1.2.3.4
            port: 443
            password: test-pass
            smux:
              enabled: true
              max-streams: ~
              min-streams: null
        "#;

        let proto_null: OutboundProxyProtocol = yaml_serde::from_str(yaml_null).unwrap();
        if let OutboundProxyProtocol::Trojan(trojan) = proto_null {
            let smux = trojan.smux.unwrap();
            assert!(smux.enable);
            assert_eq!(smux.max_streams, 0);
            assert_eq!(smux.min_streams, 0);
            assert_eq!(smux.max_connections, 0);
        } else {
            panic!("expected Trojan variant");
        }
    }
}

#[cfg(test)]
mod group_removal_tests {
    use super::OutboundGroupProtocol;

    #[test]
    fn relay_group_is_rejected() {
        assert!(yaml_serde::from_str::<OutboundGroupProtocol>(
            "name: old-chain\ntype: relay\nproxies: [a, b]\n"
        ).is_err());
    }
}
