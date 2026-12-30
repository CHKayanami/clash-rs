use crate::{
    Error,
    app::{
        dns,
        ecmp::GlobalEcmpConfig,
        net::Interface,
        remote_content_manager::providers::rule_provider::{
            RuleSetBehavior, RuleSetFormat,
        },
    },
    common::auth,
    config::{
        def::{self, DEFAULT_ROUTE_TABLE, LogLevel, RunMode},
        internal::{proxy::OutboundProxy, rule::RuleType},
        utils::deserialize_map_string_or_seq,
    },
};
use anyhow::anyhow;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use super::{
    listener::{InboundProviderDef, StaticListeners},
    proxy::OutboundProxyProviderDef,
};

#[derive(Clone)]
pub struct Config {
    pub general: General,
    pub(crate) dns: dns::Config,
    pub(crate) tun: TunConfig,
    pub(crate) ebpf: Option<def::EbpfConfig>,
    pub(crate) ecmp: GlobalEcmpConfig,
    pub(crate) experimental: Option<def::Experimental>,

    pub(crate) profile: Profile,
    pub(crate) sniffer: Option<crate::app::sniffer::SnifferConfig>,
    pub(crate) rules: Vec<RuleType>,
    pub(crate) rule_providers: HashMap<String, RuleProviderDef>,
    pub(crate) users: Vec<auth::User>,
    /// a list maintaining the order from the config file
    pub(crate) proxy_names: Vec<String>,
    pub(crate) proxies: HashMap<String, OutboundProxy>,
    pub(crate) proxy_groups: HashMap<String, OutboundProxy>,
    pub(crate) proxy_providers: HashMap<String, OutboundProxyProviderDef>,
    pub(crate) listeners: StaticListeners,
    pub(crate) inbound_providers: HashMap<String, InboundProviderDef>,
}

impl Config {
    pub(crate) fn validate(self) -> Result<Self, crate::Error> {
        if self.tun.enable && self.ebpf.as_ref().is_some_and(|e| e.enable) {
            return Err(Error::InvalidConfig(
                "TUN and eBPF cannot be enabled at the same time".to_string(),
            ));
        }
        if let Some(ebpf) = self.ebpf.as_ref().filter(|e| e.enable) {
            for mac in &ebpf.lan.proxy_src_macs {
                mac.address().map_err(|e| Error::InvalidConfig(format!("ebpf.lan.{e}")))?;
            }
        }
        self.ecmp.validate()?;
        for proxy in self.proxies.values() {
            if let OutboundProxy::ProxyServer(proto) = proxy {
                proto.validate_ecmp(&self.ecmp)?;
            }
        }
        let has_asn = self.general.asn_mmdb.is_some();
        for (name, provider) in &self.rule_providers {
            let (behavior, lines) = match provider {
                RuleProviderDef::Inline(p) => (p.behavior, Some(p.inline_rules.as_slice())),
                RuleProviderDef::File(p) => (p.behavior, p.inline_rules.as_deref()),
                RuleProviderDef::Http(p) => (p.behavior, p.inline_rules.as_deref()),
            };
            if let (RuleSetBehavior::Classical, Some(lines)) = (behavior, lines) {
                for (index, line) in lines.iter().enumerate() {
                    RuleType::parse_child(line)
                        .and_then(|rule| rule.validate_static(has_asn))
                        .map_err(|e| Error::InvalidConfig(format!(
                            "invalid rule provider {name} entry [{index}]: {e}"
                        )))?;
                }
            }
        }
        for r in self.rules.iter() {
            r.validate_static(has_asn)?;
            if !self.proxies.contains_key(r.target())
                && !self.proxy_groups.contains_key(r.target())
            {
                return Err(Error::InvalidConfig(format!(
                    "proxy `{}` referenced in a rule was not found",
                    r.target()
                )));
            }
        }
        // Check for duplicate AnyTLS user passwords
        for opts in &self.listeners.custom {
            if let crate::config::internal::listener::InboundOpts::Anytls {
                common_opts,
                users,
                ..
            } = opts
            {
                let mut seen = std::collections::HashSet::new();
                for u in users {
                    if !seen.insert(u.password.as_str()) {
                        return Err(Error::InvalidConfig(format!(
                            "anytls inbound '{}': duplicate user password",
                            common_opts.name
                        )));
                    }
                }
            }
        }
        Ok(self)
    }
}

#[derive(Clone)]
pub struct General {
    pub(crate) tcp_keepalive: def::TcpKeepaliveConfig,
    pub controller: Controller,
    pub(crate) mode: RunMode,
    pub log_level: LogLevel,
    pub(crate) quic: bool,
    pub(crate) interface: Option<Interface>,
    pub(crate) routing_mask: Option<u32>,
    pub mmdb: Option<String>,
    pub(crate) mmdb_download_url: Option<String>,
    pub(crate) asn_mmdb: Option<String>,
    pub(crate) asn_mmdb_download_url: Option<String>,

    pub geosite: Option<String>,
    pub(crate) geosite_download_url: Option<String>,
}

#[derive(Clone)]
pub struct Profile {
    pub(crate) store_selected: bool,
    // this is read to dns config directly
    // store_fake_ip: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum DnsHijackRule {
    Any {
        network: Option<crate::session::Network>,
        port: u16,
    },
    IpNet {
        network: Option<crate::session::Network>,
        ipnet: IpNet,
        port: u16,
    },
}

impl std::str::FromStr for DnsHijackRule {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (network, rest) = if let Some(stripped) = s.strip_prefix("tcp://") {
            (Some(crate::session::Network::Tcp), stripped)
        } else if let Some(stripped) = s.strip_prefix("udp://") {
            (Some(crate::session::Network::Udp), stripped)
        } else {
            (None, s)
        };

        let (host_str, port) = if let Some((h, p)) = rest.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                (h, port)
            } else {
                (rest, 53)
            }
        } else {
            (rest, 53)
        };

        if host_str.eq_ignore_ascii_case("any")
            || host_str == "0.0.0.0"
            || host_str == "::"
        {
            Ok(DnsHijackRule::Any { network, port })
        } else if let Ok(ipnet) = host_str.parse::<IpNet>() {
            Ok(DnsHijackRule::IpNet {
                network,
                ipnet,
                port,
            })
        } else if let Ok(ip) = host_str.parse::<std::net::IpAddr>() {
            let ipnet = match ip {
                std::net::IpAddr::V4(v4) => {
                    IpNet::V4(ipnet::Ipv4Net::new(v4, 32).unwrap())
                }
                std::net::IpAddr::V6(v6) => {
                    IpNet::V6(ipnet::Ipv6Net::new(v6, 128).unwrap())
                }
            };
            Ok(DnsHijackRule::IpNet {
                network,
                ipnet,
                port,
            })
        } else {
            Err(crate::Error::InvalidConfig(format!(
                "invalid dns-hijack rule: {s}"
            )))
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum DnsHijack {
    Disabled,
    All,
    Rules(Vec<DnsHijackRule>),
}

impl Default for DnsHijack {
    fn default() -> Self {
        Self::Disabled
    }
}

impl DnsHijack {
    pub(crate) fn rules(&self) -> &[DnsHijackRule] {
        match self {
            Self::Disabled => &[],
            Self::All => &[DnsHijackRule::Any { network: None, port: 53 }],
            Self::Rules(rules) => rules,
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    #[cfg(any(test, feature = "tun"))]
    pub(crate) fn is_hijacked(
        &self,
        network: crate::session::Network,
        dst: &std::net::SocketAddr,
    ) -> bool {
        match self {
            Self::Disabled => false,
            Self::All => dst.port() == 53,
            Self::Rules(rules) => rules.iter().any(|rule| match rule {
                DnsHijackRule::Any { network: net, port } => {
                    (net.is_none() || *net == Some(network)) && dst.port() == *port
                }
                DnsHijackRule::IpNet {
                    network: net,
                    ipnet,
                    port,
                } => {
                    (net.is_none() || *net == Some(network))
                        && dst.port() == *port
                        && ipnet.contains(&dst.ip())
                }
            }),
        }
    }
}

#[derive(Clone, Debug)]
#[allow(dead_code, reason = "TUN configuration is parsed on all platforms, with platform-specific consumers")]
pub(crate) struct TunConfig {
    pub(crate) enable: bool,
    pub(crate) enable_tcp: bool,
    pub(crate) device_id: String,
    pub(crate) stack: Option<String>,
    pub(crate) route_all: bool,
    pub(crate) auto_redirect: bool,
    pub(crate) auto_redirect_dns_address: (Option<Ipv4Addr>, Option<Ipv6Addr>),
    pub(crate) route_address_set: Vec<String>,
    pub(crate) route_exclude_address_set: Vec<String>,
    pub(crate) routes: Vec<IpNet>,
    pub(crate) route_exclude_address: Vec<IpNet>,
    pub(crate) auto_detect_interface: bool,
    pub(crate) gateway: Ipv4Net,
    pub(crate) gateway_v6: Option<Ipv6Net>,
    pub(crate) mtu: Option<u16>,
    pub(crate) gso: Option<bool>,
    pub(crate) so_mark: Option<u32>,
    pub(crate) route_table: u32,
    pub(crate) iproute2_rule_index: Option<u32>,
    pub(crate) strict_route: bool,
    pub(crate) endpoint_independent_nat: bool,
    pub(crate) udp_timeout: Option<u64>,
    pub(crate) file_descriptor: Option<i32>,
    pub(crate) include_interface: Vec<String>,
    pub(crate) exclude_interface: Vec<String>,
    pub(crate) include_uid: Vec<u32>,
    pub(crate) exclude_uid: Vec<u32>,
    pub(crate) include_android_user: Vec<i32>,
    pub(crate) include_package: Vec<String>,
    pub(crate) exclude_package: Vec<String>,
    pub(crate) dns_hijack: DnsHijack,
}

#[cfg(target_os = "linux")]
impl TunConfig {
    pub(crate) fn validate_policy(&self) -> Result<(), &'static str> {
        if matches!(self.route_table, 0 | 253..=255) {
            return Err("tun.iproute2-table-index must select a dedicated routing table");
        }
        // Reserve priority zero for local routes and room for priority - 3 .. + 1.
        if matches!(self.iproute2_rule_index, Some(0..=3 | u32::MAX)) {
            return Err("tun.iproute2-rule-index must be in 4..=4294967294");
        }
        if self.so_mark == Some(0) {
            return Err("TUN policy routing requires a nonzero so-mark");
        }
        if !self.route_all && self.gateway_v6.is_none()
            && self.routes.iter().any(|net| net.addr().is_ipv6())
        {
            return Err("explicit IPv6 routes require tun.gateway-v6");
        }
        Ok(())
    }
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enable: false,
            enable_tcp: true,
            device_id: String::new(),
            stack: None,
            route_all: false,
            auto_redirect: false,
            auto_redirect_dns_address: (None, None),
            route_address_set: Vec::new(),
            route_exclude_address_set: Vec::new(),
            routes: Vec::new(),
            route_exclude_address: Vec::new(),
            auto_detect_interface: false,
            gateway: Ipv4Net::default(),
            gateway_v6: None,
            mtu: None,
            gso: None,
            so_mark: None,
            route_table: DEFAULT_ROUTE_TABLE,
            iproute2_rule_index: None,
            strict_route: false,
            endpoint_independent_nat: false,
            udp_timeout: None,
            file_descriptor: None,
            include_interface: Vec::new(),
            exclude_interface: Vec::new(),
            include_uid: Vec::new(),
            exclude_uid: Vec::new(),
            include_android_user: Vec::new(),
            include_package: Vec::new(),
            exclude_package: Vec::new(),
            dns_hijack: DnsHijack::Disabled,
        }
    }
}

#[derive(Serialize, Clone, Debug, Copy, PartialEq, Hash, Eq)]
#[serde(transparent)]
pub struct BindAddress(pub IpAddr);
impl BindAddress {
    pub(crate) fn all_v4() -> Self {
        Self(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    pub(crate) fn dual_stack() -> Self {
        Self(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
    }

    pub(crate) fn is_localhost(&self) -> bool {
        match self.0 {
            IpAddr::V4(ip) => ip.is_loopback(),
            IpAddr::V6(ip) => ip.is_loopback(),
        }
    }
}
impl Default for BindAddress {
    fn default() -> Self {
        Self::all_v4()
    }
}

impl<'de> Deserialize<'de> for BindAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let str = String::deserialize(deserializer)?;
        match str.as_str() {
            "*" => Ok(Self(IpAddr::V4(Ipv4Addr::UNSPECIFIED))),
            "localhost" => Ok(Self(IpAddr::from([127, 0, 0, 1]))),
            "[::]" | "::" => Ok(Self(IpAddr::V6(Ipv6Addr::UNSPECIFIED))),
            _ => {
                if let Ok(ip) = str.parse::<IpAddr>() {
                    Ok(Self(ip))
                } else {
                    Err(serde::de::Error::custom(format!(
                        "Invalid BindAddress value {str}"
                    )))
                }
            }
        }
    }
}

impl FromStr for BindAddress {
    type Err = anyhow::Error;

    fn from_str(str: &str) -> Result<Self, Self::Err> {
        match str {
            "*" => Ok(Self(IpAddr::V4(Ipv4Addr::UNSPECIFIED))),
            "localhost" => Ok(Self(IpAddr::from([127, 0, 0, 1]))),
            "[::]" | "::" => Ok(Self(IpAddr::V6(Ipv6Addr::UNSPECIFIED))),
            _ => {
                if let Ok(ip) = str.parse::<IpAddr>() {
                    Ok(Self(ip))
                } else {
                    Err(anyhow!("Invalid BindAddress value {str}"))
                }
            }
        }
    }
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Controller {
    pub(crate) external_controller: Option<String>,
    pub external_controller_ipc: Option<String>,
    pub(crate) external_ui: Option<String>,
    pub(crate) external_ui_download_url: Option<String>,
    pub(crate) secret: Option<String>,
    pub(crate) cors_allow_origins: Option<Vec<String>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
#[serde(rename_all = "kebab-case")]
pub enum RuleProviderDef {
    Http(HttpRuleProvider),
    File(FileRuleProvider),
    Inline(InlineRuleProvider),
}

#[derive(Clone, Serialize, Deserialize)]
pub struct HttpRuleProvider {
    pub(crate) url: String,
    pub(crate) interval: u64,
    pub(crate) behavior: RuleSetBehavior,
    pub(crate) path: String,
    pub(crate) format: Option<RuleSetFormat>,
    #[serde(alias = "payload")]
    pub(crate) inline_rules: Option<Vec<String>>,
    pub(crate) proxy: Option<String>,
    #[serde(
        default,
        alias = "headers",
        deserialize_with = "deserialize_map_string_or_seq"
    )]
    pub(crate) header: Option<HashMap<String, Vec<String>>>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct FileRuleProvider {
    pub(crate) path: String,
    pub(crate) interval: Option<u64>,
    pub(crate) behavior: RuleSetBehavior,
    pub(crate) format: Option<RuleSetFormat>,
    #[serde(alias = "payload")]
    pub(crate) inline_rules: Option<Vec<String>>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct InlineRuleProvider {
    pub(crate) path: String,
    pub(crate) behavior: RuleSetBehavior,
    #[serde(alias = "payload")]
    pub(crate) inline_rules: Vec<String>,
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use crate::{
        config::{
            def,
            internal::{
                config::{DnsHijack, DnsHijackRule},
                convert::convert,
            },
            listener::InboundOpts,
        },
        session::Network,
    };

    #[test]
    fn duplicate_static_listeners_fail_conversion() {
        let raw = r#"
listeners:
  - &one {type: socks, name: repeated, listen: 127.0.0.1, port: 9001}
  - *one
"#;
        let err = convert(raw.parse::<def::Config>().unwrap()).err().unwrap();
        assert!(err.to_string().contains("duplicate inbound"));
    }

    #[test]
    fn from_def_config() {
        let cfg = r#"
        port: 9090
        mixed-port: "9091"
        "#;
        let c = cfg.parse::<def::Config>().expect("should parse");
        assert_eq!(c.port.map(|x| x.into()), Some(9090));
        assert_eq!(c.mixed_port.map(|x| x.into()), Some(9091));
        let cc = convert(c).expect("should convert");

        assert!(cc.listeners.basic.iter().any(|listener| match listener {
            InboundOpts::Http { common_opts, .. } => common_opts.port == 9090,
            _ => false,
        }));
        assert!(cc.listeners.basic.iter().any(|listener| match listener {
            InboundOpts::Mixed { common_opts, .. } => common_opts.port == 9091,
            _ => false,
        }));
    }

    #[test]
    fn test_dns_hijack_rules() {
        let rule_any = DnsHijackRule::from_str("any:53").unwrap();
        let rule_tcp = DnsHijackRule::from_str("tcp://8.8.8.8:53").unwrap();
        let rule_udp = DnsHijackRule::from_str("udp://1.1.1.1:53").unwrap();
        let rule_subnet = DnsHijackRule::from_str("198.18.0.0/16:53").unwrap();

        let hijack_any = DnsHijack::Rules(vec![rule_any]);
        assert!(
            hijack_any.is_hijacked(Network::Tcp, &"1.2.3.4:53".parse().unwrap())
        );
        assert!(
            hijack_any.is_hijacked(Network::Udp, &"1.2.3.4:53".parse().unwrap())
        );

        let hijack = DnsHijack::Rules(vec![rule_tcp, rule_udp, rule_subnet]);

        let addr_8888 = "8.8.8.8:53".parse().unwrap();
        let addr_1111 = "1.1.1.1:53".parse().unwrap();
        let addr_fakeip = "198.18.0.2:53".parse().unwrap();
        let addr_other = "9.9.9.9:53".parse().unwrap();

        assert!(hijack.is_hijacked(Network::Tcp, &addr_8888));
        assert!(!hijack.is_hijacked(Network::Udp, &addr_8888));

        assert!(hijack.is_hijacked(Network::Udp, &addr_1111));
        assert!(!hijack.is_hijacked(Network::Tcp, &addr_1111));

        assert!(hijack.is_hijacked(Network::Tcp, &addr_fakeip));
        assert!(hijack.is_hijacked(Network::Udp, &addr_fakeip));

        assert!(!hijack.is_hijacked(Network::Tcp, &addr_other));
        assert!(!hijack.is_hijacked(Network::Udp, &addr_other));

        let hijack_all = DnsHijack::All;
        assert!(hijack_all.is_hijacked(Network::Tcp, &addr_other));
        assert!(hijack_all.is_hijacked(Network::Udp, &addr_other));
        assert!(
            !hijack_all.is_hijacked(Network::Udp, &"9.9.9.9:80".parse().unwrap())
        );
    }

    #[test]
    fn test_validate_tun_and_ebpf_conflict() {
        let yaml = r#"
tun:
  enable: true
ebpf:
  enable: true
"#;
        let def_cfg: def::Config = yaml_serde::from_str(yaml).unwrap();
        let res: Result<super::Config, _> = def_cfg.try_into();
        match res {
            Err(e) => {
                let err_msg = e.to_string();
                assert!(err_msg.contains("TUN and eBPF cannot be enabled at the same time"));
            }
            Ok(_) => panic!("expected validation error when both TUN and eBPF are enabled"),
        }

        let tun_only_yaml = r#"
tun:
  enable: true
ebpf:
  enable: false
"#;
        let def_cfg: def::Config = yaml_serde::from_str(tun_only_yaml).unwrap();
        let res: Result<super::Config, _> = def_cfg.try_into();
        assert!(res.is_ok());

        let ebpf_only_yaml = r#"
tun:
  enable: false
ebpf:
  enable: true
"#;
        let def_cfg: def::Config = yaml_serde::from_str(ebpf_only_yaml).unwrap();
        let res: Result<super::Config, _> = def_cfg.try_into();
        assert!(res.is_ok());
    }

    #[test]
    fn test_validate_ebpf_lan_macs() {
        let invalid_mac_yaml = r#"
ebpf:
  enable: true
  lan:
    proxy-src-macs:
      - "00:11:22:33:44:55"
      - "not-a-mac"
"#;
        let def_cfg: def::Config = yaml_serde::from_str(invalid_mac_yaml).unwrap();
        let res: Result<super::Config, _> = def_cfg.try_into();
        match res {
            Err(e) => {
                let err_msg = e.to_string();
                assert!(err_msg.contains("invalid MAC address in proxy-src-macs: 'not-a-mac'"));
            }
            Ok(_) => panic!("expected invalid MAC error"),
        }

        // When eBPF is disabled, invalid MACs should not reject the configuration
        let disabled_ebpf_invalid_mac_yaml = r#"
ebpf:
  enable: false
  lan:
    proxy-src-macs:
      - "not-a-mac"
"#;
        let def_cfg: def::Config = yaml_serde::from_str(disabled_ebpf_invalid_mac_yaml).unwrap();
        let res: Result<super::Config, _> = def_cfg.try_into();
        assert!(res.is_ok(), "disabled eBPF should not reject configuration due to MAC error");

        let mut macs = String::new();
        for i in 0..1025u16 {
            macs.push_str(&format!("      - \"02:00:00:00:{:02x}:{:02x}\"\n",
                i >> 8, i & 255));
        }
        let large_mac_list_yaml = format!(
            r#"
ebpf:
  enable: true
  lan:
    proxy-src-macs:
{macs}
"#
        );
        let def_cfg: def::Config = yaml_serde::from_str(&large_mac_list_yaml).unwrap();
        super::Config::try_from(def_cfg).unwrap();
    }

    #[test]
    fn test_validate_ecmp_outbound_configs() {
        // 1. Literal IPv4 server with ip-version: ipv6 must fail static config validation.
        let ip_conflict = r#"
proxies:
  - name: bad-v6
    type: socks5
    server: 127.0.0.1
    port: 1080
    ecmp:
      enabled: true
      ip-version: ipv6
"#;
        let def_cfg: def::Config = yaml_serde::from_str(ip_conflict).unwrap();
        let err = TryInto::<super::Config>::try_into(def_cfg).err().unwrap();
        assert!(err.to_string().contains("ip-version"), "{err}");

        // 2. Combining dialer-proxy and ecmp must fail static config validation.
        let dialer_conflict = r#"
proxies:
  - name: relay
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: chained
    type: socks5
    server: 127.0.0.1
    port: 1081
    dialer-proxy: relay
    ecmp: true
"#;
        let def_cfg: def::Config = yaml_serde::from_str(dialer_conflict).unwrap();
        let err = TryInto::<super::Config>::try_into(def_cfg).err().unwrap();
        assert!(err.to_string().contains("dialer-proxy"), "{err}");

        // 3. Out-of-range stock must fail static config validation.
        let bad_stock = r#"
proxies:
  - name: bad-stock
    type: socks5
    server: 127.0.0.1
    port: 1080
    ecmp:
      enabled: true
      stock: 2
"#;
        let def_cfg: def::Config = yaml_serde::from_str(bad_stock).unwrap();
        let err = TryInto::<super::Config>::try_into(def_cfg).err().unwrap();
        assert!(err.to_string().contains("stock"), "{err}");

        // 4. Merging global exclude-ports with node port-range leaving <64 usable ports must fail.
        let excluded_range = r#"
ecmp:
  exclude-ports:
    - "62000-62050"
proxies:
  - name: narrow-after-exclude
    type: socks5
    server: 127.0.0.1
    port: 1080
    ecmp:
      enabled: true
      port-range: "62000-62080"
"#;
        let def_cfg: def::Config = yaml_serde::from_str(excluded_range).unwrap();
        let err = TryInto::<super::Config>::try_into(def_cfg).err().unwrap();
        assert!(err.to_string().contains("usable ports"), "{err}");

        // 5. Valid static ECMP outbound passes validation.
        let valid = r#"
proxies:
  - name: ok-ecmp
    type: socks5
    server: 127.0.0.1
    port: 1080
    ecmp:
      enabled: true
      ip-version: ipv4
      stock: 16
"#;
        let def_cfg: def::Config = yaml_serde::from_str(valid).unwrap();
        assert!(TryInto::<super::Config>::try_into(def_cfg).is_ok());
    }
}
