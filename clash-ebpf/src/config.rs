use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq, Eq)]
pub struct EbpfLanConfig {
    /// Source ports to bypass (e.g., local sshd 22, dhcp 67/68, local web servers).
    #[serde(default = "default_bypass_src_ports", rename = "bypass-src-ports")]
    pub bypass_src_ports: Vec<u16>,

    /// Source ports to proxy (only traffic from these source ports will be proxied).
    #[serde(default, rename = "proxy-src-ports")]
    pub proxy_src_ports: Vec<u16>,

    /// Source IPs/CIDRs to bypass (e.g., specific LAN client IPs).
    #[serde(default, rename = "bypass-src-ips", alias = "bypass-clients")]
    pub bypass_src_ips: Vec<String>,

    /// Source IPs/CIDRs to proxy (e.g., specific LAN client IPs to be proxied).
    #[serde(default, rename = "proxy-src-ips", alias = "proxy-clients")]
    pub proxy_src_ips: Vec<String>,

    /// Source MAC addresses to proxy (only traffic from these MACs will be proxied).
    #[serde(default, rename = "proxy-src-macs", alias = "proxy-macs", alias = "src-macs")]
    pub proxy_src_macs: Vec<String>,
}

impl EbpfLanConfig {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.proxy_src_macs.len() > 1024 {
            return Err(format!(
                "proxy-src-macs entries count ({}) exceeds maximum allowed limit of 1024",
                self.proxy_src_macs.len()
            ));
        }
        for mac_str in &self.proxy_src_macs {
            if parse_mac_addr(mac_str).is_none() {
                return Err(format!(
                    "invalid MAC address in proxy-src-macs: '{mac_str}' (expected format: '00:11:22:33:44:55' or '00-11-22-33-44-55')"
                ));
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq, Eq)]
pub struct EbpfTargetConfig {
    /// Destination ports to bypass (e.g., direct dns 53, direct ntp 123).
    #[serde(default, rename = "bypass-dst-ports")]
    pub bypass_dst_ports: Vec<u16>,

    /// Destination ports to proxy (e.g. 80, 443; only traffic to these ports will be proxied).
    #[serde(default, rename = "proxy-dst-ports")]
    pub proxy_dst_ports: Vec<u16>,

    /// Destination IPs/CIDRs to bypass (e.g., local subnets, multicast).
    #[serde(default = "default_bypass_dst_ips", rename = "bypass-dst-ips")]
    pub bypass_dst_ips: Vec<String>,

    /// Destination IPs/CIDRs to proxy (only traffic to these destination IPs will be proxied).
    #[serde(default, rename = "proxy-dst-ips")]
    pub proxy_dst_ips: Vec<String>,
}

#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq, Eq)]
pub struct EbpfHostConfig {
    /// Whether to proxy local machine originated traffic (default: false).
    #[serde(default, rename = "proxy-local")]
    pub proxy_local: bool,

    /// Process names (comm) to proxy for local traffic. If non-empty, only matching processes will be proxied.
    #[serde(default, rename = "proxy-processes", alias = "proxy-process")]
    pub proxy_processes: Vec<String>,

    /// Process names (comm) to bypass for local traffic. Matching processes will be bypassed directly.
    #[serde(default, rename = "bypass-processes", alias = "bypass-process")]
    pub bypass_processes: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EbpfConfig {
    #[serde(default)]
    pub enable: bool,

    /// LAN interfaces to attach eBPF ingress filter.
    #[serde(default, rename = "lan-interface")]
    pub lan_interface: Vec<String>,

    /// WAN interface to attach eBPF egress filter (e.g. "auto" or interface name).
    #[serde(default, rename = "wan-interface")]
    pub wan_interface: Option<String>,

    /// Transparent proxy port inside daens for both TCP and UDP.
    #[serde(default = "default_tproxy_port", rename = "tproxy-port")]
    pub tproxy_port: u16,

    /// Automatically offload DIRECT domains/IPs to eBPF map for fast path forwarding.
    #[serde(default = "default_true", rename = "auto-direct-offload")]
    pub auto_direct_offload: bool,

    /// Optional routing mark for bypass detection (e.g. from routing-mark).
    #[serde(default, rename = "routing-mark")]
    pub routing_mark: Option<u32>,

    /// LAN client configuration policies (TC Ingress on LAN interfaces).
    #[serde(default)]
    pub lan: EbpfLanConfig,

    /// Target destination configuration policies (both LAN and Host traffic).
    #[serde(default)]
    pub target: EbpfTargetConfig,

    /// Host-local traffic configuration policies (TC Egress on WAN interface & cgroups).
    #[serde(default)]
    pub host: EbpfHostConfig,

    /// DSCP values to bypass directly in kernel.
    #[serde(default, rename = "bypass-dscps", alias = "bypass-dscp")]
    pub bypass_dscps: Vec<u8>,

    /// FWMark / skb->mark values to bypass directly in kernel.
    #[serde(default, rename = "bypass-fwmarks", alias = "bypass-fwmark", alias = "bypass-marks", alias = "bypass-mark")]
    pub bypass_fwmarks: Vec<u32>,
}

fn default_tproxy_port() -> u16 {
    12345
}

fn default_true() -> bool {
    true
}

fn default_bypass_src_ports() -> Vec<u16> {
    vec![22, 67, 68, 5353]
}

fn default_bypass_dst_ips() -> Vec<String> {
    vec![
        "127.0.0.0/8".to_string(),
        "169.254.0.0/16".to_string(),
        "224.0.0.0/4".to_string(),
        "::1/128".to_string(),
        "fe80::/10".to_string(),
        "ff00::/8".to_string(),
    ]
}

impl Default for EbpfConfig {
    fn default() -> Self {
        Self {
            enable: false,
            lan_interface: Vec::new(),
            wan_interface: Some("auto".to_string()),
            tproxy_port: default_tproxy_port(),
            auto_direct_offload: true,
            routing_mark: None,
            lan: EbpfLanConfig {
                bypass_src_ports: default_bypass_src_ports(),
                proxy_src_ports: Vec::new(),
                bypass_src_ips: Vec::new(),
                proxy_src_ips: Vec::new(),
                proxy_src_macs: Vec::new(),
            },
            target: EbpfTargetConfig {
                bypass_dst_ports: Vec::new(),
                proxy_dst_ports: Vec::new(),
                bypass_dst_ips: default_bypass_dst_ips(),
                proxy_dst_ips: Vec::new(),
            },
            host: EbpfHostConfig::default(),
            bypass_dscps: Vec::new(),
            bypass_fwmarks: Vec::new(),
        }
    }
}

/// Parse, deduplicate, and aggregate a list of IP/CIDR strings.
pub(crate) fn aggregate_ip_cidrs(entries: impl IntoIterator<Item = impl AsRef<str>>) -> Vec<String> {
    use std::str::FromStr;

    let mut v4_nets = Vec::new();
    let mut v6_nets = Vec::new();

    for item in entries {
        let s = item.as_ref().trim();
        if s.is_empty() {
            continue;
        }

        if let Ok(net) = ipnet::IpNet::from_str(s) {
            match net {
                ipnet::IpNet::V4(v4) => v4_nets.push(v4),
                ipnet::IpNet::V6(v6) => v6_nets.push(v6),
            }
        } else if let Ok(ip) = std::net::IpAddr::from_str(s) {
            match ip {
                std::net::IpAddr::V4(v4) => {
                    if let Ok(net) = ipnet::Ipv4Net::new(v4, 32) {
                        v4_nets.push(net);
                    }
                }
                std::net::IpAddr::V6(v6) => {
                    if let Ok(net) = ipnet::Ipv6Net::new(v6, 128) {
                        v6_nets.push(net);
                    }
                }
            }
        }
    }

    let agg_v4 = ipnet::Ipv4Net::aggregate(&v4_nets);
    let agg_v6 = ipnet::Ipv6Net::aggregate(&v6_nets);

    let mut result = Vec::with_capacity(agg_v4.len() + agg_v6.len());
    for n in agg_v4 {
        result.push(n.to_string());
    }
    for n in agg_v6 {
        result.push(n.to_string());
    }
    result
}

/// Parse a MAC address string in either colon-separated (aa:bb:cc:dd:ee:ff) or
/// hyphen-separated (aa-bb-cc-dd-ee-ff) format into a 6-byte array.
pub(crate) fn parse_mac_addr(s: &str) -> Option<[u8; 6]> {
    let s = s.trim();
    let parts: Vec<&str> = if s.contains(':') {
        s.split(':').collect()
    } else if s.contains('-') {
        s.split('-').collect()
    } else {
        return None;
    };
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 2 {
            return None;
        }
        mac[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aggregate_ip_cidrs() {
        let inputs = vec![
            "192.168.1.0/24",
            "192.168.1.10/32",
            "10.0.0.0/24",
            "10.0.1.0/24",
            "10.0.2.0/24",
            "10.0.3.0/24",
            "::1",
            "fe80::/10",
            "fe80::1/128",
        ];

        let agg = aggregate_ip_cidrs(&inputs);
        assert!(agg.contains(&"192.168.1.0/24".to_string()));
        assert!(!agg.contains(&"192.168.1.10/32".to_string())); // subsumed
        assert!(agg.contains(&"10.0.0.0/22".to_string())); // merged 4 /24s into /22
        assert!(agg.contains(&"::1/128".to_string()));
        assert!(agg.contains(&"fe80::/10".to_string()));
        assert!(!agg.contains(&"fe80::1/128".to_string())); // subsumed
    }

    #[test]
    fn test_ebpf_config_dscp_fwmark_parsing() {
        let yaml = r#"
enable: true
bypass-dscp:
  - 4
  - 46
bypass-fwmarks:
  - 0x100
  - 512
"#;
        let cfg: EbpfConfig = yaml_serde::from_str(yaml).unwrap();
        assert!(cfg.enable);
        assert_eq!(cfg.bypass_dscps, vec![4, 46]);
        assert_eq!(cfg.bypass_fwmarks, vec![256, 512]);

        let yaml_alias = r#"
enable: true
bypass-dscps:
  - 8
bypass-mark:
  - 1000
"#;
        let cfg2: EbpfConfig = yaml_serde::from_str(yaml_alias).unwrap();
        assert_eq!(cfg2.bypass_dscps, vec![8]);
        assert_eq!(cfg2.bypass_fwmarks, vec![1000]);
    }

    #[test]
    fn test_parse_mac_addr() {
        assert_eq!(
            parse_mac_addr("00:11:22:33:44:55"),
            Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
        assert_eq!(
            parse_mac_addr("AA-BB-CC-DD-EE-FF"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(
            parse_mac_addr("  a:b:c:d:e:f  "),
            Some([0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f])
        );
        assert_eq!(parse_mac_addr("invalid"), None);
        assert_eq!(parse_mac_addr("00:11:22:33:44"), None);
        assert_eq!(parse_mac_addr("00:11:22:33:44:55:66"), None);
        assert_eq!(parse_mac_addr("00:11:22:33:44:GG"), None);
    }

    #[test]
    fn test_ebpf_config_lan_macs_parsing() {
        let yaml = r#"
enable: true
lan:
  proxy-src-macs:
    - "00:11:22:33:44:55"
    - "aa:bb:cc:dd:ee:ff"
"#;
        let cfg: EbpfConfig = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(
            cfg.lan.proxy_src_macs,
            vec!["00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff"]
        );

        let yaml_alias = r#"
enable: true
lan:
  proxy-macs:
    - "11-22-33-44-55-66"
"#;
        let cfg2: EbpfConfig = yaml_serde::from_str(yaml_alias).unwrap();
        assert_eq!(cfg2.lan.proxy_src_macs, vec!["11-22-33-44-55-66"]);
    }

    #[test]
    fn test_ebpf_lan_config_validation() {
        let valid = EbpfLanConfig {
            proxy_src_macs: vec![
                "00:11:22:33:44:55".to_string(),
                "AA-BB-CC-DD-EE-FF".to_string(),
            ],
            ..Default::default()
        };
        assert!(valid.validate().is_ok());

        let invalid_mac = EbpfLanConfig {
            proxy_src_macs: vec!["not-a-mac".to_string()],
            ..Default::default()
        };
        let err = invalid_mac.validate().unwrap_err();
        assert!(err.contains("invalid MAC address"));

        let too_many = EbpfLanConfig {
            proxy_src_macs: (0..1025).map(|_| "00:11:22:33:44:55".to_string()).collect(),
            ..Default::default()
        };
        let err2 = too_many.validate().unwrap_err();
        assert!(err2.contains("exceeds maximum allowed limit of 1024"));
    }
}

