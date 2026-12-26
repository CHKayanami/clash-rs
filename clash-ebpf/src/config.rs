//! Resolved runtime input. YAML, aliases and provider expansion belong to clash-lib.
use ipnet::IpNet;

#[derive(Debug, Clone)]
pub struct EbpfConfig {
    pub lan_interface: Vec<String>,
    pub wan_interface: Option<String>,
    pub tproxy_port: u16,
    pub auto_direct_offload: bool,
    pub routing_mark: Option<u32>,
    pub proxy_local: bool,
    pub rules: StaticRules,
}

#[derive(Debug, Clone, Default)]
pub struct StaticRules {
    pub bypass_src_ports: Vec<u16>,
    pub bypass_dst_ports: Vec<u16>,
    pub bypass_src_ips: Vec<IpNet>,
    pub bypass_dst_ips: Vec<IpNet>,
    pub proxy_src_ports: Vec<u16>,
    pub proxy_dst_ports: Vec<u16>,
    pub proxy_src_ips: Vec<IpNet>,
    pub proxy_dst_ips: Vec<IpNet>,
    pub proxy_src_macs: Vec<[u8; 6]>,
    pub proxy_processes: Vec<String>,
    pub bypass_processes: Vec<String>,
    pub bypass_dscps: Vec<u8>,
    pub bypass_fwmarks: Vec<u32>,
}
