use std::fs::read_to_string;

use crate::EbpfConfig;
use ipnet::IpNet;
use network_interface::{NetworkInterface, NetworkInterfaceConfig};

pub(crate) struct Interfaces {
    pub lan: Vec<String>,
    pub wan: Option<String>,
    pub local_ips: Vec<IpNet>,
}

fn is_forbidden_attach_iface(name: &str) -> bool {
    matches!(name, "lo" | "dae0" | "dae0peer")
}

fn is_ignored_wan_interface(name: &str, lan_interfaces: &[String]) -> bool {
    is_forbidden_attach_iface(name)
        || name.starts_with("docker")
        || name.starts_with("veth")
        || name.starts_with("tun")
        || name.starts_with("wg")
        || name.starts_with("tailscale")
        || lan_interfaces.iter().any(|lan| lan == name)
}

impl Interfaces {
    pub fn resolve(config: &mut EbpfConfig) -> Result<Self, String> {
        // Resolve the attachment targets and their local bypass addresses
        // from the same snapshot, including single-interface routers.
        let interfaces = NetworkInterface::show()
            .map_err(|e| format!("failed to enumerate network interfaces: {e}"))?;
        let v4_routes = read_to_string("/proc/net/route").ok();
        let v6_routes = read_to_string("/proc/net/ipv6_route").ok();
        Self::resolve_from_snapshot(
            config,
            &interfaces,
            v4_routes.as_deref(),
            v6_routes.as_deref(),
        )
    }

    fn resolve_from_snapshot(
        config: &mut EbpfConfig,
        interfaces: &[NetworkInterface],
        v4_routes: Option<&str>,
        v6_routes: Option<&str>,
    ) -> Result<Self, String> {
        let mut explicit_lan = Vec::new();
        for name in &config.lan_interface {
            if name.is_empty() || name == "auto" { continue; }
            if is_forbidden_attach_iface(name) {
                return Err(format!(
                    "interface '{name}' cannot be used as an eBPF LAN interface"
                ));
            }
            if !explicit_lan.contains(name) {
                explicit_lan.push(name.clone());
            }
        }

        let wan = match config.wan_interface.as_deref() {
            Some("auto" | "") | None => {
                detect_default_wan_interface(&explicit_lan, interfaces, v4_routes, v6_routes)
            }
            Some(name) => {
                if is_forbidden_attach_iface(name) {
                    return Err(format!(
                        "interface '{name}' cannot be used as an eBPF WAN interface"
                    ));
                }
                Some(name.to_owned())
            }
        };
        let lan = detect_lan_interfaces(interfaces, &explicit_lan, wan.as_deref());
        let wan = wan.or_else(|| lan.first().cloned());
        if lan.is_empty() && !config.proxy_local {
            return Err("no LAN interface available for eBPF ingress".into());
        }
        if wan.is_none() && config.proxy_local {
            return Err("no WAN interface available for local eBPF proxying".into());
        }
        let mut local_ips = Vec::new();
        for iface in interfaces {
            if is_forbidden_attach_iface(&iface.name) { continue; }
            if lan.contains(&iface.name) || wan.as_ref() == Some(&iface.name) {
                local_ips.extend(iface.addr.iter().map(|addr| IpNet::from(addr.ip())));
            }
        }
        config.rules.bypass_dst_ips.extend(local_ips.iter().copied());
        Ok(Self { lan, wan, local_ips })
    }
}

fn parse_ipv4_default_route(content: &str, lan_interfaces: &[String]) -> Option<String> {
    let mut candidates: Vec<(String, u32)> = Vec::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 11 {
            let iface = fields[0];
            let dest = fields[1];
            let flags = u32::from_str_radix(fields[3], 16).unwrap_or(0);
            let metric = fields[6].parse::<u32>().unwrap_or(u32::MAX);
            let mask = fields[7];

            // Require RTF_UP (0x1) and a true /0 default route (0.0.0.0/0).
            if dest == "00000000"
                && mask == "00000000"
                && flags & 0x1 != 0
                && !is_ignored_wan_interface(iface, lan_interfaces)
            {
                candidates.push((iface.to_string(), metric));
            }
        }
    }
    candidates.sort_by_key(|(_, m)| *m);
    candidates.into_iter().next().map(|(iface, _)| iface)
}

fn parse_ipv6_default_route(content: &str, lan_interfaces: &[String]) -> Option<String> {
    let mut candidates: Vec<(String, u32)> = Vec::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 10 {
            let dest = fields[0];
            let prefix_len = fields[1];
            let metric = u32::from_str_radix(fields[5], 16).unwrap_or(u32::MAX);
            let flags = u32::from_str_radix(fields[8], 16).unwrap_or(0);
            let iface = fields[9];

            // Require RTF_UP (0x1) and exclude RTF_REJECT (0x0200).
            if dest == "00000000000000000000000000000000"
                && prefix_len == "00"
                && flags & 0x1 != 0
                && flags & 0x0200 == 0
                && !is_ignored_wan_interface(iface, lan_interfaces)
            {
                candidates.push((iface.to_string(), metric));
            }
        }
    }
    candidates.sort_by_key(|(_, m)| *m);
    candidates.into_iter().next().map(|(iface, _)| iface)
}

/// Detect the default WAN egress interface for Linux and OpenWrt router environments.
fn detect_default_wan_interface(
    lan_interfaces: &[String],
    interfaces: &[NetworkInterface],
    v4_routes: Option<&str>,
    v6_routes: Option<&str>,
) -> Option<String> {
    // 1. Try /proc/net/route (IPv4 default routes sorted by Metric)
    if let Some(iface) = v4_routes.and_then(|c| parse_ipv4_default_route(c, lan_interfaces)) {
        return Some(iface);
    }

    // 2. Try /proc/net/ipv6_route (IPv6 default routes sorted by Metric)
    if let Some(iface) = v6_routes.and_then(|c| parse_ipv6_default_route(c, lan_interfaces)) {
        return Some(iface);
    }

    // 3. Heuristic matching via NetworkInterface::show() for OpenWrt & Linux
    {
        let priority_prefixes = [
            "pppoe-wan",
            "pppoe",
            "wan",
            "ppp",
            "eth",
            "enp",
            "en",
            "wlp",
            "wlan",
        ];

        let mut valid_ifaces: Vec<(String, usize, bool)> = Vec::new();
        for iface in interfaces {
            let name = &iface.name;
            if is_ignored_wan_interface(name, lan_interfaces) || name.starts_with("br-") {
                continue;
            }

            let has_non_local_ip = iface.addr.iter().any(|a| {
                let ip = a.ip();
                !ip.is_loopback() && !ip.is_unspecified()
            });

            let prio = priority_prefixes
                .iter()
                .position(|&p| name.starts_with(p) || name.contains(p))
                .unwrap_or(usize::MAX);

            valid_ifaces.push((name.clone(), prio, has_non_local_ip));
        }

        valid_ifaces.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1)));

        if let Some((name, _, _)) = valid_ifaces.first() {
            return Some(name.clone());
        }
    }

    // 4. Fallback to primary LAN interface in single-NIC / single-homed setups
    lan_interfaces.first().cloned()
}

/// Detect effective LAN ingress interfaces for Linux and OpenWrt router environments.
fn detect_lan_interfaces(
    interfaces: &[NetworkInterface],
    explicit_lan: &[String],
    effective_wan: Option<&str>,
) -> Vec<String> {
    if !explicit_lan.is_empty() {
        return explicit_lan.to_vec();
    }

    // 1. OpenWrt Bridge preference: look for "br-lan" or bridge interface
    for iface in interfaces {
        if (iface.name == "br-lan" || iface.name == "lan")
            && effective_wan != Some(iface.name.as_str())
        {
            return vec![iface.name.clone()];
        }
    }

    // 2. Multi-NIC router setup: collect active interfaces that are not WAN, loopback, or virtual
    let mut candidates: Vec<String> = Vec::new();
    for iface in interfaces {
        let name = &iface.name;
        if is_forbidden_attach_iface(name)
            || name.starts_with("docker")
            || name.starts_with("veth")
            || name.starts_with("tun")
            || name.starts_with("tailscale")
            || name.starts_with("wg")
            || name.starts_with("ppp")
            || name.starts_with("pppoe")
            || effective_wan == Some(name.as_str())
        {
            continue;
        }

        let has_non_local_ip = iface.addr.iter().any(|a| {
            let ip = a.ip();
            !ip.is_loopback() && !ip.is_unspecified()
        });

        if has_non_local_ip && !candidates.contains(name) {
            candidates.push(name.clone());
        }
    }

    if !candidates.is_empty() {
        return candidates;
    }

    // 3. Fallback: single-NIC / on-a-stick topology (use effective_wan as LAN too)
    if let Some(wan) = effective_wan && !wan.is_empty() {
        return vec![wan.to_string()];
    }

    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StaticRules;
    use network_interface::{Addr, V4IfAddr};
    use std::net::Ipv4Addr;

    fn mock_iface(name: &str, ip: Ipv4Addr) -> NetworkInterface {
        NetworkInterface {
            name: name.to_string(),
            addr: vec![Addr::V4(V4IfAddr {
                ip,
                broadcast: None,
                netmask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            })],
            mac_addr: None,
            index: 1,
            internal: false,
        }
    }

    fn base_config() -> EbpfConfig {
        EbpfConfig {
            lan_interface: vec![],
            wan_interface: None,
            tproxy_port: 12345,
            auto_direct_offload: false,
            routing_mark: None,
            proxy_local: true,
            rules: StaticRules::default(),
        }
    }

    #[test]
    fn ipv4_default_route_ignores_split_default_down_and_tunnels() {
        let table = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wg0\t00000000\t00000000\t0001\t0\t0\t10\t00000080\t0\t0\t0
eth0\t00000000\t0100A8C0\t0000\t0\t0\t20\t00000000\t0\t0\t0
eth1\t00000000\t0101A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0
eth2\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
";
        assert_eq!(parse_ipv4_default_route(table, &[]), Some("eth2".to_string()));
        assert_eq!(
            parse_ipv4_default_route(table, &["eth2".to_string()]),
            Some("eth1".to_string())
        );
    }

    #[test]
    fn ipv6_default_route_requires_up_and_excludes_reject() {
        let table = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000010 00000000 00000000 00000201 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000020 00000000 00000000 00000000 eth1
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000030 00000000 00000000 00000003 wg0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000040 00000000 00000000 00000003 eth2
";
        assert_eq!(parse_ipv6_default_route(table, &[]), Some("eth2".to_string()));
    }

    #[test]
    fn resolve_deduplicates_lan_rejects_internal_ifaces_and_collects_local_ips() {
        let ifaces = vec![
            mock_iface("br-lan", Ipv4Addr::new(192, 168, 1, 1)),
            mock_iface("eth0", Ipv4Addr::new(203, 0, 113, 5)),
        ];
        let mut cfg = base_config();
        cfg.lan_interface = vec!["br-lan".into(), "br-lan".into()];
        cfg.wan_interface = Some("eth0".into());
        let resolved = Interfaces::resolve_from_snapshot(&mut cfg, &ifaces, None, None).unwrap();
        assert_eq!(resolved.lan, vec!["br-lan"]);
        assert_eq!(resolved.wan.as_deref(), Some("eth0"));
        assert_eq!(resolved.local_ips.len(), 2);
        assert_eq!(cfg.rules.bypass_dst_ips, resolved.local_ips);

        for forbidden in ["dae0", "dae0peer", "lo"] {
            let mut bad_lan = base_config();
            bad_lan.lan_interface = vec![forbidden.into()];
            assert!(Interfaces::resolve_from_snapshot(&mut bad_lan, &ifaces, None, None).is_err());

            let mut bad_wan = base_config();
            bad_wan.wan_interface = Some(forbidden.into());
            assert!(Interfaces::resolve_from_snapshot(&mut bad_wan, &ifaces, None, None).is_err());
        }
    }
}
