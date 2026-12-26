use clash_ebpf_common::{DaeParam, bypass};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::StaticRules;
use std::mem::take;

#[derive(Default)]
pub(super) struct StaticBypass {
    pub source_ports: Vec<u16>,
    pub dest_ports: Vec<u16>,
    pub source_v4: Vec<Ipv4Net>,
    pub source_v6: Vec<Ipv6Net>,
    pub dest_v4: Vec<Ipv4Net>,
    pub dest_v6: Vec<Ipv6Net>,
}

impl StaticBypass {
    pub fn new(rules: &mut StaticRules, tproxy: u16) -> Self {
        let (source_v4, source_v6) = networks(take(&mut rules.bypass_src_ips));
        let (mut dest_v4, mut dest_v6) = networks(take(&mut rules.bypass_dst_ips));
        dest_v4.retain(|n| !bypass::dst_v4(n.network().octets(), n.prefix_len()));
        dest_v6.retain(|n| !bypass::dst_v6(&n.network().octets(), n.prefix_len()));
        rules.bypass_src_ports.retain(|&p| !bypass::src_port(p, tproxy));
        rules.bypass_dst_ports.retain(|&p| !bypass::dst_port(p, tproxy));
        Self {
            source_ports: unique(take(&mut rules.bypass_src_ports)),
            dest_ports: unique(take(&mut rules.bypass_dst_ports)),
            source_v4, source_v6, dest_v4, dest_v6,
        }
    }

    pub fn skip_mask(&self) -> u8 {
        let mut mask = 0;
        if self.source_ports.is_empty() { mask |= DaeParam::SRC_PORTS; }
        if self.dest_ports.is_empty() { mask |= DaeParam::DST_PORTS; }
        if self.source_v4.is_empty() { mask |= DaeParam::SRC_V4; }
        if self.source_v6.is_empty() { mask |= DaeParam::SRC_V6; }
        if self.dest_v4.is_empty() { mask |= DaeParam::DST_V4; }
        if self.dest_v6.is_empty() { mask |= DaeParam::DST_V6; }
        mask
    }

    pub fn map_capacities(&self) -> Result<[(&'static str, u32); 6], String> {
        let counts = [
            ("BYPASS_SRC_PORTS", self.source_ports.len()),
            ("BYPASS_DST_PORTS", self.dest_ports.len()),
            ("BYPASS_SRC_IPS", self.source_v4.len()),
            ("BYPASS_SRC_IP6S", self.source_v6.len()),
            ("BYPASS_DST_IPS", self.dest_v4.len()),
            ("BYPASS_DST_IP6S", self.dest_v6.len()),
        ];
        let mut capacities = [("", 1); 6];
        for (slot, (name, count)) in capacities.iter_mut().zip(counts) {
            *slot = (name, map_capacity(name, count)?);
        }
        Ok(capacities)
    }
}

pub(super) fn map_capacity(name: &str, count: usize) -> Result<u32, String> {
    u32::try_from(count.max(1))
        .map_err(|_| format!("static map '{name}' entry count exceeds u32: {count}"))
}

pub(super) fn networks(entries: Vec<IpNet>) -> (Vec<Ipv4Net>, Vec<Ipv6Net>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for net in entries {
        match net {
            IpNet::V4(net) => v4.push(net),
            IpNet::V6(net) => v6.push(net),
        }
    }
    (Ipv4Net::aggregate(&v4), Ipv6Net::aggregate(&v6))
}

pub(super) fn unique<T: Ord>(mut keys: Vec<T>) -> Vec<T> {
    keys.sort_unstable();
    keys.dedup();
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_rules_need_no_static_lookup() {
        let mut rules = StaticRules {
            bypass_src_ports: vec![22, 53, 67, 68, 123, 5353, 12345],
            bypass_dst_ports: vec![22, 67, 68, 5353, 12345],
            bypass_dst_ips: ["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
                "224.0.0.0/4", "255.255.255.255/32", "::/128", "::1/128",
                "fe80::/10", "ff00::/8"].map(|s| s.parse().unwrap()).into(),
            ..StaticRules::default()
        };
        let bypass = StaticBypass::new(&mut rules, 12345);
        assert_eq!(bypass.skip_mask(), DaeParam::SRC_PORTS | DaeParam::DST_PORTS
            | DaeParam::SRC_V4 | DaeParam::SRC_V6 | DaeParam::DST_V4 | DaeParam::DST_V6);
        assert!(bypass.map_capacities().unwrap().iter().all(|&(_, size)| size == 1));
    }

    #[test]
    fn wider_prefixes_and_source_rules_are_preserved() {
        let mut rules = StaticRules {
            bypass_src_ports: vec![80, 80, 22],
            bypass_dst_ports: vec![53, 123, 53],
            bypass_src_ips: vec!["127.0.0.0/8".parse().unwrap()],
            bypass_dst_ips: ["224.0.0.0/3", "fe80::/9", "10.0.0.0/24",
                "10.0.1.1/24", "10.0.0.1/32"].map(|s| s.parse().unwrap()).into(),
            ..StaticRules::default()
        };
        let b = StaticBypass::new(&mut rules, 12345);
        assert_eq!(b.skip_mask(), DaeParam::SRC_V6);
        assert_eq!(b.source_ports, [80]);
        assert_eq!(b.dest_ports, [53, 123]);
        assert!(b.dest_v4.contains(&"10.0.0.0/23".parse().unwrap()));
        assert!(b.dest_v4.contains(&"224.0.0.0/3".parse().unwrap()));
        assert_eq!(b.dest_v6, ["fe80::/9".parse::<Ipv6Net>().unwrap()]);
    }

    #[test]
    fn capacity_overflow_is_an_error() {
        assert_eq!(map_capacity("empty", 0).unwrap(), 1);
        if let Some(count) = (u32::MAX as usize).checked_add(1) {
            assert!(map_capacity("overflow", count).is_err());
        }
    }
}
