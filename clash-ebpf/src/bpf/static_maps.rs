//! Size and populate static maps from the same normalized keys.
use super::static_bypass::{StaticBypass, map_capacity, networks, unique};
use crate::StaticRules;
use clash_ebpf_common::DaeParam;
use aya::{Ebpf, Pod, maps::{HashMap, LpmTrie, lpm_trie::Key}};
use ipnet::{Ipv4Net, Ipv6Net};
use tracing::warn;

#[derive(Default)]
pub(super) struct StaticMaps {
    pub bypass: StaticBypass,
    source_ports: Vec<u16>,
    pub dest_ports: Vec<u16>,
    source_v4: Vec<Ipv4Net>,
    source_v6: Vec<Ipv6Net>,
    pub dest_v4: Vec<Ipv4Net>,
    pub dest_v6: Vec<Ipv6Net>,
    macs: Vec<[u8; 6]>,
    proxy_processes: Vec<[u8; 16]>,
    bypass_processes: Vec<[u8; 16]>,
    dscps: Vec<u8>,
    fwmarks: Vec<u32>,
}

fn process_keys(names: &[String]) -> Vec<[u8; 16]> {
    // Linux TASK_COMM_LEN is 16 bytes including the trailing NUL terminator,
    // so bpf_get_current_comm writes at most 15 non-NUL bytes.
    const MAX_COMM_BYTES: usize = 15;
    unique(names.iter().map(|name| {
        let mut key = [0; 16];
        let bytes = name.as_bytes();
        if bytes.len() > MAX_COMM_BYTES {
            warn!(
                "eBPF process name '{name}' exceeds Linux comm limit ({MAX_COMM_BYTES} bytes); truncating to match kernel comm"
            );
        }
        let len = bytes.len().min(MAX_COMM_BYTES);
        key[..len].copy_from_slice(&bytes[..len]);
        key
    }).collect())
}

impl StaticMaps {
    pub fn new(mut rules: StaticRules, tproxy: u16) -> Self {
        let bypass = StaticBypass::new(&mut rules, tproxy);
        let (source_v4, source_v6) = networks(rules.proxy_src_ips);
        let (dest_v4, dest_v6) = networks(rules.proxy_dst_ips);
        Self {
            bypass, source_v4, source_v6, dest_v4, dest_v6,
            source_ports: unique(rules.proxy_src_ports),
            dest_ports: unique(rules.proxy_dst_ports),
            macs: unique(rules.proxy_src_macs),
            proxy_processes: process_keys(&rules.proxy_processes),
            bypass_processes: process_keys(&rules.bypass_processes),
            dscps: unique(rules.bypass_dscps),
            fwmarks: unique(rules.bypass_fwmarks),
        }
    }

    pub fn configure(&self, param: &mut DaeParam) {
        param.skip_bypass = self.bypass.skip_mask();
        param.has_proxy_src_ips = (!self.source_v4.is_empty() || !self.source_v6.is_empty()) as u8;
        param.has_proxy_dst_ips = (!self.dest_v4.is_empty() || !self.dest_v6.is_empty()) as u8;
        param.has_proxy_src_macs = !self.macs.is_empty() as u8;
        param.has_proxy_src_ports = !self.source_ports.is_empty() as u8;
        param.has_proxy_dst_ports = !self.dest_ports.is_empty() as u8;
        param.has_proxy_processes = !self.proxy_processes.is_empty() as u8;
        param.has_bypass_processes = !self.bypass_processes.is_empty() as u8;
        param.has_bypass_dscps = !self.dscps.is_empty() as u8;
        param.has_bypass_fwmarks = !self.fwmarks.is_empty() as u8;
    }

    pub fn capacities(&self) -> Result<Vec<(&'static str, u32)>, String> {
        let mut sizes = self.bypass.map_capacities()?.to_vec();
        for (name, count) in [
            ("PROXY_SRC_PORTS", self.source_ports.len()),
            ("PROXY_DST_PORTS", self.dest_ports.len()),
            ("PROXY_SRC_IPS", self.source_v4.len()),
            ("PROXY_SRC_IP6S", self.source_v6.len()),
            ("PROXY_DST_IPS", self.dest_v4.len()),
            ("PROXY_DST_IP6S", self.dest_v6.len()),
            ("PROXY_SRC_MACS", self.macs.len()),
            ("PROXY_PROCESSES", self.proxy_processes.len()),
            ("BYPASS_PROCESSES", self.bypass_processes.len()),
            ("BYPASS_DSCPS", self.dscps.len()),
            ("BYPASS_FWMARKS", self.fwmarks.len()),
        ] {
            sizes.push((name, map_capacity(name, count)?));
        }
        Ok(sizes)
    }

    pub fn populate(&self, bpf: &mut Ebpf) -> Result<(), String> {
        let b = &self.bypass;
        hash(bpf, "BYPASS_SRC_PORTS", &b.source_ports)?;
        hash(bpf, "BYPASS_DST_PORTS", &b.dest_ports)?;
        hash(bpf, "PROXY_SRC_PORTS", &self.source_ports)?;
        hash(bpf, "PROXY_DST_PORTS", &self.dest_ports)?;
        hash(bpf, "PROXY_SRC_MACS", &self.macs)?;
        hash(bpf, "PROXY_PROCESSES", &self.proxy_processes)?;
        hash(bpf, "BYPASS_PROCESSES", &self.bypass_processes)?;
        hash(bpf, "BYPASS_DSCPS", &self.dscps)?;
        hash(bpf, "BYPASS_FWMARKS", &self.fwmarks)?;
        for (name, nets) in [
            ("BYPASS_SRC_IPS", &b.source_v4), ("BYPASS_DST_IPS", &b.dest_v4),
            ("PROXY_SRC_IPS", &self.source_v4), ("PROXY_DST_IPS", &self.dest_v4),
        ] {
            trie(bpf, name, nets.iter().map(|net| {
                Key::new(net.prefix_len().into(), u32::from_ne_bytes(net.network().octets()))
            }))?;
        }
        for (name, nets) in [
            ("BYPASS_SRC_IP6S", &b.source_v6), ("BYPASS_DST_IP6S", &b.dest_v6),
            ("PROXY_SRC_IP6S", &self.source_v6), ("PROXY_DST_IP6S", &self.dest_v6),
        ] {
            trie(bpf, name, nets.iter().map(|net| {
                Key::new(net.prefix_len().into(), net.network().octets())
            }))?;
        }
        Ok(())
    }
}

fn hash<K: Pod>(bpf: &mut Ebpf, name: &str, keys: &[K]) -> Result<(), String> {
    let map = bpf.map_mut(name).ok_or_else(|| format!("missing map '{name}'"))?;
    let mut map = HashMap::<_, K, u8>::try_from(map)
        .map_err(|e| format!("incompatible map '{name}': {e}"))?;
    for (index, key) in keys.iter().enumerate() {
        map.insert(key, &1, 0)
            .map_err(|e| format!("failed to insert {name} entry {index}: {e}"))?;
    }
    Ok(())
}

fn trie<K: Pod>(
    bpf: &mut Ebpf, name: &str, keys: impl Iterator<Item = Key<K>>,
) -> Result<(), String> {
    let map = bpf.map_mut(name).ok_or_else(|| format!("missing map '{name}'"))?;
    let mut map = LpmTrie::<_, K, u8>::try_from(map)
        .map_err(|e| format!("incompatible map '{name}': {e}"))?;
    for (index, key) in keys.enumerate() {
        map.insert(&key, &1, 0)
            .map_err(|e| format!("failed to insert {name} entry {index}: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_follow_normalized_keys_above_previous_limits() {
        let rules = StaticRules {
            proxy_src_ports: (1..=300).collect(),
            proxy_dst_ports: vec![80, 80],
            proxy_dst_ips: (0..1500).map(|i| {
                format!("10.{}.{}.1/32", i / 256, i % 256).parse().unwrap()
            }).collect(),
            proxy_processes: vec!["app".into(), "app".into()],
            bypass_dscps: vec![1, 2, 1],
            bypass_fwmarks: vec![7, 8],
            ..StaticRules::default()
        };
        let maps = StaticMaps::new(rules, 12345);
        let mut param = DaeParam::default();
        maps.configure(&mut param);
        assert_eq!(param.has_proxy_dst_ips, 1);
        assert_eq!(param.has_proxy_src_ips, 0);
        let sizes = maps.capacities().unwrap();
        assert!(sizes.contains(&("PROXY_DST_IPS", 1500)));
        assert!(sizes.contains(&("PROXY_DST_IP6S", 1)));
        assert!(sizes.contains(&("PROXY_SRC_PORTS", 300)));
        assert!(sizes.contains(&("PROXY_DST_PORTS", 1)));
        assert!(sizes.contains(&("PROXY_PROCESSES", 1)));
        assert!(sizes.contains(&("BYPASS_DSCPS", 2)));
        assert!(sizes.contains(&("BYPASS_FWMARKS", 2)));
    }

    #[test]
    fn process_keys_truncate_to_15_bytes_with_nul_terminator() {
        let keys = process_keys(&[
            "systemd-resolved".into(),
            "systemd-resolve".into(),
            "short".into(),
        ]);
        assert_eq!(keys.len(), 2);
        let mut expected_long = [0u8; 16];
        expected_long[..15].copy_from_slice(b"systemd-resolve");
        assert!(keys.contains(&expected_long));
        assert_eq!(expected_long[15], 0);
        let mut expected_short = [0u8; 16];
        expected_short[..5].copy_from_slice(b"short");
        assert!(keys.contains(&expected_short));
    }
}
