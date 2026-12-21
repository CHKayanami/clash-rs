use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use tracing::{debug, warn};

use crate::app::dns::query::{QType, QueryContext};
use crate::app::dns::response::{RenderedResponse, build_dns_ip_response};
use crate::common::trie::StringTrie;

const HOSTS_TTL: u32 = 3600;

struct HostsEntry {
    ipv4: Arc<[IpAddr]>,
    ipv6: Arc<[IpAddr]>,
}

impl HostsEntry {
    fn from_ips(ips: &[IpAddr]) -> Self {
        let ipv4: Vec<IpAddr> = ips.iter().copied().filter(IpAddr::is_ipv4).collect();
        let ipv6: Vec<IpAddr> = ips.iter().copied().filter(IpAddr::is_ipv6).collect();
        Self {
            ipv4: ipv4.into(),
            ipv6: ipv6.into(),
        }
    }
}

#[derive(Default)]
pub struct HostsSnapshot {
    trie: StringTrie<HostsEntry>,
    has_entries: bool,
}

impl HostsSnapshot {
    pub fn new(
        inline_hosts: &HashMap<String, Vec<IpAddr>>,
        files: &[String],
    ) -> Self {
        let mut trie = StringTrie::new();
        let mut collected: HashMap<String, Vec<IpAddr>> = HashMap::new();
        let mut has_entries = false;

        // 1. 加载外部文件到临时 map
        for file_path in files {
            let path = Path::new(file_path);
            if !path.exists() {
                warn!("hosts file does not exist: {file_path}");
                continue;
            }
            match fs::read_to_string(path) {
                Ok(content) => {
                    parse_hosts_file(&content, &mut collected);
                    debug!("loaded hosts file: {file_path}");
                }
                Err(err) => {
                    warn!("failed to read hosts file {file_path}: {err}");
                }
            }
        }

        // 批量插入外部文件条目
        for (domain, ips) in collected {
            if !ips.is_empty() {
                has_entries |= trie.insert(&domain, Arc::new(HostsEntry::from_ips(&ips)));
            }
        }

        // 2. 加载内联 hosts（内联优先级更高，覆盖外部文件）
        for (domain, ips) in inline_hosts {
            let domain_normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if !domain_normalized.is_empty() && !ips.is_empty() {
                has_entries |= trie.insert(&domain_normalized, Arc::new(HostsEntry::from_ips(ips)));
            }
        }

        Self { trie, has_entries }
    }

    pub fn is_empty(&self) -> bool {
        !self.has_entries
    }

    #[cfg(test)]
    pub fn lookup(&self, domain: &str, ipv6: bool) -> Option<Vec<IpAddr>> {
        let domain_normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let entry = self.trie.search(&domain_normalized)?.get_data()?;
        let mut filtered = Vec::with_capacity(
            entry.ipv4.len() + if ipv6 { entry.ipv6.len() } else { 0 },
        );
        filtered.extend_from_slice(&entry.ipv4);
        if ipv6 {
            filtered.extend_from_slice(&entry.ipv6);
        }

        if filtered.is_empty() {
            None
        } else {
            Some(filtered)
        }
    }

    pub(super) fn make_response(
        &self,
        query: &QueryContext,
        ipv6: bool,
    ) -> Option<RenderedResponse> {
        let domain = query.qdomain()?;
        let qtype = query.qtype()?;
        let entry = self.trie.search(domain)?.get_data()?;

        let matching_ips = match qtype {
            QType::A => &entry.ipv4,
            QType::AAAA if ipv6 => &entry.ipv6,
            _ => return None,
        };

        if matching_ips.is_empty() {
            return None;
        }

        let wire = if query.addresses_only() {
            Vec::new()
        } else {
            build_dns_ip_response(query, matching_ips, HOSTS_TTL)?
        };
        Some(RenderedResponse {
            wire,
            answer_ips: Arc::clone(matching_ips),
        })
    }
}

fn parse_hosts_file(content: &str, map: &mut HashMap<String, Vec<IpAddr>>) {
    for line in content.lines() {
        let line = match line.split_once('#') {
            Some((before, _)) => before.trim(),
            None => line.trim(),
        };
        if line.is_empty() {
            continue;
        }

        let mut parts = line.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };

        for domain in parts {
            let domain_normalized = domain.trim_end_matches('.').to_ascii_lowercase();
            if domain_normalized.is_empty() {
                continue;
            }

            let ips = map.entry(domain_normalized).or_default();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
}
