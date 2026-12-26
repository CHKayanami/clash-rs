use std::{collections::HashMap, net::IpAddr};
use clash_ebpf::bypass;
use ipnet::IpNet;
use tracing::warn;

use crate::app::router::ThreadSafeRuleProvider;

pub fn is_reserved_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => bypass::dst_v4(v4.octets(), 32),
        IpAddr::V6(v6) => bypass::dst_v6(&v6.octets(), 128),
    }
}

/// Expand providers once. The loader aggregates after adding interface addresses.
pub fn resolve_ip_cidrs(
    entries: &[String],
    rule_providers: &HashMap<String, ThreadSafeRuleProvider>,
) -> Vec<IpNet> {
    let mut nets = Vec::new();
    for item in entries {
        let s = item.trim();
        if s.is_empty() { continue; }
        if let Some((kind, name)) = s.split_once(':')
            && (kind.eq_ignore_ascii_case("rule-set") || kind.eq_ignore_ascii_case("ruleset"))
        {
            let name = name.trim();
            if let Some(provider) = rule_providers.get(name) {
                nets.extend(provider.get_ip_cidrs());
            } else {
                warn!("eBPF rule provider '{name}' not found");
            }
        } else if let Ok(net) = s.parse::<IpNet>() {
            nets.push(net);
        } else if let Ok(ip) = s.parse::<IpAddr>() {
            nets.push(ip.into());
        } else {
            warn!("invalid eBPF IP/CIDR or ruleset entry: '{s}'");
        }
    }
    nets
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use crate::app::remote_content_manager::providers::{
        rule_provider::{CidrTrie, RuleProviderImpl, RuleSetBehavior, RuleSetFormat},
        Provider,
    };

    #[tokio::test]
    async fn test_resolve_with_rule_provider() {
        let mut providers = HashMap::new();

        let rp_direct = Arc::new(RuleProviderImpl::new(
            "direct-ips".to_string(),
            RuleSetBehavior::Ipcidr,
            RuleSetFormat::Text,
            None,
            None,
            Default::default(),
            Some(vec![
                "192.168.1.0/24".to_string(),
                "192.168.1.100/32".to_string(),
                "10.0.0.0/24".to_string(),
                "10.0.1.0/24".to_string(),
                "fe80::/10".to_string(),
            ]),
        ));
        let _ = rp_direct.initialize().await;
        providers.insert(
            "direct-ips".to_string(),
            rp_direct as ThreadSafeRuleProvider,
        );

        let input = vec![
            "10.0.2.0/24".to_string(),
            "10.0.3.0/24".to_string(),
            "rule-set:direct-ips".to_string(),
            "1.1.1.1".to_string(),
            "::1".to_string(),
        ];

        let result = resolve_ip_cidrs(&input, &providers);
        for net in ["10.0.2.0/24", "192.168.1.0/24", "1.1.1.1/32", "::1/128", "fe80::/10"] {
            assert!(result.contains(&net.parse().unwrap()));
        }
    }

    #[tokio::test]
    async fn test_resolve_missing_provider() {
        let providers = HashMap::new();
        let input = vec![
            "rule-set:non-existent".to_string(),
            "192.168.0.1".to_string(),
        ];

        let result = resolve_ip_cidrs(&input, &providers);
        assert_eq!(result, vec!["192.168.0.1/32".parse::<IpNet>().unwrap()]);
    }

    #[test]
    fn test_bypass_dst_trie_filtering() {
        let mut trie = CidrTrie::new();
        trie.insert("192.168.1.0/24");
        trie.insert("10.0.0.0/8");
        trie.insert("fe80::/10");

        let ip_in_1: IpAddr = "192.168.1.50".parse().unwrap();
        let ip_in_2: IpAddr = "10.20.30.40".parse().unwrap();
        let ip_in_3: IpAddr = "fe80::1".parse().unwrap();
        let ip_out_1: IpAddr = "1.1.1.1".parse().unwrap();
        let ip_out_2: IpAddr = "192.168.2.1".parse().unwrap();

        assert!(trie.contains(ip_in_1));
        assert!(trie.contains(ip_in_2));
        assert!(trie.contains(ip_in_3));
        assert!(!trie.contains(ip_out_1));
        assert!(!trie.contains(ip_out_2));
    }
}
