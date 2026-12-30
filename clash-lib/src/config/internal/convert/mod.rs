use std::collections::HashMap;

use serde::{Deserialize, de::value::MapDeserializer};
use yaml_serde::Value;
use tracing::warn;

use crate::{
    Error,
    common::auth,
    config::{
        def,
        internal::{
            proxy::{OutboundProxy, PROXY_DIRECT, PROXY_REJECT},
            rule::RuleType,
        },
        proxy::{OutboundDirect, OutboundProxyProtocol, OutboundReject},
    },
};

mod general;
mod listener;
mod proxy_group;
mod rule_provider;
mod sniffer;
mod tun;

use super::{
    config::{self, Profile},
    tun::DEFAULT_SO_MARK,
    proxy::{OutboundGroupProtocol, map_serde_error},
};

impl TryFrom<def::Config> for config::Config {
    type Error = Error;

    fn try_from(value: def::Config) -> Result<Self, Self::Error> {
        convert(value)
    }
}

pub(super) fn convert(mut c: def::Config) -> Result<config::Config, Error> {
    tun::validate_address_sets(c.tun.as_ref(), c.rule_provider.as_ref())?;
    let mut proxy_names =
        vec![String::from(PROXY_DIRECT), String::from(PROXY_REJECT)];

    if c.allow_lan.unwrap_or_default() && c.bind_address.is_localhost() {
        warn!(
            "allow-lan is set to true, but bind-address is set to localhost. This \
             will not allow any connections from the local network."
        );
    }
    let ebpf_enabled = c.ebpf.as_ref().map(|e| e.enable).unwrap_or(false);
    let tun_policy = c.tun.as_ref().is_some_and(|t| {
        t.enable && (t.route_all || [&t.routes, &t.inet4_route_address, &t.inet6_route_address]
            .into_iter().any(|routes| routes.as_ref().is_some_and(|r| !r.is_empty())))
    });

    let conf_routing_mark = c.routing_mark;
    let conf_tun_mark = c.tun.as_ref().and_then(|t| t.so_mark);
    let conf_ebpf_mark = c.ebpf.as_ref().and_then(|e| e.routing_mark);

    if let (Some(rm), Some(tsm)) = (conf_routing_mark, conf_tun_mark) {
        if rm != tsm {
            warn!(
                "routing-mark ({rm}) and tun.so-mark ({tsm}) conflict; overriding tun.so-mark with routing-mark ({rm}) to prevent routing loop"
            );
        }
    }
    if let (Some(rm), Some(erm)) = (conf_routing_mark, conf_ebpf_mark) {
        if rm != erm {
            warn!(
                "routing-mark ({rm}) and ebpf.routing-mark ({erm}) conflict; overriding ebpf.routing-mark with routing-mark ({rm}) to prevent routing loop"
            );
        }
    }
    if let (Some(tsm), Some(erm)) = (conf_tun_mark, conf_ebpf_mark) {
        if tsm != erm && conf_routing_mark.is_none() {
            warn!(
                "tun.so-mark ({tsm}) and ebpf.routing-mark ({erm}) conflict; unifying mark to tun.so-mark ({tsm}) to prevent routing loop"
            );
        }
    }

    let explicit_mark = conf_routing_mark.or(conf_tun_mark).or(conf_ebpf_mark);

    // Automatic marks implement Linux policy routing. Other platforms bind
    // outbound sockets to an interface instead and must not inherit SO_MARK.
    let default_mark = if !cfg!(target_os = "linux") {
        None
    } else if ebpf_enabled {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            Some(clash_ebpf::DAE_BYPASS_MARK)
        }
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        {
            Some(0x2dae)
        }
    } else if tun_policy {
        Some(DEFAULT_SO_MARK)
    } else {
        None
    };

    let effective_mark = explicit_mark.or(default_mark);
    c.routing_mark = effective_mark;

    if let Some(tun) = &mut c.tun {
        tun.so_mark = effective_mark;
    }
    if let Some(ebpf) = &mut c.ebpf {
        ebpf.routing_mark = effective_mark;
    }
    let dns = (&c).try_into()?;
    let mut tun = tun::convert(c.tun.take())?;
    tun::configure_dns_hijack(&mut tun, &dns)?;
    config::Config {
        general: general::convert(&c)?,
        dns,
        experimental: c.experimental.take(),
        tun,
        ebpf: c.ebpf.take(),
        ecmp: c.ecmp.take().unwrap_or_default(),
        profile: Profile {

            store_selected: c.profile.store_selected,
        },
        sniffer: sniffer::convert(c.sniffer.take())?,
        rules: c
            .rule
            .take()
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(index, rule)| {
                rule.parse::<RuleType>().map_err(|e| {
                    Error::InvalidConfig(format!("invalid rules[{index}] '{rule}': {e}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        rule_providers: rule_provider::convert(c.rule_provider.take()),
        users: c
            .authentication
            .clone()
            .into_iter()
            .map(|u| {
                let mut parts = u.splitn(2, ':');
                let username = parts.next().unwrap().to_string();
                let password = parts.next().unwrap_or("").to_string();
                auth::User::new(username, password)
            })
            .collect(),
        proxies: c.proxy.take().unwrap_or_default().into_iter().try_fold(
            HashMap::from([
                (
                    String::from(PROXY_DIRECT),
                    OutboundProxy::ProxyServer(OutboundProxyProtocol::Direct(
                        OutboundDirect {
                            name: PROXY_DIRECT.to_string(),
                        },
                    )),
                ),
                (
                    String::from(PROXY_REJECT),
                    OutboundProxy::ProxyServer(OutboundProxyProtocol::Reject(
                        OutboundReject {
                            name: PROXY_REJECT.to_string(),
                        },
                    )),
                ),
            ]),
            |mut rv, protocol| {
                let name = protocol.name().to_owned();
                if rv.contains_key(name.as_str()) {
                    return Err(Error::InvalidConfig(format!(
                        "duplicated proxy name: {name}"
                    )));
                }
                proxy_names.push(name.clone());
                rv.insert(name, OutboundProxy::ProxyServer(protocol));
                Ok(rv)
            },
        )?,
        proxy_groups: proxy_group::convert(c.proxy_group.take(), &mut proxy_names)?,
        proxy_names,
        proxy_providers: c
            .proxy_provider
            .take()
            .unwrap_or_default()
            .into_iter()
            .map(|(name, mut provider)| {
                // `name` is `#[serde(skip)]` so it defaults to ""; populate from the
                // map key.
                provider.set_name(name.clone());
                (name, provider)
            })
            .collect(),
        listeners: listener::convert(c.listeners.take(), &c)?,
        inbound_providers: c
            .inbound_provider
            .take()
            .unwrap_or_default()
            .into_iter()
            .map(|(name, mut provider)| {
                provider.set_name(name.clone());
                (name, provider)
            })
            .collect(),
    }
    .validate()
}

impl TryFrom<HashMap<String, Value>> for OutboundGroupProtocol {
    type Error = Error;

    fn try_from(mapping: HashMap<String, Value>) -> Result<Self, Self::Error> {
        let name = mapping
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or(Error::InvalidConfig(
                "missing field `name` in outbound proxy group".to_owned(),
            ))?
            .to_owned();
        OutboundGroupProtocol::deserialize(MapDeserializer::new(mapping.into_iter()))
            .map_err(map_serde_error(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_asn_requires_database_path() {
        let rules = "rules:\n  - DOMAIN-WILDCARD,*.example,DIRECT\n  - IP-ASN,64512,DIRECT";
        let error = convert(yaml_serde::from_str(rules).unwrap()).err().unwrap();
        assert!(error.to_string().contains("asn-mmdb"));

        let yaml = format!("asn-mmdb: test.mmdb\n{rules}");
        let cfg = convert(yaml_serde::from_str(&yaml).unwrap()).unwrap();
        assert_eq!(cfg.rules.len(), 2);
    }

    #[test]
    fn ip_asn_checks_nested_and_embedded_rules() {
        let nested = "AND,((NETWORK,TCP),(NOT,((ip-asn,64512,no-resolve))))";
        let mut cases = vec![format!("rules:\n  - {nested},DIRECT")];
        for source in ["type: inline", "type: file, path: test.yaml",
            "type: http, url: https://example.test/rules"] {
            cases.push(format!(
                "rule-providers:\n  sample: {{{source}, behavior: classical, payload: ['{nested}']}}"
            ));
        }
        for yaml in cases {
            let err = convert(yaml_serde::from_str(&yaml).unwrap()).err().unwrap();
            assert!(err.to_string().contains("asn-mmdb"), "{err}");
            let configured = format!("asn-mmdb: test.mmdb\n{yaml}");
            convert(yaml_serde::from_str(&configured).unwrap()).unwrap();
        }
        let literal = "rules:\n  - NOT,((DOMAIN-REGEX,^IP-ASN,64512$)),DIRECT";
        convert(yaml_serde::from_str(literal).unwrap()).unwrap();
    }

    #[test]
    fn automatic_tun_mark_is_linux_only() {
        for dns in ["dns:\n  enable: true\n  nameserver: [192.0.2.53]\n",
            "dns2:\n  enable: true\n"] {
            let yaml = format!("{dns}tun:\n  enable: true\n  auto-route: true\n");
            let cfg = convert(yaml_serde::from_str(&yaml).unwrap()).unwrap();
            let expected = cfg!(target_os = "linux").then_some(0x162);
            assert_eq!(cfg.general.routing_mask, expected);
            assert_eq!(cfg.tun.so_mark, expected);
            assert_eq!(cfg.dns.fw_mark, expected);
        }
    }

    #[test]
    fn explicit_tun_routes_set_outbound_and_dns_marks() {
        for route in ["routes: [192.0.2.1/32]", "inet4-route-address: [192.0.2.0/24]",
            "inet6-route-address: ['2001:db8::/32']"] {
            let yaml = format!("tun:\n  enable: true\n  {route}\n");
            let cfg = convert(yaml_serde::from_str(&yaml).unwrap()).unwrap();
            let expected = cfg!(target_os = "linux").then_some(0x162);
            assert_eq!(cfg.general.routing_mask, expected);
            assert_eq!(cfg.tun.so_mark, expected);
            assert_eq!(cfg.dns.fw_mark, expected);
        }
    }

    #[test]
    fn disabled_tun_does_not_inject_a_mark() {
        for route in ["auto-route: true", "routes: [192.0.2.1/32]"] {
            let yaml = format!("tun:\n  enable: false\n  {route}\n");
            let cfg = convert(yaml_serde::from_str(&yaml).unwrap()).unwrap();
            assert_eq!(cfg.general.routing_mask, None);
            assert_eq!(cfg.tun.so_mark, None);
            assert_eq!(cfg.dns.fw_mark, None);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn zero_routing_mark_cannot_override_tun_bypass() {
        let yaml = "routing-mark: 0\ntun: {enable: true, auto-route: true}";
        assert!(convert(yaml_serde::from_str(yaml).unwrap()).is_err());
    }

    #[test]
    fn test_mark_conflict_resolution_tun() {
        let yaml = r#"
        routing-mark: 100
        tun:
          enable: true
          so-mark: 200
        "#;
        let def_cfg: def::Config = yaml_serde::from_str(yaml).unwrap();
        let cfg = convert(def_cfg).unwrap();
        assert_eq!(cfg.tun.so_mark, Some(100));
    }

    #[test]
    fn test_mark_conflict_resolution_ebpf() {
        let yaml = r#"
        routing-mark: 100
        ebpf:
          enable: true
          routing-mark: 300
        "#;
        let def_cfg: def::Config = yaml_serde::from_str(yaml).unwrap();
        let cfg = convert(def_cfg).unwrap();
        assert_eq!(cfg.ebpf.as_ref().unwrap().routing_mark, Some(100));
    }
}
