use crate::app::net::OutboundInterface;
use std::sync::Arc;

use super::transports::TransportPool;
use super::udp::UdpUpstream;
use super::routes::{TransportKey};
use crate::app::dns::ClashResolver;
use crate::app::dns::config::{EdnsClientSubnet, NameServer};
use crate::app::dns::endpoint::{DnsEndpoint, DnsProtocol};

/// Only the connection state used by this upstream's protocol is allocated.
pub enum UpstreamState {
    Udp(UdpUpstream),
    Transport(TransportPool),
}

impl UpstreamState {
    pub(super) fn rebind(&self, previous: Option<&TransportKey>, next: Option<&TransportKey>) {
        match self {
            Self::Udp(pool) => pool.rebind(previous, next),
            Self::Transport(pool) => pool.rebind(previous, next),
        }
    }

    pub(crate) async fn close(&self) {
        match self {
            Self::Udp(udp) => udp.close().await,
            Self::Transport(pool) => pool.close().await,
        }
    }
}

#[derive(Clone)]
pub struct UpstreamEntry {
    pub name: String,
    pub protocol: DnsProtocol,
    pub endpoint: DnsEndpoint,
    pub outbound: Option<String>,
    pub interface: Option<Arc<OutboundInterface>>,
    pub ecs: Option<EdnsClientSubnet>,
    /// Protocol-specific connection state, shared across entry clones.
    pub state: Arc<UpstreamState>,
}

impl UpstreamEntry {
    #[cfg(test)]
    pub(super) fn udp_state(&self) -> anyhow::Result<&UdpUpstream> {
        match self.state.as_ref() {
            UpstreamState::Udp(udp) => Ok(udp),
            UpstreamState::Transport(_) => {
                anyhow::bail!("upstream '{}' is not UDP", self.name)
            }
        }
    }

    pub fn from_nameserver(
        ns: &NameServer,
        bootstrap_resolver: Option<Arc<dyn ClashResolver>>,
    ) -> anyhow::Result<Self> {
        let protocol = ns.net;
        let endpoint = DnsEndpoint::from_nameserver(ns, bootstrap_resolver)?;
        let state = Arc::new(match protocol {
            DnsProtocol::Udp => {
                UpstreamState::Udp(UdpUpstream::new(&endpoint, ns.proxy.clone()))
            }
            _ => UpstreamState::Transport(TransportPool::new()),
        });
        Ok(Self {
            name: ns.to_string(),
            protocol,
            endpoint,
            outbound: ns.proxy.clone(),
            interface: ns.interface.clone(),
            ecs: None,
            state,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::config::DNSNetMode;

    #[test]
    fn explicit_ports_are_preserved_for_every_protocol() {
        for protocol in [
            DNSNetMode::Udp,
            DNSNetMode::Tcp,
            DNSNetMode::Tls,
            DNSNetMode::Https,
            DNSNetMode::Quic,
            DNSNetMode::H3,
        ] {
            for port in [53, 443, 853, 5353] {
                for host in [
                    url::Host::Domain("dns.example".into()),
                    url::Host::Ipv6("::1".parse().unwrap()),
                ] {
                    let ns = NameServer {
                        net: protocol.clone(),
                        host,
                        port,
                        path: Some("/custom".into()),
                        interface: None,
                        proxy: None,
                    };
                    let entry = UpstreamEntry::from_nameserver(&ns, None).unwrap();
                    assert_eq!(entry.endpoint.port, port);
                    assert_eq!(
                        matches!(entry.state.as_ref(), UpstreamState::Udp(_)),
                        matches!(protocol, DNSNetMode::Udp)
                    );
                    let clone = entry.clone();
                    assert!(Arc::ptr_eq(&entry.state, &clone.state));
                    if matches!(protocol, DNSNetMode::Https | DNSNetMode::H3) {
                        assert_eq!(entry.endpoint.path, "/custom");
                    }
                    assert!(!entry.endpoint.host().starts_with('['));
                }
            }
        }
    }
}
