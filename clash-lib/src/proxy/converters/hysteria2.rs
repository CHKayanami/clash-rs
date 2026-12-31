use crate::{
    config::internal::proxy::{Hysteria2Obfs, OutboundHysteria2},
    proxy::hysteria2::{self, GeckoObfs, Handler, HystOption, SalamanderObfs},
    session::SocksAddr,
};
use std::{
    num::{NonZeroU16, ParseIntError},
    ops::RangeInclusive,
};

#[derive(Clone)]
pub struct PortGenerator {
    // must have a default port
    pub default: u16,
    ports: Vec<u16>,
    range: Vec<RangeInclusive<u16>>,
}

impl PortGenerator {
    pub fn new(port: u16) -> Self {
        PortGenerator {
            default: port,
            ports: vec![],
            range: vec![],
        }
    }

    pub fn add_single(&mut self, port: u16) {
        self.ports.push(port);
    }

    fn add_range(&mut self, start: u16, end: u16) {
        if start <= end {
            self.range.push(start..=end);
        }
    }

    pub fn has_hopping(&self) -> bool {
        !self.ports.is_empty() || !self.range.is_empty()
    }

    pub fn total_candidates(&self) -> usize {
        if !self.has_hopping() {
            1
        } else {
            self.ports.len()
                + self
                    .range
                    .iter()
                    .map(|r| (r.end() - r.start() + 1) as usize)
                    .sum::<usize>()
        }
    }

    pub fn get(&self) -> u16 {
        if !self.has_hopping() {
            return self.default;
        }

        let total = self.total_candidates();
        let idx = rand::random_range(0..total);
        if idx < self.ports.len() {
            return self.ports[idx];
        }

        let mut offset = idx - self.ports.len();
        for r in &self.range {
            let len = (r.end() - r.start() + 1) as usize;
            if offset < len {
                return r.start() + (offset as u16);
            }
            offset -= len;
        }

        self.default
    }

    pub fn get_next_avoiding(&self, current: Option<u16>) -> u16 {
        if self.total_candidates() <= 1 {
            return self.get();
        }

        loop {
            let port = self.get();
            if Some(port) != current {
                return port;
            }
        }
    }

    pub fn parse_ports_str(self, ports: &str) -> Result<Self, ParseIntError> {
        if ports.is_empty() {
            return Ok(self);
        }
        ports
            .split(',')
            .map(|s| s.trim())
            .try_fold(self, |mut acc, ports| {
                let x: Result<_, ParseIntError> = ports
                    .parse::<u16>()
                    .map(|p| acc.add_single(p))
                    .or_else(|e| {
                        let mut iter = ports.split('-');
                        let start = iter.next().ok_or(e.clone())?;
                        let end = iter.next().ok_or(e)?;
                        let start = start.parse::<NonZeroU16>()?;
                        let end = end.parse::<NonZeroU16>()?;
                        acc.add_range(start.get(), end.get());
                        Ok(())
                    })
                    .map(|_| acc);
                x
            })
    }
}

impl TryFrom<OutboundHysteria2> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundHysteria2) -> Result<Self, Self::Error> {
        let addr = SocksAddr::try_from((value.server, value.port))?;

        if !matches!(value.obfs, Some(Hysteria2Obfs::Gecko))
            && (value.obfs_min_packet_size.unwrap_or_default() != 0
                || value.obfs_max_packet_size.unwrap_or_default() != 0)
        {
            return Err(crate::Error::InvalidConfig(
                "hysteria2 obfs packet sizes require Gecko".into(),
            ));
        }
        let obfs = match (value.obfs, value.obfs_password.as_ref()) {
            (Some(obfs), Some(passwd)) => match obfs {
                Hysteria2Obfs::Gecko => Some(hysteria2::Obfs::Gecko(
                    GeckoObfs::new(
                        passwd.as_bytes().to_vec(),
                        value.obfs_min_packet_size,
                        value.obfs_max_packet_size,
                    )?,
                )),
                Hysteria2Obfs::Salamander => {
                    Some(hysteria2::Obfs::Salamander(SalamanderObfs {
                        key: passwd.to_owned().into(),
                    }))
                }
            },
            (Some(_), None) => {
                return Err(crate::Error::InvalidConfig(
                    "hysteria2 found obfs enable, but obfs password is none"
                        .to_owned(),
                ));
            }
            _ => None,
        };

        let ports_gen = if let Some(ports) = value.ports {
            Some(
                PortGenerator::new(value.port)
                    .parse_ports_str(&ports)
                    .map_err(|e| {
                        crate::Error::InvalidConfig(format!(
                            "hysteria2 parse ports error: {e:?}, ports: {ports:?}"
                        ))
                    })?,
            )
        } else {
            None
        };
        let opts = HystOption {
            name: value.name,
            sni: value.sni.or(addr.domain().map(|s| s.to_owned())),
            addr,
            alpn: value.alpn.unwrap_or_default(),
            ca: value.ca.map(|s| s.into()),
            fingerprint: value.fingerprint,
            skip_cert_verify: value.skip_cert_verify,
            passwd: value.password,
            ports: ports_gen,
            obfs,
            up_down: match (value.up, value.down) {
                (None, None) => None,
                (up, down) => Some((
                    up.unwrap_or(0).saturating_mul(125_000),
                    down.unwrap_or(0).saturating_mul(125_000),
                )),
            },
            ca_str: value.ca_str,
            udp_mtu: value.udp_mtu,
            disable_mtu_discovery: value.disable_mtu_discovery.unwrap_or(false),
            max_stream_receive_window: value.max_stream_receive_window,
            max_connection_receive_window: value.max_connection_receive_window,
            tls_cert: value.tls_cert,
            tls_key: value.tls_key,
        };

        Ok(Handler::new(opts)?)
    }
}

impl std::str::FromStr for OutboundHysteria2 {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let url = url::Url::parse(s).map_err(|e| {
            crate::Error::InvalidConfig(format!("invalid hysteria2 URL: {e}"))
        })?;

        if url.scheme() != "hysteria2" && url.scheme() != "hy2" {
            return Err(crate::Error::InvalidConfig(format!(
                "invalid scheme for hysteria2: {}",
                url.scheme()
            )));
        }

        let password = if let Some(p) = url.password() {
            p.to_string()
        } else if !url.username().is_empty() {
            url.username().to_string()
        } else {
            return Err(crate::Error::InvalidConfig(
                "hysteria2 URL missing password".to_string(),
            ));
        };

        let server = url
            .host_str()
            .ok_or_else(|| {
                crate::Error::InvalidConfig("hysteria2 URL missing host".to_string())
            })?
            .to_string();

        let port = url.port().unwrap_or(443);
        let name = url
            .fragment()
            .filter(|f| !f.is_empty())
            .unwrap_or("hysteria2")
            .to_string();

        let mut outbound = OutboundHysteria2 {
            name,
            server,
            port,
            password,
            ..Default::default()
        };

        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "alpn" => {
                    outbound.alpn =
                        Some(v.split(',').map(|s| s.trim().to_string()).collect());
                }
                "insecure" | "allowInsecure" | "skip-cert-verify" => {
                    outbound.skip_cert_verify =
                        v == "1" || v.eq_ignore_ascii_case("true");
                }
                "pinSHA256" | "fingerprint" => {
                    outbound.fingerprint = Some(v.to_string());
                }
                "sni" | "peer" => {
                    outbound.sni = Some(v.to_string());
                }
                "obfs" => {
                    if v.eq_ignore_ascii_case("salamander") {
                        outbound.obfs = Some(Hysteria2Obfs::Salamander);
                    } else if v.eq_ignore_ascii_case("gecko") {
                        outbound.obfs = Some(Hysteria2Obfs::Gecko);
                    } else if !v.is_empty() {
                        return Err(crate::Error::InvalidConfig(
                            "unsupported hysteria2 obfs type".into(),
                        ));
                    }
                }
                "obfs-min-packet-size" | "obfs-max-packet-size"
                | "obfs_min_packet_size" | "obfs_max_packet_size" => {
                    let size = v.parse().map_err(|_| {
                        crate::Error::InvalidConfig(format!("invalid hysteria2 {k}"))
                    })?;
                    if matches!(k.as_ref(), "obfs-min-packet-size" | "obfs_min_packet_size") {
                        outbound.obfs_min_packet_size = Some(size);
                    } else {
                        outbound.obfs_max_packet_size = Some(size);
                    }
                }
                "obfs-password" | "obfs_password" => {
                    outbound.obfs_password = Some(v.to_string());
                }
                "ports" => {
                    outbound.ports = Some(v.to_string());
                }
                "up" | "up_mbps" => {
                    outbound.up = v.parse().ok();
                }
                "down" | "down_mbps" => {
                    outbound.down = v.parse().ok();
                }
                "max-stream-receive-window" => {
                    outbound.max_stream_receive_window = Some(v.parse().map_err(|_| {
                        crate::Error::InvalidConfig(
                            "invalid hysteria2 max-stream-receive-window".into(),
                        )
                    })?);
                }
                "max-connection-receive-window" => {
                    outbound.max_connection_receive_window = Some(v.parse().map_err(|_| {
                        crate::Error::InvalidConfig(
                            "invalid hysteria2 max-connection-receive-window".into(),
                        )
                    })?);
                }
                _ => {}
            }
        }

        Ok(outbound)
    }
}

impl TryFrom<&str> for OutboundHysteria2 {
    type Error = crate::Error;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl Handler {
    #[allow(dead_code)]
    pub fn try_from_url(url: &str) -> Result<Self, crate::Error> {
        let outbound: OutboundHysteria2 = url.parse()?;
        Self::try_from(outbound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::OutboundHandler;

    #[test]
    fn test_port_gen() {
        let p = PortGenerator::new(1000).parse_ports_str("").unwrap();
        assert!(!p.has_hopping());
        assert_eq!(p.get(), 1000);
        assert_eq!(p.get_next_avoiding(Some(1000)), 1000);

        let p = p.parse_ports_str("1001,1002,1003, 5000-5001").unwrap();
        assert!(p.has_hopping());
        assert_eq!(p.total_candidates(), 5);

        let mut prev = p.get();
        for _ in 0..100 {
            let next = p.get_next_avoiding(Some(prev));
            assert_ne!(next, prev);
            assert!(
                next == 1001 || next == 1002 || next == 1003 || next == 5000 || next == 5001
            );
            prev = next;
        }
    }

    #[test]
    fn test_hysteria2_url_parse() {
        crate::tests::initialize();
        let url_str = "hysteria2://51e322ae-88ad-42c6-960a-0309448b88e2@example.com:60747?alpn=h3&insecure=1&allowInsecure=1&pinSHA256=A400A045BC82C4EDCB82D2DA0508EDC3351A5C4EFCB71DAA72C2A877D1B92C7C&max-stream-receive-window=16777216&max-connection-receive-window=33554432";
        let outbound: OutboundHysteria2 =
            url_str.parse().expect("failed to parse hysteria2 url");
        assert_eq!(outbound.server, "example.com");
        assert_eq!(outbound.port, 60747);
        assert_eq!(outbound.password, "51e322ae-88ad-42c6-960a-0309448b88e2");
        assert_eq!(outbound.alpn.as_deref(), Some(&["h3".to_string()][..]));
        assert!(outbound.skip_cert_verify);
        assert_eq!(outbound.max_stream_receive_window, Some(16 * 1024 * 1024));
        assert_eq!(outbound.max_connection_receive_window, Some(32 * 1024 * 1024));
        assert_eq!(
            outbound.fingerprint.as_deref(),
            Some("A400A045BC82C4EDCB82D2DA0508EDC3351A5C4EFCB71DAA72C2A877D1B92C7C")
        );

        let handler = Handler::try_from(outbound)
            .expect("failed to build handler from outbound");
        assert_eq!(handler.name(), "hysteria2");
    }

    #[test]
    fn test_hysteria2_bandwidth_parsing() {
        crate::tests::initialize();
        // 双向配置：up 100 Mbps, down 200 Mbps -> 12_500_000, 25_000_000 Bytes/s
        let ob = OutboundHysteria2 {
            name: "test".into(),
            server: "1.1.1.1".into(),
            port: 443,
            password: "pw".into(),
            up: Some(100),
            down: Some(200),
            ..Default::default()
        };
        let h = Handler::try_from(ob).unwrap();
        // 验证 handler 的 up_down
        assert_eq!(h.opts().up_down, Some((12_500_000, 25_000_000)));

        // 单向配置：仅配置 up
        let ob_up_only = OutboundHysteria2 {
            name: "test".into(),
            server: "1.1.1.1".into(),
            port: 443,
            password: "pw".into(),
            up: Some(50),
            down: None,
            ..Default::default()
        };
        let h_up = Handler::try_from(ob_up_only).unwrap();
        assert_eq!(h_up.opts().up_down, Some((6_250_000, 0)));

        // 单向配置：仅配置 down
        let ob_down_only = OutboundHysteria2 {
            name: "test".into(),
            server: "1.1.1.1".into(),
            port: 443,
            password: "pw".into(),
            up: None,
            down: Some(80),
            ..Default::default()
        };
        let h_down = Handler::try_from(ob_down_only).unwrap();
        assert_eq!(h_down.opts().up_down, Some((0, 10_000_000)));

        // 未配置
        let ob_none = OutboundHysteria2 {
            name: "test".into(),
            server: "1.1.1.1".into(),
            port: 443,
            password: "pw".into(),
            ..Default::default()
        };
        let h_none = Handler::try_from(ob_none).unwrap();
        assert_eq!(h_none.opts().up_down, None);
    }

    #[test]
    fn test_hysteria2_receive_windows() {
        crate::tests::initialize();
        let outbound = OutboundHysteria2 {
            name: "test".into(),
            server: "1.1.1.1".into(),
            port: 443,
            password: "pw".into(),
            max_stream_receive_window: Some(16 * 1024 * 1024),
            max_connection_receive_window: Some(32 * 1024 * 1024),
            ..Default::default()
        };
        let handler = Handler::try_from(outbound.clone()).unwrap();
        assert_eq!(handler.opts().max_stream_receive_window, Some(16 * 1024 * 1024));
        assert_eq!(handler.opts().max_connection_receive_window, Some(32 * 1024 * 1024));

        let invalid = OutboundHysteria2 {
            max_connection_receive_window: Some(u64::MAX),
            ..outbound
        };
        assert!(Handler::try_from(invalid)
            .unwrap_err()
            .to_string()
            .contains("max-connection-receive-window"));
    }
}
