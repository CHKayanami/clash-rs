use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use tailscale::Device;

use super::with_timeout;
use crate::{
    app::dns::{ClashResolver, ThreadSafeDNSResolver},
    common::errors::map_io_error,
    config::internal::proxy::TailscaleIpVersion as IpVersion,
    session::SocksAddr,
};

pub(super) trait Tailnet {
    async fn peer(&self, name: &str) -> io::Result<Option<(Ipv4Addr, Ipv6Addr)>>;
    async fn route(&self, ip: IpAddr) -> io::Result<Route>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
    Peer,
    Subnet,
    Missing,
}

impl Tailnet for Device {
    async fn peer(&self, name: &str) -> io::Result<Option<(Ipv4Addr, Ipv6Addr)>> {
        let peer = self.peer_by_name(name).await.map_err(io::Error::other)?;
        Ok(peer.map(|node| {
            let addr = node.tailnet_address;
            (addr.ipv4.addr(), addr.ipv6.addr())
        }))
    }

    async fn route(&self, ip: IpAddr) -> io::Result<Route> {
        let peers = self.peers_with_route(ip).await.map_err(io::Error::other)?;
        let mut result = Route::Missing;
        for peer in peers {
            if peer.tailnet_address.contains(ip) {
                return Ok(Route::Peer);
            }
            // A default route requires explicit exit-node selection.
            if peer.accepted_routes.iter().any(|net| {
                net.prefix_len() != 0 && net.contains(&ip)
            }) {
                result = Route::Subnet;
            }
        }
        Ok(result)
    }
}

pub(super) struct DestinationResolver<T = Device> {
    device: Arc<T>,
    dns: ThreadSafeDNSResolver,
    accept_routes: bool,
}

impl<T: Tailnet> DestinationResolver<T> {
    pub(super) fn new(
        device: Arc<T>,
        dns: ThreadSafeDNSResolver,
        accept_routes: bool,
    ) -> Self {
        Self { device, dns, accept_routes }
    }

    pub(super) async fn resolve(
        &self,
        dst: &SocksAddr,
        version: IpVersion,
    ) -> io::Result<SocketAddr> {
        let lookup = resolve(
            self.device.as_ref(),
            self.dns.as_ref(),
            dst,
            version,
            self.accept_routes,
        );
        with_timeout("destination lookup", lookup).await
    }

    pub(super) async fn udp_target(
        &self,
        dst: &SocksAddr,
        initial: &SocksAddr,
        remote: SocketAddr,
    ) -> io::Result<SocketAddr> {
        if dst == initial || *dst == SocksAddr::Ip(remote) {
            return Ok(remote);
        }
        // A second target must pass the same admission policy and match the bind.
        let version = if remote.is_ipv6() {
            IpVersion::Ipv6
        } else {
            IpVersion::Ipv4
        };
        self.resolve(dst, version).await
    }
}

async fn admit(
    tailnet: &impl Tailnet,
    ip: IpAddr,
    accept_routes: bool,
) -> io::Result<IpAddr> {
    match tailnet.route(ip).await? {
        Route::Peer => Ok(ip),
        Route::Subnet if accept_routes => Ok(ip),
        Route::Subnet => Err(io::Error::new(
            io::ErrorKind::PermissionDenied, "tailscale subnet routes disabled",
        )),
        Route::Missing => Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable, "no tailscale route to destination",
        )),
    }
}

async fn resolve(
    tailnet: &impl Tailnet,
    dns: &dyn ClashResolver,
    dst: &SocksAddr,
    version: IpVersion,
    accept_routes: bool,
) -> io::Result<SocketAddr> {
    let (host, port) = match dst {
        SocksAddr::Domain(host, port) => (host, *port),
        SocksAddr::Ip(addr) => {
            if (version == IpVersion::Ipv4 && addr.is_ipv6())
                || (version == IpVersion::Ipv6 && addr.is_ipv4())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput, "tailscale address family mismatch",
                ));
            }
            admit(tailnet, addr.ip(), accept_routes).await?;
            return Ok(*addr);
        }
    };

    let name = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some((v4, v6)) = tailnet.peer(&name).await? {
        let ip = match version {
            IpVersion::Ipv6 | IpVersion::Ipv6Prefer => IpAddr::V6(v6),
            _ => IpAddr::V4(v4),
        };
        return Ok((ip, port).into());
    }

    let lookup = async |family| {
        let ip = match family {
            IpVersion::Ipv4 => dns.resolve_v4(host, false).await
                .map(|ip| ip.map(IpAddr::V4)),
            IpVersion::Ipv6 => dns.resolve_v6(host, false).await
                .map(|ip| ip.map(IpAddr::V6)),
            _ => dns.resolve(host, false).await,
        }
        .map_err(map_io_error)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no DNS result"))?;
        admit(tailnet, ip, accept_routes).await
    };
    let ip = match version {
        IpVersion::Ipv4Prefer => {
            prefer(lookup(IpVersion::Ipv4), lookup(IpVersion::Ipv6)).await
        }
        IpVersion::Ipv6Prefer => {
            prefer(lookup(IpVersion::Ipv6), lookup(IpVersion::Ipv4)).await
        }
        _ => lookup(version).await,
    }?;
    Ok((ip, port).into())
}

async fn prefer(
    first: impl Future<Output = io::Result<IpAddr>>,
    second: impl Future<Output = io::Result<IpAddr>>,
) -> io::Result<IpAddr> {
    match first.await {
        Ok(ip) => Ok(ip),
        Err(err) => second.await.or(Err(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::{DestinationResolver, IpVersion, Route, Tailnet};
    use crate::{app::dns::MockClashResolver, session::SocksAddr};
    use std::{
        io::{self, ErrorKind},
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        sync::Arc,
    };

    struct TestNet;

    impl Tailnet for TestNet {
        async fn peer(&self, name: &str) -> io::Result<Option<(Ipv4Addr, Ipv6Addr)>> {
            Ok(matches!(name, "nas" | "nas.example.test").then(|| {
                ("100.64.0.1".parse().unwrap(), "fd00::1".parse().unwrap())
            }))
        }

        async fn route(&self, ip: IpAddr) -> io::Result<Route> {
            Ok(match ip.to_string().as_str() {
                "100.64.0.1" | "fd00::1" => Route::Peer,
                "192.0.2.1" => Route::Subnet,
                _ => Route::Missing,
            })
        }
    }

    fn resolver(routes: bool) -> DestinationResolver<TestNet> {
        DestinationResolver::new(
            Arc::new(TestNet), Arc::new(MockClashResolver::new()), routes,
        )
    }

    #[tokio::test]
    async fn tailscale_peer_names_bypass_dns_and_obey_ip_version() {
        let r = resolver(false);
        for host in ["NAS", "nas.example.test."] {
            let dst = SocksAddr::Domain(host.into(), 443);
            for (version, addr) in [
                (IpVersion::Dual, "100.64.0.1:443"),
                (IpVersion::Ipv4, "100.64.0.1:443"),
                (IpVersion::Ipv4Prefer, "100.64.0.1:443"),
                (IpVersion::Ipv6, "[fd00::1]:443"),
                (IpVersion::Ipv6Prefer, "[fd00::1]:443"),
            ] {
                assert_eq!(r.resolve(&dst, version).await.unwrap().to_string(), addr);
            }
        }
    }

    #[tokio::test]
    async fn tailscale_dns_preference_falls_back_to_routable_family() {
        let mut dns = MockClashResolver::new();
        dns.expect_resolve_v4().once()
            .returning(|_, _| Ok(Some("192.0.2.1".parse().unwrap())));
        dns.expect_resolve_v6().once()
            .returning(|_, _| Ok(Some("fd00::1".parse().unwrap())));
        let r = DestinationResolver::new(Arc::new(TestNet), Arc::new(dns), false);
        let dst = SocksAddr::Domain("other.example".into(), 80);
        let result = r.resolve(&dst, IpVersion::Ipv4Prefer).await.unwrap();
        assert_eq!(result.to_string(), "[fd00::1]:80");
    }

    #[tokio::test]
    async fn tailscale_udp_reuses_initial_lookup_and_checks_new_targets() {
        let r = resolver(false);
        let dst = SocksAddr::Domain("cached.example".into(), 53);
        let remote: SocketAddr = "100.64.0.1:53".parse().unwrap();
        assert_eq!(r.udp_target(&dst, &dst, remote).await.unwrap(), remote);
        for (addr, kind) in [
            ("192.0.2.1:53", ErrorKind::PermissionDenied),
            ("[fd00::1]:53", ErrorKind::InvalidInput),
            ("203.0.113.1:53", ErrorKind::NetworkUnreachable),
        ] {
            let next = SocksAddr::Ip(addr.parse().unwrap());
            let err = r.udp_target(&next, &dst, remote).await.unwrap_err();
            assert_eq!(err.kind(), kind);
        }
        let subnet = SocksAddr::Ip("192.0.2.1:53".parse().unwrap());
        assert!(resolver(true).resolve(&subnet, IpVersion::Dual).await.is_ok());
    }
}
