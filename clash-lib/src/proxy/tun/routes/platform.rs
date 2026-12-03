use std::io;

use ipnet::IpNet;
use tracing::{info, warn};

use crate::{
    app::net::{OutboundInterface, get_interface_by_name, get_outbound_interface},
    config::internal::config::TunConfig,
};

#[derive(Default)]
pub(in crate::proxy::tun) struct Routes {
    #[cfg(windows)]
    owned: Vec<(OutboundInterface, IpNet)>,
}

impl Routes {
    pub fn install(cfg: &TunConfig, name: &str) -> io::Result<Self> {
        let mut routes = Self::default();
        routes.apply(cfg, name)?;
        Ok(routes)
    }

    fn apply(&mut self, cfg: &TunConfig, name: &str) -> io::Result<()> {
        if cfg.route_all || !cfg.routes.is_empty() {
            let interface = get_interface_by_name(name).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("tun interface {name} not found"))
            })?;
            if cfg.route_all {
                info!("route_all is enabled, all traffic will be routed through the tun interface");
                for destination in ["0.0.0.0/1", "128.0.0.0/1"] {
                    self.add(&interface, destination.parse().unwrap())?;
                }
                if interface.addr_v6.is_some() {
                    for destination in ["::/1", "8000::/1"] {
                        self.add(&interface, destination.parse().unwrap())?;
                    }
                }

                #[cfg(windows)]
                if cfg.dns_hijack.is_enabled() {
                    warn!("DNS hijack is enabled, setting fake DNS servers for the tun interface");
                    if let Err(error) = super::windows::set_dns_v4(&interface, &["1.1.1.1".parse().unwrap()]) {
                        tracing::error!("failed to set dns: {error}");
                    }
                }
            } else {
                for &destination in &cfg.routes {
                    self.add(&interface, destination)?;
                }
            }
        }
        if !cfg.auto_redirect && !cfg.route_exclude_address.is_empty()
            && let Some(interface) = get_outbound_interface()
        {
            for &destination in &cfg.route_exclude_address {
                if let Err(error) = self.add(&interface, destination) {
                    warn!("failed to add TUN bypass route for {destination}: {error}");
                }
            }
        }
        Ok(())
    }

    fn add(&mut self, interface: &OutboundInterface, destination: IpNet) -> io::Result<()> {
        #[cfg(windows)]
        {
            if super::windows::add_route(interface, &destination)? {
                self.owned.push((interface.clone(), destination));
            }
            Ok(())
        }
        #[cfg(not(windows))]
        super::other::add_route(interface, &destination)
    }

    pub fn close(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        {
            let mut first_error = None;
            self.owned.retain(|(interface, destination)| {
                if let Err(error) = super::windows::delete_route(interface, destination) {
                    first_error.get_or_insert(error);
                    true
                } else { false }
            });
            if let Some(error) = first_error { return Err(error); }
        }
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            warn!("failed to clean up TUN routes: {error}");
        }
    }
}
