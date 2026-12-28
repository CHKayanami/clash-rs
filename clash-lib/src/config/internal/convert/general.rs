use std::net::IpAddr;

use crate::{
    app::net::Interface,
    config::{
        config::{Controller, General},
        def,
    },
};

pub(super) fn convert(c: &def::Config) -> Result<General, crate::Error> {
    Ok(General {
        tcp_keepalive: def::TcpKeepaliveConfig {
            disable_keep_alive: c.disable_keep_alive,
            keep_alive_idle: c.keep_alive_idle,
            keep_alive_interval: c.keep_alive_interval,
        },
        controller: Controller {
            external_controller: c.external_controller.clone(),
            external_ui: c.external_ui.clone(),
            external_ui_download_url: c.external_ui_url.clone(),
            secret: c.secret.clone(),
            cors_allow_origins: c
                .cors_allow_origins
                .clone()
                .or_else(|| Some(vec!["*".to_string()])),
            external_controller_ipc: c.external_controller_ipc.clone(),
        },
        mode: c.mode,
        log_level: c.log_level,
        quic: c.quic,
        interface: c.interface.as_ref().map(|iface| {
            if let Ok(addr) = iface.parse::<IpAddr>() {
                Interface::IpAddr(addr)
            } else {
                Interface::Name(iface.to_string())
            }
        }),
        routing_mask: c.routing_mark,
        mmdb: c.mmdb.to_owned(),
        mmdb_download_url: c.mmdb_download_url.to_owned(),
        asn_mmdb: c.asn_mmdb.to_owned(),
        asn_mmdb_download_url: c.asn_mmdb_download_url.to_owned(),
        geosite: c.geosite.to_owned(),
        geosite_download_url: c.geosite_download_url.to_owned(),
    })
}
