use crate::config::{
    config::BindAddress,
    def::{self, Port},
    listener::{CommonInboundOpts, InboundOpts, StaticListeners},
};

pub(super) fn convert(
    raw: Option<Vec<InboundOpts>>,
    c: &def::Config,
) -> Result<StaticListeners, crate::Error> {
    let bind_address = if c.bind_address == BindAddress::default() && c.ipv6 {
        BindAddress::dual_stack()
    } else {
        c.bind_address
    };

    let common = |name: &str, port| CommonInboundOpts {
        name: name.into(),
        listen: bind_address,
        port,
        allow_lan: c.allow_lan.unwrap_or_default(),
        fw_mark: c.routing_mark,
    };
    let mut basic = Vec::new();
    let custom = raw.unwrap_or_default();
    if let Some(Port(port)) = c.port {
        basic.push(InboundOpts::Http {
            common_opts: common("HTTP-IN", port),
        });
    }
    if let Some(Port(port)) = c.socks_port {
        basic.push(InboundOpts::Socks {
            common_opts: common("SOCKS-IN", port),
            udp: true,
        });
    }
    if let Some(Port(port)) = c.mixed_port {
        basic.push(InboundOpts::Mixed {
            common_opts: common("MIXED-IN", port),
            udp: true,
        });
    }
    #[cfg(feature = "redir")]
    if let Some(Port(port)) = c.redir_port {
        basic.push(InboundOpts::Redir {
            common_opts: common("REDIR-IN", port),
        });
    }
    #[cfg(feature = "tproxy")]
    if let Some(Port(port)) = c.tproxy_port {
        basic.push(InboundOpts::TProxy {
            common_opts: common("TPROXY-IN", port),
            udp: true,
        });
    }
    InboundOpts::validate_unique(basic.iter().chain(&custom))?;
    Ok(StaticListeners { basic, custom })
}
