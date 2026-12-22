use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use crate::{
    app::net::OutboundInterface,
    proxy::utils::{
        HandshakeMetrics, is_local_bind_conflict, new_tcp_stream_with_metrics,
    },
};

pub const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(2500);

#[derive(Debug, Clone, Copy)]
pub enum ProbeOutcome {
    Connected(HandshakeMetrics),
    BindConflict,
    Timeout,
    Failed,
}

/// Execute a single short TCP handshake probe bound to `local_port`, capture
/// handshake RTT & retransmit status, then cleanly close the connection
/// without sending any application payload.
pub async fn probe_tcp_port(
    dst_addr: SocketAddr,
    local_ip: Option<IpAddr>,
    local_port: u16,
    iface: Option<&Arc<OutboundInterface>>,
    disable_ipv6_autoflowlabel: bool,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> ProbeOutcome {
    let bind_ip = local_ip.unwrap_or_else(|| match dst_addr {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    });
    let local_addr = SocketAddr::new(bind_ip, local_port);

    match new_tcp_stream_with_metrics(
        dst_addr,
        Some(local_addr),
        iface.map(Arc::as_ref),
        false,
        PROBE_CONNECT_TIMEOUT,
        disable_ipv6_autoflowlabel,
        #[cfg(target_os = "linux")]
        so_mark,
    )
    .await
    {
        Ok((stream, metrics)) => {
            drop(stream);
            match metrics {
                Some(m) if m.rtt_ms > 0.0 => ProbeOutcome::Connected(m),
                _ => ProbeOutcome::Failed,
            }
        }
        Err(err) => classify_probe_error(&err),
    }
}

pub(super) fn classify_probe_error(err: &io::Error) -> ProbeOutcome {
    if is_local_bind_conflict(err) {
        ProbeOutcome::BindConflict
    } else if err.kind() == io::ErrorKind::TimedOut {
        ProbeOutcome::Timeout
    } else {
        ProbeOutcome::Failed
    }
}
