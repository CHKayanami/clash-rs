use crate::config::EbpfConfig;
use crate::redirect_peer;
use crate::listener::{EbpfListener, ListenerError};
use crate::netns::{DaeNs, NetNsError};
use crate::interfaces::Interfaces;
use clash_ebpf_common::{DAE_BYPASS_MARK, DAE_TPROXY_MARK, DaeParam};
use ipnet::IpNet;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::process::id;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::task::spawn_blocking;
use tracing::{Level, debug, enabled, error, info, warn};

use crate::bpf::BpfProgramManager;
use crate::netlink::{
    self, FAM_V4, FAM_V6, NlSock, PROTO_STATIC, ROUTE_LOCAL, ROUTE_UNICAST,
    SCOPE_HOST, SCOPE_LINK, SCOPE_UNIVERSE,
};

const DAENS_HOST_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 1);
const DAENS_PEER_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 2);
const DAENS_HOST_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
const DAENS_PEER_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
const INSTANCE_LOCK_PATH: &str = "/run/clash-rs-ebpf.lock";

fn lock_instance() -> Result<File, EbpfError> {
    let mut file = OpenOptions::new().read(true).write(true).create(true).open(INSTANCE_LOCK_PATH)?;
    // The lock stays open for the entire lifetime of the datapath, including startup.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Err(EbpfError::Bpf("another clash-rs eBPF instance is running".to_string()));
        }
        return Err(error.into());
    }
    file.set_len(0)?;
    writeln!(file, "{}", id())?;
    Ok(file)
}

fn link_already_removed(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENODEV | libc::ENOENT))
}

fn cleanup_stale_links(nl: &mut NlSock) -> io::Result<()> {
    for name in ["dae0", "dae0peer"] {
        let ifindex = match netlink::ifindex_of(name) {
            Ok(ifindex) => ifindex,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        match nl.del_link(ifindex) {
            Ok(()) => info!("Removed stale clash-rs eBPF interface {name}"),
            Err(error) if link_already_removed(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[derive(Error, Debug)]
pub enum EbpfError {
    #[error("NetNS failure: {0}")]
    NetNs(#[from] NetNsError),
    #[error("Listener failure: {0}")]
    Listener(#[from] ListenerError),
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    #[error("eBPF datapath failure: {0}")]
    Bpf(String),
}

struct EbpfRunningState {
    // Drop hooks before the listener, host link and instance lock.
    bpf_manager: BpfProgramManager,
    _listener: Arc<EbpfListener>,
    direct_offload_enabled: bool,
    _host_link: OwnedHostLink,
    _instance_lock: File,
}

struct OwnedHostLink {
    ifindex: u32,
}

impl Drop for OwnedHostLink {
    fn drop(&mut self) {
        if netlink::ifindex_of("dae0").ok() == Some(self.ifindex) {
            if let Ok(mut nl) = NlSock::new() {
                match nl.del_link(self.ifindex) {
                    Ok(()) => {}
                    Err(error) if link_already_removed(&error) => {}
                    Err(error) => warn!("Failed to remove owned dae0 interface: {error}"),
                }
            }
        }
    }
}

fn required_sysctl(key: &str, value: &str) -> io::Result<()> {
    netlink::set_sysctl(key, value)
        .map_err(|e| io::Error::new(e.kind(), format!("set {key}={value}: {e}")))
}

fn ipv6_policy_available(result: io::Result<()>) -> io::Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EAFNOSUPPORT)) => {
            warn!("IPv6 policy routing unavailable ({e}), eBPF will pass IPv6 traffic through");
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

fn configure_peer(host_mac: &[u8; 6]) -> io::Result<([u8; 6], bool)> {
    let mut nl = NlSock::new()?;
    let (lo, _) = nl.get_link("lo")?;
    let (peer, mac) = nl.get_link("dae0peer")?;
    if mac == [0; 6] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "missing dae0peer MAC"));
    }
    // Probe the receiving namespace, independently of host interface defaults.
    let ipv6 = Path::new("/proc/sys/net/ipv6").try_exists()?
        && ipv6_policy_available(nl.add_rule_fwmark(FAM_V6, DAE_TPROXY_MARK, 100))?;
    if ipv6 {
        for key in [
            "net.ipv6.conf.all.disable_ipv6",
            "net.ipv6.conf.lo.disable_ipv6",
            "net.ipv6.conf.dae0peer.disable_ipv6",
        ] {
            required_sysctl(key, "0")?;
        }
    }
    nl.set_link_up(lo, true)?;
    nl.set_link_up(peer, true)?;
    nl.add_rule_fwmark(FAM_V4, DAE_TPROXY_MARK, 100)?;
    for family in [FAM_V4, FAM_V6] {
        if family == FAM_V6 && !ipv6 { continue; }
        nl.add_route(family, 100, ROUTE_LOCAL, SCOPE_HOST, PROTO_STATIC,
            None, None, Some(lo))?;
    }

    let host = DAENS_HOST_IP.octets();
    let addr = DAENS_PEER_IP.octets();
    nl.addr_op(true, peer, FAM_V4, &addr, 32)?;
    nl.add_route(FAM_V4, 254, ROUTE_UNICAST, SCOPE_LINK, PROTO_STATIC,
        Some((&host, 32)), None, Some(peer))?;
    nl.add_route(FAM_V4, 254, ROUTE_UNICAST, SCOPE_UNIVERSE, PROTO_STATIC,
        None, Some(&host), Some(peer))?;
    nl.neigh_replace(peer, FAM_V4, &host, host_mac)?;

    if ipv6 {
        let host = DAENS_HOST_IPV6.octets();
        let addr = DAENS_PEER_IPV6.octets();
        nl.addr_op(true, peer, FAM_V6, &addr, 64)?;
        nl.add_route(FAM_V6, 254, ROUTE_UNICAST, SCOPE_UNIVERSE, PROTO_STATIC,
            None, Some(&host), Some(peer))?;
        nl.neigh_replace(peer, FAM_V6, &host, host_mac)?;
    }
    for (key, val) in [
        ("net.ipv4.conf.all.rp_filter", "0"),
        ("net.ipv4.conf.all.accept_local", "1"),
        ("net.ipv4.conf.all.route_localnet", "1"),
        ("net.ipv4.conf.dae0peer.rp_filter", "0"),
        ("net.ipv4.conf.dae0peer.accept_local", "1"),
        ("net.ipv4.conf.dae0peer.route_localnet", "1"),
        ("net.ipv4.conf.lo.accept_local", "1"),
        ("net.ipv4.conf.lo.route_localnet", "1"),
    ] {
        required_sysctl(key, val)?;
    }
    // Transparent sockets bind independently of the namespace-wide bind default.
    for (key, val) in [
        ("net.ipv4.ip_nonlocal_bind", "1"),
        ("net.ipv6.ip_nonlocal_bind", "1"),
        ("net.ipv6.conf.all.forwarding", "1"),
        ("net.ipv6.conf.dae0peer.forwarding", "1"),
        ("net.ipv6.conf.dae0peer.accept_ra", "0"),
    ] {
        if !ipv6 && key.starts_with("net.ipv6.") { continue; }
        if let Err(e) = netlink::set_sysctl(key, val) {
            debug!("Optional sysctl {key}={val} unavailable: {e}");
        }
    }
    Ok((mac, ipv6))
}

pub struct EbpfManager {
    state: Mutex<Option<EbpfRunningState>>,
    local_ips: Vec<IpNet>,
}

impl EbpfManager {
    /// Initializes the eBPF datapath, veth topology, and transparent listener.
    pub async fn start(config: EbpfConfig) -> Result<(Self, Arc<EbpfListener>), EbpfError> {
        spawn_blocking(move || Self::start_blocking(config)).await
            .map_err(|e| EbpfError::Bpf(format!("startup task failed: {e}")))?
    }

    fn start_blocking(mut config: EbpfConfig) -> Result<(Self, Arc<EbpfListener>), EbpfError> {
        if config.tproxy_port == 0 {
            return Err(EbpfError::Bpf("tproxy_port must be non-zero".to_string()));
        }
        info!("Starting clash-ebpf datapath and isolation netns...");
        let instance_lock = lock_instance()?;
        let mut host_nl = NlSock::new()?;
        cleanup_stale_links(&mut host_nl)?;
        let ns = Arc::new(DaeNs::new()?);

        // Create host <-> daens link pair (L2 netkit if supported, fallback to veth)
        let peer_supported = redirect_peer::kernel_supported();
        let link_kind = host_nl.add_link_pair("dae0", "dae0peer", peer_supported)?;
        info!("Created dae0/dae0peer link pair (kind: {:?})", link_kind);
        let host = match host_nl.get_link_state("dae0") {
            Ok(host) => host,
            Err(error) => {
                if let Ok(index) = netlink::ifindex_of("dae0") {
                    let _ = host_nl.del_link(index);
                }
                return Err(error.into());
            }
        };
        let dae0_idx = host.ifindex;
        let host_link = OwnedHostLink { ifindex: dae0_idx };
        if host.mac == [0; 6] {
            return Err(EbpfError::Bpf("missing dae0 MAC".into()));
        }
        let use_redirect_peer = redirect_peer::detect(
            peer_supported, link_kind, host.scrub_none,
        );
        host_nl.addr_op(true, dae0_idx, FAM_V4, &DAENS_HOST_IP.octets(), 32)?;
        let (peer_idx, _) = host_nl.get_link("dae0peer")?;
        host_nl.set_link_netns_fd(peer_idx, ns.as_fd())?;
        let (dae0peer_mac, ipv6) = ns.with_daens(|| configure_peer(&host.mac))??;
        if ipv6 {
            // Only the private host endpoint is ours to configure.
            required_sysctl("net.ipv6.conf.dae0.disable_ipv6", "0")?;
            host_nl.addr_op(true, dae0_idx, FAM_V6, &DAENS_HOST_IPV6.octets(), 64)?;
        } else {
            info!("Starting IPv4-only eBPF listeners and routes");
        }
        host_nl.set_link_up(dae0_idx, true)?;
        let listener = Arc::new(EbpfListener::bind(&ns, config.tproxy_port, ipv6)?);

        let interfaces = Interfaces::resolve(&mut config).map_err(EbpfError::Bpf)?;
        let param = DaeParam {
            tproxy_port: config.tproxy_port.into(),
            dae0_ifindex: dae0_idx,
            dae0peer_mac,
            ipv4_only: u32::from(!ipv6),
            use_redirect_peer: use_redirect_peer as u8,
            proxy_local: config.proxy_local as u8,
            dae_socket_mark: config.routing_mark.unwrap_or(DAE_BYPASS_MARK),
            control_plane_pid: id(),
            direct_offload_enabled: config.auto_direct_offload as u8,
            log_events: enabled!(target: "clash-ebpf", Level::DEBUG) as u8,
            ..DaeParam::default()
        };
        let bpf_manager = BpfProgramManager::load_and_attach(
            param, &interfaces, config.rules, ns, &listener,
        ).map_err(EbpfError::Bpf)?;

        let manager = Self {
            state: Mutex::new(Some(EbpfRunningState {
                _listener: listener.clone(),
                bpf_manager,
                direct_offload_enabled: config.auto_direct_offload,
                _host_link: host_link,
                _instance_lock: instance_lock,
            })),
            local_ips: interfaces.local_ips,
        };

        info!(
            "clash-ebpf started: TProxy port {}, LAN interfaces: {:?}, WAN interface: {:?}",
            config.tproxy_port, interfaces.lan, interfaces.wan
        );

        Ok((manager, listener))
    }

    pub fn local_interface_ips(&self) -> &[IpNet] {
        &self.local_ips
    }

    /// Stops the eBPF datapath and cleans up all hooks, interfaces and namespaces.
    pub async fn stop(&self) {
        info!("Stopping clash-ebpf datapath...");
        let state = self.state.lock().unwrap().take();
        if let Some(state) = state {
            if let Err(err) = spawn_blocking(move || drop(state)).await {
                error!("clash-ebpf cleanup task failed: {err}");
                return;
            }
        }

        info!("clash-ebpf datapath stopped successfully");
    }

    /// Update direct bypass IP destinations while automatic offload is enabled.
    pub fn update_dynamic_bypass_batch(
        &self,
        add_v4: &[Ipv4Addr],
        add_v6: &[Ipv6Addr],
        remove_v4: &[Ipv4Addr],
        remove_v6: &[Ipv6Addr],
    ) -> Result<(), String> {
        let mut guard = self.state.lock().unwrap();
        let Some(state) = guard.as_mut() else {
            return Err("eBPF datapath not running".to_string());
        };
        if !state.direct_offload_enabled {
            return Err("eBPF direct offload is disabled".to_string());
        }
        state
            .bpf_manager
            .update_dynamic_bypass_batch(add_v4, add_v6, remove_v4, remove_v6)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires root, veth, IPv6 and policy routing"]
    fn peer_reenables_ipv6_inside_its_own_namespace() {
        use std::fs::read_to_string;

        let ns = DaeNs::new().unwrap();
        ns.with_daens(|| {
            let mut nl = NlSock::new().unwrap();
            nl.add_veth_pair("dae0", "dae0peer").unwrap();
            let (host, mac) = nl.get_link("dae0").unwrap();
            nl.set_link_up(host, true).unwrap();
            required_sysctl("net.ipv6.conf.all.disable_ipv6", "1").unwrap();
            let peer = "/proc/sys/net/ipv6/conf/dae0peer/disable_ipv6";
            assert_eq!(read_to_string(peer).unwrap().trim(), "1");
            let (_, ipv6) = configure_peer(&mac).unwrap();
            assert!(ipv6);
            assert_eq!(read_to_string(peer).unwrap().trim(), "0");
            let lo = "/proc/sys/net/ipv6/conf/lo/disable_ipv6";
            assert_eq!(read_to_string(lo).unwrap().trim(), "0");
        }).unwrap();
    }

    #[test]
    fn ipv6_policy_only_degrades_for_missing_kernel_support() {
        assert!(ipv6_policy_available(Ok(())).unwrap());
        for code in [libc::EOPNOTSUPP, libc::EAFNOSUPPORT] {
            assert!(!ipv6_policy_available(Err(io::Error::from_raw_os_error(code))).unwrap());
        }
        for code in [libc::EPERM, libc::EACCES, libc::EINVAL] {
            let err = ipv6_policy_available(Err(io::Error::from_raw_os_error(code)));
            assert_eq!(err.unwrap_err().raw_os_error(), Some(code));
        }
    }
}
