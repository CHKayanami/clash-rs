use crate::config::EbpfConfig;
use crate::redirect_peer;
use crate::listener::{EbpfListener, ListenerError};
use crate::netns::{DaeNs, NetNsError};
use crate::interfaces::Interfaces;
use clash_ebpf_common::{DAE_BYPASS_MARK, DaeParam};
use ipnet::IpNet;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::process::id;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::task::spawn_blocking;
use tracing::{Level, enabled, error, info, warn};

use crate::bpf::BpfProgramManager;
use crate::netlink::{
    self, FAM_V4, FAM_V6, NlSock, PROTO_STATIC, ROUTE_LOCAL, ROUTE_UNICAST,
    SCOPE_HOST, SCOPE_LINK, SCOPE_UNIVERSE,
};

const DAENS_HOST_IP: &str = "169.254.0.1";

const DAENS_PEER_IP: &str = "169.254.0.2";

const DAENS_HOST_IPV6: &str = "fd00::1";

const DAENS_PEER_IPV6: &str = "fd00::2";

const TPROXY_MARK: u32 = 0x1dae;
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
    netns: Arc<DaeNs>,
    _listener: Arc<EbpfListener>,
    bpf_manager: BpfProgramManager,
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

impl Drop for EbpfRunningState {
    fn drop(&mut self) {
        self.bpf_manager.unload(Some(&self.netns));
        // host_link is dropped after BPF links have been detached.
    }
}

pub struct EbpfManager {
    state: Mutex<Option<EbpfRunningState>>,
    local_ips: Vec<IpNet>,
}

impl EbpfManager {
    /// Initializes the eBPF datapath, veth topology, and transparent listener.
    pub async fn start(mut config: EbpfConfig) -> Result<(Self, Arc<EbpfListener>), EbpfError> {
        if config.tproxy_port == 0 {
            return Err(EbpfError::Bpf("tproxy_port must be non-zero".to_string()));
        }
        info!("Starting clash-ebpf datapath and isolation netns...");
        let instance_lock = lock_instance()?;
        let mut host_nl = NlSock::new()?;
        cleanup_stale_links(&mut host_nl)?;
        let ns = Arc::new(DaeNs::new()?);

        // Create host <-> daens link pair (L2 netkit if supported, fallback to veth)
        let link_kind = host_nl.add_link_pair("dae0", "dae0peer", redirect_peer::kernel_supported())?;
        info!("Created dae0/dae0peer link pair (kind: {:?})", link_kind);
        let dae0_idx = match host_nl.get_link("dae0") {
            Ok((index, _)) => index,
            Err(error) => {
                if let Ok(index) = netlink::ifindex_of("dae0") {
                    let _ = host_nl.del_link(index);
                }
                return Err(error.into());
            }
        };
        let host_link = OwnedHostLink { ifindex: dae0_idx };

        let dae0_mac = match netlink::mac_of("dae0") {
            Ok(m) => m,
            Err(_) => {
                let (_, mac) = host_nl.get_link("dae0")?;
                mac
            }
        };
        let (peer_idx, _dae0peer_mac) = host_nl.get_link("dae0peer")?;

        let use_redirect_peer = redirect_peer::detect(&mut host_nl, link_kind, "dae0");

        // Host side configuration
        let host_v4: Ipv4Addr = DAENS_HOST_IP.parse().unwrap();
        let peer_v4: Ipv4Addr = DAENS_PEER_IP.parse().unwrap();
        let host_v6: Ipv6Addr = DAENS_HOST_IPV6.parse().unwrap();
        let peer_v6: Ipv6Addr = DAENS_PEER_IPV6.parse().unwrap();

        host_nl.addr_op(true, dae0_idx, FAM_V4, &host_v4.octets(), 32)?;
        let _ = host_nl.addr_op(true, dae0_idx, FAM_V6, &host_v6.octets(), 64);
        host_nl.set_link_up(dae0_idx, true)?;

        // Move peer to daens
        let dae_fd = ns.dae_fd();
        // SAFETY: borrowing raw fd from owned fd inside daens
        let borrowed_fd = unsafe { BorrowedFd::borrow_raw(dae_fd) };
        let owned_fd = borrowed_fd.try_clone_to_owned().map_err(EbpfError::Io)?;
        host_nl.set_link_netns_fd(peer_idx, &owned_fd)?;

        // Configure within daens
        let dae0peer_mac = ns.with_daens(|| -> io::Result<[u8; 6]> {
            let mut n = NlSock::new()?;
            let (lo_idx, _) = n.get_link("lo")?;
            let (dae0peer_idx, mac) = n.get_link("dae0peer")?;

            n.set_link_up(lo_idx, true)?;
            n.set_link_up(dae0peer_idx, true)?;

            let final_mac = if mac != [0; 6] {
                mac
            } else {
                n.get_link("dae0peer")?.1
            };

            // Fwmark -> table 100 with local route
            n.add_rule_fwmark(FAM_V4, TPROXY_MARK, 100)?;
            n.add_route(
                FAM_V4,
                100,
                ROUTE_LOCAL,
                SCOPE_HOST,
                PROTO_STATIC,
                None,
                None,
                Some(lo_idx),
            )?;

            let _ = n.add_rule_fwmark(FAM_V6, TPROXY_MARK, 100);
            let _ = n.add_route(
                FAM_V6,
                100,
                ROUTE_LOCAL,
                SCOPE_HOST,
                PROTO_STATIC,
                None,
                None,
                Some(lo_idx),
            );

            // Add peer IP & default route to host via dae0peer
            n.addr_op(true, dae0peer_idx, FAM_V4, &peer_v4.octets(), 32)?;
            n.add_route(
                FAM_V4,
                254,
                ROUTE_UNICAST,
                SCOPE_LINK,
                PROTO_STATIC,
                Some((&host_v4.octets(), 32)),
                None,
                Some(dae0peer_idx),
            )?;
            n.add_route(
                FAM_V4,
                254,
                ROUTE_UNICAST,
                SCOPE_UNIVERSE,
                PROTO_STATIC,
                None,
                Some(&host_v4.octets()),
                Some(dae0peer_idx),
            )?;

            let _ = n.addr_op(true, dae0peer_idx, FAM_V6, &peer_v6.octets(), 64);
            let _ = n.add_route(
                FAM_V6,
                254,
                ROUTE_UNICAST,
                SCOPE_UNIVERSE,
                PROTO_STATIC,
                None,
                Some(&host_v6.octets()),
                Some(dae0peer_idx),
            );

            // Static neighbour entry for dae0
            n.neigh_replace(dae0peer_idx, FAM_V4, &host_v4.octets(), &dae0_mac)?;
            let _ =
                n.neigh_replace(dae0peer_idx, FAM_V6, &host_v6.octets(), &dae0_mac);

            // Netns sysctls
            for (key, val) in [
                ("net.ipv4.ip_nonlocal_bind", "1"),
                ("net.ipv6.ip_nonlocal_bind", "1"),
                ("net.ipv4.conf.all.rp_filter", "0"),
                ("net.ipv4.conf.all.accept_local", "1"),
                ("net.ipv4.conf.all.route_localnet", "1"),
                ("net.ipv4.conf.dae0peer.rp_filter", "0"),
                ("net.ipv4.conf.dae0peer.accept_local", "1"),
                ("net.ipv4.conf.dae0peer.route_localnet", "1"),
                ("net.ipv4.conf.lo.accept_local", "1"),
                ("net.ipv4.conf.lo.route_localnet", "1"),
                ("net.ipv6.conf.all.forwarding", "1"),
                ("net.ipv6.conf.dae0peer.forwarding", "1"),
                ("net.ipv6.conf.dae0peer.accept_ra", "0"),
            ] {
                let _ = netlink::set_sysctl(key, val);
            }

            Ok(final_mac)
        })??;

        // Bind transparent listener inside daens
        let listener = Arc::new(EbpfListener::bind(&ns, config.tproxy_port)?);

        let interfaces = Interfaces::resolve(&mut config).map_err(EbpfError::Bpf)?;
        let param = DaeParam {
            tproxy_port: config.tproxy_port.into(),
            dae0_ifindex: dae0_idx,
            dae0peer_mac,
            use_redirect_peer: use_redirect_peer as u8,
            proxy_local: config.proxy_local as u8,
            dae_socket_mark: config.routing_mark.unwrap_or(DAE_BYPASS_MARK),
            control_plane_pid: id(),
            direct_offload_enabled: config.auto_direct_offload as u8,
            log_events: enabled!(target: "clash-ebpf", Level::DEBUG) as u8,
            ..DaeParam::default()
        };
        let mut bpf_manager = BpfProgramManager::new();
        if let Err(e) = bpf_manager.load_and_attach(
            param, &interfaces, config.rules, &ns, &listener,
        ) {
            bpf_manager.unload(Some(&ns));
            return Err(EbpfError::Bpf(e));
        }

        let manager = Self {
            state: Mutex::new(Some(EbpfRunningState {
                netns: ns,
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
    pub async fn update_dynamic_bypass_batch(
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
