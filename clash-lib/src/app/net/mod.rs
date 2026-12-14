use arc_swap::{ArcSwap, ArcSwapOption};
use crate::config::def::TcpKeepaliveConfig;
use network_interface::{
    NetworkInterface, NetworkInterfaceConfig, V4IfAddr, V6IfAddr,
};
use std::{
    fmt::Display,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use serde::{Deserialize, Serialize};
use tracing::{trace, warn};

use std::sync::{LazyLock, Mutex};
#[cfg(feature = "tun")]
use tokio::sync::watch;

#[cfg(feature = "tun")]
static NETWORK_CHANGES: LazyLock<watch::Sender<u64>> =
    LazyLock::new(|| watch::channel(0).0);

#[cfg(feature = "tun")]
pub(crate) fn subscribe_network_changes() -> watch::Receiver<u64> {
    NETWORK_CHANGES.subscribe()
}

#[cfg(feature = "tun")]
pub(crate) fn network_generation() -> u64 { *NETWORK_CHANGES.borrow() }

#[cfg(feature = "tun")]
pub(crate) fn notify_network_change() {
    NETWORK_CHANGES.send_modify(|generation| *generation = generation.wrapping_add(1));
}

#[cfg(target_os = "macos")]
pub(crate) mod macos;

static TCP_KEEPALIVE: LazyLock<ArcSwap<TcpKeepaliveConfig>> =
    LazyLock::new(|| ArcSwap::from_pointee(TcpKeepaliveConfig::default()));

pub(crate) fn tcp_keepalive_config() -> TcpKeepaliveConfig {
    **TCP_KEEPALIVE.load()
}

static DEFAULT_OUTBOUND_INTERFACE: ArcSwapOption<OutboundInterface> =
    ArcSwapOption::const_empty();

/// Protects runtime switches and auto-detection from lost updates.
static WRITE_MUTEX: Mutex<WriteState> = Mutex::new(WriteState {
    is_explicit: false,
});

struct WriteState {
    is_explicit: bool,
}

static TUN_SOMARK_RAW: AtomicU64 = AtomicU64::new(0);
const SOMARK_VALID_MASK: u64 = 1 << 32;

pub fn get_tun_somark() -> Option<u32> {
    let raw = TUN_SOMARK_RAW.load(Ordering::Relaxed);
    if (raw & SOMARK_VALID_MASK) != 0 {
        Some(raw as u32)
    } else {
        None
    }
}

pub fn set_tun_somark(mark: Option<u32>) {
    let raw = match mark {
        Some(m) => (m as u64) | SOMARK_VALID_MASK,
        None => 0,
    };
    TUN_SOMARK_RAW.store(raw, Ordering::Relaxed);
}

pub fn get_default_outbound_interface() -> Option<Arc<OutboundInterface>> {
    DEFAULT_OUTBOUND_INTERFACE.load_full()
}

#[cfg(all(target_os = "macos", feature = "tun"))]
pub(crate) fn get_explicit_outbound_interface() -> Option<Arc<OutboundInterface>> {
    let state = WRITE_MUTEX.lock().unwrap();
    state.is_explicit.then(|| DEFAULT_OUTBOUND_INTERFACE.load_full()).flatten()
}


/// Atomically compare and update the default outbound interface if it has changed.
/// Returns true if updated, false if unchanged or if an explicit interface is configured.
pub fn update_default_outbound_interface_if_changed(
    new_iface: OutboundInterface,
) -> bool {
    let state = WRITE_MUTEX.lock().unwrap();
    if state.is_explicit {
        return false;
    }

    let current = DEFAULT_OUTBOUND_INTERFACE.load();
    let changed = match current.as_deref() {
        Some(old) => old.name != new_iface.name || old.index != new_iface.index
            || old.addr_v4 != new_iface.addr_v4 || old.addr_v6 != new_iface.addr_v6,
        None => true,
    };

    if changed {
        DEFAULT_OUTBOUND_INTERFACE.store(Some(Arc::new(new_iface)));
        drop(state);
        #[cfg(feature = "tun")]
        notify_network_change();
        true
    } else {
        false
    }
}

/// Resolve and apply process-wide network defaults for this runtime.
pub(crate) fn apply_network_config(
    explicit_iface: Option<&str>,
    detect_interface: bool,
    so_mark: Option<u32>,
    tcp_keepalive: TcpKeepaliveConfig,
) {
    let explicit = explicit_iface.and_then(get_interface_by_name);
    if explicit_iface.is_some() && explicit.is_none() {
        warn!(
            "configured explicit interface {:?} not found, falling back to auto-detected outbound interface",
            explicit_iface
        );
    }
    let is_explicit = explicit.is_some();
    let interface = explicit
        .or_else(|| {
            (detect_interface || explicit_iface.is_some())
                .then(get_outbound_interface)
                .flatten()
        })
        .map(Arc::new);

    let mut state = WRITE_MUTEX.lock().unwrap();
    state.is_explicit = is_explicit;
    DEFAULT_OUTBOUND_INTERFACE.store(interface.clone());
    set_tun_somark(so_mark);
    TCP_KEEPALIVE.store(Arc::new(tcp_keepalive));
    drop(state);
    trace!(
        "default outbound interface: {:?}, tun somark: {:?}",
        interface, so_mark
    );
}

#[cfg(all(test, target_os = "macos"))]
pub(crate) struct NetworkConfigGuard {
    tcp_keepalive: TcpKeepaliveConfig,
    interface: Option<Arc<OutboundInterface>>,
    is_explicit: bool,
    so_mark: Option<u32>,
}

#[cfg(all(test, target_os = "macos"))]
impl NetworkConfigGuard {
    pub fn capture() -> Self {
        let state = WRITE_MUTEX.lock().unwrap();
        Self {
            tcp_keepalive: tcp_keepalive_config(),
            interface: DEFAULT_OUTBOUND_INTERFACE.load_full(),
            is_explicit: state.is_explicit,
            so_mark: get_tun_somark(),
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
impl Drop for NetworkConfigGuard {
    fn drop(&mut self) {
        let mut state = WRITE_MUTEX.lock().unwrap();
        state.is_explicit = self.is_explicit;
        DEFAULT_OUTBOUND_INTERFACE.store(self.interface.clone());
        set_tun_somark(self.so_mark);
        TCP_KEEPALIVE.store(Arc::new(self.tcp_keepalive));
    }
}

/// Represents a parsed outbound interface for use in runtime.
#[derive(Serialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboundInterface {
    pub name: String,
    pub addr_v4: Option<Ipv4Addr>,
    pub netmask_v4: Option<Ipv4Addr>,
    pub broadcast_v4: Option<Ipv4Addr>,
    pub addr_v6: Option<Ipv6Addr>,
    pub netmask_v6: Option<Ipv6Addr>,
    pub broadcast_v6: Option<Ipv6Addr>,
    pub index: u32,
    pub mac_addr: Option<String>,
}

impl From<NetworkInterface> for OutboundInterface {
    fn from(iface: NetworkInterface) -> Self {
        fn get_outbound_ip_from_interface(
            iface: &NetworkInterface,
        ) -> (Option<V4IfAddr>, Option<V6IfAddr>) {
            let mut v4 = None;
            let mut v6 = None;

            for addr in iface.addr.iter() {
                trace!("inspect interface address: {:?} on {}", addr, iface.name);

                if v4.is_some() && v6.is_some() {
                    break;
                }

                match addr {
                    network_interface::Addr::V4(addr) => {
                        if !addr.ip.is_loopback() && v4.is_none() {
                            v4 = Some(*addr);
                        }
                    }
                    network_interface::Addr::V6(addr) => {
                        if !addr.ip.is_loopback() && v6.is_none() {
                            v6 = Some(*addr);
                        }
                    }
                }
            }

            (v4, v6)
        }

        let (v4, v6) = get_outbound_ip_from_interface(&iface);

        Self {
            name: iface.name,
            addr_v4: v4.map(|x| x.ip),
            netmask_v4: v4.and_then(|x| x.netmask),
            broadcast_v4: v4.and_then(|x| x.broadcast),
            addr_v6: v6.map(|x| x.ip),
            netmask_v6: v6.and_then(|x| x.netmask),
            broadcast_v6: v6.and_then(|x| x.broadcast),
            index: iface.index,
            mac_addr: iface.mac_addr,
        }
    }
}
impl std::fmt::Display for OutboundInterface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (v4: {}, v6: {}, index: {}, mac: {})",
            self.name,
            self.addr_v4
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "None".to_string()),
            self.addr_v6
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "None".to_string()),
            self.index,
            self.mac_addr.clone().unwrap_or_else(|| "None".to_string())
        )
    }
}

pub fn get_interface_by_name(name: &str) -> Option<OutboundInterface> {
    let now = std::time::Instant::now();

    let outbound = network_interface::NetworkInterface::show()
        .ok()?
        .into_iter()
        .find(|iface| iface.name == name)?
        .into();

    trace!(
        "found interface by name: {:?}, took: {}ms",
        outbound,
        now.elapsed().as_millis()
    );

    Some(outbound)
}

pub fn get_outbound_interface() -> Option<OutboundInterface> {
    #[cfg(target_os = "macos")]
    return macos::default_interface();

    #[cfg(not(target_os = "macos"))]
    get_outbound_interface_by_priority()
}

#[cfg(not(target_os = "macos"))]
fn get_outbound_interface_by_priority() -> Option<OutboundInterface> {
    let now = std::time::Instant::now();

    let mut all_outbounds = network_interface::NetworkInterface::show()
        .ok()?
        .into_iter()
        .map(Into::into)
        .filter(|iface: &OutboundInterface| {
            !iface.name.contains("tun")
                && !iface.name.starts_with("br-")
                && !iface.name.starts_with("docker")
                && !iface.name.starts_with("veth")
                && !iface.name.starts_with("dummy")
                && !iface.name.contains("dummy")
                && !iface.name.starts_with("lo")
                && !iface.name.ends_with("-lan")
                && !iface.name.starts_with("lan")
                && (iface.addr_v4.is_some() || iface.addr_v6.is_some())
        })
        .collect::<Vec<_>>();

    let priority: &[&str] = if cfg!(target_os = "android") {
        &[
            "wlan",  // Android Wi-Fi interface
            "rmnet", // Android mobile data interface
        ]
    } else if cfg!(target_os = "windows") {
        &["Ethernet", "Wi-Fi", "Tailscale"]
    } else if cfg!(target_os = "linux") {
        &["pppoe", "wan", "ppp", "eth", "wlp", "en", "Tailscale"]
    } else {
        &["pppoe", "wan", "ppp", "eth", "en", "wlp"]
    };

    all_outbounds.sort_by(|left, right| {
        let left_p = priority
            .iter()
            .position(|x| left.name.contains(x))
            .unwrap_or(usize::MAX);
        let right_p = priority
            .iter()
            .position(|x| right.name.contains(x))
            .unwrap_or(usize::MAX);

        if left_p != right_p {
            return left_p.cmp(&right_p);
        }

        match (left.addr_v6, right.addr_v6) {
            (Some(l), Some(r)) => {
                if l.is_unicast_global() && !r.is_unicast_global() {
                    return std::cmp::Ordering::Less;
                } else if !l.is_unicast_global() && r.is_unicast_global() {
                    return std::cmp::Ordering::Greater;
                }
            }
            (Some(l), None) if l.is_unicast_global() => {
                return std::cmp::Ordering::Less;
            }
            (None, Some(r)) if r.is_unicast_global() => {
                return std::cmp::Ordering::Greater;
            }
            _ => {}
        }

        std::cmp::Ordering::Equal
    });

    trace!(
        "sorted outbound interfaces: {:?}, took: {}ms",
        all_outbounds,
        now.elapsed().as_millis()
    );

    all_outbounds.into_iter().next()
}

/// Represents a network interface in configuration.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Interface {
    IpAddr(IpAddr),
    Name(String),
}

impl From<&str> for Interface {
    fn from(s: &str) -> Self {
        Self::Name(s.to_owned())
    }
}

impl From<IpAddr> for Interface {
    fn from(ip: IpAddr) -> Self {
        Self::IpAddr(ip)
    }
}

impl Display for Interface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Interface::IpAddr(ip) => write!(f, "{ip}"),
            Interface::Name(name) => write!(f, "{name}"),
        }
    }
}

impl Interface {
    pub fn into_ip_addr(self) -> Option<IpAddr> {
        match self {
            Interface::IpAddr(ip) => Some(ip),
            _ => None,
        }
    }

    pub fn into_socket_addr(self) -> Option<SocketAddr> {
        match self {
            Interface::IpAddr(ip) => Some(SocketAddr::new(ip, 0)),
            _ => None,
        }
    }

    pub fn into_iface_name(self) -> Option<String> {
        match self {
            Interface::IpAddr(_) => None,
            Interface::Name(name) => Some(name),
        }
    }
}
