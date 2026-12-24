use std::{
    hash::{Hash, Hasher, RandomState},
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use hashbrown::{Equivalent, HashMap};
use parking_lot::RwLock;
use tokio::time::timeout;
use tracing::warn;

use super::{config::EcmpIpVersion, pool::EcmpTarget};
use crate::{
    app::{
        dns::ThreadSafeDNSResolver,
        net::{OutboundInterface, get_default_outbound_interface},
    },
    proxy::utils::resolve_local_ip_for_target,
};

pub const SCOPE_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
const LOCAL_IP_CACHE_TTL: Duration = Duration::from_secs(15);
const LOCAL_IP_CACHE_MAX_ENTRIES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PoolScope {
    pub dst_addr: SocketAddr,
    pub local_ip: IpAddr,
    pub iface_name: Option<String>,
    pub so_mark: Option<u32>,
}

/// Lightweight business-path scope holding an `Arc<OutboundInterface>` instead
/// of cloning the interface name `String` on every connection attempt.
#[derive(Debug, Clone)]
pub struct BusinessScope {
    pub dst_addr: SocketAddr,
    pub local_ip: IpAddr,
    iface: Option<Arc<OutboundInterface>>,
    pub so_mark: Option<u32>,
}

impl BusinessScope {
    #[inline]
    pub fn iface_name(&self) -> Option<&str> {
        self.iface.as_deref().map(|i| i.name.as_str())
    }
}

/// Borrowed view over a routing scope so hot-path callers can match against a
/// stored `PoolScope` without cloning interface names.
pub trait ScopeView {
    fn dst_addr(&self) -> SocketAddr;
    fn local_ip(&self) -> IpAddr;
    fn iface_name(&self) -> Option<&str>;
    fn so_mark(&self) -> Option<u32>;

    #[inline]
    fn matches(&self, pool_scope: &PoolScope) -> bool {
        self.dst_addr() == pool_scope.dst_addr
            && self.local_ip() == pool_scope.local_ip
            && self.iface_name() == pool_scope.iface_name.as_deref()
            && self.so_mark() == pool_scope.so_mark
    }
}

impl ScopeView for PoolScope {
    #[inline]
    fn dst_addr(&self) -> SocketAddr {
        self.dst_addr
    }

    #[inline]
    fn local_ip(&self) -> IpAddr {
        self.local_ip
    }

    #[inline]
    fn iface_name(&self) -> Option<&str> {
        self.iface_name.as_deref()
    }

    #[inline]
    fn so_mark(&self) -> Option<u32> {
        self.so_mark
    }
}

impl ScopeView for BusinessScope {
    #[inline]
    fn dst_addr(&self) -> SocketAddr {
        self.dst_addr
    }

    #[inline]
    fn local_ip(&self) -> IpAddr {
        self.local_ip
    }

    #[inline]
    fn iface_name(&self) -> Option<&str> {
        BusinessScope::iface_name(self)
    }

    #[inline]
    fn so_mark(&self) -> Option<u32> {
        self.so_mark
    }
}

/// Normalize `so_mark` to the exact mark applied to outbound sockets on this
/// platform so probes and business connections always agree on `PoolScope`.
#[inline]
pub fn effective_so_mark(
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
    #[cfg(not(target_os = "linux"))] _so_mark: Option<u32>,
) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        crate::proxy::utils::resolve_so_mark(so_mark)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn effective_iface_arc(
    dst_addr: SocketAddr,
    dial_iface: Option<&Arc<OutboundInterface>>,
) -> Option<Arc<OutboundInterface>> {
    if dst_addr.ip().is_loopback() || cfg!(target_os = "android") {
        return None;
    }
    if let Some(iface) = dial_iface {
        return Some(Arc::clone(iface));
    }
    get_default_outbound_interface()
}

/// Normalize the effective outbound interface name for a destination so that
/// HTTP/SOCKS sessions (where `Session.iface` is `None`), TUN/eBPF sessions
/// (where `Session.iface` is the default outbound interface), and background
/// probes all resolve to the same `PoolScope` when using the default egress.
pub fn effective_iface_name(
    dst_addr: SocketAddr,
    dial_iface: Option<&Arc<OutboundInterface>>,
) -> Option<String> {
    effective_iface_arc(dst_addr, dial_iface).map(|iface| iface.name.clone())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalIpCacheKey {
    dst_addr: SocketAddr,
    dial_iface_name: Option<String>,
    so_mark: Option<u32>,
}

impl Hash for LocalIpCacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.dst_addr.hash(state);
        self.dial_iface_name.as_deref().hash(state);
        self.so_mark.hash(state);
    }
}

#[derive(Clone, Copy)]
struct LocalIpCacheLookup<'a> {
    dst_addr: SocketAddr,
    dial_iface_name: Option<&'a str>,
    so_mark: Option<u32>,
}

impl Hash for LocalIpCacheLookup<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.dst_addr.hash(state);
        self.dial_iface_name.hash(state);
        self.so_mark.hash(state);
    }
}

impl Equivalent<LocalIpCacheKey> for LocalIpCacheLookup<'_> {
    fn equivalent(&self, key: &LocalIpCacheKey) -> bool {
        self.dst_addr == key.dst_addr
            && self.dial_iface_name == key.dial_iface_name.as_deref()
            && self.so_mark == key.so_mark
    }
}

#[derive(Debug, Clone, Copy)]
struct LocalIpCacheEntry {
    local_ip: IpAddr,
    net_gen: u64,
    expires_at: Instant,
}

/// Process-local cache for OS route-lookup local IP (`UDP connect()`).
/// Automatically invalidates entries when the network generation advances or
/// TTL expires, avoiding per-connection UDP socket creation on the business
/// hot path.
#[derive(Debug)]
pub struct LocalIpCache {
    local_gen: AtomicU64,
    entries: RwLock<HashMap<LocalIpCacheKey, LocalIpCacheEntry, RandomState>>,
}

impl Default for LocalIpCache {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalIpCache {
    pub fn new() -> Self {
        Self {
            local_gen: AtomicU64::new(0),
            entries: RwLock::new(HashMap::with_hasher(RandomState::new())),
        }
    }

    #[inline]
    fn current_generation(&self) -> u64 {
        let local = self.local_gen.load(Ordering::Relaxed);
        #[cfg(feature = "tun")]
        {
            local.wrapping_add(crate::app::net::network_generation())
        }
        #[cfg(not(feature = "tun"))]
        {
            local
        }
    }

    pub fn invalidate_all(&self) {
        self.local_gen.fetch_add(1, Ordering::Relaxed);
        self.entries.write().clear();
    }

    pub fn resolve(
        &self,
        dst_addr: SocketAddr,
        dial_iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ) -> io::Result<IpAddr> {
        #[cfg(target_os = "linux")]
        let norm_mark = effective_so_mark(so_mark);
        #[cfg(not(target_os = "linux"))]
        let norm_mark = effective_so_mark(None);

        let dial_iface_name = if dst_addr.ip().is_loopback() || cfg!(target_os = "android") {
            None
        } else {
            dial_iface.map(|i| i.name.as_str())
        };
        let lookup = LocalIpCacheLookup {
            dst_addr,
            dial_iface_name,
            so_mark: norm_mark,
        };

        let now = Instant::now();
        let net_gen = self.current_generation();
        {
            let guard = self.entries.read();
            if let Some(entry) = guard.get(&lookup)
                && entry.net_gen == net_gen
                && entry.expires_at > now
            {
                return Ok(entry.local_ip);
            }
        }

        let local_ip = resolve_local_ip_for_target(
            dst_addr,
            dial_iface,
            #[cfg(target_os = "linux")]
            so_mark,
        )?;

        let mut guard = self.entries.write();
        if guard.len() >= LOCAL_IP_CACHE_MAX_ENTRIES {
            guard.retain(|_, v| v.net_gen == net_gen && v.expires_at > now);
            if guard.len() >= LOCAL_IP_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(
            LocalIpCacheKey {
                dst_addr,
                dial_iface_name: dial_iface_name.map(str::to_owned),
                so_mark: norm_mark,
            },
            LocalIpCacheEntry {
                local_ip,
                net_gen,
                expires_at: now + LOCAL_IP_CACHE_TTL,
            },
        );
        Ok(local_ip)
    }
}

/// Construct a zero-allocation `BusinessScope` for a business connection attempt.
pub fn resolve_business_scope_ref(
    cache: &LocalIpCache,
    dst_addr: SocketAddr,
    dial_iface: Option<&Arc<OutboundInterface>>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> io::Result<BusinessScope> {
    let local_ip = cache.resolve(
        dst_addr,
        dial_iface.map(Arc::as_ref),
        #[cfg(target_os = "linux")]
        so_mark,
    )?;

    #[cfg(target_os = "linux")]
    let scope_mark = effective_so_mark(so_mark);
    #[cfg(not(target_os = "linux"))]
    let scope_mark = effective_so_mark(None);

    Ok(BusinessScope {
        dst_addr,
        local_ip,
        iface: effective_iface_arc(dst_addr, dial_iface),
        so_mark: scope_mark,
    })
}

/// Construct the canonical `PoolScope` for a business connection attempt.
#[cfg(test)]
pub fn resolve_business_scope(
    cache: &LocalIpCache,
    dst_addr: SocketAddr,
    dial_iface: Option<&Arc<OutboundInterface>>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> io::Result<PoolScope> {
    let scope = resolve_business_scope_ref(
        cache,
        dst_addr,
        dial_iface,
        #[cfg(target_os = "linux")]
        so_mark,
    )?;
    Ok(PoolScope {
        dst_addr: scope.dst_addr,
        local_ip: scope.local_ip,
        iface_name: scope.iface.map(|iface| iface.name.clone()),
        so_mark: scope.so_mark,
    })
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ResolvedIps {
    pub v4: Option<IpAddr>,
    pub v6: Option<IpAddr>,
    pub v4_failed: bool,
    pub v6_failed: bool,
}

/// Shared DNS / IP-literal resolution enforcing `EcmpIpVersion` identically
/// across background probing and business connections.
pub async fn resolve_target_ips(
    resolver: &ThreadSafeDNSResolver,
    server: &str,
    version: EcmpIpVersion,
) -> io::Result<ResolvedIps> {
    if let Ok(ip) = server.parse::<IpAddr>() {
        if !version.allows(ip.is_ipv6()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "ecmp ip-version '{}' disallows target address {ip}",
                    version.as_str()
                ),
            ));
        }
        return Ok(if ip.is_ipv6() {
            ResolvedIps {
                v4: None,
                v6: Some(ip),
                v4_failed: false,
                v6_failed: false,
            }
        } else {
            ResolvedIps {
                v4: Some(ip),
                v6: None,
                v4_failed: false,
                v6_failed: false,
            }
        });
    }

    let resolved = match version {
        EcmpIpVersion::Ipv4 => {
            let r4 = resolver.resolve_v4(server, false).await;
            ResolvedIps {
                v4: r4.as_ref().ok().and_then(|ip| *ip).map(IpAddr::V4),
                v6: None,
                v4_failed: r4.is_err(),
                v6_failed: false,
            }
        }
        EcmpIpVersion::Ipv6 => {
            let r6 = resolver.resolve_v6(server, false).await;
            ResolvedIps {
                v4: None,
                v6: r6.as_ref().ok().and_then(|ip| *ip).map(IpAddr::V6),
                v4_failed: false,
                v6_failed: r6.is_err(),
            }
        }
        EcmpIpVersion::Auto => {
            let (r6, r4) = tokio::join!(
                resolver.resolve_v6(server, false),
                resolver.resolve_v4(server, false),
            );
            ResolvedIps {
                v4: r4.as_ref().ok().and_then(|ip| *ip).map(IpAddr::V4),
                v6: r6.as_ref().ok().and_then(|ip| *ip).map(IpAddr::V6),
                v4_failed: r4.is_err(),
                v6_failed: r6.is_err(),
            }
        }
    };

    if resolved.v4.is_none() && resolved.v6.is_none() {
        return Err(io::Error::other(format!("no dns result for {server}")));
    }
    Ok(resolved)
}

/// Resolve destination IP and local egress IP for background probing with a
/// bounded timeout so one stalled DNS lookup cannot block other targets.
pub async fn resolve_probe_scope(
    cache: &LocalIpCache,
    target: &EcmpTarget,
    resolver: &ThreadSafeDNSResolver,
    default_so_mark: Option<u32>,
) -> Option<(PoolScope, Option<Arc<OutboundInterface>>)> {
    let resolved = match timeout(
        SCOPE_RESOLVE_TIMEOUT,
        resolve_target_ips(resolver, &target.server, target.config.ip_version),
    )
    .await
    {
        Ok(Ok(ips)) => ips,
        Ok(Err(_)) => return None,
        Err(_) => {
            warn!(
                proxy = %target.name,
                server = %target.server,
                "ECMP scope DNS resolution timed out"
            );
            return None;
        }
    };

    // A failed lookup does not establish that the active family disappeared.
    // Keep its pool and let the scheduler retry. Cold starts can use either family.
    let prefer_v6 = target.scope_is_ipv6();
    if (prefer_v6 && resolved.v6_failed)
        || (target.scope_is_ipv4() && resolved.v4_failed)
    {
        return None;
    }
    let mut candidates = Vec::with_capacity(2);
    if prefer_v6 {
        candidates.extend(resolved.v6);
        candidates.extend(resolved.v4);
    } else {
        candidates.extend(resolved.v4);
        candidates.extend(resolved.v6);
    }

    let default_iface = get_default_outbound_interface();
    let scope_mark = effective_so_mark(default_so_mark);

    for dst_ip in candidates {
        let dst_addr = SocketAddr::new(dst_ip, target.port);
        let dial_iface = if dst_addr.ip().is_loopback() || cfg!(target_os = "android") {
            None
        } else {
            default_iface.clone()
        };
        match cache.resolve(
            dst_addr,
            dial_iface.as_deref(),
            #[cfg(target_os = "linux")]
            default_so_mark,
        ) {
            Ok(local_ip) => {
                let scope = PoolScope {
                    dst_addr,
                    local_ip,
                    iface_name: effective_iface_name(dst_addr, dial_iface.as_ref()),
                    so_mark: scope_mark,
                };
                return Some((scope, dial_iface));
            }
            Err(err) => {
                warn!(
                    proxy = %target.name,
                    dst = %dst_addr,
                    "failed to resolve local egress IP for ECMP target: {err}"
                );
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::app::{
        dns::MockClashResolver,
        ecmp::{EcmpManager, EcmpOption, GlobalEcmpConfig},
    };

    #[tokio::test]
    async fn probe_scope_distinguishes_failed_family_from_missing_records() {
        let manager = EcmpManager::new(GlobalEcmpConfig::default());
        let target = manager.register_target(
            "dual".into(), "dual.test".into(), 443,
            &EcmpOption { enabled: true, ..Default::default() },
        ).unwrap();
        let cache = manager.local_ip_cache();
        let v4 = Ipv4Addr::LOCALHOST;
        let v6 = Ipv6Addr::LOCALHOST;
        for active_v6 in [true, false] {
            let mut dns = MockClashResolver::new();
            dns.expect_resolve_v4().returning(move |_, _| {
                if active_v6 {
                    Ok(Some(v4))
                } else {
                    Err(io::Error::from(io::ErrorKind::TimedOut).into())
                }
            });
            dns.expect_resolve_v6().returning(move |_, _| {
                if !active_v6 {
                    Ok(Some(v6))
                } else {
                    Err(io::Error::from(io::ErrorKind::TimedOut).into())
                }
            });
            let dns: ThreadSafeDNSResolver = Arc::new(dns);
            target.invalidate_for_network_change();
            let (initial, _) = resolve_probe_scope(cache, &target, &dns, None)
                .await.unwrap();
            assert_ne!(initial.dst_addr.is_ipv6(), active_v6);

            let ip = if active_v6 { IpAddr::V6(v6) } else { IpAddr::V4(v4) };
            target.ensure_scope(PoolScope {
                dst_addr: SocketAddr::new(ip, 443),
                local_ip: ip,
                iface_name: None,
                so_mark: None,
            });
            assert!(resolve_probe_scope(cache, &target, &dns, None).await.is_none());

            let mut dns = MockClashResolver::new();
            dns.expect_resolve_v4()
                .returning(move |_, _| Ok(active_v6.then_some(v4)));
            dns.expect_resolve_v6()
                .returning(move |_, _| Ok((!active_v6).then_some(v6)));
            let dns: ThreadSafeDNSResolver = Arc::new(dns);
            let (replacement, _) = resolve_probe_scope(cache, &target, &dns, None)
                .await.unwrap();
            assert_eq!(replacement, initial);
        }
    }

    #[test]
    fn local_ip_cache_hits_on_borrowed_lookup_and_invalidates() {
        let cache = LocalIpCache::new();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);

        let first = cache
            .resolve(
                dst,
                None,
                #[cfg(target_os = "linux")]
                None,
            )
            .unwrap();
        assert_eq!(cache.entries.read().len(), 1);

        let second = cache
            .resolve(
                dst,
                None,
                #[cfg(target_os = "linux")]
                None,
            )
            .unwrap();
        assert_eq!(first, second);
        assert_eq!(cache.entries.read().len(), 1);

        cache.invalidate_all();
        assert!(cache.entries.read().is_empty());
    }

    #[test]
    fn business_scope_matches_pool_scope_without_cloning_iface_name() {
        let iface = Arc::new(OutboundInterface {
            name: "en0".to_owned(),
            addr_v4: None,
            netmask_v4: None,
            broadcast_v4: None,
            addr_v6: None,
            netmask_v6: None,
            broadcast_v6: None,
            index: 1,
            mac_addr: None,
        });
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 443);
        let local_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let pool_scope = PoolScope {
            dst_addr: dst,
            local_ip,
            iface_name: Some("en0".to_owned()),
            so_mark: Some(7),
        };
        let biz_match = BusinessScope {
            dst_addr: dst,
            local_ip,
            iface: Some(Arc::clone(&iface)),
            so_mark: Some(7),
        };
        let biz_diff_iface = BusinessScope {
            dst_addr: dst,
            local_ip,
            iface: None,
            so_mark: Some(7),
        };
        assert!(biz_match.matches(&pool_scope));
        assert!(!biz_diff_iface.matches(&pool_scope));
        assert_eq!(biz_match.iface_name(), Some("en0"));
    }
}
