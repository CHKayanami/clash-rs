mod domain_matcher;
mod prefetch;
pub mod http;
pub mod quic;
pub mod stream;
pub mod tls;

use lru::LruCache;
use parking_lot::RwLock;
use std::{
    net::SocketAddr, num::NonZeroUsize, ops::ControlFlow::{self, Break},
    sync::{Arc, atomic::{AtomicBool, Ordering}},
    time::{Duration, Instant},
};
use tokio::time::timeout;
use tracing::{debug, trace};

use crate::common::io::SlideBuffer;
use crate::proxy::AnyStream;
use crate::session::{Session, SocksAddr};

pub use stream::PrefixedStream;

pub(crate) use domain_matcher::DomainMatcher;
use prefetch::Prefetch;
use quic::QuicSniffer;

const DEFAULT_SNIFF_TIMEOUT: Duration = Duration::from_millis(200);
const MAX_SNIFF_BUFFER_SIZE: usize = 4096;
const SNIFF_FAILURE_THRESHOLD: u8 = 3;
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(600);
const MAX_NEG_CACHE_ENTRIES: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    Unsupported,
    SilentTimeout,
}

struct FailureEntry {
    kind: Failure,
    count: u8,
    expires: Instant,
}

struct TcpSniffNegCache {
    entries: RwLock<LruCache<SocketAddr, FailureEntry>>,
    // Writers update this hint under the lock. It never guards access to entries.
    empty: AtomicBool,
}

impl TcpSniffNegCache {
    fn new() -> Self {
        let capacity = NonZeroUsize::new(MAX_NEG_CACHE_ENTRIES).unwrap();
        Self {
            entries: RwLock::new(LruCache::sparse(capacity)),
            empty: AtomicBool::new(true),
        }
    }

    fn should_skip(&self, addr: &SocketAddr, now: Instant) -> bool {
        if self.empty.load(Ordering::Relaxed) { return false; }
        {
            let entries = self.entries.read();
            let Some(entry) = entries.peek(addr) else { return false; };
            if now < entry.expires {
                return entry.count >= SNIFF_FAILURE_THRESHOLD;
            }
        }
        // A concurrent failure may have refreshed the entry since the read.
        let mut entries = self.entries.write();
        if entries.peek(addr).is_some_and(|e| now >= e.expires) {
            entries.pop(addr);
            self.empty.store(entries.is_empty(), Ordering::Relaxed);
        }
        false
    }

    fn note_failure(&self, addr: SocketAddr, now: Instant, kind: Failure) {
        let mut entries = self.entries.write();
        let entry = entries.get_or_insert_mut(addr, || FailureEntry {
            kind, count: 0, expires: now,
        });
        if now >= entry.expires || entry.kind != kind {
            entry.count = 0;
            entry.kind = kind;
        }
        entry.count = entry.count.saturating_add(1);
        entry.expires = now + match kind {
            Failure::Unsupported => NEGATIVE_CACHE_TTL,
            Failure::SilentTimeout => Duration::from_secs(30),
        };
        self.empty.store(false, Ordering::Relaxed);
    }

    fn note_success(&self, addr: &SocketAddr) {
        if self.empty.load(Ordering::Relaxed) || !self.entries.read().contains(addr) {
            return;
        }
        let mut entries = self.entries.write();
        entries.pop(addr);
        self.empty.store(entries.is_empty(), Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortRange {
    Single(u16),
    Range(u16, u16),
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        match self {
            PortRange::Single(p) => *p == port,
            PortRange::Range(start, end) => port >= *start && port <= *end,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PortMatcher {
    ranges: Vec<PortRange>,
}

impl PortMatcher {
    pub fn new(ranges: Vec<PortRange>) -> Self {
        Self { ranges }
    }

    pub fn contains(&self, port: u16) -> bool {
        if self.ranges.is_empty() {
            return true;
        }
        self.ranges.iter().any(|r| r.contains(port))
    }
}

#[derive(Debug, Clone, Default)]
pub struct SniffProtocolConfig {
    pub ports: PortMatcher,
    pub override_destination: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct SnifferConfig {
    pub enable: bool,
    pub force_dns_mapping: bool,
    pub parse_pure_ip: bool,
    pub override_destination: bool,
    pub tls: Option<SniffProtocolConfig>,
    pub http: Option<SniffProtocolConfig>,
    pub quic: Option<SniffProtocolConfig>,
    pub skip_domains: Arc<DomainMatcher>,
    pub force_domains: Arc<DomainMatcher>,
}

impl Default for SnifferConfig {
    fn default() -> Self {
        Self {
            enable: false,
            force_dns_mapping: false,
            parse_pure_ip: true,
            override_destination: false,
            tls: Some(SniffProtocolConfig {
                ports: PortMatcher::new(vec![
                    PortRange::Single(443),
                    PortRange::Single(8443),
                ]),
                override_destination: None,
            }),
            http: Some(SniffProtocolConfig {
                ports: PortMatcher::new(vec![
                    PortRange::Single(80),
                    PortRange::Range(8080, 8880),
                ]),
                override_destination: Some(true),
            }),
            quic: Some(SniffProtocolConfig {
                ports: PortMatcher::new(vec![PortRange::Single(443)]),
                override_destination: None,
            }),
            skip_domains: Arc::default(),
            force_domains: Arc::default(),
        }
    }
}

pub struct Sniffer {
    pub config: SnifferConfig,
    tcp_neg_cache: TcpSniffNegCache,
}

pub type ArcSniffer = Arc<Sniffer>;

impl Sniffer {
    pub fn new(config: SnifferConfig) -> Self {
        Self {
            config,
            tcp_neg_cache: TcpSniffNegCache::new(),
        }
    }

    pub fn parse_pure_ip(&self) -> bool {
        self.config.parse_pure_ip
    }

    pub fn should_force_sniff(&self, dest: &SocksAddr) -> bool {
        if let Some(domain) = dest.domain() {
            self.config.force_domains.matches(domain)
        } else {
            false
        }
    }

    pub fn is_domain_skipped(&self, domain: &str) -> bool {
        self.config.skip_domains.matches(domain)
    }

    /// Sniff a TCP client stream.
    /// Returns: `(Option<sniffed_domain>, AnyStream, override_destination)`
    pub async fn sniff_stream(
        &self, sess: &Session, mut stream: AnyStream,
    ) -> (Option<String>, AnyStream, bool) {
        if !self.config.enable {
            return (None, stream, false);
        }
        let port = sess.destination.port();
        let orig_dest = sess.orig_destination.as_ref().unwrap_or(&sess.destination);
        // If sess.destination is already a domain (from reverse lookup or domain inbound),
        // it is not treated as a pure IP. Reverse lookup takes precedence over sniffing
        // unless explicitly forced via force_domains.
        let is_pure_ip = !sess.destination.is_domain();
        let force = self.should_force_sniff(&sess.destination)
            || self.should_force_sniff(orig_dest);
        if !force && !(is_pure_ip && self.config.parse_pure_ip) {
            return (None, stream, false);
        }

        let tls = self.config.tls.as_ref().filter(|cfg| cfg.ports.contains(port));
        let http = self.config.http.as_ref().filter(|cfg| cfg.ports.contains(port));
        if tls.is_none() && http.is_none() {
            return (None, stream, false);
        }

        let now = Instant::now();
        let ip_target = match orig_dest {
            SocksAddr::Ip(addr) => Some(*addr),
            _ => match sess.destination {
                SocksAddr::Ip(addr) => Some(addr),
                _ => None,
            },
        };
        if let Some(addr) = ip_target
            && !force && self.tcp_neg_cache.should_skip(&addr, now)
        {
            trace!("skip sniffing for {} by negative cache", addr);
            return (None, stream, false);
        }

        let mut buf = SlideBuffer::new(MAX_SNIFF_BUFFER_SIZE);
        let mut prefetch = Prefetch::new(tls.is_some(), http.is_some());
        let read = prefetch.read(&mut stream, &mut buf);
        let failure = match timeout(DEFAULT_SNIFF_TIMEOUT, read).await {
            Ok(Ok(unsupported)) => unsupported.then_some(Failure::Unsupported),
            Ok(Err(e)) => {
                trace!("sniff stream read error for {}: {}", sess, e);
                None
            }
            Err(_) => {
                trace!("sniff stream timeout for {}", sess);
                buf.is_empty().then_some(Failure::SilentTimeout)
            }
        };

        let data = buf.as_slice();
        let parsed = match data.first() {
            None => None,
            Some(0x16) => tls.and_then(|cfg| {
                prefetch.tls.domain(data).map(|d| (cfg, d, "TLS SNI"))
            }),
            Some(_) => http.and_then(|cfg| {
                http::parse_http_host(data).map(|d| (cfg, d, "HTTP Host"))
            }),
        };
        if let Some(addr) = ip_target {
            // A skipped domain still proves that this target supports sniffing.
            if parsed.is_some() {
                self.tcp_neg_cache.note_success(&addr);
            } else if let Some(kind) = failure {
                self.tcp_neg_cache.note_failure(addr, Instant::now(), kind);
            }
        }
        if buf.is_empty() {
            return (None, stream, false);
        }
        let result = parsed.and_then(|(cfg, domain, protocol)| {
            let accepted = self.accept(cfg, domain)?;
            debug!("sniffed {} `{}` for {}", protocol, accepted.0, sess);
            Some(accepted)
        });
        let wrapped = AnyStream::new(PrefixedStream::new(buf, stream));
        match result {
            Some((domain, override_dest)) => (Some(domain), wrapped, override_dest),
            None => (None, wrapped, false),
        }
    }

    fn accept(&self, cfg: &SniffProtocolConfig, domain: String) -> Option<(String, bool)> {
        if self.is_domain_skipped(&domain) { return None; }
        Some((domain, cfg.override_destination.unwrap_or(self.config.override_destination)))
    }

    pub(crate) fn sniff_datagram(
        &self, port: u16, data: &[u8], state: &mut QuicSniffer,
    ) -> ControlFlow<Option<(String, bool)>> {
        let Some(cfg) = self.config.quic.as_ref()
            .filter(|cfg| self.config.enable && cfg.ports.contains(port))
        else {
            return Break(None);
        };
        state.feed(data).map_break(|domain| domain.and_then(|d| self.accept(cfg, d)))
    }
}

#[cfg(test)]
mod tests;
