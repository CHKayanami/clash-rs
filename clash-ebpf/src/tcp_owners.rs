//! A lease can only defer collection. It never writes FLOW_TRACK, so route
//! replacements remain protected and a late drop cannot retire a reused tuple.
use std::{
    collections::{HashMap, VecDeque},
    fmt::{self, Debug, Formatter},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};
use tracing::error;
use clash_ebpf_common::{RedirectTuple, TrackingGcRequest, GC_FLOW,
    tracking::{TCP_CLOSING_TIMEOUT, needs_owner_check, token}};

const GRACE: Duration = Duration::from_secs(TCP_CLOSING_TIMEOUT as u64);

#[derive(Clone, Default)]
pub(crate) struct TcpOwners(Arc<Mutex<Registry>>);

#[derive(Default)]
struct Registry {
    counts: HashMap<RedirectTuple, usize>,
    releases: VecDeque<(Instant, RedirectTuple)>,
}

impl Registry {
    // Return true if the work limit was reached. Each deadline accounts for
    // one lease, including when the same tuple was accepted again meanwhile.
    fn reap(&mut self, now: Instant, limit: usize) -> bool {
        for _ in 0..limit {
            let Some(&(deadline, key)) = self.releases.front() else { return false; };
            if deadline > now { return false; }
            self.releases.pop_front();
            match self.counts.get_mut(&key) {
                Some(count) if *count > 1 => *count -= 1,
                Some(_) => { self.counts.remove(&key); }
                None => error!("released TCP lease has no registered owner"),
            }
        }
        true
    }
}

pub(crate) struct TcpLease {
    owners: TcpOwners,
    key: RedirectTuple,
}

impl Debug for TcpLease {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("TcpLease")
    }
}

impl Drop for TcpLease {
    fn drop(&mut self) {
        // Keep the return route for final kernel ACKs after the relay exits.
        let mut registry = self.owners.registry();
        let now = Instant::now();
        // Bound work on the relay thread even after a burst of releases.
        registry.reap(now, 2);
        registry.releases.push_back((now + GRACE, self.key));
    }
}

fn address(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn requires_lease(request: &TrackingGcRequest) -> bool {
    request.kind == GC_FLOW && request.tuple.proto == 6
        && needs_owner_check(token(request.activity))
}

impl TcpOwners {
    fn registry(&self) -> MutexGuard<'_, Registry> {
        // A panicking GC callback can poison the lock without mutating counts.
        // In particular, lease drops during unwinding must still enqueue.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn reap(&self, now: Instant) {
        // Release the mutex between chunks so accepts can make progress.
        while self.registry().reap(now, 256) {}
    }

    pub(crate) fn acquire(&self, src: SocketAddr, dst: SocketAddr) -> TcpLease {
        let key = RedirectTuple {
            src_ip: address(src.ip()), dst_ip: address(dst.ip()),
            src_port: src.port(), dst_port: dst.port(),
            ip_version: if src.is_ipv4() { 4 } else { 6 }, proto: 6, _pad: [0; 2],
        };
        let mut registry = self.registry();
        *registry.counts.entry(key).or_default() += 1;
        TcpLease { owners: self.clone(), key }
    }

    pub(crate) fn is_owned(&self, request: &TrackingGcRequest) -> bool {
        requires_lease(request) && self.registry().counts.contains_key(&request.tuple)
    }

    // Admission can race the initial filter while a batch is filling.
    pub(crate) fn collect(
        &self, requests: &mut Vec<TrackingGcRequest>,
        run: impl FnOnce(&[TrackingGcRequest]) -> Result<u32, String>,
    ) -> Result<u32, String> {
        if !requests.iter().any(requires_lease) { return run(requests); }
        let registry = self.registry();
        requests.retain(|r| !requires_lease(r) || !registry.counts.contains_key(&r.tuple));
        if requests.is_empty() { return Ok(0); }
        // Only an unowned proxy TCP candidate needs to exclude admission
        // through the conditional kernel deletion.
        if !requests.iter().any(requires_lease) {
            drop(registry);
        }
        run(requests)
    }
}

#[cfg(test)]
impl TcpOwners {
    pub(crate) fn expire_grace(&self) {
        let now = Instant::now();
        for (deadline, _) in &mut self.registry().releases {
            *deadline = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::pending, panic::catch_unwind, sync::TryLockError};

    #[test]
    fn recheck_excludes_new_owners_and_unlocks_ordinary_work() {
        let owners = TcpOwners::default();
        let src: SocketAddr = "[2001:db8::1]:1234".parse().unwrap();
        let dst: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let tcp = TrackingGcRequest {
            tuple: RedirectTuple { src_ip: address(src.ip()), dst_ip: address(dst.ip()),
                src_port: src.port(), dst_port: dst.port(), proto: 6, ip_version: 6,
                ..RedirectTuple::default() },
            kind: GC_FLOW, ..TrackingGcRequest::default()
        };
        let mut udp = tcp;
        udp.tuple.proto = 17;
        assert!(!owners.is_owned(&tcp));
        owners.collect(&mut vec![tcp], |_| {
            assert!(matches!(owners.0.try_lock(), Err(TryLockError::WouldBlock)));
            Ok(0)
        }).unwrap();
        let mut batch = vec![tcp, udp];
        let _new = owners.acquire(src, dst);
        assert!(owners.is_owned(&tcp));
        owners.collect(&mut batch, |remaining| {
            assert_eq!(remaining.len(), 1);
            assert_eq!(remaining[0].tuple.proto, 17);
            assert!(owners.0.try_lock().is_ok());
            Ok(1)
        }).unwrap();
        owners.collect(&mut vec![tcp], |_| panic!("empty batch")).unwrap();
    }

    #[test]
    fn poisoned_registry_still_releases_leases() {
        let owners = TcpOwners::default();
        let lease = owners.acquire("192.0.2.1:1234".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap());
        assert!(catch_unwind(|| {
            let _guard = owners.registry();
            panic!("simulated collector panic");
        }).is_err());
        drop(lease);
        owners.reap(Instant::now() + GRACE);
        assert!(owners.registry().counts.is_empty());
    }

    #[test]
    fn release_burst_is_reaped_in_chunks_without_more_traffic() {
        let owners = TcpOwners::default();
        let src = "192.0.2.1:1234".parse().unwrap();
        let dst = "192.0.2.2:443".parse().unwrap();
        for _ in 0..600 { drop(owners.acquire(src, dst)); }
        owners.expire_grace();
        drop(owners.acquire(src, dst));
        assert_eq!(owners.registry().releases.len(), 599);
        owners.reap(Instant::now());
        assert_eq!(owners.registry().releases.len(), 1);
        owners.reap(Instant::now() + GRACE);
        assert!(owners.registry().counts.is_empty());
    }

    #[tokio::test]
    async fn cancelled_relay_cannot_release_a_reused_ipv6_tuple() {
        let owners = TcpOwners::default();
        let src = "[2001:db8::1]:1234".parse().unwrap();
        let dst = "[2001:db8::2]:443".parse().unwrap();
        let old = owners.acquire(src, dst);
        let key = old.key;
        assert_eq!(key.ip_version, 6);
        assert_eq!(key.src_ip, address(src.ip()));
        assert_eq!(key.dst_ip, address(dst.ip()));
        let task = tokio::spawn(async move {
            let _lease = old;
            pending::<()>().await;
        });
        let new = owners.acquire(src, dst);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        owners.reap(Instant::now() + GRACE);
        let request = TrackingGcRequest { tuple: key, kind: GC_FLOW,
            generation: 42, ..TrackingGcRequest::default() };
        let eligible = || owners.collect(&mut vec![request], |_| Ok(1)).unwrap();
        assert_eq!(eligible(), 0);
        drop(new);
        assert_eq!(eligible(), 0);
        owners.reap(Instant::now() + GRACE);
        assert_eq!(eligible(), 1);
    }
}
