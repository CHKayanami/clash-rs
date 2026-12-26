use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use clash_ebpf::EbpfManager;
use tokio::sync::Notify;
use tokio::task::yield_now;
use tokio::time::sleep;
use tracing::warn;

use super::{DirectOffloader, Runtime, RunMode};

#[derive(Default)]
struct Batch {
    add4: Vec<Ipv4Addr>,
    add6: Vec<Ipv6Addr>,
    del4: Vec<Ipv4Addr>,
    del6: Vec<Ipv6Addr>,
}

impl Batch {
    fn prepare(&mut self, runtime: &mut Runtime) -> bool {
        self.add4.clear();
        self.add6.clear();
        self.del4.clear();
        self.del6.clear();
        let state = &mut runtime.state;
        let repairing = !runtime.uncertain.is_empty();
        state.dirty_ips.retain(|ip| {
            let add = runtime.mode != RunMode::Global && state.desired.contains(ip);
            if add == state.applied.contains(ip) && !runtime.uncertain.contains(ip) {
                return false;
            }
            // Finish the uncertain batch before admitting new additions.
            // Deletes always take priority, including newly observed vetoes.
            if repairing && add && !runtime.uncertain.contains(ip) { return true; }
            match (add, ip) {
                (true, IpAddr::V4(v)) => self.add4.push(*v),
                (true, IpAddr::V6(v)) => self.add6.push(*v),
                (false, IpAddr::V4(v)) => self.del4.push(*v),
                (false, IpAddr::V6(v)) => self.del6.push(*v),
            }
            true
        });
        !state.dirty_ips.is_empty()
    }

    fn finish(&self, runtime: &mut Runtime, success: bool) {
        let state = &mut runtime.state;
        let adds = self.add4.iter().copied().map(IpAddr::V4)
            .chain(self.add6.iter().copied().map(IpAddr::V6));
        let deletes = self.del4.iter().copied().map(IpAddr::V4)
            .chain(self.del6.iter().copied().map(IpAddr::V6));
        for (ip, added) in adds.map(|ip| (ip, true)).chain(deletes.map(|ip| (ip, false))) {
            if !success {
                // A failed syscall may have applied a prefix, even when the
                // desired state has since reverted to the last confirmed state.
                runtime.uncertain.insert(ip);
                state.dirty_ips.insert(ip);
                continue;
            }
            runtime.uncertain.remove(&ip);
            if added { state.applied.insert(ip); } else { state.applied.remove(&ip); }
            if added == (runtime.mode != RunMode::Global && state.desired.contains(&ip)) {
                state.dirty_ips.remove(&ip);
            } else {
                state.dirty_ips.insert(ip);
            }
        }
    }
}

pub(super) async fn run(
    owner: Weak<DirectOffloader>, manager: Weak<EbpfManager>, notify: Arc<Notify>,
) {
    let mut batch = Batch::default();
    let mut delay = Duration::from_secs(1);
    loop {
        notify.notified().await;
        loop {
            let Some(handle) = owner.upgrade() else { return; };
            handle.refresh_routes();
            if !batch.prepare(&mut handle.runtime.lock()) { break; }
            drop(handle);
            let Some(mgr) = manager.upgrade() else { return; };
            let result = mgr.update_dynamic_bypass_batch(
                &batch.add4, &batch.add6, &batch.del4, &batch.del6,
            ).await;
            drop(mgr);
            let Some(handle) = owner.upgrade() else { return; };
            batch.finish(&mut handle.runtime.lock(), result.is_ok());
            drop(handle);
            if let Err(error) = result {
                warn!("dynamic bypass update failed: {error}, retrying in {delay:?}");
                sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(30));
            } else {
                delay = Duration::from_secs(1);
                yield_now().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn veto_during_flush_repairs_success_and_partial_failure() {
        for success in [true, false] {
            let mut runtime = Runtime::new(None);
            let mut batch = Batch::default();
            let ip = IpAddr::from([1, 2, 3, 4]);
            runtime.state.dirty_ips.insert(ip);
            runtime.state.desired.insert(ip);
            assert!(batch.prepare(&mut runtime));
            runtime.state.desired.remove(&ip);
            runtime.state.dirty_ips.remove(&ip);
            batch.finish(&mut runtime, success);
            assert!(batch.prepare(&mut runtime));
            assert_eq!(batch.del4.len(), 1);
            batch.finish(&mut runtime, true);
            assert!(!batch.prepare(&mut runtime));
            assert!(runtime.state.applied.is_empty());
            assert!(runtime.uncertain.is_empty());
        }
    }
    #[test]
    fn repeated_failure_bounds_retries_until_the_old_batch_is_repaired() {
        use super::super::{DnsObservation, Observation, Policy, RoutingAction};
        let mut runtime = Runtime::new(None);
        let mut batch = Batch::default();
        for n in 1..1000u32 {
            let ip = IpAddr::from(n.to_be_bytes());
            runtime.observe(Observation::Dns(DnsObservation {
                domain: "rotating.example".into(), family: 0, ips: vec![ip],
                policy: Policy::new(RoutingAction::Direct, None, true),
            }));
            assert!(batch.prepare(&mut runtime));
            batch.finish(&mut runtime, false);
            assert_eq!(runtime.uncertain.len(), 1);
            assert!(runtime.state.dirty_ips.len() <= 2);
        }
        assert!(batch.prepare(&mut runtime));
        assert_eq!(batch.del4.len(), 1);
        assert!(batch.add4.is_empty());
        batch.finish(&mut runtime, true);
        assert!(batch.prepare(&mut runtime));
        assert_eq!(batch.add4.len(), 1);
        batch.finish(&mut runtime, true);
        assert_eq!(runtime.state.desired, runtime.state.applied);
    }

}
