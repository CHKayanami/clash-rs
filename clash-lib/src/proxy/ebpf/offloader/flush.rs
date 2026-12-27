use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use clash_ebpf::EbpfManager;
use tokio::sync::Notify;
use tokio::task::yield_now;
use tokio::time::sleep;
use tracing::warn;

use super::{DirectOffloader, Runtime, RunMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrepareOutcome {
    Idle,
    DeferredAdds,
    Ready,
}

#[derive(Default)]
struct Batch {
    add4: Vec<Ipv4Addr>,
    add6: Vec<Ipv6Addr>,
    del4: Vec<Ipv4Addr>,
    del6: Vec<Ipv6Addr>,
}

impl Batch {
    #[cfg(test)]
    fn prepare(&mut self, runtime: &mut Runtime) -> bool {
        self.prepare_with_add_gate(runtime, true) == PrepareOutcome::Ready
    }

    fn prepare_with_add_gate(
        &mut self,
        runtime: &mut Runtime,
        allow_add: bool,
    ) -> PrepareOutcome {
        self.add4.clear();
        self.add6.clear();
        self.del4.clear();
        self.del6.clear();
        let state = &mut runtime.state;
        let repairing = !runtime.uncertain.is_empty();
        let mut deferred_add = false;
        state.dirty_ips.retain(|ip| {
            let add = runtime.mode != RunMode::Global && state.desired.contains(ip);
            if add == state.applied.contains(ip) && !runtime.uncertain.contains(ip) {
                return false;
            }
            // Finish the uncertain batch before admitting new additions.
            // Deletes always take priority, including newly observed vetoes.
            if repairing && add && !runtime.uncertain.contains(ip) {
                return true;
            }
            // Conservatively defer new DIRECT offload additions while the
            // DIRECT snapshot is known to lag behind a routing invalidation.
            // Deletions always flush immediately so revocations are not delayed.
            if add && !allow_add {
                deferred_add = true;
                return true;
            }
            match (add, ip) {
                (true, IpAddr::V4(v)) => self.add4.push(*v),
                (true, IpAddr::V6(v)) => self.add6.push(*v),
                (false, IpAddr::V4(v)) => self.del4.push(*v),
                (false, IpAddr::V6(v)) => self.del6.push(*v),
            }
            true
        });
        if !self.add4.is_empty()
            || !self.add6.is_empty()
            || !self.del4.is_empty()
            || !self.del6.is_empty()
        {
            PrepareOutcome::Ready
        } else if deferred_add {
            PrepareOutcome::DeferredAdds
        } else {
            PrepareOutcome::Idle
        }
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

#[cfg(test)]
pub(super) fn prepare_for_test(
    runtime: &mut Runtime,
    allow_add: bool,
) -> (bool, usize, usize) {
    let mut batch = Batch::default();
    let outcome = batch.prepare_with_add_gate(runtime, allow_add);
    (
        outcome == PrepareOutcome::DeferredAdds,
        batch.add4.len() + batch.add6.len(),
        batch.del4.len() + batch.del6.len(),
    )
}

pub(super) async fn run(
    owner: Weak<DirectOffloader>, manager: Weak<EbpfManager>, notify: Arc<Notify>,
) {
    let mut batch = Batch::default();
    let mut delay = Duration::from_secs(1);
    let mut deferred_adds = false;
    loop {
        if deferred_adds {
            deferred_adds = false;
            let route_state = owner
                .upgrade()
                .and_then(|handle| handle.route_state().cloned());
            if let Some(hub) = route_state {
                let epoch_wait = hub.direct_epoch_notified();
                tokio::pin!(epoch_wait);
                epoch_wait.as_mut().enable();
                let still_stale = owner
                    .upgrade()
                    .is_some_and(|handle| !handle.is_direct_epoch_synced());
                if still_stale {
                    tokio::select! {
                        _ = notify.notified() => {}
                        _ = epoch_wait => {}
                    }
                }
            } else {
                notify.notified().await;
            }
        } else {
            notify.notified().await;
        }
        loop {
            let Some(handle) = owner.upgrade() else { return; };
            handle.sync_published_direct_snapshot();
            let allow_add = handle.is_direct_epoch_synced();
            match batch.prepare_with_add_gate(&mut handle.runtime.lock(), allow_add) {
                PrepareOutcome::Idle => break,
                PrepareOutcome::DeferredAdds => {
                    deferred_adds = true;
                    break;
                }
                PrepareOutcome::Ready => {}
            }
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
            let mut runtime = Runtime::new(None, 0);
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
        let mut runtime = Runtime::new(None, 0);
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

    #[test]
    fn prepare_defers_additions_but_flushes_deletes_when_epoch_is_stale() {
        let mut runtime = Runtime::new(None, 0);
        let mut batch = Batch::default();
        let add_ip = IpAddr::from([1, 2, 3, 4]);
        let del_ip = IpAddr::from([5, 6, 7, 8]);

        runtime.state.desired.insert(add_ip);
        runtime.state.dirty_ips.insert(add_ip);
        runtime.state.applied.insert(del_ip);
        runtime.state.dirty_ips.insert(del_ip);

        // Stale epoch: delete flushes immediately while add stays deferred.
        assert_eq!(
            batch.prepare_with_add_gate(&mut runtime, false),
            PrepareOutcome::Ready
        );
        assert!(batch.add4.is_empty());
        assert_eq!(batch.del4, vec![Ipv4Addr::new(5, 6, 7, 8)]);
        batch.finish(&mut runtime, true);
        assert!(!runtime.state.applied.contains(&del_ip));
        assert!(runtime.state.dirty_ips.contains(&add_ip));

        // With only deferred adds left and epoch still stale, report DeferredAdds.
        assert_eq!(
            batch.prepare_with_add_gate(&mut runtime, false),
            PrepareOutcome::DeferredAdds
        );
        assert!(batch.add4.is_empty());

        // Once epoch catches up, the deferred add flushes cleanly.
        assert_eq!(
            batch.prepare_with_add_gate(&mut runtime, true),
            PrepareOutcome::Ready
        );
        assert_eq!(batch.add4, vec![Ipv4Addr::new(1, 2, 3, 4)]);
        batch.finish(&mut runtime, true);
        assert!(runtime.state.applied.contains(&add_ip));
        assert!(runtime.state.dirty_ips.is_empty());
    }

}
