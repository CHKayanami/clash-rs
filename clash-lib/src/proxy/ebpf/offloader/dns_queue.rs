use std::net::IpAddr;
use std::sync::Weak;

use futures::{StreamExt, stream};
use tokio::sync::mpsc;

use super::{
    DirectOffloader, Dispatcher, DnsObservation, DomainKey, Observation, Policy,
    Runtime, evaluate_dns_offload, normalize_domain,
};

pub(super) const DNS_QUEUE_CAPACITY: usize = 1024;
const DNS_MAX_CONCURRENCY: usize = 8;

pub(super) struct DnsWork {
    domain: DomainKey,
    family: usize,
    ips: Vec<IpAddr>,
    id: u64,
}

#[derive(Default)]
pub(super) struct Pending {
    queued: [Option<Vec<IpAddr>>; 2],
    in_queue: bool,
    tickets: [u64; 2],
}

impl Runtime {
    fn enqueue_by_family(&mut self, domain: DomainKey, by_family: [Vec<IpAddr>; 2]) {
        self.dns_sequence = self.dns_sequence.wrapping_add(1).max(1);
        let id = self.dns_sequence;
        let pending = self.pending.entry(domain).or_default();
        for (family, ips) in by_family.into_iter().enumerate() {
            if !ips.is_empty() {
                pending.tickets[family] = id;
                pending.queued[family] = Some(ips);
            }
        }
    }

    fn dequeue(&mut self, domain: &DomainKey) -> [Option<DnsWork>; 2] {
        let Some(pending) = self.pending.get_mut(domain) else {
            return [None, None];
        };
        if !pending.in_queue {
            return [None, None];
        }
        pending.in_queue = false;
        let mut works = [None, None];
        for (family, slot) in works.iter_mut().enumerate() {
            if let Some(ips) = pending.queued[family].take() {
                let id = pending.tickets[family];
                if id != 0 {
                    *slot = Some(DnsWork { domain: domain.clone(), family, ips, id });
                }
            }
        }
        if pending.tickets == [0; 2] {
            self.pending.remove(domain);
        }
        works
    }

    fn is_current(&self, work: &DnsWork) -> bool {
        self.pending
            .get(&work.domain)
            .is_some_and(|pending| pending.tickets[work.family] == work.id)
    }

    // A and AAAA replies complete independently per family. An intervening
    // route observation removes `pending`, invalidating both families.
    fn complete(&mut self, work: DnsWork, policy: Policy) {
        let Some(pending) = self.pending.get_mut(&work.domain) else { return; };
        if pending.tickets[work.family] != work.id { return; }
        pending.tickets[work.family] = 0;
        if pending.tickets == [0; 2] && !pending.in_queue {
            self.pending.remove(&work.domain);
        }
        self.observe(Observation::Dns(DnsObservation {
            domain: work.domain,
            family: work.family,
            ips: work.ips,
            policy,
        }));
    }

    #[cfg(test)]
    fn enqueue_and_dequeue(
        &mut self,
        handle: &DirectOffloader,
        domain: DomainKey,
        ips: &[IpAddr],
    ) -> [Option<DnsWork>; 2] {
        let by_family = handle.prepare_dns_by_family(ips);
        if by_family[0].is_empty() && by_family[1].is_empty() {
            return [None, None];
        }
        self.enqueue_by_family(domain.clone(), by_family);
        self.pending.get_mut(&domain).unwrap().in_queue = true;
        self.dequeue(&domain)
    }
}

impl DirectOffloader {
    pub(crate) fn enqueue_dns(&self, raw: &str, ips: &[IpAddr]) {
        if ips.is_empty() { return; }
        let Some(domain) = normalize_domain(raw) else { return; };
        let by_family = self.prepare_dns_by_family(ips);
        if by_family[0].is_empty() && by_family[1].is_empty() { return; }

        let notify = {
            let mut rt = self.runtime.lock();
            if rt.pending.get(&domain).is_some_and(|pending| pending.in_queue) {
                rt.enqueue_by_family(domain, by_family);
                return;
            }
            match self.dns_tx.try_reserve() {
                Ok(permit) => {
                    rt.enqueue_by_family(domain.clone(), by_family);
                    rt.pending.get_mut(&domain).unwrap().in_queue = true;
                    permit.send(domain);
                    return;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Handle saturation under the same lock so a newer enqueue
                    // cannot race in and be erased or overwritten by this drop.
                    rt.pending.remove(&domain);
                    rt.state.dns_dropped += 1;
                    for (family, family_ips) in by_family.into_iter().enumerate() {
                        if family_ips.is_empty() { continue; }
                        rt.observe(Observation::Dns(DnsObservation {
                            domain: domain.clone(),
                            family,
                            ips: family_ips,
                            policy: Policy::proxy_veto(),
                        }));
                    }
                    !rt.state.dirty_ips.is_empty()
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return,
            }
        };
        if notify {
            self.notify.notify_one();
        }
    }
}

pub(super) async fn run(
    owner: Weak<DirectOffloader>, dispatcher: Weak<Dispatcher>, rx: mpsc::Receiver<DomainKey>,
) {
    stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|domain| (domain, rx)) })
        .for_each_concurrent(DNS_MAX_CONCURRENCY, |domain| {
            let owner = owner.clone();
            let dispatcher = dispatcher.clone();
            async move {
                let jobs = {
                    let Some(handle) = owner.upgrade() else { return; };
                    let mut rt = handle.runtime.lock();
                    rt.dequeue(&domain)
                };
                for work in jobs.into_iter().flatten() {
                    let Some(handle) = owner.upgrade() else { return; };
                    if !handle.runtime.lock().is_current(&work) { continue; }
                    drop(handle);
                    let Some(disp) = dispatcher.upgrade() else { return; };
                    let (action, outbound, eligible) =
                        evaluate_dns_offload(&disp, &work.domain, &work.ips).await;
                    drop(disp);
                    let Some(handle) = owner.upgrade() else { return; };
                    let policy = Policy::new(action, Some(outbound), eligible);
                    handle.update(|rt| {
                        rt.complete(work, policy);
                    });
                }
            }
        }).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::ebpf::offloader::RoutingAction;

    #[tokio::test]
    async fn saturated_queue_withdraws_direct_and_invalidates_pending_dns() {
        let handle = DirectOffloader::recording();
        let ip = IpAddr::from([1, 2, 3, 4]);
        handle.update(|rt| rt.observe(Observation::Dns(DnsObservation {
            domain: "example.org".into(),
            family: 0,
            ips: vec![ip],
            policy: Policy::new(RoutingAction::Direct, None, true),
        })));
        for i in 0..DNS_QUEUE_CAPACITY {
            handle.enqueue_dns(&format!("fill-{i}.example"), &[ip]);
        }
        handle.enqueue_dns("example.org", &[ip]);
        assert_eq!(handle.status().1.dns_dropped, 1);
        assert!(!handle.query_ip(ip).desired);
        assert!(!handle.runtime.lock().pending.contains_key("example.org"));

        // Reserved / skipped IPs are filtered before touching the queue.
        handle.enqueue_dns("loopback.example", &[IpAddr::from([127, 0, 0, 1])]);
        assert_eq!(handle.status().1.dns_dropped, 1);
    }

    #[tokio::test]
    async fn saturated_dual_stack_partial_rejection_still_vetoes_shared_ips() {
        use super::super::OffloadDesiredState;
        let handle = DirectOffloader::recording();
        handle.runtime.lock().state = OffloadDesiredState::with_capacity(2, 2, 4);

        let shared_v4 = IpAddr::from([203, 0, 113, 1]);
        let old_v4 = IpAddr::from([203, 0, 113, 2]);
        let sat_v4 = IpAddr::from([203, 0, 113, 3]);
        let shared_v6: IpAddr = "2001:db8::1".parse().unwrap();
        let shared_v6_b: IpAddr = "2001:db8::2".parse().unwrap();
        let new_v6: IpAddr = "2001:db8::3".parse().unwrap();
        let direct = Policy::new(RoutingAction::Direct, Some("DIRECT".into()), true);

        // Two Direct owners share both IPv6 addresses so IPv6 is full and un-evictable;
        // `evictable.example` holds a unique IPv4 so IPv4 reclamation can still succeed.
        handle.update(|rt| {
            rt.observe(Observation::Dns(DnsObservation {
                domain: "direct-a.example".into(), family: 0, ips: vec![shared_v4], policy: direct.clone(),
            }));
            rt.observe(Observation::Dns(DnsObservation {
                domain: "direct-a.example".into(), family: 1, ips: vec![shared_v6, shared_v6_b], policy: direct.clone(),
            }));
            rt.observe(Observation::Dns(DnsObservation {
                domain: "direct-b.example".into(), family: 1, ips: vec![shared_v6, shared_v6_b], policy: direct.clone(),
            }));
            rt.observe(Observation::Dns(DnsObservation {
                domain: "evictable.example".into(), family: 0, ips: vec![old_v4], policy: direct.clone(),
            }));
        });
        assert!(handle.query_ip(shared_v4).desired);
        assert!(handle.query_ip(shared_v6).desired);
        assert!(handle.query_ip(old_v4).desired);

        for i in 0..DNS_QUEUE_CAPACITY {
            handle.enqueue_dns(&format!("fill-{i}.example"), &[shared_v4]);
        }

        // Dual-stack saturation drop: IPv4 commits (evicting `evictable.example`), while
        // IPv6 hits `max_v6_ips` and rolls back, yet must still veto `shared_v6`.
        handle.enqueue_dns("saturated.example", &[shared_v4, sat_v4, shared_v6, new_v6]);

        let (_, counts) = handle.status();
        assert_eq!(counts.dns_dropped, 1);
        assert_eq!(counts.tracked_v4, 2);
        assert_eq!(counts.tracked_v6, 2);
        assert!(!handle.query_ip(shared_v4).desired);
        assert!(!handle.query_ip(shared_v6).desired);
        assert_eq!(handle.query_ip(shared_v6).effective_status, "vetoed");
        assert!(handle.query_ip(shared_v6_b).desired);
        assert_eq!(handle.query_ip(new_v6).effective_status, "not_tracked");
        assert!(handle.query_domain("saturated.example").unwrap().found);
        assert!(handle.query_domain("direct-a.example").unwrap().found);
        assert!(handle.query_domain("direct-b.example").unwrap().found);
        assert!(!handle.runtime.lock().pending.contains_key("saturated.example"));
    }

    #[tokio::test]
    async fn repeated_domain_coalesces_without_saturating_queue() {
        let handle = DirectOffloader::recording();
        let ip1 = IpAddr::from([1, 2, 3, 4]);
        let ip2 = IpAddr::from([1, 2, 3, 5]);
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        for _ in 0..(DNS_QUEUE_CAPACITY * 2) {
            handle.enqueue_dns("hot.example", &[ip1]);
        }
        handle.enqueue_dns("hot.example", &[ip2]);
        handle.enqueue_dns("hot.example", &[v6]);
        assert_eq!(handle.status().1.dns_dropped, 0);
        let [w_v4, w_v6] = handle.runtime.lock().dequeue(&"hot.example".into());
        assert_eq!(w_v4.unwrap().ips, vec![ip2]);
        assert_eq!(w_v6.unwrap().ips, vec![v6]);
    }

    #[tokio::test]
    async fn stale_dns_cannot_restore_veto_or_discard_another_family() {
        let handle = DirectOffloader::recording();
        let mut rt = Runtime::new(handle.runtime.lock().snapshot.clone());
        let ip = IpAddr::from([1, 2, 3, 4]);
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let [first_v4, first_v6] = rt.enqueue_and_dequeue(&handle, "example.org".into(), &[ip, v6]);
        let [next_v4, next_v6] = rt.enqueue_and_dequeue(&handle, "example.org".into(), &[ip]);
        assert!(next_v6.is_none());
        rt.complete(next_v4.unwrap(), Policy::proxy_veto());
        rt.complete(first_v4.unwrap(), Policy::new(RoutingAction::Direct, None, true));
        rt.complete(first_v6.unwrap(), Policy::new(RoutingAction::Direct, None, true));
        assert!(rt.pending.is_empty());
        let detail = rt.state.query_domain("example.org", rt.mode).unwrap();
        assert_eq!(detail.ips.len(), 2);
        assert_eq!(detail.action, "proxy");
        assert!(!rt.state.desired.contains(&ip));
        assert!(!rt.state.desired.contains(&v6));
    }

    #[tokio::test]
    async fn dual_stack_in_order_and_out_of_order_never_relax_proxy_to_direct() {
        let handle = DirectOffloader::recording();
        let mut rt = Runtime::new(handle.runtime.lock().snapshot.clone());
        let v4 = IpAddr::from([203, 0, 113, 10]);
        let v6: IpAddr = "2001:db8::10".parse().unwrap();
        let direct = Policy::new(RoutingAction::Direct, Some("DIRECT".into()), true);
        let proxy = Policy::new(RoutingAction::Proxy, Some("PROXY".into()), true);

        // 1. Normal forward order: A (Proxy) completes before AAAA (Direct).
        let [w_v4, w_v6] = rt.enqueue_and_dequeue(&handle, "forward.example".into(), &[v4, v6]);
        rt.complete(w_v4.unwrap(), proxy.clone());
        rt.complete(w_v6.unwrap(), direct.clone());
        assert!(!rt.state.desired.contains(&v4));
        assert!(!rt.state.desired.contains(&v6));

        // Subsequent IPv4 Direct observation replaces the Proxy policy and restores offload.
        let [refresh_v4, _] = rt.enqueue_and_dequeue(&handle, "forward.example".into(), &[v4]);
        rt.complete(refresh_v4.unwrap(), direct.clone());
        assert!(rt.state.desired.contains(&v4));
        assert!(rt.state.desired.contains(&v6));

        // 2. Out-of-order completion: newer AAAA (Direct) completes before older A (Proxy).
        let [first_v4, _] = rt.enqueue_and_dequeue(&handle, "reverse.example".into(), &[v4]);
        let [_, second_v6] = rt.enqueue_and_dequeue(&handle, "reverse.example".into(), &[v6]);
        rt.complete(second_v6.unwrap(), direct.clone());
        assert!(rt.state.desired.contains(&v6));
        rt.complete(first_v4.unwrap(), proxy.clone());
        assert!(!rt.state.desired.contains(&v4));
        assert!(!rt.state.desired.contains(&v6));

        // 3. Evicted newer owner: older Proxy still vetoes a shared IP held by another Direct owner.
        let shared = IpAddr::from([203, 0, 113, 20]);
        rt.observe(Observation::Dns(DnsObservation {
            domain: "direct.example".into(),
            family: 0,
            ips: vec![shared],
            policy: direct.clone(),
        }));
        assert!(rt.state.desired.contains(&shared));

        let [older_v4, _] = rt.enqueue_and_dequeue(&handle, "evicted.example".into(), &[shared]);
        let [_, newer_v6] = rt.enqueue_and_dequeue(&handle, "evicted.example".into(), &[v6]);
        rt.complete(newer_v6.unwrap(), direct);
        rt.state.evict_domain_for_test("evicted.example");
        rt.complete(older_v4.unwrap(), proxy);
        assert!(!rt.state.desired.contains(&shared));
    }

    #[tokio::test]
    async fn dns_canonicalizes_ipv4_mapped_ipv6_addresses() {
        let handle = DirectOffloader::recording();
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let mapped_public: IpAddr = "::ffff:203.0.113.5".parse().unwrap();
        let canonical = IpAddr::from([203, 0, 113, 5]);
        assert!(handle.prepare_dns_by_family(&[mapped_loopback]).iter().all(Vec::is_empty));
        let [v4, v6] = handle.prepare_dns_by_family(&[mapped_public]);
        assert_eq!(v4, vec![canonical]);
        assert!(v6.is_empty());
        handle.update(|rt| rt.observe(Observation::Dns(DnsObservation {
            domain: "mapped.example".into(),
            family: 0,
            ips: v4,
            policy: Policy::new(RoutingAction::Direct, Some("DIRECT".into()), true),
        })));
        assert!(handle.query_ip(canonical).desired);
        assert!(handle.query_ip(mapped_public).desired);
    }
}
