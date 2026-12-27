//! On-demand publication hub for group-level effective selections and DIRECT
//! outbound snapshots.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
};
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use std::sync::atomic::AtomicU64;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;

use arc_swap::ArcSwap;
use parking_lot::Mutex;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use tokio::sync::{Notify, futures::Notified, watch};
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use tokio_util::sync::CancellationToken;

#[cfg(all(target_os = "linux", feature = "ebpf"))]
use super::tracker::run_outbound_manager_publication_tracker;
use super::selection::resolve_live_group_state;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use crate::app::outbound::manager::OutboundManager;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use crate::proxy::RouteEpoch;
use crate::proxy::{OutboundNode, RouteChange, WeakOutboundNode, group::WeakProxyGroup};

/// Synchronous observer notified whenever a subscribed group's effective
/// `GroupRouteState` changes. Implementations must be lightweight and
/// non-blocking.
pub(crate) trait GroupRouteObserver: Send + Sync {
    fn on_group_route_changed(&self, state: &GroupRouteState);
}

/// One `UrlTest` group along a resolved stable chain paired with the concrete
/// direct member that was chosen at resolution time, so live traffic commits
/// sticky hysteresis for the exact member it used.
#[derive(Clone, Debug)]
pub(crate) struct UrlTestStep {
    pub(crate) group: WeakProxyGroup,
    pub(crate) selected: WeakOutboundNode,
}

impl UrlTestStep {
    fn ptr_eq(&self, other: &Self) -> bool {
        self.group.ptr_eq(&other.group) && self.selected.ptr_eq(&other.selected)
    }
}

/// Effective routing state of a proxy group.
#[derive(Clone, Debug, Default)]
pub(crate) struct GroupRouteState {
    /// Final resolved node after walking stable nested groups. Stops at a
    /// dynamic group (`LoadBalance` / `Smart`) so per-request selection stays
    /// intact.
    pub(crate) resolved: Option<OutboundNode>,
    /// Combined UDP eligibility across the resolved chain.
    pub(crate) udp_allowed: bool,
    /// Non-empty when resolution failed (empty group or cyclic/too-deep chain).
    pub(crate) error: Option<String>,
    /// `UrlTest` steps along the resolved stable chain, so actual traffic
    /// consumers (such as DNS queries) can commit sticky hysteresis once per
    /// generation without background refreshes mutating sticky state.
    pub(crate) urltests: Option<Arc<[UrlTestStep]>>,
    /// Monotonically incremented whenever effective routing metadata changes
    /// (including `UrlTest` chain switches that still resolve to the same leaf).
    pub(crate) generation: u64,
}

impl GroupRouteState {
    pub(crate) fn urltests(&self) -> &[UrlTestStep] {
        self.urltests.as_deref().unwrap_or(&[])
    }

    /// True when the consumer-visible binding target (`resolved`, `udp_allowed`,
    /// `error`) is unchanged. Observers that manage connection pools only need
    /// to fire when this changes.
    pub(crate) fn same_binding(&self, other: &Self) -> bool {
        self.udp_allowed == other.udp_allowed
            && self.error == other.error
            && opt_node_ptr_eq(&self.resolved, &other.resolved)
    }

    /// True when both the binding target and the `UrlTest` sticky chain are
    /// unchanged.
    pub(crate) fn same_effective(&self, other: &Self) -> bool {
        self.same_binding(other)
            && urltest_steps_ptr_eq(self.urltests(), other.urltests())
    }
}

fn urltest_steps_ptr_eq(a: &[UrlTestStep], b: &[UrlTestStep]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.ptr_eq(y))
}

fn opt_node_ptr_eq(a: &Option<OutboundNode>, b: &Option<OutboundNode>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.ptr_eq(b),
        (None, None) => true,
        _ => false,
    }
}

/// RAII subscription handle providing lock-free shared snapshot access to a
/// subscribed group's latest `GroupRouteState`.
pub(crate) struct GroupRouteSubscription {
    state: Arc<ArcSwap<GroupRouteState>>,
}

impl GroupRouteSubscription {
    pub(crate) fn load(&self) -> Arc<GroupRouteState> {
        self.state.load_full()
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[derive(Clone, Debug, Default)]
pub(crate) struct DirectOutboundsState {
    pub(crate) direct: HashSet<Arc<str>>,
    pub(crate) generation: u64,
}

/// RAII subscription to the hub's authoritative DIRECT outbounds snapshot.
/// Notifies the coordinator when the last subscriber drops so eBPF DIRECT
/// tracking and epoch subscriptions can be cleaned up on demand.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub(crate) struct DirectOutboundsSubscription {
    rx: Option<watch::Receiver<Arc<DirectOutboundsState>>>,
    hub: Weak<RouteStateHub>,
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
impl DirectOutboundsSubscription {
    pub(crate) fn borrow(&self) -> watch::Ref<'_, Arc<DirectOutboundsState>> {
        self.rx
            .as_ref()
            .expect("direct subscription receiver alive until drop")
            .borrow()
    }

    pub(crate) async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.rx
            .as_mut()
            .expect("direct subscription receiver alive until drop")
            .changed()
            .await
    }

    #[cfg(test)]
    pub(crate) fn borrow_and_update(
        &mut self,
    ) -> watch::Ref<'_, Arc<DirectOutboundsState>> {
        self.rx
            .as_mut()
            .expect("direct subscription receiver alive until drop")
            .borrow_and_update()
    }

    #[cfg(test)]
    pub(crate) fn has_changed(&self) -> Result<bool, watch::error::RecvError> {
        self.rx
            .as_ref()
            .expect("direct subscription receiver alive until drop")
            .has_changed()
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
impl Drop for DirectOutboundsSubscription {
    fn drop(&mut self) {
        let Some(rx) = self.rx.take() else {
            return;
        };
        if let Some(hub) = self.hub.upgrade() {
            let notify = {
                let _guard = hub.direct_publish_lock.lock();
                drop(rx);
                if hub.direct_outbounds.receiver_count() == 0 {
                    hub.direct_outbounds
                        .send_replace(Arc::new(DirectOutboundsState::default()));
                    hub.direct_generation.store(0, Ordering::Release);
                    true
                } else {
                    false
                }
            };
            if notify {
                hub.subscribers_changed.notify();
            }
        }
    }
}

struct GroupChannel {
    node: WeakOutboundNode,
    state: Arc<ArcSwap<GroupRouteState>>,
    observers: Vec<Weak<dyn GroupRouteObserver>>,
}

pub(crate) struct TrackerRegistration {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    hub: Arc<RouteStateHub>,
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
impl Drop for TrackerRegistration {
    fn drop(&mut self) {
        self.hub.tracker_active.store(false, Ordering::Release);
    }
}

/// Shared publication hub owned by the outbound layer and consumed on demand
/// by DNS, eBPF, Dashboard, and other observers.
pub struct RouteStateHub {
    groups: Mutex<HashMap<usize, GroupChannel>>,
    has_groups: AtomicBool,
    subscribers_changed: RouteChange,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    direct_outbounds: watch::Sender<Arc<DirectOutboundsState>>,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    direct_publish_lock: Mutex<()>,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    direct_generation: AtomicU64,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    direct_epoch: Arc<RouteEpoch>,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    direct_epoch_notify: Notify,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    tracker_active: AtomicBool,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    fallback_cancel: Mutex<Option<CancellationToken>>,
    #[cfg(test)]
    group_publish_count: AtomicUsize,
    #[cfg(all(test, target_os = "linux", feature = "ebpf"))]
    direct_publish_count: AtomicUsize,
}

impl Default for RouteStateHub {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteStateHub {
    pub fn new() -> Self {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let (direct_outbounds, _) =
            watch::channel(Arc::new(DirectOutboundsState::default()));
        Self {
            groups: Mutex::new(HashMap::new()),
            has_groups: AtomicBool::new(false),
            subscribers_changed: RouteChange::default(),
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            direct_outbounds,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            direct_publish_lock: Mutex::new(()),
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            direct_generation: AtomicU64::new(0),
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            direct_epoch: Arc::new(RouteEpoch::new()),
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            direct_epoch_notify: Notify::new(),
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            tracker_active: AtomicBool::new(false),
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            fallback_cancel: Mutex::new(None),
            #[cfg(test)]
            group_publish_count: AtomicUsize::new(0),
            #[cfg(all(test, target_os = "linux", feature = "ebpf"))]
            direct_publish_count: AtomicUsize::new(0),
        }
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn direct_epoch(&self) -> &Arc<RouteEpoch> {
        &self.direct_epoch
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn direct_epoch_current(&self) -> u64 {
        self.direct_epoch.current()
    }

    #[cfg(all(test, target_os = "linux", feature = "ebpf"))]
    pub(crate) fn direct_synced_epoch(&self) -> u64 {
        self.direct_epoch.synced()
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn is_direct_epoch_synced(&self) -> bool {
        self.direct_epoch.is_synced()
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn direct_generation(&self) -> u64 {
        self.direct_generation.load(Ordering::Acquire)
    }

    pub(crate) fn subscribers_changed(&self) -> RouteChange {
        self.subscribers_changed.clone()
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn is_tracker_active(&self) -> bool {
        self.tracker_active.load(Ordering::Acquire)
    }

    /// Marks the main runtime tracker active and stops any lightweight fallback
    /// tracker that may have been lazily spawned before startup completed.
    pub(crate) fn register_main_tracker(self: &Arc<Self>) -> TrackerRegistration {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            self.tracker_active.store(true, Ordering::Release);
            self.stop_fallback_tracker();
            TrackerRegistration {
                hub: Arc::clone(self),
            }
        }
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        {
            TrackerRegistration {}
        }
    }

    /// Ensures a publication-only tracker is running when a consumer (such as
    /// `DirectOffloader` in standalone tests) attaches without booting the full
    /// runtime `run_route_state_tracker`. Holds only a `Weak<OutboundManager>`
    /// and is automatically cancelled on `OutboundManager::drop` or when the
    /// main runtime tracker registers.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn ensure_manager_fallback_tracker(
        self: &Arc<Self>,
        manager: Weak<OutboundManager>,
    ) {
        if self.is_tracker_active() {
            return;
        }
        let mut slot = self.fallback_cancel.lock();
        if self.is_tracker_active() || slot.is_some() {
            return;
        }
        let cancel = CancellationToken::new();
        *slot = Some(cancel.clone());
        drop(slot);
        let hub = Arc::clone(self);
        tokio::spawn(run_outbound_manager_publication_tracker(
            manager, hub, cancel,
        ));
    }

    pub(crate) fn stop_fallback_tracker(&self) {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        if let Some(cancel) = self.fallback_cancel.lock().take() {
            cancel.cancel();
        }
    }

    /// Subscribes to effective routing changes for `node`.
    ///
    /// Lazily computes a read-only initial snapshot without mutating sticky
    /// group state, and wakes the tracker so the group is monitored even if it
    /// is not currently reachable from routing rules.
    #[cfg(test)]
    pub(crate) fn subscribe_group(
        &self,
        node: &OutboundNode,
    ) -> GroupRouteSubscription {
        self.subscribe_group_inner(node, None)
    }

    /// Subscribes to effective routing changes for `node` and registers a weak
    /// synchronous observer invoked whenever the effective route changes.
    pub(crate) fn subscribe_group_with_observer(
        &self,
        node: &OutboundNode,
        observer: Weak<dyn GroupRouteObserver>,
    ) -> GroupRouteSubscription {
        self.subscribe_group_inner(node, Some(observer))
    }

    fn subscribe_group_inner(
        &self,
        node: &OutboundNode,
        observer: Option<Weak<dyn GroupRouteObserver>>,
    ) -> GroupRouteSubscription {
        let group_id = node.identity();
        let mut groups = self.groups.lock();
        groups.retain(|_, ch| {
            Arc::strong_count(&ch.state) > 1 && ch.node.is_alive()
        });
        if let Some(channel) = groups.get_mut(&group_id) {
            if let Some(obs) = observer {
                channel.observers.retain(|w| w.strong_count() > 0);
                channel.observers.push(obs);
            }
            return GroupRouteSubscription {
                state: Arc::clone(&channel.state),
            };
        }

        let mut initial = resolve_live_group_state(node);
        initial.generation = 1;
        let state = Arc::new(ArcSwap::from_pointee(initial));
        let mut observers = Vec::new();
        if let Some(obs) = observer {
            observers.push(obs);
        }
        groups.insert(
            group_id,
            GroupChannel {
                node: node.downgrade(),
                state: Arc::clone(&state),
                observers,
            },
        );
        self.has_groups.store(true, Ordering::Release);
        drop(groups);
        self.subscribers_changed.notify();
        GroupRouteSubscription { state }
    }

    /// Publishes an updated `GroupRouteState` if the group has active
    /// subscribers and either its binding target or its `UrlTest` chain
    /// changed. Connection-pool observers are only notified when `same_binding`
    /// changes so leaf-preserving `UrlTest` chain switches keep existing pools.
    pub(crate) fn publish_group_state(
        &self,
        group_id: usize,
        mut state: GroupRouteState,
    ) -> bool {
        if !self.has_groups.load(Ordering::Acquire) {
            return false;
        }
        let (next, observers) = {
            let mut groups = self.groups.lock();
            let Some(channel) = groups.get_mut(&group_id) else {
                return false;
            };
            if Arc::strong_count(&channel.state) <= 1 {
                groups.remove(&group_id);
                if groups.is_empty() {
                    self.has_groups.store(false, Ordering::Release);
                }
                return false;
            }
            let current = channel.state.load();
            if current.same_effective(&state) {
                return false;
            }
            let binding_changed = !current.same_binding(&state);
            state.generation = current.generation.wrapping_add(1);
            let next = Arc::new(state);
            channel.state.store(Arc::clone(&next));
            let live_observers = if binding_changed {
                let mut list = Vec::new();
                channel.observers.retain(|weak| {
                    if let Some(obs) = weak.upgrade() {
                        list.push(obs);
                        true
                    } else {
                        false
                    }
                });
                list
            } else {
                Vec::new()
            };
            (next, live_observers)
        };
        #[cfg(test)]
        self.group_publish_count.fetch_add(1, Ordering::Relaxed);
        for observer in observers {
            observer.on_group_route_changed(&next);
        }
        true
    }

    pub(crate) fn subscribed_group_nodes(&self) -> Vec<OutboundNode> {
        if !self.has_groups.load(Ordering::Acquire) {
            return Vec::new();
        }
        let mut groups = self.groups.lock();
        let mut nodes = Vec::with_capacity(groups.len());
        groups.retain(|_, ch| {
            if Arc::strong_count(&ch.state) <= 1 {
                return false;
            }
            if let Some(node) = ch.node.upgrade() {
                nodes.push(node);
                true
            } else {
                false
            }
        });
        if groups.is_empty() {
            self.has_groups.store(false, Ordering::Release);
        }
        nodes
    }

    pub(crate) fn subscribed_group_ids(&self) -> HashSet<usize> {
        if !self.has_groups.load(Ordering::Acquire) {
            return HashSet::new();
        }
        let mut groups = self.groups.lock();
        groups.retain(|_, ch| {
            Arc::strong_count(&ch.state) > 1 && ch.node.is_alive()
        });
        if groups.is_empty() {
            self.has_groups.store(false, Ordering::Release);
        }
        groups.keys().copied().collect()
    }

    #[cfg(test)]
    pub(crate) fn has_group_subscribers(&self) -> bool {
        if !self.has_groups.load(Ordering::Acquire) {
            return false;
        }
        let mut groups = self.groups.lock();
        groups.retain(|_, ch| {
            Arc::strong_count(&ch.state) > 1 && ch.node.is_alive()
        });
        let active = !groups.is_empty();
        if !active {
            self.has_groups.store(false, Ordering::Release);
        }
        active
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn subscribe_direct_outbounds(
        self: &Arc<Self>,
    ) -> DirectOutboundsSubscription {
        let rx = {
            let _guard = self.direct_publish_lock.lock();
            let was_empty = self.direct_outbounds.receiver_count() == 0;
            let rx = self.direct_outbounds.subscribe();
            if was_empty {
                self.direct_epoch.bump();
            }
            rx
        };
        self.subscribers_changed.notify();
        DirectOutboundsSubscription {
            rx: Some(rx),
            hub: Arc::downgrade(self),
        }
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn direct_outbounds(&self) -> Arc<DirectOutboundsState> {
        self.direct_outbounds.borrow().clone()
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn direct_epoch_notified(&self) -> Notified<'_> {
        self.direct_epoch_notify.notified()
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn advance_direct_synced_epoch(&self, epoch: u64) {
        if self.direct_epoch.advance_synced(epoch) {
            self.direct_epoch_notify.notify_waiters();
        }
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn has_direct_subscribers(&self) -> bool {
        self.direct_outbounds.receiver_count() > 0
    }

    /// Publishes `next_direct` only when the DIRECT outbound set actually
    /// changed or the initial snapshot has not been published yet. Always
    /// advances `direct_synced_epoch` AFTER updating `direct_outbounds` and
    /// `direct_generation`, so any consumer seeing the advanced epoch is
    /// guaranteed to see the corresponding snapshot.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn publish_direct_outbounds(
        &self,
        next_direct: HashSet<Arc<str>>,
        synced_epoch: u64,
    ) -> bool {
        let published = {
            let _guard = self.direct_publish_lock.lock();
            let current = self.direct_outbounds.borrow().clone();
            if current.generation > 0 && current.direct == next_direct {
                false
            } else {
                let next_gen = current.generation.wrapping_add(1);
                let next = Arc::new(DirectOutboundsState {
                    direct: next_direct,
                    generation: next_gen,
                });
                self.direct_outbounds.send_replace(next);
                self.direct_generation.store(next_gen, Ordering::Release);
                true
            }
        };
        self.advance_direct_synced_epoch(synced_epoch);
        if published {
            #[cfg(test)]
            self.direct_publish_count.fetch_add(1, Ordering::Relaxed);
        }
        published
    }

    /// Seeds the initial DIRECT snapshot synchronously before the first tracker
    /// tick. Deliberately leaves `direct_synced_epoch` at `0` so consumers stay
    /// conservative until the coordinator completes its initial topology build
    /// and attaches per-hub epoch subscriptions.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn seed_direct_outbounds(&self, direct: HashSet<Arc<str>>) {
        let _guard = self.direct_publish_lock.lock();
        let current = self.direct_outbounds.borrow().clone();
        if current.generation == 0 {
            self.direct_outbounds
                .send_replace(Arc::new(DirectOutboundsState {
                    direct,
                    generation: 1,
                }));
            self.direct_generation.store(1, Ordering::Release);
        }
    }

    #[cfg(test)]
    pub(crate) fn group_publish_count(&self) -> usize {
        self.group_publish_count.load(Ordering::Relaxed)
    }

    #[cfg(all(test, target_os = "linux", feature = "ebpf"))]
    pub(crate) fn direct_publish_count(&self) -> usize {
        self.direct_publish_count.load(Ordering::Relaxed)
    }
}
