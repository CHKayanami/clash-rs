//! Central `RouteStateTracker` state machine and background coordination loops.

#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use crate::proxy::utils::OutboundNodeRegistry;
use std::{
    collections::HashSet,
    future::pending,
    sync::Arc,
    time::Duration,
};
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use std::{mem::take, sync::Weak};

use tokio::time::{Instant, Interval, interval, sleep_until};
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use tokio::task::yield_now;
use tokio_util::sync::CancellationToken;

#[cfg(all(target_os = "linux", feature = "ebpf"))]
use super::selection::compute_direct_outbounds;
use super::{
    publication::{RouteStateHub, TrackerRegistration},
    reachability::ReachabilityState,
    selection::{
        ResolveScratch, collect_affected_subscribed_groups,
        resolve_group_state_from_topology,
    },
    sources::SourceWaitSet,
    topology::{CachedRoots, TopologyState},
};
use crate::{
    app::{
        dispatcher::Dispatcher,
        dns::ThreadSafeDNSResolver,
        ecmp::EcmpManager,
        outbound::manager::OutboundManager,
        router::Router,
    },
    config::def::RunMode,
    proxy::{OutboundNode, RouteChange},
};

const MODE_FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(60);
/// Coalesce bursts of healthcheck delay updates into a single recomputation
/// pass while keeping manual switches responsive.
pub(crate) const NOTIFY_COALESCE_WINDOW: Duration = Duration::from_millis(50);

pub(crate) struct RouteStateTracker {
    pub(crate) topology: TopologyState,
    pub(crate) reachability: ReachabilityState,
    pub(crate) hub: Arc<RouteStateHub>,
    resolve_scratch: ResolveScratch,
}

impl Default for RouteStateTracker {
    fn default() -> Self {
        Self::new(Arc::new(RouteStateHub::new()), None)
    }
}

impl RouteStateTracker {
    pub(crate) fn new(
        hub: Arc<RouteStateHub>,
        ecmp_manager: Option<Arc<EcmpManager>>,
    ) -> Self {
        Self {
            topology: TopologyState::default(),
            reachability: ReachabilityState::with_ecmp_manager(ecmp_manager),
            hub,
            resolve_scratch: ResolveScratch::default(),
        }
    }

    pub(crate) fn is_provider_source(&self, id: usize) -> bool {
        self.topology.is_provider_source(id)
    }

    pub(crate) fn has_untracked_subscribed_groups(&self) -> bool {
        self.hub
            .subscribed_group_ids()
            .iter()
            .any(|gid| !self.topology.groups.contains_key(gid))
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    fn needs_direct_activation(&self) -> bool {
        !self.topology.direct_tracking_active && self.hub.has_direct_subscribers()
    }

    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    fn needs_direct_activation(&self) -> bool {
        false
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    fn needs_epoch_catchup(&self) -> bool {
        self.topology.direct_tracking_active && !self.hub.is_direct_epoch_synced()
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    fn sync_direct_tracking_if_unused(&mut self) {
        if self.topology.direct_tracking_active && !self.hub.has_direct_subscribers() {
            self.topology.deactivate_direct_tracking();
        }
    }

    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    fn sync_direct_tracking_if_unused(&mut self) {}

    pub(crate) fn publish_all_group_states(&mut self) {
        let subscribed = self.hub.subscribed_group_ids();
        if subscribed.is_empty() {
            return;
        }
        for gid in subscribed {
            if self.topology.groups.contains_key(&gid) {
                let state = resolve_group_state_from_topology(
                    gid,
                    &self.topology.groups,
                    &mut self.resolve_scratch,
                );
                self.hub.publish_group_state(gid, state);
            }
        }
    }

    pub(crate) fn publish_changed_group_states(&mut self, direct_changed: &[usize]) {
        if direct_changed.is_empty() {
            return;
        }
        let subscribed = self.hub.subscribed_group_ids();
        if subscribed.is_empty() {
            return;
        }
        let affected = collect_affected_subscribed_groups(
            direct_changed,
            &self.topology.child_to_parents,
            &subscribed,
        );
        for gid in affected {
            if self.topology.groups.contains_key(&gid) {
                let state = resolve_group_state_from_topology(
                    gid,
                    &self.topology.groups,
                    &mut self.resolve_scratch,
                );
                self.hub.publish_group_state(gid, state);
            }
        }
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn publish_direct_if_needed(
        &mut self,
        force_check: bool,
        changed_groups: &[usize],
        epoch: u64,
    ) {
        if !self.hub.has_direct_subscribers() {
            self.topology.deactivate_direct_tracking();
            return;
        }
        if !self.topology.direct_tracking_active {
            return;
        }
        if !force_check
            && !changed_groups
                .iter()
                .any(|gid| self.topology.direct_capable_groups.contains(gid))
        {
            self.hub.advance_direct_synced_epoch(epoch);
            return;
        }
        let direct = compute_direct_outbounds(
            &self.topology.registry,
            &self.topology.groups,
            &self.topology.direct_capable_groups,
            &mut self.resolve_scratch,
        );
        self.hub.publish_direct_outbounds(direct, epoch);
    }

    pub(crate) fn rebuild_and_prune_health_states<'a>(
        &mut self,
        outbound_manager: &OutboundManager,
        mode_changes: &RouteChange,
        waits: &mut SourceWaitSet,
        current_route: impl FnOnce() -> (&'a [String], &'a [String], RunMode),
    ) {
        let changed_groups =
            self.rebuild_topology(outbound_manager, mode_changes, waits);
        let (roots, selected_roots, mode) = current_route();
        self.reachability.apply_reachability_with_selected(
            &self.topology,
            roots,
            selected_roots,
            mode,
        );
        self.prune_dialer_dependents(&changed_groups);
        outbound_manager.prune_health_states();
    }

    pub(crate) fn rebuild_topology(
        &mut self,
        outbound_manager: &OutboundManager,
        mode_changes: &RouteChange,
        waits: &mut SourceWaitSet,
    ) -> Vec<usize> {
        let outcome = self.topology.rebuild_from_manager(
            outbound_manager,
            mode_changes,
            &self.hub,
            waits,
        );
        self.reachability
            .on_topology_rebuilt(&self.topology, &outcome.old_protocols);
        self.publish_all_group_states();
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        self.publish_direct_if_needed(true, &[], outcome.observed_epoch);
        outcome.changed_groups
    }

    pub(crate) fn prune_dialer_dependents(&self, changed_groups: &[usize]) {
        if changed_groups.is_empty() || !self.topology.has_dialer_dependents() {
            return;
        }
        let affected = self.topology.dialer_dependents_for_groups(changed_groups);
        for proto_id in affected {
            if !self.reachability.active_protocols.contains(&proto_id) {
                continue;
            }
            if let Some(node) = self
                .topology
                .protocols
                .get(&proto_id)
                .or_else(|| self.reachability.extra_protocols.get(&proto_id))
            {
                node.prune_stale_idle_connections();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn rebuild_topology_from_registry(
        &mut self,
        registry: Arc<HashMap<String, OutboundNode>>,
        mode_changes: &RouteChange,
        waits: &mut SourceWaitSet,
    ) {
        let outcome = self.topology.rebuild_from_registry(
            registry,
            mode_changes,
            &self.hub,
            waits,
        );
        self.reachability
            .on_topology_rebuilt(&self.topology, &outcome.old_protocols);
        self.publish_all_group_states();
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        self.publish_direct_if_needed(true, &[], outcome.observed_epoch);
    }

    #[cfg(test)]
    pub(crate) fn apply_reachability(
        &mut self,
        root_targets: &[String],
        mode: RunMode,
    ) {
        self.reachability.apply_reachability_with_selected(
            &self.topology,
            root_targets,
            root_targets,
            mode,
        );
    }

    #[cfg(test)]
    pub(crate) fn apply_reachability_with_selected(
        &mut self,
        root_targets: &[String],
        selected_roots: &[String],
        mode: RunMode,
    ) {
        self.reachability.apply_reachability_with_selected(
            &self.topology,
            root_targets,
            selected_roots,
            mode,
        );
    }

    /// Recomputes direct selections only for groups impacted by `fired_sources`,
    /// publishes group and DIRECT diffs on demand, and runs reachability BFS
    /// only when mode or a currently reachable group changed.
    #[cfg(test)]
    pub(crate) fn handle_incremental_changes(
        &mut self,
        fired_sources: &HashSet<usize>,
        root_targets: &[String],
        mode: RunMode,
    ) -> bool {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let batch_epoch = self.hub.direct_epoch_current();
        self.handle_incremental_changes_with_selected(
            fired_sources,
            root_targets,
            root_targets,
            mode,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            batch_epoch,
        )
    }

    #[cfg(all(test, target_os = "linux", feature = "ebpf"))]
    pub(crate) fn handle_incremental_changes_at_epoch(
        &mut self,
        fired_sources: &HashSet<usize>,
        root_targets: &[String],
        mode: RunMode,
        batch_epoch: u64,
    ) -> bool {
        self.handle_incremental_changes_with_selected(
            fired_sources,
            root_targets,
            root_targets,
            mode,
            batch_epoch,
        )
    }

    pub(crate) fn handle_incremental_changes_with_selected(
        &mut self,
        fired_sources: &HashSet<usize>,
        root_targets: &[String],
        selected_roots: &[String],
        mode: RunMode,
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        batch_epoch: u64,
    ) -> bool {
        let changed_groups = self.recompute_dirty_groups(fired_sources);
        if !changed_groups.is_empty() {
            self.publish_changed_group_states(&changed_groups);
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            self.publish_direct_if_needed(false, &changed_groups, batch_epoch);
        } else {
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            if self.topology.direct_tracking_active {
                self.hub.advance_direct_synced_epoch(batch_epoch);
            }
        }

        let traversed =
            if self.reachability.affects_reachability(&changed_groups, mode) {
                self.reachability.apply_reachability_with_selected(
                    &self.topology,
                    root_targets,
                    selected_roots,
                    mode,
                );
                true
            } else {
                false
            };

        if !changed_groups.is_empty() {
            self.prune_dialer_dependents(&changed_groups);
        }

        traversed
    }

    #[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
    fn handle_publication_incremental(
        &mut self,
        fired_sources: &HashSet<usize>,
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        batch_epoch: u64,
    ) {
        let changed_groups = self.recompute_dirty_groups(fired_sources);
        if !changed_groups.is_empty() {
            self.publish_changed_group_states(&changed_groups);
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            self.publish_direct_if_needed(false, &changed_groups, batch_epoch);
        } else {
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            if self.topology.direct_tracking_active {
                self.hub.advance_direct_synced_epoch(batch_epoch);
            }
        }
    }

    pub(crate) fn recompute_dirty_groups(
        &mut self,
        fired_sources: &HashSet<usize>,
    ) -> Vec<usize> {
        let mut dirty_groups = HashSet::new();
        for src_id in fired_sources {
            if let Some(group_ids) = self.topology.source_to_groups.get(src_id) {
                dirty_groups.extend(group_ids.iter().copied());
            }
        }

        let mut changed = Vec::new();
        for group_id in dirty_groups {
            let Some(entry) = self.topology.groups.get_mut(&group_id) else {
                continue;
            };
            if !entry.group.stable_selection() {
                continue;
            }
            let next = entry.group.peek_selected_from(&entry.members, &entry.urls);
            if next.as_ref().map(OutboundNode::identity)
                != entry.direct_selected.as_ref().map(OutboundNode::identity)
            {
                entry.direct_selected = next;
                changed.push(group_id);
            }
        }

        changed
    }
}

enum BatchWake {
    Cancelled,
    Events {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        batch_epoch: u64,
        maintenance_tick: bool,
    },
}

/// Waits for the next coalesced batch of notifications and drains all ready
/// sources in bounded unconstrained chunks.
///
/// On Linux with `ebpf`, also samples the hub's current invalidation epoch
/// before processing begins and runs an immediate catch-up batch when
/// `needs_epoch_catchup` is true.
async fn wait_for_batch(
    waits: &mut SourceWaitSet,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    hub: &RouteStateHub,
    cancel: &CancellationToken,
    fired_sources: &mut HashSet<usize>,
    mut maintenance_interval: Option<&mut Interval>,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    needs_epoch_catchup: bool,
) -> BatchWake {
    fired_sources.clear();
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    let needs_epoch_catchup = false;

    let maintenance_tick = if needs_epoch_catchup {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            if cancel.is_cancelled() {
                return BatchWake::Cancelled;
            }
            yield_now().await;
            if cancel.is_cancelled() {
                return BatchWake::Cancelled;
            }
        }
        false
    } else {
        tokio::select! {
            _ = cancel.cancelled() => return BatchWake::Cancelled,
            _ = waits.wait_any(fired_sources) => {
                // Coalesce burst notifications (e.g. batch healthchecks) before
                // draining ready sources and recomputing group selections.
                let deadline = Instant::now() + NOTIFY_COALESCE_WINDOW;
                tokio::select! {
                    _ = cancel.cancelled() => return BatchWake::Cancelled,
                    _ = sleep_until(deadline) => {}
                }
                false
            }
            _ = async {
                match maintenance_interval.as_mut() {
                    Some(iv) => {
                        iv.tick().await;
                    }
                    None => pending::<()>().await,
                }
            }, if maintenance_interval.is_some() => true,
        }
    };

    waits.drain_ready(fired_sources).await;
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let batch_epoch = hub.direct_epoch_current();
    BatchWake::Events {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        batch_epoch,
        maintenance_tick,
    }
}

trait TrackerBackend {
    fn maintenance_interval(&self) -> Option<Duration> {
        None
    }

    /// Rebuilds the tracker topology. Returns `false` when the underlying
    /// owner has been dropped and the background loop should stop.
    fn rebuild(
        &self,
        tracker: &mut RouteStateTracker,
        waits: &mut SourceWaitSet,
    ) -> bool;

    /// Handles a coalesced incremental batch. Returns `false` when the
    /// underlying owner has been dropped and the background loop should stop.
    fn handle_incremental(
        &self,
        tracker: &mut RouteStateTracker,
        fired_sources: &HashSet<usize>,
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        batch_epoch: u64,
        maintenance_tick: bool,
    ) -> bool;
}

/// Unified event-processing loop shared by the full runtime tracker and
/// standalone publication-only trackers.
async fn run_tracker_loop<B: TrackerBackend>(
    backend: B,
    hub: Arc<RouteStateHub>,
    ecmp_manager: Option<Arc<EcmpManager>>,
    cancel: CancellationToken,
) {
    let subscribers_changed_id = hub.subscribers_changed().identity();
    let mut waits = SourceWaitSet::default();
    let mut tracker = RouteStateTracker::new(hub, ecmp_manager);

    if !backend.rebuild(&mut tracker, &mut waits) {
        return;
    }
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let mut needs_epoch_catchup = tracker.needs_epoch_catchup();

    let mut maintenance_interval = backend.maintenance_interval().map(interval);
    if let Some(iv) = maintenance_interval.as_mut() {
        iv.tick().await;
    }
    let mut fired_sources = HashSet::new();

    loop {
        let BatchWake::Events {
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            batch_epoch,
            maintenance_tick,
        } = wait_for_batch(
            &mut waits,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            &tracker.hub,
            &cancel,
            &mut fired_sources,
            maintenance_interval.as_mut(),
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            take(&mut needs_epoch_catchup),
        )
        .await
        else {
            break;
        };

        let provider_changed = fired_sources
            .iter()
            .any(|id| tracker.is_provider_source(*id));
        let subscribers_changed = fired_sources.contains(&subscribers_changed_id);
        let new_untracked_sub =
            subscribers_changed && tracker.has_untracked_subscribed_groups();
        let needs_direct_activation = tracker.needs_direct_activation();

        if provider_changed || new_untracked_sub || needs_direct_activation {
            if !backend.rebuild(&mut tracker, &mut waits) {
                break;
            }
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            {
                needs_epoch_catchup = tracker.needs_epoch_catchup();
            }
        } else {
            tracker.sync_direct_tracking_if_unused();
            if !backend.handle_incremental(
                &mut tracker,
                &fired_sources,
                #[cfg(all(target_os = "linux", feature = "ebpf"))]
                batch_epoch,
                maintenance_tick,
            ) {
                break;
            }
            if subscribers_changed {
                tracker.publish_all_group_states();
                #[cfg(all(target_os = "linux", feature = "ebpf"))]
                tracker.publish_direct_if_needed(true, &[], batch_epoch);
            }
        }
    }
}

struct FullRuntimeBackend {
    outbound_manager: Arc<OutboundManager>,
    dispatcher: Arc<Dispatcher>,
    cached_roots: CachedRoots,
    mode_changes: RouteChange,
}

impl FullRuntimeBackend {
    fn current_route(&self) -> (&[String], &[String], RunMode) {
        let mode = self.dispatcher.get_mode();
        (
            self.cached_roots.for_mode(mode),
            self.cached_roots.selected_for_mode(mode),
            mode,
        )
    }
}

impl TrackerBackend for FullRuntimeBackend {
    fn maintenance_interval(&self) -> Option<Duration> {
        Some(MODE_FALLBACK_POLL_INTERVAL)
    }

    fn rebuild(
        &self,
        tracker: &mut RouteStateTracker,
        waits: &mut SourceWaitSet,
    ) -> bool {
        tracker.rebuild_and_prune_health_states(
            &self.outbound_manager,
            &self.mode_changes,
            waits,
            || self.current_route(),
        );
        true
    }

    fn handle_incremental(
        &self,
        tracker: &mut RouteStateTracker,
        fired_sources: &HashSet<usize>,
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        batch_epoch: u64,
        maintenance_tick: bool,
    ) -> bool {
        let (roots, selected_roots, mode) = self.current_route();
        tracker.handle_incremental_changes_with_selected(
            fired_sources,
            roots,
            selected_roots,
            mode,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            batch_epoch,
        );
        if maintenance_tick {
            self.outbound_manager.prune_health_states();
        }
        true
    }
}

#[cfg(test)]
struct RegistryPublicationBackend {
    registry: OutboundNodeRegistry,
    mode_changes: RouteChange,
}

#[cfg(test)]
impl TrackerBackend for RegistryPublicationBackend {
    fn rebuild(
        &self,
        tracker: &mut RouteStateTracker,
        waits: &mut SourceWaitSet,
    ) -> bool {
        tracker.rebuild_topology_from_registry(
            self.registry.load_full(),
            &self.mode_changes,
            waits,
        );
        true
    }

    fn handle_incremental(
        &self,
        tracker: &mut RouteStateTracker,
        fired_sources: &HashSet<usize>,
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        batch_epoch: u64,
        _maintenance_tick: bool,
    ) -> bool {
        tracker.handle_publication_incremental(
            fired_sources,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            batch_epoch,
        );
        true
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
struct WeakManagerPublicationBackend {
    manager: Weak<OutboundManager>,
    mode_changes: RouteChange,
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
impl TrackerBackend for WeakManagerPublicationBackend {
    fn rebuild(
        &self,
        tracker: &mut RouteStateTracker,
        waits: &mut SourceWaitSet,
    ) -> bool {
        let Some(mgr) = self.manager.upgrade() else {
            return false;
        };
        tracker.rebuild_topology(&mgr, &self.mode_changes, waits);
        true
    }

    fn handle_incremental(
        &self,
        tracker: &mut RouteStateTracker,
        fired_sources: &HashSet<usize>,
        batch_epoch: u64,
        _maintenance_tick: bool,
    ) -> bool {
        if self.manager.strong_count() == 0 {
            return false;
        }
        tracker.handle_publication_incremental(fired_sources, batch_epoch);
        true
    }
}

/// Runs the full runtime coordinator using a `TrackerRegistration` already
/// acquired during startup so subsystems (such as eBPF) never spawn a redundant
/// fallback tracker before the main task is polled.
pub(crate) async fn run_route_state_tracker_with_registration(
    outbound_manager: Arc<OutboundManager>,
    router: Arc<Router>,
    dispatcher: Arc<Dispatcher>,
    dns_resolver: ThreadSafeDNSResolver,
    ecmp_manager: Option<Arc<EcmpManager>>,
    cancel: CancellationToken,
    registration: TrackerRegistration,
) {
    let _registration = registration;
    let hub = outbound_manager.route_state().clone();
    let backend = FullRuntimeBackend {
        outbound_manager,
        mode_changes: dispatcher.mode_changes(),
        dispatcher,
        cached_roots: CachedRoots::build(&router, dns_resolver.referenced_outbounds()),
    };
    run_tracker_loop(backend, hub, ecmp_manager, cancel).await;
}

#[cfg(test)]
pub(crate) async fn run_route_state_tracker(
    outbound_manager: Arc<OutboundManager>,
    router: Arc<Router>,
    dispatcher: Arc<Dispatcher>,
    dns_resolver: ThreadSafeDNSResolver,
    ecmp_manager: Option<Arc<EcmpManager>>,
    cancel: CancellationToken,
) {
    let registration = outbound_manager.route_state().register_main_tracker();
    run_route_state_tracker_with_registration(
        outbound_manager,
        router,
        dispatcher,
        dns_resolver,
        ecmp_manager,
        cancel,
        registration,
    )
    .await;
}

/// Lightweight publication-only tracker backed by an `OutboundNodeRegistry`
/// for tests that do not boot the full runtime tracker.
#[cfg(test)]
pub(crate) async fn run_registry_publication_tracker(
    registry: OutboundNodeRegistry,
    hub: Arc<RouteStateHub>,
    cancel: CancellationToken,
) {
    let backend = RegistryPublicationBackend {
        registry,
        mode_changes: RouteChange::default(),
    };
    run_tracker_loop(backend, hub, None, cancel).await;
}

/// Lightweight publication-only tracker backed by a weak `OutboundManager`
/// reference so standalone consumers (such as `DirectOffloader` tests) receive
/// coalesced group and DIRECT publications without retaining the manager.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub(crate) async fn run_outbound_manager_publication_tracker(
    manager: Weak<OutboundManager>,
    hub: Arc<RouteStateHub>,
    cancel: CancellationToken,
) {
    let backend = WeakManagerPublicationBackend {
        manager,
        mode_changes: RouteChange::default(),
    };
    run_tracker_loop(backend, hub, None, cancel).await;
}
