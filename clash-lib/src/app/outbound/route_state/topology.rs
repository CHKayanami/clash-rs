//! Fixed-snapshot outbound topology and reverse dependency indices.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    mem::take,
    sync::Arc,
};
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use std::iter::once;

use super::{
    publication::RouteStateHub,
    sources::SourceWaitSet,
};
use crate::{
    app::{
        outbound::{OutboundSnapshots, manager::OutboundManager},
        router::Router,
    },
    config::{def::RunMode, internal::proxy::PROXY_GLOBAL},
    proxy::{
        OutboundNode, RouteChange,
        group::ProxyGroup,
        utils::provider_helper::{MemberUrls, Providers},
    },
};
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use crate::proxy::{EpochSubscription, OutboundType, RouteEpoch};

pub(crate) struct CachedRoots {
    direct: Vec<String>,
    global: Vec<String>,
    rule: Vec<String>,
    /// Route-only roots (excluding DNS upstreams) used to identify which
    /// outbounds are actively selected by proxy groups for ECMP priority.
    global_selected: Vec<String>,
    rule_selected: Vec<String>,
}

impl CachedRoots {
    pub(crate) fn build(router: &Router, dns_outbounds: HashSet<String>) -> Self {
        let direct: Vec<String> = dns_outbounds.iter().cloned().collect();

        let mut global_set = dns_outbounds.clone();
        global_set.insert(PROXY_GLOBAL.to_owned());
        let global: Vec<String> = global_set.into_iter().collect();

        let router_outbounds = router.referenced_outbounds();
        let rule_selected: Vec<String> = router_outbounds.iter().cloned().collect();

        let mut rule_set = router_outbounds;
        rule_set.extend(dns_outbounds);
        let rule: Vec<String> = rule_set.into_iter().collect();

        Self {
            direct,
            global,
            rule,
            global_selected: vec![PROXY_GLOBAL.to_owned()],
            rule_selected,
        }
    }

    pub(crate) fn for_mode(&self, mode: RunMode) -> &[String] {
        match mode {
            RunMode::Direct => &self.direct,
            RunMode::Global => &self.global,
            RunMode::Rule => &self.rule,
        }
    }

    pub(crate) fn selected_for_mode(&self, mode: RunMode) -> &[String] {
        match mode {
            RunMode::Direct => &[],
            RunMode::Global => &self.global_selected,
            RunMode::Rule => &self.rule_selected,
        }
    }
}

pub(crate) struct GroupSnapshot {
    pub(crate) group: ProxyGroup,
    pub(crate) input_snapshots: Vec<Arc<Vec<OutboundNode>>>,
    pub(crate) members: Arc<Vec<OutboundNode>>,
    pub(crate) urls: MemberUrls,
    pub(crate) route_changes: Vec<RouteChange>,
    /// Direct choice made by this group (for stable selection groups).
    pub(crate) direct_selected: Option<OutboundNode>,
}

enum DialerWorkItem {
    Group(usize),
    Proto(usize),
}

#[derive(Default)]
pub(crate) struct TopologyState {
    pub(crate) registry: Arc<HashMap<String, OutboundNode>>,
    pub(crate) protocols: HashMap<usize, OutboundNode>,
    pub(crate) groups: HashMap<usize, GroupSnapshot>,
    pub(crate) source_to_groups: HashMap<usize, Vec<usize>>,
    pub(crate) child_to_parents: HashMap<usize, Vec<usize>>,
    /// Maps a group identity to protocol node identities whose `dialer-proxy`
    /// points directly to that group.
    pub(crate) group_to_dialer_dependents: HashMap<usize, Vec<usize>>,
    /// Maps a protocol node identity to outer protocol node identities whose
    /// `dialer-proxy` points to that protocol (supports multi-hop dialer chains).
    /// Populated only when at least one protocol depends on a group.
    pub(crate) proto_to_dialer_dependents: HashMap<usize, Vec<usize>>,
    /// Maps a dialer-client protocol identity to proxy groups that contain it
    /// as a direct member (used to propagate `dialer-proxy` invalidations
    /// through `Proto -> Group -> Proto` multi-hop chains). Populated only when
    /// at least one protocol depends on a group, and only for protocols that
    /// themselves declare a `dialer-proxy`.
    pub(crate) proto_to_parent_groups: HashMap<usize, Vec<usize>>,
    /// Groups whose transitive member graph includes at least one `DIRECT`
    /// protocol node. Populated only while a DIRECT subscriber is active.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) direct_capable_groups: HashSet<usize>,
    /// RAII epoch subscriptions attached to provider sources, mode changes, and
    /// `route_changes` belonging to `direct_capable_groups` for THIS hub only,
    /// isolating independent hubs and keeping pure-proxy health fluctuations
    /// completely off the epoch path. Maintained only while a DIRECT subscriber
    /// is active.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    direct_epoch_subs: HashMap<usize, EpochSubscription>,
    /// Whether DIRECT-capable indices and epoch subscriptions are currently
    /// active for this topology.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) direct_tracking_active: bool,
    pub(crate) provider_ids: HashSet<usize>,
    #[cfg(test)]
    pub(crate) rebuilt_group_count: usize,
}

pub(crate) struct TopologyRebuildOutcome {
    pub(crate) old_protocols: HashMap<usize, OutboundNode>,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) observed_epoch: u64,
    pub(crate) changed_groups: Vec<usize>,
}

impl TopologyState {
    pub(crate) fn is_provider_source(&self, id: usize) -> bool {
        self.provider_ids.contains(&id)
    }

    pub(crate) fn has_dialer_dependents(&self) -> bool {
        !self.group_to_dialer_dependents.is_empty()
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    fn ensure_epoch_subscription(
        &mut self,
        source: &RouteChange,
        epoch: &Arc<RouteEpoch>,
    ) {
        self.direct_epoch_subs
            .entry(source.identity())
            .or_insert_with(|| source.subscribe_epoch(epoch));
    }

    /// Releases DIRECT-capable indices and detaches all `RouteEpoch`
    /// subscriptions once the last DIRECT subscriber drops.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn deactivate_direct_tracking(&mut self) {
        if !self.direct_tracking_active {
            return;
        }
        self.direct_capable_groups.clear();
        self.direct_capable_groups.shrink_to_fit();
        self.direct_epoch_subs.clear();
        self.direct_epoch_subs.shrink_to_fit();
        self.direct_tracking_active = false;
    }

    /// Collects all protocol node identities whose `dialer-proxy` chain
    /// transitively depends on any group in `changed_groups`, including
    /// multi-hop `Proto -> Group -> Proto` chains.
    pub(crate) fn dialer_dependents_for_groups(
        &self,
        changed_groups: &[usize],
    ) -> HashSet<usize> {
        if changed_groups.is_empty() || self.group_to_dialer_dependents.is_empty() {
            return HashSet::new();
        }

        let mut visited_groups = HashSet::with_capacity(changed_groups.len());
        let mut affected_protos = HashSet::new();
        let mut queue = VecDeque::with_capacity(changed_groups.len());
        for &gid in changed_groups {
            if visited_groups.insert(gid) {
                queue.push_back(DialerWorkItem::Group(gid));
            }
        }

        while let Some(item) = queue.pop_front() {
            match item {
                DialerWorkItem::Group(gid) => {
                    if let Some(dependents) = self.group_to_dialer_dependents.get(&gid) {
                        for &proto_id in dependents {
                            if affected_protos.insert(proto_id) {
                                queue.push_back(DialerWorkItem::Proto(proto_id));
                            }
                        }
                    }
                    if let Some(ancestors) = self.child_to_parents.get(&gid) {
                        for &agid in ancestors {
                            let Some(aentry) = self.groups.get(&agid) else {
                                continue;
                            };
                            let selects_child = !aentry.group.stable_selection()
                                || aentry
                                    .direct_selected
                                    .as_ref()
                                    .is_some_and(|n| n.identity() == gid);
                            if selects_child && visited_groups.insert(agid) {
                                queue.push_back(DialerWorkItem::Group(agid));
                            }
                        }
                    }
                }
                DialerWorkItem::Proto(proto_id) => {
                    if let Some(dependents) = self.proto_to_dialer_dependents.get(&proto_id) {
                        for &outer_id in dependents {
                            if affected_protos.insert(outer_id) {
                                queue.push_back(DialerWorkItem::Proto(outer_id));
                            }
                        }
                    }
                    if let Some(parent_groups) = self.proto_to_parent_groups.get(&proto_id) {
                        for &pgid in parent_groups {
                            let Some(entry) = self.groups.get(&pgid) else {
                                continue;
                            };
                            let uses_proto = !entry.group.stable_selection()
                                || entry
                                    .direct_selected
                                    .as_ref()
                                    .is_some_and(|n| n.identity() == proto_id);
                            if uses_proto && visited_groups.insert(pgid) {
                                queue.push_back(DialerWorkItem::Group(pgid));
                            }
                        }
                    }
                }
            }
        }

        affected_protos
    }

    /// Rebuilds the fixed-snapshot topology from an `OutboundManager` and
    /// synchronizes `waits` before reading group selections so updates cannot
    /// be missed across startup or provider refreshes.
    pub(crate) fn rebuild_from_manager(
        &mut self,
        outbound_manager: &OutboundManager,
        mode_changes: &RouteChange,
        hub: &RouteStateHub,
        waits: &mut SourceWaitSet,
    ) -> TopologyRebuildOutcome {
        outbound_manager.invalidate_stale_provider_caches();

        // Register provider, mode, and subscriber watchers (and attach per-hub
        // epoch subscriptions when DIRECT consumers exist) BEFORE sampling
        // `pre_snapshot_epoch` and capturing snapshots so any concurrent refresh
        // after this point marks its receiver dirty and bumps `current`.
        let provider_sources = outbound_manager.collect_provider_route_changes();
        let mut pre_sources = provider_sources.clone();
        pre_sources.push(mode_changes.clone());
        pre_sources.push(hub.subscribers_changed());
        waits.ensure(pre_sources);

        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let (track_direct, pre_snapshot_epoch) = if hub.has_direct_subscribers() {
            let direct_epoch = hub.direct_epoch();
            for src in provider_sources.iter().chain(once(mode_changes)) {
                self.ensure_epoch_subscription(src, direct_epoch);
            }
            (true, hub.direct_epoch_current())
        } else {
            (false, 0)
        };

        let snapshots = outbound_manager.capture_outbound_snapshots();
        self.rebuild_from_snapshots(
            snapshots,
            provider_sources,
            mode_changes,
            hub,
            waits,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            track_direct,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            pre_snapshot_epoch,
        )
    }

    /// Rebuilds the fixed-snapshot topology from a registry + subscribed group
    /// nodes without an `OutboundManager` (used by lightweight standalone
    /// trackers in DNS/tests).
    pub(crate) fn rebuild_from_registry(
        &mut self,
        registry: Arc<HashMap<String, OutboundNode>>,
        mode_changes: &RouteChange,
        hub: &RouteStateHub,
        waits: &mut SourceWaitSet,
    ) -> TopologyRebuildOutcome {
        let mut provider_sources = Vec::new();
        let mut seen_providers = HashSet::new();
        for node in registry
            .values()
            .chain(hub.subscribed_group_nodes().iter())
        {
            if let Some(group) = node.as_group() {
                group.invalidate_stale_provider_caches();
                let mut raw = Vec::new();
                group.provider_route_changes(&mut raw);
                for src in raw {
                    if seen_providers.insert(src.identity()) {
                        provider_sources.push(src);
                    }
                }
            }
        }
        let mut pre_sources = provider_sources.clone();
        pre_sources.push(mode_changes.clone());
        pre_sources.push(hub.subscribers_changed());
        waits.ensure(pre_sources);

        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let (track_direct, pre_snapshot_epoch) = if hub.has_direct_subscribers() {
            let direct_epoch = hub.direct_epoch();
            for src in provider_sources.iter().chain(once(mode_changes)) {
                self.ensure_epoch_subscription(src, direct_epoch);
            }
            (true, hub.direct_epoch_current())
        } else {
            (false, 0)
        };

        let snapshots = OutboundSnapshots {
            registry,
            providers: HashMap::new(),
        };
        self.rebuild_from_snapshots(
            snapshots,
            provider_sources,
            mode_changes,
            hub,
            waits,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            track_direct,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            pre_snapshot_epoch,
        )
    }

    fn rebuild_from_snapshots(
        &mut self,
        snapshots: OutboundSnapshots,
        provider_sources: Vec<RouteChange>,
        mode_changes: &RouteChange,
        hub: &RouteStateHub,
        waits: &mut SourceWaitSet,
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        track_direct: bool,
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        pre_snapshot_epoch: u64,
    ) -> TopologyRebuildOutcome {
        let OutboundSnapshots {
            registry,
            providers: provider_snapshots,
        } = snapshots;

        let mut new_protocols: HashMap<usize, OutboundNode> = HashMap::new();
        let mut record_protocol = |node: &OutboundNode| {
            if node.as_protocol().is_some() {
                new_protocols
                    .entry(node.identity())
                    .or_insert_with(|| node.clone());
            }
        };

        let mut pending_groups: VecDeque<ProxyGroup> = VecDeque::new();
        let mut discovered_groups: HashSet<usize> = HashSet::new();
        let enqueue_node =
            |node: &OutboundNode,
             pending: &mut VecDeque<ProxyGroup>,
             discovered: &mut HashSet<usize>| {
                if let OutboundNode::Group(group) = node
                    && discovered.insert(group.identity())
                {
                    pending.push_back(group.clone());
                }
            };

        for node in registry.values() {
            record_protocol(node);
            enqueue_node(node, &mut pending_groups, &mut discovered_groups);
        }
        for node in hub.subscribed_group_nodes() {
            record_protocol(&node);
            enqueue_node(&node, &mut pending_groups, &mut discovered_groups);
        }
        for snapshot in provider_snapshots.values() {
            for node in snapshot.iter() {
                record_protocol(node);
                enqueue_node(node, &mut pending_groups, &mut discovered_groups);
            }
        }

        let mut old_groups = take(&mut self.groups);
        let had_previous_groups = !old_groups.is_empty();
        let mut groups =
            HashMap::with_capacity(old_groups.len().max(discovered_groups.len()));
        let mut prev_selected_ids: HashMap<usize, Option<usize>> = if had_previous_groups {
            HashMap::with_capacity(old_groups.len())
        } else {
            HashMap::new()
        };
        let mut source_to_groups: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut child_to_parents: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut desired_sources = Vec::new();
        let mut seen_sources = HashSet::new();
        let mut push_source = |source: RouteChange| {
            if seen_sources.insert(source.identity()) {
                desired_sources.push(source);
            }
        };

        let mut provider_ids = HashSet::with_capacity(provider_sources.len());
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let mut all_provider_sources = Vec::with_capacity(provider_sources.len());
        for source in provider_sources {
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            if provider_ids.insert(source.identity()) {
                all_provider_sources.push(source.clone());
            }
            #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
            {
                provider_ids.insert(source.identity());
            }
            push_source(source);
        }
        push_source(mode_changes.clone());
        push_source(hub.subscribers_changed());

        let mut changed_groups_set: HashSet<usize> = HashSet::new();

        while let Some(group) = pending_groups.pop_front() {
            let group_id = group.identity();
            let input_snapshots = group.input_snapshots_from(&provider_snapshots);

            let entry = match old_groups.remove(&group_id) {
                Some(mut prev)
                    if Providers::snapshots_match(
                        &prev.input_snapshots,
                        &input_snapshots,
                    ) =>
                {
                    if had_previous_groups {
                        prev_selected_ids.insert(
                            group_id,
                            prev.direct_selected.as_ref().map(OutboundNode::identity),
                        );
                    }
                    prev.group = group.clone();
                    prev.input_snapshots = input_snapshots;
                    prev
                }
                prev => {
                    if let Some(old) = &prev
                        && had_previous_groups
                    {
                        prev_selected_ids.insert(
                            group_id,
                            old.direct_selected.as_ref().map(OutboundNode::identity),
                        );
                    }
                    #[cfg(test)]
                    {
                        self.rebuilt_group_count += 1;
                    }
                    let (members, urls) =
                        group.members_from_input_snapshots(&input_snapshots);
                    let mut group_sources = Vec::new();
                    group.route_changes_from(&members, &urls, &mut group_sources);
                    let mut seen_for_group =
                        HashSet::with_capacity(group_sources.len());
                    group_sources.retain(|s| seen_for_group.insert(s.identity()));

                    let members_changed = prev
                        .as_ref()
                        .is_some_and(|old| !Arc::ptr_eq(&old.members, &members));
                    if members_changed && !group.stable_selection() {
                        changed_groups_set.insert(group_id);
                    }

                    // Also ensure provider sources from nested / registry-only groups
                    // are classified as provider sources.
                    let mut nested_prov_sources = Vec::new();
                    group.provider_route_changes(&mut nested_prov_sources);
                    for src in nested_prov_sources {
                        #[cfg(all(target_os = "linux", feature = "ebpf"))]
                        if provider_ids.insert(src.identity()) {
                            all_provider_sources.push(src.clone());
                        }
                        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
                        {
                            provider_ids.insert(src.identity());
                        }
                        push_source(src);
                    }

                    GroupSnapshot {
                        group: group.clone(),
                        input_snapshots,
                        members,
                        urls,
                        route_changes: group_sources,
                        direct_selected: None,
                    }
                }
            };

            for member in entry.members.iter() {
                record_protocol(member);
                if let OutboundNode::Group(child) = member {
                    child_to_parents
                        .entry(child.identity())
                        .or_default()
                        .push(group_id);
                    if discovered_groups.insert(child.identity()) {
                        pending_groups.push_back(child.clone());
                    }
                }
            }

            for source in &entry.route_changes {
                source_to_groups
                    .entry(source.identity())
                    .or_default()
                    .push(group_id);
                push_source(source.clone());
            }

            groups.insert(group_id, entry);
        }

        // Build reverse dialer-dependency indices on demand: scan protocols
        // first, and only build `proto_to_parent_groups` when at least one
        // protocol depends on a group via `dialer-proxy` (indexing only
        // protocols that themselves declare a `dialer-proxy`).
        let mut group_to_dialer_dependents: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut proto_to_dialer_dependents: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut dialer_client_protos: HashSet<usize> = HashSet::new();
        for (&proto_id, proto_node) in &new_protocols {
            if let Some(dep) = proto_node.dialer_dependency().or_else(|| {
                proto_node
                    .support_dialer()
                    .and_then(|name| registry.get(name).cloned())
            }) {
                dialer_client_protos.insert(proto_id);
                match dep {
                    OutboundNode::Group(dep_group) => {
                        group_to_dialer_dependents
                            .entry(dep_group.identity())
                            .or_default()
                            .push(proto_id);
                    }
                    OutboundNode::Protocol(dep_proto) => {
                        proto_to_dialer_dependents
                            .entry(dep_proto.identity())
                            .or_default()
                            .push(proto_id);
                    }
                }
            }
        }
        let mut proto_to_parent_groups: HashMap<usize, Vec<usize>> = HashMap::new();
        if !group_to_dialer_dependents.is_empty() {
            for (&gid, entry) in &groups {
                for member in entry.members.iter() {
                    if member.as_protocol().is_some()
                        && dialer_client_protos.contains(&member.identity())
                    {
                        proto_to_parent_groups
                            .entry(member.identity())
                            .or_default()
                            .push(gid);
                    }
                }
            }
        } else {
            proto_to_dialer_dependents.clear();
        }

        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let (direct_capable_groups, direct_epoch_subs) = if track_direct {
            // Identify groups whose transitive member set contains a `DIRECT`
            // leaf. Drop obsolete epoch subscriptions first, sync `waits`
            // receivers next, and only then attach new epoch subscriptions so
            // every source capable of bumping `direct_epoch` already has an
            // active receiver in `waits`.
            let capable = compute_direct_capable_groups(&groups, &child_to_parents);
            let mut desired_epoch_sources = Vec::new();
            let mut desired_epoch_ids = HashSet::new();
            let mut add_epoch_source = |source: &RouteChange| {
                if desired_epoch_ids.insert(source.identity()) {
                    desired_epoch_sources.push(source.clone());
                }
            };
            add_epoch_source(mode_changes);
            for src in &all_provider_sources {
                add_epoch_source(src);
            }
            for &gid in &capable {
                if let Some(entry) = groups.get(&gid) {
                    for source in &entry.route_changes {
                        add_epoch_source(source);
                    }
                }
            }
            self.direct_epoch_subs
                .retain(|sid, _| desired_epoch_ids.contains(sid));

            waits.sync(desired_sources);

            let direct_epoch = hub.direct_epoch();
            let mut subs = take(&mut self.direct_epoch_subs);
            for source in &desired_epoch_sources {
                subs.entry(source.identity())
                    .or_insert_with(|| source.subscribe_epoch(direct_epoch));
            }
            (capable, subs)
        } else {
            self.direct_epoch_subs.clear();
            waits.sync(desired_sources);
            (HashSet::new(), HashMap::new())
        };

        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        {
            // Subscribe to all member/group notification sources BEFORE
            // reading selections so updates cannot fall between inspect and
            // watch.
            waits.sync(desired_sources);
        }

        // Compute direct selections using the fixed member snapshots.
        for (&gid, entry) in &mut groups {
            if entry.group.stable_selection() {
                entry.direct_selected =
                    entry.group.peek_selected_from(&entry.members, &entry.urls);
            } else {
                entry.direct_selected = None;
            }
            if let Some(prev_id) = prev_selected_ids.get(&gid) {
                let next_id = entry.direct_selected.as_ref().map(OutboundNode::identity);
                if next_id != *prev_id {
                    changed_groups_set.insert(gid);
                }
            }
        }

        let old_protocols = take(&mut self.protocols);
        self.registry = registry;
        self.protocols = new_protocols;
        self.groups = groups;
        self.source_to_groups = source_to_groups;
        self.child_to_parents = child_to_parents;
        self.group_to_dialer_dependents = group_to_dialer_dependents;
        self.proto_to_dialer_dependents = proto_to_dialer_dependents;
        self.proto_to_parent_groups = proto_to_parent_groups;
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            self.direct_capable_groups = direct_capable_groups;
            self.direct_epoch_subs = direct_epoch_subs;
            self.direct_tracking_active = track_direct;
        }
        self.provider_ids = provider_ids;

        TopologyRebuildOutcome {
            old_protocols,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            observed_epoch: pre_snapshot_epoch,
            changed_groups: changed_groups_set.into_iter().collect(),
        }
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn compute_direct_capable_groups(
    groups: &HashMap<usize, GroupSnapshot>,
    child_to_parents: &HashMap<usize, Vec<usize>>,
) -> HashSet<usize> {
    let mut capable = HashSet::new();
    let mut queue = VecDeque::new();
    for (&gid, entry) in groups {
        if entry.members.iter().any(|m| {
            m.as_protocol()
                .is_some_and(|h| h.proto() == OutboundType::Direct)
        }) && capable.insert(gid)
        {
            queue.push_back(gid);
        }
    }
    while let Some(gid) = queue.pop_front() {
        if let Some(parents) = child_to_parents.get(&gid) {
            for &parent_id in parents {
                if capable.insert(parent_id) {
                    queue.push_back(parent_id);
                }
            }
        }
    }
    capable
}
