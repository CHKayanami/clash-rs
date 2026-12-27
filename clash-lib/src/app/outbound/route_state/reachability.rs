//! Protocol reachability (`keep_idle`), ECMP selection priority, and active
//! reachable-group tracking.

use std::{
    collections::{HashMap, HashSet},
    mem::take,
    sync::Arc,
};

use tracing::debug;

use super::topology::TopologyState;
use crate::{
    app::ecmp::EcmpManager,
    config::def::RunMode,
    proxy::OutboundNode,
};

#[derive(Default)]
pub(crate) struct ReachabilityState {
    /// Active protocol nodes absent from the rebuilt topology (such as
    /// out-of-topology `dialer_dependency` nodes or retired provider nodes
    /// awaiting the immediately following reachability pass).
    pub(crate) extra_protocols: HashMap<usize, OutboundNode>,
    pub(crate) active_protocols: HashSet<usize>,
    pub(crate) ecmp_selected: HashSet<usize>,
    pub(crate) ecmp_manager: Option<Arc<EcmpManager>>,
    pub(crate) pending_init: HashMap<usize, OutboundNode>,
    /// Groups visited during the latest reachability pass (including routing
    /// roots, explicit DNS roots, and `dialer-proxy` dependencies of active
    /// protocols). Changes solely outside this set skip full reachability BFS.
    pub(crate) reachable_groups: HashSet<usize>,
    pub(crate) last_mode: Option<RunMode>,
    #[cfg(test)]
    pub(crate) traversal_count: usize,
    #[cfg(test)]
    pub(crate) ecmp_traversal_count: usize,
}

impl ReachabilityState {
    pub(crate) fn with_ecmp_manager(ecmp_manager: Option<Arc<EcmpManager>>) -> Self {
        Self {
            ecmp_manager,
            ..Self::default()
        }
    }

    /// Reconciles `extra_protocols` and `pending_init` after a topology rebuild
    /// so surviving nodes keep diff-only updates while newly added or retired
    /// nodes are initialized or shut down cleanly.
    pub(crate) fn on_topology_rebuilt(
        &mut self,
        topology: &TopologyState,
        old_protocols: &HashMap<usize, OutboundNode>,
    ) {
        let old_extra = take(&mut self.extra_protocols);
        let mut extra_protocols = HashMap::new();
        for &id in self.active_protocols.iter().chain(self.ecmp_selected.iter()) {
            if !topology.protocols.contains_key(&id)
                && let Some(node) =
                    old_protocols.get(&id).or_else(|| old_extra.get(&id))
            {
                extra_protocols.insert(id, node.clone());
            }
        }

        // Explicitly initialize keep_idle for newly added protocol nodes while
        // preserving diff-only updates for surviving nodes.
        self.pending_init
            .retain(|id, _| topology.protocols.contains_key(id));
        for (&id, node) in &topology.protocols {
            if !old_protocols.contains_key(&id) && !old_extra.contains_key(&id) {
                self.pending_init.insert(id, node.clone());
            }
        }

        self.extra_protocols = extra_protocols;
        self.active_protocols.retain(|id| {
            topology.protocols.contains_key(id)
                || self.extra_protocols.contains_key(id)
        });
        self.ecmp_selected.retain(|id| {
            topology.protocols.contains_key(id)
                || self.extra_protocols.contains_key(id)
        });
    }

    pub(crate) fn affects_reachability(
        &self,
        changed_groups: &[usize],
        mode: RunMode,
    ) -> bool {
        if self.last_mode != Some(mode) {
            return true;
        }
        changed_groups
            .iter()
            .any(|gid| self.reachable_groups.contains(gid))
    }

    /// Compute only protocol outbounds actively chosen through deterministic
    /// proxy groups (`Selector` / `URL-Test` / `Fallback` / `GLOBAL`).
    ///
    /// Deliberately excludes:
    /// - DNS upstream references (filtered out via `selected_roots`),
    /// - Direct rule references to raw protocol nodes (roots must be groups),
    /// - Load-balance groups (`!group.stable_selection()`), so every member of
    ///   a load-balance pool is not elevated to top ECMP probe priority.
    fn compute_ecmp_selected(
        &self,
        topology: &TopologyState,
        selected_roots: &[String],
    ) -> HashSet<usize> {
        let mut queue: Vec<OutboundNode> = selected_roots
            .iter()
            .filter_map(|name| topology.registry.get(name).cloned())
            .filter(|node| matches!(node, OutboundNode::Group(_)))
            .collect();
        let mut visited = HashSet::with_capacity(queue.len());
        let mut selected = HashSet::new();

        while let Some(node) = queue.pop() {
            if !visited.insert(node.identity()) {
                continue;
            }
            match &node {
                OutboundNode::Protocol(_) => {
                    selected.insert(node.identity());
                    if let Some(dep) = node.dialer_dependency().or_else(|| {
                        node.support_dialer()
                            .and_then(|name| topology.registry.get(name).cloned())
                    }) {
                        queue.push(dep);
                    }
                }
                OutboundNode::Group(group) => {
                    if !group.stable_selection() {
                        continue;
                    }
                    let Some(entry) = topology.groups.get(&node.identity()) else {
                        continue;
                    };
                    if let Some(chosen) = entry.direct_selected.clone() {
                        queue.push(chosen);
                    }
                }
            }
        }
        selected
    }

    pub(crate) fn apply_reachability_with_selected(
        &mut self,
        topology: &TopologyState,
        root_targets: &[String],
        selected_roots: &[String],
        mode: RunMode,
    ) {
        self.last_mode = Some(mode);
        #[cfg(test)]
        {
            self.traversal_count += 1;
        }

        let mut queue: Vec<OutboundNode> = root_targets
            .iter()
            .filter_map(|name| topology.registry.get(name).cloned())
            .collect();
        let mut visited = HashSet::with_capacity(queue.len());
        let mut new_active = HashSet::new();
        let mut new_reachable_groups = HashSet::new();

        while let Some(node) = queue.pop() {
            if !visited.insert(node.identity()) {
                continue;
            }
            match &node {
                OutboundNode::Protocol(_) => {
                    let id = node.identity();
                    new_active.insert(id);
                    if !topology.protocols.contains_key(&id)
                        && !self.extra_protocols.contains_key(&id)
                    {
                        self.extra_protocols.insert(id, node.clone());
                        self.pending_init.insert(id, node.clone());
                    }
                    if let Some(dep) = node.dialer_dependency().or_else(|| {
                        node.support_dialer()
                            .and_then(|name| topology.registry.get(name).cloned())
                    }) {
                        queue.push(dep);
                    }
                }
                OutboundNode::Group(group) => {
                    let gid = node.identity();
                    new_reachable_groups.insert(gid);
                    let Some(entry) = topology.groups.get(&gid) else {
                        continue;
                    };
                    if group.stable_selection() {
                        if let Some(selected) = entry.direct_selected.clone() {
                            queue.push(selected);
                        }
                    } else {
                        for member in entry.members.iter() {
                            queue.push(member.clone());
                        }
                    }
                }
            }
        }

        self.reachable_groups = new_reachable_groups;

        let initialized_now = if self.pending_init.is_empty() {
            None
        } else {
            let mut done = HashSet::with_capacity(self.pending_init.len());
            for (id, node) in self.pending_init.drain() {
                let keep = new_active.contains(&id);
                debug!(
                    outbound = %node.name(),
                    keep_idle = keep,
                    "updating outbound idle connection policy"
                );
                node.set_keep_idle(keep);
                done.insert(id);
            }
            Some(done)
        };

        for id in new_active.difference(&self.active_protocols) {
            if initialized_now.as_ref().is_some_and(|done| done.contains(id)) {
                continue;
            }
            if let Some(node) = topology
                .protocols
                .get(id)
                .or_else(|| self.extra_protocols.get(id))
            {
                debug!(
                    outbound = %node.name(),
                    keep_idle = true,
                    "updating outbound idle connection policy"
                );
                node.set_keep_idle(true);
            }
        }

        for id in self.active_protocols.difference(&new_active) {
            if let Some(node) = topology
                .protocols
                .get(id)
                .or_else(|| self.extra_protocols.get(id))
            {
                debug!(
                    outbound = %node.name(),
                    keep_idle = false,
                    "updating outbound idle connection policy"
                );
                node.set_keep_idle(false);
            }
        }

        // Update ECMP selection priority independently of keep_idle so only
        // actively selected group outbounds receive top probe priority.
        // Skip the extra topology traversal entirely when no ECMP targets are
        // registered and no previous ECMP selections need clearing.
        let has_ecmp_work = self
            .ecmp_manager
            .as_ref()
            .is_some_and(|mgr| mgr.has_registered_targets())
            || !self.ecmp_selected.is_empty();
        if has_ecmp_work {
            #[cfg(test)]
            {
                self.ecmp_traversal_count += 1;
            }
            let new_ecmp_selected =
                self.compute_ecmp_selected(topology, selected_roots);
            let mut ecmp_priority_changed = false;

            for id in new_ecmp_selected.difference(&self.ecmp_selected) {
                if let Some(target) = topology
                    .protocols
                    .get(id)
                    .or_else(|| self.extra_protocols.get(id))
                    .and_then(OutboundNode::ecmp_target)
                    && target.set_selected(true)
                {
                    debug!(
                        outbound = %target.name,
                        "elevated ECMP priority for selected outbound"
                    );
                    ecmp_priority_changed = true;
                }
            }
            for id in self.ecmp_selected.difference(&new_ecmp_selected) {
                if let Some(target) = topology
                    .protocols
                    .get(id)
                    .or_else(|| self.extra_protocols.get(id))
                    .and_then(OutboundNode::ecmp_target)
                    && target.set_selected(false)
                {
                    debug!(
                        outbound = %target.name,
                        "lowered ECMP priority for deselected outbound"
                    );
                    ecmp_priority_changed = true;
                }
            }
            if ecmp_priority_changed
                && let Some(ecmp_mgr) = &self.ecmp_manager
            {
                ecmp_mgr.notify_priority_changed();
            }

            self.ecmp_selected = new_ecmp_selected;
        }

        self.active_protocols = new_active;
        self.extra_protocols.retain(|id, _| {
            self.active_protocols.contains(id) || self.ecmp_selected.contains(id)
        });
    }
}
