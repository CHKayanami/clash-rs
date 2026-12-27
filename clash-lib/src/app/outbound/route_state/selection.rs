//! Read-only group selection resolution and nested dependency propagation.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
};

use super::{
    publication::{GroupRouteState, UrlTestStep},
    topology::GroupSnapshot,
};
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use crate::proxy::OutboundType;
use crate::proxy::{
    OutboundNode,
    group::{ProxyGroup, UdpPolicy},
};

const MAX_GROUP_DEPTH: usize = 64;

/// Reusable scratch buffers shared across group resolution passes on the
/// single-threaded coordinator task to avoid per-group temporary allocations.
#[derive(Default)]
pub(crate) struct ResolveScratch {
    seen: Vec<usize>,
    urltests: Vec<UrlTestStep>,
}

fn finish_urltests(list: &mut Vec<UrlTestStep>) -> Option<Arc<[UrlTestStep]>> {
    if list.is_empty() {
        None
    } else {
        Some(Arc::from_iter(list.drain(..)))
    }
}

/// Commits sticky hysteresis for each `UrlTest` step along a resolved stable
/// chain using the exact direct member that was resolved and consumed by live
/// traffic.
pub(crate) fn commit_urltest_chain(urltests: &[UrlTestStep]) {
    for step in urltests {
        if let Some(ProxyGroup::UrlTest(handler)) = step.group.upgrade()
            && let Some(member) = step.selected.upgrade()
        {
            handler.commit_sticky_member(&member);
        }
    }
}

/// Resolves a group's effective routing state directly from live group state
/// without mutating sticky hysteresis (used for initial on-demand subscription).
pub(crate) fn resolve_live_group_state(root: &OutboundNode) -> GroupRouteState {
    let mut node = root.clone();
    let mut seen: Vec<usize> = Vec::new();
    let mut udp_allowed = true;
    let mut urltests = Vec::new();

    loop {
        let Some(group) = node.as_group() else {
            udp_allowed &= node.as_protocol().is_some_and(|h| h.support_udp());
            return GroupRouteState {
                resolved: Some(node),
                udp_allowed,
                error: None,
                urltests: finish_urltests(&mut urltests),
                generation: 0,
            };
        };

        let gid = group.identity();
        if seen.contains(&gid) || seen.len() >= MAX_GROUP_DEPTH {
            return GroupRouteState {
                resolved: None,
                udp_allowed,
                error: Some("cyclic or too deep DNS proxy group".to_owned()),
                urltests: finish_urltests(&mut urltests),
                generation: 0,
            };
        }
        seen.push(gid);

        udp_allowed &= !matches!(group.udp_policy(), UdpPolicy::Disabled);
        if !group.stable_selection() {
            return GroupRouteState {
                resolved: Some(node),
                udp_allowed,
                error: None,
                urltests: finish_urltests(&mut urltests),
                generation: 0,
            };
        }

        match group.peek_stable_selected() {
            Some(selected) => {
                if matches!(group, ProxyGroup::UrlTest(_)) {
                    urltests.push(UrlTestStep {
                        group: group.downgrade(),
                        selected: selected.downgrade(),
                    });
                }
                node = selected;
            }
            None => {
                return GroupRouteState {
                    resolved: None,
                    udp_allowed,
                    error: Some(format!("no proxy available for {}", group.name())),
                    urltests: finish_urltests(&mut urltests),
                    generation: 0,
                };
            }
        }
    }
}

/// Resolves a subscribed group's effective routing state from the tracker's
/// fixed `GroupSnapshot` table, reusing `scratch` buffers across calls.
pub(crate) fn resolve_group_state_from_topology(
    root_id: usize,
    groups: &HashMap<usize, GroupSnapshot>,
    scratch: &mut ResolveScratch,
) -> GroupRouteState {
    if !groups.contains_key(&root_id) {
        return GroupRouteState::default();
    }

    let mut current_group_id = root_id;
    scratch.seen.clear();
    scratch.urltests.clear();
    let mut udp_allowed = true;

    loop {
        if scratch.seen.contains(&current_group_id)
            || scratch.seen.len() >= MAX_GROUP_DEPTH
        {
            return GroupRouteState {
                resolved: None,
                udp_allowed,
                error: Some("cyclic or too deep DNS proxy group".to_owned()),
                urltests: finish_urltests(&mut scratch.urltests),
                generation: 0,
            };
        }
        scratch.seen.push(current_group_id);

        let Some(entry) = groups.get(&current_group_id) else {
            return GroupRouteState {
                resolved: None,
                udp_allowed,
                error: None,
                urltests: finish_urltests(&mut scratch.urltests),
                generation: 0,
            };
        };

        udp_allowed &= !matches!(entry.group.udp_policy(), UdpPolicy::Disabled);
        if !entry.group.stable_selection() {
            return GroupRouteState {
                resolved: Some(OutboundNode::Group(entry.group.clone())),
                udp_allowed,
                error: None,
                urltests: finish_urltests(&mut scratch.urltests),
                generation: 0,
            };
        }

        let Some(next) = &entry.direct_selected else {
            return GroupRouteState {
                resolved: None,
                udp_allowed,
                error: Some(format!("no proxy available for {}", entry.group.name())),
                urltests: finish_urltests(&mut scratch.urltests),
                generation: 0,
            };
        };

        if matches!(entry.group, ProxyGroup::UrlTest(_)) {
            scratch.urltests.push(UrlTestStep {
                group: entry.group.downgrade(),
                selected: next.downgrade(),
            });
        }

        match next {
            OutboundNode::Protocol(handler) => {
                udp_allowed &= handler.support_udp();
                return GroupRouteState {
                    resolved: Some(next.clone()),
                    udp_allowed,
                    error: None,
                    urltests: finish_urltests(&mut scratch.urltests),
                    generation: 0,
                };
            }
            OutboundNode::Group(nested) => {
                if groups.contains_key(&nested.identity()) {
                    current_group_id = nested.identity();
                } else {
                    // Fallback to live read-only inspection if a nested group was
                    // somehow absent from the snapshot table.
                    let nested_state = resolve_live_group_state(next);
                    scratch
                        .urltests
                        .extend(nested_state.urltests().iter().cloned());
                    return GroupRouteState {
                        resolved: nested_state.resolved,
                        udp_allowed: udp_allowed && nested_state.udp_allowed,
                        error: nested_state.error,
                        urltests: finish_urltests(&mut scratch.urltests),
                        generation: 0,
                    };
                }
            }
        }
    }
}

/// Collects every group in `subscribed` that is in `initial_changed` or
/// transitively contains one via `child_to_parents`.
pub(crate) fn collect_affected_subscribed_groups(
    initial_changed: &[usize],
    child_to_parents: &HashMap<usize, Vec<usize>>,
    subscribed: &HashSet<usize>,
) -> Vec<usize> {
    if initial_changed.is_empty() || subscribed.is_empty() {
        return Vec::new();
    }

    let mut visited = HashSet::with_capacity(initial_changed.len());
    let mut queue = VecDeque::with_capacity(initial_changed.len());
    let mut matched = Vec::new();

    for &gid in initial_changed {
        if visited.insert(gid) {
            queue.push_back(gid);
        }
    }
    while let Some(gid) = queue.pop_front() {
        if subscribed.contains(&gid) {
            matched.push(gid);
        }
        if let Some(parents) = child_to_parents.get(&gid) {
            for &parent_id in parents {
                if visited.insert(parent_id) {
                    queue.push_back(parent_id);
                }
            }
        }
    }
    matched
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectResolution {
    /// Definitely cannot resolve to DIRECT within `MAX_GROUP_DEPTH` (non-direct
    /// leaf, cycle, dynamic/empty/non-capable group, or chain already deeper
    /// than `MAX_GROUP_DEPTH`).
    NonDirect,
    /// Resolves to DIRECT through `depth` group hops (`1 <= depth <= MAX_GROUP_DEPTH`),
    /// counting this group itself.
    Direct { depth: u8 },
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
enum DirectWalkOutcome {
    Direct { tail_depth: usize },
    NonDirect,
    DepthLimitExceeded,
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn resolve_live_direct_depth(
    start: &OutboundNode,
    prefix_seen: &[usize],
) -> Option<usize> {
    let mut node = start.clone();
    let mut extra_seen: Vec<usize> = Vec::new();
    loop {
        let Some(group) = node.as_group() else {
            return node
                .as_protocol()
                .is_some_and(|h| h.proto() == OutboundType::Direct)
                .then_some(extra_seen.len());
        };
        let gid = group.identity();
        if prefix_seen.contains(&gid)
            || extra_seen.contains(&gid)
            || prefix_seen.len() + extra_seen.len() >= MAX_GROUP_DEPTH
        {
            return None;
        }
        if !group.stable_selection() {
            return None;
        }
        extra_seen.push(gid);
        node = group.peek_stable_selected()?;
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn resolves_to_direct(
    root_id: usize,
    groups: &HashMap<usize, GroupSnapshot>,
    direct_capable_groups: &HashSet<usize>,
    memo: &mut HashMap<usize, DirectResolution>,
    seen: &mut Vec<usize>,
) -> bool {
    if !direct_capable_groups.contains(&root_id) {
        return false;
    }
    if let Some(&cached) = memo.get(&root_id) {
        return matches!(cached, DirectResolution::Direct { .. });
    }

    seen.clear();
    let mut current_group_id = root_id;
    let outcome = loop {
        if let Some(&cached) = memo.get(&current_group_id) {
            break match cached {
                DirectResolution::NonDirect => DirectWalkOutcome::NonDirect,
                DirectResolution::Direct { depth } => DirectWalkOutcome::Direct {
                    tail_depth: usize::from(depth),
                },
            };
        }
        if !direct_capable_groups.contains(&current_group_id) {
            break DirectWalkOutcome::NonDirect;
        }
        if seen.contains(&current_group_id) {
            break DirectWalkOutcome::NonDirect;
        }
        if seen.len() >= MAX_GROUP_DEPTH {
            break DirectWalkOutcome::DepthLimitExceeded;
        }
        seen.push(current_group_id);

        let Some(entry) = groups.get(&current_group_id) else {
            break DirectWalkOutcome::NonDirect;
        };
        if !entry.group.stable_selection() {
            break DirectWalkOutcome::NonDirect;
        }
        let Some(next) = &entry.direct_selected else {
            break DirectWalkOutcome::NonDirect;
        };
        match next {
            OutboundNode::Protocol(handler) => {
                break if handler.proto() == OutboundType::Direct {
                    DirectWalkOutcome::Direct { tail_depth: 0 }
                } else {
                    DirectWalkOutcome::NonDirect
                };
            }
            OutboundNode::Group(nested) => {
                let next_id = nested.identity();
                if groups.contains_key(&next_id) {
                    current_group_id = next_id;
                } else {
                    break match resolve_live_direct_depth(next, seen) {
                        Some(tail_depth) => DirectWalkOutcome::Direct { tail_depth },
                        None => DirectWalkOutcome::DepthLimitExceeded,
                    };
                }
            }
        }
    };

    match outcome {
        DirectWalkOutcome::Direct { tail_depth } => {
            let prefix_len = seen.len();
            for (idx, &gid) in seen.iter().enumerate() {
                let dist = (prefix_len - idx) + tail_depth;
                let entry = if dist <= MAX_GROUP_DEPTH {
                    DirectResolution::Direct { depth: dist as u8 }
                } else {
                    DirectResolution::NonDirect
                };
                memo.insert(gid, entry);
            }
            prefix_len + tail_depth <= MAX_GROUP_DEPTH
        }
        DirectWalkOutcome::NonDirect => {
            for &gid in seen.iter() {
                memo.insert(gid, DirectResolution::NonDirect);
            }
            false
        }
        DirectWalkOutcome::DepthLimitExceeded => {
            // Only `seen[0]` is proven to exceed `MAX_GROUP_DEPTH` on its own;
            // suffix groups in `seen[1..]` may still resolve within budget.
            if let Some(&first) = seen.first()
                && seen.len() >= MAX_GROUP_DEPTH
            {
                memo.insert(first, DirectResolution::NonDirect);
            }
            false
        }
    }
}

/// Computes the set of top-level outbound names that currently resolve stably
/// to `OutboundType::Direct` using the fixed topology snapshot, pruning pure
/// proxy subgraphs via `direct_capable_groups` and memoizing group depths.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub(crate) fn compute_direct_outbounds(
    registry: &HashMap<String, OutboundNode>,
    groups: &HashMap<usize, GroupSnapshot>,
    direct_capable_groups: &HashSet<usize>,
    scratch: &mut ResolveScratch,
) -> HashSet<Arc<str>> {
    let mut direct = HashSet::new();
    let mut memo = HashMap::with_capacity(direct_capable_groups.len());
    for (name, node) in registry {
        let is_direct = match node {
            OutboundNode::Protocol(handler) => handler.proto() == OutboundType::Direct,
            OutboundNode::Group(group) => {
                if !group.stable_selection() {
                    false
                } else if groups.contains_key(&group.identity()) {
                    resolves_to_direct(
                        group.identity(),
                        groups,
                        direct_capable_groups,
                        &mut memo,
                        &mut scratch.seen,
                    )
                } else {
                    resolve_live_direct_depth(node, &[]).is_some()
                }
            }
        };
        if is_direct {
            direct.insert(Arc::from(name.as_str()));
        }
    }
    direct
}

#[cfg(all(test, target_os = "linux", feature = "ebpf"))]
mod tests {
    use std::{
        collections::{HashMap, HashSet},
        sync::Arc,
    };

    use super::{
        MAX_GROUP_DEPTH, ResolveScratch, compute_direct_outbounds,
        resolves_to_direct,
    };
    use crate::{
        app::outbound::route_state::topology::GroupSnapshot,
        proxy::{
            OutboundNode,
            direct::Handler as DirectHandler,
            group::{
                ProxyGroup,
                selector::{Handler as Selector, HandlerOptions as SelectorOptions},
            },
            mocks::MockDummyProxyProvider,
            utils::provider_helper::MemberUrls,
        },
    };

    #[tokio::test]
    async fn direct_memoization_respects_max_group_depth_regardless_of_order() {
        let total_groups = MAX_GROUP_DEPTH + 1; // G0 -> G1 -> ... -> G64 -> DIRECT
        let direct = OutboundNode::protocol(Arc::new(DirectHandler::new("DIRECT")));

        let mut nodes: Vec<OutboundNode> = Vec::with_capacity(total_groups);
        let mut next = direct.clone();
        for i in (0..total_groups).rev() {
            let members = Arc::new(vec![next.clone()]);
            let mut prov = MockDummyProxyProvider::new();
            prov.expect_proxies().returning(move || members.clone());
            prov.expect_route_changes().returning(|| None);
            let group = Arc::new(
                Selector::new(
                    SelectorOptions {
                        name: format!("G{i}"),
                        udp: true,
                        ..Default::default()
                    },
                    vec![Arc::new(prov)],
                    None,
                )
                .await,
            );
            next = OutboundNode::group(group);
            nodes.push(next.clone());
        }
        nodes.reverse(); // nodes[0] == G0, nodes[1] == G1, ..., nodes[64] == G64

        let mut groups = HashMap::with_capacity(total_groups);
        let mut direct_capable = HashSet::with_capacity(total_groups);
        let mut registry = HashMap::with_capacity(total_groups + 1);
        registry.insert("DIRECT".to_owned(), direct.clone());

        for i in 0..total_groups {
            let member = if i + 1 < total_groups {
                nodes[i + 1].clone()
            } else {
                direct.clone()
            };
            let gid = nodes[i].identity();
            let ProxyGroup::Selector(sel) = nodes[i].as_group().unwrap() else {
                unreachable!()
            };
            groups.insert(
                gid,
                GroupSnapshot {
                    group: ProxyGroup::Selector(sel.clone()),
                    input_snapshots: Vec::new(),
                    members: Arc::new(vec![member.clone()]),
                    urls: MemberUrls::Uniform(None),
                    route_changes: Vec::new(),
                    direct_selected: Some(member),
                },
            );
            direct_capable.insert(gid);
            registry.insert(format!("G{i}"), nodes[i].clone());
        }

        let g0 = nodes[0].identity();
        let g1 = nodes[1].identity();
        let g30 = nodes[30].identity();
        let g64 = nodes[MAX_GROUP_DEPTH].identity();

        // Order 1: G0 first, then G1.
        let mut memo = HashMap::new();
        let mut seen = Vec::new();
        assert!(!resolves_to_direct(g0, &groups, &direct_capable, &mut memo, &mut seen));
        assert!(resolves_to_direct(g1, &groups, &direct_capable, &mut memo, &mut seen));

        // Order 2: G1 first (cached at depth 64), then G0 (depth 65 -> false).
        let mut memo = HashMap::new();
        assert!(resolves_to_direct(g1, &groups, &direct_capable, &mut memo, &mut seen));
        assert!(!resolves_to_direct(g0, &groups, &direct_capable, &mut memo, &mut seen));

        // Order 3: Mid-chain G30 first, then G0, then G1, then G64.
        let mut memo = HashMap::new();
        assert!(resolves_to_direct(g30, &groups, &direct_capable, &mut memo, &mut seen));
        assert!(!resolves_to_direct(g0, &groups, &direct_capable, &mut memo, &mut seen));
        assert!(resolves_to_direct(g1, &groups, &direct_capable, &mut memo, &mut seen));
        assert!(resolves_to_direct(g64, &groups, &direct_capable, &mut memo, &mut seen));

        // End-to-end `compute_direct_outbounds` across arbitrary HashMap order.
        let mut scratch = ResolveScratch::default();
        let out = compute_direct_outbounds(&registry, &groups, &direct_capable, &mut scratch);
        assert!(!out.contains("G0"));
        assert!(out.contains("G1"));
        assert!(out.contains("G30"));
        assert!(out.contains(format!("G{MAX_GROUP_DEPTH}").as_str()));
    }
}
