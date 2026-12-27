//! Centralized route-state coordinator: deduplicates underlying `RouteChange`
//! sources, resolves effective group selections across nested groups, tracks
//! protocol reachability (`keep_idle`) and ECMP priority, and publishes
//! semantic diffs on demand.

mod publication;
mod reachability;
mod selection;
mod sources;
mod topology;
mod tracker;

#[cfg(test)]
mod tests;

pub use publication::RouteStateHub;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub(crate) use publication::DirectOutboundsState;
pub(crate) use publication::{
    GroupRouteObserver, GroupRouteState, GroupRouteSubscription,
};
pub(crate) use selection::commit_urltest_chain;
#[cfg(test)]
pub(crate) use tracker::NOTIFY_COALESCE_WINDOW;
pub(crate) use tracker::{
    run_registry_publication_tracker, run_route_state_tracker_with_registration,
};
