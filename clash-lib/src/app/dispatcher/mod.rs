pub(crate) mod udp;
mod dispatcher_impl;
mod statistics_manager;

pub use dispatcher_impl::Dispatcher;
#[cfg(test)]
pub(crate) use dispatcher_impl::reverse_lookup as reverse_lookup_destination;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub(crate) use dispatcher_impl::{RouteOffloadAction, RouteOffloadEvent};
pub(crate) use statistics_manager::FlowEntry;
pub use statistics_manager::{
    FlowKey, Manager, Manager as StatisticsManager, TrackGuard,
    TrackerInfo, TrafficTracker,
};
