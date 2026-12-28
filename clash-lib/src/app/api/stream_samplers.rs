use std::{
    collections::HashMap,
    sync::{Arc, Weak},
    time::Duration,
};

use axum::extract::ws::Utf8Bytes;
use parking_lot::Mutex;
use tokio::sync::broadcast;
use tracing::{debug, warn};

use super::handlers::flows::build_flow_records;
use crate::{app::dispatcher::StatisticsManager, runner::ServiceContext};

const CHANNEL_CAPACITY: usize = 2;
pub const FLOW_SAMPLER_INTERVAL: Duration = Duration::from_secs(5);

struct ConnectionSamplerGuard {
    samplers: Weak<StreamSamplers>,
    interval: Duration,
    tx: broadcast::Sender<Utf8Bytes>,
    active: bool,
}

impl Drop for ConnectionSamplerGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Some(samplers) = self.samplers.upgrade() {
            let mut conns = samplers.connections.lock();
            if let Some(sender) = conns.get(&self.interval)
                && sender.same_channel(&self.tx)
            {
                conns.remove(&self.interval);
            }
        }
    }
}

struct FlowSamplerGuard {
    samplers: Weak<StreamSamplers>,
    key: (usize, bool),
    tx: broadcast::Sender<Utf8Bytes>,
    active: bool,
}

impl Drop for FlowSamplerGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Some(samplers) = self.samplers.upgrade() {
            let mut flows = samplers.flows.lock();
            if let Some(sender) = flows.get(&self.key)
                && sender.same_channel(&self.tx)
            {
                flows.remove(&self.key);
            }
        }
    }
}

/// Unified API stream samplers managing background broadcast tasks.
///
/// Ensures all WebSocket clients sharing identical parameters (interval or
/// query parameters) subscribe to a single shared background polling/aggregation
/// task, avoiding redundant DashMap scans, sorting, and JSON serializations.
pub struct StreamSamplers {
    pub(super) ctx: ServiceContext,
    connections: Mutex<HashMap<Duration, broadcast::Sender<Utf8Bytes>>>,
    flows: Mutex<HashMap<(usize, bool), broadcast::Sender<Utf8Bytes>>>,
}

impl StreamSamplers {
    pub(crate) fn new(ctx: ServiceContext) -> Self {
        Self {
            ctx,
            connections: Mutex::new(HashMap::new()),
            flows: Mutex::new(HashMap::new()),
        }
    }

    /// Subscribe to connection snapshots at the given interval.
    ///
    /// If an active sampler task with the same `interval` already exists,
    /// this subscribes directly to its broadcast channel. The passed `mgr`
    /// is used when initializing the underlying sampler task.
    pub fn subscribe_connections(
        self: &Arc<Self>,
        mgr: Arc<StatisticsManager>,
        interval: Duration,
    ) -> broadcast::Receiver<Utf8Bytes> {
        let mut conns = self.connections.lock();
        if let Some(sender) = conns.get(&interval) {
            sender.subscribe()
        } else {
            let (tx, rx) = broadcast::channel(CHANNEL_CAPACITY);
            conns.insert(interval, tx.clone());
            drop(conns);
            self.spawn_connection_sampler(mgr, interval, tx);
            rx
        }
    }

    fn spawn_connection_sampler(
        self: &Arc<Self>,
        mgr: Arc<StatisticsManager>,
        interval: Duration,
        tx: broadcast::Sender<Utf8Bytes>,
    ) {
        let samplers = Arc::downgrade(self);
        self.ctx.spawn_connection(async move {
            let mut guard = ConnectionSamplerGuard {
                samplers: samplers.clone(),
                interval,
                tx: tx.clone(),
                active: true,
            };

            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                ticker.tick().await;
                if tx.receiver_count() == 0 {
                    if let Some(s) = samplers.upgrade() {
                        let mut conns = s.connections.lock();
                        if let Some(sender) = conns.get(&interval)
                            && sender.same_channel(&tx)
                            && sender.receiver_count() == 0
                        {
                            conns.remove(&interval);
                            guard.active = false;
                            break;
                        }
                    } else {
                        break;
                    }
                }

                let snapshot = mgr.snapshot();
                let json_str = match serde_json::to_string(&snapshot) {
                    Ok(s) => s,
                    Err(e) => {
                        warn!("failed to serialize connection snapshot: {}", e);
                        continue;
                    }
                };
                let frame = Utf8Bytes::from(json_str);
                let _ = tx.send(frame);
            }
            debug!("connection sampler task for {:?} stopped", interval);
        });
    }

    /// Subscribe to aggregated flows records at fixed 5s intervals.
    ///
    /// If an active sampler task with the same `(top, include_closed)` key exists,
    /// this subscribes directly to its broadcast channel. The passed `mgr`
    /// is used when initializing the underlying sampler task.
    pub fn subscribe_flows(
        self: &Arc<Self>,
        mgr: Arc<StatisticsManager>,
        top: usize,
        include_closed: bool,
    ) -> broadcast::Receiver<Utf8Bytes> {
        let key = (top, include_closed);
        let mut flows = self.flows.lock();
        if let Some(sender) = flows.get(&key) {
            sender.subscribe()
        } else {
            let (tx, rx) = broadcast::channel(CHANNEL_CAPACITY);
            flows.insert(key, tx.clone());
            drop(flows);
            self.spawn_flow_sampler(mgr, key, tx);
            rx
        }
    }

    fn spawn_flow_sampler(
        self: &Arc<Self>,
        mgr: Arc<StatisticsManager>,
        key: (usize, bool),
        tx: broadcast::Sender<Utf8Bytes>,
    ) {
        let (top, include_closed) = key;
        let samplers = Arc::downgrade(self);
        self.ctx.spawn_connection(async move {
            let mut guard = FlowSamplerGuard {
                samplers: samplers.clone(),
                key,
                tx: tx.clone(),
                active: true,
            };

            let mut ticker = tokio::time::interval(FLOW_SAMPLER_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                ticker.tick().await;
                if tx.receiver_count() == 0 {
                    if let Some(s) = samplers.upgrade() {
                        let mut flows = s.flows.lock();
                        if let Some(sender) = flows.get(&key)
                            && sender.same_channel(&tx)
                            && sender.receiver_count() == 0
                        {
                            flows.remove(&key);
                            guard.active = false;
                            break;
                        }
                    } else {
                        break;
                    }
                }

                let records = build_flow_records(&mgr, top, include_closed).await;
                let json_str = match serde_json::to_string(&records) {
                    Ok(s) => s,
                    Err(e) => {
                        warn!("failed to serialize flow records: {}", e);
                        continue;
                    }
                };
                let frame = Utf8Bytes::from(json_str);
                let _ = tx.send(frame);
            }
            debug!("flow sampler task for {:?} stopped", key);
        });
    }

    #[cfg(test)]
    pub fn active_connection_samplers_count(&self) -> usize {
        self.connections.lock().len()
    }

    #[cfg(test)]
    pub fn active_flow_samplers_count(&self) -> usize {
        self.flows.lock().len()
    }
}

#[cfg(test)]
impl Default for StreamSamplers {
    fn default() -> Self {
        Self::new(ServiceContext::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dispatcher::Manager;

    #[tokio::test]
    async fn lifecycle_cancels_active_samplers_without_waiting_for_tick() {
        let samplers = Arc::new(StreamSamplers::default());
        let mut frames = samplers.subscribe_connections(
            Manager::new(), Duration::from_secs(3600),
        );
        frames.recv().await.unwrap();
        samplers.ctx.cancellation_token().cancel();
        samplers.ctx.tracker().close();
        tokio::time::timeout(Duration::from_secs(1), samplers.ctx.tracker().wait())
            .await.unwrap();
        assert_eq!(samplers.active_connection_samplers_count(), 0);
        assert!(frames.recv().await.is_err());
    }

    #[tokio::test]
    async fn test_stream_samplers_connections_broadcast() {
        let mgr = Manager::new();
        let samplers = Arc::new(StreamSamplers::default());
        let interval = Duration::from_millis(50);

        let mut sub1 = samplers.subscribe_connections(mgr.clone(), interval);
        let mut sub2 = samplers.subscribe_connections(mgr.clone(), interval);

        assert_eq!(samplers.active_connection_samplers_count(), 1);

        let frame1 = tokio::time::timeout(Duration::from_millis(300), sub1.recv())
            .await
            .expect("sub1 timed out")
            .expect("sub1 recv error");

        let frame2 = tokio::time::timeout(Duration::from_millis(300), sub2.recv())
            .await
            .expect("sub2 timed out")
            .expect("sub2 recv error");

        assert_eq!(frame1, frame2);
        assert!(frame1.as_str().contains("\"connections\":[]"));

        drop(sub1);
        drop(sub2);

        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            samplers.active_connection_samplers_count(),
            0,
            "sampler should unregister after all receivers are dropped"
        );
    }
}

