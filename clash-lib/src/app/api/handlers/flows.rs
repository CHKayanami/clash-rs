use std::{cmp::Reverse, collections::HashMap, net::IpAddr, sync::Arc};

use axum::{
    Json, Router,
    extract::{Query, State, WebSocketUpgrade},
    response::IntoResponse,
    routing::get,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::app::{
    api::{AppState, websocket::serve_frames},
    dispatcher::{FlowEntry, FlowKey, StatisticsManager},
};

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/", get(handle))
}

// ---------------------------------------------------------------------------
// Query params
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct FlowQuery {
    /// Maximum number of flow records to return (default 20).
    pub top: Option<usize>,
    /// Field to group by (currently only "dst_host" is supported, kept for
    /// forward compatibility).
    #[allow(dead_code)]
    pub group_by: Option<String>,
    /// Whether to include recently-closed connections (default true).
    pub include_closed: Option<bool>,
    /// WebSocket polling interval in seconds (default 5, min 1).
    #[allow(dead_code)]
    pub interval: Option<u64>,
}

// ---------------------------------------------------------------------------
// Output types
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FlowRecord {
    pub dst_host: String,
    pub dst_port: u16,
    pub protocol: &'static str,
    pub src_ips: Vec<IpAddr>,
    pub conn_count: usize,
    pub active_count: usize,
    pub closed_count: usize,
    pub upload_total: u64,
    pub download_total: u64,
    pub bytes_total: u64,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    /// ISO 3166-1 alpha-2 country code from country mmdb.
    pub country: Option<String>,
    /// ASN org name from ASN mmdb.
    pub asn: Option<String>,
    pub last_seen: DateTime<Utc>,
}

pub(crate) async fn build_flow_records(
    mgr: &StatisticsManager,
    top: usize,
    include_closed: bool,
) -> Vec<FlowRecord> {
    if top == 0 {
        return Vec::new();
    }

    let active = mgr.active_connections_snapshot();
    let mut map = if include_closed {
        mgr.closed_flows_snapshot().await
    } else {
        HashMap::with_capacity(active.len())
    };
    for info in active {
        let key = FlowKey::from(&info.session_holder);
        map.entry(key)
            .and_modify(|entry| entry.add_active(&info))
            .or_insert_with(|| FlowEntry::new_active(&info));
    }

    let mut entries: Vec<_> = map.into_iter().collect();
    if entries.len() > top {
        entries.select_nth_unstable_by_key(top, |(_, acc)| {
            Reverse(acc.bytes_total())
        });
        entries.truncate(top);
    }
    entries.sort_by_key(|(_, acc)| Reverse(acc.bytes_total()));

    entries
        .into_iter()
        .map(|(key, acc)| {
            FlowRecord {
                dst_host: key.dst_host,
                dst_port: key.dst_port,
                protocol: if key.is_tcp { "tcp" } else { "udp" },
                bytes_total: acc.bytes_total(),
                conn_count: acc.conn_count(),
                active_count: acc.active_count(),
                closed_count: acc.closed_count(),
                src_ips: acc.src_ips,
                upload_total: acc.upload_total,
                download_total: acc.download_total,
                rule: acc.rule,
                rule_payload: acc.rule_payload,
                chains: acc.chains,
                country: acc.country,
                asn: acc.asn,
                last_seen: acc.last_seen,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// HTTP handler
// ---------------------------------------------------------------------------

pub async fn handle(
    State(state): State<Arc<AppState>>,
    Query(q): Query<FlowQuery>,
) -> impl IntoResponse {
    let top = q.top.unwrap_or(20).clamp(1, 500);
    let include_closed = q.include_closed.unwrap_or(true);

    let records =
        build_flow_records(&state.statistics_manager, top, include_closed).await;
    Json(records).into_response()
}

// ---------------------------------------------------------------------------
// WebSocket handler (used from websocket.rs via AppState)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct WsFlowQuery {
    /// Legacy parameter: The flow streaming interval is now fixed globally to 5s
    /// (see `FLOW_SAMPLER_INTERVAL`) for efficient broadcast deduplication.
    /// This field is kept for API backwards-compatibility with existing dashboard clients.
    #[allow(dead_code)]
    pub interval: Option<u64>,
    pub top: Option<usize>,
    pub include_closed: Option<bool>,
}

pub async fn ws_handle(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    Query(q): Query<WsFlowQuery>,
) -> impl IntoResponse {
    let top = q.top.unwrap_or(20).clamp(1, 500);
    let include_closed = q.include_closed.unwrap_or(true);
    let frames = state.samplers.subscribe_flows(
        state.statistics_manager.clone(),
        top,
        include_closed,
    );

    serve_frames(ws, frames, &state.samplers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::to_value;
    use crate::app::api::StreamSamplers;
    use crate::app::dispatcher::{Manager, TrackerInfo};
    use crate::session::{Network, Session};

    #[tokio::test]
    async fn test_real_ip_flows_use_connection_display_host() {
        for network in [Network::Tcp, Network::Udp] {
            let mgr = Manager::new();
            let _stats = mgr.start_for_test().drop_guard();
            let cases = [
                (Some("sniffed.example"), Some("mapped.example"),
                    "sniffed.example"),
                (Some("sniffed.example"), None, "sniffed.example"),
                (Some("other.example"), None, "other.example"),
                (None, Some("mapped.example"), "mapped.example"),
                (None, None, "192.0.2.1"),
            ];
            for (index, (sniffed, mapped, expected)) in
                cases.into_iter().enumerate()
            {
                let sess = Session {
                    id: index as u64 + 1,
                    network,
                    source: "192.0.2.2:12345".parse().unwrap(),
                    destination: "192.0.2.1:443".parse().unwrap(),
                    sniffed_domain: sniffed.map(str::to_string),
                    mapped_domain: mapped.map(str::to_string),
                    ..Default::default()
                };
                let metadata = serde_json::to_value(&sess).unwrap();
                assert_eq!(metadata["host"], expected);
                let tracker = Arc::new(TrackerInfo::new(sess, None));
                tracker.record_upload(10);
                tracker.record_download(20);
                let (close, _) = tokio::sync::oneshot::channel();
                mgr.track(tracker.id, tracker, close);
            }
            // Different sniffed domains sharing one real IP remain separate.
            let active = build_flow_records(&mgr, 20, false).await;
            assert_eq!(active.len(), 4);
            let sniffed = active.iter()
                .find(|flow| flow.dst_host == "sniffed.example").unwrap();
            assert_eq!(sniffed.conn_count, 2);
            assert_eq!(sniffed.active_count, 2);
            assert_eq!(sniffed.closed_count, 0);
            assert_eq!(sniffed.bytes_total, 60);
            for (_, _, host) in cases {
                assert!(active.iter().any(|flow| flow.dst_host == host));
            }

            // Closing a connection must preserve its domain key and byte totals.
            mgr.untrack(1);
            let combined = build_flow_records(&mgr, 20, true).await;
            assert_eq!(combined.len(), 4);
            let sniffed = combined.iter()
                .find(|flow| flow.dst_host == "sniffed.example").unwrap();
            assert_eq!(sniffed.conn_count, 2);
            assert_eq!(sniffed.active_count, 1);
            assert_eq!(sniffed.closed_count, 1);
            assert_eq!(sniffed.upload_total, 20);
            assert_eq!(sniffed.download_total, 40);

            let top = build_flow_records(&mgr, 1, true).await;
            assert_eq!(top.len(), 1);
            let record = to_value(&top[0]).unwrap();
            assert_eq!(record["dstHost"], "sniffed.example");
            assert_eq!(record["srcIps"][0], "192.0.2.2");
            assert_eq!(record["bytesTotal"], 60);
            let protocol = if network == Network::Tcp { "tcp" } else { "udp" };
            assert_eq!(record["protocol"], protocol);

            mgr.untrack(2);
            let closed = build_flow_records(&mgr, 20, true).await;
            let sniffed = closed.iter()
                .find(|flow| flow.dst_host == "sniffed.example").unwrap();
            assert_eq!(sniffed.active_count, 0);
            assert_eq!(sniffed.closed_count, 2);
            assert_eq!(sniffed.bytes_total, 60);
        }
    }

    #[tokio::test]
    async fn test_subscribe_flows_broadcast() {
        let mgr = Manager::new();
        let _stats = mgr.start_for_test().drop_guard();
        let samplers = Arc::new(StreamSamplers::default());
        let mut sub1 = samplers.subscribe_flows(mgr.clone(), 20, true);
        let mut sub2 = samplers.subscribe_flows(mgr.clone(), 20, true);

        // Same top and include_closed should share 1 sampler
        assert_eq!(samplers.active_flow_samplers_count(), 1);

        // First tick happens immediately in tokio interval
        let frame1 = tokio::time::timeout(std::time::Duration::from_millis(300), sub1.recv())
            .await
            .expect("sub1 timed out")
            .expect("sub1 recv error");

        let frame2 = tokio::time::timeout(std::time::Duration::from_millis(300), sub2.recv())
            .await
            .expect("sub2 timed out")
            .expect("sub2 recv error");

        assert_eq!(frame1, frame2);
        assert!(frame1.as_str().starts_with('[') && frame1.as_str().ends_with(']'));

        // Different params should create another sampler
        let mut sub3 = samplers.subscribe_flows(mgr.clone(), 50, false);
        assert_eq!(samplers.active_flow_samplers_count(), 2);
        let frame3 = tokio::time::timeout(std::time::Duration::from_millis(300), sub3.recv())
            .await
            .expect("sub3 timed out")
            .expect("sub3 recv error");
        assert!(frame3.as_str().starts_with('[') && frame3.as_str().ends_with(']'));

        drop(sub1);
        drop(sub2);
        drop(sub3);
    }
}


