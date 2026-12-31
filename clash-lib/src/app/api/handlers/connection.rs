use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    response::IntoResponse,
    routing::{delete, get},
};
use chrono::{TimeDelta, Utc};
use http::StatusCode;
use serde::Deserialize;

use crate::app::api::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(get_connections).delete(close_all_connection))
        .route("/closed", get(get_closed_connections))
        .route("/{id}", delete(close_connection))
}

#[derive(Deserialize)]
pub struct GetConnectionsQuery {
    pub interval: Option<u64>,
}

const MAX_CLOSED_WINDOW_MINUTES: u64 = 24 * 60;

#[derive(Deserialize)]
pub struct ClosedConnectionsQuery {
    pub minutes: Option<u64>,
}

async fn get_connections(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.statistics_manager.snapshot())
}

async fn get_closed_connections(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ClosedConnectionsQuery>,
) -> impl IntoResponse {
    let since = match query.minutes {
        Some(0) => return Ok(Json(Vec::new())),
        Some(minutes) => {
            let clamped = minutes.min(MAX_CLOSED_WINDOW_MINUTES) as i64;
            Some(Utc::now() - TimeDelta::minutes(clamped))
        }
        None => None,
    };
    state
        .statistics_manager
        .closed_connections(since)
        .await
        .map(Json)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

async fn close_connection(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Ok(num_id) = id.parse::<u64>() else {
        return (
            StatusCode::BAD_REQUEST,
            format!("invalid connection id: {id}"),
        )
            .into_response();
    };
    state.statistics_manager.close(num_id);
    (StatusCode::OK, format!("connection {id} closed")).into_response()
}

async fn close_all_connection(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    state.statistics_manager.close_all();
    (StatusCode::OK, "all connections closed").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::{Body, to_bytes}, extract::Request};
    use http::header::CONTENT_TYPE;
    use serde_json::{Value, from_slice};
    use tokio::sync::{broadcast, oneshot};
    use tower::ServiceExt;

    use crate::app::{
        api::StreamSamplers,
        dispatcher::{StatisticsManager, TrackerInfo},
    };

    #[tokio::test]
    async fn closed_history_and_close_by_id_share_connections_route() {
        let manager = StatisticsManager::new();
        let stats_cancel = manager.start_for_test();
        let samplers = Arc::new(StreamSamplers::default());
        let app: Router = Router::new()
            .nest("/connections", routes())
            .with_state(Arc::new(AppState {
                instance_id: String::new(),
                log_source_tx: broadcast::channel(1).0,
                statistics_manager: manager.clone(),
                samplers,
            }));

        let (tx, mut rx) = oneshot::channel();
        let mut info = TrackerInfo::default();
        info.id = 42;
        manager.track(info.id, Arc::new(info), tx);
        let delete = Request::delete("/connections/42").body(Body::empty()).unwrap();
        let response = app.clone().oneshot(delete).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        rx.try_recv().unwrap();
        manager.untrack(42);

        let get = Request::get("/connections/closed").body(Body::empty()).unwrap();
        let response = app.clone().oneshot(get).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let records: Vec<Value> = from_slice(&bytes).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["id"], "42");
        assert!(records[0]["closedAt"].is_string());

        let within = Request::get("/connections/closed?minutes=5")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(within).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let records: Vec<Value> = from_slice(&bytes).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["id"], "42");

        let zero = Request::get("/connections/closed?minutes=0")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(zero).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let records: Vec<Value> = from_slice(&bytes).unwrap();
        assert!(records.is_empty());
        stats_cancel.cancel();
    }
}
