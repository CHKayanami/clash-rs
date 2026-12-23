use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    response::IntoResponse,
    routing::{get, patch, post},
};
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;

use crate::app::{
    api::AppState,
    ecmp::{EcmpManager, manager::RetestOutcome},
};

#[derive(Deserialize)]
struct SetTargetEnabledRequest {
    enabled: bool,
}

pub fn routes(manager: Arc<EcmpManager>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(get_status))
        .route("/{id}", patch(set_target_enabled))
        .route("/{id}/retest", post(trigger_retest))
        .with_state(manager)
}

async fn get_status(State(manager): State<Arc<EcmpManager>>) -> impl IntoResponse {
    Json(manager.status_snapshot())
}

async fn set_target_enabled(
    State(manager): State<Arc<EcmpManager>>,
    Path(id): Path<String>,
    Json(req): Json<SetTargetEnabledRequest>,
) -> impl IntoResponse {
    if let Some(name) = manager.set_target_enabled(&id, req.enabled) {
        (
            StatusCode::OK,
            Json(json!({ "id": id, "name": name, "enabled": req.enabled })),
        )
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": format!("ecmp target '{id}' not found") })),
        )
    }
}

async fn trigger_retest(
    State(manager): State<Arc<EcmpManager>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match manager.trigger_retest(&id) {
        RetestOutcome::Scheduled(name) => (
            StatusCode::ACCEPTED,
            Json(json!({ "status": "scheduled", "id": id, "name": name })),
        ),
        RetestOutcome::Disabled(_) => (
            StatusCode::CONFLICT,
            Json(json!({ "message": format!("ecmp target '{id}' is disabled") })),
        ),
        RetestOutcome::NotFound => (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": format!("ecmp target '{id}' not found") })),
        ),
    }
}
