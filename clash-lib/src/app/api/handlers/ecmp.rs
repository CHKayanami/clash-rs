use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    response::IntoResponse,
    routing::{get, post},
};
use http::StatusCode;
use serde_json::json;

use crate::app::{api::AppState, ecmp::EcmpManager};

pub fn routes(manager: Arc<EcmpManager>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(get_status))
        .route("/{id}/retest", post(trigger_retest))
        .with_state(manager)
}

async fn get_status(State(manager): State<Arc<EcmpManager>>) -> impl IntoResponse {
    Json(manager.status_snapshot())
}

async fn trigger_retest(
    State(manager): State<Arc<EcmpManager>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Some(name) = manager.trigger_retest(&id) {
        (
            StatusCode::ACCEPTED,
            Json(json!({ "status": "scheduled", "id": id, "name": name })),
        )
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": format!("ecmp target '{id}' not found") })),
        )
    }
}
