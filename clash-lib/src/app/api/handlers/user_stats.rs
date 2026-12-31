use std::sync::Arc;

use axum::{Json, extract::State, response::IntoResponse};

use crate::app::api::AppState;

/// `GET /user-stats`
///
/// Returns per-`inboundUser` traffic accumulated since the last call, then
/// resets all counters.  Intended for FAC to poll periodically (≤ every 60 s).
///
/// Response: `{ "<user_id>": { "upload": <bytes>, "download": <bytes> }, … }`
pub async fn handle(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.statistics_manager.drain_user_stats())
}
