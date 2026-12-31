use std::sync::Arc;

use axum::{Json, extract::State, response::IntoResponse};
use serde::Serialize;

use crate::app::api::AppState;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficResponse {
    pub up: u64,
    pub down: u64,
    pub upload_total: u64,
    pub download_total: u64,
    pub conn_count: usize,
}

pub async fn handle(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let (up, down, upload_total, download_total, conn_count) =
        state.statistics_manager.traffic_summary();
    Json(TrafficResponse {
        up,
        down,
        upload_total,
        download_total,
        conn_count,
    })
    .into_response()
}
