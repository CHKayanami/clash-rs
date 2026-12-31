use axum::{http::StatusCode, response::IntoResponse};

pub async fn handle() -> impl IntoResponse {
    (
        StatusCode::UPGRADE_REQUIRED,
        "WebSocket upgrade required for /logs",
    )
}
