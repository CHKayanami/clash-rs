use axum::{extract::Request, http::Uri};

use crate::app::api::handlers::utils::is_request_websocket;

/// Route legacy WebSocket paths before Axum matches the request.
pub(crate) fn rewrite_websocket_uri(mut req: Request) -> Request {
    let uri = req.uri();
    let path = uri.path();
    if path == "/ws" || path.starts_with("/ws/") || !is_request_websocket(req.headers())
    {
        return req;
    }

    let len = uri.path_and_query().map_or(0, |p| p.as_str().len());
    let mut target = String::with_capacity(len + 3);
    target.push_str("/ws");
    target.push_str(path.trim_end_matches('/'));
    if let Some(query) = uri.query() {
        target.push('?');
        target.push_str(query);
    }

    let mut parts = uri.clone().into_parts();
    if let Ok(target) = target.parse() {
        parts.path_and_query = Some(target);
        if let Ok(new_uri) = Uri::from_parts(parts) {
            tracing::debug!(from = path, to = new_uri.path(), "rewriting WebSocket path");
            *req.uri_mut() = new_uri;
        }
    }
    req
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode},
        response::IntoResponse,
        routing::get,
    };
    use tower::{Layer, ServiceExt, util::MapRequestLayer};

    // Helper function to create a test handler
    async fn test_handler(req: Request<Body>) -> impl IntoResponse {
        // Return the URI path that the handler received
        (StatusCode::OK, req.uri().to_string())
    }

    #[tokio::test]
    async fn test_websocket_uri_rewrite_adds_prefix() {
        let router = Router::new().route("/ws/api/messages", get(test_handler));
        let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

        let request = Request::builder()
            .uri("/api/messages")
            .header("upgrade", "websocket")
            .header("connection", "keep-alive, Upgrade")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let uri = String::from_utf8(body.to_vec()).unwrap();

        assert_eq!(uri, "/ws/api/messages");
    }

    #[tokio::test]
    async fn test_websocket_uri_with_query_params() {
        let router = Router::new().route("/ws/api/messages", get(test_handler));
        let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

        let request = Request::builder()
            .uri("/api/messages?token=abc123&limit=10")
            .header("upgrade", "websocket")
            .header("connection", "upgrade")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let uri = String::from_utf8(body.to_vec()).unwrap();

        assert_eq!(uri, "/ws/api/messages?token=abc123&limit=10");
    }

    #[tokio::test]
    async fn test_non_websocket_request_unchanged() {
        let router = Router::new().route("/api/messages", get(test_handler));
        let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

        let request = Request::builder()
            .uri("/api/messages")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let uri = String::from_utf8(body.to_vec()).unwrap();

        assert_eq!(uri, "/api/messages");
    }

    #[tokio::test]
    async fn test_already_has_ws_prefix() {
        let router = Router::new().route("/ws/api/messages", get(test_handler));
        let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

        let request = Request::builder()
            .uri("/ws/api/messages")
            .header("upgrade", "websocket")
            .header("connection", "upgrade")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let uri = String::from_utf8(body.to_vec()).unwrap();

        assert_eq!(uri, "/ws/api/messages");
    }

    #[tokio::test]
    async fn test_trailing_slash_removed() {
        let router = Router::new().route("/ws/api/messages", get(test_handler));
        let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

        let request = Request::builder()
            .uri("/api/messages/")
            .header("upgrade", "websocket")
            .header("connection", "upgrade")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let uri = String::from_utf8(body.to_vec()).unwrap();

        assert_eq!(uri, "/ws/api/messages");
    }

    #[tokio::test]
    async fn test_root_path() {
        let router = Router::new().route("/ws", get(test_handler));
        let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

        let request = Request::builder()
            .uri("/")
            .header("upgrade", "websocket")
            .header("connection", "upgrade")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let uri = String::from_utf8(body.to_vec()).unwrap();

        assert_eq!(uri, "/ws");
    }

    #[tokio::test]
    async fn test_wssomething_path_gets_rewritten() {
        // Paths like /wssomething should be rewritten to /ws/wssomething
        // not treated as already having /ws prefix
        let router = Router::new().route("/ws/wssomething", get(test_handler));
        let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

        let request = Request::builder()
            .uri("/wssomething")
            .header("upgrade", "websocket")
            .header("connection", "upgrade")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let uri = String::from_utf8(body.to_vec()).unwrap();

        assert_eq!(uri, "/ws/wssomething");
    }

    #[tokio::test]
    async fn test_case_insensitive_websocket_header() {
        let router = Router::new().route("/ws/api/chat", get(test_handler));
        let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

        let request = Request::builder()
            .uri("/api/chat")
            .header("upgrade", "WebSocket")
            .header("connection", "upgrade")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let uri = String::from_utf8(body.to_vec()).unwrap();

        assert_eq!(uri, "/ws/api/chat");
    }
}
