use axum::{body::Body, extract::Query, http::Request, response::Response};
use futures::future::BoxFuture;
use http::{StatusCode, header::AUTHORIZATION};
use serde::Deserialize;
use tower::{Layer, Service};

use crate::app::api::handlers::utils::is_request_websocket;

#[derive(Debug, Clone, Deserialize)]
struct AuthQuery {
    token: String,
}

#[derive(Debug, Clone)]
pub struct AuthMiddlewareLayer {
    pub token: String,
    bearer_token: String,
}

impl AuthMiddlewareLayer {
    pub fn new(token: String) -> Self {
        let bearer_token = format!("Bearer {token}");
        Self {
            token,
            bearer_token,
        }
    }
}

impl<S> Layer<S> for AuthMiddlewareLayer {
    type Service = AuthMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthMiddleware::new(inner, self.token.clone(), self.bearer_token.clone())
    }
}

#[derive(Debug, Clone)]
pub struct AuthMiddleware<S> {
    inner: S,
    token: String,
    bearer_token: String,
}

impl<S> AuthMiddleware<S> {
    pub fn new(inner: S, token: String, bearer_token: String) -> Self {
        Self {
            inner,
            token,
            bearer_token,
        }
    }
}

impl<S> Service<Request<Body>> for AuthMiddleware<S>
where
    S: Service<Request<Body>, Response = Response> + Send + 'static,
    S::Future: Send + 'static,
{
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;
    type Response = S::Response;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        if self.token.is_empty() {
            return Box::pin(self.inner.call(req));
        }

        // Public endpoints (UI and redirect alias) — no auth required
        let path = req.uri().path();
        if path == "/ui"
            || path.starts_with("/ui/")
            || path == "/dashboard"
            || path.starts_with("/dashboard/")
        {
            return Box::pin(self.inner.call(req));
        }

        if is_request_websocket(req.headers())
            && let Ok(q) = Query::<AuthQuery>::try_from_uri(req.uri())
            && q.token == self.token
        {
            return Box::pin(self.inner.call(req));
        }

        if req.headers().get(AUTHORIZATION)
            .is_some_and(|value| value == self.bearer_token.as_str())
        {
            return Box::pin(self.inner.call(req));
        }

        let unauthorised = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body("unauthorized".to_string().into())
            .unwrap();

        Box::pin(async move { Ok(unauthorised) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use tower::{ServiceExt, util::MapRequestLayer};

    use crate::app::api::middlewares::websocket_uri_rewrite::rewrite_websocket_uri;

    #[tokio::test]
    async fn query_token_requires_websocket_upgrade() {
        let router = Router::new()
            .route("/traffic", get(|| async {}))
            .route("/ws/traffic", get(|| async {}))
            .route_layer(AuthMiddlewareLayer::new("test".into()));
        let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

        for (connection, expected) in [
            ("keep-alive, UpGrade", StatusCode::OK),
            ("not-upgrade", StatusCode::UNAUTHORIZED),
        ] {
            let req = Request::get("/traffic?token=test")
                .header("upgrade", "WebSocket")
                .header("connection", connection)
                .body(Body::empty())
                .unwrap();
            assert_eq!(app.clone().oneshot(req).await.unwrap().status(), expected);
        }
    }
}
