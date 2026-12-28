use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{Extension, Path, Query, State},
    http::Request,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};

use http::{HeaderMap, StatusCode, header};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::json;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::error;

use crate::{
    app::{
        api::{
            AppState,
            handlers::utils::{DelayRequest, group_url_test},
        },
        outbound::manager::ThreadSafeOutboundManager,
        profile::ThreadSafeCacheFile,
    },
    proxy::OutboundNode,
};

#[derive(Clone)]
pub struct ProxyState {
    outbound_manager: ThreadSafeOutboundManager,
    cache_store: ThreadSafeCacheFile,
    selection_lock: Arc<Mutex<()>>,
    tracker: TaskTracker,
}

pub fn routes(
    outbound_manager: ThreadSafeOutboundManager,
    cache_store: ThreadSafeCacheFile,
    tracker: TaskTracker,
) -> Router<Arc<AppState>> {
    let state = ProxyState {
        outbound_manager,
        cache_store,
        selection_lock: Default::default(),
        tracker,
    };
    Router::new()
        .route("/", get(get_proxies))
        .route("/batch/healthcheck", post(batch_healthcheck))
        .nest(
            "/{name}",
            Router::new()
                .route("/", get(get_proxy).put(update_proxy))
                .route("/delay", get(get_proxy_delay))
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    find_proxy_by_name,
                ))
                .with_state(state.clone()),
        )
        .with_state(state)
}

async fn get_proxies(State(state): State<ProxyState>) -> impl IntoResponse {
    let outbound_manager = state.outbound_manager.clone();
    let mut res = HashMap::new();
    let proxies = outbound_manager.get_proxies().await;
    res.insert("proxies".to_owned(), proxies);
    axum::response::Json(res)
}

#[derive(Deserialize)]
struct BatchHealthcheck {
    names: Vec<String>,
    #[serde(flatten)]
    test: DelayRequest,
}

async fn batch_healthcheck(
    Extension(cancel): Extension<CancellationToken>,
    State(state): State<ProxyState>,
    Json(batch): Json<BatchHealthcheck>,
) -> Result<Json<HashMap<String, Option<u128>>>, (StatusCode, String)> {
    let manager = &state.outbound_manager;
    let mut nodes = Vec::with_capacity(batch.names.len());
    for name in &batch.names {
        let Some(node) = manager.get_outbound(name) else {
            return Err((StatusCode::NOT_FOUND, format!("proxy {name} not found")));
        };
        if node.as_group().is_some() {
            return Err((StatusCode::BAD_REQUEST, format!("{name} is a group")));
        }
        nodes.push(node);
    }

    let timeout = Duration::from_millis(batch.test.timeout.into());
    let results = cancel
        .run_until_cancelled(manager.url_test(&nodes, &batch.test.url, timeout))
        .await
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "shutting down".to_owned()))?;
    let delays = results.into_iter().map(|result| {
        result.ok().map(|(actual, _)| actual.as_millis())
    });
    Ok(Json(batch.names.into_iter().zip(delays).collect()))
}

async fn find_proxy_by_name(
    State(state): State<ProxyState>,
    Path(name): Path<String>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let outbound_manager = state.outbound_manager.clone();
    match outbound_manager.get_outbound(&name) {
        Some(proxy) => {
            req.extensions_mut().insert(proxy);
            next.run(req).await
        }
        _ => (StatusCode::NOT_FOUND, format!("proxy {name} not found"))
            .into_response(),
    }
}

async fn get_proxy(
    Extension(proxy): Extension<OutboundNode>,
    State(state): State<ProxyState>,
) -> impl IntoResponse {
    let outbound_manager = state.outbound_manager.clone();
    axum::response::Json(outbound_manager.get_proxy(&proxy).await)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct UpdateProxyRequest {
    name: String,
}

async fn update_proxy(
    State(state): State<ProxyState>,
    Extension(proxy): Extension<OutboundNode>,
    Json(payload): Json<UpdateProxyRequest>,
) -> impl IntoResponse {
    let group = proxy.name().to_owned();
    let Some(ctrl) = state.outbound_manager.get_selector_control(&group) else {
        return (
            StatusCode::NOT_FOUND,
            format!("proxy {group} is not a Select"),
        ).into_response();
    };

    // Keep the entire write ordered and tracked even if the client disconnects.
    let name = payload.name;
    let task = state.tracker.spawn_blocking(move || {
        let result = {
            let _guard = state.selection_lock.lock();
            ctrl.select(&name).map(|()| state.cache_store.set_selected(&group, &name))
        };
        match result {
            Err(err) => (
                StatusCode::BAD_REQUEST,
                format!("select {name} for {group} failed with error: {err}"),
            ).into_response(),
            Ok(Err(err)) => {
                error!(%group, "failed to persist proxy selection: {err:#}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "message": format!("selection applied but persistence failed: {err}")
                    })),
                ).into_response()
            }
            Ok(Ok(())) => (
                StatusCode::ACCEPTED,
                Json(json!({"message": format!("selected proxy {name} for {group}")})),
            ).into_response(),
        }
    });
    task.await.unwrap_or_else(|err| {
        error!("proxy selection task failed: {err}");
        StatusCode::INTERNAL_SERVER_ERROR.into_response()
    })
}

async fn get_proxy_delay(
    State(state): State<ProxyState>,
    Extension(proxy): Extension<OutboundNode>,
    Query(q): Query<DelayRequest>,
) -> impl IntoResponse {
    let outbound_manager = state.outbound_manager.clone();
    let timeout = Duration::from_millis(q.timeout.into());
    let name = proxy.name().to_owned();
    let mut headers = HeaderMap::new();
    headers.insert(header::CONNECTION, "close".parse().unwrap());

    let (actual, overall) = if proxy.as_group().is_some() {
        match group_url_test(&outbound_manager, proxy, &q.url, timeout).await {
            Ok(latency) => latency,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    headers,
                    format!("get delay for {name} failed with error: {err}"),
                )
                    .into_response();
            }
        }
    } else {
        let result = outbound_manager
            .url_test(&[proxy], &q.url, timeout)
            .await;
        match result.first().expect("there must be at least one proxy") {
            Ok(latency) => *latency,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    headers,
                    format!("get delay for {name} failed with error: {err}"),
                )
                    .into_response();
            }
        }
    };

    let mut r = HashMap::new();
    r.insert("delay".to_owned(), actual.as_millis());
    r.insert("overall".to_owned(), overall.as_millis());
    (headers, axum::response::Json(r)).into_response()
}
