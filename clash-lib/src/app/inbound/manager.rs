use super::provider_listener::{Handles, ListenerRuntime, stop};
use futures::future::BoxFuture;
use hyper::Uri;
use serde::{Deserialize, Serialize};
use tokio::{sync::Mutex as AsyncMutex, task::JoinHandle};

use crate::{
    Error, Result as ClashResult,
    app::{
        dispatcher::Dispatcher,
        dns::ThreadSafeDNSResolver,
        remote_content_manager::providers::{
            ThreadSafeProviderVehicle, file_vehicle, http_vehicle,
            inbound_provider::InboundSetProvider,
        },
    },
    common::{auth::ThreadSafeAuthenticator, utils::md5_str},
    config::internal::{
        config::BindAddress,
        listener::{
            InboundFileProvider, InboundHttpProvider, InboundOpts,
            InboundProviderDef, StaticListeners,
        },
    },
    runner::ServiceContext,
};
use parking_lot::{Mutex, RwLock};
use std::{
    collections::HashMap,
    mem::take,
    sync::Arc,
    time::Duration,
};

use tracing::info;

/// Legacy ports configuration for inbounds.
/// Newer inbounds have their own port configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Ports {
    pub port: Option<u16>,
    #[serde(rename = "socks-port")]
    pub socks_port: Option<u16>,
    #[serde(rename = "redir-port")]
    pub redir_port: Option<u16>,
    #[serde(rename = "tproxy-port")]
    pub tproxy_port: Option<u16>,
    #[serde(rename = "mixed-port")]
    pub mixed_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundEndpoint {
    pub name: String,
    #[serde(rename = "type")]
    pub inbound_type: String,
    pub port: u16,
    pub active: bool,
}

pub struct InboundManager {
    runtime: Arc<ListenerRuntime>,
    basic: AsyncMutex<Handles>,
    custom: RwLock<Handles>,
    provider_handles: Arc<RwLock<HashMap<String, Handles>>>,
    polls: Mutex<Vec<JoinHandle<()>>>,
}

impl InboundManager {
    pub fn new(
        dispatcher: Arc<Dispatcher>,
        authenticator: ThreadSafeAuthenticator,
        context: ServiceContext,
    ) -> Self {
        Self {
            runtime: Arc::new(ListenerRuntime { dispatcher, authenticator, context }),
            basic: Default::default(),
            custom: Default::default(),
            provider_handles: Default::default(),
            polls: Default::default(),
        }
    }

    pub(crate) async fn start(&self, opts: StaticListeners) -> ClashResult<()> {
        let (basic, result) = self.runtime.update(Handles::new(), opts.basic).await;
        *self.basic.lock().await = basic;
        result?;
        let (custom, result) = self.runtime.update(Handles::new(), opts.custom).await;
        *self.custom.write() = custom;
        result
    }

    pub async fn stop(&self) -> ClashResult<()> {
        // The service token has already stopped polling. Let any in-flight
        // publication finish before taking ownership of its listeners.
        let polls = take(&mut *self.polls.lock());
        let mut result = Ok(());
        for task in polls {
            result = result.and(task.await.map_err(|e| Error::Operation(e.to_string())));
        }
        result = result.and(stop(take(&mut *self.basic.lock().await)).await);
        let custom = take(&mut *self.custom.write());
        result = result.and(stop(custom).await);
        let providers = take(&mut *self.provider_handles.write());
        for handles in providers.into_values() {
            result = result.and(stop(handles).await);
        }
        result
    }

    /// Load provider listeners after static listeners have started, so all
    /// listeners belong to the active service context.
    pub async fn load_inbound_providers(
        &self,
        cwd: String,
        providers: HashMap<String, InboundProviderDef>,
        dns_resolver: ThreadSafeDNSResolver,
    ) -> ClashResult<()> {
        for (name, def) in providers {
            let (vehicle, interval): (
                ThreadSafeProviderVehicle,
                Duration,
            ) = match def {
                InboundProviderDef::Http(InboundHttpProvider {
                    url,
                    path,
                    interval,
                    header,
                    ..
                }) => {
                    let uri = match url.parse::<Uri>() {
                        Ok(u) => u,
                        Err(e) => {
                            return Err(Error::InvalidConfig(format!(
                                "invalid inbound provider {name} URL: {e}"
                            )));
                        }
                    };
                    let path = path
                        .filter(|p| !p.trim().is_empty())
                        .unwrap_or_else(|| {
                            let md5 = md5_str(url.as_bytes());
                            format!("inbound_providers/{md5}")
                        });
                    let v = http_vehicle::Vehicle::new(
                        uri,
                        path,
                        Some(cwd.clone()),
                        dns_resolver.clone(),
                        None,
                        None,
                        header,
                    );
                    (Arc::new(v), Duration::from_secs(interval))
                }
                InboundProviderDef::File(InboundFileProvider { path, interval, .. }) => {
                    let v = file_vehicle::Vehicle::new(&path);
                    (Arc::new(v), Duration::from_secs(interval.unwrap_or(0)))
                }
            };

            let provider_handles = self.provider_handles.clone();
            let runtime = self.runtime.clone();
            let provider_name = name.clone();
            // Initial load precedes polling and the fetcher serializes callbacks.
            let on_update = move |new_opts: Vec<InboundOpts>| {
                let handles = provider_handles.clone();
                let runtime = runtime.clone();
                let name = provider_name.clone();
                Box::pin(async move {
                    let old = handles.write().remove(&name).unwrap_or_default();
                    let (next, result) = runtime.update(old, new_opts).await;
                    handles.write().insert(name, next);
                    result
                }) as BoxFuture<'static, ClashResult<()>>
            };

            let provider = InboundSetProvider::new(name.clone(), interval, vehicle, on_update);
            let count = provider.load_initial().await?;
            info!("inbound provider '{name}' initialised ({count} listeners)");
            if provider.has_background_work() {
                let ctx = &self.runtime.context;
                let cancel = ctx.cancellation_token().clone();
                let task = ctx.spawn(async move { provider.run(cancel).await });
                self.polls.lock().push(task);
            }
        }
        Ok(())
    }

    pub async fn patch(
        self: &Arc<Self>, ports: Ports, bind: Option<BindAddress>, lan: Option<bool>,
    ) -> ClashResult<()> {
        // A disconnected API client must not drop a partially applied update.
        let manager = self.clone();
        self.runtime.context.spawn(async move {
            let mut handles = manager.basic.lock().await;
            if manager.runtime.context.cancellation_token().is_cancelled() {
                return Err(Error::Operation("shutting down".into()));
            }
            let mut opts: Vec<_> = handles.keys().cloned().collect();
            for opt in &mut opts {
                let port = match opt {
                    InboundOpts::Http { .. } => ports.port,
                    InboundOpts::Socks { .. } => ports.socks_port,
                    InboundOpts::Mixed { .. } => ports.mixed_port,
                    #[cfg(feature = "tproxy")]
                    InboundOpts::TProxy { .. } => ports.tproxy_port,
                    #[cfg(feature = "redir")]
                    InboundOpts::Redir { .. } => ports.redir_port,
                    _ => None,
                };
                let common = opt.common_opts_mut();
                if let Some(port) = port { common.port = port; }
                if let Some(bind) = bind { common.listen = bind; }
                if let Some(lan) = lan { common.allow_lan = lan; }
            }
            let (next, result) = manager.runtime.update(take(&mut *handles), opts).await;
            *handles = next;
            result
        }).await.map_err(|e| Error::Operation(e.to_string()))?
    }

    pub async fn snapshot(&self) -> (Ports, bool, BindAddress, Vec<InboundEndpoint>) {
        let mut ports = Ports::default();
        let guard = self.basic.lock().await;
        for opts in guard.keys() {
            match &opts {
                InboundOpts::Http { common_opts } => {
                    ports.port = Some(common_opts.port)
                }
                InboundOpts::Socks { common_opts, .. } => {
                    ports.socks_port = Some(common_opts.port)
                }
                InboundOpts::Mixed { common_opts, .. } => {
                    ports.mixed_port = Some(common_opts.port)
                }
                #[cfg(feature = "tproxy")]
                InboundOpts::TProxy { common_opts, .. } => {
                    ports.tproxy_port = Some(common_opts.port)
                }
                #[cfg(feature = "redir")]
                InboundOpts::Redir { common_opts } => {
                    ports.redir_port = Some(common_opts.port)
                }
                _ => {}
            }
        }
        let (allow_lan, bind) = guard.keys().next()
            .map(|opts| (opts.common_opts().allow_lan, opts.common_opts().listen))
            .unwrap_or_default();
        let providers = self.provider_handles.read();
        let listeners = guard.iter()
            .chain(self.custom.read().iter())
            .chain(providers.values().flatten())
            .map(|(opts, entry)| {
                let common = opts.common_opts();
                InboundEndpoint {
                    name: common.name.clone(),
                    inbound_type: opts.type_name().to_string(),
                    port: common.port,
                    active: entry.as_ref().is_some_and(|e| e.active()),
                }
            })
            .collect();
        (ports, allow_lan, bind, listeners)
    }
}
