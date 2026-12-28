use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use erased_serde::Serialize;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::{
    Error,
    app::remote_content_manager::{
        healthcheck::HealthCheck,
        providers::{Provider, ProviderType, ProviderVehicleType},
    },
    proxy::OutboundNode,
};

use super::{ProviderState, ProxyProvider};

/// A plain provider that holds a static list of outbound nodes.
/// No vehicle and no background polling; owns its `HealthCheck` and exposes
/// data-only `ProviderState` to proxy groups.
pub struct PlainProvider {
    name: String,
    state: Arc<ProviderState>,
    hc: HealthCheck,
}

impl PlainProvider {
    pub fn new(
        name: String,
        proxies: Vec<OutboundNode>,
        hc: HealthCheck,
    ) -> anyhow::Result<Self> {
        if proxies.is_empty() {
            return Err(
                Error::InvalidConfig(format!("{name}: proxies is empty")).into()
            );
        }

        let healthcheck_url =
            (!hc.url().is_empty()).then(|| Arc::<str>::from(hc.url()));
        let state = Arc::new(ProviderState::new_static(
            Arc::new(proxies),
            healthcheck_url,
            hc.activity(),
        ));

        Ok(Self { name, state, hc })
    }
}

#[async_trait]
impl Provider for PlainProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn vehicle_type(&self) -> ProviderVehicleType {
        ProviderVehicleType::Compatible
    }

    fn typ(&self) -> ProviderType {
        ProviderType::Proxy
    }

    async fn initialize(&self) -> std::io::Result<()> {
        Ok(())
    }

    async fn update(&self, _cancel: &CancellationToken) -> std::io::Result<bool> {
        Ok(true)
    }

    async fn as_map(&self) -> HashMap<String, Box<dyn Serialize + Send>> {
        let mut m: HashMap<String, Box<dyn Serialize + Send>> = HashMap::new();

        m.insert("name".to_owned(), Box::new(self.name().to_string()));
        m.insert("type".to_owned(), Box::new(self.typ().to_string()));
        m.insert(
            "vehicleType".to_owned(),
            Box::new(self.vehicle_type().to_string()),
        );

        m
    }
}

#[async_trait]
impl ProxyProvider for PlainProvider {
    fn state(&self) -> Arc<ProviderState> {
        Arc::clone(&self.state)
    }

    fn healthcheck_url(&self) -> Option<&str> {
        let url = self.hc.url();
        (!url.is_empty()).then_some(url)
    }

    fn has_background_work(&self) -> bool {
        self.hc.auto()
    }

    async fn run(&self, cancel: CancellationToken) {
        if self.hc.auto() {
            debug!("starting healthcheck for plain provider: {}", self.name);
            self.hc.notify_refresh();
            self.hc.run(cancel).await;
        }
    }

    async fn healthcheck(&self) {
        self.hc.check().await;
    }
}
