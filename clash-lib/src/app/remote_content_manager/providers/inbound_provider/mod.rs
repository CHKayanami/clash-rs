use crate::{
    Result,
    app::remote_content_manager::providers::{
        ThreadSafeProviderVehicle, fetcher::Fetcher,
    },
    config::internal::listener::InboundOpts,
};
use futures::future::BoxFuture;
use tracing::error;
use serde::{Deserialize, Serialize};
use yaml_serde::Value;
use std::{sync::{Arc, atomic::{AtomicBool, Ordering}}, time::Duration};

/// The YAML structure expected at the provider URL / file.
///
/// ```yaml
/// listeners:
///   - name: ss-node
///     type: shadowsocks
///     listen: 0.0.0.0
///     port: 8901
///     cipher: 2022-blake3-aes-256-gcm
///     password: "base64key"
///     udp: true
/// ```
#[derive(Serialize, Deserialize, Debug, Clone)]
struct ProviderScheme {
    listeners: Option<Vec<InboundOpts>>,
}

type InboundUpdater =
    Box<dyn Fn(Vec<InboundOpts>) -> BoxFuture<'static, ()> + Send + Sync + 'static>;
type ListenerUpdater =
    dyn Fn(Vec<InboundOpts>) -> BoxFuture<'static, Result<()>>
    + Send + Sync + 'static;
type InboundParser =
    Box<dyn Fn(&[u8]) -> anyhow::Result<Vec<InboundOpts>> + Send + Sync + 'static>;

pub struct InboundSetProvider {
    fetcher: Fetcher<InboundUpdater, InboundParser, Vec<InboundOpts>>,
    on_update: Arc<ListenerUpdater>,
}

impl InboundSetProvider {
    pub fn new(
        name: String,
        interval: Duration,
        vehicle: ThreadSafeProviderVehicle,
        on_update: impl Fn(Vec<InboundOpts>) -> BoxFuture<'static, Result<()>>
        + Send
        + Sync
        + 'static,
    ) -> anyhow::Result<Self> {
        let n = name.clone();
        let parser: InboundParser = Box::new(move |input: &[u8]| {
            let mut val: Value =
                yaml_serde::from_slice(input).map_err(|e| {
                    anyhow::anyhow!("inbound provider {n} parse error: {e}")
                })?;
            val.apply_merge().map_err(|e| {
                anyhow::anyhow!(
                    "inbound provider {n} anchor merge error: {e}"
                )
            })?;
            let scheme: ProviderScheme =
                yaml_serde::from_value(val).map_err(|e| {
                    anyhow::anyhow!("inbound provider {n} parse error: {e}")
                })?;
            let opts = scheme.listeners.unwrap_or_default();
            Ok(opts)
        });

        let on_update: Arc<ListenerUpdater> = Arc::new(on_update);
        let update = on_update.clone();
        let retry = Arc::new(AtomicBool::new(false));
        let update_retry = retry.clone();
        let updater: InboundUpdater = Box::new(move |opts| {
            let future = update(opts);
            let retry = update_retry.clone();
            Box::pin(async move {
                let result = future.await;
                retry.store(result.is_err(), Ordering::Release);
                if let Err(e) = result {
                    error!("inbound provider update failed: {e}");
                }
            })
        });

        Ok(Self {
            fetcher: Fetcher::new(name, interval, vehicle, parser, Some(updater))
                .with_update_retry(retry),
            on_update,
        })
    }

    pub async fn initialize(&self) -> anyhow::Result<Vec<InboundOpts>> {
        let items = self.fetcher.load_initial().await?;
        (self.on_update)(items.clone()).await?;
        self.fetcher.start_polling();
        Ok(items)
    }

    pub async fn stop(&self) {
        self.fetcher.stop_and_wait().await;
    }
}

pub type ThreadSafeInboundProvider = Arc<InboundSetProvider>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::remote_content_manager::providers::file_vehicle::Vehicle;
    use std::io::Write;
    use std::sync::mpsc::channel;
    use tempfile::NamedTempFile;

    async fn initialize(
        yaml: &[u8],
    ) -> (anyhow::Result<Vec<InboundOpts>>, Option<Vec<InboundOpts>>) {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(yaml).unwrap();
        let vehicle = Arc::new(Vehicle::new(file.path().to_str().unwrap()));
        let (tx, rx) = channel();
        let provider = InboundSetProvider::new(
            "test".to_owned(),
            Duration::ZERO,
            vehicle,
            move |opts| {
                tx.send(opts).unwrap();
                Box::pin(async { Ok(()) })
            },
        )
        .unwrap();
        let initial = provider.initialize().await;
        provider.stop().await;
        let update = rx.try_recv().ok();
        assert!(rx.try_recv().is_err(), "unexpected second update");
        (initial, update)
    }

    #[tokio::test]
    async fn test_initialize_parses_opts_and_calls_on_update() {
        let yaml = b"\
listeners:
  - name: socks-test
    type: socks
    listen: 0.0.0.0
    port: 1080
    udp: true
";
        let (initial, update) = initialize(yaml).await;
        assert_eq!(initial.unwrap().len(), 1);
        let called = update.unwrap();
        assert_eq!(called.len(), 1);
        assert_eq!(called[0].common_opts().name, "socks-test");
        assert_eq!(called[0].common_opts().port, 1080);
    }

    #[tokio::test]
    async fn test_invalid_entry_fails_provider_load() {
        let yaml = b"\
listeners:
  - name: valid
    type: socks
    listen: 0.0.0.0
    port: 1080
    udp: true
  - name: invalid
    type: unknown-protocol
    listen: 0.0.0.0
    port: 9999
";
        let (initial, update) = initialize(yaml).await;
        assert!(initial.is_err());
        assert!(update.is_none());
    }

    #[tokio::test]
    async fn test_empty_listeners_calls_on_update_with_empty_vec() {
        let yaml = b"listeners:\n";
        let (initial, update) = initialize(yaml).await;
        assert!(initial.unwrap().is_empty());
        assert!(update.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_inbound_provider_with_anchor() {
        let yaml = br#"
common: &common
  type: socks
  listen: 0.0.0.0
  port: 1080
  udp: true

listeners:
  - name: test-socks
    <<: *common
"#;
        let (initial, update) = initialize(yaml).await;
        for opts in [initial.unwrap(), update.unwrap()] {
            assert_eq!(opts.len(), 1);
            assert_eq!(opts[0].common_opts().name, "test-socks");
            assert_eq!(opts[0].common_opts().port, 1080);
        }
    }
}
