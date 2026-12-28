use crate::{
    Result,
    app::remote_content_manager::providers::{
        ThreadSafeProviderVehicle, fetcher::Fetcher,
    },
    config::internal::listener::InboundOpts,
};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use yaml_serde::Value;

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
    Box<dyn Fn(Vec<InboundOpts>) -> BoxFuture<'static, Result<()>> + Send + Sync>;
type InboundParser =
    Box<dyn Fn(&[u8]) -> anyhow::Result<Vec<InboundOpts>> + Send + Sync + 'static>;

pub struct InboundSetProvider {
    fetcher: Fetcher<InboundUpdater, InboundParser, Vec<InboundOpts>>,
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
    ) -> Self {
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
            InboundOpts::validate_unique(&opts)?;
            Ok(opts)
        });

        let updater: InboundUpdater = Box::new(on_update);
        Self {
            fetcher: Fetcher::new(name, interval, vehicle, parser, Some(updater)),
        }
    }

    pub async fn load_initial(&self) -> anyhow::Result<usize> {
        let items = self.fetcher.load_initial().await?;
        let count = items.len();
        self.fetcher.publish(items).await?;
        Ok(count)
    }

    pub fn has_background_work(&self) -> bool {
        !self.fetcher.interval().is_zero()
    }

    pub async fn run(&self, cancel: CancellationToken) {
        self.fetcher.run(cancel).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::remote_content_manager::providers::{
        MockProviderVehicle, ProviderVehicleType, file_vehicle::Vehicle,
    };
    use std::{fs, io::Write, sync::{Arc, mpsc::channel}};
    use tempfile::NamedTempFile;

    async fn initialize(
        yaml: &[u8],
    ) -> (anyhow::Result<usize>, Option<Vec<InboundOpts>>) {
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
        );
        let initial = provider.load_initial().await;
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
        assert_eq!(initial.unwrap(), 1);
        let called = update.unwrap();
        assert_eq!(called.len(), 1);
        assert_eq!(called[0].common_opts().name, "socks-test");
        assert_eq!(called[0].common_opts().port, 1080);
    }

    #[tokio::test]
    async fn duplicate_http_listeners_are_rejected_before_cache_write() {
        let cache = NamedTempFile::new().unwrap();
        let original = b"listeners: []\n";
        fs::write(cache.path(), original).unwrap();
        let mut vehicle = MockProviderVehicle::new();
        vehicle.expect_path().return_const(cache.path().to_str().unwrap().to_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::Http);
        vehicle.expect_read().times(1).returning(|| {
            Ok(b"listeners:
  - &node {name: repeated, type: socks, listen: 127.0.0.1, port: 1080}
  - *node
".to_vec())
        });
        let provider = InboundSetProvider::new(
            "test".into(), Duration::ZERO, Arc::new(vehicle),
            |_| panic!("duplicate listeners reached publication"),
        );

        let err = provider.fetcher.update(&CancellationToken::new()).await.unwrap_err();
        assert!(err.to_string().contains("duplicate inbound 'repeated'"));
        assert_eq!(fs::read(cache.path()).unwrap(), original);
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
        assert_eq!(initial.unwrap(), 0);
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
        assert_eq!(initial.unwrap(), 1);
        let opts = update.unwrap();
        assert_eq!(opts.len(), 1);
        assert_eq!(opts[0].common_opts().name, "test-socks");
        assert_eq!(opts[0].common_opts().port, 1080);
    }
}
