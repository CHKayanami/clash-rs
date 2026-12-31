
use super::{ProviderState, ProxyProvider};
#[cfg(feature = "tailscale")]
use crate::proxy::tailscale::Devices;
use crate::{
    Error, Result as ClashResult,
    app::{
        ecmp::EcmpManager,
        outbound::{dependencies::validate, manager::OutboundManager},
        remote_content_manager::{
            healthcheck::HealthCheck,
            providers::{
                Provider, ProviderType, ProviderVehicleType,
                ThreadSafeProviderVehicle,
                fetcher::{Fetcher, StagedCache},
            },
        },
    },
    common::errors::map_io_error,
    config::internal::proxy::OutboundProxyProtocol,
    proxy::{
        OutboundNode, RouteChange,
        utils::{OutboundNodeRegistry, ProviderRegistry, ProviderSnapshot},
    },
};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use erased_serde::Serialize as ESerialize;
use futures::future::BoxFuture;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use yaml_serde::Value;

#[derive(Serialize, Deserialize, Debug, Clone)]
struct ProviderScheme {
    #[serde(rename = "proxies")]
    proxies: Option<Vec<HashMap<String, Value>>>,
}

type ProxyUpdater = Box<
    dyn Fn(Vec<OutboundNode>) -> BoxFuture<'static, ClashResult<()>>
        + Send
        + Sync
        + 'static,
>;
type ProxyParser = Box<
    dyn Fn(&[u8]) -> anyhow::Result<Vec<OutboundNode>> + Send + Sync + 'static,
>;

pub struct ProxySetProvider {
    fetcher: Fetcher<ProxyUpdater, ProxyParser, Vec<OutboundNode>>,
    hc: Arc<HealthCheck>,
    proxies: ProviderRegistry,
    changes: RouteChange,
    state: Arc<ProviderState>,
    ecmp_manager: Option<Arc<EcmpManager>>,
}

impl Drop for ProxySetProvider {
    fn drop(&mut self) {
        if let Some(mgr) = self.ecmp_manager.as_ref() {
            mgr.remove_provider_targets(self.source_key());
        }
    }
}

impl ProxySetProvider {
    fn source_key(&self) -> usize {
        Arc::as_ptr(&self.proxies) as usize
    }

    pub(crate) async fn load_snapshot(&self) -> std::io::Result<()> {
        let ele = self.fetcher.load_initial().await.map_err(map_io_error)?;
        // Startup validates the complete graph after all groups exist.
        self.proxies.store(Arc::new(ProviderSnapshot::new(ele.clone())));
        if let Some(mgr) = self.ecmp_manager.as_ref() {
            mgr.replace_provider_targets(self.source_key(), &ele);
        }
        self.changes.notify();
        debug!("{} initialized with {} proxies", self.name(), ele.len());
        self.fetcher.publish(ele).await.map_err(map_io_error)?;
        Ok(())
    }

    #[cfg(test)]
    pub fn new(
        name: String,
        interval: Duration,
        vehicle: ThreadSafeProviderVehicle,
        hc: HealthCheck,
        context: Option<(OutboundNodeRegistry, Arc<Mutex<()>>)>,
        cwd: PathBuf,
    ) -> anyhow::Result<Self> {
        Self::new_with_ecmp(
            name, interval, vehicle, hc, context, cwd, None,
            #[cfg(feature = "tailscale")]
            Devices::default(),
        )
    }

    pub fn new_with_ecmp(
        name: String,
        interval: Duration,
        vehicle: ThreadSafeProviderVehicle,
        hc: HealthCheck,
        context: Option<(OutboundNodeRegistry, Arc<Mutex<()>>)>,
        cwd: PathBuf,
        ecmp_manager: Option<Arc<EcmpManager>>,
        #[cfg(feature = "tailscale")] devices: Devices,
    ) -> anyhow::Result<Self> {
        let hc = Arc::new(hc);

        let proxies = Arc::new(ArcSwap::from_pointee(ProviderSnapshot::default()));
        let proxies_clone = proxies.clone();
        let changes = RouteChange::default();
        let change_updater = changes.clone();
        let (registry, publication) = context.unzip();
        let global = registry.as_ref().map(Arc::downgrade);

        let n = name.clone();
        let hc_updater = hc.clone();
        let ecmp_commit = ecmp_manager.clone();
        let ecmp_parser = ecmp_manager.clone();
        let provider_key = Arc::as_ptr(&proxies) as usize;
        let commit = Arc::new(move |input: &Vec<OutboundNode>, cache: StagedCache| {
            let candidate = Arc::new(ProviderSnapshot::new(input.clone()));
            // Two providers can create a cycle together even if both would
            // validate against the previous graph. Serialize just the commit.
            let _guard = publication.as_ref().map(|lock| lock.lock());
            let registry = global.as_ref().and_then(Weak::upgrade);
            let handlers = registry.as_ref().map(|r| r.load_full()).unwrap_or_default();
            validate(&handlers, Some((&proxies_clone, &candidate)))?;
            cache.publish()?;
            proxies_clone.store(candidate);
            if let Some(mgr) = ecmp_commit.as_ref() {
                mgr.replace_provider_targets(provider_key, input);
            }
            change_updater.notify();
            Ok(())
        });
        let updater: ProxyUpdater = Box::new(
            move |input: Vec<OutboundNode>| -> BoxFuture<'static, ClashResult<()>> {
                let hc = hc_updater.clone();
                let n = n.clone();
                Box::pin(async move {
                    debug!("updating {} proxies for: {}", n, input.len());
                    hc.update(input);
                    Ok(())
                })
            },
        );

        // Parsing constructs candidates; only the updater publishes a generation.
        let parser_registry = proxies.clone();
        let fallback_registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
        let global_registry = registry.as_ref().map(Arc::downgrade);
        let n = name.clone();
        let parser: ProxyParser = Box::new(
            move |input: &[u8]| -> anyhow::Result<Vec<OutboundNode>> {
                let mut val: Value =
                    yaml_serde::from_slice(input).map_err(|x| {
                        Error::InvalidConfig(format!(
                            "proxy provider parse error {n}: {x}"
                        ))
                    })?;
                val.apply_merge().map_err(|x| {
                    Error::InvalidConfig(format!(
                        "proxy provider anchor merge error {n}: {x}"
                    ))
                })?;
                let scheme: ProviderScheme =
                    yaml_serde::from_value(val).map_err(|x| {
                        Error::InvalidConfig(format!(
                            "proxy provider parse error {n}: {x}"
                        ))
                    })?;
                let proxies = scheme.proxies;
                match proxies {
                    Some(proxies) => {
                        let proxies = proxies
                            .into_iter()
                            .map(|x| {
                                OutboundProxyProtocol::try_from(x)
                                    .map(|p| p.resolve_paths(&cwd, Some(&n)))
                                    .map_err(|e| Error::InvalidConfig(format!(
                                        "proxy provider {n} parse error: {e}"
                                    )))
                            })
                            .collect::<ClashResult<Vec<_>>>()?;
                        let global = global_registry.as_ref()
                            .and_then(Weak::upgrade)
                            .unwrap_or_else(|| fallback_registry.clone());
                        let proxies = OutboundManager::load_provider_outbounds_with_ecmp(
                            proxies, &global, Some(&parser_registry), ecmp_parser.as_ref(),
                        );
                        match proxies {
                            Ok(mut proxies) => {
                                #[cfg(feature = "tailscale")]
                                devices.bind(&proxies);
                                OutboundNode::attach_provider(&mut proxies, &n);
                                Ok(proxies)
                            }
                            Err(e) => {
                                warn!(
                                    provider = n.as_str(),
                                    "proxy provider failed to construct handler: \
                                     {e}"
                                );
                                Err(e.into())
                            }
                        }
                    }
                    _ => Err(Error::InvalidConfig(format!("{n}: proxies is empty"))
                        .into()),
                }
            },
        );

        let healthcheck_url =
            (!hc.url().is_empty()).then(|| Arc::<str>::from(hc.url()));
        let state = Arc::new(ProviderState::new_dynamic(
            proxies.clone(),
            changes.clone(),
            healthcheck_url,
            hc.activity(),
        ));
        let fetcher = Fetcher::new(name, interval, vehicle, parser, Some(updater))
            .with_commit(commit);
        Ok(Self {
            fetcher,
            hc,
            proxies,
            changes,
            state,
            ecmp_manager,
        })
    }
}

#[async_trait]
impl Provider for ProxySetProvider {
    fn name(&self) -> &str {
        self.fetcher.name()
    }

    fn vehicle_type(&self) -> ProviderVehicleType {
        self.fetcher.vehicle_type()
    }

    fn typ(&self) -> ProviderType {
        ProviderType::Proxy
    }

    async fn initialize(&self) -> std::io::Result<()> {
        self.load_snapshot().await
    }

    async fn update(&self, cancel: &CancellationToken) -> std::io::Result<bool> {
        self.fetcher.update(cancel).await.map_err(map_io_error)
    }

    async fn as_map(&self) -> HashMap<String, Box<dyn ESerialize + Send>> {
        let mut m: HashMap<String, Box<dyn ESerialize + Send>> = HashMap::new();

        m.insert("name".to_owned(), Box::new(self.name().to_string()));
        m.insert("type".to_owned(), Box::new(self.typ().to_string()));
        m.insert(
            "vehicleType".to_owned(),
            Box::new(self.vehicle_type().to_string()),
        );

        m.insert(
            "updatedAt".to_owned(),
            Box::new(self.fetcher.updated_at()),
        );

        m
    }
}

#[async_trait]
impl ProxyProvider for ProxySetProvider {
    fn state(&self) -> Arc<ProviderState> {
        Arc::clone(&self.state)
    }

    fn healthcheck_url(&self) -> Option<&str> {
        let url = self.hc.url();
        (!url.is_empty()).then_some(url)
    }

    fn has_background_work(&self) -> bool {
        !self.fetcher.interval().is_zero() || self.hc.enabled()
    }

    async fn run(&self, cancel: CancellationToken) {
        if self.hc.enabled() {
            tokio::join!(self.fetcher.run(cancel.clone()), self.hc.run(cancel));
        } else {
            self.fetcher.run(cancel).await;
        }
    }

    async fn healthcheck(&self) {
        self.hc.check().await;
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use tokio::time::sleep;
    use tokio_util::sync::CancellationToken;

    use crate::app::{
        dns::MockClashResolver,
        remote_content_manager::{
            ProxyManager,
            healthcheck::HealthCheck,
            providers::{
                MockProviderVehicle, Provider, ProviderVehicleType,
                proxy_provider::{
                    ProxyProvider, proxy_set_provider::ProxySetProvider,
                },
            },
        },
    };

    #[tokio::test(start_paused = true)]
    async fn disabled_healthcheck_only_probes_on_manual_request() {
        check_provider_probes(false, 10).await;
    }

    #[tokio::test(start_paused = true)]
    async fn published_snapshot_is_probed_once_before_periodic_checks() {
        check_provider_probes(true, 10).await;
        check_provider_probes(true, 0).await;
    }

    async fn check_provider_probes(enable: bool, interval: u64) {
        use crate::{
            config::internal::proxy::HealthCheck as HealthCheckConfig,
            proxy::utils::test_utils::noop::NoopResolver,
        };
        use tempfile::tempdir;

        let directory = tempdir().unwrap();
        let path = directory.path().join("provider.yaml");
        std::fs::write(&path, b"proxies: [{type: direct, name: first}]").unwrap();
        let mut vehicle = MockProviderVehicle::new();
        vehicle.expect_path().return_const(path.to_string_lossy().into_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::File);
        vehicle.expect_read().returning(|| {
            Ok(b"proxies: [{type: direct, name: second}]".to_vec())
        });
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let hc = HealthCheck::for_provider(
            HealthCheckConfig {
                enable,
                // Fail locally so each attempted probe records a timeout.
                url: "invalid url".to_owned(),
                interval,
                lazy: Some(false),
            },
            manager.clone(),
        );
        let periodic = enable && interval > 0;
        assert_eq!(hc.auto(), periodic);
        let provider = Arc::new(
            ProxySetProvider::new(
                "probe-count".to_owned(),
                Duration::ZERO,
                Arc::new(vehicle),
                hc,
                None,
                ".".into(),
            )
            .unwrap(),
        );

        provider.initialize().await.unwrap();
        let cancel = CancellationToken::new();
        let runner = {
            let provider = provider.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                provider.run(cancel).await;
            })
        };
        sleep(Duration::from_secs(2)).await;
        let initial = usize::from(enable);
        assert_eq!(manager.delay_history(&provider.proxies()[0]).len(), initial);
        sleep(Duration::from_secs(9)).await;
        assert_eq!(
            manager.delay_history(&provider.proxies()[0]).len(),
            initial + usize::from(periodic),
        );
        provider.update(&Default::default()).await.unwrap();
        sleep(Duration::from_secs(2)).await;
        assert_eq!(manager.delay_history(&provider.proxies()[0]).len(), initial);

        provider.healthcheck().await;
        assert_eq!(manager.delay_history(&provider.proxies()[0]).len(), initial + 1);
        cancel.cancel();
        runner.await.unwrap();
    }

    #[tokio::test]
    async fn dialer_snapshot_changes_only_after_successful_commit() {
        use std::{collections::HashMap, fs};
        use arc_swap::ArcSwap;
        use crate::proxy::{OutboundNode, selector};
        use parking_lot::Mutex;
        use tempfile::tempdir;
        use crate::proxy::utils::test_utils::noop::NoopResolver;

        let directory = tempdir().unwrap();
        let path = directory.path().join("provider.yaml");
        let config = |port| format!("proxies:\n  - type: direct\n    name: local-entry\n  - type: socks5\n    name: exit\n    server: 127.0.0.1\n    port: {port}\n    dialer-proxy: local-entry\n").into_bytes();
        let content = Arc::new(Mutex::new(config(1080)));
        let source = content.clone();
        let mut vehicle = MockProviderVehicle::new();
        vehicle.expect_read().returning(move || Ok(source.lock().clone()));
        vehicle.expect_path().return_const(path.to_string_lossy().into_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::Http);
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let hc = HealthCheck::new(vec![], "invalid-url".to_owned(), 0, true, manager);
        let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
        let provider = Arc::new(ProxySetProvider::new(
            "snapshot".to_owned(),
            Duration::ZERO,
            Arc::new(vehicle),
            hc,
            Some((registry.clone(), Arc::default())),
            ".".into(),
        ).unwrap());
        provider.initialize().await.unwrap();
        let group = selector::Handler::new(selector::HandlerOptions {
            name: "entry".to_owned(), ..Default::default()
        }, vec![provider.state().into()], None).await;
        registry.store(Arc::new(HashMap::from([
            ("entry".to_owned(), OutboundNode::group(Arc::new(group))),
        ])));
        let mut changes = provider.state().route_changes().unwrap().subscribe();
        let original = provider.proxies();
        let entry = original[0].clone();
        let exit = original[1].clone();
        assert_eq!(entry.provider_name(), "snapshot");
        assert_eq!(entry.downgrade().upgrade().unwrap().api_id(), entry.api_id());
        assert!(exit.dialer_dependency().unwrap().ptr_eq(&entry));

        provider.update(&Default::default()).await.unwrap();
        assert!(!changes.has_changed().unwrap());
        assert!(Arc::ptr_eq(&original, &provider.proxies()));
        assert!(exit.dialer_dependency().unwrap().ptr_eq(&entry));

        *content.lock() = b"proxies:\n  - {type: direct, name: dup}\n  - {type: direct, name: dup}\n".to_vec();
        let err = provider.update(&Default::default()).await.unwrap_err();
        assert!(err.to_string().contains("duplicate proxy name"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), config(1080));
        assert!(Arc::ptr_eq(&original, &provider.proxies()));

        for (target, expected) in [("local-entry", "missing"), ("entry", "cyclic")] {
            *content.lock() = format!(
                "proxies:\n  - type: socks5\n    name: exit\n    server: 127.0.0.1\n    port: 1081\n    dialer-proxy: {target}\n"
            ).into_bytes();
            let err = provider.update(&Default::default()).await.unwrap_err();
            assert!(err.to_string().contains(expected), "{err}");
            assert_eq!(fs::read(&path).unwrap(), config(1080));
            assert!(!changes.has_changed().unwrap());
            assert!(Arc::ptr_eq(&original, &provider.proxies()));
        }

        *content.lock() = config(1081);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(provider.update(&Default::default()).await.is_err());
        assert!(!changes.has_changed().unwrap());
        assert!(Arc::ptr_eq(&original, &provider.proxies()));
        assert!(exit.dialer_dependency().unwrap().ptr_eq(&entry));

        fs::remove_dir(&path).unwrap();
        provider.update(&Default::default()).await.unwrap();
        assert!(changes.has_changed().unwrap());
        changes.borrow_and_update();
        let committed = provider.proxies();
        assert!(!Arc::ptr_eq(&original, &committed));
        assert_eq!(committed[0].stats_key(), entry.stats_key());
        assert_eq!(committed[1].stats_key(), exit.stats_key());
        assert_ne!(committed[0].api_id(), entry.api_id());
        assert_ne!(committed[1].api_id(), exit.api_id());
        assert!(committed[1].dialer_dependency().unwrap().ptr_eq(&committed[0]));
        assert!(exit.dialer_dependency().unwrap().ptr_eq(&committed[0]));
    }

    #[tokio::test]
    async fn test_proxy_set_provider() {
        let mut mock_vehicle = MockProviderVehicle::new();

        mock_vehicle.expect_read().returning(|| {
            Ok(r#"
proxies:
  - name: "socks5"
    type: socks5
    server: localhost
    port: 1080
    udp: true
"#
            .as_bytes()
            .to_vec())
        });
        mock_vehicle
            .expect_path()
            .return_const("/tmp/test_proxy_set_provider".to_owned());
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::File);

        let vehicle = Arc::new(mock_vehicle);

        let mock_resolver = MockClashResolver::new();

        let latency_manager = ProxyManager::new(Arc::new(mock_resolver), None);
        let hc = HealthCheck::new(
            vec![],
            "http://www.google.com".to_owned(),
            0,
            true,
            latency_manager.clone(),
        );

        let provider = ProxySetProvider::new(
            "test".to_owned(),
            Duration::from_secs(1),
            vehicle,
            hc,
            None,
            ".".into(),
        )
        .unwrap();

        assert_eq!(provider.proxies().len(), 0);

        provider.initialize().await.unwrap();

        sleep(Duration::from_secs_f64(1.5)).await;

        assert_eq!(provider.proxies().len(), 1);
    }

    #[tokio::test]
    async fn test_proxy_set_provider_with_anchor() {
        let mut mock_vehicle = MockProviderVehicle::new();

        mock_vehicle.expect_read().returning(|| {
            Ok(r#"
node_base: &node_base
  type: socks5
  server: localhost
  port: 1080
  udp: true

proxies:
  - name: "socks5"
    <<: *node_base
"#
            .as_bytes()
            .to_vec())
        });
        mock_vehicle
            .expect_path()
            .return_const("/tmp/test_proxy_set_provider_anchor".to_owned());
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::File);

        let vehicle = Arc::new(mock_vehicle);

        let mock_resolver = MockClashResolver::new();

        let latency_manager = ProxyManager::new(Arc::new(mock_resolver), None);
        let hc = HealthCheck::new(
            vec![],
            "http://www.google.com".to_owned(),
            0,
            true,
            latency_manager.clone(),
        );

        let provider = ProxySetProvider::new(
            "test_anchor".to_owned(),
            Duration::from_secs(1),
            vehicle,
            hc,
            None,
            ".".into(),
        )
        .unwrap();

        assert_eq!(provider.proxies().len(), 0);

        provider.initialize().await.unwrap();

        sleep(Duration::from_secs_f64(1.5)).await;

        assert_eq!(provider.proxies().len(), 1);
    }

    #[tokio::test]
    async fn ecmp_targets_follow_provider_publication_and_retire_despite_active_lease() {
        use std::collections::HashMap;
        use arc_swap::ArcSwap;
        use parking_lot::Mutex;
        use tempfile::tempdir;
        use crate::{
            app::ecmp::{
                EcmpManager, GlobalEcmpConfig,
                manager::RetestOutcome,
                probe::ProbeOutcome,
                scope::PoolScope,
            },
            proxy::{
                OutboundNode, selector,
                utils::{HandshakeMetrics, test_utils::noop::NoopResolver},
            },
        };

        let dir = tempdir().unwrap();
        let path = dir.path().join("ecmp-provider.yaml");
        let v1 = br#"
proxies:
  - type: socks5
    name: node-a
    server: 127.0.0.1
    port: 1080
    ecmp: true
"#
        .to_vec();
        let content = Arc::new(Mutex::new(v1));
        let source = content.clone();

        let mut vehicle = MockProviderVehicle::new();
        vehicle.expect_read().returning(move || Ok(source.lock().clone()));
        vehicle
            .expect_path()
            .return_const(path.to_string_lossy().into_owned());
        vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::Http);

        let pm = ProxyManager::new(Arc::new(NoopResolver), None);
        let hc = HealthCheck::new(vec![], "invalid-url".to_owned(), 0, true, pm);
        let registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
        let ecmp_mgr = EcmpManager::new(GlobalEcmpConfig {
            cooldown_secs: 0,
            ..Default::default()
        });

        let provider = Arc::new(
            ProxySetProvider::new_with_ecmp(
                "sub-ecmp".to_owned(),
                Duration::ZERO,
                Arc::new(vehicle),
                hc,
                Some((registry.clone(), Arc::default())),
                ".".into(),
                Some(ecmp_mgr.clone()),
                #[cfg(feature = "tailscale")]
                Default::default(),
            )
            .unwrap(),
        );
        // Before load_snapshot, nothing is registered.
        assert!(!ecmp_mgr.has_registered_targets());

        provider.initialize().await.unwrap();
        let group = selector::Handler::new(
            selector::HandlerOptions {
                name: "entry".to_owned(),
                ..Default::default()
            },
            vec![provider.state().into()],
            None,
        )
        .await;
        registry.store(Arc::new(HashMap::from([(
            "entry".to_owned(),
            OutboundNode::group(Arc::new(group)),
        )])));

        let snap1 = ecmp_mgr.status_snapshot();
        assert_eq!(snap1.targets.len(), 1);
        let node_a = provider.proxies()[0].clone();
        assert_eq!(snap1.targets[0].id, node_a.api_id());
        assert_eq!(snap1.targets[0].name, "node-a");
        assert_eq!(snap1.targets[0].provider, "sub-ecmp");

        // 1. Rejected candidate (cyclic dialer-proxy) must NOT register `node-rejected`.
        *content.lock() = br#"
proxies:
  - type: socks5
    name: node-rejected
    server: 127.0.0.1
    port: 1082
    ecmp: true
  - type: socks5
    name: broken-cycle
    server: 127.0.0.1
    port: 1083
    dialer-proxy: entry
"#
        .to_vec();
        assert!(provider.update(&Default::default()).await.is_err());
        let snap_after_reject = ecmp_mgr.status_snapshot();
        assert_eq!(snap_after_reject.targets.len(), 1);
        assert_eq!(snap_after_reject.targets[0].name, "node-a");
        assert_eq!(snap_after_reject.targets[0].id, node_a.api_id());

        // 2. Acquire a live EcmpPortLease on `node-a` to simulate a long-lived connection.
        let target_a = node_a.ecmp_target().unwrap().clone();
        let scope = PoolScope {
            dst_addr: "127.0.0.1:1080".parse().unwrap(),
            local_ip: "127.0.0.1".parse().unwrap(),
            iface: None,
            so_mark: None,
        };
        target_a.ensure_scope(scope.clone());
        let mut jobs = Vec::new();
        while let Some((_, j)) = target_a.pop_next_probe(64) {
            jobs.push(j);
        }
        for (idx, j) in jobs.into_iter().enumerate() {
            let rtt_ms = if idx < 24 { 20.0 } else { 40.0 };
            target_a.finish_probe(
                &scope,
                j,
                ProbeOutcome::Connected(HandshakeMetrics {
                    rtt_ms,
                    retransmitted: false,
                }),
            );
        }
        let lease_a = match target_a.try_acquire_preferred_port(&scope) {
            Ok(l) => l,
            Err(r) => panic!("expected lease on node-a, got {r:?}"),
        };

        // 3. Publish v2 replacing `node-a` with `node-b` while `lease_a` is STILL alive.
        *content.lock() = br#"
proxies:
  - type: socks5
    name: node-b
    server: 127.0.0.1
    port: 1081
    ecmp: true
"#
        .to_vec();
        provider.update(&Default::default()).await.unwrap();

        let node_b = provider.proxies()[0].clone();
        let snap2 = ecmp_mgr.status_snapshot();
        assert_eq!(snap2.targets.len(), 1);
        assert_eq!(snap2.targets[0].name, "node-b");
        assert_eq!(snap2.targets[0].id, node_b.api_id());
        assert_eq!(ecmp_mgr.live_targets().len(), 1);
        assert_eq!(ecmp_mgr.live_targets()[0].name, "node-b");
        // Retired node-a ID cannot be retested anymore even though its lease holds Arc<EcmpTarget>.
        assert_eq!(
            ecmp_mgr.trigger_retest(&node_a.api_id()),
            RetestOutcome::NotFound
        );
        assert_eq!(
            ecmp_mgr.trigger_retest(&node_b.api_id()),
            RetestOutcome::Scheduled("node-b".to_string())
        );

        // Dropping the old lease releases cleanly after retirement.
        drop(lease_a);
        drop(node_a);

        // 4. Dropping the provider removes its ECMP targets from the manager.
        registry.store(Arc::new(HashMap::new()));
        drop(node_b);
        drop(provider);
        assert!(!ecmp_mgr.has_registered_targets());
        assert!(ecmp_mgr.live_targets().is_empty());
    }
}
