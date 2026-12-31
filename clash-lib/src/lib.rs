#![recursion_limit = "256"]
#![cfg_attr(not(target_os = "macos"), feature(ip))]
#![feature(duration_millis_float)]

use arc_swap::ArcSwap;
#[cfg(feature = "tailscale")]
use crate::proxy::tailscale::Devices;
use rustls::crypto::aws_lc_rs;

#[cfg(feature = "tun")]
use crate::proxy::tun;
use crate::{
    app::{
        api::{ApiRunner, RestartController, RuntimeContext},
        dispatcher::{Dispatcher, StatisticsManager},
        dns::{self, FakeIpPersistWorker, SystemResolver, ThreadSafeDNSResolver, config::DNSListenAddr},
        inbound::manager::InboundManager,
        logging::LogEvent,
        net::apply_network_config,
        outbound::{
            manager::OutboundManager,
            route_state::{
                RouteStateHub, run_route_state_tracker_with_registration,
            },
        },
        profile,
        router::Router,
        sniffer::Sniffer,
    },
    common::{
        auth, dashboard,
        geodata::{DEFAULT_GEOSITE_DOWNLOAD_URL, GeoDataLookup},
        http::new_http_client,
        mmdb::{
            self, DEFAULT_ASN_MMDB_DOWNLOAD_URL, DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL,
        },
    },
    config::{
        def,
        internal::{listener::{InboundProviderDef, StaticListeners}, proxy::OutboundProxy},
    },
    runner::{ArcService, AsyncService, ServiceContext},
};

use std::{
    collections::HashMap,
    future::pending,
    mem::take,
    io,
    path::PathBuf,
    sync::{Arc, OnceLock},
};
use thiserror::Error;
use parking_lot::Mutex;
use tokio::{spawn, sync::{broadcast, mpsc, oneshot}};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

pub mod app;
#[cfg(any(target_os = "android", all(test, unix)))]
pub mod android;
pub mod config;

mod common;
mod proxy;
mod runner;
mod session;

#[cfg(feature = "allocation-tests")]
#[path = "proxy/dispatch_measurement.rs"]
pub mod dispatch_measurement;

use crate::common::{geodata, mmdb::MmdbLookup};
pub use config::internal::InternalConfig as ClashRuntimeConfig;
pub use config::def::{Config as ClashConfigDef, DNS as ClashDNSConfigDef};

#[derive(Error, Debug)]
pub enum Error {
    #[error(transparent)]
    IpNet(#[from] ipnet::AddrParseError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("profile error: {0}")]
    ProfileError(String),
    #[error("dns error: {0}")]
    DNSError(String),
    #[error(transparent)]
    DNSServerError(#[from] clash_dns::DNSError),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("operation error: {0}")]
    Operation(String),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}
pub(crate) type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunExit {
    Shutdown,
    Restart,
}

#[allow(clippy::large_enum_variant)]
pub enum Config {
    Def(ClashConfigDef),
    Internal(ClashRuntimeConfig),
    File(String),
    Str(String),
}

impl Config {
    pub fn try_parse(self) -> Result<ClashRuntimeConfig> {
        match self {
            Config::Def(c) => c.try_into(),
            Config::Internal(c) => Ok(c),
            Config::File(file) => {
                let config = TryInto::<def::Config>::try_into(PathBuf::from(&file))?;
                config.try_into().map_err(|e| {
                    Error::InvalidConfig(format!("config file '{file}': {e}"))
                })
            }
            Config::Str(s) => s.parse::<def::Config>()?.try_into(),
        }
    }

    /// Like [`try_parse`] but additionally validates that the YAML source
    /// contains no unknown top-level or `dns`-section fields, returning an
    /// error when any unrecognised key is found.
    ///
    /// Enable this via the `--strict-config` CLI flag.
    pub fn try_parse_strict(self) -> Result<ClashRuntimeConfig> {
        let (yaml, source) = match self {
            Config::File(file) => (
                std::fs::read_to_string(&file).map_err(|e| {
                    Error::InvalidConfig(format!("could not read config file '{file}': {e}"))
                })?,
                Some(file),
            ),
            Config::Str(s) => (s, None),
            // Def/Internal are already structured Rust values — no YAML to
            // check for unknown fields.
            other => return other.try_parse(),
        };
        let config = def::check_unknown_fields(&yaml).map_err(|e| match source.as_deref() {
            Some(file) => Error::InvalidConfig(format!("config file '{file}': {e}")),
            None => e,
        })?;
        config.try_into().map_err(|e| match source {
            Some(file) => Error::InvalidConfig(format!("config file '{file}': {e}")),
            None => e,
        })
    }
}

static CRYPTO_PROVIDER_LOCK: OnceLock<()> = OnceLock::new();

fn setup_default_crypto_provider() {
    CRYPTO_PROVIDER_LOCK.get_or_init(|| {
        let _ = aws_lc_rs::default_provider().install_default();
    });
}

async fn wait_restart(rx: Option<oneshot::Receiver<()>>) {
    match rx {
        Some(rx) => match rx.await {
            Ok(()) => {}
            Err(_) => pending().await,
        },
        None => pending().await,
    }
}

pub async fn start(
    config: ClashRuntimeConfig,
    cwd: String,
    enable_restart: bool,
    log_tx: broadcast::Sender<LogEvent>,
    shutdown_token: CancellationToken,
) -> Result<RunExit> {
    setup_default_crypto_provider();

    let os = match env!("CLASH_TARGET_OS") {
        "macos" => "darwin",
        other => other,
    };
    let arch = match env!("CLASH_TARGET_ARCH") {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" | "i686" => "386",
        other => other,
    };
    let target = env!("CLASH_TARGET_TRIPLE");
    let author = env!("CLASH_FORK_AUTHOR");
    let features = option_env!("CLASH_FEATURES").unwrap_or("");
    let features_str = if features.is_empty() {
        "none"
    } else {
        features
    };
    if target.is_empty() {
        info!(
            "starting clash-rs {} (fork by {}) {}/{} features: {}",
            env!("CLASH_VERSION_OVERRIDE"),
            author,
            os,
            arch,
            features_str
        );
    } else {
        info!(
            "starting clash-rs {} (fork by {}) {}/{} ({}) features: {}",
            env!("CLASH_VERSION_OVERRIDE"),
            author,
            os,
            arch,
            target,
            features_str
        );
    }

    #[cfg(feature = "tailscale")]
    let devices = Devices::default();
    let result = async {
        let components = tokio::select! {
            biased;
            _ = shutdown_token.cancelled() => return Ok(RunExit::Shutdown),
            result = RuntimeComponents::new(
                config, cwd, enable_restart, log_tx,
                #[cfg(feature = "tailscale")]
                devices.clone(),
            ) => result?,
        };
        components.run(shutdown_token).await
    }.await;
    // Bootstrap can dial before RuntimeComponents exists, and provider
    // replacements can outlive the last published outbound snapshot.
    #[cfg(feature = "tailscale")]
    devices.shutdown().await;
    result
}

struct RuntimeComponents {
    cache_store: profile::ThreadSafeCacheFile,
    dns_resolver: ThreadSafeDNSResolver,
    outbound_manager: Arc<OutboundManager>,
    router: Arc<Router>,
    dispatcher: Arc<Dispatcher>,
    statistics_manager: Arc<StatisticsManager>,

    #[cfg(feature = "tun")]
    tun_runner: ArcService,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    ebpf_runner: ArcService,
    dns_listener: ArcService,
    inbound_manager: Arc<InboundManager>,
    api_listener: ApiRunner,
    restart_rx: Option<oneshot::Receiver<()>>,
    fatal_rx: mpsc::Receiver<Error>,
    fakeip_worker: Option<FakeIpPersistWorker>,
    ecmp_manager: Arc<app::ecmp::EcmpManager>,
    routing_mark: Option<u32>,
    service_context: ServiceContext,
    listeners: StaticListeners,
    inbound_providers: HashMap<String, InboundProviderDef>,
    cwd: String,
}

impl RuntimeComponents {
    async fn run(mut self, cancel: CancellationToken) -> Result<RunExit> {
        // Persistence outlives the producers. Drain its queue after stopping
        // services, independently of any outstanding resolver references.
        let finish = CancellationToken::new();
        let persistence = self.fakeip_worker.take()
            .map(|worker| spawn(worker.run(finish.clone())));

        let result = self.serve(&cancel).await;
        let cleanup = self.shutdown().await;
        finish.cancel();
        let flushed = match persistence {
            Some(task) => task.await
                .map_err(|e| Error::Operation(e.to_string()))
                .and_then(|r| r.map_err(Error::from)),
            None => Ok(()),
        };
        if let Err(error) = &flushed {
            warn!("fake-ip persistence failed: {error}");
        }
        let exit = result?;
        cleanup?;
        flushed?;
        // A stop requested during restart cleanup takes precedence over exec.
        Ok(if cancel.is_cancelled() { RunExit::Shutdown } else { exit })
    }

    async fn serve(&mut self, cancel: &CancellationToken) -> Result<RunExit> {
        if cancel.is_cancelled() {
            return Ok(RunExit::Shutdown);
        }
        self.statistics_manager.run(&self.service_context);
        self.outbound_manager.run_background(
            &self.service_context, self.cache_store.clone(),
        );
        self.router.run_providers(&self.service_context);

        // Claim main-tracker ownership before starting subsystems (e.g. eBPF)
        // so DirectOffloader never spawns a temporary fallback tracker during
        // normal startup, while still allowing it to subscribe before the
        // coordinator's initial topology build.
        let tracker_registration = self.outbound_manager.route_state().register_main_tracker();

        #[cfg(feature = "tun")]
        {
            self.tun_runner.start(&self.service_context).await?;
            if cancel.is_cancelled() {
                return Ok(RunExit::Shutdown);
            }
        }
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            self.ebpf_runner.start(&self.service_context).await?;
            if cancel.is_cancelled() {
                return Ok(RunExit::Shutdown);
            }
        }

        let outbound_manager = self.outbound_manager.clone();
        let router = self.router.clone();
        let dispatcher = self.dispatcher.clone();
        let dns_resolver = self.dns_resolver.clone();
        let ref_ecmp_manager = self.ecmp_manager.clone();
        let tracker_cancel = self.service_context.cancellation_token().clone();
        self.service_context.tracker().spawn(async move {
            run_route_state_tracker_with_registration(
                outbound_manager,
                router,
                dispatcher,
                dns_resolver,
                Some(ref_ecmp_manager),
                tracker_cancel,
                tracker_registration,
            )
            .await;
        });

        // Platform changes above must finish before teardown. Listener setup
        // owns its pending sockets locally and tracks every published listener.
        let listeners = async {
            self.dns_listener.start(&self.service_context).await?;
            self.inbound_manager.start(take(&mut self.listeners)).await?;
            if !self.inbound_providers.is_empty() {
                self.inbound_manager.load_inbound_providers(
                    self.cwd.clone(), take(&mut self.inbound_providers),
                    self.dns_resolver.clone(),
                ).await?;
            }
            self.api_listener.start(&self.service_context).await
        };
        tokio::select! {
            biased;
            Some(error) = self.fatal_rx.recv() => return Err(error),
            _ = cancel.cancelled() => return Ok(RunExit::Shutdown),
            result = listeners => result?,
        }
        let ecmp_manager = self.ecmp_manager.clone();
        let ecmp_resolver = self.dns_resolver.clone();
        let ecmp_mark = self.routing_mark;
        let ecmp_cancel = self.service_context.cancellation_token().clone();
        self.service_context.tracker().spawn(async move {
            ecmp_manager
                .run_scheduler(ecmp_resolver, ecmp_mark, ecmp_cancel)
                .await;
        });
        tokio::select! {
            biased;
            Some(error) = self.fatal_rx.recv() => Err(error),
            _ = cancel.cancelled() => Ok(RunExit::Shutdown),
            () = wait_restart(self.restart_rx.take()) => Ok(RunExit::Restart),
        }
    }

    async fn shutdown(self) -> Result<()> {
        let ctx = &self.service_context;
        ctx.cancellation_token().cancel();
        self.statistics_manager.close_all();
        #[cfg(feature = "tun")]
        let tun = self.tun_runner.stop().await;
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let ebpf = self.ebpf_runner.stop().await;
        let inbound = self.inbound_manager.stop().await;

        // API and DNS listeners perform their teardown in the tracked tasks.
        ctx.tracker().close();
        ctx.tracker().wait().await;
        self.dns_resolver.close().await;
        let smart = self.outbound_manager.flush_smart_stats(&self.cache_store)
            .await.map_err(Error::from);
        let mut result = Ok(());
        for (name, outcome) in [
            #[cfg(feature = "tun")]
            ("tun", tun),
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            ("ebpf", ebpf),
            ("inbound", inbound),
            ("smart", smart),
        ] {
            if let Err(error) = &outcome {
                warn!("{name} shutdown failed: {error}");
            }
            result = result.and(outcome);
        }
        result
    }

    async fn new(
        config: ClashRuntimeConfig,
        cwd: String,
        enable_restart: bool,
        log_tx: broadcast::Sender<LogEvent>,
        #[cfg(feature = "tailscale")] devices: Devices,
    ) -> Result<Self> {
        let (fatal_tx, fatal_rx) = mpsc::channel(16);
        let service_context = ServiceContext::with_fatal_tx(
            CancellationToken::new(), fatal_tx,
        );
        let (restart_controller, restart_rx) = if enable_restart {
            let (tx, rx) = oneshot::channel();
            (Some(Arc::new(RestartController::new(tx))), Some(rx))
        } else {
            (None, None)
        };
        let cwd = PathBuf::from(cwd);
        let mut dns_listen_resolved = if config.dns.enable {
            config.dns.listen.clone()
        } else {
            DNSListenAddr::default()
        };
        dns_listen_resolved.resolve_certificate_paths(&cwd);

        let explicit_iface = config.tun.enable.then(|| {
            config.general.interface.as_ref()
                .and_then(|i| i.clone().into_iface_name())
        }).flatten();
        let detect_interface = config.tun.enable
            && (config.tun.route_all || config.tun.auto_detect_interface);
        let so_mark = config.tun.enable.then_some(config.tun.so_mark).flatten();
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let so_mark = match &config.ebpf {
            Some(ebpf) if ebpf.enable => config.tun.so_mark.or(ebpf.routing_mark)
                .or(Some(clash_ebpf::DAE_BYPASS_MARK)),
            _ => so_mark,
        };
        apply_network_config(
            explicit_iface.as_deref(),
            detect_interface,
            so_mark,
            config.general.tcp_keepalive,
        );

        let cwd_str = cwd.to_string_lossy().to_string();

        debug!("initializing cache store");
        let cache_store = profile::ThreadSafeCacheFile::new(
            &cwd.join("cache.db").to_string_lossy(),
            config.profile.store_selected,
        )
        .map_err(|e| Error::ProfileError(e.to_string()))?;

        let system_resolver = Arc::new(
            SystemResolver::new(config.dns.ipv6)
                .map_err(|x| Error::DNSError(x.to_string()))?,
        );

        debug!("initializing bootstrap outbounds");

        let outbound_registry = Arc::new(ArcSwap::from_pointee(HashMap::new()));
        let route_state = Arc::new(RouteStateHub::new());
        let ecmp_manager = app::ecmp::EcmpManager::new(config.ecmp);

        let plain_outbounds = OutboundManager::load_plain_outbounds_with_ecmp(
            config
                .proxies
                .into_values()
                .filter_map(|x| match x {
                    OutboundProxy::ProxyServer(s) => Some(s.resolve_paths(&cwd, None)),
                    _ => None,
                })
                .collect(),
            &outbound_registry,
            Some(&ecmp_manager),
        )?;

        #[cfg(feature = "tailscale")]
        devices.bind(&plain_outbounds);
        outbound_registry.store(Arc::new(
            plain_outbounds.iter().map(|x| (x.name().to_string(), x.clone())).collect(),
        ));

        let client =
            new_http_client(system_resolver.clone(), Some(outbound_registry.clone()))
                .map_err(|x| Error::DNSError(x.to_string()))?;

        if let (Some(ui_path), Some(download_url)) = (
            &config.general.controller.external_ui,
            &config.general.controller.external_ui_download_url,
        ) {
            let dir = cwd.join(ui_path);
            let url = download_url.clone();
            dashboard::download_dashboard(dir, &url, &client)
                .await
                .unwrap_or_else(|e| warn!("dashboard download failed: {}", e));
        }

        debug!("initializing dns resolver");
        let dns_listen = config.dns.listen.clone();
        let dns_enable = config.dns.enable;

        let country_mmdb_file = config.general.mmdb;
        let country_mmdb_download_url = config.general.mmdb_download_url;

        let pending_country_mmdb: Option<dns::PendingMmdb> = country_mmdb_file
            .as_ref()
            .map(|_| Arc::new(OnceLock::new()));

        let rule_dispatch: Option<Arc<dns::RuleDispatch>> = if config.dns.respect_rules {
            Some(dns::RuleDispatch::new())
        } else {
            None
        };

        let (dns_resolver, fakeip_worker) = dns::new_resolver(
            config.dns,
            Some(cache_store.clone()),
            pending_country_mmdb.clone(),
            outbound_registry.clone(),
            rule_dispatch.clone(),
            route_state.clone(),
        )
        .await?;

        debug!("initializing outbound manager");
        let outbound_manager = Arc::new(
            OutboundManager::new(
                plain_outbounds,
                config
                    .proxy_groups
                    .into_values()
                    .filter_map(|x| match x {
                        OutboundProxy::ProxyGroup(g) => Some(g),
                        _ => None,
                    })
                    .collect(),
                config.proxy_providers,
                config.proxy_names,
                dns_resolver.clone(),
                Some(system_resolver.clone()),
                cache_store.clone(),
                cwd_str.clone(),
                config.general.routing_mask,
                outbound_registry.clone(),
                ecmp_manager.clone(),
                route_state,
                #[cfg(feature = "tailscale")]
                devices,
            )
            .await?,
        );

        if let Some(rd) = &rule_dispatch
            && rd.outbound_manager.set(Arc::downgrade(&outbound_manager)).is_err()
        {
            warn!(
                "RuleDispatch outbound_manager OnceLock was already set — this is \
                 unexpected and indicates a double-initialization bug"
            );
        }

        debug!("initializing mmdb");
        let country_mmdb_path = country_mmdb_file.as_ref().map(|f| cwd.join(f));
        let country_mmdb = if let Some(mmdb_path) = country_mmdb_path {
            let mmdb = Arc::new(
                mmdb::Mmdb::new(
                    mmdb_path,
                    country_mmdb_download_url
                        .unwrap_or(DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL.to_string()),
                    client.clone(),
                )
                .await?,
            ) as MmdbLookup;
            if let Some(pending) = &pending_country_mmdb
                && pending.set(mmdb.clone()).is_err()
            {
                warn!(
                    "country MMDB OnceLock was already set — this is unexpected and \
                     indicates a double-initialization bug"
                );
            }
            Some(mmdb)
        } else {
            debug!("country mmdb not set, skipping");
            None
        };

        debug!("initializing geosite");
        let geosite_path = config.general.geosite.as_ref().map(|f| cwd.join(f));
        let geodata = if let Some(path) = geosite_path {
            let gd = Arc::new(
                geodata::GeoData::new(
                    path,
                    config
                        .general
                        .geosite_download_url
                        .unwrap_or(DEFAULT_GEOSITE_DOWNLOAD_URL.to_string()),
                    client.clone(),
                )
                .await?,
            ) as GeoDataLookup;
            Some(gd)
        } else {
            debug!("geosite not set, skipping");
            None
        };

        debug!("initializing country asn mmdb");
        let asn_mmdb_path = config.general.asn_mmdb.as_ref().map(|f| cwd.join(f));
        let asn_mmdb = if let Some(path) = asn_mmdb_path {
            let mmdb = Arc::new(
                mmdb::Mmdb::new(
                    path,
                    config
                        .general
                        .asn_mmdb_download_url
                        .unwrap_or(DEFAULT_ASN_MMDB_DOWNLOAD_URL.to_string()),
                    client.clone(),
                )
                .await?,
            ) as MmdbLookup;
            Some(mmdb)
        } else {
            debug!("ASN mmdb not found and not configured for download, skipping");
            None
        };

        debug!("initializing router");
        let router = Arc::new(
            Router::new(
                config.rules,
                config.rule_providers,
                dns_resolver.clone(),
                Some(system_resolver.clone()),
                Some(outbound_registry.clone()),
                country_mmdb,
                asn_mmdb,
                geodata,
                cwd_str.clone(),
            )
            .await?,
        );

        if let Some(rd) = &rule_dispatch
            && rd.router.set(Arc::downgrade(&router)).is_err()
        {
            warn!(
                "RuleDispatch router OnceLock was already set — this is unexpected and \
                 indicates a double-initialization bug"
            );
        }

        dns_resolver.after_router_inited(router.clone()).await;

        let statistics_manager = StatisticsManager::new();

        let sniffer = config.sniffer.map(|c| Arc::new(Sniffer::new(c)));

        debug!("initializing dispatcher");
        let dispatcher = Dispatcher::new(
            service_context.clone(),
            outbound_manager.clone(),
            router.clone(),
            dns_resolver.clone(),
            config.general.mode,
            statistics_manager.clone(),
            config.experimental.and_then(|e| e.tcp_buffer_size),
            sniffer,
            config.general.quic,
        );
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let dispatcher = if config
            .ebpf
            .as_ref()
            .is_some_and(|c| c.enable && c.auto_direct_offload)
        {
            dispatcher.with_route_offload()
        } else {
            dispatcher
        };
        let dispatcher = Arc::new(dispatcher);

        debug!("initializing authenticator");
        let authenticator = Arc::new(auth::PlainAuthenticator::new(config.users));

        debug!("initializing inbound manager");
        let inbound_manager = Arc::new(
            InboundManager::new(
                dispatcher.clone(),
                authenticator,
                service_context.clone(),
            ),
        );
        #[cfg(feature = "tun")]
        debug!("initializing tun runner");
        #[cfg(feature = "tun")]
        let tun_runner: ArcService = Arc::new(tun::TunRunner::new(
            config.tun,
            dispatcher.clone(),
            dns_resolver.clone(),
            #[cfg(target_os = "linux")]
            router.get_rule_providers(),
        )?);

        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let (ebpf_runner, ebpf_inspect): (ArcService, app::api::EbpfInspectHandle) = {
            debug!("initializing ebpf runner");
            let ebpf_cfg = config.ebpf.unwrap_or_default();
            let inspect =
                app::api::EbpfInspectHandle::new(ebpf_cfg.enable, ebpf_cfg.auto_direct_offload);
            let runner: ArcService = Arc::new(proxy::ebpf::EbpfRunner::new(
                ebpf_cfg,
                dispatcher.clone(),
                dns_resolver.clone(),
                inspect.clone(),
            ));
            (runner, inspect)
        };
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        let ebpf_inspect = app::api::EbpfInspectHandle::disabled();

        debug!("initializing dns listener");
        let dns_listener: ArcService = Arc::new(dns::DnsRunner::new(
            dns_enable,
            dns_listen_resolved,
            dns_resolver.clone(),
        ));

        let log_level = Arc::new(Mutex::new(config.general.log_level));
        let runtime_ctx = RuntimeContext::new(
            inbound_manager.clone(),
            dispatcher.clone(),
            log_level,
            dns_resolver.clone(),
            outbound_manager.clone(),
            statistics_manager.clone(),
            cache_store.clone(),
            router.clone(),
            cwd_str.clone(),
            dns_listen,
            dns_enable,
            ebpf_inspect,
            ecmp_manager.clone(),
            restart_controller,
        );
        let api_listener = ApiRunner::from_context(
            config.general.controller, log_tx, runtime_ctx,
        );
        info!("all components initialized");
        Ok(RuntimeComponents {
            cache_store,
            dns_resolver,
            outbound_manager,
            router,
            dispatcher,
            statistics_manager,
            inbound_manager,
            #[cfg(feature = "tun")]
            tun_runner,
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            ebpf_runner,
            dns_listener,
            api_listener,
            restart_rx,
            fatal_rx,
            fakeip_worker,
            ecmp_manager,
            routing_mark: config.general.routing_mask,
            service_context,
            listeners: config.listeners,
            inbound_providers: config.inbound_providers,
            cwd: cwd_str,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Config, RunExit, RuntimeComponents, start, setup_default_crypto_provider,
        app::profile::ThreadSafeCacheFile,
        proxy::group::{GroupHandler, ProxyGroup},
        session::Session,
    };
    use std::{net::TcpListener, sync::Once, time::Duration};
    use tempfile::tempdir;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream,
        sync::broadcast, time::{sleep, timeout},
    };
    use tokio_util::sync::CancellationToken;

    static INIT: Once = Once::new();

    pub fn initialize() {
        INIT.call_once(|| {
            env_logger::init();
            crate::setup_default_crypto_provider();
        });
    }

    #[tokio::test]
    async fn lifecycle_drop_releases_populated_dns_group_and_provider_graph() {
        use crate::app::dns::{
            query::{IngressProfile, QueryContext}, response::build_dns_ip_response,
        };
        use bytes::Bytes;
        use std::{fs, net::Ipv4Addr, sync::Arc};
        use tokio::{net::UdpSocket, task::yield_now};

        setup_default_crypto_provider();
        let dir = tempdir().unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Exercise the HTTP provider's actual client without a remote download.
        fs::write(dir.path().join("nodes.yaml"),
            "proxies: [{type: direct, name: leaf}]").unwrap();
        let config = Config::Str(format!(r#"
profile:
  store-fake-ip: true
dns:
  enable: true
  enhanced-mode: fake-ip
  default-nameserver: [127.0.0.1]
  nameserver: ["udp://{}#proxy=choice"]
proxy-providers:
  nodes:
    type: http
    path: nodes.yaml
    url: http://127.0.0.1:1/nodes
    proxy: DIRECT
    health-check:
      enable: true
      url: http://127.0.0.1:1/probe
      interval: 60
proxy-groups:
  - {{name: choice, type: select, proxies: [dynamic]}}
  - {{name: dynamic, type: smart, use: [nodes]}}
"#, server.local_addr().unwrap())).try_parse().unwrap();
        let core = RuntimeComponents::new(
            config, dir.path().display().to_string(), false, broadcast::channel(16).0,
            #[cfg(feature = "tailscale")]
            Default::default(),
        ).await.unwrap();
        let answer = Ipv4Addr::new(192, 0, 2, 1);
        let respond = async {
            let mut packet = [0; 1500];
            let (n, peer) = server.recv_from(&mut packet).await.unwrap();
            let query = QueryContext::parse(
                Bytes::copy_from_slice(&packet[..n]), IngressProfile::Internal,
            ).unwrap();
            let response = build_dns_ip_response(&query, &[answer.into()], 60).unwrap();
            server.send_to(&response, peer).await.unwrap();
        };
        let (ip, ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(core.dns_resolver.resolve_v4("graph.example", false), respond)
        }).await.unwrap();
        assert_eq!(ip.unwrap(), Some(answer));

        let manager = &core.outbound_manager;
        assert!(manager.route_state().has_group_subscribers());
        let hub = Arc::downgrade(manager.route_state());
        let choice = manager.get_outbound("choice").unwrap().downgrade();
        let dynamic = manager.get_outbound("dynamic").unwrap().downgrade();
        let provider = manager.get_proxy_provider("nodes").unwrap();
        let leaf = provider.proxies()[0].downgrade();
        let state = Arc::downgrade(&provider.state());
        let weak_provider = Arc::downgrade(&provider);
        let resolver = Arc::downgrade(&core.dns_resolver);
        let outbound = Arc::downgrade(manager);
        drop(provider);
        // Simulate failure after construction, without run(), shutdown() or close().
        drop(core);
        assert!(outbound.upgrade().is_none());
        assert!(resolver.upgrade().is_none());
        ThreadSafeCacheFile::new(
            dir.path().join("cache.db").to_str().unwrap(), false,
        ).unwrap();
        // Dropping the pool aborts UDP drivers. Their datagrams can retain
        // the bootstrap resolver until Tokio polls the cancelled tasks.
        timeout(Duration::from_secs(1), async {
            while hub.strong_count() != 0 {
                yield_now().await;
            }
        }).await.unwrap();
        assert!(hub.upgrade().is_none());
        assert!(weak_provider.upgrade().is_none());
        assert!(state.upgrade().is_none());
        assert!(choice.upgrade().is_none());
        assert!(dynamic.upgrade().is_none());
        assert!(leaf.upgrade().is_none());
    }

    #[tokio::test]
    async fn lifecycle_persists_before_returning() {
        setup_default_crypto_provider();
        let dir = tempdir().unwrap();
        let config = Config::Str(r#"
profile:
  store-fake-ip: true
dns2:
  enable: true
  upstreams:
    - {tag: fake, type: fakeip}
  routing:
    request:
      - {fallback: fake}
proxy-groups:
  - {name: auto, type: smart, proxies: [DIRECT]}
  - {name: other, type: smart, proxies: [DIRECT]}
"#.into()).try_parse().unwrap();
        let core = RuntimeComponents::new(
            config, dir.path().display().to_string(), false, broadcast::channel(16).0,
            #[cfg(feature = "tailscale")]
            Default::default(),
        ).await.unwrap();
        let ip = core.dns_resolver.resolve("persist.example", true)
            .await.unwrap().unwrap();
        for name in ["auto", "other"] {
            let group = core.outbound_manager.get_outbound(name).unwrap();
            let Some(ProxyGroup::Smart(handler)) = group.as_group() else {
                panic!("expected smart group");
            };
            handler.record_result(
                &Session::default(), "DIRECT", Duration::from_millis(12), true,
            );
        }
        let cancel = CancellationToken::new();
        cancel.cancel();
        let exit = timeout(Duration::from_secs(5), core.run(cancel))
            .await.unwrap().unwrap();
        assert_eq!(exit, RunExit::Shutdown);

        let file = ThreadSafeCacheFile::new(
            dir.path().join("cache.db").to_str().unwrap(), false,
        ).unwrap();
        assert_eq!(file.get_fake_ip("persist.example#v4"), Some(ip.to_string()));
        for name in ["auto", "other"] {
            assert!(!file.get_smart_stats(name).unwrap().unwrap().site_stats.is_empty());
        }
    }

    #[tokio::test]
    async fn lifecycle_cancel_during_inbound_provider_download() {
        use tokio::net::TcpListener as AsyncListener;

        let dir = tempdir().unwrap();
        let server = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let config = Config::Str(format!(r#"
socks-port: {}
bind-address: 127.0.0.1
inbound-providers:
  pending:
    type: http
    url: http://{}/listeners
"#, addr.port(), server.local_addr().unwrap())).try_parse().unwrap();
        let cancel = CancellationToken::new();
        let core = start(config, dir.path().display().to_string(), false,
            broadcast::channel(16).0, cancel.clone());
        let interrupt = async {
            let (mut stream, _) = server.accept().await.unwrap();
            stream.read_u8().await.unwrap();
            cancel.cancel();
            stream
        };
        let (result, _stream) = timeout(Duration::from_secs(5), async {
            tokio::join!(core, interrupt)
        }).await.unwrap();
        assert_eq!(result.unwrap(), RunExit::Shutdown);
        TcpListener::bind(addr).unwrap();
        ThreadSafeCacheFile::new(
            dir.path().join("cache.db").to_str().unwrap(), false,
        ).unwrap();
    }

    #[tokio::test]
    async fn lifecycle_start_failure_releases_listeners_and_cache() {
        let dir = tempdir().unwrap();
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let config = Config::Str(format!(
            "socks-port: {}\nbind-address: 127.0.0.1\nexternal-controller: {}\n",
            addr.port(), occupied.local_addr().unwrap(),
        )).try_parse().unwrap();
        let result = start(
            config, dir.path().display().to_string(), false,
            broadcast::channel(16).0, CancellationToken::new(),
        ).await;
        assert!(result.is_err());
        TcpListener::bind(addr).unwrap();
        ThreadSafeCacheFile::new(
            dir.path().join("cache.db").to_str().unwrap(), false,
        ).unwrap();
    }

    #[tokio::test]
    async fn start_and_stop() {
        let dir = tempdir().unwrap();
        let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        for _ in 0..2 {
            let config = Config::Str(format!(
                "socks-port: {}\nbind-address: 127.0.0.1\nmode: direct\n",
                addr.port(),
            )).try_parse().unwrap();
            let token = CancellationToken::new();
            let core = start(
                config, dir.path().display().to_string(), false,
                broadcast::channel(16).0, token.clone(),
            );
            let client = async {
                let mut connection = loop {
                    if let Ok(stream) = TcpStream::connect(addr).await {
                        break stream;
                    }
                    sleep(Duration::from_millis(10)).await;
                };
                connection.write_all(&[5, 1, 0]).await.unwrap();
                let mut response = [0; 2];
                connection.read_exact(&mut response).await.unwrap();
                assert_eq!(response, [5, 0]);
                token.cancel();
                assert_eq!(connection.read(&mut [0]).await.unwrap(), 0);
                Ok(())
            };
            let exit = timeout(Duration::from_secs(5), async {
                tokio::try_join!(core, client).map(|(exit, ())| exit)
            }).await.unwrap().unwrap();
            assert_eq!(exit, RunExit::Shutdown);
            TcpListener::bind(addr).unwrap();
        }
    }
}
