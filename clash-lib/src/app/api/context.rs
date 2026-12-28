use std::sync::Arc;
use parking_lot::Mutex;

use super::{EbpfInspectHandle, RestartController};
use crate::{
    config::def::LogLevel,
    app::{
        dispatcher::{Dispatcher, StatisticsManager},
        dns::{ThreadSafeDNSResolver, config::DNSListenAddr},
        ecmp::EcmpManager,
        inbound::manager::InboundManager,
        outbound::manager::ThreadSafeOutboundManager,
        profile::ThreadSafeCacheFile,
        router::ArcRouter,
    },
};

/// Aggregated runtime context for API handlers and control plane services.
#[derive(Clone)]
pub struct RuntimeContext {
    pub inbound_manager: Arc<InboundManager>,
    pub dispatcher: Arc<Dispatcher>,
    pub log_level: Arc<Mutex<LogLevel>>,
    pub dns_resolver: ThreadSafeDNSResolver,
    pub outbound_manager: ThreadSafeOutboundManager,
    pub statistics_manager: Arc<StatisticsManager>,
    pub cache_store: ThreadSafeCacheFile,
    pub router: ArcRouter,
    pub cwd: String,
    pub dns_listen_addr: DNSListenAddr,
    pub dns_enabled: bool,
    pub ebpf: EbpfInspectHandle,
    pub ecmp_manager: Arc<EcmpManager>,
    pub restart: Option<Arc<RestartController>>,
}

impl RuntimeContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        inbound_manager: Arc<InboundManager>,
        dispatcher: Arc<Dispatcher>,
        log_level: Arc<Mutex<LogLevel>>,
        dns_resolver: ThreadSafeDNSResolver,
        outbound_manager: ThreadSafeOutboundManager,
        statistics_manager: Arc<StatisticsManager>,
        cache_store: ThreadSafeCacheFile,
        router: ArcRouter,
        cwd: String,
        dns_listen_addr: DNSListenAddr,
        dns_enabled: bool,
        ebpf: EbpfInspectHandle,
        ecmp_manager: Arc<EcmpManager>,
        restart: Option<Arc<RestartController>>,
    ) -> Self {
        Self {
            inbound_manager,
            dispatcher,
            log_level,
            dns_resolver,
            outbound_manager,
            statistics_manager,
            cache_store,
            router,
            cwd,
            dns_listen_addr,
            dns_enabled,
            ebpf,
            ecmp_manager,
            restart,
        }
    }
}
