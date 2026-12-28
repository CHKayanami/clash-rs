use std::{sync::Arc, thread};
#[cfg(not(target_os = "android"))]
use std::time::Duration;

use tokio::{
    runtime::{Builder as RuntimeBuilder, Handle, Runtime},
    sync::{Mutex, oneshot},
    task::{JoinHandle, spawn_blocking},
};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tracing::debug;
use tun_rs::{AsyncDevice, SyncDevice};
use clash_netstack::{TcpDriver, UdpDevice};

use crate::{
    Error,
    app::{
        dispatcher::{Dispatcher, udp::association::direct::DirectPath},
        dns::ThreadSafeDNSResolver,
    },
    config::config::TunConfig,
    proxy::tun::datagram::handle_inbound_datagram,
    runner::{AsyncService, ServiceContext},
};
use async_trait::async_trait;
#[cfg(not(target_os = "android"))]
use crate::config::internal::tun::{TunDevice, parse_device_id};
#[cfg(any(target_os = "android", target_os = "linux"))]
use super::icmp;
#[cfg(target_os = "linux")]
use super::auto_redirect::{AutoRedirect, address_sets::RouteAddressSets, tcp as redirect_tcp};
#[cfg(target_os = "linux")]
use std::collections::HashMap;
#[cfg(target_os = "linux")]
use crate::app::remote_content_manager::providers::rule_provider::ThreadSafeRuleProvider;
use super::{
    device_io::{self, DeviceIo},
    device_loop::{DeviceLoop, Protocols},
    pipeline::PacketPipeline,
    packet::UdpIngress,
    stream::TcpContext,
    tcp,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::packet_queue;
#[cfg(not(any(target_os = "macos", target_os = "android")))]
use super::routes;
#[cfg(not(any(target_os = "macos", target_os = "android")))]
use crate::app::net::{
    get_outbound_interface, update_default_outbound_interface_if_changed,
};

/// Maximum number of attempts to wait for a newly created TUN interface to
/// become visible via NetworkInterface::show().
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const TUN_VISIBILITY_MAX_ATTEMPTS: u32 = 40;
/// Interval in milliseconds between each visibility poll attempt.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const TUN_VISIBILITY_POLL_INTERVAL_MS: u64 = 50;

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

// Startup can fail or be cancelled before the device thread takes ownership.
struct PendingDeviceRuntime(Option<Runtime>);

impl PendingDeviceRuntime {
    fn handle(&self) -> Handle {
        self.0.as_ref().expect("pending TUN runtime").handle().clone()
    }

    fn take(mut self) -> Runtime {
        self.0.take().expect("pending TUN runtime")
    }
}

impl Drop for PendingDeviceRuntime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

struct PreparedDevice {
    #[cfg(not(any(target_os = "macos", target_os = "android")))]
    routes: routes::Routes,
    device: SyncDevice,
    manage_network: bool,
    frame_size: usize,
}

#[cfg(target_os = "linux")]
struct LinuxNetwork {
    redirect: Option<Arc<AutoRedirect>>,
    routes: routes::Routes,
    _device: Arc<AsyncDevice>,
}

#[cfg(target_os = "linux")]
impl LinuxNetwork {
    fn close(&mut self) -> std::io::Result<()> {
        if let Some(guard) = self.redirect.take()
            && let Err(error) = guard.close()
        {
            // Packets can still be marked while the nft table exists.
            self.routes.leave_installed();
            warn!("failed to remove TUN nftables rules; retaining policy routes: {error}");
            return Err(error);
        }
        self.routes.close()
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxNetwork {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            warn!("failed to clean up Linux TUN network: {error}");
        }
    }
}

pub struct TunRunner {
    #[cfg(target_os = "linux")]
    address_sets: RouteAddressSets,
    cfg: TunConfig,
    dispatcher: Arc<Dispatcher>,
    resolver: ThreadSafeDNSResolver,
    pipeline_task: Mutex<Option<JoinHandle<Result<(), Error>>>>,
}

impl TunRunner {
    pub fn new(
        cfg: TunConfig,
        dispatcher: Arc<Dispatcher>,
        resolver: ThreadSafeDNSResolver,
        #[cfg(target_os = "linux")] rule_providers: &HashMap<String, ThreadSafeRuleProvider>,
    ) -> Result<TunRunner, Error> {
        Ok(Self {
            #[cfg(target_os = "linux")]
            address_sets: RouteAddressSets::new(&cfg, rule_providers)?,
            cfg,
            dispatcher,
            resolver,
            pipeline_task: Mutex::new(None),
        })
    }

    #[cfg(target_os = "android")]
    async fn new_internal(cfg: &TunConfig) -> Result<PreparedDevice, Error> {
        let (fd, mtu) = super::mobile::validate(cfg)?;
        Ok(PreparedDevice {
            device: Self::open_fd(fd)?,
            manage_network: false,
            frame_size: usize::from(mtu),
        })
    }

    #[cfg(not(target_os = "android"))]
    async fn new_internal(cfg: &TunConfig) -> Result<PreparedDevice, Error> {
        let device = parse_device_id(&cfg.device_id)?;
        let manage_network = matches!(device, TunDevice::Interface { .. });
        let device = match device {
            TunDevice::FileDescriptor(fd) => Self::open_fd(fd)?,
            TunDevice::Interface { name, #[cfg(windows)] guid } => {
                #[cfg(not(target_os = "ios"))]
                {
                    Self::open_interface(cfg, name, #[cfg(windows)] guid).await?
                }
                #[cfg(target_os = "ios")]
                {
                    let _ = name;
                    return Err(Error::InvalidConfig(
                        "only fd is supported on mobile platforms".into(),
                    ));
                }
            }
        };
        let frame_size = usize::from(device.mtu()?);
        #[cfg(not(any(target_os = "macos", target_os = "android")))]
        let routes = if manage_network {
            routes::Routes::install(cfg, &device.name()?)?
        } else { routes::Routes::default() };

        Ok(PreparedDevice {
            #[cfg(not(any(target_os = "macos", target_os = "android")))]
            routes,
            device,
            manage_network,
            frame_size,
        })
    }

    fn open_fd(fd: u32) -> Result<SyncDevice, Error> {
        #[cfg(target_os = "android")]
        let fd = {
            use std::os::fd::IntoRawFd;
            use crate::android::take_registered_tun_fd;
            match take_registered_tun_fd(fd as i32)? {
                Some(owned) => owned.into_raw_fd() as u32,
                None => fd,
            }
        };
        #[cfg(target_family = "unix")]
        {
            info!("tun started with fd {}", fd);
            // SAFETY: the host transfers ownership of a valid TUN descriptor.
            // Registered Android descriptors are removed from the owner registry above.
            Ok(unsafe { SyncDevice::from_fd(fd as _)? })
        }
        #[cfg(not(target_family = "unix"))]
        Err(Error::InvalidConfig(format!(
            "tun fd({fd}) is only supported on Unix-like systems"
        )))
    }

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    async fn open_interface(cfg: &TunConfig, tun_name: String,
        #[cfg(windows)] guid: Option<u128>) -> Result<SyncDevice, Error> {
        use network_interface::{NetworkInterface, NetworkInterfaceConfig};
        use tun_rs::DeviceBuilder;

        let tun_name = if cfg!(target_os = "macos") && !tun_name.starts_with("utun") {
            warn!("tun device id '{}' is not supported on macOS (must start with 'utun'), falling back to 'utun1989'", tun_name);
            "utun1989".to_owned()
        } else { tun_name };
        let tun_exist = NetworkInterface::show()
            .map(|ifs| ifs.into_iter().any(|x| x.name == tun_name))
            .unwrap_or_default();

        if tun_exist {
            info!("tun device {} already exists, using it.", &tun_name);
        } else {
            info!("tun device {} does not exist, creating.", &tun_name);
        }

        let mut tun_builder = DeviceBuilder::new();
        #[cfg(not(target_os = "linux"))]
        let gso_enabled = {
            if cfg.gso.unwrap_or(false) {
                warn!(
                    "GSO is only supported on Linux, ignoring on this platform"
                );
            }
            false
        };
        #[cfg(target_os = "linux")]
        let gso_enabled = cfg.gso.unwrap_or(false);

        // GSO frames carry segmentation metadata and may exceed the
        // link MTU; enabling offload must not change the configured MTU.
        let mtu = cfg.mtu
            .unwrap_or(if cfg!(windows) { 65535u16 } else { 1500u16 });
        if gso_enabled {
            info!("TUN GSO enabled (MTU: {})", mtu);
        }

        tun_builder = tun_builder.name(&tun_name).mtu(mtu);

        #[cfg(target_os = "linux")]
        if gso_enabled {
            tun_builder = tun_builder.offload(true);
        }

        if !tun_exist {
            debug!("setting tun ipv4 addr: {:?}", cfg.gateway);
            tun_builder = tun_builder.ipv4(
                cfg.gateway.addr(),
                cfg.gateway.netmask(),
                None,
            );

            if let Some(gateway_v6) = cfg.gateway_v6 {
                debug!("setting tun ipv6 addr: {:?}", cfg.gateway_v6);
                tun_builder = tun_builder
                    .ipv6(gateway_v6.addr(), gateway_v6.netmask());
            }
        }
        #[cfg(target_os = "windows")]
        {
            // Use the explicitly configured GUID, or derive a
            // deterministic one from the device name so that the
            // same adapter is reused across restarts instead of
            // creating a new one every time.
            let guid = guid.unwrap_or_else(|| {
                uuid::Uuid::new_v5(
                    &uuid::Uuid::NAMESPACE_DNS,
                    tun_name.as_bytes(),
                )
                .as_u128()
            });
            tun_builder = tun_builder.device_guid(guid);
        }

        let dev = tun_builder.build_sync()?;

        if !tun_exist {
            // After build_sync(), the new TUN interface may not be
            // immediately visible via NetworkInterface::show(). Poll up
            // to TUN_VISIBILITY_MAX_ATTEMPTS times (≈2 s) before
            // setting up routes, but never sleep after the final check.
            let mut tun_visible = false;
            let mut last_show_err: Option<String> = None;
            let mut attempt = 0u32;
            loop {
                match NetworkInterface::show() {
                    Ok(ifs) => {
                        if ifs.into_iter().any(|x| x.name == tun_name) {
                            tun_visible = true;
                            break;
                        }
                    }
                    Err(e) => {
                        last_show_err = Some(e.to_string());
                    }
                }
                attempt += 1;
                if attempt >= TUN_VISIBILITY_MAX_ATTEMPTS {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(
                    TUN_VISIBILITY_POLL_INTERVAL_MS,
                ))
                .await;
            }

            if !tun_visible {
                let total_ms = TUN_VISIBILITY_MAX_ATTEMPTS as u64
                    * TUN_VISIBILITY_POLL_INTERVAL_MS;
                let err_msg = match last_show_err {
                    Some(e) => format!(
                        "tun device {} not visible after waiting {}ms \
                             (last error: {})",
                        tun_name, total_ms, e
                    ),
                    None => format!(
                        "tun device {} not visible after waiting {}ms",
                        tun_name, total_ms
                    ),
                };
                return Err(Error::Operation(err_msg));
            }
        }

        Ok(dev)
    }

}

#[async_trait]
impl AsyncService for TunRunner {
    async fn start(&self, ctx: &ServiceContext) -> Result<(), Error> {
        if !self.cfg.enable {
            info!("tun is disabled, skipping");
            return Ok(());
        }

        if let Some(stack) = self.cfg.stack.as_deref()
            && !["smoltcp", "gvisor"].iter().any(|name| stack.eq_ignore_ascii_case(name))
        {
            warn!(stack, "unsupported tun.stack value; using smoltcp");
        }

        let cfg = self.cfg.clone();
        let so_mark = self.cfg.so_mark;
        let dispatcher = self.dispatcher.clone();
        let resolver = self.resolver.clone();
        let dns_hijack = self.cfg.dns_hijack.clone();
        #[cfg(target_os = "linux")]
        let dns_hijack = super::auto_redirect::dns::hijack_config(&cfg, dns_hijack);
        let cancellation_token = ctx.cancellation_token().clone();

        let PreparedDevice {
            device: tun,
            #[cfg(not(any(target_os = "macos", target_os = "android")))]
            routes: route_guard,
            frame_size,
            manage_network,
        } = TunRunner::new_internal(&cfg)
            .await
            .inspect_err(|e| match e {
                Error::Io(e) => {
                    if e.kind() == std::io::ErrorKind::PermissionDenied {
                        error!(
                            "tun initialization failed: permission denied. \
                             Please make sure the program has the \
                             necessary permissions to create and manage \
                             TUN interfaces."
                        );
                    } else {
                        error!("tun initialization I/O error: {}", e);
                    }
                }
                _ => {
                    error!("tun initialization error: {}", e);
                }
            })?;

        #[cfg(target_os = "linux")]
        let redirect_listener = redirect_tcp::bind(&cfg)?;

        let (tcp_driver, tcp_listener) = if cfg.enable_tcp {
            let (driver, listener) = TcpDriver::new(frame_size, 32)?;
            #[cfg(target_os = "linux")]
            let driver = {
                let mut driver = driver;
                if tun.tcp_gso() { driver.enable_tcp_gso(); }
                else { driver.enable_plain_tcp_output(); }
                driver
            };
            #[cfg(target_os = "android")]
            let driver = {
                let mut driver = driver;
                driver.enable_plain_tcp_output();
                driver
            };
            (Some(driver), Some(listener))
        } else { (None, None) };
        let (udp_device, udp_socket) = UdpDevice::new(frame_size)?;

        #[cfg(target_os = "linux")]
        let udp_socket = {
            let mut socket = udp_socket;
            if tun.udp_gso() {
                socket.enable_output_offload();
            }
            socket
        };

        // Register the TUN descriptor and its async I/O adapters on the
        // dedicated single-threaded runtime so the hot data path never relays
        // readiness across worker threads.
        let device_runtime = PendingDeviceRuntime(Some(RuntimeBuilder::new_current_thread()
            .enable_all()
            .build()?));
        let device_handle = device_runtime.handle();

        // Externally supplied descriptors belong to their platform host; it
        // remains responsible for routes and DNS (e.g. NetworkExtension).
        let tun = {
            let _enter = device_handle.enter();
            Arc::new(AsyncDevice::new(tun)?)
        };
        #[cfg(target_os = "macos")]
        let platform = if manage_network || cfg.auto_detect_interface {
            Some(super::macos::start(cfg.clone(), tun.clone(),
                manage_network, ctx, &cancellation_token).await?)
        } else { None };

        let (device_reader, device_writer) = {
            let _enter = device_handle.enter();
            device_io::split(&tun, frame_size, manage_network)?
        };
        #[cfg(target_os = "linux")]
        let address_sets = self.address_sets.clone();
        #[cfg(target_os = "linux")]
        let address_set_updates = address_sets.subscribe();
        #[cfg(target_os = "linux")]
        let network = LinuxNetwork { redirect: None, routes: route_guard, _device: tun.clone() };
        #[cfg(target_os = "linux")]
        let network = if cfg.auto_redirect {
            let name = tun.name()?;
            let port = redirect_listener.as_ref()
                .map(|listener| listener.local_addr().map(|addr| addr.port()))
                .transpose()?;
            let cfg = cfg.clone();
            let sets = address_sets.clone();
            tokio::task::spawn_blocking(move || {
                let mut network = network;
                network.redirect = AutoRedirect::start(&sets.snapshot(&cfg), &name, port)?
                    .map(Arc::new);
                Ok::<_, std::io::Error>(network)
            }).await.map_err(|error| Error::Operation(format!(
                "TUN auto-redirect initialization task failed: {error}",
            )))??
        } else { network };

        #[cfg(not(any(target_os = "macos", target_os = "android")))]
        let auto_detect_cancel = cancellation_token.clone();
        #[cfg(not(any(target_os = "macos", target_os = "android")))]
        if cfg.auto_detect_interface {
            ctx.spawn(async move {
                let mut interval =
                    tokio::time::interval(Duration::from_secs(3));
                while !auto_detect_cancel.is_cancelled() {
                    tokio::select! {
                        _ = auto_detect_cancel.cancelled() => break,
                        _ = interval.tick() => {
                            if let Some(new_iface) = get_outbound_interface() {
                                if update_default_outbound_interface_if_changed(
                                    new_iface.clone(),
                                ) {
                                    info!(
                                        "auto-detected default outbound interface \
                                         changed to {} (index: {})",
                                        new_iface.name, new_iface.index
                                    );
                                }
                            }
                        }
                    }
                }
            });
        }

        let task = ctx.spawn_critical("tun_packet_pipeline", async move {
            #[cfg(target_os = "macos")]
            let _platform = platform;
            let mut pipeline = PacketPipeline::default();
            #[cfg(target_os = "linux")]
            if let Some(guard) = &network.redirect
                && (!cfg.route_address_set.is_empty()
                    || !cfg.route_exclude_address_set.is_empty()
                    || cfg.dns_hijack.is_enabled())
            {
                let cfg = cfg.clone();
                let guard = guard.clone();
                pipeline.spawn("route_address_sets", async move {
                    address_sets.run(cfg, guard, address_set_updates).await
                });
            }
            #[cfg(target_os = "linux")]
            let udp_mtu = tun.udp_gso().then_some(frame_size);
            #[cfg(not(target_os = "linux"))]
            let udp_mtu = None;
            let (udp_direct, udp_engine) = DirectPath::integrated(udp_mtu);
            #[cfg(any(target_os = "android", target_os = "linux"))]
            let (direct_icmp, tun_rx) = if cfg.enable_tcp {
                let (replies, tun_rx) = packet_queue::channel();
                let (client, relay) = icmp::channel(frame_size, replies, so_mark);
                pipeline.spawn("icmp", async move {
                    relay.run().await?;
                    Err(Error::Operation("TUN ICMP relay stopped unexpectedly".into()))
                });
                (Some(client), Some(tun_rx))
            } else { (None, None) };
            #[cfg(not(any(target_os = "android", target_os = "linux")))]
            let tun_rx = None;
            #[cfg(any(target_os = "android", target_os = "linux"))]
            let icmp_resolver = resolver.clone();
            #[cfg(any(target_os = "android", target_os = "linux"))]
            let icmp_gateway = (cfg.gateway, cfg.gateway_v6);

            info!("TUN stack initialized");

            // tun -> stack -> dispatcher
            let packets = UdpIngress::new(udp_direct.clone(), Some(cfg.gateway));
            let intercept = move |packet: &[u8]| {
                #[cfg(any(target_os = "android", target_os = "linux"))]
                if let Some(icmp) = &direct_icmp
                    && icmp.intercept(packet, |address| {
                        let local = icmp::is_gateway(address, icmp_gateway.0, icmp_gateway.1);
                        local || icmp_resolver.is_fake_ip(address)
                    }) { return true; }
                #[cfg(not(any(target_os = "android", target_os = "linux")))]
                let _ = packet;
                false
            };
            let device_tun = tun.clone();
            let device_cancel = cancellation_token.child_token();
            let thread_cancel = device_cancel.clone();
            let (device_tx, device_rx) = oneshot::channel();
            let device_thread = match thread::Builder::new()
                .name("tun-device".to_owned())
                .spawn(move || {
                    let device_runtime = device_runtime.take();
                    let result = device_runtime.block_on(async move {
                        let device = DeviceLoop::new(
                            DeviceIo::new(device_tun, device_reader, device_writer),
                            Protocols { tcp: tcp_driver, udp: udp_device },
                            packets,
                            udp_engine,
                            tun_rx,
                            intercept,
                        );
                        tokio::select! {
                            biased;
                            _ = thread_cancel.cancelled() => Ok(()),
                            result = device.run() => result,
                        }
                    });
                    let _ = device_tx.send(result);
                }) {
                Ok(thread) => {
                    let stop_cancel = device_cancel.clone();
                    pipeline.spawn("device", async move {
                        let _stop_guard = CancelOnDrop(stop_cancel);
                        device_rx.await.unwrap_or_else(|_| {
                            Err(Error::Operation(
                                "TUN device thread panicked".to_owned(),
                            ))
                        })
                    });
                    Some(thread)
                }
                Err(error) => {
                    pipeline.spawn("device", async move { Err(Error::Io(error)) });
                    None
                }
            };

            let strict_route = cfg.strict_route;
            let exclude_routes = Arc::new(cfg.route_exclude_address.clone());
            let tcp_context = Arc::new(TcpContext {
                dispatcher: dispatcher.clone(), resolver: resolver.clone(), so_mark,
                dns_hijack: dns_hijack.clone(), strict_route, exclude_routes: exclude_routes.clone(),
            });
            #[cfg(target_os = "linux")]
            if let Some(listener) = redirect_listener {
                let context = tcp_context.clone();
                pipeline.spawn("auto_redirect_tcp", async move {
                    redirect_tcp::run(listener, context).await
                });
            }
            if let Some(listener) = tcp_listener {
                pipeline.spawn("tcp", tcp::run(listener, tcp_context));
            }
            let udp_timeout = cfg.udp_timeout;
            pipeline.spawn("udp", async move {
                handle_inbound_datagram(
                    udp_socket,
                    dispatcher.clone(),
                    resolver.clone(),
                    so_mark,
                    dns_hijack,
                    udp_timeout,
                    strict_route,
                    exclude_routes,
                    udp_direct,
                )
                .await;
                Err(Error::Operation("tun stopped unexpectedly 3".to_string()))
            });

            let run_res = pipeline.run(cancellation_token).await;

            device_cancel.cancel();
            if let Some(thread) = device_thread {
                match spawn_blocking(move || thread.join()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => warn!("TUN device thread panicked during shutdown"),
                    Err(error) => warn!("failed to join TUN device thread: {error}"),
                }
            }

            if let Err(ref e) = run_res {
                error!("tun runner error: {}", e);
            }
            #[cfg(target_os = "linux")]
            let cleanup = spawn_blocking(move || {
                let mut network = network;
                network.close()
            }).await.map_err(|error| Error::Operation(format!(
                "TUN network cleanup task failed: {error}",
            )))?.map_err(Error::Io);

            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "android")))]
            let cleanup = {
                let mut route_guard = route_guard;
                route_guard.close().map_err(Error::Io)
            };
            #[cfg(not(any(target_os = "macos", target_os = "android")))]
            if let Err(error) = cleanup {
                warn!("error cleaning up routes during tun runner shutdown: {error}");
                return run_res.and(Err(error));
            }
            // Keep the device alive until children stop and routes are cleaned up.
            drop(tun);
            info!("tun runner exited");
            run_res
        });
        *self.pipeline_task.lock().await = Some(task);

        Ok(())
    }

    async fn stop(&self) -> Result<(), Error> {
        info!("shutting down tun runner");
        // Keep the handle in the slot while awaiting it: a cancelled stop
        // future must not orphan cleanup, and concurrent stops must also wait.
        let mut task = self.pipeline_task.lock().await;
        let result = if let Some(handle) = task.as_mut() {
            handle.await.unwrap_or_else(|error| Err(Error::Operation(format!(
                "TUN pipeline shutdown task failed: {error}",
            ))))
        } else { Ok(()) };
        *task = None;
        result
    }
}

#[cfg(all(test, target_os = "linux"))]
mod route_rollback_tests {
    use std::process::Command;
    use super::*;

    fn ip(args: &[&str]) -> String {
        let output = Command::new("ip").args(args).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires TUN and an isolated network namespace"]
    async fn tun_route_setup_failure_rolls_back_both_modes() {
        ip(&["link", "add", "wan-test", "type", "dummy"]);
        ip(&["link", "set", "wan-test", "up"]);
        ip(&["-6", "route", "add", "default", "dev", "wan-test", "table", "2022"]);
        ip(&["-4", "route", "add", "198.51.100.0/24", "dev", "wan-test", "table", "2022"]);
        // A persistent device keeps kernel routes alive when initialization's
        // descriptor closes, so the test detects missing explicit rollback.
        ip(&["tuntap", "add", "dev", "tun-test", "mode", "tun"]);
        ip(&["addr", "add", "198.18.0.1/30", "dev", "tun-test"]);
        ip(&["-6", "addr", "add", "fd00::1/64", "dev", "tun-test", "nodad"]);
        ip(&["link", "set", "tun-test", "up"]);
        for auto_redirect in [false, true] {
            let cfg = TunConfig { enable: true, route_all: true, auto_redirect,
                device_id: "tun-test".into(), route_table: 2022,
                gateway: "198.18.0.1/30".parse().unwrap(),
                gateway_v6: Some("fd00::1/64".parse().unwrap()), ..Default::default() };
            let error = TunRunner::new_internal(&cfg).await.err().unwrap().to_string();
            assert!(error.contains("default route") && error.contains("expected"), "{error}");
            let remaining = ip(&["-4", "route", "show", "table", "2022"]);
            assert!(!remaining.contains("default"));
            assert!(remaining.contains("198.51.100.0/24"));
            assert!(ip(&["-6", "route", "show", "table", "2022"]).contains("wan-test"));
            assert!(!ip(&["rule", "show"]).contains("9000:"));
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod shutdown_tests {
    use std::{collections::HashMap, process::Command, sync::Arc, time::Duration};
    use tokio::{sync::oneshot, time::timeout};
    use tun_rs::DeviceBuilder;
    use crate::{
        app::{dispatcher::StatisticsManager, dns::MockClashResolver,
            outbound::manager::OutboundManager, router::Router},
        config::def::RunMode,
    };
    use super::*;

    #[tokio::test]
    async fn pending_device_runtime_can_drop_during_async_startup() {
        let runtime = PendingDeviceRuntime(Some(
            RuntimeBuilder::new_current_thread().enable_all().build().unwrap(),
        ));
        drop(runtime);
    }

    fn rules() -> String {
        let output = Command::new("ip").args(["rule", "show"]).output().unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires TUN and an isolated network namespace"]
    async fn auto_redirect_shutdown_waits_for_nft_before_route_cleanup() {
        let _tun = DeviceBuilder::new().name("tun0").ipv4("198.18.0.1", 24, None)
            .enable(true).offload(false).build_async().unwrap();
        let cfg = TunConfig { enable: true, route_all: true, auto_redirect: true,
            strict_route: true, device_id: "tun0".into(), route_table: 2022,
            ..Default::default() };
        let mut routes = routes::Routes::install(&cfg, "tun0").unwrap();
        let guard = AutoRedirect::start(&cfg, "tun0", None).unwrap().unwrap();
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let router = Arc::new(Router::new(Vec::new(), HashMap::new(), resolver.clone(),
            None, None, None, None, None, String::new()).await.unwrap());
        let dispatcher = Arc::new(Dispatcher::new(
            Default::default(),
            Arc::new(OutboundManager::new_for_test(HashMap::new())), router,
            resolver.clone(), RunMode::Direct, StatisticsManager::new(), None, None, true,
        ));
        let runner = TunRunner::new(cfg.clone(), dispatcher, resolver, &HashMap::new()).unwrap();
        let token = tokio_util::sync::CancellationToken::new();
        let task_token = token.clone();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            task_token.cancelled().await;
            started_tx.send(()).unwrap();
            release_rx.await.unwrap();
            tokio::task::spawn_blocking(move || {
                guard.close()?;
                routes.close()
            }).await.unwrap().map_err(Error::Io)
        });
        *runner.pipeline_task.lock().await = Some(task);
        token.cancel();
        started_rx.await.unwrap();
        // Hold pipeline drain open: synchronous shutdown must not remove the
        // lookup or strict blackhole while nftables can still mark packets.
        let before = rules();
        assert!(before.contains("0x163/0x167"));
        assert!(before.contains("9001:"));
        // Cancelling a stop future must leave the task handle available so a
        // later caller can still await the same cleanup operation.
        assert!(timeout(Duration::from_millis(50), runner.stop()).await.is_err());
        release_tx.send(()).unwrap();
        timeout(Duration::from_secs(3), runner.stop()).await.unwrap().unwrap();
        let after = rules();
        assert!(!after.contains("9000:") && !after.contains("9001:"));
        runner.stop().await.unwrap();
    }
}
