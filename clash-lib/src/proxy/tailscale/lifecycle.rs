use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{Arc, Mutex as StdMutex, OnceLock, Weak},
    time::Duration,
};

use parking_lot::Mutex;
use tailscale::{Config, Device, ShutdownStatus, keys::MachinePublicKey};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::{sync::{CancellationToken, DropGuard}, task::TaskTracker};
use tracing::warn;

use crate::proxy::OutboundNode;

// The same machine can appear through several providers, or through a new
// generation while an old stream is still draining.
#[derive(Clone, Default)]
pub(crate) struct Devices {
    entries: Arc<Mutex<HashMap<MachinePublicKey, Entry>>>,
    stop: CancellationToken,
    tasks: TaskTracker,
}

struct Entry {
    session: Weak<Session>,
    stopped: CancellationToken,
}

pub(crate) struct Lease {
    pub(super) device: Device,
    pub(super) session: Arc<Session>,
}

pub(super) struct Session {
    config: Config,
    auth_key: Option<String>,
    device: Arc<OnceLock<Option<Device>>>,
    initializing: AsyncMutex<()>,
    pub(super) ports: Arc<StdMutex<HashSet<u16>>>,
    _retire: DropGuard,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "tailscale runtime is closed")
}

impl Devices {
    pub(crate) fn bind(&self, nodes: &[OutboundNode]) {
        for node in nodes {
            if let Some(handler) = node.as_protocol().and_then(|p| p.tailscale()) {
                handler.devices.get_or_init(|| self.clone());
            }
        }
    }

    pub(super) fn ensure_open(&self) -> io::Result<()> {
        if self.stop.is_cancelled() { Err(closed()) } else { Ok(()) }
    }

    pub(crate) async fn shutdown(&self) {
        {
            // Serialize closing the tracker with admission of new supervisors.
            let _entries = self.entries.lock();
            self.stop.cancel();
            self.tasks.close();
        }
        self.tasks.wait().await;
    }

    pub(super) async fn acquire(
        &self, config: Config, auth_key: Option<String>,
    ) -> io::Result<Arc<Session>> {
        let id = config.key_state.machine_key.import().public;
        loop {
            let stopped = {
                let mut entries = self.entries.lock();
                self.ensure_open()?;
                if let Some(entry) = entries.get(&id) {
                    if let Some(session) = entry.session.upgrade() {
                        if !session.matches(&config, &auth_key) {
                            return Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                "tailscale identity still active with different settings",
                            ));
                        }
                        return Ok(session);
                    }
                    entry.stopped.clone()
                } else {
                    let session = self.register(id, config, auth_key, &mut entries);
                    return Ok(session);
                }
            };
            // The last lease is gone but the old actor may still own the identity.
            stopped.cancelled().await;
        }
    }

    fn register(
        &self,
        id: MachinePublicKey,
        config: Config,
        auth_key: Option<String>,
        entries: &mut HashMap<MachinePublicKey, Entry>,
    ) -> Arc<Session> {
        let stop = self.stop.child_token();
        let device = Arc::new(OnceLock::new());
        let session = Arc::new(Session {
            config,
            auth_key,
            device: device.clone(),
            initializing: AsyncMutex::new(()),
            ports: Arc::default(),
            _retire: stop.clone().drop_guard(),
        });
        let stopped = CancellationToken::new();
        entries.insert(id.clone(), Entry {
            session: Arc::downgrade(&session),
            stopped: stopped.clone(),
        });
        let registry = self.entries.clone();
        self.tasks.spawn(async move {
            stop.cancelled().await;
            // Seal the slot synchronously. A suspended dial must never hold up
            // shutdown or publish a device once the slot has been sealed.
            if let Some(device) = device.get_or_init(|| None) {
                let status = device.force_shutdown(Some(Duration::from_secs(5))).await;
                if status == ShutdownStatus::TimedOut {
                    warn!("tailscale device shutdown timed out");
                }
            }
            registry.lock().remove(&id);
            stopped.cancel();
        });
        session
    }
}

impl Session {
    pub(super) fn started(&self) -> bool {
        self.device.get().is_some_and(Option::is_some)
    }

    fn matches(&self, config: &Config, auth_key: &Option<String>) -> bool {
        self.config.control_server_url == config.control_server_url
            && self.config.ephemeral == config.ephemeral
            && self.config.requested_tags == config.requested_tags
            && self.config.requested_hostname == config.requested_hostname
            && self.config.client_name == config.client_name
            && self.auth_key == *auth_key
            && self.config.key_state.node_key.as_bytes() == config.key_state.node_key.as_bytes()
            && self.config.key_state.network_lock_key.as_bytes()
                == config.key_state.network_lock_key.as_bytes()
    }

    pub(super) async fn device(&self, devices: &Devices) -> io::Result<&Device> {
        devices.ensure_open()?;
        if let Some(device) = self.device.get() {
            return device.as_ref().ok_or_else(closed);
        }
        tokio::select! {
            biased;
            _ = devices.stop.cancelled() => Err(closed()),
            result = self.initialize() => result,
        }
    }

    async fn initialize(&self) -> io::Result<&Device> {
        let _guard = self.initializing.lock().await;
        if let Some(device) = self.device.get() {
            return device.as_ref().ok_or_else(closed);
        }
        let device = Device::new(&self.config, self.auth_key.clone())
            .await.map_err(io::Error::other)?;
        // If shutdown sealed the slot, drop the late device here. The outer
        // cancellation branch would interrupt any async shutdown in this path.
        self.device.set(Some(device)).map_err(|_| closed())?;
        self.device.get().and_then(Option::as_ref).ok_or_else(closed)
    }
}

#[cfg(test)]
mod tests {
    use super::Devices;
    use std::{io::ErrorKind, sync::Arc};
    use tailscale::{Config, keys::PersistState};

    #[tokio::test]
    async fn refresh_shares_identity_and_ports_until_last_lease_retires() {
        let devices = Devices::default();
        let keys = PersistState::default();
        let config = || Config::from(keys.clone());
        let first = devices.acquire(config(), None).await.unwrap();
        let refreshed = devices.acquire(config(), None).await.unwrap();
        assert!(Arc::ptr_eq(&first, &refreshed));
        assert_eq!(devices.tasks.len(), 1);

        let changed = || Config {
            requested_hostname: Some("new-name".to_owned()),
            ..config()
        };
        drop(first);
        assert!(matches!(devices.acquire(changed(), None).await,
            Err(e) if e.kind() == ErrorKind::AddrInUse));
        let previous = Arc::downgrade(&refreshed);
        drop(refreshed);
        let next = devices.acquire(changed(), None).await.unwrap();
        assert!(previous.upgrade().is_none());
        assert_eq!(devices.entries.lock().len(), 1);
        devices.shutdown().await;
        assert!(devices.entries.lock().is_empty());
        assert!(next.device(&devices).await.is_err());
    }

    #[tokio::test]
    async fn shutdown_seals_pending_initialization_without_waiting_for_the_dial() {
        use futures::poll;
        use std::time::Duration;
        use tokio::{pin, time::timeout};

        let devices = Devices::default();
        let session = devices.acquire(Config::default(), None).await.unwrap();
        let _guard = session.initializing.lock().await;
        let dial = session.device(&devices);
        pin!(dial);
        assert!(poll!(&mut dial).is_pending());
        timeout(Duration::from_secs(1), devices.shutdown()).await.unwrap();
        assert!(matches!(session.device.get(), Some(None)));
        assert!(matches!(dial.await, Err(e) if e.kind() == ErrorKind::NotConnected));
    }

    #[tokio::test]
    async fn shutdown_drains_retired_and_live_sessions_and_closes_admission() {
        let devices = Devices::default();
        let old = devices.acquire(Config::default(), None).await.unwrap();
        let current = devices.acquire(Config::default(), None).await.unwrap();
        assert_eq!(devices.tasks.len(), 2);
        drop(old);
        tokio::join!(devices.shutdown(), devices.shutdown());
        assert!(devices.tasks.is_empty());
        assert!(devices.entries.lock().is_empty());
        assert!(current.device(&devices).await.is_err());
        assert!(matches!(devices.acquire(Config::default(), None).await,
            Err(e) if e.kind() == ErrorKind::NotConnected));
    }
}
