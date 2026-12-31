use std::{collections::HashMap, sync::Arc};

use tokio::{sync::watch, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::network_listener::build_network_listeners;
use crate::{
    Error, Result,
    app::dispatcher::Dispatcher,
    common::auth::ThreadSafeAuthenticator,
    config::internal::listener::{InboundOpts, InboundUser},
    runner::ServiceContext,
};

pub(super) struct ListenerEntry {
    pub handle: JoinHandle<()>,
    pub stop_token: CancellationToken,
    users_tx: Option<watch::Sender<Vec<InboundUser>>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, RuntimeComponents, setup_default_crypto_provider};
    use crate::app::remote_content_manager::providers::{
        file_vehicle::Vehicle, inbound_provider::InboundSetProvider,
    };
    use crate::common::auth::PlainAuthenticator;
    use futures::poll;
    use std::{mem::take, net::TcpListener, time::Duration};
    use tokio::sync::{Mutex, broadcast, mpsc};

    #[tokio::test]
    async fn provider_update_reports_bind_errors_without_restoring_removed_listeners() {
        setup_default_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let config = Config::Str("mode: direct\ntun:\n  enable: false\n".into())
            .try_parse().unwrap();
        let components = RuntimeComponents::new(
            config, dir.path().display().to_string(), false, broadcast::channel(16).0,
            #[cfg(feature = "tailscale")]
            Default::default(),
        ).await.unwrap();
        let runtime = Arc::new(ListenerRuntime {
            dispatcher: components.dispatcher.clone(),
            authenticator: Arc::new(PlainAuthenticator::new(vec![])),
            context: ServiceContext::default(),
        });
        let old_port = TcpListener::bind("127.0.0.1:0").unwrap();
        let old_address = old_port.local_addr().unwrap();
        let new_port = TcpListener::bind("127.0.0.1:0").unwrap();
        let new_address = new_port.local_addr().unwrap();
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_address = occupied.local_addr().unwrap();
        drop(old_port);
        let path = dir.path().join("provider.yaml");
        let listener = |name: &str, typ: &str, port: u16| format!(
            "  - name: {name}\n    type: {typ}\n    listen: 127.0.0.1\n    port: {port}\n"
        );
        std::fs::write(&path, format!("listeners:\n{}",
            listener("old", "socks", old_address.port()))).unwrap();
        let handles = Arc::new(Mutex::new(Handles::new()));
        let update_handles = handles.clone();
        let update_runtime = runtime.clone();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let provider = Arc::new(
            InboundSetProvider::new(
                "listeners".into(),
                Duration::from_millis(100),
                Arc::new(Vehicle::new(path.to_str().unwrap())),
                move |opts| {
                    let handles = update_handles.clone();
                    let runtime = update_runtime.clone();
                    let tx = tx.clone();
                    Box::pin(async move {
                        let mut guard = handles.lock().await;
                        let (next, result) = runtime
                            .update(take(&mut *guard), opts)
                            .await;
                        *guard = next;
                        tx.send(result.is_ok()).unwrap();
                        result
                    })
                },
            ),
        );
        provider.load_initial().await.unwrap();
        let poll_cancel = CancellationToken::new();
        let poll_task = {
            let provider = provider.clone();
            let cancel = poll_cancel.clone();
            tokio::spawn(async move {
                provider.run(cancel).await;
            })
        };
        assert_eq!(rx.recv().await, Some(true));
        assert!(TcpListener::bind(old_address).is_err());
        {
            let mut guard = handles.lock().await;
            let opt = guard.keys().next().unwrap().clone();
            let original_token = guard.values().flatten().next().unwrap().stop_token.clone();
            let (next, result) = runtime.update(
                take(&mut *guard), vec![opt.clone(), opt],
            ).await;
            *guard = next;
            assert!(result.unwrap_err().to_string().contains("duplicate"));
            assert!(!original_token.is_cancelled());
            assert_eq!(guard.len(), 1);
            assert!(TcpListener::bind(old_address).is_err());
        }
        let opt = handles.lock().await.keys().next().unwrap().clone();
        let (empty, result) = runtime.update(
            Handles::new(), vec![opt.clone(), opt],
        ).await;
        assert!(result.unwrap_err().to_string().contains("duplicate"));
        assert!(empty.is_empty());
        drop(new_port);
        // A failed binding must not undo either successful change.
        std::fs::write(&path, format!("listeners:\n{}{}{}",
            listener("replacement", "mixed", old_address.port()),
            listener("new", "socks", new_address.port()),
            listener("conflict", "socks", occupied_address.port()),
        )).unwrap();
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await.unwrap(), Some(false));
        poll_cancel.cancel();
        poll_task.await.unwrap();
        let old = take(&mut *handles.lock().await);
        assert_eq!(old.len(), 3);
        for (opt, entry) in &old {
            assert_eq!(entry.is_some(), opt.common_opts().name != "conflict");
        }
        assert!(TcpListener::bind(new_address).is_err());
        drop(occupied);

        // A later refresh can bind the failed entry without restarting peers.
        let active = old.iter().find(|(o, _)| o.common_opts().name == "new")
            .unwrap().1.as_ref().unwrap().handle.id();
        let opts = old.keys().cloned().collect();
        let (old, result) = runtime.update(old, opts).await;
        result.unwrap();
        assert!(old.values().all(Option::is_some));
        assert!(old.values().flatten().any(|entry| entry.handle.id() == active));

        // Cancel while replacing a listener. Neither the new port nor the
        // previous binding should be started once stop(old) returns.
        let opts: Vec<_> = old.keys().cloned().collect();
        let mut changed = opts.clone();
        changed.iter_mut().find(|o| o.common_opts().name == "new")
            .unwrap().common_opts_mut().port = 0;
        let mut update = Box::pin(runtime.update(old, changed));
        assert!(poll!(&mut update).is_pending());
        runtime.context.cancellation_token().cancel();
        let (next, result) = update.await;
        assert!(next.is_empty());
        assert!(matches!(result, Err(Error::Operation(msg)) if msg == "shutting down"));

        // A final provider callback can also arrive after cancellation.
        let (next, result) = runtime.update(next, opts).await;
        assert!(next.is_empty());
        assert!(matches!(result, Err(Error::Operation(msg)) if msg == "shutting down"));
        let _old_released = TcpListener::bind(old_address).unwrap();
        let _new_released = TcpListener::bind(new_address).unwrap();
        let _conflict_released = TcpListener::bind(occupied_address).unwrap();
    }
}

pub(super) struct ListenerRuntime {
    pub dispatcher: Arc<Dispatcher>,
    pub authenticator: ThreadSafeAuthenticator,
    pub context: ServiceContext,
}

// Keep failed bindings visible and addressable by the next PATCH.
pub(super) type Handles = HashMap<InboundOpts, Option<ListenerEntry>>;

impl ListenerEntry {
    pub(super) fn active(&self) -> bool {
        !self.handle.is_finished() && !self.stop_token.is_cancelled()
    }
}

fn users(opts: &InboundOpts) -> Option<&Vec<InboundUser>> {
    match opts {
        #[cfg(feature = "shadowsocks")]
        InboundOpts::Shadowsocks { users, .. } => Some(users),
        InboundOpts::Anytls { users, .. } => Some(users),
        _ => None,
    }
}

pub(super) async fn stop(handles: Handles) -> Result<()> {
    let mut result = Ok(());
    for entry in handles.values().flatten() {
        entry.stop_token.cancel();
    }
    for (opts, entry) in handles {
        if let Some(entry) = entry && let Err(error) = entry.handle.await {
            result = Err(Error::Operation(error.to_string()));
            warn!("inbound '{}' stopped with error: {error}",
                opts.common_opts().name);
        }
    }
    result
}

async fn shutdown(handles: Handles) -> (Handles, Result<()>) {
    let _ = stop(handles).await;
    (Handles::new(), Err(Error::Operation("shutting down".into())))
}

impl ListenerRuntime {
    async fn start(&self, opts: &InboundOpts) -> Result<ListenerEntry> {
        let (users_tx, users_rx) = match users(opts) {
            Some(users) => {
                let (tx, rx) = watch::channel(users.clone());
                (Some(tx), Some(rx))
            }
            None => (None, None),
        };
        let runners = build_network_listeners(
            opts, self.dispatcher.clone(), self.authenticator.clone(), users_rx,
        ).await?;
        let stop_token = self.context.cancellation_token().child_token();
        let task_stop_token = stop_token.clone();
        let name = opts.common_opts().name.clone();
        let critical_name = format!("inbound_{name}");
        let task = async move {
            tokio::select! {
                _ = futures::future::try_join_all(runners) => {
                    warn!("Inbound {name} exited unexpectedly");
                }
                _ = task_stop_token.cancelled() => {
                    info!("Inbound {name} closed");
                }
            }
        };
        let handle = self.context.spawn_critical_with_token(
            critical_name, stop_token.clone(), task,
        );
        Ok(ListenerEntry { handle, stop_token, users_tx })
    }

    pub async fn update(&self, mut old: Handles, opts: Vec<InboundOpts>)
        -> (Handles, Result<()>)
    {
        let cancel = self.context.cancellation_token();
        if cancel.is_cancelled() {
            return shutdown(old).await;
        }
        if let Err(err) = InboundOpts::validate_unique(&opts) {
            return (old, Err(err));
        }
        let mut next = Handles::with_capacity(opts.len());
        for opt in opts {
            let entry = if old.get(&opt).and_then(Option::as_ref)
                .is_some_and(ListenerEntry::active)
            {
                old.remove(&opt).flatten()
            } else {
                None
            };
            next.insert(opt, entry);
        }
        let mut result = stop(old).await;
        for (opt, slot) in &mut next {
            if let Some(entry) = slot {
                if let (Some(users), Some(tx)) = (users(opt), &entry.users_tx) {
                    tx.send_if_modified(|current| {
                        if current == users {
                            return false;
                        }
                        current.clone_from(users);
                        true
                    });
                }
                continue;
            }
            let entry = tokio::select! {
                biased;
                _ = cancel.cancelled() => return shutdown(next).await,
                entry = self.start(opt) => entry,
            };
            match entry {
                Ok(entry) => *slot = Some(entry),
                Err(error) => {
                    let error = Error::Operation(format!(
                        "failed to start inbound '{}' on port {}: {error}",
                        opt.common_opts().name, opt.common_opts().port,
                    ));
                    warn!("{error}");
                    result = result.and(Err(error));
                }
            }
        }
        if cancel.is_cancelled() {
            return shutdown(next).await;
        }
        (next, result)
    }
}
