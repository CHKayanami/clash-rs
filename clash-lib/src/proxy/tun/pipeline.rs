//! Device and relay stages with one cancellation/exit owner.
use std::{future::Future, io, thread};
use tokio::{
    runtime::{Builder as RuntimeBuilder, Handle, Runtime},
    sync::oneshot,
    task::{JoinSet, spawn_blocking},
};
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};
use crate::Error;

// Startup can fail or be cancelled before the device thread takes ownership.
pub(super) struct PendingDeviceRuntime(Option<Runtime>);

impl PendingDeviceRuntime {
    pub fn new() -> io::Result<Self> {
        let runtime = RuntimeBuilder::new_current_thread().enable_all().build()?;
        Ok(Self(Some(runtime)))
    }

    pub fn handle(&self) -> Handle {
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

#[derive(Default)]
pub(super) struct PacketPipeline {
    device: Option<thread::JoinHandle<()>>,
    tasks: JoinSet<(&'static str, Result<(), Error>)>,
}

impl PacketPipeline {
    pub fn spawn<F>(&mut self, name: &'static str, future: F)
    where
        F: Future<Output = Result<(), Error>> + Send + 'static,
    {
        self.tasks.spawn(async move { (name, future.await) });
    }

    pub fn spawn_device<F>(
        &mut self,
        runtime: PendingDeviceRuntime,
        token: &CancellationToken,
        run: impl FnOnce() -> F + Send + 'static,
    ) where
        F: Future<Output = Result<(), Error>>,
    {
        debug_assert!(self.device.is_none());
        let cancel = token.child_token();
        // Capture the guard before spawning so aborting an unpolled stage
        // also wakes the device thread before we join it.
        let stop = cancel.clone().drop_guard();
        let (tx, rx) = oneshot::channel();
        let thread = thread::Builder::new().name("tun-device".to_owned()).spawn(move || {
            let result = runtime.take().block_on(async move {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => Ok(()),
                    result = run() => result,
                }
            });
            let _ = tx.send(result);
        });
        match thread {
            Ok(thread) => {
                self.device = Some(thread);
                self.spawn("device", async move {
                    let _stop = stop;
                    rx.await.map_err(|_| Error::Operation("TUN device thread panicked".into()))?
                });
            }
            Err(error) => self.spawn("device", async move { Err(Error::Io(error)) }),
        }
    }

    pub async fn run(mut self, token: CancellationToken) -> Result<(), Error> {
        let (name, result) = tokio::select! {
            biased;
            _ = token.cancelled() => ("pipeline", Ok(())),
            task = self.tasks.join_next() => match task {
                Some(Ok((name, Ok(())))) => (name, Err(Error::Operation(format!(
                    "TUN {name} task exited unexpectedly",
                )))),
                Some(Ok(stage)) => stage,
                Some(Err(error)) => ("pipeline", Err(Error::Operation(format!(
                    "TUN pipeline task failed: {error}"
                )))),
                None => ("pipeline", Err(Error::Operation("TUN packet pipeline is empty".into()))),
            },
        };
        if let Err(error) = &result {
            error!(stage = name, "TUN packet stage failed: {error}");
        }
        // Join the device loop and relay owners before releasing device/routes.
        self.tasks.shutdown().await;
        if let Some(thread) = self.device {
            match spawn_blocking(move || thread.join()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => warn!("TUN device thread panicked during shutdown"),
                Err(error) => warn!("failed to join TUN device thread: {error}"),
            }
        }
        result
    }
}

#[cfg(test)]
#[path = "pipeline_tests.rs"]
mod tests;
