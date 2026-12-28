use tokio_util::sync::CancellationToken;
use crate::runner::ListenerReady;
use axum::Router;
#[cfg(unix)]
use std::{
    fs, io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::PathBuf,
};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tracing::error;

#[cfg(windows)]
pub async fn serve_ipc(
    router: Router, path: &str, ready: ListenerReady, cancel: CancellationToken,
) -> crate::Result<()> {
    use axum::ServiceExt;
    use tower::{Layer, util::MapRequestLayer};
    use tracing::info;

    use crate::app::api::middlewares::websocket_uri_rewrite::rewrite_websocket_uri;
    info!("Starting API server on NamedPipe {path}");

    let listener = NamedPipeListener {
        path: path.to_string(),
        pending: Some(create_named_pipe_with_security(path, true)?),
    };
    let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

    ready.notify();
    axum::serve(listener, app.into_make_service())
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
        .map_err(|e| {
            error!("NamedPipe API server error: {}", e);
            crate::Error::Operation(format!("NamedPipe API server error: {e}"))
        })?;
    Ok(())
}

#[cfg(unix)]
struct UnixSocketGuard {
    path: PathBuf,
    device: u64,
    inode: u64,
}

#[cfg(unix)]
impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.dev() == self.device && meta.ino() == self.inode
            && let Err(e) = fs::remove_file(&self.path)
        {
            error!("Cannot remove IPC socket {:?}: {e}", self.path);
        }
    }
}

#[cfg(unix)]
pub async fn serve_ipc(
    router: Router, path: &str, ready: ListenerReady, cancel: CancellationToken,
) -> crate::Result<()> {
    use axum::ServiceExt;
    use tower::{Layer, util::MapRequestLayer};
    use tracing::info;

    use crate::app::api::middlewares::websocket_uri_rewrite::rewrite_websocket_uri;
    let path = PathBuf::from(path);

    info!("Start API server on IPC address {:?}", path);

    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|e| {
            crate::Error::Operation(format!("Cannot create IPC dir: {e}"))
        })?;
    }

    let uds = match UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(e) if e.kind() == ErrorKind::AddrInUse => {
            let old = fs::symlink_metadata(&path)?;
            if !old.file_type().is_socket()
                || !matches!(UnixStream::connect(&path).await,
                    Err(err) if err.kind() == ErrorKind::ConnectionRefused)
            {
                return Err(e.into());
            }
            let current = fs::symlink_metadata(&path)?;
            if (old.dev(), old.ino()) != (current.dev(), current.ino()) {
                return Err(e.into());
            }
            fs::remove_file(&path)?;
            UnixListener::bind(&path)?
        }
        Err(e) => return Err(e.into()),
    };
    let meta = fs::symlink_metadata(&path)?;
    let _socket = UnixSocketGuard { path, device: meta.dev(), inode: meta.ino() };

    let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

    ready.notify();
    axum::serve(uds, app.into_make_service())
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
        .map_err(|e| {
            error!("IPC API Server error: {}", e);
            crate::Error::Operation(format!("IPC API Server error: {e}"))
        })
}

#[cfg(all(not(unix), not(windows)))]
pub async fn serve_ipc(_router: Router, _path: &str, _ready: ListenerReady, _cancel: CancellationToken) -> crate::Result<()> {
    error!("IPC only get supported on Unix and Windows");
    Err(crate::Error::Operation(
        "IPC only get supported on Unix and Windows".to_string(),
    ))
}

#[cfg(windows)]
struct SecurityAttributesGuard {
    sa: windows::Win32::Security::SECURITY_ATTRIBUTES,
}

#[cfg(windows)]
impl SecurityAttributesGuard {
    fn new() -> crate::Result<Self> {
        use windows::{
            Win32::Security::{
                Authorization::{
                    ConvertStringSecurityDescriptorToSecurityDescriptorA,
                    SDDL_REVISION_1,
                },
                PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
            },
            core::PSTR,
        };

        // SDDL string for:
        // - Allow Read/Write for BUILTIN\Users
        // - Allow Read/Write for NT AUTHORITY\SYSTEM
        // D: = DACL
        // (A;;GRGW;;;BU) = Allow Generic Read/Generic Write for Built-in Users
        // (A;;GRGW;;;SY) = Allow Generic Read/Generic Write for System
        let sddl = b"D:(A;;GRGW;;;BU)(A;;GRGW;;;SY)\0";

        unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let mut sd_size = 0u32;

            ConvertStringSecurityDescriptorToSecurityDescriptorA(
                PSTR::from_raw(sddl.as_ptr() as *mut u8),
                SDDL_REVISION_1,
                &mut sd,
                Some(&mut sd_size),
            )
            .map_err(|e| {
                crate::Error::Operation(format!(
                    "Failed to convert SDDL to security descriptor: {e:?}"
                ))
            })?;

            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: windows::Win32::Foundation::FALSE,
            };

            Ok(Self { sa })
        }
    }

    fn as_mut_ptr(&mut self) -> *mut std::ffi::c_void {
        &mut self.sa as *mut _ as *mut std::ffi::c_void
    }
}

#[cfg(windows)]
impl Drop for SecurityAttributesGuard {
    fn drop(&mut self) {
        use windows::Win32::Foundation::LocalFree;
        unsafe {
            // Free the security descriptor allocated by
            // ConvertStringSecurityDescriptorToSecurityDescriptorA
            let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(
                self.sa.lpSecurityDescriptor,
            )));
        }
    }
}

#[cfg(windows)]
fn create_named_pipe_with_security(
    path: &str,
    first_instance: bool,
) -> crate::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe;

    let mut guard = SecurityAttributesGuard::new()?;

    unsafe {
        let mut options = named_pipe::ServerOptions::new();
        options.access_inbound(true).access_outbound(true);

        if first_instance {
            options.first_pipe_instance(true);
        }

        #[allow(clippy::let_and_return)]
        let result = options
            .create_with_security_attributes_raw(path, guard.as_mut_ptr())
            .map_err(|e| crate::Error::Operation(format!("Cannot create pipe {e}")));

        // SecurityAttributesGuard::drop will automatically free the security
        // descriptor here
        result
    }
}
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeServer;

#[cfg(windows)]
struct NamedPipeListener {
    path: String,
    pending: Option<NamedPipeServer>,
}

#[cfg(windows)]
impl axum::serve::Listener for NamedPipeListener {
    type Addr = ();
    type Io = NamedPipeServer;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        use tokio::time::{Duration, sleep};
        use tracing::{error, info, warn};

        let mut retry_count = 0u32;

        let server = if let Some(server) = self.pending.take() {
            server
        } else {
            loop {
                match create_named_pipe_with_security(&self.path, false) {
                    Ok(server) => break server,
                    Err(e) => {
                        retry_count += 1;
                        // Use exponential backoff capped at 30 seconds
                        let delay = Duration::from_millis(200)
                            .saturating_mul(retry_count)
                            .min(Duration::from_secs(30));

                        if retry_count.is_multiple_of(10) {
                            error!(
                                "Failed to create named pipe after {} attempts: {}. \
                                 Continuing to retry...",
                                retry_count, e
                            );
                        } else {
                            warn!(
                                "Failed to create named pipe (attempt {}): {}. \
                                 Retrying in {:?}...",
                                retry_count, e, delay
                            );
                        }
                        sleep(delay).await;
                    }
                }
            }
        };

        // Wait for client connection with indefinite retry
        loop {
            match server.connect().await {
                Ok(()) => {
                    info!("Client connected to NamedPipe {}", self.path);
                    return (server, ());
                }
                Err(e) => {
                    warn!("Failed to connect named pipe: {}. Retrying...", e);
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> tokio::io::Result<Self::Addr> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::get};
    use serde::{Deserialize, Serialize};
    use tracing_test::traced_test;
    #[cfg(unix)]
    use tempfile::tempdir;
    #[cfg(windows)]
    use std::io;
    #[cfg(windows)]
    use uuid::Uuid;
    #[cfg(windows)]
    use tokio::net::windows::named_pipe::NamedPipeClient;

    fn test_router() -> Router {
        Router::new().route(
            "/test",
            get(|| async {
                Json(TestResponse {
                    message: "Hello, World!".to_string(),
                })
            }),
        )
    }

    #[cfg(windows)]
    fn test_router_with_websocket() -> Router {
        use axum::{
            extract::ws::{WebSocket, WebSocketUpgrade},
            response::Response,
        };

        async fn ws_handler(ws: WebSocketUpgrade) -> Response {
            ws.on_upgrade(handle_socket)
        }

        async fn handle_socket(mut socket: WebSocket) {
            use axum::extract::ws::Message;
            while let Some(msg) = socket.recv().await {
                if let Ok(msg) = msg {
                    match msg {
                        Message::Text(text) => {
                            let response = format!("Echo: {}", text);
                            if socket
                                .send(Message::Text(response.into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            }
        }

        test_router().route("/ws", get(ws_handler))
    }

    #[derive(Serialize, Deserialize, Debug)]
    struct TestResponse {
        message: String,
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(all(not(unix), not(windows)))]
    async fn test_serve_ipc_unsupported_platform() {
        let router = test_router();
        let result = serve_ipc(router, "test_path", ListenerReady::default(), CancellationToken::new()).await;
        assert!(result.is_err());
        assert!(logs_contain("IPC only get supported on Unix and Windows"));
    }

    #[cfg(any(unix, windows))]
    async fn run_server(
        router: Router,
        path: String,
        clients: impl Future<Output = anyhow::Result<()>>,
    ) -> anyhow::Result<()> {
        use crate::runner::prepare_service;
        use tokio::time::{Duration, timeout};

        timeout(Duration::from_secs(5), async {
            let cancel = CancellationToken::new();
            let stop = cancel.clone();
            let mut server = prepare_service(|ready| async move {
                serve_ipc(router, &path, ready, stop).await
            })
            .await?;
            tokio::select! {
                result = &mut server => anyhow::bail!("IPC server exited early: {result:?}"),
                result = clients => {
                    cancel.cancel();
                    server.await?;
                    result
                }
            }
        })
        .await?
    }

    #[cfg(windows)]
    async fn open_pipe(path: &str) -> io::Result<NamedPipeClient> {
        use tokio::net::windows::named_pipe::ClientOptions;
        use tokio::time::{Duration, sleep};
        use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};

        // The server may be between instances. run_server bounds all retries.
        loop {
            match ClientOptions::new().open(path) {
                Ok(stream) => return Ok(stream),
                Err(e) if e.raw_os_error().is_some_and(|code| {
                    code == ERROR_PIPE_BUSY.0 as i32 || code == ERROR_FILE_NOT_FOUND.0 as i32
                }) => sleep(Duration::from_millis(10)).await,
                Err(e) => return Err(e),
            }
        }
    }

    #[cfg(any(unix, windows))]
    async fn check_client(path: &str) -> anyhow::Result<()> {
        use anyhow::Context;
        use bytes::Bytes;
        use http_body_util::{BodyExt, Empty};
        use hyper::{Request, client::conn::http1::handshake};
        use hyper_util::rt::TokioIo;
        use serde_json::from_slice;

        #[cfg(unix)]
        let (stream, uri) = {
            use hyperlocal::Uri;
            use tokio::net::UnixStream;

            (UnixStream::connect(path).await?, Uri::new(path, "/test"))
        };
        #[cfg(windows)]
        let (stream, uri) = (open_pipe(path).await?, "http://localhost/test");

        let (mut sender, connection) = handshake(TokioIo::new(stream)).await?;
        let request = Request::builder()
            .uri(uri)
            .header("Host", "localhost")
            .body(Empty::<Bytes>::new())?;
        let response = async move {
            let response = sender.send_request(request).await?;
            assert!(response.status().is_success());
            let body = response.into_body().collect().await?.to_bytes();
            let reply: TestResponse = from_slice(&body)?;
            assert_eq!(reply.message, "Hello, World!");
            drop(sender);
            anyhow::Ok(())
        };
        tokio::try_join!(
            async { connection.await.context("IPC HTTP connection failed") },
            response
        )?;
        Ok(())
    }

    #[cfg(any(unix, windows))]
    async fn check_clients(count: usize) -> anyhow::Result<()> {
        use futures::future::try_join_all;

        #[cfg(unix)]
        let dir = tempdir()?;
        #[cfg(unix)]
        let path = dir.path().join("ipc.sock").to_str().unwrap().to_owned();
        #[cfg(windows)]
        let path = format!(r"\\.\pipe\clash-test-{}", Uuid::new_v4());

        run_server(test_router(), path.clone(), async {
            try_join_all((0..count).map(|_| check_client(&path))).await?;
            Ok(())
        })
        .await?;
        #[cfg(unix)]
        assert!(!dir.path().join("ipc.sock").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ipc_preserves_existing_files_and_live_listeners() -> anyhow::Result<()> {
        use crate::runner::prepare_service;

        let dir = tempdir()?;
        let path = dir.path().join("ipc.sock");
        let bind = || {
            let path = path.to_str().unwrap().to_owned();
            prepare_service(move |ready| async move {
                serve_ipc(test_router(), &path, ready, CancellationToken::new()).await
            })
        };
        fs::write(&path, b"existing")?;
        assert!(bind().await.is_err());
        assert_eq!(fs::read(&path)?, b"existing");
        fs::remove_file(&path)?;

        let live = UnixListener::bind(&path)?;
        assert!(bind().await.is_err());
        UnixStream::connect(&path).await?;
        drop(live);

        // A stale socket can be reclaimed. A replacement belongs to its new owner.
        let server = bind().await?;
        fs::remove_file(&path)?;
        fs::write(&path, b"replacement")?;
        drop(server);
        assert_eq!(fs::read(&path)?, b"replacement");
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(unix)]
    async fn test_serve_ipc_unix_with_client() -> anyhow::Result<()> {
        check_clients(1).await
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(unix)]
    async fn test_serve_ipc_unix_multiple_clients() -> anyhow::Result<()> {
        check_clients(3).await
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(windows)]
    async fn test_serve_ipc_windows_with_client() -> anyhow::Result<()> {
        check_clients(1).await
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(windows)]
    async fn test_serve_ipc_windows_multiple_clients() -> anyhow::Result<()> {
        check_clients(3).await
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(windows)]
    async fn test_serve_ipc_windows_websocket() -> anyhow::Result<()> {
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::client_async;
        use tokio_tungstenite::tungstenite::{
            client::IntoClientRequest, protocol::Message,
        };

        let path = format!(r"\\.\pipe\clash-ws-test-{}", Uuid::new_v4());
        run_server(test_router_with_websocket(), path.clone(), async {
            let client = open_pipe(&path).await?;
            let mut request = "ws://localhost/ws".into_client_request()?;
            request.headers_mut().insert("Host", "localhost".parse()?);
            let (mut stream, _) = client_async(request, client).await?;
            stream.send(Message::Text("Hello WebSocket".into())).await?;
            let reply = stream.next().await.expect("missing WebSocket reply")?;
            assert_eq!(reply, Message::Text("Echo: Hello WebSocket".into()));
            stream.send(Message::Close(None)).await?;
            Ok(())
        })
        .await
    }
}
