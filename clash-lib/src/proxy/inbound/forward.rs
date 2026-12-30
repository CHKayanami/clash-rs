use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::{net::TcpStream, time::timeout};
use tracing::debug;

use super::{InboundHandlerTrait, serve_tcp};
use crate::proxy::{
    http::handle_http,
    socks::{SOCKS5_VERSION, inbound::handle_tcp as handle_socks},
};
use crate::{
    Dispatcher, common::auth::ThreadSafeAuthenticator, runner::ListenerReady,
};

const PEEK_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
pub(crate) enum Protocol {
    Http,
    Socks5,
    Mixed,
}

impl Protocol {
    pub(crate) async fn is_socks(self, socket: &TcpStream) -> io::Result<bool> {
        match self {
            Self::Http => Ok(false),
            Self::Socks5 => Ok(true),
            Self::Mixed => {
                let mut first = [0];
                if timeout(PEEK_TIMEOUT, socket.peek(&mut first)).await?? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                Ok(first[0] == SOCKS5_VERSION)
            }
        }
    }
}

pub(crate) struct ProxyInbound {
    pub protocol: Protocol,
    pub addr: SocketAddr,
    pub allow_lan: bool,
    pub dispatcher: Arc<Dispatcher>,
    pub authenticator: ThreadSafeAuthenticator,
    pub fw_mark: Option<u32>,
}

#[async_trait]
impl InboundHandlerTrait for ProxyInbound {
    fn handle_tcp(&self) -> bool {
        true
    }

    fn handle_udp(&self) -> bool {
        false
    }

    async fn listen_tcp(&self, ready: ListenerReady) -> io::Result<()> {
        let protocol = self.protocol;
        let fw_mark = self.fw_mark;
        let handle = |socket, src| {
            let dispatcher = self.dispatcher.clone();
            let auth = self.authenticator.clone();
            async move {
                match protocol.is_socks(&socket).await {
                    Ok(true) => {
                        let result = handle_socks(socket, src, dispatcher, auth, fw_mark).await;
                        if let Err(e) = result {
                            debug!("SOCKS connection from {src} ended: {e}");
                        }
                    }
                    Ok(false) => {
                        handle_http(socket, src, dispatcher, auth, fw_mark).await;
                    }
                    Err(e) => debug!("mixed protocol detection for {src}: {e}"),
                }
            }
        };
        let label = match protocol {
            Protocol::Http => "http inbound",
            Protocol::Socks5 => "socks inbound",
            Protocol::Mixed => "mixed inbound",
        };
        serve_tcp(
            self.addr, self.allow_lan, label, ready,
            &self.dispatcher.connections, handle,
        ).await
    }

    async fn listen_udp(&self, _ready: ListenerReady) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
