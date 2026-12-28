use crate::runner::ListenerReady;
mod datagram;
mod stream;

use crate::{
    Dispatcher,
    common::auth::ThreadSafeAuthenticator,
    proxy::inbound::{InboundHandlerTrait, serve_tcp},
    session::{Network, Session, Type},
};

use async_trait::async_trait;
use std::{net::SocketAddr, sync::Arc};
pub use stream::handle_tcp;
use tracing::debug;

use crate::common::errors::new_io_error;
pub(crate) use datagram::Socks5UDPCodec;
#[cfg(test)]
pub(crate) use datagram::Socks5UdpFramed;

pub struct SocksInbound {
    addr: SocketAddr,
    allow_lan: bool,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    fw_mark: Option<u32>,
}

impl Drop for SocksInbound {
    fn drop(&mut self) {
        debug!("SOCKS5 inbound listener on {} stopped", self.addr);
    }
}

impl SocksInbound {
    pub fn new(
        addr: SocketAddr,
        allow_lan: bool,
        dispatcher: Arc<Dispatcher>,
        authenticator: ThreadSafeAuthenticator,
        fw_mark: Option<u32>,
    ) -> Self {
        Self {
            addr,
            allow_lan,
            dispatcher,
            authenticator,
            fw_mark,
        }
    }
}

#[async_trait]
impl InboundHandlerTrait for SocksInbound {
    fn handle_tcp(&self) -> bool {
        true
    }

    fn handle_udp(&self) -> bool {
        false
    }

    async fn listen_tcp(&self, ready: ListenerReady) -> std::io::Result<()> {
        let handle = |socket, src_addr| {
            let mut sess = Session {
                network: Network::Tcp,
                typ: Type::Socks5,
                source: src_addr,
                so_mark: self.fw_mark,
                ..Default::default()
            };

            let dispatcher = self.dispatcher.clone();
            let authenticator = self.authenticator.clone();

            async move {
                handle_tcp(&mut sess, socket, dispatcher, authenticator).await
            }
        };
        serve_tcp(self.addr, self.allow_lan, "socks inbound", ready,
            &self.dispatcher.connections, handle,
        ).await
    }

    async fn listen_udp(&self, _ready: ListenerReady) -> std::io::Result<()> {
        Err(new_io_error("UDP is not supported"))
    }
}
