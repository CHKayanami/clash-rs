use crate::runner::ListenerReady;
use crate::proxy::AnyStream;
use super::inbound::{InboundHandlerTrait, accept_tcp, accept_with_backoff};
use crate::{
    app::dispatcher::Dispatcher,
    common::errors::new_io_error,
    proxy::utils::{
        ToCanonical, try_create_dualstack_tcplistener,
        get_original_destination_addr,
    },
    session::{Network, Session, Type},
};

use async_trait::async_trait;
use std::{net::SocketAddr, sync::Arc};
use tracing::{trace, warn};

pub struct RedirInbound {
    addr: SocketAddr,
    allow_lan: bool,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<u32>,
}

impl RedirInbound {
    pub fn new(
        addr: SocketAddr,
        allow_lan: bool,
        dispatcher: Arc<Dispatcher>,
        fw_mark: Option<u32>,
    ) -> Self {
        Self {
            addr,
            allow_lan,
            dispatcher,
            fw_mark,
        }
    }
}

#[async_trait]
impl InboundHandlerTrait for RedirInbound {
    fn handle_tcp(&self) -> bool {
        true
    }

    fn handle_udp(&self) -> bool {
        false
    }

    async fn listen_tcp(&self, ready: ListenerReady) -> std::io::Result<()> {
        let listener = try_create_dualstack_tcplistener(self.addr)?;

        ready.notify();

        loop {
            let (socket, peer) = accept_with_backoff(&listener, "redir").await;
            let Some((src_addr, local_addr)) = accept_tcp(
                &socket, peer, self.allow_lan, "redir",
            ) else {
                continue;
            };

            let orig_dst = match get_original_destination_addr(&socket) {
                Ok(addr) => addr.to_canonical(),
                Err(e) => {
                    warn!(
                        "redir failed to get original destination for {src_addr}: {e}"
                    );
                    continue;
                }
            };

            // SO_ORIGINAL_DST also returns a destination for connections that
            // were not redirected. Dispatching one aimed at this listener
            // would connect straight back to it and repeat indefinitely.
            if orig_dst == local_addr {
                warn!(
                    "redir rejected connection from {src_addr} to its own listener at {orig_dst}"
                );
                continue;
            }

            let sess = Session {
                network: Network::Tcp,
                typ: Type::Redir,
                source: src_addr,
                destination: orig_dst.into(),
                so_mark: self.fw_mark,
                ..Default::default()
            };

            trace!("redir new tcp conn {}", sess);

            let dispatcher = self.dispatcher.clone();
            self.dispatcher.connections.spawn_connection(async move {
                dispatcher
                    .dispatch_stream(sess, AnyStream::Tcp(socket))
                    .await;
            });
        }
    }

    async fn listen_udp(&self, _ready: ListenerReady) -> std::io::Result<()> {
        Err(new_io_error("unsupported UDP protocol for Redir inbound"))
    }
}
