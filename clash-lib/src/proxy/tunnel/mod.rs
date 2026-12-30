mod udp;

use crate::{
    app::dispatcher::Dispatcher,
    proxy::{AnyStream, inbound::{InboundHandlerTrait, serve_tcp}},
    runner::ListenerReady,
    session::{Network, Session, SocksAddr, Type},
};
use async_trait::async_trait;
use std::{io, net::SocketAddr, sync::Arc};

pub struct TunnelInbound {
    listen: SocketAddr,
    allow_lan: bool,
    dispatcher: Arc<Dispatcher>,
    tcp: bool,
    udp: bool,
    target: SocksAddr,
    fw_mark: Option<u32>,
}

impl TunnelInbound {
    pub fn new(
        addr: SocketAddr,
        allow_lan: bool,
        dispatcher: Arc<Dispatcher>,
        network: &[String],
        target: &str,
        fw_mark: Option<u32>,
    ) -> crate::Result<Self> {
        Ok(Self {
            listen: addr,
            allow_lan,
            dispatcher,
            tcp: network.iter().any(|n| n.eq_ignore_ascii_case("tcp")),
            udp: network.iter().any(|n| n.eq_ignore_ascii_case("udp")),
            target: target.parse()?,
            fw_mark,
        })
    }
}

#[async_trait]
impl InboundHandlerTrait for TunnelInbound {
    fn handle_tcp(&self) -> bool {
        self.tcp
    }

    fn handle_udp(&self) -> bool {
        self.udp
    }

    async fn listen_tcp(&self, ready: ListenerReady) -> io::Result<()> {
        let handle = |socket, src_addr| {
            let dispatcher = self.dispatcher.clone();
            let sess = Session {
                network: Network::Tcp,
                typ: Type::Tunnel,
                source: src_addr,
                destination: self.target.clone(),
                so_mark: self.fw_mark,
                ..Default::default()
            };

            async move {
                dispatcher
                    .dispatch_stream(sess, AnyStream::Tcp(socket))
                    .await;
            }
        };
        serve_tcp(self.listen, self.allow_lan, "[Tunnel-TCP]", ready,
            &self.dispatcher.connections, handle,
        ).await
    }

    async fn listen_udp(&self, ready: ListenerReady) -> io::Result<()> {
        udp::serve(self.listen, &self.target, self.allow_lan, ready, |inbound| {
            let sess = Session {
                network: Network::Udp,
                so_mark: self.fw_mark,
                typ: Type::Tunnel,
                destination: self.target.clone(),
                ..Default::default()
            };
            self.dispatcher.dispatch_datagram(sess, Box::new(inbound))
        }).await
    }
}
