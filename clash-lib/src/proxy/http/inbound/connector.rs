use crate::{
    Dispatcher,
    proxy::AnyStream,
    session::{Network, Session, Type},
};
use futures::{FutureExt, future::BoxFuture};
use hyper::Uri;
use hyper_util::rt::TokioIo;
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::duplex;

use super::proxy::maybe_socks_addr;

#[derive(Clone)]
pub struct Connector {
    src: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<u32>,
}

impl Connector {
    pub fn new(
        src: SocketAddr,
        dispatcher: Arc<Dispatcher>,
        fw_mark: Option<u32>,
    ) -> Self {
        Self {
            src,
            dispatcher,
            fw_mark,
        }
    }
}

impl hyper_util::client::legacy::connect::Connection for AnyStream {
    fn connected(&self) -> hyper_util::client::legacy::connect::Connected {
        hyper_util::client::legacy::connect::Connected::new()
    }
}

impl tower::Service<Uri> for Connector {
    type Error = io::Error;
    type Future = BoxFuture<'static, io::Result<Self::Response>>;
    type Response = TokioIo<AnyStream>;

    fn poll_ready(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, url: Uri) -> Self::Future {
        let src = self.src;
        let dispatcher = self.dispatcher.clone();
        let fw_mark = self.fw_mark;
        async move {
            let destination = maybe_socks_addr(&url).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid proxy URL")
            })?;
            let (left, right) = duplex(256 * 1024);

            let sess = Session {
                network: Network::Tcp,
                typ: Type::Http,
                source: src,
                destination,
                so_mark: fw_mark,
                ..Default::default()
            };

            dispatcher.connections.clone().spawn_connection(async move {
                dispatcher
                    .dispatch_stream(sess, AnyStream::new(right))
                    .await;
            });

            Ok(TokioIo::new(AnyStream::new(left)))
        }
        .boxed()
    }
}
