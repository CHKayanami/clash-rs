use crate::proxy::utils::dialer_route;

mod datagram;

use super::socks5::{client_handshake, socks_command};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::errors::new_io_error,
    impl_default_connector,
    proxy::{
        AnyOutboundDatagram, AnyStream, DialWithConnector,
        HandlerCommonOptions, OutboundHandler, OutboundType,
        PlainProxyAPIResponse, transport::TransportLayer,
        utils::RemoteConnector,
    },
    session::Session,
};
pub(crate) use datagram::Socks5Datagram;
use erased_serde::Serialize as ErasedSerialize;
use std::{collections::HashMap, fmt::Debug, sync::Arc};
use tracing::trace;

#[derive(Default)]
pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub user: Option<String>,
    pub password: Option<String>,
    pub udp: bool,
    pub tls_client: Option<TransportLayer>,
}

pub struct Handler {
    opts: HandlerOptions,

    connector: Option<Arc<RemoteConnector>>,
}

impl_default_connector!(Handler);

impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(opts: HandlerOptions, connector: Option<Arc<RemoteConnector>>) -> Self {
        Self { opts, connector }
    }

    async fn inner_connect_stream(
        &self,
        s: AnyStream,
        sess: &Session,
    ) -> std::io::Result<AnyStream> {
        let mut s = if let Some(tls_client) = self.opts.tls_client.as_ref() {
            tls_client.wrap(s).await?
        } else {
            s
        };

        client_handshake(
            &mut s,
            &sess.destination,
            socks_command::CONNECT,
            self.opts.user.clone(),
            self.opts.password.clone(),
        )
        .await?;

        Ok(s)
    }

    async fn inner_connect_datagram(
        &self,
        s: AnyStream,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &RemoteConnector,
    ) -> std::io::Result<Socks5Datagram> {
        let mut s = if let Some(tls_client) = self.opts.tls_client.as_ref() {
            tls_client.wrap(s).await?
        } else {
            s
        };

        let bind_addr = client_handshake(
            &mut s,
            &sess.destination,
            socks_command::UDP_ASSOCIATE,
            self.opts.user.clone(),
            self.opts.password.clone(),
        )
        .await?;

        let bind_ip = bind_addr
            .ip()
            .ok_or(new_io_error("missing IP in bind address"))?;
        let bind_ip = if bind_ip.is_unspecified() {
            trace!("bind address is unspecified, resolving server address");
            let remote_addr = resolver
                .resolve(&self.opts.server, false)
                .await
                .map_err(|x| new_io_error(x.to_string().as_str()))?;
            remote_addr.ok_or(new_io_error(
                "no bind addr returned from server and failed to resolve server \
                 address",
            ))?
        } else {
            trace!("using server returned bind addr {}", bind_ip);
            bind_ip
        };
        let bind_port = bind_addr.port();
        trace!("bind address resolved to {}:{}", bind_ip, bind_port);

        let remote = (bind_ip, bind_port).into();
        let datagram = connector.connect_datagram(
            resolver, None, remote, sess.iface.as_ref(),
            #[cfg(target_os = "linux")]
            sess.so_mark,
        ).await?;

        Ok(Socks5Datagram::new(s, (bind_ip, bind_port).into(), datagram))
    }
}

impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Socks5
    }

    fn support_udp(&self) -> bool {
        self.opts.udp
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<AnyStream> {
        let connector = RemoteConnector::resolve_or_direct(self.connector.as_ref(), self);
        let s = connector
            .connect_stream(
                resolver,
                self.opts.server.as_str(),
                self.opts.port,
                self.opts.common_opts.tfo,
                sess.iface.as_ref(),
                #[cfg(target_os = "linux")]
                sess.so_mark,
            )
            .await?;

        let s = self.inner_connect_stream(s, sess).await?;

        sess.push_chain(self.name());
        Ok(s)
    }

    // it;s up to the server to allow full cone UDP
    // https://github.com/wzshiming/socks5/blob/0e66f80351778057703bd652e8b177fabe443f34/server.go#L368
    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<AnyOutboundDatagram> {
        let connector = RemoteConnector::resolve_or_direct(self.connector.as_ref(), self);
        dialer_route::association(matches!(connector, RemoteConnector::DialerProxy(_)), async {
            let chain_len = matches!(connector, RemoteConnector::DialerProxy(_))
                .then(|| sess.proxy_chain.len());
            let s = connector
                .connect_stream(
                    resolver.clone(),
                    self.opts.server.as_str(),
                    self.opts.port,
                    self.opts.common_opts.tfo,
                    sess.iface.as_ref(),
                    #[cfg(target_os = "linux")]
                    sess.so_mark,
                )
                .await?;

            // The data socket repeats the pinned control path. Record it once.
            if let Some(len) = chain_len { sess.proxy_chain.truncate(len); }
            let d = self.inner_connect_datagram(s, sess, resolver, connector).await?;

            sess.push_chain(self.name());
            Ok(AnyOutboundDatagram::new(d))
        }).await
    }

}

impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.opts.port) as _);
        if let Some(username) = self.opts.user.as_ref() {
            m.insert("username".to_owned(), Box::new(username.clone()) as _);
        }
        if let Some(password) = self.opts.password.as_ref() {
            m.insert("password".to_owned(), Box::new(password.clone()) as _);
        }
        if self.opts.tls_client.is_some() {
            m.insert("tls".to_owned(), Box::new(true) as _);
        }
        m
    }
}

#[cfg(test)]
pub(crate) mod dialer_tests;
