pub(crate) use datagram::OutboundDatagramTrojan;
use erased_serde::Serialize as ErasedSerialize;
use std::{collections::HashMap, io, sync::Arc};

use bytes::BufMut;
use hex::encode_to_slice;
use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

use crate::{
    app::dns::ThreadSafeDNSResolver,
    impl_default_connector,
    proxy::{
        AnyOutboundDatagram, AnyStream, DialWithConnector,
        HandlerCommonOptions, OutboundHandler, OutboundType,
        PlainProxyAPIResponse, transport::{TransportDialer, TransportLayer},
        utils::RemoteConnector,
    },
    session::{Session, SocksAddr},
};

mod datagram;
#[cfg(test)]
mod request_tests;

use crate::proxy::transport::mux::{MuxManager, MuxOption, MuxOutbound};

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub udp: bool,
    // might support shadow-tls?
    pub tls: Option<TransportLayer>,
    pub transport: Option<TransportLayer>,
    pub smux: Option<MuxOption>,
}

const AUTH_LEN: usize = 56 + 2;
const MAX_HEADER_LEN: usize = AUTH_LEN + 1 + (1 + 1 + 255 + 2) + 2;

fn authentication(password: &str) -> [u8; AUTH_LEN] {
    let mut auth = [0; AUTH_LEN];
    encode_to_slice(Sha224::digest(password.as_bytes()), &mut auth[..56])
        .expect("SHA224 encodes to 56 hex digits");
    auth[56..].copy_from_slice(b"\r\n");
    auth
}

fn validate_address(address: &SocksAddr) -> io::Result<()> {
    if let SocksAddr::Domain(host, _) = address
        && (host.is_empty() || host.len() > u8::MAX as usize)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput, "invalid Trojan domain length",
        ));
    }
    Ok(())
}

fn encode_request(
    buf: &mut [u8; MAX_HEADER_LEN],
    auth: &[u8; AUTH_LEN],
    address: &SocksAddr,
    udp: bool,
) -> io::Result<usize> {
    validate_address(address)?;
    let mut dst = &mut buf[..];
    dst.put_slice(auth);
    dst.put_u8(if udp { 0x03 } else { 0x01 });
    address.write_buf(&mut dst);
    dst.put_slice(b"\r\n");
    Ok(MAX_HEADER_LEN - dst.len())
}

pub struct Handler {
    auth: [u8; AUTH_LEN],
    opts: HandlerOptions,

    connector: Option<Arc<RemoteConnector>>,
    mux: MuxManager,
}

impl_default_connector!(Handler);

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Trojan")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(opts: HandlerOptions, connector: Option<Arc<RemoteConnector>>) -> Self {
        let mux = MuxManager::new(opts.smux.as_ref());

        Self {
            auth: authentication(&opts.password),
            opts,
            connector,
            mux,
        }
    }

    async fn dial(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        destination: &SocksAddr,
        udp: bool,
    ) -> io::Result<AnyStream> {
        validate_address(destination)?;
        let dialer = TransportDialer {
            server: &self.opts.server,
            port: self.opts.port,
            common: &self.opts.common_opts,
            session: sess,
            tls: self.opts.tls.as_ref(),
            resolver,
            connector: RemoteConnector::resolve_or_direct(
                self.connector.as_ref(), self,
            ),
        };
        let mut stream = dialer.dial(self.opts.transport.as_ref()).await?;
        let mut header = [0; MAX_HEADER_LEN];
        let len = encode_request(&mut header, &self.auth, destination, udp)?;
        stream.write_all(&header[..len]).await?;
        stream.flush().await?;
        Ok(stream)
    }
}

impl MuxOutbound for Handler {
    async fn dial_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        destination: &SocksAddr,
    ) -> io::Result<AnyStream> {
        self.dial(sess, resolver, destination, false).await
    }

    async fn dial_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyOutboundDatagram> {
        let stream = self.dial(sess, resolver, &sess.destination, true).await?;
        Ok(AnyOutboundDatagram::new(OutboundDatagramTrojan::new(stream)))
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
        OutboundType::Trojan
    }

    fn support_udp(&self) -> bool {
        self.opts.udp || self.mux.supports_udp()
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyStream> {
        self.mux.connect_stream(self, sess, resolver).await
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyOutboundDatagram> {
        self.mux.connect_datagram(self, sess, resolver).await
    }

    fn set_keep_idle(&self, keep: bool) {
        self.mux.set_keep_idle(keep);
    }

    fn close_idle_connections(&self) {
        self.mux.close_idle_connections();
    }

    fn prune_stale_idle_connections(&self) {
        self.mux.prune_stale_idle_connections();
    }
}

impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.opts.port) as _);
        m.insert(
            "password".to_owned(),
            Box::new(self.opts.password.clone()) as _,
        );
        if self.opts.tls.is_some() {
            m.insert("tls".to_owned(), Box::new(true) as _);
        }
        m
    }
}
