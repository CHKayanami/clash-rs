use std::{io, sync::Arc};

use super::{H2MuxPool, MuxOption, h2mux::protocol::carrier_destination};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    proxy::{AnyOutboundDatagram, AnyStream, OutboundHandler},
    session::{Session, SocksAddr},
};

/// Protocol handshakes for a normal stream or the carrier itself. The session
/// supplies routing metadata, while the explicit destination goes on the wire.
pub(crate) trait MuxOutbound: OutboundHandler {
    fn dial_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        destination: &SocksAddr,
    ) -> impl Future<Output = io::Result<AnyStream>> + Send;

    fn dial_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> impl Future<Output = io::Result<AnyOutboundDatagram>> + Send;
}

pub(crate) struct MuxManager(Option<Arc<H2MuxPool>>);

impl MuxManager {
    pub fn new(options: Option<&MuxOption>) -> Self {
        Self(options.filter(|opt| opt.enable).cloned().map(H2MuxPool::new))
    }

    fn udp_pool(&self) -> Option<&H2MuxPool> {
        self.0.as_deref().filter(|pool| pool.supports_udp())
    }

    pub fn supports_udp(&self) -> bool {
        self.udp_pool().is_some()
    }

    pub async fn connect_stream(
        &self,
        outbound: &impl MuxOutbound,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyStream> {
        let stream = match &self.0 {
            Some(pool) => pool.open_stream(&sess.destination, false, || {
                outbound.dial_stream(sess, resolver.clone(), carrier_destination())
            }).await?,
            None => outbound.dial_stream(sess, resolver, &sess.destination).await?,
        };
        sess.push_chain(outbound.name());
        Ok(stream)
    }

    pub async fn connect_datagram(
        &self,
        outbound: &impl MuxOutbound,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyOutboundDatagram> {
        let datagram = match self.udp_pool() {
            Some(pool) => {
                let stream = pool.open_datagram(&sess.destination, || {
                    outbound.dial_stream(sess, resolver.clone(), carrier_destination())
                }).await?;
                AnyOutboundDatagram::new(stream)
            }
            None => outbound.dial_datagram(sess, resolver).await?,
        };
        sess.push_chain(outbound.name());
        Ok(datagram)
    }

    pub fn set_keep_idle(&self, keep: bool) {
        if let Some(pool) = &self.0 {
            pool.set_keep_idle(keep);
        }
    }

    pub fn close_idle_connections(&self) {
        if let Some(pool) = &self.0 {
            pool.close_idle_connections();
        }
    }

    pub fn prune_stale_idle_connections(&self) {
        if let Some(pool) = &self.0 {
            pool.prune_stale_idle_connections();
        }
    }

    #[cfg(test)]
    pub fn pool_for_test(&self) -> Option<&H2MuxPool> {
        self.0.as_deref()
    }
}
