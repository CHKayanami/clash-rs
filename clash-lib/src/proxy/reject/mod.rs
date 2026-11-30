use crate::{
    app::dns::ThreadSafeDNSResolver,
    config::internal::proxy::PROXY_REJECT,
    proxy::{AnyOutboundDatagram, AnyStream, OutboundHandler},
    session::Session,
};
use erased_serde::Serialize as ErasedSerialize;
use serde::Serialize;
use std::{collections::HashMap, error::Error as StdError, io};
use thiserror::Error;

use super::{DialWithConnector, OutboundType, PlainProxyAPIResponse};

#[derive(Debug, Error)]
#[error("REJECT")]
struct RejectCause;

#[derive(Debug, Error)]
#[error("REJECT")]
struct Rejected(#[source] RejectCause);

pub(crate) fn rejected() -> io::Error {
    io::Error::other(Rejected(RejectCause))
}

pub(crate) fn is_reject_error(err: &io::Error) -> bool {
    // io::Error exposes the payload's source, so match the marker there.
    let mut cause = err.source();
    while let Some(current) = cause {
        if current.is::<RejectCause>() {
            return true;
        }
        cause = current.source();
    }
    false
}

#[derive(Serialize)]
pub struct Handler {
    pub name: String,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reject").field("name", &self.name).finish()
    }
}

impl Handler {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
        }
    }
}

impl DialWithConnector for Handler {}

impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        PROXY_REJECT
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Reject
    }

    fn support_udp(&self) -> bool {
        false
    }

    async fn connect_stream(
        &self,
        #[allow(unused_variables)] sess: &Session,
        #[allow(unused_variables)] _resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyStream> {
        Err(rejected())
    }

    async fn connect_datagram(
        &self,
        #[allow(unused_variables)] sess: &Session,
        #[allow(unused_variables)] _resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyOutboundDatagram> {
        Err(rejected())
    }



}

impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        HashMap::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_error_is_identified_by_type() {
        assert!(is_reject_error(&rejected()));
        assert!(!is_reject_error(&io::Error::other("REJECT")));
    }

    #[test]
    fn reject_error_is_identified_through_wrappers() {
        #[derive(Debug, Error)]
        #[error("dialer failed")]
        struct DialerError(#[source] io::Error);

        assert!(is_reject_error(&io::Error::other(DialerError(rejected()))));
        let bare = anyhow::Error::new(rejected()).into_boxed_dyn_error();
        assert!(is_reject_error(&io::Error::other(bare)));
        let wrapped = anyhow::Error::new(rejected()).context("dialer failed");
        assert!(is_reject_error(&io::Error::other(wrapped.into_boxed_dyn_error())));
        assert!(!is_reject_error(&io::Error::other(DialerError(
            io::Error::other("REJECT"),
        ))));
    }
}
