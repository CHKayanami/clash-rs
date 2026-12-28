use std::io;

use mockall::mock;

use super::{
    AnyOutboundDatagram, AnyStream, DialWithConnector, OutboundHandler,
    OutboundType,
};
use crate::{app::dns::ThreadSafeDNSResolver, session::Session};

mock! {
    #[derive(Debug)]
    pub DummyOutboundHandler {}

        impl OutboundHandler for DummyOutboundHandler {
        /// The name of the outbound handler
        fn name(&self) -> &str;

        /// The protocol of the outbound handler
        /// only contains Type information, do not rely on the underlying value
        fn proto(&self) -> OutboundType;

        /// whether the outbound handler support UDP
        fn support_udp(&self) -> bool;

        /// connect to remote target via TCP
        async fn connect_stream(
            &self,
            sess: &Session,
            resolver: ThreadSafeDNSResolver,
        ) -> io::Result<AnyStream>;

        /// connect to remote target via UDP
        async fn connect_datagram(
            &self,
            sess: &Session,
            resolver: ThreadSafeDNSResolver,
        ) -> io::Result<AnyOutboundDatagram>;

        fn set_keep_idle(&self, keep: bool);
        fn close_idle_connections(&self);

    }

    impl DialWithConnector for DummyOutboundHandler {}
}
