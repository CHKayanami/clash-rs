//! UDP Socket options and extra data

use std::sync::Arc;

use crate::config::ServerUser;

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct UdpSocketControlData {
    /// Session ID in client.
    ///
    /// For identifying an unique association in client
    pub client_session_id: u64,
    /// Session ID in server.
    ///
    /// For identifying an unique association in server
    pub server_session_id: u64,
    /// Packet counter
    pub packet_id: u64,
    /// Server user instance
    pub user: Option<Arc<ServerUser>>,
}

/// Borrowed session control returned by zero-copy/borrowed UDP decoding.
#[derive(Debug, Clone, Copy)]
pub struct DecodedControl<'a> {
    /// Session ID in client.
    pub client_session_id: u64,
    /// Session ID in server.
    pub server_session_id: u64,
    /// Packet counter.
    pub packet_id: u64,
    /// Borrowed server user reference.
    pub user: Option<&'a Arc<ServerUser>>,
}

impl DecodedControl<'_> {
    /// Convert into an owned [`UdpSocketControlData`].
    #[inline]
    pub fn to_owned(self) -> UdpSocketControlData {
        UdpSocketControlData {
            client_session_id: self.client_session_id,
            server_session_id: self.server_session_id,
            packet_id: self.packet_id,
            user: self.user.map(Arc::clone),
        }
    }
}
