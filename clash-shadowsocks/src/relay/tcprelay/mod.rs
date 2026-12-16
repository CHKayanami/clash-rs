//! TCP relay

pub use self::proxy_stream::{ProxyClientStream, ProxyServerStream};

#[cfg(feature = "aead-cipher")]
mod aead;
#[cfg(feature = "aead-cipher-2022")]
mod aead_2022;
#[cfg(feature = "aead-cipher-2022")]
mod request_header;
pub mod crypto_io;
mod proxy_stream;
#[cfg(feature = "stream-cipher")]
mod stream;

#[cfg(any(feature = "stream-cipher", feature = "aead-cipher", feature = "aead-cipher-2022"))]
mod write;

/// Connection direction type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamType {
    /// Connection initiated from client to server
    Client,
    /// Connection initiated from server to client
    Server,
}

#[cfg(all(
    test,
    any(
        feature = "aead-cipher",
        feature = "aead-cipher-2022",
        feature = "stream-cipher"
    )
))]
mod pending_write_tests;
