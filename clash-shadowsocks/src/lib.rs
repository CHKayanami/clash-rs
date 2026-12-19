//! Shadowsocks Core Library for clash-rs

#![crate_type = "lib"]

pub use self::{
    config::{ServerAddr, ServerConfig},
    relay::{
        tcprelay::ProxyClientStream,
        udprelay::proxy_socket::ProxySocket,
    },
};

pub use shadowsocks_crypto as crypto;

pub mod config;
pub mod context;
pub mod net;
pub mod relay;
pub mod security;
#[cfg(any(feature = "aead-cipher", feature = "aead-cipher-2022"))]
pub(crate) mod small_bytes;
