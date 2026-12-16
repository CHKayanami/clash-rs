//! Stream interface for communicating with shadowsocks proxy servers

pub use self::{client::ProxyClientStream, server::ProxyServerStream};

mod client;
mod server;
