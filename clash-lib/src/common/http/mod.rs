mod client;

pub(crate) use client::{ClashHTTPClientExt, HttpClient, new_http_client};

pub const DEFAULT_USER_AGENT: &str = concat!("clash-rs/", env!("CARGO_PKG_VERSION"));
