use std::borrow::Cow;

mod client;

pub(crate) use client::{ClashHTTPClientExt, HttpClient, new_http_client};

pub const DEFAULT_USER_AGENT: &str = concat!("clash-rs/", env!("CARGO_PKG_VERSION"));

pub(crate) fn format_authority_host(server: &str) -> Cow<'_, str> {
    if server.contains(':') && !server.starts_with('[') {
        Cow::Owned(format!("[{server}]"))
    } else {
        Cow::Borrowed(server)
    }
}
