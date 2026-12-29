use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use std::io::{self, Write};

use crate::{common::http::format_authority_host, proxy::AnyStream};
use super::super::{Transport, http::{HttpStream, Mode}};

pub struct Client {
    host: String,
    port: u16,
}

impl Client {
    pub fn new(host: String, port: u16) -> Self {
        Self { host, port }
    }
}

impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> io::Result<AnyStream> {
        let mut header = Vec::with_capacity(256);
        write!(header, "GET / HTTP/1.1\r\nHost: {}", format_authority_host(&self.host))?;
        if self.port != 80 { write!(header, ":{}", self.port)?; }
        let key = generate_key();
        write!(header, "\r\nUser-Agent: curl/7.{}.{}\r\n\
            Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n",
            rand::random_range(0..54), rand::random_range(0..2),
        )?;
        Ok(HttpStream::new(stream, header, Mode::Obfs).into())
    }
}
