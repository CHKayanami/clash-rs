use std::{borrow::Cow, collections::HashMap};

use http::{Request, StatusCode, header::HOST};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{handshake::client::generate_key, protocol::WebSocketConfig},
};

use super::Transport;
use crate::{common::errors::map_io_error, proxy::AnyStream};

mod websocket;
mod websocket_early_data;

pub use websocket::WebsocketConn;
pub use websocket_early_data::WebsocketEarlyDataConn;

pub struct Client {
    server: String,
    port: u16,
    path: String,
    headers: HashMap<String, String>,
    ws_config: Option<WebSocketConfig>,
    max_early_data: usize,
    early_data_header_name: String,
}

impl Client {
    pub fn new(
        server: String,
        port: u16,
        path: String,
        headers: HashMap<String, String>,
        ws_config: Option<WebSocketConfig>,
        max_early_data: usize,
        early_data_header_name: String,
    ) -> Self {
        Self {
            server,
            port,
            path,
            headers,
            ws_config,
            max_early_data,
            early_data_header_name,
        }
    }

    fn req(&self) -> Request<()> {
        let authority_host = format_authority_host(&self.server);
        let mut request = Request::builder()
            .method("GET")
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .uri(format!("ws://{authority_host}:{}{}", self.port, self.path));
        if !self.headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            if matches!(self.port, 80 | 443) {
                request = request.header(HOST, authority_host.as_ref());
            } else {
                request =
                    request.header(HOST, format!("{authority_host}:{}", self.port));
            }
        }
        for (k, v) in self.headers.iter() {
            request = request.header(k.as_str(), v.as_str());
        }
        if self.max_early_data > 0 {
            // we will replace this field later
            request = request.header(self.early_data_header_name.as_str(), "xxoo");
        }
        request.body(()).unwrap()
    }
}

fn format_authority_host(server: &str) -> Cow<'_, str> {
    if server.contains(':') && !server.starts_with('[') {
        Cow::Owned(format!("[{server}]"))
    } else {
        Cow::Borrowed(server)
    }
}

impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> std::io::Result<AnyStream> {
        let req = self.req();
        if self.max_early_data > 0 {
            let early_data_conn = WebsocketEarlyDataConn::new(
                stream,
                req,
                self.ws_config,
                self.early_data_header_name.clone(),
                self.max_early_data,
            );
            Ok(AnyStream::new(early_data_conn))
        } else {
            let (stream, resp) =
                client_async_with_config(req, stream, self.ws_config)
                    .await
                    .map_err(map_io_error)?;

            if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid response",
                ));
            }
            Ok(AnyStream::new(WebsocketConn::from_websocket(stream)))
        }
    }
}

#[cfg(test)]
mod tests {
    use http::header::HOST;
    use tokio_tungstenite::tungstenite::handshake::client::generate_request;

    use super::*;

    #[test]
    fn req_adds_default_host_header_when_missing() {
        let cases = [
            ("example.com", 80, "example.com"),
            ("example.com", 443, "example.com"),
            ("192.168.10.106", 18443, "192.168.10.106:18443"),
            ("2001:db8::1", 443, "[2001:db8::1]"),
            ("2001:db8::1", 18443, "[2001:db8::1]:18443"),
        ];
        for (server, port, expected_host) in cases {
            let client = Client::new(
                server.to_owned(),
                port,
                "/vmess".to_owned(),
                HashMap::new(),
                None,
                0,
                String::new(),
            );
            let req = client.req();
            let hosts: Vec<_> = req.headers().get_all(HOST).iter().collect();
            assert_eq!(hosts.len(), 1);
            assert_eq!(hosts[0].to_str().unwrap(), expected_host);
            generate_request(req).expect("valid websocket handshake request");
        }
    }

    #[test]
    fn req_preserves_custom_host_header_case_insensitively() {
        let client = Client::new(
            "192.168.10.106".to_owned(),
            18443,
            "/vmess".to_owned(),
            HashMap::from([("host".to_owned(), "cdn.example.com".to_owned())]),
            None,
            0,
            String::new(),
        );
        let req = client.req();
        let hosts: Vec<_> = req.headers().get_all(HOST).iter().collect();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].to_str().unwrap(), "cdn.example.com");
        generate_request(req).expect("valid websocket handshake request");
    }
}
