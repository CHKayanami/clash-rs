use std::{collections::HashMap, error::Error, io};

use http::{HeaderName, HeaderValue, Request, header::{HOST, SEC_WEBSOCKET_KEY}};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{handshake::client::generate_key, protocol::WebSocketConfig},
};

use super::Transport;
use crate::{common::http::format_authority_host, proxy::AnyStream};

mod websocket;
mod websocket_early_data;

pub use websocket::WebsocketConn;
pub use websocket_early_data::WebsocketEarlyDataConn;

pub struct Client {
    request: Request<()>,
    ws_config: Option<WebSocketConfig>,
    max_early_data: usize,
    early_data_header_name: Option<HeaderName>,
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
    ) -> io::Result<Self> {
        let authority_host = format_authority_host(&server);
        let mut request = Request::builder()
            .method("GET")
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .uri(format!("ws://{authority_host}:{port}{path}"));
        if !headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            if matches!(port, 80 | 443) {
                request = request.header(HOST, authority_host.as_ref());
            } else {
                request =
                    request.header(HOST, format!("{authority_host}:{port}"));
            }
        }
        for (k, v) in headers.iter() {
            request = request.header(k.as_str(), v.as_str());
        }
        let request = request.body(()).map_err(invalid)?;
        let early_data_header_name = if max_early_data > 0 {
            Some(HeaderName::from_bytes(early_data_header_name.as_bytes()).map_err(invalid)?)
        } else {
            None
        };
        Ok(Self { request, ws_config, max_early_data, early_data_header_name })
    }

    fn req(&self) -> Request<()> {
        let mut req = self.request.clone();
        let key = HeaderValue::from_str(&generate_key()).expect("base64 websocket key");
        req.headers_mut().insert(SEC_WEBSOCKET_KEY, key);
        req
    }
}

fn invalid(error: impl Into<Box<dyn Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

async fn handshake(
    req: Request<()>, stream: AnyStream, config: Option<WebSocketConfig>,
) -> io::Result<WebsocketConn> {
    let (stream, _) = client_async_with_config(req, stream, config)
        .await.map_err(io::Error::other)?;
    Ok(WebsocketConn::from_websocket(stream))
}

impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> std::io::Result<AnyStream> {
        let req = self.req();
        if let Some(header) = &self.early_data_header_name {
            let early_data_conn = WebsocketEarlyDataConn::new(
                stream,
                req,
                self.ws_config,
                header.clone(),
                self.max_early_data,
            );
            Ok(AnyStream::new(early_data_conn))
        } else {
            Ok(AnyStream::new(handshake(req, stream, self.ws_config).await?))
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
            ).unwrap();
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
        ).unwrap();
        let req = client.req();
        assert_ne!(req.headers()[SEC_WEBSOCKET_KEY], client.req().headers()[SEC_WEBSOCKET_KEY]);
        let hosts: Vec<_> = req.headers().get_all(HOST).iter().collect();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].to_str().unwrap(), "cdn.example.com");
        generate_request(req).expect("valid websocket handshake request");
    }
}
