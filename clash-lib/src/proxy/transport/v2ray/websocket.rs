use std::{collections::HashMap, io};

use crate::proxy::{
    AnyStream,
    transport::{TlsClient, Transport, WsClient},
};
use crate::common::http::format_authority_host;
use super::V2RayOBFSOption;

impl TryFrom<V2RayOBFSOption> for V2rayWsClient {
    type Error = std::io::Error;

    fn try_from(opt: V2RayOBFSOption) -> Result<Self, Self::Error> {
        if opt.mode != "websocket" {
            return Err(io::Error::other("v2ray plugin does not support this mode"));
        }
        Self::try_new(
            opt.host,
            opt.port,
            opt.path,
            opt.headers,
            opt.tls,
            opt.skip_cert_verify,
            opt.mux,
        )
    }
}

pub struct V2rayWsClient {
    pub tls_client: Option<TlsClient>,
    pub ws_client: WsClient,
}

impl V2rayWsClient {
    pub fn try_new(
        host: String,
        port: u16,
        path: String,
        mut headers: HashMap<String, String>,
        tls: bool,
        skip_cert_verify: bool,
        mux: bool,
    ) -> std::io::Result<Self> {
        if mux {
            return Err(io::Error::other("v2ray plugin does not support mux"));
        }

        let tls_client = if tls {
            Some(TlsClient::new(
                skip_cert_verify,
                host.clone(),
                Some(vec!["http/1.1".to_owned()]),
                None,
                None,
                None,
            )?)
        } else {
            None
        };

        if !headers.keys().any(|key| key.eq_ignore_ascii_case("host")) {
            headers.insert("Host".to_owned(), format_authority_host(&host).into_owned());
        }
        let ws_client = WsClient::new(
            host,
            port,
            if path.is_empty() {
                "/".to_owned()
            } else {
                path
            },
            headers,
            None,
            0,
            String::new(),
        )?;

        Ok(Self {
            tls_client,
            ws_client,
        })
    }
}

impl Transport for V2rayWsClient {
    async fn proxy_stream(&self, s: AnyStream) -> io::Result<AnyStream> {
        let s = if let Some(tls_client) = self.tls_client.as_ref() {
            Transport::proxy_stream(tls_client, s).await?
        } else {
            s
        };

        Transport::proxy_stream(&self.ws_client, s).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{Request, header::HOST};
    use tokio::io::duplex;
    use tokio_tungstenite::accept_hdr_async;

    #[tokio::test]
    async fn preserves_lowercase_host_without_adding_a_second_header() {
        let client = V2rayWsClient::try_new(
            "example.test".into(), 8080, String::new(),
            HashMap::from([("host".into(), "cdn.example.test".into())]),
            false, false, false,
        ).unwrap();
        let (raw, peer) = duplex(4096);
        let server = accept_hdr_async(peer, |req: &Request<()>, resp| {
            assert_eq!(req.headers().get_all(HOST).iter().count(), 1);
            assert_eq!(req.headers()[HOST], "cdn.example.test");
            Ok(resp)
        });
        let (client, server) = tokio::join!(client.proxy_stream(AnyStream::new(raw)), server);
        client.unwrap();
        server.unwrap();
    }
}
