use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::tls::{GLOBAL_ROOT_STORE, client_config_builder},
    config::internal::proxy::PROXY_DIRECT,
    proxy::{OutboundNode, direct, utils::OutboundNodeRegistry},
    session::{Network, Session, SocksAddr, Type},
};
use http::{Request, Response, header::HOST, uri::Scheme};
use rustls::{ClientConfig, KeyLogFile, pki_types::ServerName};
use std::{env, error::Error as StdError, time::Duration};
use tokio::spawn;
use tokio_rustls::TlsConnector;
use hyper::{
    body::{Body, Incoming},
    client::conn::http1::handshake,
};
use hyper_util::rt::TokioIo;
use std::io::{self, Error, ErrorKind};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;
use tracing::{trace, warn};

#[derive(Clone, Debug)]
pub(crate) struct ClashHTTPClientExt {
    pub(crate) outbound: Option<String>,
}

/// A simple HTTP client that can be used to make HTTP requests.
/// Not performant for lack of connection pooling, but useful for simple tasks.
#[derive(Clone)]
pub(crate) struct HttpClient {
    dns_resolver: ThreadSafeDNSResolver,
    outbounds: Option<OutboundNodeRegistry>,
    tls_config: Arc<ClientConfig>,
    timeout: Duration,
}

const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

fn request_target<T>(
    req: &mut Request<T>,
) -> io::Result<(SocksAddr, Option<ServerName<'static>>)> {
    let uri = req.uri();
    let host = uri.host().ok_or_else(|| {
        Error::new(ErrorKind::InvalidInput, format!("uri must have a host: {uri}"))
    })?;
    let tls = match uri.scheme() {
        Some(scheme) if scheme == &Scheme::HTTPS => true,
        Some(scheme) if scheme == &Scheme::HTTP => false,
        _ => return Err(Error::new(ErrorKind::InvalidInput, "unsupported scheme")),
    };
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    // IPv6 brackets belong in the HTTP authority only.
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let destination = SocksAddr::try_from((bare, port))?;
    let name = if tls {
        Some(ServerName::try_from(bare)
            .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?
            .to_owned())
    } else {
        None
    };
    if !req.headers().contains_key(HOST) {
        let header = match uri.port() {
            Some(port) => format!("{host}:{port}").parse(),
            None => host.parse(),
        }.map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
        req.headers_mut().insert(HOST, header);
    }
    Ok((destination, name))
}

impl HttpClient {
    pub(crate) fn new(
        dns_resolver: ThreadSafeDNSResolver,
        bootstrap_outbounds: Option<OutboundNodeRegistry>,
        timeout: Option<Duration>,
    ) -> io::Result<HttpClient> {
        let mut tls_config = client_config_builder()
            .with_root_certificates(GLOBAL_ROOT_STORE.clone())
            .with_no_client_auth();
        if env::var("SSLKEYLOGFILE").is_ok() {
            tls_config.key_log = Arc::new(KeyLogFile::new());
        }

        Ok(HttpClient {
            dns_resolver,
            outbounds: bootstrap_outbounds,
            tls_config: Arc::new(tls_config),
            timeout: timeout.unwrap_or(DEFAULT_HTTP_TIMEOUT),
        })
    }

    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    pub(crate) async fn request<T>(
        &self,
        mut req: Request<T>,
    ) -> io::Result<Response<Incoming>>
    where
        T: Body + Send + 'static,
        T::Data: Send,
        T::Error: StdError + Send + Sync,
    {
        let (destination, server_name) = request_target(&mut req)?;
        let outbound_name = req
            .extensions()
            .get::<ClashHTTPClientExt>()
            .and_then(|ext| ext.outbound.clone());
        let make_direct =
            || OutboundNode::protocol(Arc::new(direct::Handler::new(PROXY_DIRECT)));
        let outbound: OutboundNode = if let Some(name) = outbound_name {
            if let Some(registry) = &self.outbounds {
                registry
                    .load()
                    .get(&name)
                    .cloned()
                    .unwrap_or_else(make_direct)
            } else {
                make_direct()
            }
        } else {
            make_direct()
        };

        trace!(outbound = %outbound.name(), "using outbound");
        let sess = Session {
            network: Network::Tcp,
            typ: Type::Ignore,
            destination,
            ..Default::default()
        };
        let stream = timeout(
            self.timeout,
            outbound.connect_stream(&sess, self.dns_resolver.clone()),
        )
        .await?
        .inspect_err(|e| {
            warn!(outbound = outbound.name(), err = ?e, "download via proxy");
        })?;

        if let Some(name) = server_name {
            let connector = TlsConnector::from(self.tls_config.clone());
            let stream = timeout(self.timeout, connector.connect(name, stream)).await??;
            self.send_http1_request(stream, req).await
        } else {
            self.send_http1_request(stream, req).await
        }
    }

    async fn send_http1_request<S, T>(
        &self,
        stream: S,
        req: Request<T>,
    ) -> io::Result<Response<Incoming>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        T: Body + Send + 'static,
        T::Data: Send,
        T::Error: StdError + Send + Sync,
    {
        let (mut sender, conn) = timeout(self.timeout, handshake(TokioIo::new(stream)))
            .await
            .map_err(|_| Error::new(ErrorKind::TimedOut, "HTTP handshake timed out"))?
            .map_err(Error::other)?;

        spawn(async move {
            if let Err(err) = conn.await {
                warn!("HTTP connection error: {}", err);
            }
        });

        timeout(self.timeout, sender.send_request(req))
            .await
            .map_err(|_| Error::new(ErrorKind::TimedOut, "HTTP response timed out"))?
            .map_err(|e| Error::other(format!("HTTP request failed: {e}")))
    }
}

/// Creates a new HTTP client with the given DNS resolver and optional bootstrap
/// outbounds, that is used by clash to send outgoing HTTP requests.
pub(crate) fn new_http_client(
    dns_resolver: ThreadSafeDNSResolver,
    bootstrap_outbounds: Option<OutboundNodeRegistry>,
) -> io::Result<HttpClient> {
    HttpClient::new(dns_resolver, bootstrap_outbounds, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::{EnhancedResolver, ThreadSafeDNSResolver};
    use crate::tests::initialize;
    use bytes::Bytes;
    use http_body_util::Empty;
    use httpmock::{Method::GET, MockServer};

    #[test]
    fn request_target_accepts_mixed_case_http_schemes() {
        for (url, port, tls) in [
            ("HTTPS://example.test/", 443, true),
            ("HtTp://example.test/", 80, false),
            ("hTtPs://example.test:8443/", 8443, true),
            ("HTTP://example.test:8080/", 8080, false),
        ] {
            let mut req = Request::get(url).body(()).unwrap();
            let (destination, name) = request_target(&mut req).unwrap();
            assert_eq!(destination.port(), port, "{url}");
            assert_eq!(name.is_some(), tls, "{url}");
        }
    }

    #[test]
    fn request_target_rejects_unsupported_scheme_with_explicit_port() {
        let mut req = Request::get("ftp://example.test:443/").body(()).unwrap();
        let err = request_target(&mut req).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn ipv6_authority_is_separate_from_tls_identity() {
        let mut req = Request::get("https://[::1]:8443/test").body(()).unwrap();
        let (destination, name) = request_target(&mut req).unwrap();
        assert_eq!(destination, SocksAddr::Ip("[::1]:8443".parse().unwrap()));
        assert_eq!(name.unwrap(), ServerName::try_from("::1").unwrap());
        assert_eq!(req.headers()[HOST], "[::1]:8443");
    }

    #[test]
    fn invalid_tls_identity_fails_before_dialing() {
        let mut req = Request::get("https://bad..example/").body(()).unwrap();
        assert_eq!(request_target(&mut req).unwrap_err().kind(), ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn test_http_client_response_timeout() {
        initialize();
        let server = MockServer::start();
        let _mock = server.mock(|when, then| {
            when.method(GET).path("/slow");
            then.delay(Duration::from_millis(500))
                .status(200)
                .body("slow response");
        });

        let resolver = Arc::new(EnhancedResolver::new_default().await) as ThreadSafeDNSResolver;
        let client = HttpClient::new(
            resolver,
            None,
            Some(Duration::from_millis(50)),
        )
        .unwrap();

        let req = Request::get(server.url("/slow"))
            .body(Empty::<Bytes>::new())
            .unwrap();

        let res = client.request(req).await;
        assert!(res.is_err());
        let err = res.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
    }
}
