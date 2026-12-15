use crate::{Error, config::proxy::WsOpt};

pub(super) fn resolve_sni(
    name: Option<&str>,
    ws: Option<&WsOpt>,
    server: &str,
) -> String {
    name.or_else(|| ws?.headers.as_ref()?.get("Host").map(String::as_str))
        .unwrap_or(server)
        .to_owned()
}

pub(super) fn transport_alpn(network: Option<&str>) -> Result<Option<Vec<String>>, Error> {
    Ok(match network {
        None => None,
        Some("tcp") => Some(Vec::new()),
        Some("ws" | "http") => Some(vec!["http/1.1".into()]),
        Some("h2" | "grpc") => Some(vec!["h2".into()]),
        Some(other) => return Err(Error::InvalidConfig(format!(
            "unsupported network: {other}"
        ))),
    })
}

pub(super) fn http_alpn(configured: Option<&[String]>, websocket: bool) -> Vec<String> {
    match configured {
        Some(protocols) => protocols.to_vec(),
        None if websocket => vec!["http/1.1".into()],
        None => vec!["h2".into(), "http/1.1".into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_prefers_explicit_name_then_host_then_server() {
        let ws = WsOpt {
            headers: Some([("Host".into(), "ws".into())].into()),
            ..Default::default()
        };
        assert_eq!(resolve_sni(Some("tls"), Some(&ws), "server"), "tls");
        assert_eq!(resolve_sni(None, Some(&ws), "server"), "ws");
        assert_eq!(resolve_sni(None, None, "server"), "server");
    }

    #[test]
    fn alpn_defaults_preserve_order_and_explicit_empty_lists() {
        assert_eq!(transport_alpn(None).unwrap(), None);
        assert_eq!(transport_alpn(Some("tcp")).unwrap(), Some(vec![]));
        for network in ["ws", "http"] {
            assert_eq!(transport_alpn(Some(network)).unwrap().unwrap(), ["http/1.1"]);
        }
        for network in ["h2", "grpc"] {
            assert_eq!(transport_alpn(Some(network)).unwrap().unwrap(), ["h2"]);
        }
        assert!(transport_alpn(Some("raw")).is_err());
        assert_eq!(http_alpn(None, false), ["h2", "http/1.1"]);
        assert_eq!(http_alpn(None, true), ["http/1.1"]);
        assert!(http_alpn(Some(&[]), false).is_empty());
    }
}
