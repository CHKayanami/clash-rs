use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::uri::InvalidUri;
use std::{collections::HashMap, io};

#[cfg(test)]
#[path = "xhttp_tests.rs"]
mod xhttp_tests;

use crate::{
    Error,
    config::proxy::{CommonConfigOptions, GrpcOpt, H2Opt, HttpOpt, WsOpt, XHttpOpt},
    proxy::transport::{self, GrpcClient, H2Client, HttpClient, WsClient, XHttpClient},
};

pub fn xhttp_client(
    opts: Option<&XHttpOpt>, host: &str, secure: bool, reality: bool, alpn: Option<&[String]>,
) -> Result<XHttpClient, Error> {
    XHttpClient::new(opts.unwrap_or(&XHttpOpt::default()), host, secure, reality, alpn)
        .map_err(|error| Error::InvalidConfig(format!("invalid XHTTP options: {error}")))
}

pub fn xhttp_alpn(
    opts: Option<&XHttpOpt>, configured: Option<&Vec<String>>, reality: bool,
) -> Result<Vec<String>, Error> {
    let stream_one = opts.and_then(|opts| opts.mode.as_deref()) == Some("stream-one");
    let require_h2 = reality || stream_one;
    if let Some(protocols) = configured {
        if protocols.iter().any(|protocol| !matches!(protocol.as_str(), "h2" | "http/1.1")) {
            return Err(Error::InvalidConfig("XHTTP ALPN must be h2 or http/1.1".into()));
        }
        if require_h2 && !protocols.iter().any(|protocol| protocol == "h2") {
            return Err(Error::InvalidConfig("XHTTP Reality and stream-one require h2 ALPN".into()));
        }
        return Ok(protocols.clone());
    }
    Ok(if require_h2 { vec!["h2".into()] }
        else { vec!["h2".into(), "http/1.1".into()] })
}

impl TryFrom<(&WsOpt, &CommonConfigOptions)> for WsClient {
    type Error = std::io::Error;

    fn try_from(pair: (&WsOpt, &CommonConfigOptions)) -> Result<Self, Self::Error> {
        let (x, common) = pair;
        let max_early_data = usize::try_from(x.max_early_data.unwrap_or_default())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "negative max-early-data"))?;
        WsClient::new(
            common.server.to_owned(),
            common.port,
            x.path.clone().unwrap_or_default(),
            x.headers.clone().unwrap_or_default(),
            None,
            max_early_data,
            x.early_data_header_name.clone().unwrap_or_default(),
        )
    }
}

impl TryFrom<(Option<String>, &GrpcOpt, &CommonConfigOptions)> for GrpcClient {
    type Error = InvalidUri;

    fn try_from(
        opt: (Option<String>, &GrpcOpt, &CommonConfigOptions),
    ) -> Result<Self, Self::Error> {
        let (sni, x, common) = opt;
        let client = transport::GrpcClient::new(
            sni.as_ref().unwrap_or(&common.server).to_owned(),
            format!("/{}", x.grpc_service_name.as_deref().unwrap_or_default())
                .try_into()?,
        );
        Ok(client)
    }
}

impl TryFrom<(&H2Opt, &CommonConfigOptions)> for H2Client {
    type Error = io::Error;

    fn try_from(pair: (&H2Opt, &CommonConfigOptions)) -> Result<Self, Self::Error> {
        let (x, common) = pair;
        let host = x.host.clone().unwrap_or_else(|| vec![common.server.clone()]);
        let path = x
            .path
            .as_deref()
            .filter(|p| !p.is_empty())
            .unwrap_or("/");

        H2Client::new(
            host,
            HashMap::new(),
            http::Method::GET,
            path.try_into().map_err(io::Error::other)?,
        )
    }
}

impl TryFrom<(&HttpOpt, &CommonConfigOptions)> for HttpClient {
    type Error = std::convert::Infallible;

    fn try_from(pair: (&HttpOpt, &CommonConfigOptions)) -> Result<Self, Self::Error> {
        let (x, common) = pair;
        let host = x
            .headers
            .as_ref()
            .and_then(|h| h.get("Host").or_else(|| h.get("host")))
            .and_then(|hosts| hosts.first())
            .cloned()
            .unwrap_or_else(|| common.server.clone());

        let method = x
            .method
            .clone()
            .unwrap_or_else(|| "GET".to_string());

        let path = x
            .path
            .clone()
            .unwrap_or_else(|| vec!["/".to_string()]);

        let headers = x.headers.clone().unwrap_or_default();

        Ok(HttpClient::new(
            host,
            common.port,
            method,
            path,
            headers,
        ))
    }
}

pub fn decode_base64_public_key(base64_public_key: &str) -> Result<[u8; 32], Error> {
    URL_SAFE_NO_PAD
        .decode(base64_public_key)
        .map_err(|e| {
            Error::InvalidConfig(format!("reality public-key base64: {e}"))
        })?
        .try_into()
        .map_err(|_| {
            Error::InvalidConfig("reality public-key must decode to 32 bytes".into())
        })
}

pub fn decode_short_id(hex_short_id: &str) -> Result<[u8; 8], Error> {
    if hex_short_id.len() > 16 {
        return Err(Error::InvalidConfig(
            "reality short-id must contain at most 8 bytes".into(),
        ));
    }
    let mut short_id = [0; 8];
    hex::decode_to_slice(hex_short_id, &mut short_id[..hex_short_id.len() / 2])
        .map_err(|e| Error::InvalidConfig(format!("reality short-id hex: {e}")))?;
    Ok(short_id)
}

#[cfg(test)]
mod transport_tests {
    use super::*;

    #[test]
    fn rejects_invalid_transport_options_before_dial() {
        let common = CommonConfigOptions {
            server: "example.test".into(), port: 443, ..Default::default()
        };
        let h2 = H2Opt { host: Some(Vec::new()), ..Default::default() };
        assert!(H2Client::try_from((&h2, &common)).is_err());
        for ws in [
            WsOpt { max_early_data: Some(-1), ..Default::default() },
            WsOpt { max_early_data: Some(1), ..Default::default() },
            WsOpt { path: Some("/bad path".into()), ..Default::default() },
            WsOpt {
                headers: Some(HashMap::from([("bad name".into(), "x".into())])),
                ..Default::default()
            },
        ] {
            assert!(WsClient::try_from((&ws, &common)).is_err());
        }
    }
}

#[cfg(test)]
mod reality_tests {
    use super::{decode_base64_public_key, decode_short_id};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    #[test]
    fn reality_short_id_validates_length_and_pads_with_zeroes() {
        assert_eq!(decode_short_id("").unwrap(), [0; 8]);
        assert_eq!(decode_short_id("01020304").unwrap(), [1, 2, 3, 4, 0, 0, 0, 0]);
        assert_eq!(decode_short_id("0102030405060708").unwrap(), [1, 2, 3, 4, 5, 6, 7, 8]);
        for invalid in ["123", "gg", "010203040506070809", "é"] {
            assert!(decode_short_id(invalid).is_err());
        }
    }

    #[test]
    fn reality_public_key_requires_32_decoded_bytes() {
        assert_eq!(decode_base64_public_key(&URL_SAFE_NO_PAD.encode([42; 32])).unwrap(), [42; 32]);
        for invalid in ["invalid".to_owned(), URL_SAFE_NO_PAD.encode([42; 31]),
            URL_SAFE_NO_PAD.encode([42; 33])] {
            assert!(decode_base64_public_key(&invalid).is_err());
        }
    }
}
