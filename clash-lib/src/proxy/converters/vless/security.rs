use super::super::security::{resolve_sni, transport_alpn};
use crate::{
    Error,
    config::internal::proxy::OutboundVless,
    proxy::transport::{RealityClient, TLSOptions, TransportLayer},
};
use super::super::utils::{decode_base64_public_key, decode_short_id, xhttp_alpn};

pub(super) fn build_security(s: &OutboundVless, fingerprint: Option<&str>) -> Result<Option<TransportLayer>, Error> {
    let tls = if let Some(ref reality_opts) = s.reality_opts
    {
        // vless with reality

        // reality public-key bytes
        let pk_bytes =
            decode_base64_public_key(&reality_opts.public_key)?;

        // reality short id bytes
        let short_id = decode_short_id(
            reality_opts.short_id.as_deref().unwrap_or_default(),
        )?;

        // SNI
        let sni = s
            .server_name
            .clone()
            .unwrap_or_else(|| s.common_opts.server.clone());

        let chrome = match s.client_fingerprint.as_deref() {
            Some(fp) => {
                let fp_lower = fp.trim().to_ascii_lowercase();
                fp_lower != "none"
            }
            None => true,
        };

        Some(TransportLayer::Reality(RealityClient::new(
            sni, pk_bytes, short_id, chrome,
            if s.network.as_deref() == Some("xhttp") {
                Some(xhttp_alpn(s.xhttp_opts.as_deref(), s.alpn.as_ref(), true)?)
            } else { s.alpn.clone() },
        )?))
    } else if s.tls.unwrap_or_default() {
        let alpn = match s.network.as_deref() {
            Some("xhttp") => Some(xhttp_alpn(
                s.xhttp_opts.as_deref(), s.alpn.as_ref(), false,
            )?),
            _ if s.alpn.is_some() => s.alpn.clone(),
            Some("raw") => Some(Vec::new()),
            network => transport_alpn(network)?,
        };
        Some(TransportLayer::try_from(TLSOptions {
            skip_cert_verify: s.skip_cert_verify.unwrap_or_default(),
            sni: resolve_sni(
                s.server_name.as_deref(),
                s.ws_opts.as_ref(),
                &s.common_opts.server,
            ),
            alpn,
            fingerprint,
            client_fingerprint: s.client_fingerprint.as_deref(),
            tls_cert: s.tls_cert.as_deref(),
            tls_key: s.tls_key.as_deref(),
            ..Default::default()
        })?)
    } else {
        None
    };

    Ok(tls)
}
