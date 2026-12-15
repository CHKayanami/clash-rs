use std::{io, sync::Arc};

use quinn::{ClientConfig, TransportConfig, crypto::rustls::QuicClientConfig};
use rustls::ClientConfig as TlsClientConfig;

use super::tls::{
    DefaultTlsVerifier, build_tls_client_config, certificate_pin, validate_alpn,
};

#[derive(Default)]
pub(crate) struct QuicTlsOptions<'a> {
    pub alpn: Vec<Vec<u8>>,
    pub fingerprint: Option<&'a str>,
    pub skip_cert_verify: bool,
    pub tls_cert: Option<&'a str>,
    pub tls_key: Option<&'a str>,
    pub disable_sni: bool,
    pub early_data: bool,
}

impl QuicTlsOptions<'_> {
    fn into_tls(self) -> io::Result<TlsClientConfig> {
        validate_alpn(&self.alpn)?;
        let verifier = DefaultTlsVerifier::new(
            certificate_pin(self.fingerprint)?,
            self.skip_cert_verify,
        );
        let mut tls = build_tls_client_config(
            Arc::new(verifier), self.tls_cert, self.tls_key,
        )?;
        tls.alpn_protocols = self.alpn;
        tls.enable_sni = !self.disable_sni;
        tls.enable_early_data = self.early_data;
        Ok(tls)
    }

    pub fn build(self, transport: TransportConfig) -> io::Result<ClientConfig> {
        let crypto = QuicClientConfig::try_from(self.into_tls()?).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput,
                format!("TLS config is not QUIC-compatible: {e}"))
        })?;
        let mut config = ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup_default_crypto_provider;

    #[test]
    fn tls_settings_preserve_protocol_defaults_and_overrides() {
        setup_default_crypto_provider();
        let tls = QuicTlsOptions::default().into_tls().unwrap();
        assert!(tls.enable_sni);
        assert!(!tls.enable_early_data);
        assert!(tls.alpn_protocols.is_empty());
        let tls = QuicTlsOptions {
            alpn: vec![b"tuic".to_vec(), b"h3".to_vec()],
            disable_sni: true,
            early_data: true,
            ..Default::default()
        }.into_tls().unwrap();
        assert!(!tls.enable_sni);
        assert!(tls.enable_early_data);
        assert_eq!(tls.alpn_protocols, [b"tuic".to_vec(), b"h3".to_vec()]);
    }

    #[test]
    fn rejects_invalid_settings_before_dial() {
        setup_default_crypto_provider();
        for options in [
            QuicTlsOptions { alpn: vec![vec![]], ..Default::default() },
            QuicTlsOptions { alpn: vec![vec![0; 256]], ..Default::default() },
            QuicTlsOptions {
                fingerprint: Some("invalid"),
                skip_cert_verify: true,
                ..Default::default()
            },
            QuicTlsOptions { tls_cert: Some("missing key"), ..Default::default() },
        ] {
            assert_eq!(options.into_tls().unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }
}
