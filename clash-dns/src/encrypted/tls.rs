use std::{fs, io, sync::Arc};
use rustls::{ServerConfig, crypto::CryptoProvider, pki_types::{CertificateDer, PrivateKeyDer}};
use crate::DNSError;

pub(super) fn crypto_provider() -> Arc<CryptoProvider> {
    if let Some(provider) = CryptoProvider::get_default() {
        return provider.clone();
    }
    #[cfg(feature = "aws-lc-rs")]
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    #[expect(deprecated, reason = "explicit ring builds lack post-quantum support")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    CryptoProvider::get_default().expect("DNS requires a TLS provider").clone()
}

fn pem(value: &str) -> io::Result<Vec<u8>> {
    if value.contains("-----BEGIN") {
        Ok(value.as_bytes().to_vec())
    } else {
        fs::read(value).map_err(|error| io::Error::new(error.kind(),
            format!("failed to read DNS certificate/key file '{value}': {error}")))
    }
}

pub(super) fn config(
    certificate: Option<&str>, key: Option<&str>, alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>, DNSError> {
    let (Some(certificate), Some(key)) = (certificate, key) else {
        return Err(DNSError::Configuration("certificate and private key are required".into()));
    };
    let cert_pem = pem(certificate)?;
    let key_pem = pem(key)?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_pem.as_slice())
        .collect::<Result<_, _>>()?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_pem.as_slice())?
        .ok_or_else(|| DNSError::Configuration("DNS private key is missing or invalid".into()))?;
    let mut config = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| DNSError::Configuration(format!("DNS TLS versions: {error}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|error| DNSError::Configuration(format!("DNS TLS configuration: {error}")))?;
    config.alpn_protocols = alpn.iter().map(|value| value.to_vec()).collect();
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}
