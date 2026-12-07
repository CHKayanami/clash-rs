use std::io;

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs::aead::{
    AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
#[cfg(not(feature = "aws-lc-rs"))]
use boring::aead::{AeadCtx, Algorithm};

pub(crate) const AEAD_TAG_SIZE: usize = 16;

#[derive(Clone, Copy)]
pub(crate) enum AeadAlgorithm {
    Aes128Gcm,
    ChaCha20Poly1305,
}

pub(crate) struct AeadKey {
    #[cfg(feature = "aws-lc-rs")]
    inner: LessSafeKey,
    #[cfg(not(feature = "aws-lc-rs"))]
    inner: AeadCtx,
}

impl AeadKey {
    pub(crate) fn new(algorithm: AeadAlgorithm, key: &[u8]) -> io::Result<Self> {
        #[cfg(feature = "aws-lc-rs")]
        let inner = {
            let algorithm = match algorithm {
                AeadAlgorithm::Aes128Gcm => &AES_128_GCM,
                AeadAlgorithm::ChaCha20Poly1305 => &CHACHA20_POLY1305,
            };
            LessSafeKey::new(UnboundKey::new(algorithm, key).map_err(|_| invalid_key())?)
        };
        #[cfg(not(feature = "aws-lc-rs"))]
        let inner = {
            let algorithm = match algorithm {
                AeadAlgorithm::Aes128Gcm => Algorithm::aes_128_gcm(),
                AeadAlgorithm::ChaCha20Poly1305 => Algorithm::chacha20_poly1305(),
            };
            AeadCtx::new_default_tag(&algorithm, key).map_err(|_| invalid_key())?
        };
        Ok(Self { inner })
    }

    /// Encrypts in place and writes the detached tag into the last 16 bytes.
    pub(crate) fn seal(&self, nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> io::Result<()> {
        let nonce = validate_nonce(nonce)?;
        let len = buffer.len().checked_sub(AEAD_TAG_SIZE).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "AEAD output buffer too small")
        })?;
        let (body, tag) = buffer.split_at_mut(len);
        #[cfg(feature = "aws-lc-rs")]
        let result = self.inner.seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(*nonce), Aad::from(aad), body,
        ).map(|written| tag.copy_from_slice(written.as_ref()));
        #[cfg(not(feature = "aws-lc-rs"))]
        let result = self.inner.seal_in_place(nonce, body, tag, aad).map(|_| ());
        result.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD encryption failed"))
    }

    /// Authenticates the trailing tag and returns the plaintext length.
    pub(crate) fn open(&self, nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> io::Result<usize> {
        let nonce = validate_nonce(nonce)?;
        let len = payload_len(buffer)?;
        #[cfg(feature = "aws-lc-rs")]
        let result = self.inner.open_in_place(
            Nonce::assume_unique_for_key(*nonce), Aad::from(aad), buffer,
        ).map(|_| len);
        #[cfg(not(feature = "aws-lc-rs"))]
        let result = {
            let (body, tag) = buffer.split_at_mut(len);
            self.inner.open_in_place(nonce, body, tag, aad).map(|_| len)
        };
        result.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD authentication failed"))
    }
}

fn invalid_key() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid AEAD key")
}

fn validate_nonce(nonce: &[u8]) -> io::Result<&[u8; 12]> {
    nonce.try_into().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid AEAD nonce length"))
}

fn payload_len(buffer: &[u8]) -> io::Result<usize> {
    buffer.len().checked_sub(AEAD_TAG_SIZE).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "truncated AEAD tag")
    })
}
