use std::io;

use crate::common::crypto::{AEAD_TAG_SIZE, AeadKey};

pub(crate) struct AeadCipher {
    key: AeadKey,
    nonce: [u8; 12],
    count: u32,
}

impl AeadCipher {
    pub fn new(iv: &[u8; 16], key: AeadKey) -> Self {
        let mut nonce = [0u8; 12];
        nonce[2..12].copy_from_slice(&iv[2..12]);
        Self {
            key,
            nonce,
            count: 0,
        }
    }

    pub fn overhead_len(&self) -> usize {
        AEAD_TAG_SIZE
    }

    pub fn decrypt_inplace(&mut self, buf: &mut [u8]) -> io::Result<()> {
        if buf.len() < AEAD_TAG_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess AEAD chunk is shorter than its authentication tag",
            ));
        }
        let count = self.next_count()?;
        self.nonce[..2].copy_from_slice(&count.to_be_bytes());
        self.key.open(&self.nonce, &[], buf).map(|_| ())
    }

    pub fn encrypt_inplace(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let count = self.next_count()?;
        self.nonce[..2].copy_from_slice(&count.to_be_bytes());
        self.key.seal(&self.nonce, &[], buf)
    }

    pub(super) fn remaining_nonces(&self) -> std::io::Result<usize> {
        Ok(usize::from(u16::MAX - self.current_count()?) + 1)
    }

    fn current_count(&self) -> std::io::Result<u16> {
        u16::try_from(self.count).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "VMess AEAD chunk counter exhausted",
            )
        })
    }

    fn next_count(&mut self) -> std::io::Result<u16> {
        let count = self.current_count()?;
        self.count += 1;
        Ok(count)
    }

    #[cfg(test)]
    pub(super) fn use_final_nonce(&mut self) {
        self.count = u32::from(u16::MAX);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::crypto::AeadAlgorithm;

    fn cipher() -> AeadCipher {
        AeadCipher::new(
            &[0; 16],
            AeadKey::new(AeadAlgorithm::Aes128Gcm, &[0; 16]).unwrap(),
        )
    }

    #[test]
    fn rejects_short_aead_chunk() {
        let mut cipher = cipher();
        let err = cipher.decrypt_inplace(&mut [0; 15]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(cipher.count, 0);
    }

    #[test]
    fn refuses_to_reuse_aead_nonce() {
        let mut cipher = cipher();
        cipher.count = u16::MAX as u32;
        cipher.encrypt_inplace(&mut [0; 16]).unwrap();
        let err = cipher.encrypt_inplace(&mut [0; 16]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(cipher.count, u16::MAX as u32 + 1);
    }
}
