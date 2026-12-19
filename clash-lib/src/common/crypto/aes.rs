use anyhow::{Result, anyhow};
use aws_lc_rs::cipher::{
    AES_128, AES_192, AES_256, DecryptingKey, DecryptionContext, EncryptingKey,
    EncryptionContext, UnboundCipherKey,
};

pub(crate) struct AesBlockEncryptor {
    encrypting: EncryptingKey,
    #[cfg(test)]
    decrypting: DecryptingKey,
}

impl AesBlockEncryptor {
    pub(crate) fn new(key: &[u8]) -> Result<Self> {
        Ok(Self {
            encrypting: EncryptingKey::ecb(unbound_key(key)?)?,
            #[cfg(test)]
            decrypting: DecryptingKey::ecb(unbound_key(key)?)?,
        })
    }

    pub(crate) fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.encrypting.less_safe_encrypt(block, EncryptionContext::None)
            .expect("encrypting one AES block");
    }

    #[cfg(test)]
    pub(crate) fn decrypt_block(&self, block: &mut [u8; 16]) {
        self.decrypting.decrypt(block, DecryptionContext::None)
            .expect("decrypting one AES block");
    }
}

fn unbound_key(key: &[u8]) -> Result<UnboundCipherKey> {
    let algorithm = match key.len() {
        16 => &AES_128,
        24 => &AES_192,
        32 => &AES_256,
        _ => return Err(anyhow!("invalid AES key length")),
    };
    Ok(UnboundCipherKey::new(algorithm, key)?)
}

pub(crate) fn aes_cfb_encrypt(key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<()> {
    let iv = iv.try_into().map_err(|_| anyhow!("invalid AES CFB IV length"))?;
    EncryptingKey::cfb128(unbound_key(key)?)?
        .less_safe_encrypt(data, EncryptionContext::Iv128(iv))?;
    Ok(())
}

pub(crate) fn aes_cfb_decrypt(key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<()> {
    let iv = iv.try_into().map_err(|_| anyhow!("invalid AES CFB IV length"))?;
    DecryptingKey::cfb128(unbound_key(key)?)?
        .decrypt(data, DecryptionContext::Iv128(iv))?;
    Ok(())
}
