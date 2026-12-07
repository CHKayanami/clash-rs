use std::{ffi::{c_int, c_uint}, mem::size_of};

use anyhow::{Result, anyhow, ensure};
use boring_sys::{
    AES_DECRYPT, AES_ENCRYPT, AES_KEY, AES_cfb128_encrypt, AES_encrypt,
    AES_set_encrypt_key, OPENSSL_cleanse,
};
#[cfg(test)]
use boring_sys::{AES_decrypt, AES_set_decrypt_key};

pub(crate) struct AesBlockEncryptor {
    encrypting: AesKeySchedule,
    #[cfg(test)]
    decrypting: AesKeySchedule,
}

impl AesBlockEncryptor {
    pub(crate) fn new(key: &[u8]) -> Result<Self> {
        Ok(Self {
            encrypting: AesKeySchedule::new(key, AES_set_encrypt_key)?,
            #[cfg(test)]
            decrypting: AesKeySchedule::new(key, AES_set_decrypt_key)?,
        })
    }

    pub(crate) fn encrypt_block(&self, block: &mut [u8; 16]) {
        let ptr = block.as_mut_ptr();
        // SAFETY: The initialized key schedule is read-only. AES_encrypt reads
        // and writes exactly 16 bytes and permits using the same pointer for both.
        unsafe { AES_encrypt(ptr.cast_const(), ptr, &self.encrypting.0) };
    }

    #[cfg(test)]
    pub(crate) fn decrypt_block(&self, block: &mut [u8; 16]) {
        let ptr = block.as_mut_ptr();
        // SAFETY: AES_decrypt has the same buffer contract as AES_encrypt,
        // and decrypting was initialized with AES_set_decrypt_key.
        unsafe { AES_decrypt(ptr.cast_const(), ptr, &self.decrypting.0) };
    }
}

struct AesKeySchedule(AES_KEY);

impl AesKeySchedule {
    fn new(
        key: &[u8],
        set_key: unsafe extern "C" fn(*const u8, c_uint, *mut AES_KEY) -> c_int,
    ) -> Result<Self> {
        ensure!(matches!(key.len(), 16 | 24 | 32), "invalid AES key length");
        let mut schedule = Self(AES_KEY::default());
        // SAFETY: Both BoringSSL setters read exactly key.len() bytes and write
        // to the owned AES_KEY. A failed setup still drops and wipes schedule.
        let result = unsafe {
            set_key(key.as_ptr(), (key.len() * 8) as c_uint, &mut schedule.0)
        };
        ensure!(result == 0, "invalid AES key");
        Ok(schedule)
    }
}

impl Drop for AesKeySchedule {
    fn drop(&mut self) {
        // SAFETY: The owned schedule is still live, writable and exclusively
        // borrowed. AES_KEY contains integers that may be overwritten with zeros.
        unsafe { OPENSSL_cleanse((&raw mut self.0).cast(), size_of::<AES_KEY>()) };
    }
}

pub(crate) fn aes_cfb_encrypt(key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<()> {
    aes_cfb(key, iv, data, AES_ENCRYPT)
}

pub(crate) fn aes_cfb_decrypt(key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<()> {
    aes_cfb(key, iv, data, AES_DECRYPT)
}

fn aes_cfb(key: &[u8], iv: &[u8], data: &mut [u8], direction: c_int) -> Result<()> {
    let mut iv = <[u8; 16]>::try_from(iv)
        .map_err(|_| anyhow!("invalid AES CFB IV length"))?;
    let schedule = AesKeySchedule::new(key, AES_set_encrypt_key)?;
    let len = data.len();
    if len == 0 {
        return Ok(());
    }
    let mut offset = 0;
    let ptr = data.as_mut_ptr();
    // SAFETY: CFB uses an encryption key schedule for both directions. BoringSSL
    // permits exact input/output overlap, writes only data.len() bytes, and
    // expects a writable 16-byte IV with an initial offset of zero.
    unsafe {
        AES_cfb128_encrypt(
            ptr.cast_const(), ptr, len, &schedule.0, iv.as_mut_ptr(),
            &mut offset, direction,
        );
    }
    Ok(())
}
