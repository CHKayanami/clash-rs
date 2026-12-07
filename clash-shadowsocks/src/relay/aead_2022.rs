use aws_lc_rs::cipher::{
    AES_128, AES_256, DecryptingKey, DecryptionContext, EncryptingKey,
    EncryptionContext, UnboundCipherKey,
};

use crate::crypto::CipherKind;

pub(super) fn aes_block_key(method: CipherKind, key: &[u8]) -> UnboundCipherKey {
    let algorithm = match method {
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM => &AES_128,
        CipherKind::AEAD2022_BLAKE3_AES_256_GCM => &AES_256,
        _ => unreachable!("{method} does not use an AES block header"),
    };
    UnboundCipherKey::new(algorithm, key).expect("valid AES header key length")
}

pub(super) fn encrypt_aes_block(key: &EncryptingKey, block: &mut [u8; 16]) {
    key.less_safe_encrypt(block, EncryptionContext::None)
        .expect("encrypting one AES header block");
}

pub(super) fn decrypt_aes_block(key: &DecryptingKey, block: &mut [u8; 16]) {
    key.decrypt(block, DecryptionContext::None)
        .expect("decrypting one AES header block");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_header_blocks_match_known_ciphertexts() {
        let key = *b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\
                    \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f";
        let plaintext = *b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff";
        let cases = [
            (
                CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
                *b"\x69\xc4\xe0\xd8\x6a\x7b\x04\x30\xd8\xcd\xb7\x80\x70\xb4\xc5\x5a",
            ),
            (
                CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
                *b"\x8e\xa2\xb7\xca\x51\x67\x45\xbf\xea\xfc\x49\x90\x4b\x49\x60\x89",
            ),
        ];

        for (method, ciphertext) in cases {
            let key = &key[..method.key_len()];
            let encrypting = EncryptingKey::ecb(aes_block_key(method, key)).unwrap();
            let decrypting = DecryptingKey::ecb(aes_block_key(method, key)).unwrap();
            let mut block = plaintext;
            encrypt_aes_block(&encrypting, &mut block);
            assert_eq!(block, ciphertext);
            decrypt_aes_block(&decrypting, &mut block);
            assert_eq!(block, plaintext);
        }
    }
}
