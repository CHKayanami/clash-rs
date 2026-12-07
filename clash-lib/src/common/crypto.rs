#[cfg(test)]
use anyhow::Result;

mod aead;
mod aes;

pub(crate) use aead::{AEAD_TAG_SIZE, AeadAlgorithm, AeadKey};
pub(crate) use aes::{AesBlockEncryptor, aes_cfb_decrypt, aes_cfb_encrypt};

#[cfg(test)]
pub(crate) fn aes_gcm_encrypt(
    key: &[u8], nonce: &[u8], plaintext: &[u8], associated_data: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut buffer = Vec::with_capacity(plaintext.len() + AEAD_TAG_SIZE);
    buffer.extend_from_slice(plaintext);
    buffer.resize(buffer.len() + AEAD_TAG_SIZE, 0);
    AeadKey::new(AeadAlgorithm::Aes128Gcm, key)?
        .seal(nonce, associated_data.unwrap_or_default(), &mut buffer)?;
    Ok(buffer)
}

#[cfg(test)]
pub(crate) fn aes_gcm_decrypt(
    key: &[u8], nonce: &[u8], ciphertext: &[u8], associated_data: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut buffer = ciphertext.to_vec();
    let len = AeadKey::new(AeadAlgorithm::Aes128Gcm, key)?
        .open(nonce, associated_data.unwrap_or_default(), &mut buffer)?;
    buffer.truncate(len);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use crate::common::utils::decode_hex;

    use super::{
        AEAD_TAG_SIZE, AeadAlgorithm, AeadKey, AesBlockEncryptor, aes_cfb_decrypt,
        aes_cfb_encrypt, aes_gcm_decrypt, aes_gcm_encrypt,
    };

    #[test]
    fn aes_cfb128_matches_nist_vector_with_partial_final_block() {
        let iv = decode_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let plain = decode_hex("6bc1bee22e409f96e93d7e117393172aae2d8a57").unwrap();
        let cases = [
            (
                "2b7e151628aed2a6abf7158809cf4f3c",
                "3b3fd92eb72dad20333449f8e83cfb4ac8a64537",
            ),
            (
                "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
                "cdc80d6fddf18cab34c25909c99a417467ce7f7f",
            ),
            (
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                "dc7e84bfda79164b7ecd8486985d386039ffed14",
            ),
        ];
        for (key, ciphertext) in cases {
            let key = decode_hex(key).unwrap();
            let mut actual = plain.clone();
            aes_cfb_encrypt(&key, &iv, &mut actual).unwrap();
            assert_eq!(actual, decode_hex(ciphertext).unwrap());
            aes_cfb_decrypt(&key, &iv, &mut actual).unwrap();
            assert_eq!(actual, plain);
        }
    }

    #[test]
    fn aes_block_matches_known_ciphertexts() {
        let key: Vec<u8> = (0..32).collect();
        let plain = decode_hex("00112233445566778899aabbccddeeff").unwrap();
        let cases = [
            (16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
            (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
            (32, "8ea2b7ca516745bfeafc49904b496089"),
        ];
        for (key_len, ciphertext) in cases {
            let cipher = AesBlockEncryptor::new(&key[..key_len]).unwrap();
            let mut block = <[u8; 16]>::try_from(plain.as_slice()).unwrap();
            cipher.encrypt_block(&mut block);
            assert_eq!(block.as_slice(), decode_hex(ciphertext).unwrap());
            cipher.decrypt_block(&mut block);
            assert_eq!(block.as_slice(), plain);
        }
    }

    #[test]
    fn aes_validates_key_and_iv_even_for_empty_cfb_payloads() {
        assert!(AesBlockEncryptor::new(&[0; 15]).is_err());
        for cfb in [aes_cfb_encrypt, aes_cfb_decrypt] {
            assert!(cfb(&[0; 15], &[0; 16], &mut []).is_err());
            assert!(cfb(&[0; 16], &[0; 15], &mut []).is_err());
            cfb(&[0; 16], &[0; 16], &mut []).unwrap();
        }
    }

    #[test]
    fn chacha20_poly1305_matches_rfc8439_vector() {
        let key: Vec<u8> = (0x80..=0x9f).collect();
        let nonce = decode_hex("070000004041424344454647").unwrap();
        let aad = decode_hex("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext = decode_hex(concat!(
            "4c616469657320616e642047656e746c656d656e206f662074686520636c617373",
            "206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c",
            "79206f6e652074697020666f7220746865206675747572652c2073756e73637265",
            "656e20776f756c642062652069742e",
        )).unwrap();
        let expected = decode_hex(concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36",
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc",
            "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691",
        )).unwrap();
        let cipher = AeadKey::new(AeadAlgorithm::ChaCha20Poly1305, &key).unwrap();
        let mut buffer = plaintext.clone();
        buffer.resize(buffer.len() + AEAD_TAG_SIZE, 0);
        cipher.seal(&nonce, &aad, &mut buffer).unwrap();
        assert_eq!(buffer, expected);
        let len = cipher.open(&nonce, &aad, &mut buffer).unwrap();
        assert_eq!(&buffer[..len], plaintext);
    }

    #[test]
    fn aead_rejects_invalid_key_nonce_and_short_buffers() {
        for (algorithm, key_len) in [
            (AeadAlgorithm::Aes128Gcm, 16),
            (AeadAlgorithm::ChaCha20Poly1305, 32),
        ] {
            let key = [0; 32];
            let error = AeadKey::new(algorithm, &key[..key_len - 1]).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            let cipher = AeadKey::new(algorithm, &key[..key_len]).unwrap();
            let mut buffer = [0; AEAD_TAG_SIZE];
            assert_eq!(
                cipher.seal(&[0; 11], &[], &mut buffer).unwrap_err().kind(),
                ErrorKind::InvalidInput,
            );
            assert_eq!(
                cipher.open(&[0; 11], &[], &mut buffer).unwrap_err().kind(),
                ErrorKind::InvalidInput,
            );
            let short = &mut buffer[..AEAD_TAG_SIZE - 1];
            let error = cipher.seal(&[0; 12], &[], short).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert_eq!(error.to_string(), "AEAD output buffer too small");
            let error = cipher.open(&[0; 12], &[], short).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
    }

    #[test]
    fn test_aes_gcm_seal_ok() {
        let key = "1234567890123456".as_bytes();
        let nonce = "456456456456".as_bytes(); // it has to be 12 bytes
        let data = "789".as_bytes();
        let ad = "abc".as_bytes();
        let encrypted = aes_gcm_encrypt(key, nonce, data, Some(ad)).expect("sealed");

        let decrypted =
            aes_gcm_decrypt(key, nonce, &encrypted, Some(ad)).expect("opened");
        assert_eq!(decrypted, data);
    }

    #[test]
    fn test_aes_gcm_seal_fail() {
        let key = "1234567890123456".as_bytes();
        let nonce = "456456456456".as_bytes(); // it has to be 12 bytes
        let data = "789".as_bytes();
        let ad = "abc".as_bytes();
        let encrypted = aes_gcm_encrypt(key, nonce, data, Some(ad)).expect("sealed");

        let key2 = "1234567890123457".as_bytes();
        let decrypted = aes_gcm_decrypt(key2, nonce, &encrypted, Some(ad));

        assert!(decrypted.is_err());
    }
}
