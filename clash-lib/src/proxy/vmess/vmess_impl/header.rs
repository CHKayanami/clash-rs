use aes::{
    Aes128,
    cipher::{BlockCipherEncrypt, KeyInit},
};
use aes_gcm::Aes128Gcm;
use bytes::BufMut;

use crate::common::{crypto::AeadCipherHelper, utils};

use super::kdf::{
    self, KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
};

const AEAD_TAG_LEN: usize = 16;

pub(crate) fn new_auth_id_cipher(cmd_key: &[u8; 16]) -> Aes128 {
    let pk = kdf::vmess_kdf_1_one_shot(
        cmd_key,
        KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY,
    );
    Aes128::new_from_slice(&pk[..16]).expect("valid 16-byte key")
}

fn create_auth_id(cipher: &Aes128, timestamp: u64) -> [u8; 16] {
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&timestamp.to_be_bytes());
    utils::rand_fill(&mut plain[8..12]);
    let zero = crc32fast::hash(&plain[..12]);
    plain[12..16].copy_from_slice(&zero.to_be_bytes());

    let mut block = aes::cipher::Block::<Aes128>::default();
    block.copy_from_slice(&plain);
    cipher.encrypt_block(&mut block);
    block.as_slice()[..16].try_into().unwrap()
}

pub(crate) fn seal_vmess_aead_header(
    key: &[u8; 16],
    auth_id_cipher: &Aes128,
    data: &[u8],
    timestamp: u64,
    out: &mut Vec<u8>,
) {
    let auth_id = create_auth_id(auth_id_cipher, timestamp);
    let mut connection_nonce = [0u8; 8];
    utils::rand_fill(&mut connection_nonce);

    let payload_header_length_aead_key = kdf::vmess_kdf_3_one_shot(
        key,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
        &auth_id,
        &connection_nonce,
    );
    let payload_header_length_aead_nonce = kdf::vmess_kdf_3_one_shot(
        key,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
        &auth_id,
        &connection_nonce,
    );
    let payload_header_aead_key = kdf::vmess_kdf_3_one_shot(
        key,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
        &auth_id,
        &connection_nonce,
    );
    let payload_header_aead_nonce = kdf::vmess_kdf_3_one_shot(
        key,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
        &auth_id,
        &connection_nonce,
    );

    let enc_len_size = 2 + AEAD_TAG_LEN;
    let enc_payload_size = data.len() + AEAD_TAG_LEN;
    out.clear();
    out.reserve_exact(
        auth_id.len() + enc_len_size + connection_nonce.len() + enc_payload_size,
    );

    out.put_slice(&auth_id);

    let len_start = out.len();
    out.put_u16(data.len() as u16);
    out.put_bytes(0, AEAD_TAG_LEN);
    let len_cipher = Aes128Gcm::new_with_slice(&payload_header_length_aead_key[..16]);
    len_cipher.encrypt_in_place_with_slice(
        &payload_header_length_aead_nonce[..12],
        &auth_id,
        &mut out[len_start..len_start + enc_len_size],
    );

    out.put_slice(&connection_nonce);

    let payload_start = out.len();
    out.put_slice(data);
    out.put_bytes(0, AEAD_TAG_LEN);
    let payload_cipher = Aes128Gcm::new_with_slice(&payload_header_aead_key[..16]);
    payload_cipher.encrypt_in_place_with_slice(
        &payload_header_aead_nonce[..12],
        &auth_id,
        &mut out[payload_start..payload_start + enc_payload_size],
    );
}

#[cfg(test)]
mod tests {
    use crate::{
        common::crypto,
        proxy::vmess::vmess_impl::kdf::{
            self, KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY,
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
        },
    };
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use bytes::{Buf, BufMut, BytesMut};

    #[test]
    fn test_create_auth_id() {
        let mut buf = BytesMut::new();
        buf.put_u64_ne(0);

        for _ in 0..4 {
            buf.put_u64_ne(0);
        }

        let zero = crc32fast::hash(buf.as_ref());
        assert_eq!(zero, 3924573617);
        buf.put_u32(zero);

        let cmd_key = "1234567890123456".as_bytes();

        let pk = kdf::vmess_kdf_1_one_shot(
            cmd_key,
            KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY,
        );
        let pk: [u8; 16] = pk[..16].try_into().unwrap(); // That's wired
        let cipher = aes::Aes128::new_from_slice(&pk).expect("valid key");
        let mut block = [0u8; 16];
        buf.copy_to_slice(&mut block);
        let mut block_arr = aes::cipher::Block::<aes::Aes128>::default();
        block_arr.copy_from_slice(&block);
        cipher.encrypt_block(&mut block_arr);
        let block: [u8; 16] = block_arr.as_slice()[..16].try_into().unwrap();
        assert_eq!(
            block.to_vec(),
            vec![
                55, 189, 144, 149, 192, 213, 241, 57, 37, 21, 179, 197, 135, 54, 86,
                79
            ]
        );
    }

    #[test]
    fn test_seal_vmess_header() {
        let key = "1234567890123456".as_bytes();
        let auth_id = [0u8; 16];
        let connection_nonce = [0u8; 8];
        let data = vec![0u8; 16];

        let payload_header_length_aead_key = &kdf::vmess_kdf_3_one_shot(
            key,
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
            &auth_id[..],
            &connection_nonce[..],
        )[..16];
        let payload_header_length_aead_nonce = &kdf::vmess_kdf_3_one_shot(
            key,
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
            &auth_id[..],
            &connection_nonce[..],
        )[..12];

        let header_len_encrypted = crypto::aes_gcm_encrypt(
            payload_header_length_aead_key,
            payload_header_length_aead_nonce,
            (data.len() as u16).to_be_bytes().as_ref(),
            Some(auth_id.as_ref()),
        )
        .unwrap();

        let payload_header_aead_key = &kdf::vmess_kdf_3_one_shot(
            key,
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
            &auth_id[..],
            &connection_nonce[..],
        )[..16];
        let payload_header_aead_nonce = &kdf::vmess_kdf_3_one_shot(
            key,
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
            &auth_id[..],
            &connection_nonce[..],
        )[..12];

        let payload_encrypted = crypto::aes_gcm_encrypt(
            payload_header_aead_key,
            payload_header_aead_nonce,
            &data,
            Some(auth_id.as_ref()),
        )
        .unwrap();

        let mut out = BytesMut::new();
        out.put_slice(&auth_id[..]);
        out.put_slice(&header_len_encrypted[..]);
        out.put_slice(connection_nonce.as_ref());
        out.put_slice(&payload_encrypted[..]);

        assert_eq!(
            out.freeze().to_vec(),
            [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 137, 101, 25, 33,
                23, 247, 66, 8, 94, 171, 181, 162, 176, 21, 19, 111, 34, 161, 0, 0,
                0, 0, 0, 0, 0, 0, 199, 22, 13, 123, 209, 206, 78, 166, 69, 198, 7,
                29, 224, 54, 214, 146, 73, 34, 66, 61, 10, 203, 144, 160, 81, 17,
                17, 191, 39, 197, 163, 246
            ]
        );
    }

    #[test]
    fn seal_vmess_aead_header_roundtrip_decodes() {
        use aes::cipher::BlockCipherDecrypt;
        let cmd_key = *b"1234567890123456";
        let auth_cipher = super::new_auth_id_cipher(&cmd_key);
        let payload = b"vmess-aead-header-payload-test";
        let mut out = Vec::new();

        super::seal_vmess_aead_header(
            &cmd_key,
            &auth_cipher,
            payload,
            1_700_000_000,
            &mut out,
        );
        assert_eq!(out.len(), 16 + 2 + 16 + 8 + payload.len() + 16);

        let auth_id: [u8; 16] = out[..16].try_into().unwrap();
        let enc_len = &out[16..34];
        let conn_nonce = &out[34..42];
        let enc_payload = &out[42..];

        let mut block = aes::cipher::Block::<aes::Aes128>::default();
        block.copy_from_slice(&auth_id);
        auth_cipher.decrypt_block(&mut block);
        assert_eq!(
            u64::from_be_bytes(block[..8].try_into().unwrap()),
            1_700_000_000
        );
        assert_eq!(
            &block[12..16],
            &crc32fast::hash(&block[..12]).to_be_bytes()
        );

        let len_key = kdf::vmess_kdf_3_one_shot(
            &cmd_key,
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
            &auth_id,
            conn_nonce,
        );
        let len_iv = kdf::vmess_kdf_3_one_shot(
            &cmd_key,
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
            &auth_id,
            conn_nonce,
        );
        let dec_len = crypto::aes_gcm_decrypt(
            &len_key[..16],
            &len_iv[..12],
            enc_len,
            Some(&auth_id),
        )
        .unwrap();
        assert_eq!(
            u16::from_be_bytes(dec_len[..2].try_into().unwrap()) as usize,
            payload.len()
        );

        let payload_key = kdf::vmess_kdf_3_one_shot(
            &cmd_key,
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
            &auth_id,
            conn_nonce,
        );
        let payload_iv = kdf::vmess_kdf_3_one_shot(
            &cmd_key,
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
            &auth_id,
            conn_nonce,
        );
        let dec_payload = crypto::aes_gcm_decrypt(
            &payload_key[..16],
            &payload_iv[..12],
            enc_payload,
            Some(&auth_id),
        )
        .unwrap();
        assert_eq!(dec_payload, payload);
    }
}
