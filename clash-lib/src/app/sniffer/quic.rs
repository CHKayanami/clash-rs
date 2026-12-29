/// QUIC Initial packet decryptor and TLS 1.3 ClientHello SNI extractor.
/// Supports RFC 9000/9001 (QUIC v1), RFC 9369 (QUIC v2), and draft-29.
use std::ops::ControlFlow::{self, Break, Continue};

use super::tls::{client_hello_len, parse_client_hello_handshake};

pub const QUIC_VERSION_1: u32 = 0x00000001;
pub const QUIC_VERSION_2: u32 = 0x6b3343cf;
pub const QUIC_VERSION_2_DRAFT: u32 = 0x709a50c4;
pub const QUIC_VERSION_DRAFT29: u32 = 0xff00001d;

/// RFC 9001 §5.2 initial salt (QUIC v1)
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4,
    0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 §3.3 initial salt (QUIC v2)
const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e,
    0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];

/// draft-29 initial salt
const QUIC_DRAFT29_SALT: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c,
    0x3f, 0xe1, 0xce, 0x46, 0xb1, 0x35, 0xd4,
];

mod reassembly;
mod keys;
mod decrypt;

use reassembly::CryptoReassembly;
use keys::InitialKeys;

/// Retained only while the dispatcher is buffering an incomplete ClientHello.
#[derive(Default)]
pub(crate) struct QuicSniffer {
    keys: Option<InitialKeys>,
    crypto: CryptoReassembly,
}

impl QuicSniffer {
    pub(super) fn feed(&mut self, data: &[u8]) -> ControlFlow<Option<String>> {
        if !self.decrypt_initial_datagram(data) || self.crypto.is_overflowed() {
            return Break(None);
        }
        let hello = self.crypto.assembled();
        if let Some(domain) = parse_client_hello_handshake(hello) {
            return Break(Some(domain));
        }
        if hello.len() < 4 || client_hello_len(hello).is_some_and(|len| hello.len() < len) {
            return Continue(());
        }
        Break(None)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use boring::aead::{AeadCtx, Algorithm};
    use super::decrypt::read_varint;

    use crate::common::crypto::{AEAD_TAG_SIZE, AesBlockEncryptor};
    pub(crate) use crate::app::sniffer::tests::build_tls_client_hello;

    fn parse_quic_sni(data: &[u8]) -> Option<String> {
        QuicSniffer::default().feed(data).break_value().flatten()
    }

    pub(crate) fn v2_initial(offset: u16, crypto: &[u8]) -> Vec<u8> {
        let mut plaintext = vec![0x06];
        plaintext.extend_from_slice(&(offset | 0x4000).to_be_bytes());
        plaintext.extend_from_slice(&((crypto.len() as u16) | 0x4000).to_be_bytes());
        plaintext.extend_from_slice(crypto);
        v2_packet(plaintext)
    }

    // Encrypt with the independently published RFC 9369 Appendix A.1 keys.
    // This exercises v2 decryption without deriving the test keys with production code.
    fn v2_packet(mut plaintext: Vec<u8>) -> Vec<u8> {
        let key = [
            0x8b, 0x1a, 0x0b, 0xc1, 0x21, 0x28, 0x42, 0x90,
            0xa2, 0x9e, 0x09, 0x71, 0xb5, 0xcd, 0x04, 0x5d,
        ];
        let iv = [
            0x91, 0xf7, 0x3e, 0x23, 0x51, 0xd8,
            0xfa, 0x91, 0x66, 0x0e, 0x90, 0x9f,
        ];
        let hp_key = [
            0x45, 0xb9, 0x5e, 0x15, 0x23, 0x5d, 0x6f, 0x45,
            0xa6, 0xb1, 0x9c, 0xbc, 0xb0, 0x29, 0x4b, 0xa9,
        ];
        plaintext.resize(1162, 0);

        // DCID and packet number match the RFC keys and nonce.
        let mut packet = vec![
            0xd3, 0x6b, 0x33, 0x43, 0xcf, 0x08,
            0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08,
            0x00, 0x00, 0x44, 0x9e, 0x00, 0x00, 0x00, 0x02,
        ];
        let mut nonce = iv;
        nonce[11] ^= 2;
        let gcm = AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &key).unwrap();
        let mut tag = [0; AEAD_TAG_SIZE];
        gcm.seal_in_place(&nonce, &mut plaintext, &mut tag, &packet).unwrap();
        packet.extend_from_slice(&plaintext);
        packet.extend_from_slice(&tag);
        let mut mask = [0; 16];
        mask.copy_from_slice(&packet[22..38]);
        let cipher = AesBlockEncryptor::new(&hp_key).unwrap();
        cipher.encrypt_block(&mut mask);
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            packet[18 + i] ^= mask[1 + i];
        }
        packet
    }

    #[test]
    fn test_v2_initial_with_rfc9369_keys() {
        let hello = build_tls_client_hello("example.com");
        let packet = v2_initial(0, &hello[5..]);
        assert_eq!(parse_quic_sni(&packet), Some("example.com".to_string()));
    }

    #[test]
    fn split_handshake_header_in_either_order() {
        let hello = build_tls_client_hello("example.com");
        let hello = &hello[5..];
        for split in 1..=3 {
            for tail_first in [false, true] {
                let mut sniffer = QuicSniffer::default();
                let head = v2_initial(0, &hello[..split]);
                let tail = v2_initial(split as u16, &hello[split..]);
                let (first, second) = if tail_first {
                    (tail, head)
                } else {
                    (head, tail)
                };
                assert_eq!(sniffer.feed(&first), Continue(()));
                assert_eq!(sniffer.feed(&second), Break(Some("example.com".into())));
            }
        }
    }

    #[test]
    fn test_crypto_reassembly_shorter_retransmission() {
        let mut reassembly = CryptoReassembly::default();
        reassembly.insert(4, b"efghijkl");
        reassembly.insert(4, b"efgh");
        reassembly.insert(0, b"abcd");
        assert_eq!(reassembly.assembled(), b"abcdefghijkl");

        // A longer retransmission must still extend the buffered fragment.
        let mut reassembly = CryptoReassembly::default();
        reassembly.insert(4, b"efgh");
        reassembly.insert(4, b"efghijkl");
        reassembly.insert(0, b"abcd");
        assert_eq!(reassembly.assembled(), b"abcdefghijkl");
    }

    #[test]
    fn intervening_packets_only_keep_an_existing_reassembly_alive() {
        let hello = build_tls_client_hello("example.com");
        let head = v2_initial(0, &hello[5..8]);
        let tail = v2_initial(3, &hello[8..]);
        let mut early_data = head.clone();
        early_data[0] = 0xe0; // v2 0-RTT, same DCID
        for packet in [early_data, v2_packet(vec![1]), v2_packet(vec![0])] {
            assert_eq!(QuicSniffer::default().feed(&packet), Break(None));
            let mut state = QuicSniffer::default();
            assert_eq!(state.feed(&head), Continue(()));
            assert_eq!(state.feed(&packet), Continue(()));
            assert_eq!(state.feed(&tail), Break(Some("example.com".into())));
        }
    }

    #[test]
    fn different_connection_discards_partial_handshake() {
        let mut sniffer = QuicSniffer::default();
        let hello = build_tls_client_hello("example.com");
        let head = v2_initial(0, &hello[5..8]);
        assert_eq!(sniffer.feed(&head), Continue(()));
        let mut tail = v2_initial(3, &hello[8..]);
        tail[6] ^= 1;
        assert_eq!(sniffer.feed(&tail), Break(None));
        assert!(sniffer.crypto.assembled().is_empty());
    }

    #[test]
    fn coalesced_initials_share_only_the_same_identity() {
        let hello = build_tls_client_hello("example.com");
        let mut packet = v2_initial(0, &hello[5..8]);
        let split = packet.len();
        packet.extend(v2_initial(3, &hello[8..]));
        assert_eq!(parse_quic_sni(&packet), Some("example.com".into()));
        packet[split + 6] ^= 1;
        assert_eq!(QuicSniffer::default().feed(&packet), Continue(()));
    }

    #[test]
    fn test_varint_parsing() {
        assert_eq!(read_varint(&[0x25]), Some((37, 1)));
        assert_eq!(read_varint(&[0x7b, 0xbd]), Some((15293, 2)));
        assert_eq!(read_varint(&[0x9d, 0x7f, 0x3e, 0x7d]), Some((494878333, 4)));
    }

    #[test]
    fn test_non_quic_packet() {
        let data = [0u8; 50];
        assert_eq!(parse_quic_sni(&data), None);
    }

    #[test]
    fn test_crypto_reassembly_out_of_order() {
        let mut reassembly = CryptoReassembly::default();
        let part1 = b"Hello, ";
        let part2 = b"World!";
        reassembly.insert(7, part2);
        assert_eq!(reassembly.assembled(), b"");
        reassembly.insert(0, part1);
        assert_eq!(reassembly.assembled(), b"Hello, World!");
    }

    #[test]
    fn test_rfc9001_appendix_a2_vector() {
        // RFC 9001 Appendix A.2 standard vector: Client Initial packet with DCID 0x8394c8f03e515708
        // Server Name inside ClientHello is "example.com"
        let hex = "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c2084dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f89937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009ddc324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450efc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e72404790a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd46840647e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934";
        let mut packet = Vec::new();
        for i in (0..hex.len()).step_by(2) {
            packet.push(u8::from_str_radix(&hex[i..i + 2], 16).unwrap());
        }

        let parsed = parse_quic_sni(&packet);
        assert_eq!(parsed, Some("example.com".to_string()));
    }
}
