use super::{CryptoReassembly, QuicSniffer, keys::{InitialId, InitialKeys}};

impl QuicSniffer {
    /// Coalesced Initial packets must belong to the same connection.
    pub(super) fn decrypt_initial_datagram(&mut self, data: &[u8]) -> bool {
        let pending = self.keys.is_some();
        let mut usable = false;
        let mut offset = 0;
        while offset < data.len() {
            let remaining = &data[offset..];
            let Some((id, initial)) = InitialId::long_header(remaining) else { break; };
            if self.keys.as_ref().is_some_and(|keys| keys.id != id) {
                if offset == 0 {
                    *self = Self::default();
                    return false;
                }
                break;
            }
            // A matching 0-RTT or Handshake packet can interrupt a split hello.
            // Only an existing reassembly may wait for another Initial.
            if !initial { return usable || pending; }
            let first_byte = remaining[0];
            let mut pos = 6 + usize::from(remaining[5]);

            // SCID
            if pos >= remaining.len() {
                break;
            }
            let scil = remaining[pos] as usize;
            pos += 1;
            if scil > 20 || pos + scil > remaining.len() {
                break;
            }
            pos += scil;

            // Token
            let Some((token_len, varint_len)) = read_varint(&remaining[pos..]) else {
                break;
            };
            pos += varint_len;
            if token_len > (remaining.len() - pos) as u64 {
                break;
            }
            pos += token_len as usize;

            // Payload Length (Packet Number + AEAD payload + Tag)
            let Some((payload_len, varint_len)) = read_varint(&remaining[pos..]) else {
                break;
            };
            pos += varint_len;
            let pn_offset = pos;
            if payload_len < 4 + 16 || payload_len > (remaining.len() - pos) as u64 {
                break;
            }
            let total_len = pn_offset + payload_len as usize;

            let keys = self.keys.get_or_insert_with(|| InitialKeys::new(id));

            // The payload bound above covers the longest packet number and sample.
            let sample_offset = pn_offset + 4;
            let sample = &remaining[sample_offset..sample_offset + 16];

            let mut mask = [0u8; 16];
            mask.copy_from_slice(sample);
            keys.hp.encrypt_block(&mut mask);

            let unmasked_first_byte = first_byte ^ (mask[0] & 0x0f);
            let pn_len = ((unmasked_first_byte & 0x03) + 1) as usize;

            let mut pn_bytes = [0u8; 4];
            for i in 0..pn_len {
                pn_bytes[i] = remaining[pn_offset + i] ^ mask[1 + i];
            }

            // Prepare AAD & Nonce
            let mut aad = remaining[..pn_offset + pn_len].to_vec();
            aad[0] = unmasked_first_byte;
            for i in 0..pn_len {
                aad[pn_offset + i] = pn_bytes[i];
            }

            let mut nonce_bytes = keys.iv;
            for i in 0..pn_len {
                nonce_bytes[12 - pn_len + i] ^= pn_bytes[i];
            }

            // Decrypt AES-128-GCM payload
            let mut payload = remaining[pn_offset + pn_len..total_len].to_vec();
            if let Ok(plaintext_len) = keys.gcm.open(&nonce_bytes, &aad, &mut payload) {
                let crypto = collect_crypto_frames(&payload[..plaintext_len], &mut self.crypto);
                usable |= crypto || pending;
            }

            offset += total_len;
        }

        usable
    }
}

/// Collect CRYPTO frames from decrypted QUIC payload.
fn collect_crypto_frames(data: &[u8], crypto: &mut CryptoReassembly) -> bool {
    let mut found = false;
    let mut pos = 0;
    while pos < data.len() {
        let Some((frame_type, varint_len)) = read_varint(&data[pos..]) else {
            break;
        };
        pos += varint_len;

        match frame_type {
            0x00 => {
                // PADDING
                while pos < data.len() && data[pos] == 0 {
                    pos += 1;
                }
            }
            0x01 => {
                // PING
            }
            0x02 | 0x03 => {
                // ACK frame
                let Some((_, l1)) = read_varint(&data[pos..]) else {
                    break;
                };
                pos += l1;
                let Some((_, l2)) = read_varint(&data[pos..]) else {
                    break;
                };
                pos += l2;
                let Some((range_count, l3)) = read_varint(&data[pos..]) else {
                    break;
                };
                pos += l3;
                let Some((_, l4)) = read_varint(&data[pos..]) else {
                    break;
                };
                pos += l4;
                for _ in 0..range_count {
                    let Some((_, l5)) = read_varint(&data[pos..]) else {
                        return found;
                    };
                    pos += l5;
                    let Some((_, l6)) = read_varint(&data[pos..]) else {
                        return found;
                    };
                    pos += l6;
                }
                if frame_type == 0x03 {
                    // ECN
                    for _ in 0..3 {
                        let Some((_, l)) = read_varint(&data[pos..]) else {
                            return found;
                        };
                        pos += l;
                    }
                }
            }
            0x06 => {
                // CRYPTO frame: offset (varint), length (varint), data
                let Some((offset, var_len1)) = read_varint(&data[pos..]) else {
                    break;
                };
                pos += var_len1;
                let Some((crypto_len, var_len2)) = read_varint(&data[pos..]) else {
                    break;
                };
                pos += var_len2;

                if crypto_len > (data.len() - pos) as u64 {
                    break;
                }
                let crypto_len = crypto_len as usize;

                let crypto_data = &data[pos..pos + crypto_len];
                crypto.insert(offset, crypto_data);
                found = true;
                pos += crypto_len;
            }
            0x1c | 0x1d => {
                // CONNECTION_CLOSE
                let Some((_, l1)) = read_varint(&data[pos..]) else {
                    break;
                };
                pos += l1;
                if frame_type == 0x1c {
                    let Some((_, l2)) = read_varint(&data[pos..]) else {
                        break;
                    };
                    pos += l2;
                }
                let Some((reason_len, l3)) = read_varint(&data[pos..]) else {
                    break;
                };
                pos += l3;
                if reason_len > (data.len() - pos) as u64 { break; }
                pos += reason_len as usize;
            }
            _ => {
                // Unknown frame in Initial packet
                break;
            }
        }
    }
    found
}

pub(super) fn read_varint(data: &[u8]) -> Option<(u64, usize)> {
    if data.is_empty() {
        return None;
    }
    let first = data[0];
    let prefix = (first & 0xc0) >> 6;
    match prefix {
        0 => Some((first as u64, 1)),
        1 => {
            if data.len() < 2 {
                return None;
            }
            let val = (((first & 0x3f) as u64) << 8) | (data[1] as u64);
            Some((val, 2))
        }
        2 => {
            if data.len() < 4 {
                return None;
            }
            let val = (((first & 0x3f) as u64) << 24)
                | ((data[1] as u64) << 16)
                | ((data[2] as u64) << 8)
                | (data[3] as u64);
            Some((val, 4))
        }
        3 => {
            if data.len() < 8 {
                return None;
            }
            let val = (((first & 0x3f) as u64) << 56)
                | ((data[1] as u64) << 48)
                | ((data[2] as u64) << 40)
                | ((data[3] as u64) << 32)
                | ((data[4] as u64) << 24)
                | ((data[5] as u64) << 16)
                | ((data[6] as u64) << 8)
                | (data[7] as u64);
            Some((val, 8))
        }
        _ => unreachable!(),
    }
}

