use super::prefetch::Step;

/// Borrow the first record in place. Only fragmented handshakes need storage
/// to remove intervening TLS record headers.
#[derive(Default)]
pub(super) struct TlsPrefix {
    cursor: usize,
    record_end: usize,
    fragments: Option<Vec<u8>>,
}

impl TlsPrefix {
    fn handshake<'a>(&'a self, data: &'a [u8]) -> &'a [u8] {
        self.fragments.as_deref().unwrap_or_else(|| {
            data.get(5..self.cursor).unwrap_or_default()
        })
    }

    pub(super) fn next(&mut self, data: &[u8]) -> Step {
        loop {
            if self.cursor == self.record_end {
                let start = self.cursor;
                let header = &data[start..];
                if header.first().is_some_and(|&b| b != 0x16)
                    || header.get(1).is_some_and(|&b| b != 0x03)
                {
                    // An Alert can interrupt a valid, fragmented ClientHello.
                    return if start == 0 { Step::Unsupported } else { Step::Done };
                }
                if header.len() < 5 { return Step::Read(start + 5); }
                if start > 0 && self.fragments.is_none() {
                    self.fragments = Some(data[5..start].to_vec());
                }
                self.cursor += 5;
                self.record_end = self.cursor
                    + usize::from(u16::from_be_bytes([header[3], header[4]]));
            }
            let end = self.record_end.min(data.len());
            if let Some(fragments) = &mut self.fragments {
                fragments.extend_from_slice(&data[self.cursor..end]);
            }
            self.cursor = end;
            let hello = self.handshake(data);
            if hello.first().is_some_and(|&kind| kind != 0x01) {
                return Step::Unsupported;
            }
            let required = client_hello_len(hello).unwrap_or(4);
            if hello.len() >= required { return Step::Done; }
            if self.cursor < self.record_end {
                return Step::Read(self.record_end.min(self.cursor + required - hello.len()));
            }
        }
    }

    pub(super) fn domain(&self, data: &[u8]) -> Option<String> {
        parse_client_hello_handshake(self.handshake(data))
    }
}

#[cfg(test)]
pub(super) fn parse_tls_sni(data: &[u8]) -> Option<String> {
    let mut prefix = TlsPrefix::default();
    prefix.next(data);
    prefix.domain(data)
}

pub(super) fn client_hello_len(data: &[u8]) -> Option<usize> {
    let [0x01, a, b, c, ..] = *data else { return None; };
    Some(4 + u32::from_be_bytes([0, a, b, c]) as usize)
}

/// Parse raw TLS Handshake ClientHello from TLS records or QUIC CRYPTO frames.
pub(super) fn parse_client_hello_handshake(data: &[u8]) -> Option<String> {
    let limit = data.len().min(client_hello_len(data)?);
    let mut pos = 4;

    // Client Version (2 bytes) + Random (32 bytes)
    if pos + 34 > limit {
        return None;
    }
    pos += 34;

    // Session ID length (1 byte) + Session ID
    if pos >= limit {
        return None;
    }
    let session_id_len = data[pos] as usize;
    pos += 1 + session_id_len;
    if pos > limit {
        return None;
    }

    // Cipher Suites length (2 bytes) + Cipher Suites
    if pos + 2 > limit {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;
    if pos > limit {
        return None;
    }

    // Compression Methods length (1 byte) + Compression Methods
    if pos >= limit {
        return None;
    }
    let compression_methods_len = data[pos] as usize;
    pos += 1 + compression_methods_len;
    if pos > limit {
        return None;
    }

    // Extensions length (2 bytes)
    if pos + 2 > limit {
        return None;
    }
    let extensions_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = limit.min(pos + extensions_len);

    // Iterate through TLS Extensions
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;

        if pos + ext_len > ext_end {
            break;
        }

        // Extension Type 0x0000 = server_name (SNI)
        if ext_type == 0x0000 {
            return parse_sni_extension(&data[pos..pos + ext_len]);
        }

        pos += ext_len;
    }

    None
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let mut pos = 2;
    let limit = data.len().min(2 + list_len);

    while pos + 3 <= limit {
        let name_type = data[pos];
        let name_len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;

        if pos + name_len > limit {
            break;
        }

        // NameType 0x00 = host_name
        if name_type == 0x00 {
            let host_bytes = &data[pos..pos + name_len];
            if let Ok(host) = std::str::from_utf8(host_bytes) {
                let trimmed = host.trim().trim_end_matches('.');
                let lower = trimmed.to_ascii_lowercase();
                if !lower.is_empty() && is_valid_hostname(&lower) {
                    return Some(lower);
                }
            }
        }

        pos += name_len;
    }

    None
}

/// Validate that a string looks like a valid hostname according to RFC 1035 / 1123.
pub fn is_valid_hostname(hostname: &str) -> bool {
    if hostname.is_empty() || hostname.len() > 253 {
        return false;
    }

    for label in hostname.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }

        let first = label.chars().next().unwrap_or('\0');
        let last = label.chars().last().unwrap_or('\0');

        if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
            return false;
        }

        for ch in label.chars() {
            if !ch.is_ascii_alphanumeric() && ch != '-' && ch != '_' {
                return false;
            }
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_sni_parsing() {
        // TLS 1.2 / 1.3 ClientHello with SNI = "example.com"
        #[rustfmt::skip]
        let sample = [
            0x16, 0x03, 0x01, 0x00, 0x43, // TLS Record Header (Handshake, TLS 1.0, len 67)
            0x01, 0x00, 0x00, 0x3f,       // ClientHello, len 63
            0x03, 0x03,                   // TLS 1.2
            // 32 bytes Random
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
            0x00,                         // Session ID len 0
            0x00, 0x02, 0x13, 0x01,       // Cipher Suites (len 2, TLS_AES_128_GCM_SHA256)
            0x01, 0x00,                   // Compression Methods (len 1, 0x00)
            0x00, 0x14,                   // Extensions length 20
            0x00, 0x00, 0x00, 0x10,       // Extension server_name (len 16)
            0x00, 0x0e,                   // ServerNameList len 14
            0x00, 0x00, 0x0b,             // HostName type 0, len 11
            b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm'
        ];

        let sni = parse_tls_sni(&sample);
        assert_eq!(sni, Some("example.com".to_string()));
    }

    #[test]
    fn test_non_tls() {
        let sample = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(parse_tls_sni(sample), None);
    }

    #[test]
    fn test_tls_sni_multi_record() {
        // TLS 1.2 / 1.3 ClientHello with SNI = "example.com" (total handshake payload = 67 bytes)
        #[rustfmt::skip]
        let handshake_payload = [
            0x01, 0x00, 0x00, 0x3f,       // ClientHello, len 63
            0x03, 0x03,                   // TLS 1.2
            // 32 bytes Random
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
            0x00,                         // Session ID len 0
            0x00, 0x02, 0x13, 0x01,       // Cipher Suites (len 2, TLS_AES_128_GCM_SHA256)
            0x01, 0x00,                   // Compression Methods (len 1, 0x00)
            0x00, 0x14,                   // Extensions length 20
            0x00, 0x00, 0x00, 0x10,       // Extension server_name (len 16)
            0x00, 0x0e,                   // ServerNameList len 14
            0x00, 0x00, 0x0b,             // HostName type 0, len 11
            b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm'
        ];

        // Split handshake across two TLS records (e.g. 25 bytes and 42 bytes)
        let split_pos = 25;
        let mut multi_record = Vec::new();

        // Record 1
        multi_record.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, split_pos as u8]);
        multi_record.extend_from_slice(&handshake_payload[..split_pos]);

        // Record 2
        let rem_len = handshake_payload.len() - split_pos;
        multi_record.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, rem_len as u8]);
        multi_record.extend_from_slice(&handshake_payload[split_pos..]);

        let sni = parse_tls_sni(&multi_record);
        assert_eq!(sni, Some("example.com".to_string()));
    }
}
