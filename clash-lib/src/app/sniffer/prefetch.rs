use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::common::io::SlideBuffer;
use super::{MAX_SNIFF_BUFFER_SIZE, http::HTTP_METHODS, tls::TlsPrefix};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    Read(usize),
    Done,
    Unsupported,
}

pub(super) struct Prefetch {
    tls_enabled: bool,
    http_enabled: bool,
    http_scan: usize,
    pub(super) tls: TlsPrefix,
}

impl Prefetch {
    pub(super) fn new(tls_enabled: bool, http_enabled: bool) -> Self {
        Self { tls_enabled, http_enabled, http_scan: 0, tls: TlsPrefix::default() }
    }

    /// Only a definite mismatch counts towards the TCP negative cache.
    pub(super) async fn read(
        &mut self, stream: &mut (impl AsyncRead + Unpin), buf: &mut SlideBuffer,
    ) -> io::Result<bool> {
        loop {
            let data = buf.as_slice();
            let required = match self.next(data) {
                Step::Read(len) => len,
                Step::Done => return Ok(false),
                Step::Unsupported => return Ok(true),
            };
            let want = (required - data.len()).min(buf.remaining_capacity());
            if want == 0 { return Ok(false); }
            let n = stream.read(&mut buf.write_slice()[..want]).await?;
            if n == 0 { return Ok(false); }
            buf.advance_write(n);
        }
    }

    fn next(&mut self, data: &[u8]) -> Step {
        if data.is_empty() { return Step::Read(1); }
        if data[0] == 0x16 {
            return if self.tls_enabled { self.tls.next(data) } else { Step::Unsupported };
        }
        if !self.http_enabled { return Step::Unsupported; }
        if !HTTP_METHODS.iter().any(|method| data.starts_with(method)) {
            return HTTP_METHODS.iter().filter(|method| method.starts_with(data))
                .map(|method| method.len()).min()
                .map_or(Step::Unsupported, Step::Read);
        }
        // Keep the three boundary bytes needed for a split CRLF CRLF marker.
        let remaining = &data[self.http_scan..];
        if remaining.windows(4).any(|part| part == b"\r\n\r\n")
            || remaining.windows(2).any(|part| part == b"\n\n")
        {
            return Step::Done;
        }
        self.http_scan = data.len().saturating_sub(3);
        Step::Read(MAX_SNIFF_BUFFER_SIZE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::sniffer::tests::build_multi_record_tls_client_hello;

    #[test]
    fn stops_when_the_enabled_protocol_cannot_match() {
        assert_eq!(Prefetch::new(true, false).next(b"G"), Step::Unsupported);
        assert_eq!(Prefetch::new(false, true).next(&[0x16]), Step::Unsupported);
        assert_eq!(Prefetch::new(true, true).next(b"SSH-"), Step::Unsupported);
        assert_eq!(Prefetch::new(true, true).next(b"GE"), Step::Read(4));
    }

    #[test]
    fn http_markers_split_across_reads() {
        for marker in [b"\r\n\r\n".as_slice(), b"\n\n"] {
            let mut state = Prefetch::new(false, true);
            let mut data = b"GET / HTTP/1.1\r\nHost: example.com".to_vec();
            assert_eq!(state.next(&data), Step::Read(MAX_SNIFF_BUFFER_SIZE));
            for (index, byte) in marker.iter().enumerate() {
                data.push(*byte);
                let required = state.next(&data);
                assert_eq!(required, if index + 1 == marker.len() {
                    Step::Done
                } else { Step::Read(MAX_SNIFF_BUFFER_SIZE) });
            }
        }
    }

    #[test]
    fn tls_records_and_handshake_header_can_be_split_at_every_byte() {
        for split in 0..=40 {
            let data = build_multi_record_tls_client_hello("example.com", split);
            let mut state = Prefetch::new(true, false);
            for length in 1..data.len() {
                assert!(matches!(state.next(&data[..length]), Step::Read(n) if n > length));
            }
            assert_eq!(state.next(&data), Step::Done);
            assert_eq!(state.tls.domain(&data).as_deref(), Some("example.com"));
        }
    }
}
