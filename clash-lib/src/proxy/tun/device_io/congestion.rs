//! ENOBUFS can leave the descriptor writable. Limit retries until the next
//! successful write, so steady pressure cannot stall the whole batch.
use std::{io, time::Duration};
use tokio::time::sleep;

pub(super) fn full(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::ENOBUFS)
}

#[derive(Default)]
pub(super) struct Backoff(u8);

impl Backoff {
    pub(super) fn progress(&mut self) { self.0 = 0; }

    pub(super) fn available(&self) -> bool { self.0 < 2 }

    pub(super) async fn wait(&mut self) -> bool {
        if !self.available() { return false; }
        let delay = Duration::from_millis(1 << self.0);
        self.0 += 1;
        sleep(delay).await;
        true
    }
}

#[cfg(all(test, not(target_os = "linux")))]
mod tests {
    use std::future::ready;
    use super::*;
    use super::super::send_frames;
    use bytes::Bytes;

    #[tokio::test]
    async fn congestion_retries_only_current_frame_and_preserves_suffix() {
        for failures in [2, 3] {
            let packets = [Bytes::from_static(b"Ef"), Bytes::from_static(b"Eg"),
                Bytes::from_static(b"Eh")];
            let mut attempts = Vec::new();
            let mut left = failures;
            let mut tail_blocked = true;
            let result = send_frames(&packets, |header, _| {
                attempts.push(header[1]);
                if header[1] == b'g' && left > 0 {
                    left -= 1;
                    return ready(Err(io::Error::from_raw_os_error(libc::ENOBUFS)));
                }
                if failures == 2 && header[1] == b'h' && tail_blocked {
                    tail_blocked = false;
                    return ready(Err(io::Error::from_raw_os_error(libc::ENOBUFS)));
                }
                ready(Ok(header.len()))
            }).await;
            if failures == 2 {
                result.unwrap();
                assert_eq!(attempts, b"fggghh");
            } else {
                assert!(full(&result.unwrap_err()));
                assert_eq!(attempts, b"fgggh");
            }
        }
    }
}
