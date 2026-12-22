use std::time::Duration;

use tokio::net::TcpStream;

/// Handshake metrics captured immediately after a TCP `connect()` completes.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpConnectMetrics {
    pub rtt_ms: f64,
    pub retransmitted: bool,
}

/// Read handshake RTT and SYN retransmission status right after `connect()`.
///
/// On Linux, queries `getsockopt(IPPROTO_TCP, TCP_INFO)` for kernel microsecond
/// RTT and retransmission counters. On Android (where `libc::tcp_info` is not
/// defined in the locked `libc` crate) and all other platforms, falls back to
/// the userspace connect duration.
pub fn read_tcp_handshake_metrics(
    stream: &TcpStream,
    fallback_elapsed: Duration,
) -> TcpConnectMetrics {
    let fallback_ms = fallback_elapsed.as_secs_f64() * 1000.0;
    platform::read_metrics(stream, fallback_ms)
}

#[cfg(target_os = "linux")]
mod platform {
    use std::{mem::MaybeUninit, os::fd::AsRawFd};

    use tokio::net::TcpStream;

    use super::TcpConnectMetrics;

    pub(super) fn read_metrics(
        stream: &TcpStream,
        fallback_ms: f64,
    ) -> TcpConnectMetrics {
        let mut info = MaybeUninit::<libc::tcp_info>::zeroed();
        let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
        // SAFETY: `stream.as_raw_fd()` is a live TCP socket fd for the duration
        // of this call; `info` is properly aligned and zero-initialized with
        // exact byte length `len` matching `libc::tcp_info`.
        let ret = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                info.as_mut_ptr().cast::<libc::c_void>(),
                &mut len,
            )
        };
        if ret == 0 && (len as usize) >= std::mem::size_of::<libc::tcp_info>() {
            // SAFETY: `getsockopt` succeeded and populated `libc::tcp_info`.
            let info = unsafe { info.assume_init() };
            let retransmitted = info.tcpi_total_retrans > 0 || info.tcpi_retrans > 0;
            if info.tcpi_rtt > 0 {
                return TcpConnectMetrics {
                    rtt_ms: info.tcpi_rtt as f64 / 1000.0,
                    retransmitted,
                };
            }
            return TcpConnectMetrics {
                rtt_ms: fallback_ms,
                retransmitted,
            };
        }
        TcpConnectMetrics {
            rtt_ms: fallback_ms,
            retransmitted: false,
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use tokio::net::TcpStream;

    use super::TcpConnectMetrics;

    pub(super) fn read_metrics(
        _stream: &TcpStream,
        fallback_ms: f64,
    ) -> TcpConnectMetrics {
        TcpConnectMetrics {
            rtt_ms: fallback_ms,
            retransmitted: false,
        }
    }
}
