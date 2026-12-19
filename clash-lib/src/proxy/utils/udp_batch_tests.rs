use super::*;
use futures::future::poll_fn;
use tokio::time::{Duration, timeout};

#[tokio::test]
async fn batches_preserve_headers_payloads_empty_datagrams_and_ipv6() {
    timeout(Duration::from_secs(3), async {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let sender = UdpSocket::bind(bind).await.unwrap();
            let receiver = UdpSocket::bind(bind).await.unwrap();
            let destination = receiver.local_addr().unwrap();
            let packets = [
                DatagramSlice { header: b"head:", payload: b"one", destination },
                DatagramSlice { header: b"", payload: b"", destination },
                DatagramSlice { header: b"head:", payload: b"two", destination },
            ];
            let mut sent = 0;
            while sent < packets.len() {
                let result = poll_fn(|cx| poll_send_batch(&sender, destination.is_ipv6(), cx, &packets[sent..])).await;
                assert!(result.error.is_none());
                assert!(result.sent > 0);
                sent += result.sent;
            }
            let mut buffer = [0; 32];
            for expected in [b"head:one".as_slice(), b"".as_slice(), b"head:two".as_slice()] {
                let (len, source) = receiver.recv_from(&mut buffer).await.unwrap();
                assert_eq!(source, sender.local_addr().unwrap());
                assert_eq!(&buffer[..len], expected);
            }
        }
    }).await.unwrap();
}

#[tokio::test]
async fn send_error_keeps_successful_prefix_and_retryable_suffix() {
    timeout(Duration::from_secs(3), async {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = receiver.local_addr().unwrap();
        let oversized = vec![0; 70_000];
        let packets = [
            DatagramSlice { header: b"", payload: b"first", destination },
            DatagramSlice { header: b"", payload: &oversized, destination },
            DatagramSlice { header: b"", payload: b"last", destination },
        ];
        let result = poll_fn(|cx| poll_send_batch(&sender, false, cx, &packets)).await;
        assert_eq!(result.sent, 1);
        assert!(result.error.is_none());
        let result = poll_fn(|cx| poll_send_batch(&sender, false, cx, &packets[1..])).await;
        assert_eq!(result.sent, 0);
        assert!(result.error.is_some());
        let result = poll_fn(|cx| poll_send_batch(&sender, false, cx, &packets[2..])).await;
        assert_eq!(result.sent, 1);
        assert!(result.error.is_none());
        let mut buffer = [0; 32];
        for expected in [b"first".as_slice(), b"last".as_slice()] {
            let len = receiver.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..len], expected);
        }
        assert!(receiver.try_recv(&mut buffer).is_err());
    }).await.unwrap();
}

#[cfg(feature = "shadowsocks")]
#[tokio::test]
async fn try_send_batch_reports_non_would_block_error_after_sent_prefix() {
    timeout(Duration::from_secs(3), async {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = receiver.local_addr().unwrap();
        let oversized = vec![0; 70_000];
        let packets = [
            DatagramSlice { header: b"", payload: b"first", destination },
            DatagramSlice { header: b"", payload: &oversized, destination },
            DatagramSlice { header: b"", payload: b"last", destination },
        ];
        sender.writable().await.unwrap();
        let result = try_send_batch(&sender, false, &packets).unwrap();
        assert_eq!(result.sent, 1);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            assert!(result.error.is_some());
            let err_result = try_send_batch(&sender, false, &packets[1..]).unwrap();
            assert_eq!(err_result.sent, 0);
            assert!(err_result.error.is_some());
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            assert!(result.error.is_none());
            assert!(try_send_batch(&sender, false, &packets[1..]).is_err());
        }
        let tail = try_send_batch(&sender, false, &packets[2..]).unwrap();
        assert_eq!(tail.sent, 1);
        assert!(tail.error.is_none());

        let mut buffer = [0; 32];
        for expected in [b"first".as_slice(), b"last".as_slice()] {
            let len = receiver.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..len], expected);
        }
        assert!(receiver.try_recv(&mut buffer).is_err());
    }).await.unwrap();
}
