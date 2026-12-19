use std::{
    io::{self, IoSlice},
    mem,
    pin::Pin,
    task::{Context, Poll},
};
use futures::task::noop_waker;
use tokio::io::AsyncWrite;
use crate::crypto::CipherKind;
#[cfg(feature = "aead-cipher")]
use super::aead::EncryptedWriter as AeadEncryptedWriter;
#[cfg(feature = "aead-cipher-2022")]
use super::aead_2022::EncryptedWriter as Aead2022EncryptedWriter;
#[cfg(feature = "stream-cipher")]
use super::stream::EncryptedWriter as StreamEncryptedWriter;
#[cfg(feature = "aead-cipher-2022")]
use super::crypto_io::StreamType;

struct BackpressuredWriter {
    block_next: bool,
    bytes: Vec<u8>,
}

impl AsyncWrite for BackpressuredWriter {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if mem::take(&mut self.block_next) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.bytes.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn check_pending_write(mut write: impl FnMut(&mut Context<'_>, &mut BackpressuredWriter, &[u8]) -> Poll<io::Result<usize>>) {
    let mut output = BackpressuredWriter { block_next: false, bytes: Vec::new() };
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    // Exercise both the initial header/IV and subsequent packet states.
    for value in [42, 43] {
        output.block_next = true;
        let short = vec![value; 128];
        assert!(matches!(write(&mut cx, &mut output, &short), Poll::Ready(Ok(128))));
        output.block_next = true;
        // Cancel a blocked write, then supply a different, shorter buffer.
        assert!(write(&mut cx, &mut output, &[value; 4096]).is_pending());
        assert!(matches!(write(&mut cx, &mut output, b"x"), Poll::Ready(Ok(1))));
        assert!(matches!(write(&mut cx, &mut output, &[value; 4096]), Poll::Ready(Ok(4096))));
    }
}

#[cfg(feature = "aead-cipher-2022")]
#[test]
fn aead2022_pending_write_only_counts_current_input() {
    let mut writer = Aead2022EncryptedWriter::new(StreamType::Client,
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM, &[7; 16], &[9; 16]);
    check_pending_write(|cx, output, data| writer.poll_write_encrypted(cx, output, data));
}

#[cfg(feature = "aead-cipher")]
#[test]
fn aead_pending_write_only_counts_current_input() {
    let mut writer = AeadEncryptedWriter::new(CipherKind::AES_256_GCM, &[7; 32], &[9; 32]);
    check_pending_write(|cx, output, data| writer.poll_write_encrypted(cx, output, data));
}

#[cfg(feature = "stream-cipher")]
#[test]
fn stream_pending_write_only_counts_current_input() {
    let mut writer = StreamEncryptedWriter::new(CipherKind::AES_128_CTR, &[7; 16], &[9; 16]);
    check_pending_write(|cx, output, data| writer.poll_write_encrypted(cx, output, data).map_err(Into::into));
}

#[test]
fn vectored_records_match_contiguous_input_across_limits() {
    let payload: Vec<_> = (0..70000).map(|i| (i % 251) as u8).collect();
    let slices = [
        IoSlice::new(&payload[..9]),
        IoSlice::new(&[]),
        IoSlice::new(&payload[9..32769]),
        IoSlice::new(&payload[32769..]),
    ];
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    macro_rules! compare {
        ($writer:expr, $limit:expr) => {{
            let mut writer = $writer;
            let mut reference = $writer;
            let mut output = BackpressuredWriter { block_next: false, bytes: Vec::new() };
            // Consume the initial IV/salt and the timestamped 2022 request.
            for state in [&mut writer, &mut reference] {
                assert!(matches!(
                    state.poll_write_encrypted(&mut cx, &mut output, b"request"),
                    Poll::Ready(Ok(7))
                ));
            }
            output.bytes.clear();
            let expected = $limit;
            assert!(matches!(
                writer.poll_write_vectored(&mut cx, &mut output, &slices),
                Poll::Ready(Ok(n)) if n == expected
            ));
            let wire = mem::take(&mut output.bytes);
            assert!(matches!(
                reference.poll_write_encrypted(&mut cx, &mut output, &payload),
                Poll::Ready(Ok(n)) if n == expected
            ));
            assert_eq!(wire, output.bytes);
        }};
    }
    #[cfg(feature = "aead-cipher")]
    compare!(AeadEncryptedWriter::new(CipherKind::AES_256_GCM, &[7; 32], &[9; 32]), 65536);
    #[cfg(feature = "aead-cipher-2022")]
    compare!(Aead2022EncryptedWriter::new(StreamType::Client,
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM, &[7; 16], &[9; 16]), 65535);
    #[cfg(feature = "stream-cipher")]
    compare!(StreamEncryptedWriter::new(CipherKind::AES_128_CTR, &[7; 16], &[9; 16]), payload.len());
}

#[test]
fn partial_write_error_is_deferred_to_next_drain() {
    struct FailSecondWrite {
        calls: usize,
        bytes: Vec<u8>,
    }

    impl AsyncWrite for FailSecondWrite {
        fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.calls += 1;
            if self.calls == 1 {
                let n = buf.len().min(4);
                self.bytes.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            } else if self.calls == 2 {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe")))
            } else {
                self.bytes.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    macro_rules! check {
        ($writer:expr) => {{
            let mut writer = $writer;
            let mut output = FailSecondWrite { calls: 0, bytes: Vec::new() };
            assert!(matches!(
                writer.poll_write_encrypted(&mut cx, &mut output, b"payload"),
                Poll::Ready(Ok(7))
            ));
            assert_eq!(output.bytes.len(), 4);
            let err = match writer.poll_drain(&mut cx, &mut output) {
                Poll::Ready(Err(err)) => err,
                other => panic!("expected deferred error, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            assert!(matches!(writer.poll_drain(&mut cx, &mut output), Poll::Ready(Ok(()))));
            assert!(output.bytes.len() > 4);
        }};
    }
    #[cfg(feature = "aead-cipher")]
    check!(AeadEncryptedWriter::new(CipherKind::AES_256_GCM, &[7; 32], &[9; 32]));
    #[cfg(feature = "aead-cipher-2022")]
    check!(Aead2022EncryptedWriter::new(
        StreamType::Client,
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
        &[7; 16],
        &[9; 16],
    ));
    #[cfg(feature = "stream-cipher")]
    check!(StreamEncryptedWriter::new(CipherKind::AES_128_CTR, &[7; 16], &[9; 16]));
}
