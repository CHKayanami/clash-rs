use std::{io, pin::Pin, task::{Context, Poll, ready}};
use tokio::io::AsyncWrite;

use crate::proxy::AnyStream;

#[derive(Default)]
pub(super) struct PendingWrite {
    pub bytes: Vec<u8>,
    pos: usize,
    deferred_error: Option<io::Error>,
}

impl PendingWrite {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, ..Self::default() }
    }

    pub fn drain(
        &mut self, inner: &mut AnyStream, cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(error) = self.deferred_error.take() {
            return Poll::Ready(Err(error));
        }
        while self.pos < self.bytes.len() {
            let remaining = &self.bytes[self.pos..];
            match ready!(Pin::new(&mut *inner).poll_write(cx, remaining)) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(n) => self.pos += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        self.pos = 0;
        self.bytes.clear();
        Poll::Ready(Ok(()))
    }

    // Once buffered, acknowledge the source bytes even if the inner write stalls.
    // Only draining an older frame can return Pending to a new caller.
    pub fn submit(
        &mut self, inner: &mut AnyStream, cx: &mut Context<'_>, accepted: usize,
    ) -> Poll<io::Result<usize>> {
        if let Poll::Ready(Err(error)) = self.drain(inner, cx) {
            // The frame may already be partially on the wire. Report the error
            // before accepting more bytes and keep the offset for a retry.
            self.deferred_error = Some(error);
        }
        Poll::Ready(Ok(accepted))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use tokio_test::io::Builder;

    #[tokio::test]
    async fn partial_write_error_never_replays_accepted_bytes() {
        for kind in [io::ErrorKind::Interrupted, io::ErrorKind::BrokenPipe] {
            let mock = Builder::new()
                .write(b"head")
                .write_error(kind.into())
                .write(b"body")
                .build();
            let mut inner = AnyStream::dynamic(mock);
            let mut pending = PendingWrite::new(b"headbody".to_vec());
            let n = poll_fn(|cx| pending.submit(&mut inner, cx, 4)).await.unwrap();
            assert_eq!(n, 4);
            if kind != io::ErrorKind::Interrupted {
                let error = poll_fn(|cx| pending.drain(&mut inner, cx)).await.unwrap_err();
                assert_eq!(error.kind(), kind);
            }
            poll_fn(|cx| pending.drain(&mut inner, cx)).await.unwrap();
            assert!(pending.bytes.is_empty());
        }
    }
}
