use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::BytesMut;
use tokio::io::AsyncWrite;

// None also covers the initial IV/salt, which must wait for the first record.
#[derive(Default)]
pub(super) struct PendingWrite(Option<usize>);

impl PendingWrite {
    pub fn poll_drain<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut S,
        buffer: &mut BytesMut,
    ) -> Poll<io::Result<()>> {
        let Some(pos) = &mut self.0 else {
            return Poll::Ready(Ok(()));
        };
        while *pos < buffer.len() {
            let n = ready!(Pin::new(&mut *stream).poll_write(cx, &buffer[*pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            *pos += n;
        }
        buffer.clear();
        self.0 = None;
        Poll::Ready(Ok(()))
    }

    // Once encrypted, the plaintext belongs to us. Backpressure applies to
    // the next write or flush, never to the count returned for this input.
    pub fn submit<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut S,
        buffer: &mut BytesMut,
    ) -> io::Result<()> {
        self.0 = Some(0);
        if let Poll::Ready(result) = self.poll_drain(cx, stream, buffer) {
            result?;
        }
        Ok(())
    }
}
