//! Frame encoding, retained writes and transport flush/shutdown.

use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};
use futures::ready;
use tokio::io::AsyncWrite;
use super::EncryptionStream;
use super::super::{FRAME_HEADER_LEN, MAX_FRAME_PLAINTEXT, MAX_NONCE, TAG_LEN};
use super::super::crypto::{StreamAead, encode_length};

impl EncryptionStream {
    fn frame(&mut self, plaintext: &[u8]) -> io::Result<usize> {
        let plaintext_len = plaintext.len().min(MAX_FRAME_PLAINTEXT);
        let mut header = [23, 3, 3, 0, 0];
        header[3..].copy_from_slice(&encode_length(plaintext_len + TAG_LEN));
        let send = self.send.as_mut().expect("send AEAD initialized");
        let rekey = send.nonce == MAX_NONCE;
        if let Some(prewrite) = self.prewrite.take() {
            self.write_wire = prewrite;
        }
        let frame_start = self.write_wire.len();
        self.write_wire.reserve(FRAME_HEADER_LEN + plaintext_len + TAG_LEN);
        self.write_wire.extend_from_slice(&header);
        send.seal(
            &plaintext[..plaintext_len], &header, &mut self.write_wire,
        )?;
        if rekey {
            self.send = Some(StreamAead::new(
                &self.write_wire[frame_start..], &self.united_key, self.use_aes,
            ).map_err(io::Error::other)?);
        }
        if let Some(xor) = self.send_xor.as_mut() {
            xor.apply(&mut self.write_wire[frame_start..frame_start + FRAME_HEADER_LEN]);
        }
        Ok(plaintext_len)
    }

    pub(super) fn poll_drain_pending(
        &mut self, cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_wire.len() {
            let remaining = &self.write_wire[self.write_offset..];
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, remaining))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_offset += n;
        }
        self.write_wire.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }

    // The wire buffer owns this input even if the transport stalls.
    pub(super) fn accept_buffered(
        &mut self, cx: &mut Context<'_>, consumed: usize,
    ) -> Poll<io::Result<usize>> {
        if let Poll::Ready(Err(error)) = self.poll_drain_pending(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(consumed))
    }

    pub(super) fn poll_write_inner(
        &mut self,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.direct_write || self.vision.as_ref().is_some_and(|opts| opts.write_direct()) {
            return self.poll_direct_write(cx, input);
        }
        ready!(self.poll_drain_pending(cx))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let consumed = self.frame(input)?;
        self.accept_buffered(cx, consumed)
    }

    pub(super) fn poll_write_vectored_inner(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.can_write_vectored() {
            return Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        }
        let first = bufs
            .iter()
            .find(|slice| !slice.is_empty())
            .map_or(&[][..], |slice| &**slice);
        self.poll_write_inner(cx, first)
    }

    pub(super) fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_pending(cx))?;
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(poll, Poll::Ready(Ok(()))) {
            self.try_release_direct_write_codec();
        }
        poll
    }

    pub(super) fn poll_shutdown_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_pending(cx))?;
        let poll = Pin::new(&mut self.inner).poll_shutdown(cx);
        if matches!(poll, Poll::Ready(Ok(()))) {
            self.try_release_direct_write_codec();
        }
        poll
    }
}
