use bytes::BytesMut;
use std::{
    future::pending,
    io,
    pin::Pin,
    sync::Weak,
    task::{Context, Poll, ready},
};
use tokio::io::AsyncRead;
use tokio_util::{io::poll_read_buf, sync::ReusableBoxFuture};

use super::{AnyTlsClientSession, PollBudget};
use crate::proxy::anytls::types::FrameCodec;

pub(super) const MIN_READ_SPACE: usize = 4096;
const READ_CHUNK_SIZE: usize = 16 * 1024;

pub(super) struct ReadState {
    pub(super) buf: BytesMut,
    pub(super) epoch: u64,
    delivery: ReusableBoxFuture<'static, ()>,
    blocked: bool,
}

impl ReadState {
    pub(super) fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(READ_CHUNK_SIZE),
            epoch: 0,
            // The initial pending future is zero-sized. Only a full stream
            // queue needs a heap allocation, shared across subsequent stalls.
            delivery: ReusableBoxFuture::new(pending()),
            blocked: false,
        }
    }

    fn ensure_capacity(&mut self) {
        if let Some(len) = FrameCodec::peek_frame_len(&self.buf) {
            self.buf.reserve(len.saturating_sub(self.buf.len()).max(READ_CHUNK_SIZE));
        } else if self.buf.capacity() - self.buf.len() < MIN_READ_SPACE {
            self.buf.reserve(READ_CHUNK_SIZE);
        }
    }

    pub(super) fn poll<R: AsyncRead + Unpin>(
        &mut self,
        weak: &Weak<AnyTlsClientSession>,
        reader: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let mut budget = PollBudget::new();
        // Upgrade at most once per poll, and avoid it on write-only wakeups.
        let mut session = None;
        loop {
            if self.blocked {
                ready!(self.delivery.poll(cx));
                self.blocked = false;
            }
            ready!(budget.check(cx));
            if !self.buf.is_empty() {
                let Some(sess) = session.get_or_insert_with(|| weak.upgrade()).as_ref()
                else {
                    return Poll::Ready(Ok(()));
                };
                if let Some(frame) = FrameCodec::decode(&mut self.buf)? {
                    // Bytes were charged at the transport boundary.
                    budget.consume(0);
                    if let Some((tx, data)) = sess.handle_frame_sync(frame)? {
                        // Never cache a live Sender after delivery: it would
                        // prevent EOF when FIN removes the stream entry.
                        self.delivery.set(async move {
                            let _ = tx.send(data).await;
                        });
                        self.blocked = true;
                    }
                    continue;
                }
            }
            self.ensure_capacity();
            let n = ready!(poll_read_buf(Pin::new(&mut *reader), cx, &mut self.buf))?;
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
            budget.consume(n);
            self.epoch = self.epoch.wrapping_add(1);
            let Some(sess) = session.get_or_insert_with(|| weak.upgrade()).as_ref()
            else {
                return Poll::Ready(Ok(()));
            };
            sess.record_read_epoch(self.epoch);
        }
    }
}
