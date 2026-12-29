//! One task owns both transport directions. A stalled stream suspends
//! delivery and further reads while the write side continues to run.

use bytes::Bytes;
use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, mpsc, oneshot},
    time::{Duration, Sleep, sleep},
};

use super::{
    padding::PaddingFactory,
    session::{AnyTlsClientSession, OutgoingMessage},
};
use read::ReadState;
use write::WriteState;

mod padding;
mod read;
mod write;

#[cfg(test)]
mod tests;

// The driver only needs to hold the owner until queued writes finish.
// Erasing its type keeps the channel out of the session's recursive Send bounds.
pub(super) type DrainRequest = (Arc<dyn Send + Sync>, Duration);

const MAX_OPS_PER_POLL: usize = 32;
// Soft limit per direction. Finish the current I/O call before yielding.
const MAX_BYTES_PER_POLL: usize = 512 * 1024;

struct PollBudget {
    ops: usize,
    bytes: usize,
}

impl PollBudget {
    fn new() -> Self {
        Self { ops: MAX_OPS_PER_POLL, bytes: MAX_BYTES_PER_POLL }
    }

    #[inline]
    fn check(&self, cx: &Context<'_>) -> Poll<()> {
        if self.ops == 0 || self.bytes == 0 {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }

    #[inline]
    fn consume(&mut self, bytes: usize) {
        self.ops -= 1;
        self.bytes = self.bytes.saturating_sub(bytes);
    }
}

pub(super) async fn run<T: AsyncRead + AsyncWrite + Unpin>(
    session: Weak<AnyTlsClientSession>,
    transport: T,
    outgoing: mpsc::Receiver<OutgoingMessage>,
    close_notify: Arc<Notify>,
    drain: oneshot::Receiver<DrainRequest>,
    settings: Bytes,
    padding: Arc<PaddingFactory>,
) -> io::Result<()> {
    let mut writer = WriteState::new(outgoing, settings, &padding);
    run_driver(session, transport, close_notify, drain, &mut writer).await
}

async fn run_driver<T: AsyncRead + AsyncWrite + Unpin>(
    session: Weak<AnyTlsClientSession>,
    mut transport: T,
    close_notify: Arc<Notify>,
    drain: oneshot::Receiver<DrainRequest>,
    writer: &mut WriteState<'_>,
) -> io::Result<()> {
    // notify_waiters is observed from creation, including before first poll.
    // Check for earlier hard closes only after creating the future.
    let closed = close_notify.notified();
    tokio::pin!(closed, drain);
    if session.upgrade().is_none_or(|s| s.is_transport_closed()) {
        return Ok(());
    }

    let mut reader = ReadState::new();
    let mut draining: Option<(Arc<dyn Send + Sync>, Pin<Box<Sleep>>)> = None;
    poll_fn(|cx| {
        if closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        if draining.is_none() && let Poll::Ready(request) = drain.as_mut().poll(cx) {
            let Ok((owner, duration)) = request else {
                return Poll::Ready(Ok(()));
            };
            let timer = Box::pin(sleep(duration));
            draining = Some((owner, timer));
            writer.outgoing.close();
        }
        if let Some((_, timer)) = draining.as_mut() {
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok(()));
            }
        } else if let Poll::Ready(result) = reader.poll(&session, &mut transport, cx) {
            return Poll::Ready(result);
        }
        writer.poll(&session, &mut transport, cx, draining.is_some())
    })
    .await
}
