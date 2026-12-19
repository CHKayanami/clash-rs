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
    sync::{Notify, mpsc},
    time::{Sleep, sleep},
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
    drain_notify: Arc<Notify>,
    settings: Bytes,
    padding: Arc<PaddingFactory>,
) -> io::Result<()> {
    let mut writer = WriteState::new(outgoing, settings, &padding);
    run_driver(session, transport, close_notify, drain_notify, &mut writer).await
}

async fn run_driver<T: AsyncRead + AsyncWrite + Unpin>(
    session: Weak<AnyTlsClientSession>,
    mut transport: T,
    close_notify: Arc<Notify>,
    drain_notify: Arc<Notify>,
    writer: &mut WriteState<'_>,
) -> io::Result<()> {
    let closed = close_notify.notified();
    let drain = drain_notify.notified();
    tokio::pin!(closed, drain);
    if session.upgrade().is_none_or(|s| s.is_transport_closed()) {
        return Ok(());
    }

    let mut reader = ReadState::new();
    let mut timeout: Option<Pin<Box<Sleep>>> = None;
    poll_fn(|cx| {
        if closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        if timeout.is_none() && drain.as_mut().poll(cx).is_ready() {
            let Some(session) = session.upgrade() else {
                return Poll::Ready(Ok(()));
            };
            timeout = Some(Box::pin(sleep(session.drain_timeout())));
            writer.outgoing.close();
        }
        if let Some(timer) = timeout.as_mut() {
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok(()));
            }
        } else if let Poll::Ready(result) = reader.poll(&session, &mut transport, cx) {
            return Poll::Ready(result);
        }
        writer.poll(&session, &mut transport, cx, timeout.is_some())
    })
    .await
}
