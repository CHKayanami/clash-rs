use std::{
    collections::HashMap,
    future::Future,
    hash::Hash,
    mem,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use futures::FutureExt;
use parking_lot::Mutex;
use super::quic_cache::{CachedConnection, ConnectionLease};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    runtime::Handle,
    select,
    sync::mpsc::Sender,
    time::{Instant, sleep, timeout},
};

/// Upper bound for waiting on QUIC stream drain so a dead peer cannot pin a
/// closing connection indefinitely.
pub(crate) const QUIC_STREAM_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Short grace window after `send.stopped()` when payload bytes were written on
/// a connection that is about to close: `send.stopped()` confirms the peer's
/// QUIC transport received our FIN, not that the peer application already read
/// our upload before a `CONNECTION_CLOSE` arrives.
pub(crate) const QUIC_HALF_CLOSED_DRAIN_GRACE: Duration = Duration::from_secs(1);

pub(crate) trait QuicConnectionOps: Clone + Send + Sync + 'static {
    fn is_closed(&self) -> bool;
    fn close_with_reason(&self, reason: &'static [u8]);
    fn wait_closed(&self) -> impl Future<Output = ()> + Send;
}

pub(crate) trait QuicSendStreamOps: AsyncWrite + Unpin + Send + 'static {
    type WriteErr;
    fn poll_write_stream(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Self::WriteErr>>;
    fn finish_stream(&mut self) -> bool;
    fn acknowledged(&self) -> impl Future<Output = bool> + Send + 'static;
}

impl<T: QuicConnectionOps> QuicConnectionOps for Arc<T> {
    fn is_closed(&self) -> bool {
        (**self).is_closed()
    }

    fn close_with_reason(&self, reason: &'static [u8]) {
        (**self).close_with_reason(reason);
    }

    fn wait_closed(&self) -> impl Future<Output = ()> + Send {
        (**self).wait_closed()
    }
}

impl QuicConnectionOps for quinn::Connection {
    fn is_closed(&self) -> bool {
        self.close_reason().is_some()
    }

    fn close_with_reason(&self, reason: &'static [u8]) {
        self.close(0u32.into(), reason);
    }

    async fn wait_closed(&self) {
        self.closed().await;
    }
}

impl QuicSendStreamOps for quinn::SendStream {
    type WriteErr = quinn::WriteError;

    fn poll_write_stream(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Self::WriteErr>> {
        quinn::SendStream::poll_write(self, cx, buf)
    }

    fn finish_stream(&mut self) -> bool {
        self.finish().is_ok()
    }

    fn acknowledged(&self) -> impl Future<Output = bool> + Send + 'static {
        self.stopped().map(|result| matches!(result, Ok(None)))
    }
}

#[cfg(feature = "shadowquic")]
impl QuicConnectionOps for quinn_jls::Connection {
    fn is_closed(&self) -> bool {
        self.close_reason().is_some()
    }

    fn close_with_reason(&self, reason: &'static [u8]) {
        self.close(0u32.into(), reason);
    }

    async fn wait_closed(&self) {
        self.closed().await;
    }
}

#[cfg(feature = "shadowquic")]
impl QuicSendStreamOps for quinn_jls::SendStream {
    type WriteErr = quinn_jls::WriteError;

    fn poll_write_stream(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Self::WriteErr>> {
        quinn_jls::SendStream::poll_write(self, cx, buf)
    }

    fn finish_stream(&mut self) -> bool {
        self.finish().is_ok()
    }

    fn acknowledged(&self) -> impl Future<Output = bool> + Send + 'static {
        self.stopped().map(|result| matches!(result, Ok(None)))
    }
}

/// Connection-level deadline tracking the latest upload-FIN ACK grace window.
/// Recording the deadline on the connection itself guarantees that disabling
/// `keep_idle`, switching nodes, or retiring a handler shortly after an ACK
/// still respects the remaining grace window measured from that ACK.
#[derive(Default)]
pub(crate) struct QuicUploadGrace {
    deadline: Mutex<Option<Instant>>,
}

impl QuicUploadGrace {
    pub(crate) fn extend_until(&self, candidate: Instant) {
        let mut guard = self.deadline.lock();
        if guard.is_none_or(|prev| candidate > prev) {
            *guard = Some(candidate);
        }
    }

    pub(crate) fn remaining(&self) -> Option<Duration> {
        let deadline = (*self.deadline.lock())?;
        let now = Instant::now();
        (deadline > now).then(|| deadline - now)
    }
}

/// Closes `conn` once any remaining upload-FIN ACK grace window in `grace` has
/// elapsed (or immediately if no grace window is active). `keep_alive` is held
/// by the delayed close task until closing finishes so callers can pin
/// auxiliary resources (such as H3 control streams) across the grace window.
pub(crate) fn close_after_grace<C: QuicConnectionOps>(
    runtime: &Handle,
    grace: &QuicUploadGrace,
    conn: &C,
    reason: &'static [u8],
    keep_alive: impl Send + 'static,
) {
    if conn.is_closed() {
        return;
    }
    if let Some(remaining) = grace.remaining() {
        let conn = conn.clone();
        runtime.spawn(async move {
            select! {
                _ = sleep(remaining) => {}
                _ = conn.wait_closed() => {}
            }
            if !conn.is_closed() {
                conn.close_with_reason(reason);
            }
            drop(keep_alive);
        });
        return;
    }
    conn.close_with_reason(reason);
}

/// Per-connection UDP session map paired with a latched `closed` flag under
/// the same lock. Once the connection's receive loop exits (or the connection
/// is already closed), subsequent registrations fail and drop their sender
/// immediately so receivers wake with `None` instead of waiting forever.
pub(crate) struct UdpSessionTable<K, V> {
    sessions: HashMap<K, Option<Arc<Sender<V>>>>,
    closed: bool,
}

impl<K: Eq + Hash, V> Default for UdpSessionTable<K, V> {
    fn default() -> Self {
        Self {
            sessions: HashMap::new(),
            closed: false,
        }
    }
}

impl<K: Eq + Hash, V> UdpSessionTable<K, V> {
    pub(crate) fn insert(&mut self, id: K, tx: Sender<V>) -> bool {
        if self.closed {
            return false;
        }
        self.sessions.insert(id, Some(Arc::new(tx)));
        true
    }

    #[cfg(any(test, feature = "tuic"))]
    pub(crate) fn get(&self, id: &K) -> Option<&Sender<V>> {
        self.sessions.get(id)?.as_deref()
    }

    pub(crate) fn route(&self, id: &K) -> Option<Arc<Sender<V>>> {
        self.sessions.get(id)?.clone()
    }

    pub(crate) fn remove(&mut self, id: &K) -> Option<Sender<V>> {
        self.sessions.remove(id).flatten().map(Arc::unwrap_or_clone)
    }

    /// Drop the returned senders after unlocking. Receivers can wake inline.
    #[must_use]
    pub(crate) fn close(&mut self) -> HashMap<K, Option<Arc<Sender<V>>>> {
        self.closed = true;
        mem::take(&mut self.sessions)
    }

    #[cfg(test)]
    /// Only live routes count here. is_empty also checks reserved draining IDs.
    pub(crate) fn contains_key(&self, id: &K) -> bool {
        self.get(id).is_some()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn is_closed(&self) -> bool {
        self.closed
    }
}

#[cfg(feature = "tuic")]
impl<V> UdpSessionTable<u16, V> {
    pub(crate) fn insert_available(
        &mut self, start: u16, tx: Sender<V>,
    ) -> io::Result<u16> {
        if self.closed {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if self.sessions.len() > u16::MAX as usize {
            return Err(io::Error::other("TUIC UDP association IDs exhausted"));
        }
        let mut id = start;
        while self.sessions.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        self.sessions.insert(id, Some(Arc::new(tx)));
        Ok(id)
    }

    // Stop routing immediately, but reserve the ID until dissociation ends.
    pub(crate) fn detach(&mut self, id: u16) -> Option<Sender<V>> {
        self.sessions.get_mut(&id)?.take().map(Arc::unwrap_or_clone)
    }
}

/// Both Quinn implementations stop unread receive streams on drop.
pub(crate) struct QuicBidiStream<
    C: CachedConnection,
    S: QuicSendStreamOps = quinn::SendStream,
    R = quinn::RecvStream,
> {
    send: S,
    recv: R,
    needs_fin: bool,
    runtime: Handle,
    lease: Option<ConnectionLease<C>>,
}

impl<C: CachedConnection, S: QuicSendStreamOps, R: AsyncRead + Unpin>
    QuicBidiStream<C, S, R>
{
    pub(crate) fn new(send: S, recv: R, lease: ConnectionLease<C>) -> Self {
        Self {
            send, recv, needs_fin: false,
            runtime: Handle::current(),
            lease: Some(lease),
        }
    }

    pub(crate) fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }

    pub(crate) fn poll_write_raw(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, S::WriteErr>> {
        let poll = Pin::new(&mut self.send).poll_write_stream(cx, buf);
        match &poll {
            Poll::Ready(Ok(n)) if *n > 0 => self.needs_fin = true,
            Poll::Ready(Err(_)) => self.needs_fin = false,
            _ => {}
        }
        poll
    }

    pub(crate) fn poll_flush_io(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    pub(crate) fn poll_shutdown_io(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.send).poll_shutdown(cx);
        if let Poll::Ready(result) = &poll
            && mem::take(&mut self.needs_fin)
            && result.is_ok()
        {
            // A half-closed stream still owns its read lease. Start observing
            // the FIN now, so dropping the reader later cannot renew grace.
            let lease = self.lease.as_ref().unwrap().conn().try_acquire_lease()
                .expect("an active stream can retain its connection for drain");
            self.wait_for_ack(lease);
        }
        poll
    }
}

impl<C: CachedConnection, S: QuicSendStreamOps, R> QuicBidiStream<C, S, R> {
    fn wait_for_ack(&self, lease: ConnectionLease<C>) {
        let ack = self.send.acknowledged();
        self.runtime.spawn(async move {
            if let Ok(true) = timeout(QUIC_STREAM_DRAIN_TIMEOUT, ack).await
                && lease.conn().is_alive()
            {
                lease.record_upload_ack_grace();
            }
        });
    }
}

impl<C: CachedConnection, S: QuicSendStreamOps, R> Drop for QuicBidiStream<C, S, R> {
    fn drop(&mut self) {
        if self.needs_fin && self.send.finish_stream() {
            let lease = self.lease.take().expect("stream owns its lease until drop");
            self.wait_for_ack(lease);
        }
    }
}

#[cfg(all(test, feature = "tuic"))]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[test]
    fn association_wrap_skips_active_and_draining_ids() {
        let mut sessions = UdpSessionTable::default();
        let (tx, mut rx) = mpsc::channel(1);
        let (other, _rx) = mpsc::channel(1);
        assert_eq!(sessions.insert_available(u16::MAX, tx).unwrap(), u16::MAX);
        assert_eq!(sessions.insert_available(0, other.clone()).unwrap(), 0);
        drop(sessions.detach(0));
        assert!(sessions.get(&0).is_none());
        assert_eq!(sessions.insert_available(u16::MAX, other.clone()).unwrap(), 1);
        sessions.get(&u16::MAX).unwrap().try_send(42).unwrap();
        assert_eq!(rx.try_recv().unwrap(), 42);
        sessions.remove(&0);
        assert_eq!(sessions.insert_available(u16::MAX, other).unwrap(), 0);
    }

    #[test]
    fn exhausted_associations_fail_without_replacing_a_sender() {
        let mut sessions = UdpSessionTable::default();
        let (tx, _rx) = mpsc::channel::<()>(1);
        for id in 0..=u16::MAX {
            assert_eq!(sessions.insert_available(id, tx.clone()).unwrap(), id);
        }
        assert!(sessions.insert_available(0, tx.clone()).is_err());
        sessions.remove(&42);
        assert_eq!(sessions.insert_available(0, tx).unwrap(), 42);
    }
}
