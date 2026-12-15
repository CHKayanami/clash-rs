//! Independent h2 request handles. A permit bounds unfinished opens, whereas
//! StreamLease counts the entire lifetime of a logical stream.
use bytes::Bytes;
use h2::{SendStream, client::{ResponseFuture, SendRequest}};
use http::Request;
use parking_lot::Mutex;
use std::{
    future::poll_fn,
    io,
    sync::{Arc, atomic::Ordering},
};
use tokio::sync::{Semaphore, SemaphorePermit};

use super::{H2MUX_CLOSING_BIT, H2MuxSession};
use crate::proxy::transport::h2_common::ConnectionDriver;

// Bound the number of independent pending-open handles per carrier. The
// peer and configuration limits still apply to all leases, including waiters.
pub(super) const MAX_OPENING: usize = 32;

struct Carrier {
    driver: ConnectionDriver,
    template: SendRequest<Bytes>,
    idle: Vec<SendRequest<Bytes>>,
}

pub(super) struct Openers {
    carrier: Mutex<Option<Carrier>>,
    slots: Semaphore,
}

impl Openers {
    pub(super) fn new(driver: ConnectionDriver, template: SendRequest<Bytes>) -> Self {
        Self {
            carrier: Mutex::new(Some(Carrier { driver, template, idle: Vec::new() })),
            slots: Semaphore::new(MAX_OPENING),
        }
    }

    pub(super) fn close(&self) -> Option<ConnectionDriver> {
        self.slots.close();
        let carrier = self.carrier.lock().take()?;
        Some(carrier.driver)
    }

    pub(super) fn available(&self) -> usize {
        self.slots.available_permits()
    }

    #[cfg(test)]
    pub(super) fn is_closed(&self) -> bool {
        self.slots.is_closed()
    }

    async fn checkout(&self) -> io::Result<SendRequest<Bytes>> {
        let sender = {
            let mut guard = self.carrier.lock();
            let carrier = guard.as_mut().ok_or(io::ErrorKind::ConnectionAborted)?;
            // Only successfully polled handles enter the cache. send_request
            // itself still checks for connection errors and GOAWAY.
            if let Some(ready) = carrier.idle.pop() {
                return Ok(ready);
            }
            carrier.template.clone()
        };
        sender.ready().await.map_err(io::Error::other)
    }
}

impl H2MuxSession {
    pub(super) async fn open_request(
        self: &Arc<Self>, req: Request<()>,
    ) -> io::Result<(ResponseFuture, SendStream<Bytes>)> {
        let permit = match self.openers.slots.try_acquire() {
            Ok(permit) => permit,
            Err(_) => self.openers.slots.acquire().await
                .map_err(|_| io::ErrorKind::ConnectionAborted)?,
        };
        // SETTINGS may have shrunk while this lease waited for a handle.
        let active = self.active_streams.load(Ordering::Acquire);
        if active & H2MUX_CLOSING_BIT != 0 || self.driver_state.closed() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if active > self.stream_limit() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let mut sender = self.openers.checkout().await?;
        let opened = sender.send_request(req, false).map_err(io::Error::other)?;

        // Only this request polls its handle. Clear pending before publishing
        // the stream: h2 uses the same waker for pending open and send capacity.
        let mut pending = PendingOpen { session: self, inner: Some((sender, permit)) };
        let (sender, _) = pending.inner.as_mut().expect("pending open");
        let ready = poll_fn(|cx| sender.poll_ready(cx)).await;
        let (sender, _permit) = pending.inner.take().expect("pending open");
        if ready.is_err() {
            // A GOAWAY can reject future opens while accepting this stream.
            self.retire();
        } else if let Some(carrier) = self.openers.carrier.lock().as_mut() {
            carrier.idle.push(sender);
        }
        Ok(opened)
    }
}

struct PendingOpen<'a> {
    session: &'a Arc<H2MuxSession>,
    inner: Option<(SendRequest<Bytes>, SemaphorePermit<'a>)>,
}

impl Drop for PendingOpen<'_> {
    fn drop(&mut self) {
        let Some((sender, permit)) = self.inner.take() else { return; };
        // Cancellation may leave HEADERS queued even after dropping both
        // stream halves. Keep the permit until h2 processes that pending open.
        permit.forget();
        let weak = Arc::downgrade(self.session);
        self.session.runtime.spawn(async move {
            let _ = sender.ready().await;
            if let Some(session) = weak.upgrade() {
                session.openers.slots.add_permits(1);
            }
        });
    }
}
