use std::{mem, sync::{Arc, Weak}};

use bytes::Bytes;
use quinn::{Connection, ConnectionError};
use tokio::task::yield_now;

const DATAGRAM_BATCH_SIZE: usize = 32;
const YIELD_AFTER_PACKETS: usize = 128;

/// One per receive loop. Only the table owns a route between dispatches.
/// Removing a route invalidates the weak reference even if its ID is reused
/// or another sender for the same channel is still alive.
pub(crate) struct RouteCache<K, V> {
    last: Option<(K, Weak<V>)>,
}

impl<K, V> Default for RouteCache<K, V> {
    fn default() -> Self {
        Self { last: None }
    }
}

impl<K: Eq, V> RouteCache<K, V> {
    pub(crate) fn resolve(
        &mut self, id: K, lookup: impl FnOnce() -> Option<Arc<V>>,
    ) -> Option<Arc<V>> {
        if let Some((key, route)) = &self.last
            && *key == id
        {
            if let Some(route) = route.upgrade() {
                return Some(route);
            }
            self.last = None;
        }
        let route = lookup()?;
        self.last = Some((id, Arc::downgrade(&route)));
        Some(route)
    }
}

pub(crate) struct QuicDatagramBatch {
    pub(crate) packets: [Bytes; DATAGRAM_BATCH_SIZE],
    processed: usize,
}

impl Default for QuicDatagramBatch {
    fn default() -> Self {
        Self {
            packets: [const { Bytes::new() }; DATAGRAM_BATCH_SIZE],
            processed: 0,
        }
    }
}

impl QuicDatagramBatch {
    /// Dispatch the entire dequeued batch before yielding. Count partial batches
    /// too, since even a short read need not suspend the next read.
    pub(crate) async fn dispatch(&mut self, count: usize, mut send: impl FnMut(Bytes)) {
        for packet in &mut self.packets[..count] {
            send(mem::take(packet));
        }
        self.processed += count;
        if count == 0 || self.processed >= YIELD_AFTER_PACKETS {
            self.processed = 0;
            yield_now().await;
        }
    }
}

/// Drain queued datagrams under one Quinn lock, then dispatch outside the lock.
pub(crate) async fn receive_datagrams(
    conn: &Connection,
    mut dispatch: impl FnMut(Bytes),
) -> ConnectionError {
    let mut batch = QuicDatagramBatch::default();
    loop {
        match conn.read_datagrams(&mut batch.packets).await {
            Ok(count) => batch.dispatch(count, &mut dispatch).await,
            Err(err) => return err,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{pin::pin, time::Duration};

    use futures::poll;
    use tokio::time::{sleep, timeout};

    use tokio::sync::mpsc;

    use super::{
        Bytes, ConnectionError, DATAGRAM_BATCH_SIZE, QuicDatagramBatch,
        RouteCache, YIELD_AFTER_PACKETS, receive_datagrams,
    };
    use crate::proxy::utils::quic_stream::UdpSessionTable;
    use crate::app::dns::transport::quic_test_support::datagram_pair;

    #[tokio::test]
    async fn yields_only_after_dispatching_the_entire_batch() {
        use std::cell::Cell;

        let mut batch = QuicDatagramBatch::default();
        let sent = Cell::new(0);
        let send = |_| sent.set(sent.get() + 1);
        for _ in 1..YIELD_AFTER_PACKETS {
            assert!(poll!(pin!(batch.dispatch(1, send))).is_ready());
        }
        let mut last = pin!(batch.dispatch(DATAGRAM_BATCH_SIZE, send));
        assert!(poll!(&mut last).is_pending());
        assert_eq!(sent.get(), YIELD_AFTER_PACKETS - 1 + DATAGRAM_BATCH_SIZE);
    }

    #[test]
    fn cache_skips_lookup_and_releases_replaced_and_closed_routes() {
        let mut table = UdpSessionTable::default();
        let mut cache = RouteCache::default();
        let (tx, mut old) = mpsc::channel(1);
        assert!(table.insert(7, tx));
        drop(cache.resolve(7, || table.route(&7)).unwrap());
        cache.resolve(7, || panic!("cache miss")).unwrap().try_send(1).unwrap();
        assert_eq!(old.try_recv().unwrap(), 1);

        let (tx, mut new) = mpsc::channel(1);
        assert!(table.insert(7, tx));
        assert!(old.is_closed());
        cache.resolve(7, || table.route(&7)).unwrap().try_send(2).unwrap();
        assert_eq!(new.try_recv().unwrap(), 2);
        drop(table.close());
        assert!(new.is_closed());
        assert!(cache.resolve(7, || table.route(&7)).is_none());
        assert!(cache.last.is_none());
    }

    #[cfg(feature = "tuic")]
    #[test]
    fn detached_association_stops_routing_before_id_release() {
        let mut table = UdpSessionTable::default();
        let mut cache = RouteCache::default();
        let (tx, _rx) = mpsc::channel::<()>(1);
        table.insert_available(3, tx).unwrap();
        drop(cache.resolve(3, || table.route(&3)).unwrap());
        let _old_sender = table.detach(3).unwrap();
        assert!(cache.resolve(3, || table.route(&3)).is_none());
        table.remove(&3);
        let (tx, mut rx) = mpsc::channel(1);
        assert_eq!(table.insert_available(3, tx).unwrap(), 3);
        cache.resolve(3, || table.route(&3)).unwrap().try_send(()).unwrap();
        rx.try_recv().unwrap();
    }

    #[tokio::test]
    async fn drains_full_and_partial_batches_on_close() {
        const COUNT: usize = DATAGRAM_BATCH_SIZE * 2 + 3;
        let (_client, _server, conn, peer) = datagram_pair().await;
        timeout(Duration::from_secs(5), async {
            for seq in 0..COUNT {
                peer.send_datagram(Bytes::copy_from_slice(&seq.to_be_bytes()))
                    .unwrap();
                // Establish arrival order independently of UDP delivery order.
                while conn.stats().frame_rx.datagram <= seq as u64 {
                    sleep(Duration::from_millis(1)).await;
                }
            }
            conn.close(0u32.into(), b"done");
            let mut received = Vec::new();
            let err = receive_datagrams(&conn, |packet| {
                received.push(usize::from_be_bytes(packet[..].try_into().unwrap()));
            }).await;
            assert!(matches!(err, ConnectionError::LocallyClosed));
            assert_eq!(received, (0..COUNT).collect::<Vec<_>>());
        }).await.unwrap();
    }

    #[tokio::test]
    async fn wakes_for_successive_datagrams() {
        let (_client, _server, conn, peer) = datagram_pair().await;
        let mut received = Vec::new();
        {
            let mut reader = pin!(receive_datagrams(&conn, |packet| {
                received.push(packet);
                if received.len() == 1 {
                    peer.send_datagram(Bytes::from_static(b"second")).unwrap();
                } else {
                    conn.close(0u32.into(), b"done");
                }
            }));
            assert!(poll!(&mut reader).is_pending());
            peer.send_datagram(Bytes::from_static(b"first")).unwrap();
            let err = timeout(Duration::from_secs(5), reader).await.unwrap();
            assert!(matches!(err, ConnectionError::LocallyClosed));
        }
        assert_eq!(
            received,
            [Bytes::from_static(b"first"), Bytes::from_static(b"second")]
        );
    }
}
