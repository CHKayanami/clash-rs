//! Coordinate cold misses without serializing reservations on warm sessions.

use std::{convert::Infallible, future::Future, io, sync::Arc};

use super::{AnyTlsClientSession, Reservation, SessionPool};
use crate::proxy::utils::dial_coordinator::{AcquireOutcome, DialDecision};

impl SessionPool {
    pub(in crate::proxy::anytls) async fn reserve_or_dial<F>(
        &self,
        dial: impl FnOnce() -> F,
    ) -> io::Result<Reservation>
    where
        F: Future<Output = io::Result<Arc<AnyTlsClientSession>>>,
    {
        let coord = &self.inner.dials;
        let config = self.config();
        let extra = config.max_streams_per_connection.saturating_sub(1);
        let outcome = coord
            .acquire::<_, Infallible, _>(
                extra,
                // A completed dial may wake many callers at the connection cap.
                // They can reserve concurrently without the coordination mutex.
                || self.reserve(),
                |admission| {
                    let live = match self.reserve_or_live_count() {
                        Ok(session) => return (DialDecision::Ready(session), ()),
                        Err(live) => live,
                    };
                    // A full pool normally multiplexes beyond the threshold.
                    // If the last candidate closed during reservation, the
                    // live snapshot can still be at the cap with no dial to
                    // wake us. Allow one replacement and recheck at publication.
                    let decision = if admission.in_flight() == 0
                        || (admission.needs_capacity(extra)
                            && admission.can_grow(live, config.max_connections))
                    {
                        DialDecision::Dial
                    } else {
                        DialDecision::Wait
                    };
                    (decision, ())
                },
                |()| {},
            )
            .await;

        let permit = match outcome {
            Ok(AcquireOutcome::Ready(session)) => return Ok(session),
            Ok(AcquireOutcome::Dial(permit)) => permit,
            Err(never) => match never {},
        };

        let session = dial().await?;
        // The dialling caller owns the first slot before the session is visible.
        let Some(reservation) = session.reserve(1) else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "AnyTLS closed during setup",
            ));
        };
        permit.publish(
            config.max_connections,
            extra,
            || {
                let mut to_close = Vec::new();
                let live = self.insert_session(&session, &mut to_close);
                (live, to_close)
            },
            |live, to_close| {
                self.finish_publication(&session, live.is_some(), to_close);
            },
        );
        Ok(reservation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{
        AnyStream,
        anytls::{padding::PaddingFactory, pool::SessionPoolConfig},
    };
    use futures::poll;
    use std::{future::pending, task::Poll};
    use tokio::io::duplex;

    #[tokio::test]
    async fn unavailable_session_reopens_dial_capacity() {
        for hard_close in [true, false] {
            let pool = SessionPool::new(SessionPoolConfig {
                max_connections: 2,
                max_streams_per_connection: 1,
                ..Default::default()
            });
            let (client, _server) = duplex(4096);
            let session = AnyTlsClientSession::new(
                AnyStream::new(client),
                "secret",
                PaddingFactory::default_factory(),
            )
            .await
            .unwrap();
            let reservation = session.reserve(1).unwrap();
            pool.add_session(session.clone()).await;
            let mut slow = Box::pin(pool.reserve_or_dial(pending));
            assert!(poll!(&mut slow).is_pending());
            let mut waiting = Box::pin(pool.reserve_or_dial(|| async {
                Err(io::ErrorKind::ConnectionRefused.into())
            }));
            assert!(poll!(&mut waiting).is_pending());
            if hard_close {
                session.mark_closed();
            } else {
                session.begin_graceful_close();
            }
            assert!(matches!(poll!(&mut waiting), Poll::Ready(Err(_))));
            drop(reservation);
        }
    }

    #[tokio::test]
    async fn published_session_does_not_consume_two_dial_positions() {
        let pool = SessionPool::new(SessionPoolConfig {
            max_connections: 3,
            max_streams_per_connection: 1,
            ..Default::default()
        });
        let mut slow = Box::pin(pool.reserve_or_dial(pending));
        assert!(poll!(&mut slow).is_pending());
        let (client, _server) = duplex(4096);
        let session = AnyTlsClientSession::new(
            AnyStream::new(client),
            "secret",
            PaddingFactory::default_factory(),
        )
        .await
        .unwrap();
        let published = pool
            .reserve_or_dial(|| async { Ok(session.clone()) })
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&session, &published.session));
        assert_eq!(pool.session_stream_counts(), [1]);
        assert_eq!(pool.inner.dials.in_flight(), 1);
        let mut waiting = Box::pin(pool.reserve_or_dial(|| async {
            Err(io::ErrorKind::ConnectionRefused.into())
        }));
        assert!(matches!(poll!(&mut waiting), Poll::Ready(Err(_))));
        drop(published);
    }

    #[tokio::test]
    async fn cancellation_and_failure_pass_dial_to_next_waiter() {
        let pool = SessionPool::new(SessionPoolConfig {
            max_connections: 1,
            ..Default::default()
        });
        let mut blocked = Box::pin(pool.reserve_or_dial(pending));
        assert!(poll!(&mut blocked).is_pending());
        let request = || {
            pool.reserve_or_dial(|| async {
                Err(io::ErrorKind::ConnectionRefused.into())
            })
        };
        let mut cancelled = Box::pin(request());
        let mut first = Box::pin(request());
        let mut second = Box::pin(request());
        assert!(poll!(&mut cancelled).is_pending());
        assert!(poll!(&mut first).is_pending());
        assert!(poll!(&mut second).is_pending());
        drop(blocked);
        drop(cancelled);
        assert!(matches!(poll!(&mut first), Poll::Ready(Err(_))));
        assert!(matches!(poll!(&mut second), Poll::Ready(Err(_))));
        assert_eq!(pool.inner.dials.in_flight(), 0);
        assert_eq!(pool.inner.dials.waiters(), 0);
    }
}
