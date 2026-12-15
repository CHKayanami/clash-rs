use super::*;
use futures::FutureExt;
use h2::{RecvStream, server::Builder as ServerBuilder};
use http::Response;
use std::time::Duration;
use tokio::{
    io::{duplex, AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
    time::timeout,
};

async fn session(local_limit: usize, peer_limit: u32) -> (Arc<H2MuxSession>, oneshot::Receiver<()>) {
    session_with_bodies(local_limit, peer_limit, None).await
}

async fn session_with_bodies(
    local_limit: usize,
    peer_limit: u32,
    bodies: Option<mpsc::UnboundedSender<RecvStream>>,
) -> (Arc<H2MuxSession>, oneshot::Receiver<()>) {
    let (client, mut server) = duplex(4096);
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        assert_eq!(server.read_u16().await.unwrap(), 2); // version 0, h2mux
        let mut builder = ServerBuilder::new();
        builder.max_concurrent_streams(peer_limit);
        if bodies.is_some() {
            builder.initial_window_size(9); // exactly the IPv4 destination prefix
        }
        let mut conn = builder.handshake::<_, Bytes>(server).await.unwrap();
        let mut streams = Vec::new();
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            // A cancelled open can reset the stream before the server responds.
            let Ok(mut send) = respond.send_response(Response::new(()), false) else {
                continue;
            };
            if send.send_data(Bytes::from_static(&[0, b'x']), false).is_err() {
                continue;
            }
            let body = req.into_body();
            if let Some(tx) = &bodies {
                tx.send(body).unwrap();
                streams.push((None, send));
            } else {
                streams.push((Some(body), send));
            }
        }
        let _ = tx.send(());
    });
    let session = H2MuxSession::new(AnyStream::new(client), MuxOption {
        max_streams: local_limit, ..Default::default()
    }).await.unwrap();
    (session, rx)
}

#[tokio::test]
async fn concurrent_open_cannot_exceed_local_stream_limit() {
    timeout(Duration::from_secs(5), async {
        let (session, closed) = session(1, 8).await;
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
        let (first, second) = tokio::join!(
            session.open_stream(&dst, false), session.open_stream(&dst, false),
        );
        let first = first.unwrap();
        assert_eq!(second.err().unwrap().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(session.active_streams(), 1);
        assert!(!session.is_closed());
        drop(first);
        assert_eq!(session.active_streams(), 0);
        let next = session.open_stream(&dst, false).await.unwrap();
        drop((next, session));
        closed.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn peer_limit_is_enforced_before_open() {
    timeout(Duration::from_secs(5), async {
        let (session, closed) = session(0, 1).await;
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
        let mut first = session.open_stream(&dst, false).await.unwrap();
        // Receiving the response also confirms the peer's SETTINGS were applied.
        first.read_exact(&mut [0; 1]).await.unwrap();
        let error = session.open_stream(&dst, false).await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(session.active_streams(), 1);
        assert!(!session.is_available());
        drop((first, session));
        closed.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn stream_keeps_session_alive_until_last_drop() {
    timeout(Duration::from_secs(5), async {
        let (session, closed) = session(1, 8).await;
        let weak = Arc::downgrade(&session);
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
        let mut stream = session.open_stream(&dst, false).await.unwrap();
        drop(session);
        assert!(weak.upgrade().is_some());
        stream.read_exact(&mut [0; 1]).await.unwrap();
        drop(stream);
        assert!(weak.upgrade().is_none());
        closed.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn retirement_drains_the_last_lease() {
    let (session, closed) = session(0, 2).await;
    let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
    let mut first = session.open_stream(&dst, false).await.unwrap();
    session.retire();
    assert!(session.reserve_stream().is_err());
    assert!(!session.openers.is_closed());
    let mut data = [0];
    first.read_exact(&mut data).await.unwrap();
    assert_eq!(data, [b'x']);
    drop(first);
    assert!(session.openers.is_closed());
    timeout(Duration::from_secs(2), closed).await.unwrap().unwrap();
}

#[tokio::test]
async fn immediate_reopen_waits_for_driver_after_cancel() {
    timeout(Duration::from_secs(3), async {
        let (session, _closed) = session(0, 1).await;
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
        // No driver poll between queueing HEADERS, cancellation and reuse.
        assert!(session.open_stream(&dst, false).now_or_never().is_none());
        assert_eq!(session.active_streams(), 0);
        for _ in 0..3 {
            let stream = session.open_stream(&dst, false).await.unwrap();
            drop(stream);
        }
        let mut stream = session.open_stream(&dst, false).await.unwrap();
        stream.read_exact(&mut [0]).await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn opening_another_stream_preserves_the_existing_writer() {
    timeout(Duration::from_secs(3), async {
        let (tx, mut bodies) = mpsc::unbounded_channel();
        let (session, _closed) = session_with_bodies(0, 2, Some(tx)).await;
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
        let first = session.open_stream(&dst, false).await.unwrap();
        let _first_body = bodies.recv().await.unwrap();
        let mut second = session.open_stream(&dst, false).await.unwrap();
        let writer = tokio::spawn(async move {
            second.write_all(b"payload").await.unwrap();
            second
        });
        let mut body = bodies.recv().await.unwrap();
        assert_eq!(body.data().await.unwrap().unwrap().len(), 9);
        assert!(!writer.is_finished());
        drop(first);
        let _third = session.open_stream(&dst, false).await.unwrap();
        body.flow_control().release_capacity(9).unwrap();
        let _second = writer.await.unwrap();
        assert_eq!(&body.data().await.unwrap().unwrap()[..], b"payload");
    }).await.unwrap();
}

#[tokio::test]
async fn shrink_blocks_reserved_opens_until_settings_recover() {
    use tokio::task::yield_now;

    timeout(Duration::from_secs(3), async {
        let (client, mut peer) = duplex(4096);
        // SETTINGS_MAX_CONCURRENT_STREAMS, changed while a lease is reserved.
        let mut settings = [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 2];
        peer.write_all(&settings).await.unwrap();
        let session = H2MuxSession::new(AnyStream::new(client), MuxOption::default())
            .await.unwrap();
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
        let first = session.open_stream(&dst, false).await.unwrap();
        let reserved = session.reserve_stream().unwrap();
        settings[14] = 0;
        peer.write_all(&settings).await.unwrap();
        while session.driver_state.limit() != 0 { yield_now().await; }
        let err = session.open_stream_with_lease(&dst, false, reserved)
            .await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(session.active_streams(), 1);
        assert!(!session.is_available());
        settings[14] = 2;
        peer.write_all(&settings).await.unwrap();
        while !session.is_available() { yield_now().await; }
        let second = session.open_stream(&dst, false).await.unwrap();
        drop((first, second));
    }).await.unwrap();
}

#[tokio::test]
async fn goaway_stops_reuse_without_interrupting_accepted_stream() {
    use tokio::task::yield_now;

    timeout(Duration::from_secs(3), async {
        let (client, mut peer) = duplex(4096);
        peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
        let session = H2MuxSession::new(AnyStream::new(client), MuxOption::default())
            .await.unwrap();
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
        let mut first = session.open_stream(&dst, false).await.unwrap();
        first.write_all(b"request").await.unwrap();
        yield_now().await;
        // GOAWAY(NO_ERROR, last stream 1), then :status 200 and success DATA.
        peer.write_all(&[
            0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
            0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88,
            0, 0, 2, 0, 0, 0, 0, 0, 1, 0, b'x',
        ]).await.unwrap();
        assert_eq!(first.read_u8().await.unwrap(), b'x');
        assert!(session.open_stream(&dst, false).await.is_err());
        session.retire();
        peer.write_all(&[0, 0, 1, 0, 1, 0, 0, 0, 1, b'y']).await.unwrap();
        assert_eq!(first.read_u8().await.unwrap(), b'y');
    }).await.unwrap();
}

#[tokio::test]
async fn cancellations_cannot_bypass_open_limit() {
    timeout(Duration::from_secs(3), async {
        let (session, _closed) = session(0, 1).await;
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
        // Leave the driver unscheduled throughout the burst of cancellations.
        for left in (0..MAX_OPENING).rev() {
            assert!(session.open_stream(&dst, false).now_or_never().is_none());
            assert_eq!(session.openers.available(), left);
        }
        assert!(session.open_stream(&dst, false).now_or_never().is_none());
        assert_eq!(session.active_streams(), 0);
        assert_eq!(session.openers.available(), 0);
        // A live waiter must be woken when the driver drains the queue.
        let mut stream = session.open_stream(&dst, false).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'x');
        assert_eq!(session.openers.available(), MAX_OPENING);
    }).await.unwrap();
}
