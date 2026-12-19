use super::*;
use crate::{config::internal::proxy::OutboundAnytls, setup_default_crypto_provider};
use tokio::time::Duration;

#[test]
fn validate_pool_config_and_forward_tfo() {
    setup_default_crypto_provider();
    let mut opts = OutboundAnytls::default();
    opts.common_opts.server = "example.test".into();
    opts.common_opts.tfo = true;
    let handler = Handler::try_from(&opts).unwrap();
    assert!(handler.opts.common_opts.tfo);
    opts.idle_session_check_interval = Some(0);
    assert!(Handler::try_from(&opts).is_err());
    opts.idle_session_check_interval = Some(1);
    opts.max_connections = Some(0);
    assert!(Handler::try_from(&opts).is_err());
    opts.max_connections = Some(1);
    opts.max_streams = Some(0);
    assert!(Handler::try_from(&opts).is_err());
    opts.max_streams = Some(1);
    opts.min_idle_session = Some(2);
    assert!(Handler::try_from(&opts).is_err());
}

#[tokio::test]
async fn outbound_prefers_the_data_frame_limit() {
    use crate::proxy::ProxyStream;

    let (client, _server) = duplex(4096);
    let session = AnyTlsClientSession::new(
        AnyStream::new(client), "secret", PaddingFactory::default_factory(),
    ).await.unwrap();
    let dst = SocksAddr::domain_name("example.test", 443);
    let stream = AnyStream::new(session.open_stream(&dst).await.unwrap());
    assert_eq!(stream.preferred_write_chunk_size(), Some(65535));
}

#[tokio::test(start_paused = true)]
async fn blocked_fin_retires_session_after_last_sibling() {
    use crate::proxy::anytls::session::OutgoingMessage;
    use tokio::{task::yield_now, time::advance};

    let pool = SessionPool::new(SessionPoolConfig::default());
    let (client, _server) = duplex(128);
    let session = AnyTlsClientSession::new(
        AnyStream::new(client), "secret", PaddingFactory::default_factory(),
    ).await.unwrap();
    pool.add_session(session.clone()).await;
    let dst = SocksAddr::domain_name("example.test", 80);
    let first = session.open_stream(&dst).await.unwrap();
    let other = session.open_stream(&dst).await.unwrap();
    session.set_drain_timeout_for_test(Duration::from_secs(1));
    yield_now().await;
    while session.outgoing_sender().try_send(OutgoingMessage::Buffered {
        data: Bytes::from_static(&[0; 512]),
    }).is_ok() {}
    assert_eq!(session.outgoing_sender().max_capacity(), 128);
    drop(first);
    yield_now().await;
    advance(Duration::from_secs(2)).await;
    yield_now().await;
    assert_eq!(session.total_streams_count(), 1);
    assert!(!session.is_closed());
    assert!(!session.try_reserve_stream(8));
    assert!(pool.reserve().is_none());
    drop(other);
    yield_now().await;
    advance(Duration::from_secs(2)).await;
    yield_now().await;
    assert!(session.is_closed());
}
