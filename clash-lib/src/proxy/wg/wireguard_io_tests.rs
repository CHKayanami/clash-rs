use super::*;
use crate::proxy::transport::uot::OutboundDatagramUotV2;
use futures::poll;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex, join};

fn stream_tunnel(state: TunnelState) -> (WireguardTunnel, DuplexStream, DuplexStream) {
    // Independent halves let us break the writer without first signaling EOF.
    let (incoming, reader) = duplex(1024);
    let (writer, outgoing) = duplex(4);
    let transport = OutboundDatagramUotV2::new(join(reader, writer), state.endpoint.into());
    let udp = AnyOutboundDatagram::dynamic(transport);
    (WireguardTunnel { udp, state }, incoming, outgoing)
}

async fn read_frame(stream: &mut DuplexStream) -> Vec<u8> {
    let mut data = vec![0; stream.read_u16().await.unwrap() as usize];
    stream.read_exact(&mut data).await.unwrap();
    data
}

#[tokio::test]
async fn partial_flush_survives_inbound_handshake_and_queued_response() {
    timeout(Duration::from_secs(2), async {
        let (mut state, mut remote, _sender, _stack) = peers();
        state.responses.push_back(Bytes::from_static(b"first frame"));
        let (tunnel, mut incoming, mut outgoing) = stream_tunnel(state);
        let mut task = Box::pin(tunnel.start_polling());
        assert!(poll!(&mut task).is_pending());

        // The four-byte stream holds the header and two bytes of the payload.
        let mut buffer = [0; 256];
        let TunnResult::WriteToNetwork(init) =
            remote.format_handshake_initiation(&mut buffer, false)
        else { panic!("missing handshake initiation") };
        incoming.write_u16(init.len() as u16).await.unwrap();
        incoming.write_all(init).await.unwrap();
        assert!(poll!(&mut task).is_pending());

        let read = async {
            assert_eq!(read_frame(&mut outgoing).await, b"first frame");
            let mut response = read_frame(&mut outgoing).await;
            assert_eq!(response[1..4], RESERVED);
            response[1..4].fill(0);
            assert!(matches!(
                remote.decapsulate(None, &response, &mut buffer),
                TunnResult::WriteToNetwork(_)
            ));
            drop(incoming);
        };
        tokio::join!(task, read);
    }).await.unwrap();
}

#[tokio::test]
async fn eof_stops_blocked_flush_with_queued_handshake_response() {
    let (mut state, mut remote, _sender, _stack) = peers();
    state.responses.push_back(Bytes::from_static(b"blocked frame"));
    let (tunnel, mut incoming, _outgoing) = stream_tunnel(state);
    let mut task = Box::pin(tunnel.start_polling());
    assert!(poll!(&mut task).is_pending());
    let mut buffer = [0; 256];
    let TunnResult::WriteToNetwork(init) =
        remote.format_handshake_initiation(&mut buffer, false)
    else { panic!("missing handshake initiation") };
    incoming.write_u16(init.len() as u16).await.unwrap();
    incoming.write_all(init).await.unwrap();
    assert!(poll!(&mut task).is_pending());
    drop(incoming);
    timeout(Duration::from_secs(1), task).await.unwrap();
}

#[tokio::test]
async fn fatal_partial_write_stops_even_with_reader_open() {
    let (mut state, _remote, _sender, _stack) = peers();
    state.responses.push_back(Bytes::from_static(b"partial frame"));
    let (tunnel, _incoming, mut outgoing) = stream_tunnel(state);
    let mut task = Box::pin(tunnel.start_polling());
    assert!(poll!(&mut task).is_pending());
    let mut prefix = [0; 4];
    outgoing.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"\0\rpa");
    drop(outgoing);
    timeout(Duration::from_secs(1), task).await.unwrap();
}

#[tokio::test]
async fn recoverable_validation_failure_keeps_the_next_datagram() {
    let (mut state, _remote, _sender, _stack) = peers();
    state.responses.push_back(Bytes::from(vec![0; 65536]));
    state.responses.push_back(Bytes::from_static(b"next"));
    let (tunnel, incoming, mut outgoing) = stream_tunnel(state);
    timeout(Duration::from_secs(1), async {
        tokio::join!(tunnel.start_polling(), async {
            assert_eq!(read_frame(&mut outgoing).await, b"next");
            drop(incoming);
        });
    }).await.unwrap();
}
