use bytes::{BufMut, BytesMut};
use std::{
    io,
    sync::{Arc, Weak},
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::{Notify, mpsc},
    time::{Instant, sleep_until, timeout_at},
};

use super::{
    padding::{CHECK_MARK, PaddingFactory},
    session::{AnyTlsClientSession, OutgoingMessage},
    types::{Command, FRAME_HEADER_SIZE, Frame, MAX_FRAME_DATA_SIZE},
};

pub(super) async fn run<W: AsyncWrite + Unpin>(
    session: Weak<AnyTlsClientSession>,
    mut writer: W,
    mut outgoing: mpsc::Receiver<OutgoingMessage>,
    close_notify: Arc<Notify>,
    drain_notify: Arc<Notify>,
    settings: BytesMut,
    padding: Arc<PaddingFactory>,
) -> io::Result<()> {
    let closed = close_notify.notified();
    let drain = drain_notify.notified();
    tokio::pin!(closed, drain);
    if session.upgrade().is_none_or(|session| session.is_transport_closed()) {
        return Ok(());
    }

    let deadline = || {
        session.upgrade().map(|session| Instant::now() + session.drain_timeout())
    };
    let mut drain_deadline = None;
    let mut settings = Some(settings);
    let mut packet = 1;
    let mut padding_buf = BytesMut::new();
    loop {
        let msg = if drain_deadline.is_some() {
            outgoing.try_recv().ok()
        } else {
            tokio::select! {
                biased;
                _ = &mut closed => return Ok(()),
                _ = &mut drain => {
                    let Some(at) = deadline() else { return Ok(()); };
                    drain_deadline = Some(at);
                    continue;
                }
                msg = outgoing.recv() => msg,
            }
        };
        let Some(msg) = msg else { break; };
        let header;
        let framed;
        let (data, finished) = match msg {
            OutgoingMessage::Open { data } => {
                // Prefix exactly the first queued open, in the same padded write.
                framed = if let Some(mut settings) = settings.take() {
                    settings.extend_from_slice(&data);
                    settings.freeze()
                } else {
                    data
                };
                (&framed[..], None)
            }
            OutgoingMessage::Buffered { data } => {
                framed = data;
                (&framed[..], None)
            }
            OutgoingMessage::Fin { stream_id } => {
                header = Frame::encode_header(Command::Fin, stream_id, 0);
                (&header[..], Some(stream_id))
            }
        };

        let write = write_padded(
            &mut writer, data, &padding, &mut packet, &mut padding_buf,
        );
        tokio::pin!(write);
        loop {
            if let Some(at) = drain_deadline {
                tokio::select! {
                    biased;
                    _ = &mut closed => return Ok(()),
                    _ = sleep_until(at) => return Ok(()),
                    result = &mut write => { result?; break; }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = &mut closed => return Ok(()),
                    _ = &mut drain => {
                        let Some(at) = deadline() else { return Ok(()); };
                        drain_deadline = Some(at);
                    }
                    result = &mut write => { result?; break; }
                }
            }
        }

        // FIN closes the entire logical stream. After it is written, the reader
        // can drain queued bytes and observe EOF without waiting for a peer FIN.
        if let Some(stream_id) = finished
            && let Some(session) = session.upgrade()
        {
            session.unregister_stream(stream_id);
        }
    }

    if let Some(at) = drain_deadline {
        tokio::select! {
            biased;
            _ = &mut closed => {},
            _ = timeout_at(at, writer.shutdown()) => {},
        }
    }
    Ok(())
}

async fn write_padded<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut data: &[u8],
    padding: &PaddingFactory,
    packet: &mut u32,
    buffer: &mut BytesMut,
) -> io::Result<()> {
    if *packet < padding.stop() {
        let count = *packet;
        *packet += 1;
        for size in padding.generate_record_payload_sizes(count) {
            if size == CHECK_MARK {
                if data.is_empty() {
                    return Ok(());
                }
                continue;
            }

            let target = size as usize;
            let (chunk, rest) = data.split_at(target.min(data.len()));
            data = rest;
            if let Some(waste) = target.checked_sub(chunk.len() + FRAME_HEADER_SIZE) {
                let waste = waste.min(MAX_FRAME_DATA_SIZE);
                buffer.clear();
                buffer.reserve(chunk.len() + FRAME_HEADER_SIZE + waste);
                buffer.extend_from_slice(chunk);
                buffer.extend_from_slice(&Frame::encode_header(
                    Command::Waste, 0, waste as u16,
                ));
                buffer.put_bytes(0, waste);
                writer.write_all(buffer).await?;
                writer.flush().await?;
            } else if !chunk.is_empty() {
                writer.write_all(chunk).await?;
                writer.flush().await?;
            }
        }
    }
    if !data.is_empty() {
        writer.write_all(data).await?;
        writer.flush().await?;
    }
    Ok(())
}
