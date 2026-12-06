use bytes::{BufMut, Bytes, BytesMut};
use std::{
    future::{Future, poll_fn},
    io::{self, IoSlice},
    pin::Pin,
    sync::{Arc, Weak},
    task::Poll,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::{Notify, futures::Notified, mpsc},
    time::{Instant, sleep_until, timeout_at},
};

use super::{
    padding::{CHECK_MARK, PaddingFactory},
    session::{AnyTlsClientSession, OutgoingMessage},
    types::{Command, FRAME_HEADER_SIZE, Frame, MAX_FRAME_DATA_SIZE},
};

const MAX_WRITE_BATCH_BYTES: usize = 64 * 1024;
const MAX_WRITE_BATCH_FRAMES: usize = 16;

pub(super) struct WriteBatch<T> {
    pub(super) pending: Option<T>,
    first: Option<T>,
    multiple: Vec<T>,
}

impl<T: AsRef<[u8]>> WriteBatch<T> {
    pub(super) fn new() -> Self {
        Self { pending: None, first: None, multiple: Vec::new() }
    }

    pub(super) async fn collect<M>(
        &mut self,
        first: T,
        rx: &mut mpsc::Receiver<M>,
        mut prepare: impl FnMut(M) -> T,
        ends_batch: impl Fn(&T) -> bool,
    ) {
        let mut total = first.as_ref().len();
        let mut last = ends_batch(&first);
        self.first = Some(first);
        // A queued send may still be publishing its slot. Polling never parks
        // the worker while looking for optional frames to append.
        poll_fn(|cx| {
            while !last && self.multiple.len() < MAX_WRITE_BATCH_FRAMES
                && total < MAX_WRITE_BATCH_BYTES
            {
                let Poll::Ready(Some(message)) = rx.poll_recv(cx) else { break; };
                let next = prepare(message);
                let len = next.as_ref().len();
                if total + len > MAX_WRITE_BATCH_BYTES {
                    self.pending = Some(next);
                    break;
                }
                if let Some(first) = self.first.take() {
                    self.multiple.push(first);
                }
                total += len;
                last = ends_batch(&next);
                self.multiple.push(next);
            }
            Poll::Ready(())
        }).await;
    }

    pub(super) fn frames(&self) -> &[T] {
        if self.first.is_some() {
            self.first.as_slice()
        } else {
            &self.multiple
        }
    }

    pub(super) fn clear(&mut self) {
        self.first = None;
        self.multiple.clear();
    }
}

pub(super) async fn write_vectored_slices<W: AsyncWrite + Unpin, T: AsRef<[u8]>>(
    writer: &mut W,
    frames: &[T],
) -> io::Result<()> {
    if frames.len() == 1 {
        writer.write_all(frames[0].as_ref()).await?;
        return writer.flush().await;
    }
    let mut idx = 0;
    let mut offset = 0;
    while idx < frames.len() {
        while idx < frames.len() && offset == frames[idx].as_ref().len() {
            idx += 1;
            offset = 0;
        }
        if idx >= frames.len() {
            break;
        }
        let mut slices = [IoSlice::new(&[]); MAX_WRITE_BATCH_FRAMES];
        let count = (frames.len() - idx).min(MAX_WRITE_BATCH_FRAMES);
        for (i, slot) in slices[..count].iter_mut().enumerate() {
            let start = if i == 0 { offset } else { 0 };
            *slot = IoSlice::new(&frames[idx + i].as_ref()[start..]);
        }
        let n = writer.write_vectored(&slices[..count]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write zero bytes in vectored batch",
            ));
        }
        let mut remaining = n;
        while remaining > 0 && idx < frames.len() {
            let avail = frames[idx].as_ref().len() - offset;
            if remaining < avail {
                offset += remaining;
                remaining = 0;
            } else {
                remaining -= avail;
                idx += 1;
                offset = 0;
            }
        }
    }
    writer.flush().await
}

enum OutgoingFrame {
    Bytes(Bytes),
    Fin {
        header: [u8; FRAME_HEADER_SIZE],
        stream_id: u32,
    },
}

impl AsRef<[u8]> for OutgoingFrame {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Bytes(data) => data,
            Self::Fin { header, .. } => header,
        }
    }
}

impl OutgoingFrame {
    fn finished_stream(&self) -> Option<u32> {
        match self {
            Self::Fin { stream_id, .. } => Some(*stream_id),
            Self::Bytes(_) => None,
        }
    }
}

async fn drive_write<F>(
    write: F,
    closed: &mut Pin<&mut Notified<'_>>,
    drain: &mut Pin<&mut Notified<'_>>,
    drain_deadline: &mut Option<Instant>,
    deadline: &impl Fn() -> Option<Instant>,
) -> io::Result<bool>
where
    F: Future<Output = io::Result<()>>,
{
    tokio::pin!(write);
    loop {
        if let Some(at) = *drain_deadline {
            tokio::select! {
                biased;
                _ = closed.as_mut() => return Ok(false),
                _ = sleep_until(at) => return Ok(false),
                result = &mut write => {
                    result?;
                    return Ok(true);
                }
            }
        } else {
            tokio::select! {
                biased;
                _ = closed.as_mut() => return Ok(false),
                _ = drain.as_mut() => {
                    let Some(at) = deadline() else {
                        return Ok(false);
                    };
                    *drain_deadline = Some(at);
                }
                result = &mut write => {
                    result?;
                    return Ok(true);
                }
            }
        }
    }
}

fn prepare_outgoing_frame(
    msg: OutgoingMessage,
    settings: &mut Option<BytesMut>,
) -> OutgoingFrame {
    match msg {
        OutgoingMessage::Open { data } => {
            // Prefix exactly the first queued open, in the same write.
            let framed = if let Some(mut settings) = settings.take() {
                settings.extend_from_slice(&data);
                settings.freeze()
            } else {
                data
            };
            OutgoingFrame::Bytes(framed)
        }
        OutgoingMessage::Buffered { data } => OutgoingFrame::Bytes(data),
        OutgoingMessage::Fin { stream_id } => OutgoingFrame::Fin {
            header: Frame::encode_header(Command::Fin, stream_id, 0),
            stream_id,
        },
    }
}

pub(super) async fn run<W: AsyncWrite + Unpin>(
    session: Weak<AnyTlsClientSession>,
    writer: W,
    outgoing: mpsc::Receiver<OutgoingMessage>,
    close_notify: Arc<Notify>,
    drain_notify: Arc<Notify>,
    settings: BytesMut,
    padding: Arc<PaddingFactory>,
) -> io::Result<()> {
    let mut padding_buf = BytesMut::new();
    run_with_padding_buf(
        session,
        writer,
        outgoing,
        close_notify,
        drain_notify,
        settings,
        padding,
        &mut padding_buf,
    )
    .await
}

async fn run_with_padding_buf<W: AsyncWrite + Unpin>(
    session: Weak<AnyTlsClientSession>,
    mut writer: W,
    mut outgoing: mpsc::Receiver<OutgoingMessage>,
    close_notify: Arc<Notify>,
    drain_notify: Arc<Notify>,
    settings: BytesMut,
    padding: Arc<PaddingFactory>,
    padding_buf: &mut BytesMut,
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
    let mut batch = WriteBatch::new();

    loop {
        if drain_deadline.is_some() {
            // Reject new submissions while allowing queued messages and
            // outstanding permits to drain under the existing deadline.
            outgoing.close();
        }
        let first = if let Some(frame) = batch.pending.take() {
            Some(frame)
        } else {
            let msg = if let Some(at) = drain_deadline {
                tokio::select! {
                    biased;
                    _ = &mut closed => return Ok(()),
                    _ = sleep_until(at) => return Ok(()),
                    msg = outgoing.recv() => msg,
                }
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
            msg.map(|msg| prepare_outgoing_frame(msg, &mut settings))
        };
        let Some(first) = first else { break; };
        let padded = packet < padding.stop();
        if padded {
            batch.first = Some(first);
        } else {
            // FIN ends this batch so later writes cannot delay the stream's EOF.
            batch.collect(
                first, &mut outgoing,
                |msg| prepare_outgoing_frame(msg, &mut settings),
                |frame| frame.finished_stream().is_some(),
            ).await;
        }
        let frames = batch.frames();
        let finished = frames.last().and_then(OutgoingFrame::finished_stream);
        let write = async {
            if padded {
                write_padded(
                    &mut writer, frames[0].as_ref(), &padding, &mut packet, padding_buf,
                ).await
            } else {
                write_vectored_slices(&mut writer, frames).await
            }
        };
        if !drive_write(
            write, &mut closed, &mut drain, &mut drain_deadline, &deadline,
        ).await? {
            return Ok(());
        }
        batch.clear();
        if padded && packet >= padding.stop() {
            *padding_buf = BytesMut::new();
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{proxy::AnyStream, session::SocksAddr};
    use tokio::io::{AsyncReadExt, duplex};
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn fin_releases_stream_before_later_write_under_backpressure() {
        let (client, mut peer) = duplex(128);
        let padding = Arc::new(PaddingFactory::new(b"stop=0").unwrap());
        let session = AnyTlsClientSession::new(AnyStream::new(client), "secret", padding)
            .await.unwrap();
        peer.read_exact(&mut [0; 34]).await.unwrap();

        let dest = SocksAddr::domain_name("example.com", 80);
        let mut closing = session.open_stream(&dest).await.unwrap();
        let mut busy = session.open_stream(&dest).await.unwrap();
        for expected in [Command::Settings, Command::Syn, Command::Psh, Command::Syn, Command::Psh] {
            let mut header = [0; FRAME_HEADER_SIZE];
            peer.read_exact(&mut header).await.unwrap();
            let (command, _, len) = Frame::decode_header(&header).unwrap();
            assert_eq!(command, expected);
            peer.read_exact(&mut vec![0; usize::from(len)]).await.unwrap();
        }

        // Both writes enqueue before yielding. Leave the peer's receive buffer
        // full after FIN, so the second stream's frame cannot be flushed.
        closing.shutdown().await.unwrap();
        busy.write_all(&[1; 1024]).await.unwrap();
        let mut header = [0; FRAME_HEADER_SIZE];
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(Frame::decode_header(&header).unwrap(), (Command::Fin, 1, 0));
        assert_eq!(timeout(Duration::from_secs(1), closing.read(&mut [0])).await
            .expect("later stream must not delay EOF").unwrap(), 0);
        assert_eq!(session.total_streams_count(), 1);
    }

    #[tokio::test]
    async fn steady_state_releases_padding_buf() {
        let (client, _server) = duplex(4096);
        let padding = Arc::new(PaddingFactory::new(b"stop=2\n1=64-64").unwrap());
        let session = AnyTlsClientSession::new(
            AnyStream::new(client),
            "secret",
            Arc::clone(&padding),
        )
        .await
        .unwrap();

        let (tx, rx) = mpsc::channel(4);
        let close_notify = Arc::new(Notify::new());
        let drain_notify = Arc::new(Notify::new());
        let (_writer_end, mut reader_end) = duplex(4096);
        let mut padding_buf = BytesMut::with_capacity(256);

        let mut frame1 = BytesMut::new();
        Frame::encode_parts(Command::Psh, 1, b"first", &mut frame1);
        tx.send(OutgoingMessage::Buffered {
            data: frame1.freeze(),
        })
        .await
        .unwrap();
        let mut frame2 = BytesMut::new();
        Frame::encode_parts(Command::Psh, 1, b"second", &mut frame2);
        tx.send(OutgoingMessage::Buffered {
            data: frame2.freeze(),
        })
        .await
        .unwrap();
        drop(tx);

        let drain_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = reader_end.read_to_end(&mut buf).await;
            buf
        });

        run_with_padding_buf(
            Arc::downgrade(&session),
            _writer_end,
            rx,
            close_notify,
            drain_notify,
            BytesMut::new(),
            padding,
            &mut padding_buf,
        )
        .await
        .unwrap();

        let wire = drain_task.await.unwrap();
        assert!(!wire.is_empty());
        assert_eq!(padding_buf.capacity(), 0, "padding_buf must be released in steady state");
    }
}
