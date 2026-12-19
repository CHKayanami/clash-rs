//! Multiplexed server session. FIN closes one stream, not its TLS transport.

use bytes::{Bytes, BytesMut};
use std::{
    collections::HashMap,
    future::Future,
    io,
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    sync::mpsc,
    task::{Id, JoinSet, spawn},
    time::{Duration, sleep, timeout},
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use tracing::debug;

use crate::{
    proxy::anytls::{
        stream::STREAM_CHANNEL_BUFFER,
        types::{Command, Frame, FrameCodec},
        writer::{WriteBatch, write_batch},
    },
    proxy::transport::uot::UDP_OVER_TCP_V2_MAGIC_HOST,
    session::SocksAddr,
};

use super::stream::{InboundStream, writer_closed};

const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const OUTGOING_BUFFER_SIZE: usize = STREAM_CHANNEL_BUFFER * 8;

/// Keeps partial frames across cancelled reads in the session select loop.
struct FrameReader<R> {
    reader: R,
    buffer: BytesMut,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            buffer: BytesMut::with_capacity(8192),
        }
    }

    async fn read(&mut self) -> io::Result<Option<Frame>> {
        loop {
            if let Some(frame) = FrameCodec::decode(&mut self.buffer)? {
                return Ok(Some(frame));
            }
            if self.reader.read_buf(&mut self.buffer).await? == 0 {
                return if self.buffer.is_empty() {
                    Ok(None)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated AnyTLS frame",
                    ))
                };
            }
        }
    }
}

enum StreamState {
    Pending,
    Draining(Id),
    Active {
        incoming: mpsc::Sender<Bytes>,
        fin: CancellationToken,
        task_id: Id,
    },
}

async fn write_frames<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut outgoing: mpsc::Receiver<Bytes>,
) -> io::Result<()> {
    let mut batch = WriteBatch::new();
    let mut staging = BytesMut::new();
    let mut unflushed_bytes = 0usize;
    loop {
        let first = if let Some(frame) = batch.pending.take() {
            frame
        } else if unflushed_bytes > 0 {
            let polled = {
                let mut cx = Context::from_waker(Waker::noop());
                outgoing.poll_recv(&mut cx)
            };
            match polled {
                Poll::Ready(Some(frame)) => frame,
                Poll::Ready(None) => {
                    writer.flush().await?;
                    break;
                }
                Poll::Pending => {
                    writer.flush().await?;
                    unflushed_bytes = 0;
                    let Some(frame) = outgoing.recv().await else {
                        break;
                    };
                    frame
                }
            }
        } else {
            let Some(frame) = outgoing.recv().await else {
                break;
            };
            frame
        };
        let end = batch.collect(
            first,
            &mut outgoing,
            |frame| frame,
            |frame| frame.first().copied() == Some(Command::Fin as u8),
        );
        unflushed_bytes += batch.byte_len();
        let flush = end.should_flush(unflushed_bytes);
        write_batch(&mut writer, &batch, &mut staging, flush).await?;
        batch.clear();
        if flush {
            unflushed_bytes = 0;
        }
    }
    Ok(())
}

struct ServerSession<F> {
    streams: HashMap<u32, StreamState>,
    outgoing: mpsc::Sender<Bytes>,
    tasks: JoinSet<u32>,
    dispatch: F,
    started: bool,
}

impl<F, D> ServerSession<F>
where
    F: Fn(SocksAddr, InboundStream, CancellationToken) -> D,
    D: Future<Output = ()> + Send + 'static,
{
    async fn send(&self, frame: Frame) -> io::Result<()> {
        self.outgoing.send(frame.encode()).await.map_err(writer_closed)
    }

    async fn open_stream(&mut self, stream_id: u32, data: Bytes) -> io::Result<()> {
        let mut cursor = io::Cursor::new(&data[..]);
        let dest = match SocksAddr::read_from(&mut cursor).await {
            Ok(dest) => dest,
            Err(err) => {
                debug!("anytls inbound destination parse failed: {err}");
                self.streams.remove(&stream_id);
                return self.send(Frame::control(Command::Fin, stream_id)).await;
            }
        };
        let consumed = cursor.position() as usize;
        let (incoming, incoming_rx) = mpsc::channel(STREAM_CHANNEL_BUFFER);
        let cancel = CancellationToken::new();
        let app = InboundStream::new(
            stream_id, incoming_rx, self.outgoing.clone(), cancel.clone(),
        );
        let udp = dest.host() == UDP_OVER_TCP_V2_MAGIC_HOST;
        let fin = CancellationToken::new();
        let peer_fin = fin.clone();
        let dispatch = (self.dispatch)(dest, app, cancel.clone());
        let cancel_on_drop = cancel.clone().drop_guard();
        let task = self.tasks.spawn(async move {
            let _cancel_on_drop = cancel_on_drop;
            tokio::pin!(dispatch);
            tokio::select! {
                _ = &mut dispatch => {}
                _ = peer_fin.cancelled() => {
                    // TCP sees EOF after queued payloads. UoT owns a separate
                    // dispatcher task that must be signalled immediately.
                    if udp {
                        cancel.cancel();
                    }
                    if timeout(DRAIN_TIMEOUT, dispatch).await.is_err() {
                        debug!("AnyTLS stream {stream_id} drain timed out");
                    }
                }
            }
            stream_id
        });
        if consumed < data.len() {
            let _ = incoming.send(data.slice(consumed..)).await;
        }
        self.streams.insert(stream_id, StreamState::Active {
            incoming, fin, task_id: task.id(),
        });
        self.started = true;
        Ok(())
    }

    async fn handle_frame(&mut self, frame: Frame) -> io::Result<()> {
        match frame.cmd {
            Command::Syn => {
                if self.streams.insert(frame.stream_id, StreamState::Pending)
                    .is_some()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData, "duplicate AnyTLS SYN",
                    ));
                }
            }
            Command::Psh => match self.streams.get(&frame.stream_id) {
                Some(StreamState::Pending) => {
                    self.open_stream(frame.stream_id, frame.data).await?;
                }
                Some(StreamState::Active { incoming, .. }) if !frame.data.is_empty() => {
                    // The bounded queue backpressures the shared transport.
                    let _ = incoming.send(frame.data).await;
                }
                _ => {}
            },
            Command::Fin => {
                match self.streams.remove(&frame.stream_id) {
                    Some(StreamState::Active { fin, task_id, .. }) => {
                        // Keep the ID reserved until the old writer exits.
                        self.streams.insert(frame.stream_id, StreamState::Draining(task_id));
                        fin.cancel();
                    }
                    Some(state @ StreamState::Draining(_)) => {
                        self.streams.insert(frame.stream_id, state);
                    }
                    Some(StreamState::Pending) | None => {}
                }
            }
            Command::HeartRequest => {
                self.send(Frame::control(Command::HeartResponse, frame.stream_id))
                    .await?;
            }
            Command::Alert => return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                String::from_utf8_lossy(&frame.data).into_owned(),
            )),
            Command::Settings | Command::Waste | Command::HeartResponse => {}
            _ => return Err(io::Error::new(
                io::ErrorKind::InvalidData, "unexpected AnyTLS client command",
            )),
        }
        Ok(())
    }

    async fn run<R: AsyncRead + Unpin>(
        &mut self, mut reader: FrameReader<R>,
    ) -> io::Result<()> {
        // Dispatcher cannot confirm the target dial, so advertise v1.
        self.send(Frame::with_data(
            Command::ServerSettings, 0, Bytes::from_static(b"v=1"),
        )).await?;

        let first_stream_timeout = sleep(Duration::from_secs(10));
        tokio::pin!(first_stream_timeout);
        let mut handshake_frames = 0;
        loop {
            tokio::select! {
                _ = &mut first_stream_timeout, if !self.started => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut,
                        "AnyTLS first stream handshake timed out"));
                }
                result = reader.read() => match result? {
                    Some(frame) => {
                        if !self.started {
                            handshake_frames += 1;
                            if handshake_frames > 64 {
                                return Err(io::Error::new(io::ErrorKind::InvalidData,
                                    "too many AnyTLS handshake frames"));
                            }
                        }
                        self.handle_frame(frame).await?;
                    }
                    None => return Ok(()),
                },
                Some(result) = self.tasks.join_next_with_id(), if !self.tasks.is_empty() => {
                    let (id, stream_id) = result.map_err(io::Error::other)?;
                    match self.streams.get(&stream_id) {
                        Some(StreamState::Active { task_id, .. }) if *task_id == id => {
                            self.streams.remove(&stream_id);
                            self.send(Frame::control(Command::Fin, stream_id)).await?;
                        }
                        Some(StreamState::Draining(task_id)) if *task_id == id => {
                            self.streams.remove(&stream_id);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

pub(super) async fn run_session<T, F, D>(transport: T, dispatch: F) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(SocksAddr, InboundStream, CancellationToken) -> D,
    D: Future<Output = ()> + Send + 'static,
{
    let (reader, writer) = split(transport);
    let (outgoing, outgoing_rx) = mpsc::channel(OUTGOING_BUFFER_SIZE);
    let mut session = ServerSession {
        streams: HashMap::new(),
        outgoing,
        tasks: JoinSet::new(),
        dispatch,
        started: false,
    };
    let mut writer = AbortOnDropHandle::new(spawn(write_frames(writer, outgoing_rx)));
    // A broken transport must interrupt even a blocked send to a stream.
    tokio::select! {
        biased;
        result = &mut writer => result.map_err(io::Error::other)?,
        result = session.run(FrameReader::new(reader)) => result,
    }
}

#[cfg(test)]
mod tests;
