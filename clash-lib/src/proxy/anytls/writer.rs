use bytes::{Bytes, BytesMut};
use std::{
    future::poll_fn,
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll, Waker, ready},
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

use super::{
    session::OutgoingMessage,
    types::{Command, FRAME_HEADER_SIZE, Frame},
};

const MAX_WRITE_BATCH_FRAMES: usize = 16;
const MAX_WRITE_BATCH_BYTES: usize =
    64 * 1024 + MAX_WRITE_BATCH_FRAMES * FRAME_HEADER_SIZE;
/// Flush after the batch crossing this threshold, without splitting the batch.
const MAX_UNFLUSHED_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BatchEnd {
    /// No more immediately ready frames in the channel.
    Drained,
    /// Stopped at a barrier frame (e.g. FIN) that must be flushed immediately.
    Barrier,
    /// Stopped due to frame-count or byte-size batch cap; more frames may be ready.
    Full,
}

impl BatchEnd {
    pub(super) fn should_flush(self, unflushed: usize) -> bool {
        self != Self::Full || unflushed >= MAX_UNFLUSHED_BYTES
    }
}

pub(super) struct WriteBatch<T> {
    pub(super) pending: Option<T>,
    first: Option<T>,
    multiple: Vec<T>,
    bytes: usize,
}

impl<T: AsRef<[u8]>> WriteBatch<T> {
    pub(super) fn new() -> Self {
        Self { pending: None, first: None, multiple: Vec::new(), bytes: 0 }
    }

    #[inline]
    pub(super) fn set_single(&mut self, frame: T) {
        self.bytes = frame.as_ref().len();
        self.first = Some(frame);
        self.multiple.clear();
    }

    #[inline]
    pub(super) fn byte_len(&self) -> usize {
        self.bytes
    }

    /// Drain already-queued frames without parking the worker thread or
    /// registering the task waker on `rx` (which would cause spurious wakeups
    /// while blocked writing to the socket).
    pub(super) fn collect<M>(
        &mut self,
        first: T,
        rx: &mut mpsc::Receiver<M>,
        mut prepare: impl FnMut(M) -> T,
        ends_batch: impl Fn(&T) -> bool,
    ) -> BatchEnd {
        self.bytes = first.as_ref().len();
        let last = ends_batch(&first);
        self.first = Some(first);
        if last {
            return BatchEnd::Barrier;
        }
        let mut cx = Context::from_waker(Waker::noop());
        while self.multiple.len() < MAX_WRITE_BATCH_FRAMES
            && self.bytes < MAX_WRITE_BATCH_BYTES
        {
            let Poll::Ready(Some(message)) = rx.poll_recv(&mut cx) else {
                return BatchEnd::Drained;
            };
            let next = prepare(message);
            let len = next.as_ref().len();
            if self.bytes + len > MAX_WRITE_BATCH_BYTES {
                self.pending = Some(next);
                return BatchEnd::Full;
            }
            if let Some(first) = self.first.take() {
                self.multiple.push(first);
            }
            self.bytes += len;
            let is_barrier = ends_batch(&next);
            self.multiple.push(next);
            if is_barrier {
                return BatchEnd::Barrier;
            }
        }
        BatchEnd::Full
    }

    pub(super) fn frames(&self) -> &[T] {
        if self.first.is_some() {
            self.first.as_slice()
        } else {
            &self.multiple
        }
    }

    pub(super) fn clear(&mut self) {
        self.bytes = 0;
        self.first = None;
        self.multiple.clear();
    }

    pub(super) fn stage_into(&self, staging: &mut BytesMut) {
        if staging.capacity() < self.bytes {
            *staging = BytesMut::with_capacity(self.bytes);
        } else {
            staging.clear();
        }
        for frame in self.frames() {
            staging.extend_from_slice(frame.as_ref());
        }
    }
}

/// A cursor borrows frame data only for the duration of one write attempt.
#[derive(Default)]
pub(super) struct VectoredCursor {
    index: usize,
    offset: usize,
}

impl VectoredCursor {
    pub(super) fn done(&self, frames: &[impl AsRef<[u8]>]) -> bool {
        self.index == frames.len()
    }

    pub(super) fn poll_write<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        cx: &mut Context<'_>,
        frames: &[impl AsRef<[u8]>],
    ) -> Poll<io::Result<usize>> {
        // Each queued frame includes at least its header.
        let tail = &frames[self.index..];
        let mut slices = [IoSlice::new(&[]); MAX_WRITE_BATCH_FRAMES];
        for (slot, frame) in slices.iter_mut().zip(tail) {
            *slot = IoSlice::new(frame.as_ref());
        }
        slices[0].advance(self.offset);
        let n = ready!(Pin::new(writer).poll_write_vectored(cx, &slices[..tail.len()]))?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        self.offset += n;
        for frame in tail {
            let len = frame.as_ref().len();
            if self.offset < len {
                break;
            }
            self.offset -= len;
            self.index += 1;
        }
        Poll::Ready(Ok(n))
    }
}

pub(super) async fn write_batch<W: AsyncWrite + Unpin, T: AsRef<[u8]>>(
    writer: &mut W,
    batch: &WriteBatch<T>,
    staging: &mut BytesMut,
    flush: bool,
) -> io::Result<()> {
    let frames = batch.frames();
    if frames.len() == 1 {
        writer.write_all(frames[0].as_ref()).await?;
    } else if !writer.is_write_vectored() {
        batch.stage_into(staging);
        writer.write_all(staging).await?;
    } else {
        let mut cursor = VectoredCursor::default();
        while !cursor.done(frames) {
            poll_fn(|cx| cursor.poll_write(writer, cx, frames)).await?;
        }
    }
    if flush {
        writer.flush().await?;
    }
    Ok(())
}

pub(super) enum OutgoingFrame {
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
    #[inline]
    pub(super) fn finished_stream(&self) -> Option<u32> {
        match self {
            Self::Fin { stream_id, .. } => Some(*stream_id),
            Self::Bytes(_) => None,
        }
    }
}

pub(super) fn prepare_outgoing_frame(
    msg: OutgoingMessage,
    settings: &mut Option<Bytes>,
) -> OutgoingFrame {
    match msg {
        OutgoingMessage::Open { data } => {
            // Prefix exactly the first queued open, in the same write.
            let framed = if let Some(settings) = settings.take() {
                let mut combined = BytesMut::with_capacity(settings.len() + data.len());
                combined.extend_from_slice(&settings);
                combined.extend_from_slice(&data);
                combined.freeze()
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
