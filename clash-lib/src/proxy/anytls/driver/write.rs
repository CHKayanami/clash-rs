use bytes::{Bytes, BytesMut};
use std::{
    io,
    pin::Pin,
    sync::Weak,
    task::{Context, Poll, ready},
};
use tokio::{io::AsyncWrite, sync::mpsc};

use super::{
    AnyTlsClientSession, OutgoingMessage, PaddingFactory, PollBudget,
    padding::PaddingState,
};
use crate::proxy::anytls::writer::{
    OutgoingFrame, VectoredCursor, WriteBatch, prepare_outgoing_frame,
};

pub(super) fn poll_write_all<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cx: &mut Context<'_>,
    data: &[u8],
    offset: &mut usize,
    budget: &mut PollBudget,
) -> Poll<io::Result<()>> {
    while *offset < data.len() {
        ready!(budget.check(cx));
        let n = ready!(Pin::new(&mut *writer).poll_write(cx, &data[*offset..]))?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        *offset += n;
        budget.consume(n);
    }
    Poll::Ready(Ok(()))
}

enum Source {
    Single(usize),
    Staged(usize),
    Vectored(VectoredCursor),
}

enum Phase<'a> {
    Idle,
    Padding(PaddingState<'a>),
    Writing { source: Source, flush: bool },
    Flushing,
    ShuttingDown,
}

pub(super) struct WriteState<'a> {
    pub(super) outgoing: mpsc::Receiver<OutgoingMessage>,
    settings: Option<Bytes>,
    padding: &'a PaddingFactory,
    packet: u32,
    batch: WriteBatch<OutgoingFrame>,
    phase: Phase<'a>,
    unflushed: usize,
    pub(super) padding_buf: BytesMut,
    staging: BytesMut,
}

impl<'a> WriteState<'a> {
    pub(super) fn new(
        outgoing: mpsc::Receiver<OutgoingMessage>,
        settings: Bytes,
        padding: &'a PaddingFactory,
    ) -> Self {
        Self {
            outgoing,
            settings: Some(settings),
            padding,
            packet: 1,
            batch: WriteBatch::new(),
            phase: Phase::Idle,
            unflushed: 0,
            padding_buf: BytesMut::new(),
            staging: BytesMut::new(),
        }
    }

    fn start_batch(&mut self, first: OutgoingFrame, writer: &impl AsyncWrite) {
        if self.packet < self.padding.stop() {
            self.batch.set_single(first);
            let steps = self.padding.steps(self.packet);
            self.phase = Phase::Padding(PaddingState::new(steps));
            return;
        }

        let end = self.batch.collect(
            first,
            &mut self.outgoing,
            |msg| prepare_outgoing_frame(msg, &mut self.settings),
            |frame| frame.finished_stream().is_some(),
        );
        self.unflushed += self.batch.byte_len();
        let source = if self.batch.frames().len() == 1 {
            Source::Single(0)
        } else if writer.is_write_vectored() {
            Source::Vectored(VectoredCursor::default())
        } else {
            self.batch.stage_into(&mut self.staging);
            Source::Staged(0)
        };
        self.phase = Phase::Writing {
            source,
            flush: end.should_flush(self.unflushed),
        };
    }

    fn finish_batch(&mut self, session: &Weak<AnyTlsClientSession>) {
        let fin = self.batch.frames().last().and_then(OutgoingFrame::finished_stream);
        self.batch.clear();
        self.phase = Phase::Idle;
        // FIN is a barrier. Its slot remains held until the flush completes.
        if let Some(id) = fin && let Some(session) = session.upgrade() {
            session.unregister_stream(id);
        }
    }

    pub(super) fn poll<W: AsyncWrite + Unpin>(
        &mut self,
        session: &Weak<AnyTlsClientSession>,
        writer: &mut W,
        cx: &mut Context<'_>,
        draining: bool,
    ) -> Poll<io::Result<()>> {
        let mut budget = PollBudget::new();
        loop {
            ready!(budget.check(cx));
            match &mut self.phase {
                Phase::Idle => {
                    let first = if let Some(frame) = self.batch.pending.take() {
                        frame
                    } else {
                        match self.outgoing.poll_recv(cx) {
                            Poll::Ready(Some(msg)) => {
                                prepare_outgoing_frame(msg, &mut self.settings)
                            }
                            _ if self.unflushed > 0 => {
                                self.phase = Phase::Flushing;
                                continue;
                            }
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(None) if draining => {
                                self.phase = Phase::ShuttingDown;
                                continue;
                            }
                            Poll::Ready(None) => return Poll::Ready(Ok(())),
                        }
                    };
                    self.start_batch(first, writer);
                }
                Phase::Padding(padding) => {
                    let data = self.batch.frames()[0].as_ref();
                    ready!(padding.poll(
                        writer, cx, data, &mut self.padding_buf, &mut budget,
                    ))?;
                    self.packet += 1;
                    if self.packet >= self.padding.stop() {
                        self.padding_buf = BytesMut::new();
                    }
                    self.finish_batch(session);
                }
                Phase::Writing { source, flush } => {
                    let frames = self.batch.frames();
                    match source {
                        Source::Single(offset) => {
                            ready!(poll_write_all(
                                writer, cx, frames[0].as_ref(), offset, &mut budget,
                            ))?;
                        }
                        Source::Staged(offset) => {
                            ready!(poll_write_all(
                                writer, cx, &self.staging, offset, &mut budget,
                            ))?;
                        }
                        Source::Vectored(cursor) => {
                            while !cursor.done(frames) {
                                ready!(budget.check(cx));
                                let n = ready!(cursor.poll_write(writer, cx, frames))?;
                                budget.consume(n);
                            }
                        }
                    }
                    if *flush {
                        self.phase = Phase::Flushing;
                    } else {
                        self.finish_batch(session);
                    }
                }
                Phase::Flushing => {
                    ready!(Pin::new(&mut *writer).poll_flush(cx))?;
                    budget.consume(0);
                    self.unflushed = 0;
                    self.finish_batch(session);
                }
                Phase::ShuttingDown => return Pin::new(writer).poll_shutdown(cx),
            }
        }
    }
}
