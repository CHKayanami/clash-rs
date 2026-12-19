use bytes::{BufMut, BytesMut};
use std::{
    io,
    pin::Pin,
    slice::Iter,
    task::{Context, Poll, ready},
};
use tokio::io::AsyncWrite;

use super::{PollBudget, write::poll_write_all};
use crate::proxy::anytls::{
    padding::{CHECK_MARK, Step},
    types::{Command, FRAME_HEADER_SIZE, Frame, MAX_FRAME_DATA_SIZE},
};

enum Segment {
    Next,
    Direct { offset: usize, end: usize },
    Buffered { offset: usize },
    Flush,
}

pub(super) struct PaddingState<'a> {
    steps: Iter<'a, Step>,
    consumed: usize,
    segment: Segment,
}

impl<'a> PaddingState<'a> {
    pub(super) fn new(steps: &'a [Step]) -> Self {
        Self { steps: steps.iter(), consumed: 0, segment: Segment::Next }
    }

    // Advance the source once per segment. Partial writes resume using
    // the segment offset, so a random size is never sampled twice.
    fn next_segment(&mut self, data: &[u8], buf: &mut BytesMut) -> bool {
        let start = self.consumed;
        let remaining = data.len() - start;
        let target = match self.steps.next().map(Step::sample) {
            Some(CHECK_MARK) => return remaining > 0,
            Some(size) => size as usize,
            None if remaining == 0 => return false,
            None => remaining,
        };
        let len = target.min(remaining);
        self.consumed += len;
        if let Some(waste) = target.checked_sub(len + FRAME_HEADER_SIZE) {
            let waste = waste.min(MAX_FRAME_DATA_SIZE);
            buf.clear();
            buf.reserve(len + FRAME_HEADER_SIZE + waste);
            buf.extend_from_slice(&data[start..self.consumed]);
            buf.extend_from_slice(&Frame::encode_header(Command::Waste, 0, waste as u16));
            buf.put_bytes(0, waste);
            self.segment = Segment::Buffered { offset: 0 };
        } else if len > 0 {
            self.segment = Segment::Direct { offset: start, end: self.consumed };
        }
        true
    }

    pub(super) fn poll<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        cx: &mut Context<'_>,
        data: &[u8],
        buf: &mut BytesMut,
        budget: &mut PollBudget,
    ) -> Poll<io::Result<()>> {
        loop {
            ready!(budget.check(cx));
            match &mut self.segment {
                Segment::Next => {
                    // Check marks and small waste targets may perform no I/O.
                    budget.consume(0);
                    if !self.next_segment(data, buf) {
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
                Segment::Direct { offset, end } => {
                    ready!(poll_write_all(writer, cx, &data[..*end], offset, budget))?;
                }
                Segment::Buffered { offset } => {
                    ready!(poll_write_all(writer, cx, buf, offset, budget))?;
                }
                Segment::Flush => {
                    ready!(Pin::new(&mut *writer).poll_flush(cx))?;
                    budget.consume(0);
                    self.segment = Segment::Next;
                    continue;
                }
            }
            self.segment = Segment::Flush;
        }
    }
}
