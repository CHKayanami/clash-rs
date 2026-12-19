use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::BytesMut;
use tokio::io::AsyncWrite;

// None also covers the initial IV/salt, which must wait for the first record.
#[derive(Default)]
pub(super) struct PendingWrite {
    pos: Option<usize>,
    error: Option<io::Error>,
}

impl PendingWrite {
    pub fn poll_drain<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut S,
        buffer: &mut BytesMut,
    ) -> Poll<io::Result<()>> {
        if let Some(error) = self.error.take() {
            return Poll::Ready(Err(error));
        }
        let Some(pos) = &mut self.pos else {
            return Poll::Ready(Ok(()));
        };
        while *pos < buffer.len() {
            let n = ready!(Pin::new(&mut *stream).poll_write(cx, &buffer[*pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            *pos += n;
        }
        buffer.clear();
        self.pos = None;
        Poll::Ready(Ok(()))
    }

    // Once encrypted, the plaintext belongs to us. Both backpressure and write
    // failures apply to the next write or flush, never to the count returned
    // for this input.
    pub fn submit<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut S,
        buffer: &mut BytesMut,
    ) {
        self.pos = Some(0);
        if let Poll::Ready(Err(error)) = self.poll_drain(cx, stream, buffer) {
            self.error = Some(error);
        }
    }
}

/// A record can end in the middle of any input slice. No borrowed slice
/// survives encryption or a return to the caller.
pub(super) struct Plaintext<'a> {
    slices: &'a [IoSlice<'a>],
    offset: usize,
}

impl<'a> Plaintext<'a> {
    pub fn new(slices: &'a [IoSlice<'a>]) -> Self {
        Self { slices, offset: 0 }
    }

    pub fn prefix_len(&self, limit: usize) -> usize {
        let Some((first, rest)) = self.slices.split_first() else { return 0; };
        let mut len = (first.len() - self.offset).min(limit);
        for slice in rest {
            if len == limit { break; }
            len += slice.len().min(limit - len);
        }
        len
    }

    pub fn append(&mut self, buffer: &mut BytesMut, mut len: usize) {
        while len != 0 {
            let slice = &self.slices[0][self.offset..];
            let n = len.min(slice.len());
            buffer.extend_from_slice(&slice[..n]);
            len -= n;
            if n == slice.len() {
                self.slices = &self.slices[1..];
                self.offset = 0;
            } else {
                self.offset += n;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_len_counts_only_unconsumed_bytes() {
        let slices = [IoSlice::new(b"abc"), IoSlice::new(&[]), IoSlice::new(b"defg")];
        let mut input = Plaintext::new(&slices);
        let mut out = BytesMut::new();
        input.append(&mut out, 2);
        assert_eq!(input.prefix_len(0), 0);
        assert_eq!(input.prefix_len(3), 3);
        assert_eq!(input.prefix_len(usize::MAX), 5);
        input.append(&mut out, 3);
        assert_eq!(input.prefix_len(usize::MAX), 2);
        input.append(&mut out, 2);
        assert_eq!(input.prefix_len(usize::MAX), 0);
        assert_eq!(&out[..], b"abcdefg");
    }
}
