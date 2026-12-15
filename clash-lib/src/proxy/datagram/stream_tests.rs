use super::*;
use futures::future::poll_fn;

#[tokio::test]
async fn single_packet_copy_depends_on_transport_and_size() {
    let mut writer = PacketWriter::default();
    for (vectored, len, copied) in [
        (false, COALESCE_PAYLOAD_LIMIT, true),
        (false, COALESCE_PAYLOAD_LIMIT + 1, false),
        (true, 32, false),
    ] {
        let payload = Bytes::from(vec![7; len]);
        writer.prepare(vectored, payload.clone(), |buf| {
            buf.put_slice(b"hdr");
            Ok(())
        }).unwrap();
        if copied {
            assert_eq!(writer.header.len(), len + 3);
            assert!(writer.payload.is_empty());
        } else {
            assert_eq!(writer.header.len(), 3);
            assert_eq!(writer.payload.as_ptr(), payload.as_ptr());
        }
        let mut wire = Vec::new();
        poll_fn(|cx| writer.poll_flush(&mut wire, cx)).await.unwrap();
        assert_eq!(&wire[..3], b"hdr");
        assert_eq!(&wire[3..], &payload[..]);
    }
}

#[derive(Default)]
struct LimitedWriter {
    wire: Vec<u8>,
    vectored_writes: Vec<(usize, usize)>,
    scalar_writes: Vec<usize>,
}

impl AsyncWrite for LimitedWriter {
    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>, _: &mut Context<'_>, bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        assert_eq!(bufs.len(), 2);
        let header = bufs[0].len().min(2);
        let payload = bufs[1].len().min(2 - header);
        self.vectored_writes.push((header, payload));
        self.wire.extend_from_slice(&bufs[0][..header]);
        self.wire.extend_from_slice(&bufs[1][..payload]);
        Poll::Ready(Ok(header + payload))
    }

    fn poll_write(
        mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = buf.len().min(2);
        self.scalar_writes.push(n);
        self.wire.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn partial_vectored_writes_cross_header_boundary() {
    let mut stream = LimitedWriter::default();
    let mut writer = PacketWriter::default();
    writer.prepare(stream.is_write_vectored(), Bytes::from_static(b"abcdef"), |buf| {
        buf.put_slice(b"hdr");
        Ok(())
    }).unwrap();
    poll_fn(|cx| writer.poll_flush(&mut stream, cx)).await.unwrap();
    assert_eq!(stream.vectored_writes, [(2, 0), (1, 1)]);
    assert_eq!(stream.scalar_writes, [2, 2, 1]);
    assert_eq!(stream.wire, b"hdrabcdef");
}
