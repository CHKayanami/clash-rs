use super::{read::MIN_READ_SPACE, write::poll_write_all, *};
use bytes::BytesMut;
use crate::{
    proxy::{
        AnyStream, ProxyStream,
        anytls::{
            stream::STREAM_CHANNEL_BUFFER,
            types::{Command, FRAME_HEADER_SIZE, Frame, FrameCodec, MAX_FRAME_DATA_SIZE},
        },
    },
    session::SocksAddr,
};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
    time::{Duration, timeout},
};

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
    let (writer_end, mut reader_end) = duplex(4096);
    let mut state = WriteState::new(rx, Bytes::new(), &padding);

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

    run_driver(
        Arc::downgrade(&session),
        writer_end,
        close_notify,
        drain_notify,
        &mut state,
    )
    .await
    .unwrap();

    let wire = drain_task.await.unwrap();
    assert!(!wire.is_empty());
    assert_eq!(state.padding_buf.capacity(), 0, "padding_buf must be released in steady state");
}

#[tokio::test]
async fn stalled_downstream_reader_does_not_block_outbound_writes() {
    timeout(Duration::from_secs(2), async {
        let (client, mut peer) = duplex(65536);
        let padding = Arc::new(PaddingFactory::new(b"stop=0").unwrap());
        let session = AnyTlsClientSession::new(
            AnyStream::new(client),
            "secret",
            padding,
        )
        .await
        .unwrap();
        peer.read_exact(&mut [0; 34]).await.unwrap();

        let dest = SocksAddr::domain_name("example.com", 80);
        let mut stalled = session.open_stream(&dest).await.unwrap();
        let mut writer_stream = session.open_stream(&dest).await.unwrap();
        for _ in [Command::Settings, Command::Syn, Command::Psh, Command::Syn, Command::Psh] {
            let mut header = [0; FRAME_HEADER_SIZE];
            peer.read_exact(&mut header).await.unwrap();
            let (_, _, len) = Frame::decode_header(&header).unwrap();
            peer.read_exact(&mut vec![0; usize::from(len)]).await.unwrap();
        }

        // Fill stream 1's receive channel plus one extra frame to block delivery.
        let mut flood = BytesMut::new();
        for _ in 0..=STREAM_CHANNEL_BUFFER {
            Frame::encode_parts(Command::Psh, stalled.id(), b"d", &mut flood);
        }
        peer.write_all(&flood).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Stream 2 must still be able to write and flush outbound data.
        writer_stream.write_all(b"uplink-ok").await.unwrap();
        writer_stream.flush().await.unwrap();

        let mut header = [0; FRAME_HEADER_SIZE];
        peer.read_exact(&mut header).await.unwrap();
        let (cmd, sid, len) = Frame::decode_header(&header).unwrap();
        assert_eq!((cmd, sid), (Command::Psh, writer_stream.id()));
        let mut payload = vec![0; usize::from(len)];
        peer.read_exact(&mut payload).await.unwrap();
        assert_eq!(payload, b"uplink-ok");

        // Draining stream 1 yields every queued frame including the parked one.
        let mut received = Vec::with_capacity(STREAM_CHANNEL_BUFFER + 1);
        while received.len() < STREAM_CHANNEL_BUFFER + 1 {
            let mut buf = [0u8; 32];
            let n = stalled.read(&mut buf).await.unwrap();
            assert!(n > 0);
            received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(received.len(), STREAM_CHANNEL_BUFFER + 1);
    })
    .await
    .unwrap();
}

struct NonVectoredCountingWriter {
    inner: DuplexStream,
    write_calls: Arc<AtomicUsize>,
}

impl AsyncRead for NonVectoredCountingWriter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for NonVectoredCountingWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_calls.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        false
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn non_vectored_writer_coalesces_batch_into_single_write() {
    let (client, _server) = duplex(4096);
    let padding = Arc::new(PaddingFactory::new(b"stop=0").unwrap());
    let session = AnyTlsClientSession::new(
        AnyStream::new(client),
        "secret",
        Arc::clone(&padding),
    )
    .await
    .unwrap();

    let (tx, rx) = mpsc::channel(8);
    let close_notify = Arc::new(Notify::new());
    let drain_notify = Arc::new(Notify::new());
    let (writer_end, mut reader_end) = duplex(4096);
    let write_calls = Arc::new(AtomicUsize::new(0));
    let wrapped = NonVectoredCountingWriter {
        inner: writer_end,
        write_calls: Arc::clone(&write_calls),
    };
    let mut state = WriteState::new(rx, Bytes::new(), &padding);

    let payloads = [b"alpha".as_slice(), b"bravo".as_slice(), b"charlie".as_slice()];
    for payload in payloads {
        let mut buf = BytesMut::new();
        Frame::encode_parts(Command::Psh, 1, payload, &mut buf);
        tx.send(OutgoingMessage::Buffered { data: buf.freeze() })
            .await
            .unwrap();
    }
    drop(tx);

    let reader_task = tokio::spawn(async move {
        let mut wire = Vec::new();
        reader_end.read_to_end(&mut wire).await.unwrap();
        wire
    });

    run_driver(
        Arc::downgrade(&session),
        wrapped,
        close_notify,
        drain_notify,
        &mut state,
    )
    .await
    .unwrap();

    let wire = reader_task.await.unwrap();
    assert_eq!(write_calls.load(Ordering::Relaxed), 1);

    let mut buf = BytesMut::from(wire.as_slice());
    for expected in payloads {
        let frame = FrameCodec::decode(&mut buf).unwrap().unwrap();
        assert_eq!(frame.cmd, Command::Psh);
        assert_eq!(frame.stream_id, 1);
        assert_eq!(frame.data.as_ref(), expected);
    }
    assert!(buf.is_empty());
}

struct RecordingReader {
    inner: DuplexStream,
    remaining_sizes: Arc<Mutex<Vec<usize>>>,
}

impl AsyncRead for RecordingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.remaining_sizes.lock().push(buf.remaining());
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for RecordingReader {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ProxyStream for RecordingReader {}

#[tokio::test]
async fn large_frame_read_reserves_capacity_without_tiny_reads() {
    timeout(Duration::from_secs(2), async {
        let (client, mut peer) = duplex(131072);
        let remaining_sizes = Arc::new(Mutex::new(Vec::new()));
        let wrapped = RecordingReader {
            inner: client,
            remaining_sizes: Arc::clone(&remaining_sizes),
        };
        let padding = Arc::new(PaddingFactory::new(b"stop=0").unwrap());
        let session = AnyTlsClientSession::new(
            AnyStream::dynamic(wrapped),
            "secret",
            padding,
        )
        .await
        .unwrap();
        let dest = SocksAddr::domain_name("example.com", 80);
        let mut stream = session.open_stream(&dest).await.unwrap();

        let p1 = vec![0x11u8; 32 * 1024];
        let p2 = vec![0x22u8; 48 * 1024];
        let mut frames = BytesMut::new();
        Frame::encode_parts(Command::Psh, stream.id(), &p1, &mut frames);
        Frame::encode_parts(Command::Psh, stream.id(), &p2, &mut frames);
        // Send a partial header + first chunk to force reserve on an incomplete large frame.
        peer.write_all(&frames[..FRAME_HEADER_SIZE + 100]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        peer.write_all(&frames[FRAME_HEADER_SIZE + 100..]).await.unwrap();

        let mut received = vec![0u8; p1.len() + p2.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received[..p1.len()], p1.as_slice());
        assert_eq!(&received[p1.len()..], p2.as_slice());

        let sizes = remaining_sizes.lock().clone();
        assert!(
            sizes.iter().all(|&n| n >= MIN_READ_SPACE),
            "observed tiny poll_read buffer sizes: {sizes:?}"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn poll_budget_bounds_small_frames_and_short_writes() {
    use std::task::Waker;

    // Part 1: decoding many small frames stops at MAX_OPS_PER_POLL.
    let (client, _server) = duplex(4096);
    let padding = Arc::new(PaddingFactory::new(b"stop=0").unwrap());
    let session = AnyTlsClientSession::new(
        AnyStream::new(client),
        "secret",
        Arc::clone(&padding),
    )
    .await
    .unwrap();
    let mut read_buf = BytesMut::with_capacity(8 * 1024);
    for _ in 0..100 {
        Frame::encode_parts(Command::Waste, 0, b"x", &mut read_buf);
    }
    let expected_remaining = read_buf.len() - MAX_OPS_PER_POLL * (FRAME_HEADER_SIZE + 1);
    let (mut transport, _peer) = duplex(4096);
    let mut read_state = ReadState::new();
    read_state.buf = read_buf;
    let mut cx = Context::from_waker(Waker::noop());
    let res = read_state.poll(&Arc::downgrade(&session), &mut transport, &mut cx);
    assert!(res.is_pending());
    assert_eq!(read_state.buf.len(), expected_remaining);

    // Part 2: sustained short writes stop at MAX_OPS_PER_POLL.
    struct ShortWriteIo {
        chunk: usize,
        calls: usize,
        written: Vec<u8>,
    }
    impl AsyncWrite for ShortWriteIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.calls += 1;
            let n = buf.len().min(self.chunk);
            self.written.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let payload = vec![0xCDu8; 8 * 1024];
    let mut io = ShortWriteIo {
        chunk: 128,
        calls: 0,
        written: Vec::new(),
    };
    let mut offset = 0;
    let mut budget = PollBudget::new();
    let res = poll_write_all(&mut io, &mut cx, &payload, &mut offset, &mut budget);
    assert!(res.is_pending());
    assert_eq!(io.calls, MAX_OPS_PER_POLL);
    assert_eq!(offset, MAX_OPS_PER_POLL * 128);
    while offset < payload.len() {
        let mut budget = PollBudget::new();
        let _ = poll_write_all(&mut io, &mut cx, &payload, &mut offset, &mut budget);
    }
    assert_eq!(io.written, payload);
}

#[tokio::test]
async fn read_budget_charges_payload_once_across_decodes() {
    use std::task::Waker;

    let (client, _server) = duplex(4096);
    let session = AnyTlsClientSession::new(
        AnyStream::new(client), "secret", PaddingFactory::default_factory(),
    ).await.unwrap();
    let frame_len = FRAME_HEADER_SIZE + MAX_FRAME_DATA_SIZE;
    let mut wire = BytesMut::new();
    let payload = vec![1; MAX_FRAME_DATA_SIZE];
    for _ in 0..9 {
        Frame::encode_parts(Command::Psh, 1, &payload, &mut wire);
    }
    let mut input = &wire[..];
    // The first six frames fit the byte budget. Decoding them must not
    // exhaust it. The next read crosses the threshold and defers decoding.
    let buf = BytesMut::with_capacity(6 * frame_len);
    let mut state = ReadState::new();
    state.buf = buf;
    let mut cx = Context::from_waker(Waker::noop());
    let weak = Arc::downgrade(&session);
    assert!(state.poll(&weak, &mut input, &mut cx).is_pending());
    assert_eq!(state.epoch, 2);
    assert_eq!(state.buf.len(), 3 * frame_len);
    assert!(matches!(
        state.poll(&weak, &mut input, &mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(state.buf.is_empty());
}

#[tokio::test]
async fn padding_yields_on_check_marks_and_resumes_direct_write() {
    use std::task::Waker;

    let scheme = format!("stop=2\n1={}2-2,10-10", "c,".repeat(MAX_OPS_PER_POLL));
    let padding = Arc::new(PaddingFactory::new(scheme.as_bytes()).unwrap());
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(OutgoingMessage::Buffered {
        data: Bytes::from_static(b"abcd"),
    }).unwrap();
    drop(tx);
    let mut state = WriteState::new(rx, Bytes::new(), &padding);
    let mut cx = Context::from_waker(Waker::noop());
    let mut wire = Vec::new();
    let weak = Weak::new();
    assert!(state.poll(&weak, &mut wire, &mut cx, false).is_pending());
    assert!(wire.is_empty());
    assert!(matches!(
        state.poll(&weak, &mut wire, &mut cx, false),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(&wire[..4], b"abcd");
    assert_eq!(&wire[4..11], &Frame::encode_header(Command::Waste, 0, 1));
    assert_eq!(&wire[11..], &[0]);
}

#[tokio::test]
async fn queued_frames_flush_on_threshold_or_drain() {
    // Exact frame cap, one extra frame, then five 60 KiB frames crossing
    // the soft byte threshold with a sixth frame left to drain.
    assert_flush_count(32, 2, 1).await;
    assert_flush_count(33, 2, 1).await;
    assert_flush_count(6, 60 * 1024, 2).await;
}

async fn assert_flush_count(count: usize, size: usize, expected: usize) {
    struct FlushCountingWriter {
        inner: DuplexStream,
        flushes: Arc<AtomicUsize>,
    }
    impl AsyncRead for FlushCountingWriter {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for FlushCountingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            self.flushes.fetch_add(1, Ordering::Relaxed);
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    let (client, _server) = duplex(4096);
    let padding = Arc::new(PaddingFactory::new(b"stop=0").unwrap());
    let session = AnyTlsClientSession::new(
        AnyStream::new(client),
        "secret",
        Arc::clone(&padding),
    )
    .await
    .unwrap();

    let (tx, rx) = mpsc::channel(64);
    let close_notify = Arc::new(Notify::new());
    let drain_notify = Arc::new(Notify::new());
    let (writer_end, mut reader_end) = duplex(64 * 1024);
    let flushes = Arc::new(AtomicUsize::new(0));
    let wrapped = FlushCountingWriter {
        inner: writer_end,
        flushes: Arc::clone(&flushes),
    };
    let mut state = WriteState::new(rx, Bytes::new(), &padding);

    let payload = vec![1; size];
    for _ in 0..count {
        let mut buf = BytesMut::new();
        Frame::encode_parts(Command::Psh, 1, &payload, &mut buf);
        tx.try_send(OutgoingMessage::Buffered { data: buf.freeze() })
            .unwrap();
    }
    drop(tx);

    let reader_task = tokio::spawn(async move {
        let mut wire = Vec::new();
        reader_end.read_to_end(&mut wire).await.unwrap();
        wire
    });

    run_driver(
        Arc::downgrade(&session),
        wrapped,
        close_notify,
        drain_notify,
        &mut state,
    )
    .await
    .unwrap();

    let wire = reader_task.await.unwrap();
    assert_eq!(wire.len(), count * (FRAME_HEADER_SIZE + size));
    assert_eq!(flushes.load(Ordering::Relaxed), expected);
}

#[tokio::test]
async fn repeated_backpressure_releases_each_sender_before_fin() {
    use std::task::Waker;

    let (client, _server) = duplex(4096);
    let session = AnyTlsClientSession::new(
        AnyStream::new(client), "secret", PaddingFactory::default_factory(),
    ).await.unwrap();
    let weak = Arc::downgrade(&session);
    let dest = SocksAddr::domain_name("example.test", 80);
    let mut state = ReadState::new();
    let mut cx = Context::from_waker(Waker::noop());
    for byte in [1, 2] {
        let mut stream = session.open_stream(&dest).await.unwrap();
        for _ in 0..=STREAM_CHANNEL_BUFFER {
            Frame::encode_parts(Command::Psh, stream.id(), &[byte], &mut state.buf);
        }
        Frame::encode_parts(Command::Fin, stream.id(), &[], &mut state.buf);
        let mut input: &[u8] = &[];
        assert!(state.poll(&weak, &mut input, &mut cx).is_pending());
        assert_eq!(state.buf.len(), FRAME_HEADER_SIZE);
        assert_eq!(stream.read_u8().await.unwrap(), byte);
        assert!(matches!(
            state.poll(&weak, &mut input, &mut cx),
            Poll::Ready(Ok(()))
        ));
        let mut received = Vec::new();
        timeout(Duration::from_secs(1), stream.read_to_end(&mut received))
            .await.expect("completed delivery must not retain a sender").unwrap();
        assert_eq!(received, vec![byte; STREAM_CHANNEL_BUFFER]);
    }
}

#[tokio::test]
async fn vectored_short_writes_resume_across_frame_boundaries() {
    let padding = PaddingFactory::new(b"stop=0").unwrap();
    let (tx, rx) = mpsc::channel(8);
    let mut expected = Vec::new();
    for size in [1, 6, 2, 13, 3] {
        let data = Frame::data(1, Bytes::from(vec![size as u8; size])).encode();
        expected.extend_from_slice(&data);
        tx.try_send(OutgoingMessage::Buffered { data }).unwrap();
    }
    drop(tx);
    // Eleven bytes span the first frame and part of the following header.
    let (mut writer, mut peer) = duplex(11);
    assert!(writer.is_write_vectored());
    let mut state = WriteState::new(rx, Bytes::new(), &padding);
    let weak = Weak::new();
    let mut received = vec![0; expected.len()];
    timeout(Duration::from_secs(1), async {
        let write = poll_fn(|cx| state.poll(&weak, &mut writer, cx, false));
        tokio::try_join!(write, peer.read_exact(&mut received)).unwrap();
    }).await.unwrap();
    assert_eq!(received, expected);
}
