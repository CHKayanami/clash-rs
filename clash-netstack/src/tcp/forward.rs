//! Native socket handoff. All I/O is polled by the owning stack task; neither
//! protocol buffer slices nor raw descriptors escape a synchronous poll operation.
use super::{buffers::Buffers, driver::OUTPUT_BYTES, protocol as tcp};
use crate::{
    tcp::listener::{TcpStreamHandle, closed_error},
    tcp::stream::TcpStream,
};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::atomic::Ordering,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep, sleep_until};
#[cfg(unix)]
use std::io::IoSliceMut;
#[cfg(not(unix))]
use tokio::io::{AsyncRead, ReadBuf};
use tokio::{
    io::AsyncWrite,
    net::TcpStream as NativeTcpStream,
    sync::oneshot,
};

pub type ForwardCounter = Box<dyn FnMut(usize, usize) + Send + Sync>;
type ForwardResult = io::Result<(u64, u64)>;
// Keep in sync with COPY_IDLE_TIMEOUT in clash-lib/src/common/io/mod.rs.
const IDLE_TIMEOUT: Duration = Duration::from_secs(180);

pub(crate) struct ForwardRequest {
    pub socket: NativeTcpStream,
    pub prefix: Vec<u8>,
    pub counter: ForwardCounter,
    pub done: oneshot::Sender<ForwardResult>,
}

pub(crate) struct Forward {
    request: ForwardRequest,
    offset: usize,
    upload: u64,
    download: u64,
    upload_done: bool,
    download_done: bool,
    last_active: Instant,
    timer: Pin<Box<Sleep>>,
}

impl TcpStream {
    /// Transfer exclusive socket I/O to this stream's stack. Dropping the future
    /// aborts the handoff; the native socket is never read by two owners.
    pub async fn forward(
        self,
        socket: NativeTcpStream,
        prefix: Vec<u8>,
        counter: ForwardCounter,
    ) -> ForwardResult {
        let (done, result) = oneshot::channel();
        let mut guard = ForwardGuard {
            stream: self,
            completed: false,
        };
        {
            let mut pending = guard.stream.handle.forward.lock().unwrap();
            if guard.stream.handle.socket_closed.load(Ordering::Acquire) {
                return Err(closed_error());
            }
            *pending = Some(ForwardRequest {
                socket,
                prefix,
                counter,
                done,
            });
            guard
                .stream
                .handle
                .forward_pending
                .store(true, Ordering::Release);
        }
        guard.stream.handle.notify();
        let result = result.await.unwrap_or_else(|_| Err(closed_error()));
        guard.completed = true;
        result
    }
}

struct ForwardGuard {
    stream: TcpStream,
    completed: bool,
}
impl Drop for ForwardGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.stream.handle.abort.store(true, Ordering::Release);
            self.stream.handle.notify();
        }
    }
}

pub(crate) fn aligned_batch_budget(
    available: usize,
    max_batch: usize,
    gso_payload: Option<usize>,
) -> usize {
    let batch = available.min(max_batch);
    match gso_payload {
        Some(gso) if gso > 0 && batch >= gso => (batch / gso) * gso,
        _ => batch,
    }
}

impl Forward {
    pub fn new(
        request: ForwardRequest,
        now: Instant,
    ) -> Result<Self, (oneshot::Sender<ForwardResult>, io::Error)> {
        let ForwardRequest {
            socket,
            prefix,
            counter,
            done,
        } = request;
        let socket = match socket.into_std().and_then(NativeTcpStream::from_std) {
            Ok(socket) => socket,
            Err(error) => return Err((done, error)),
        };
        Ok(Self {
            request: ForwardRequest {
                socket,
                prefix,
                counter,
                done,
            },
            offset: 0,
            upload: 0,
            download: 0,
            upload_done: false,
            download_done: false,
            last_active: now,
            timer: Box::pin(sleep_until(now + IDLE_TIMEOUT)),
        })
    }

    #[cfg(test)]
    pub(crate) fn socket(&self) -> &NativeTcpStream {
        &self.request.socket
    }

    pub fn finish(self, result: io::Result<()>) {
        let _ = self
            .request
            .done
            .send(result.map(|()| (self.upload, self.download)));
    }

    pub fn poll(
        &mut self,
        socket: &mut tcp::Socket<'_>,
        handle: &TcpStreamHandle,
        cx: &mut Context<'_>,
        now: Instant,
        gso_payload: Option<usize>,
        flush: &mut dyn FnMut(&mut tcp::Socket<'_>) -> bool,
    ) -> Poll<io::Result<()>> {
        let before = (self.upload, self.download);
        let result = self
            .pump_upload(socket, handle, cx, now)
            .and_then(|()| {
                self.pump_download(socket, handle, cx, now, gso_payload, flush)
            });
        let upload = (self.upload - before.0) as usize;
        let download = (self.download - before.1) as usize;
        if upload > 0 || download > 0 {
            (self.request.counter)(upload, download);
        }
        result?;
        if !self.download_done
            && handle.write_shutdown.load(Ordering::Acquire)
            && handle
                .send_buffer
                .get()
                .is_none_or(|buffer| buffer.is_empty())
        {
            // Handoff must preserve an earlier application write shutdown,
            // but only after draining every write accepted by the stream.
            self.download_done = true;
            socket.close();
        }
        if past_handshake(socket) && !socket.may_send() && !self.download_done {
            return Poll::Ready(Err(closed_error()));
        }
        if self.upload_done && self.download_done {
            return Poll::Ready(Ok(()));
        }
        let deadline = self.last_active + IDLE_TIMEOUT;
        if now >= deadline {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        if self.timer.as_mut().poll(cx).is_ready() {
            self.timer.as_mut().reset(deadline);
            if self.timer.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
        Poll::Pending
    }

    fn pump_upload(
        &mut self,
        socket: &mut tcp::Socket<'_>,
        handle: &TcpStreamHandle,
        cx: &mut Context<'_>,
        now: Instant,
    ) -> io::Result<()> {
        let mut budget: usize = 128 * 1024;
        // Prefix bytes and already-published adapter bytes precede protocol RX.
        while !self.upload_done && budget > 0 {
            if self.offset < self.request.prefix.len() {
                let end = (self.offset + budget).min(self.request.prefix.len());
                match Pin::new(&mut self.request.socket)
                    .poll_write(cx, &self.request.prefix[self.offset..end])
                {
                    Poll::Ready(Ok(0)) => {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    Poll::Ready(Ok(n)) => {
                        self.offset += n;
                        self.count(n, 0, now);
                        budget -= n;
                    }
                    Poll::Ready(Err(error)) => return Err(error),
                    Poll::Pending => break,
                }
                continue;
            }
            if self.offset > 0 {
                // Reuse storage while draining adapter bytes across bounded chunks.
                self.request.prefix.clear();
                self.offset = 0;
            }
            if let Some(buffer) = handle.recv_buffer.get()
                && !buffer.is_empty()
            {
                // A stream used for sniffing can have adapter bytes queued at
                // handoff. Drain them in bounded chunks before protocol RX.
                self.request.prefix.resize(16 * 1024, 0);
                let n = buffer.dequeue_slice(&mut self.request.prefix);
                self.request.prefix.truncate(n);
                continue;
            }
            // No adapter consumer remains after handoff.
            handle.recv_pending.store(false, Ordering::Relaxed);
            if self.request.prefix.capacity() > 0 {
                self.request.prefix = Vec::new();
            }
            if socket.can_recv() {
                let mut written = Poll::Pending;
                socket
                    .recv(|data| {
                        written = Pin::new(&mut self.request.socket)
                            .poll_write(cx, &data[..data.len().min(budget)]);
                        let n = match &written {
                            Poll::Ready(Ok(n)) => *n,
                            _ => 0,
                        };
                        (n, ())
                    })
                    .map_err(|_| closed_error())?;
                match written {
                    Poll::Ready(Ok(0)) => {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    Poll::Ready(Ok(n)) => {
                        self.count(n, 0, now);
                        budget -= n;
                    }
                    Poll::Ready(Err(error)) => return Err(error),
                    Poll::Pending => break,
                }
            } else if !socket.may_recv() && past_handshake(socket) {
                match Pin::new(&mut self.request.socket).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        self.upload_done = true;
                    }
                    Poll::Ready(Err(error)) => return Err(error),
                    Poll::Pending => break,
                }
            } else {
                break;
            }
        }
        if budget == 0 {
            handle.notify();
        }
        Ok(())
    }

    fn pump_download(
        &mut self,
        socket: &mut tcp::Socket<'_>,
        handle: &TcpStreamHandle,
        cx: &mut Context<'_>,
        now: Instant,
        gso_payload: Option<usize>,
        flush: &mut dyn FnMut(&mut tcp::Socket<'_>) -> bool,
    ) -> io::Result<()> {
        let mut total_budget = OUTPUT_BYTES;
        let mut pending = false;
        let mut shutdown = false;
        let mut capped = false;
        let batch_cap = |socket: &tcp::Socket<'_>, total_budget: usize| {
            aligned_batch_budget(
                Buffers::read_budget(socket).min(total_budget),
                128 * 1024,
                gso_payload,
            )
        };
        while !self.download_done && socket.can_send() && total_budget > 0 {
            if gso_payload.is_some_and(|gso| {
                total_budget < OUTPUT_BYTES && total_budget < gso
            }) {
                capped = true;
                break;
            }
            let mut budget = batch_cap(socket, total_budget);
            if budget == 0 {
                if !flush(socket) {
                    break;
                }
                budget = batch_cap(socket, total_budget);
                if budget == 0 {
                    break;
                }
            }
            let batch_budget = budget;
            while !self.download_done && socket.can_send() && budget > 0 {
                // Drain writes accepted by the generic stream before handoff.
                if let Some(buffer) = handle.send_buffer.get()
                    && !buffer.is_empty()
                {
                    let n = socket
                        .send(|data| {
                            let length = data.len().min(budget);
                            let n = buffer.dequeue_slice(&mut data[..length]);
                            (n, n)
                        })
                        .map_err(|_| closed_error())?;
                    budget = budget.saturating_sub(n);
                    continue;
                }
                // An explicit shutdown forbids new native downloads. Any writes
                // accepted before handoff were drained by the branch above.
                if handle.write_shutdown.load(Ordering::Acquire) {
                    shutdown = true;
                    break;
                }
                #[cfg(unix)]
                {
                    match self.request.socket.poll_read_ready(cx) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(error)) => return Err(error),
                        Poll::Pending => {
                            pending = true;
                            break;
                        }
                    }
                    let result = socket
                        .send_two(|first, second| {
                            let first_len = first.len().min(budget);
                            let second_len =
                                second.len().min(budget.saturating_sub(first_len));
                            let res = read_vectored_into(
                                &self.request.socket,
                                &mut first[..first_len],
                                &mut second[..second_len],
                            );
                            let n = match &res {
                                Ok(n) => *n,
                                Err(_) => 0,
                            };
                            (n, res)
                        })
                        .map_err(|_| closed_error())?;
                    match result {
                        Ok(0) => {
                            self.download_done = true;
                            socket.close();
                        }
                        Ok(n) => {
                            self.count(0, n, now);
                            budget -= n;
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                }
                #[cfg(not(unix))]
                {
                    let mut read = Poll::Pending;
                    let n = socket
                        .send(|data| {
                            let length = data.len().min(budget);
                            let mut buffer = ReadBuf::new(&mut data[..length]);
                            read = Pin::new(&mut self.request.socket)
                                .poll_read(cx, &mut buffer);
                            let n = buffer.filled().len();
                            (n, n)
                        })
                        .map_err(|_| closed_error())?;
                    match read {
                        Poll::Ready(Ok(())) if n == 0 => {
                            self.download_done = true;
                            socket.close();
                        }
                        Poll::Ready(Ok(())) => {
                            self.count(0, n, now);
                            budget -= n;
                        }
                        Poll::Ready(Err(error)) => return Err(error),
                        Poll::Pending => {
                            pending = true;
                            break;
                        }
                    }
                }
            }
            let read_bytes = batch_budget - budget;
            // A full batch has not polled the native stream to Pending yet.
            // Keep reading on the next service if send credit remains.
            capped = budget == 0;
            total_budget -= read_bytes;
            let sent = if read_bytes > 0 || self.download_done {
                flush(socket)
            } else {
                false
            };
            if self.download_done || pending || shutdown || read_bytes == 0 || !sent
            {
                break;
            }
        }
        if !self.download_done
            && !pending
            && !shutdown
            && (total_budget == 0 || capped)
            && socket.can_send()
            && Buffers::read_budget(socket) > 0
        {
            handle.notify();
        }
        Ok(())
    }

    fn count(&mut self, upload: usize, download: usize, now: Instant) {
        self.last_active = now;
        self.upload += upload as u64;
        self.download += download as u64;
    }
}

pub(crate) fn past_handshake(socket: &tcp::Socket<'_>) -> bool {
    !matches!(
        socket.state(),
        tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
    )
}

#[cfg(unix)]
fn read_vectored_into(
    stream: &NativeTcpStream,
    first: &mut [u8],
    second: &mut [u8],
) -> io::Result<usize> {
    let start = usize::from(first.is_empty());
    let end = 2 - usize::from(second.is_empty());
    if start == end {
        return Ok(0);
    }
    let mut buffers = [IoSliceMut::new(first), IoSliceMut::new(second)];
    loop {
        match stream.try_read_vectored(&mut buffers[start..end]) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::{
        connections::SocketHandle,
        listener::new_stream,
        ready::{Ready, ReadyQueue},
    };
    use futures::task::noop_waker;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    async fn native_pair() -> (NativeTcpStream, NativeTcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = NativeTcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn half_closed_forward_expires_at_the_idle_deadline() {
        let (native, _peer) = native_pair().await;
        let (done, _result) = oneshot::channel();
        let mut forward = Forward::new(ForwardRequest {
            socket: native,
            prefix: Vec::new(),
            counter: Box::new(|_, _| {}),
            done,
        }, Instant::now())
        .unwrap();
        forward.download_done = true;
        let idle_deadline = forward.last_active + IDLE_TIMEOUT;
        let ready = Ready::new(SocketHandle::for_test(1), Arc::new(ReadyQueue::default()));
        let (_stream, handle) = new_stream(
            "192.0.2.1:1234".parse().unwrap(),
            "198.51.100.1:80".parse().unwrap(),
            ready,
        );
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 16384]),
            tcp::SocketBuffer::new(vec![0; 16384]),
        );
        socket.listen(80).unwrap();
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(
            forward.poll(
                &mut socket, &handle, &mut cx, idle_deadline - Duration::from_millis(1),
                None,
                &mut |_| false,
            ).is_pending()
        );
        assert!(
            matches!(forward.poll(&mut socket, &handle, &mut cx, idle_deadline, None, &mut |_| false),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::TimedOut)
        );
        assert!(!forward.upload_done);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_vectored_into_scatters_across_wraparound_slices_and_eof() {
        use tokio::io::AsyncWriteExt;

        let (client, mut peer) = native_pair().await;
        let expected: Vec<u8> = (0..100u8).collect();
        peer.write_all(&expected).await.unwrap();
        peer.shutdown().await.unwrap();

        let mut first = [0u8; 32];
        let mut second = [0u8; 128];
        let mut read_total = 0usize;
        while read_total < expected.len() {
            client.readable().await.unwrap();
            let (f_off, s_off) = if read_total < first.len() {
                (read_total, 0)
            } else {
                (first.len(), read_total - first.len())
            };
            match read_vectored_into(&client, &mut first[f_off..], &mut second[s_off..]) {
                Ok(0) => panic!("unexpected EOF after {read_total} bytes"),
                Ok(n) => read_total += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("unexpected readv error: {error}"),
            }
        }
        let mut combined = Vec::with_capacity(expected.len());
        combined.extend_from_slice(&first);
        combined.extend_from_slice(&second[..expected.len() - first.len()]);
        assert_eq!(combined, expected);

        loop {
            client.readable().await.unwrap();
            match read_vectored_into(&client, &mut first, &mut second) {
                Ok(0) => break,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                other => panic!("expected EOF after peer shutdown, got {other:?}"),
            }
        }
    }

    #[test]
    fn forward_new_rebinds_tcp_stream_across_runtimes() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            runtime::Builder as RuntimeBuilder,
            task::JoinHandle,
        };

        let runtime_a = RuntimeBuilder::new_current_thread().enable_all().build().unwrap();
        let (native, std_peer, listener) = runtime_a.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = NativeTcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (server, _) = listener.accept().await.unwrap();
            (client, server.into_std().unwrap(), listener.into_std().unwrap())
        });
        drop(runtime_a);
        drop(listener);

        let runtime_b = RuntimeBuilder::new_current_thread().enable_all().build().unwrap();
        runtime_b.block_on(async move {
            let mut peer = NativeTcpStream::from_std(std_peer).unwrap();
            let (done, _result) = oneshot::channel();
            let forward = Forward::new(
                ForwardRequest {
                    socket: native,
                    prefix: Vec::new(),
                    counter: Box::new(|_, _| {}),
                    done,
                },
                Instant::now(),
            )
            .unwrap();
            let mut socket = forward.request.socket;
            let echo: JoinHandle<()> = tokio::spawn(async move {
                let mut buf = [0u8; 16];
                let n = peer.read(&mut buf).await.unwrap();
                peer.write_all(&buf[..n]).await.unwrap();
            });
            socket.write_all(b"tcp-rebound").await.unwrap();
            let mut buf = [0u8; 16];
            let n = socket.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"tcp-rebound");
            echo.await.unwrap();
        });
    }

    #[test]
    fn aligned_batch_budget_snaps_to_full_gso_frames() {
        assert_eq!(
            aligned_batch_budget(256 * 1024, 128 * 1024, Some(64_240)),
            2 * 64_240
        );
        assert_eq!(
            aligned_batch_budget(100 * 1024, 128 * 1024, Some(64_240)),
            64_240
        );
        assert_eq!(
            aligned_batch_budget(32 * 1024, 128 * 1024, Some(64_240)),
            32 * 1024
        );
        assert_eq!(
            aligned_batch_budget(128 * 1024, 128 * 1024, None),
            128 * 1024
        );
        assert_eq!(
            aligned_batch_budget(512 * 1024, 64 * 1024, Some(64_800)),
            64_800
        );
    }
}
