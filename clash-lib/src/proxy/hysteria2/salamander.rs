use std::{
    io::{self, ErrorKind, IoSliceMut},
    ops::DerefMut,
    sync::Arc,
    task::{Context, Poll},
};

use blake2::{Blake2b, Digest};
use futures::ready;
use generic_array::typenum::U32;
use quinn::{
    AsyncUdpSocket, TokioRuntime,
    udp::{RecvMeta, Transmit},
};
use rand::random;
type Blake2b256 = Blake2b<U32>;

pub(super) const SALAMANDER_SALT_LEN: usize = 8;
const MAX_GSO_PAYLOAD_IPV4: usize = u16::MAX as usize - 20 - 8;
const MAX_GSO_PAYLOAD_IPV6: usize = u16::MAX as usize - 40 - 8;
const MIN_QUIC_UDP_PAYLOAD: usize = 1200;
const MAX_GRO_PACKET_BYTES: usize = 65_536;

std::thread_local! {
    static SEND_BUF: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

struct SalamanderObfs {
    hasher: Blake2b256,
}

impl SalamanderObfs {
    /// create a new obfs
    pub fn new(key: Vec<u8>) -> Self {
        let mut hasher = Blake2b256::new();
        hasher.update(&key);
        Self { hasher }
    }

    pub fn obfs(&self, salt: &[u8], data: &mut [u8]) {
        let mut hasher = self.hasher.clone();
        hasher.update(salt);
        let res: [u8; 32] = hasher.finalize().into();

        data.iter_mut().enumerate().for_each(|(i, v)| {
            *v ^= res[i % 32];
        });
    }

    fn decrypt(&self, data: &mut [u8]) {
        // Callers already screen out short datagrams; return rather than panic
        // if one ever slips through, since this sits on the receive path.
        if data.len() <= 8 {
            debug_assert!(
                false,
                "salamander decrypt called with {} bytes",
                data.len()
            );
            return;
        }

        let (salt, data) = data.split_at_mut(8);
        self.obfs(salt, data);
        // data.advance(8); // sadlly IoSliceMut::advance is unstable
    }
}

pub struct Salamander {
    inner: Arc<dyn AsyncUdpSocket>,
    obfs: SalamanderObfs,
}

impl Salamander {
    pub fn new_with_inner(inner: Arc<dyn AsyncUdpSocket>, key: Vec<u8>) -> Self {
        Self {
            inner,
            obfs: SalamanderObfs::new(key),
        }
    }

    #[allow(dead_code)]
    pub fn new(socket: std::net::UdpSocket, key: Vec<u8>) -> std::io::Result<Self> {
        use quinn::Runtime;
        let inner = TokioRuntime.wrap_udp_socket(socket)?;
        Ok(Self::new_with_inner(inner, key))
    }
}

impl std::fmt::Debug for Salamander {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl AsyncUdpSocket for Salamander {
    fn create_io_poller(
        self: std::sync::Arc<Self>,
    ) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let seg_size = transmit
            .segment_size
            .filter(|&s| s > 0 && s < transmit.contents.len());

        let Some(seg_size) = seg_size else {
            return SEND_BUF.with_borrow_mut(|buf| {
                let total_len = SALAMANDER_SALT_LEN + transmit.contents.len();
                buf.clear();
                buf.reserve(total_len);
                let salt: [u8; SALAMANDER_SALT_LEN] = random();
                buf.extend_from_slice(&salt);
                buf.extend_from_slice(transmit.contents);
                self.obfs.obfs(&salt, &mut buf[SALAMANDER_SALT_LEN..]);

                let mut v = transmit.to_owned();
                v.contents = buf.as_slice();
                v.segment_size = None;
                self.inner.try_send(&v)
            });
        };

        let seg_count = transmit.contents.len().div_ceil(seg_size);
        let out_seg_size = seg_size
            .checked_add(SALAMANDER_SALT_LEN)
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    "salamander segment size overflow",
                )
            })?;
        let total_len = seg_count
            .checked_mul(SALAMANDER_SALT_LEN)
            .and_then(|salt_bytes| transmit.contents.len().checked_add(salt_bytes))
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    "salamander GSO batch length overflow",
                )
            })?;
        let max_batch_bytes = if transmit.destination.is_ipv6() {
            MAX_GSO_PAYLOAD_IPV6
        } else {
            MAX_GSO_PAYLOAD_IPV4
        };
        if out_seg_size > u16::MAX as usize || total_len > max_batch_bytes {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "salamander GSO batch too large: total_len={total_len}, \
                     out_seg_size={out_seg_size}, limit={max_batch_bytes}"
                ),
            ));
        }

        SEND_BUF.with_borrow_mut(|buf| {
            buf.clear();
            buf.reserve(total_len);

            for chunk in transmit.contents.chunks(seg_size) {
                let salt: [u8; SALAMANDER_SALT_LEN] = random();
                let payload_start = buf.len() + SALAMANDER_SALT_LEN;
                buf.extend_from_slice(&salt);
                buf.extend_from_slice(chunk);
                self.obfs.obfs(&salt, &mut buf[payload_start..]);
            }

            let mut v = transmit.to_owned();
            v.contents = buf.as_slice();
            v.segment_size = Some(out_seg_size);
            self.inner.try_send(&v)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let packet_nums = ready!(self.inner.poll_recv(cx, bufs, meta))?;

        let mut valid_count = 0;

        for i in 0..packet_nums {
            tracing::trace!(
                "meta addr {:?}, dst_ip: {:?}, len: {}, stride: {}",
                meta[i].addr,
                meta[i].dst_ip,
                meta[i].len,
                meta[i].stride,
            );

            let total_len = meta[i].len;
            let stride = meta[i].stride;
            let buf = bufs[i].deref_mut();
            let buf_len = buf.len();

            // Validate buffer bounds
            if total_len > buf_len {
                tracing::error!(
                    "invalid buffer: total_len={} > buf_len={}, addr={:?}",
                    total_len,
                    buf_len,
                    meta[i].addr
                );
                continue;
            }

            // Salamander packets must have at least 8 bytes (salt) + 1 byte
            // (data)
            if total_len <= 8 || stride <= 8 {
                tracing::debug!(
                    "invalid salamander packet: len={}, stride={}, addr={:?}",
                    total_len,
                    stride,
                    meta[i].addr
                );
                continue;
            }

            // Fast path: single packet (no GRO, typical on Windows/Mac)
            if total_len == stride {
                // Decrypt and strip the 8-byte salt prefix
                self.obfs.decrypt(&mut buf[..total_len]);
                buf.copy_within(8..total_len, 0);

                // Compact valid packets to the front
                if i != valid_count {
                    meta[valid_count] = meta[i];
                    bufs.swap(i, valid_count);
                }
                meta[valid_count].len = total_len - 8;
                meta[valid_count].stride = stride - 8;
                valid_count += 1;
                continue;
            }

            // Slow path: GRO-merged packets (Linux with GRO enabled)
            // When GRO is enabled, a single buffer may contain multiple
            // datagrams concatenated together, each of size `stride` (the last
            // one may be smaller). Each sub-datagram has its own 8-byte
            // salamander salt prefix that must be decrypted and stripped
            // independently.
            let mut read_offset = 0;
            let mut write_offset = 0;
            while read_offset < total_len {
                let seg_len = stride.min(total_len - read_offset);
                if seg_len <= 8 {
                    // Remaining segment too small to be valid
                    break;
                }

                // Ensure we don't read beyond buffer
                if read_offset + seg_len > buf_len {
                    tracing::error!(
                        "GRO segment out of bounds: read_offset={}, seg_len={}, \
                         buf_len={}",
                        read_offset,
                        seg_len,
                        buf_len
                    );
                    break;
                }

                // Decrypt this segment in place
                self.obfs
                    .decrypt(&mut buf[read_offset..read_offset + seg_len]);

                // Ensure we don't write beyond valid range
                let payload_len = seg_len - 8;
                if write_offset + payload_len > buf_len {
                    tracing::error!(
                        "GRO write out of bounds: write_offset={}, payload_len={}, \
                         buf_len={}",
                        write_offset,
                        payload_len,
                        buf_len
                    );
                    break;
                }

                // Copy decrypted payload (skip 8-byte salt) to compacted
                // position
                buf.copy_within(
                    read_offset + 8..read_offset + seg_len,
                    write_offset,
                );

                read_offset += seg_len;
                write_offset += payload_len;
            }

            // Only add to valid_count if we processed something
            if write_offset > 0 {
                // Compact valid packets to the front
                if i != valid_count {
                    meta[valid_count] = meta[i];
                    bufs.swap(i, valid_count);
                }
                meta[valid_count].len = write_offset;
                meta[valid_count].stride = stride - 8;
                valid_count += 1;
            }
        }

        Poll::Ready(Ok(valid_count))
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        let inner_segs = self.inner.max_receive_segments();
        // Linux GRO (typically 64 segments) already allocates >= 64 * 1200 = 76.8 KiB
        // per receive slot, exceeding the 64 KiB IP/UDP GRO packet ceiling, so no
        // extra segment is needed. When GRO is unavailable (inner_segs == 1) or uses
        // small segment counts, Quinn sizes each receive iov directly from the
        // advertised `max_udp_payload_size` (1464 B), which cannot hold the extra
        // 8-byte Salamander salt; adding one segment accepts ~46 KiB extra buffer per
        // connection to avoid truncating full-sized packets while preserving batched recv.
        if inner_segs.saturating_mul(MIN_QUIC_UDP_PAYLOAD) >= MAX_GRO_PACKET_BYTES {
            inner_segs
        } else {
            inner_segs.saturating_add(1)
        }
    }
}

#[test]
#[ignore = "crash on Windows"]
fn test_skip() {
    let mut data = b"12345678AA".to_vec();

    let obfs = SalamanderObfs::new(b"123456".to_vec());

    let bufs = &mut [IoSliceMut::new(&mut data)];
    bufs.iter_mut().filter(|x| x.len() > 8).for_each(|v| {
        obfs.decrypt(v);
        let data: &mut [u8] = v.as_mut();
        let data = &mut data[8..];
        unsafe {
            let b: IoSliceMut<'_> = std::mem::transmute(data);
            *v = b;
        }
        println!("{:?}", v);
    });
}

#[test]
fn test_obfs() {
    let obfs = SalamanderObfs::new(b"obfs".to_vec());
    let data = b"hhh";
    let salt: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    // Simulate encrypt: salt || obfs(data)
    let mut buf = Vec::with_capacity(8 + data.len());
    buf.extend_from_slice(&salt);
    buf.extend_from_slice(data);
    obfs.obfs(&salt, &mut buf[8..]);

    // Decrypt in place (same as poll_recv path)
    let res = &mut IoSliceMut::new(&mut buf);
    obfs.decrypt(res);

    assert!(std::str::from_utf8(res[8..].as_ref()).unwrap() == "hhh");
}

#[cfg(test)]
mod gso_tests {
    use super::*;
    use parking_lot::Mutex;
    use quinn::UdpPoller;
    use std::{
        collections::HashSet,
        net::{Ipv4Addr, SocketAddr},
        pin::Pin,
        task::Waker,
    };

    #[derive(Debug)]
    struct RecordedTransmit {
        contents: Vec<u8>,
        segment_size: Option<usize>,
    }

    #[derive(Debug)]
    struct MockUdpSocket {
        sent: Mutex<Vec<RecordedTransmit>>,
        max_recv_segs: usize,
    }

    impl MockUdpSocket {
        fn new(max_recv_segs: usize) -> Self {
            Self {
                sent: Mutex::new(Vec::new()),
                max_recv_segs,
            }
        }
    }

    #[derive(Debug)]
    struct DummyPoller;

    impl UdpPoller for DummyPoller {
        fn poll_writable(
            self: Pin<&mut Self>,
            _cx: &mut Context,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncUdpSocket for MockUdpSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(DummyPoller)
        }

        fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
            self.sent.lock().push(RecordedTransmit {
                contents: transmit.contents.to_vec(),
                segment_size: transmit.segment_size,
            });
            Ok(())
        }

        fn poll_recv(
            &self,
            _cx: &mut Context,
            _bufs: &mut [IoSliceMut<'_>],
            _meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        }

        fn max_transmit_segments(&self) -> usize {
            64
        }

        fn max_receive_segments(&self) -> usize {
            self.max_recv_segs
        }
    }

    #[derive(Debug)]
    struct ReplayRecvSocket {
        datagrams: Mutex<Vec<(Vec<u8>, usize)>>,
    }

    impl AsyncUdpSocket for ReplayRecvSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(DummyPoller)
        }

        fn try_send(&self, _transmit: &Transmit) -> io::Result<()> {
            Ok(())
        }

        fn poll_recv(
            &self,
            _cx: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let mut guard = self.datagrams.lock();
            let count = guard.len().min(bufs.len()).min(meta.len());
            for (i, (bytes, stride)) in guard.drain(..count).enumerate() {
                bufs[i][..bytes.len()].copy_from_slice(&bytes);
                meta[i] = RecvMeta {
                    addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
                    len: bytes.len(),
                    stride,
                    ecn: None,
                    dst_ip: None,
                };
            }
            Poll::Ready(Ok(count))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        }
    }

    fn decrypt_via_salamander_gro(
        key: &[u8],
        batches: &[RecordedTransmit],
    ) -> Vec<Vec<u8>> {
        let mut replay = Vec::new();
        for batch in batches {
            let stride = batch.segment_size.unwrap_or(batch.contents.len());
            replay.push((batch.contents.clone(), stride));
        }
        let receiver = Salamander::new_with_inner(
            Arc::new(ReplayRecvSocket {
                datagrams: Mutex::new(replay),
            }),
            key.to_vec(),
        );
        let mut backing = vec![vec![0u8; 65536]; batches.len()];
        let mut iovs: Vec<IoSliceMut<'_>> = backing
            .iter_mut()
            .map(|b| IoSliceMut::new(b.as_mut_slice()))
            .collect();
        let mut metas = vec![
            RecvMeta {
                addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                len: 0,
                stride: 0,
                ecn: None,
                dst_ip: None,
            };
            batches.len()
        ];
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let Poll::Ready(Ok(count)) = receiver.poll_recv(&mut cx, &mut iovs, &mut metas)
        else {
            panic!("expected ready poll_recv");
        };
        assert_eq!(count, batches.len());

        let mut segments = Vec::new();
        for i in 0..count {
            let data = &backing[i][..metas[i].len];
            let stride = metas[i].stride;
            for seg in data.chunks(stride) {
                segments.push(seg.to_vec());
            }
        }
        segments
    }

    #[test]
    fn single_packet_fast_path_clears_segment_size() {
        let key = b"salamander-test-key";
        let mock = Arc::new(MockUdpSocket::new(1));
        let salamander = Salamander::new_with_inner(mock.clone(), key.to_vec());
        let dst = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));

        let payload = b"single-packet-payload";
        salamander
            .try_send(&Transmit {
                destination: dst,
                ecn: None,
                contents: payload,
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        salamander
            .try_send(&Transmit {
                destination: dst,
                ecn: None,
                contents: payload,
                segment_size: Some(payload.len()),
                src_ip: None,
            })
            .unwrap();

        let sent = mock.sent.lock();
        assert_eq!(sent.len(), 2);
        for item in sent.iter() {
            assert_eq!(item.segment_size, None);
            assert_eq!(item.contents.len(), payload.len() + SALAMANDER_SALT_LEN);
        }
        let decrypted = decrypt_via_salamander_gro(key, &sent);
        assert_eq!(decrypted, vec![payload.to_vec(), payload.to_vec()]);
    }

    #[test]
    fn gso_adds_independent_salt_per_segment_including_short_tail() {
        let key = b"salamander-gso-key";
        let mock = Arc::new(MockUdpSocket::new(64));
        let salamander = Salamander::new_with_inner(mock.clone(), key.to_vec());
        let dst = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));

        let seg_size = 1200;
        let tail_len = 377;
        let mut payload = Vec::with_capacity(seg_size * 2 + tail_len);
        payload.extend(std::iter::repeat_n(0x11, seg_size));
        payload.extend(std::iter::repeat_n(0x22, seg_size));
        payload.extend(std::iter::repeat_n(0x33, tail_len));

        salamander
            .try_send(&Transmit {
                destination: dst,
                ecn: None,
                contents: &payload,
                segment_size: Some(seg_size),
                src_ip: None,
            })
            .unwrap();

        let sent = mock.sent.lock();
        assert_eq!(sent.len(), 1);
        let batch = &sent[0];
        let expected_stride = seg_size + SALAMANDER_SALT_LEN;
        assert_eq!(batch.segment_size, Some(expected_stride));
        assert_eq!(
            batch.contents.len(),
            payload.len() + 3 * SALAMANDER_SALT_LEN
        );

        let salts: HashSet<[u8; SALAMANDER_SALT_LEN]> = batch
            .contents
            .chunks(expected_stride)
            .map(|seg| seg[..SALAMANDER_SALT_LEN].try_into().unwrap())
            .collect();
        assert_eq!(salts.len(), 3, "each GSO segment must use an independent salt");

        let decrypted = decrypt_via_salamander_gro(key, &sent);
        assert_eq!(decrypted.len(), 3);
        assert_eq!(decrypted[0], vec![0x11; seg_size]);
        assert_eq!(decrypted[1], vec![0x22; seg_size]);
        assert_eq!(decrypted[2], vec![0x33; tail_len]);
    }

    #[test]
    fn gso_rejects_oversized_salted_batch_without_partial_send() {
        let key = b"salamander-limit-key";
        let mock = Arc::new(MockUdpSocket::new(64));
        let salamander = Salamander::new_with_inner(mock.clone(), key.to_vec());
        let dst = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));

        // 45 segments of 1450 bytes = 65250 bytes (fits unsalted IPv4 65507),
        // but adding 8-byte salt per segment produces 65610 bytes > 65507.
        let seg_size = 1450;
        let seg_count = 45;
        let mut payload = Vec::with_capacity(seg_size * seg_count);
        for i in 0..seg_count {
            payload.extend(std::iter::repeat_n(i as u8, seg_size));
        }

        let err = salamander
            .try_send(&Transmit {
                destination: dst,
                ecn: None,
                contents: &payload,
                segment_size: Some(seg_size),
                src_ip: None,
            })
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            mock.sent.lock().is_empty(),
            "oversized GSO batch must fail before submitting any datagram"
        );

        // 44 segments (64152 bytes including salts <= 65507) succeeds in a single send.
        let ok_count = 44;
        salamander
            .try_send(&Transmit {
                destination: dst,
                ecn: None,
                contents: &payload[..seg_size * ok_count],
                segment_size: Some(seg_size),
                src_ip: None,
            })
            .unwrap();

        let sent = mock.sent.lock();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].contents.len() <= MAX_GSO_PAYLOAD_IPV4);
        assert_eq!(sent[0].segment_size, Some(seg_size + SALAMANDER_SALT_LEN));

        let decrypted = decrypt_via_salamander_gro(key, &sent);
        assert_eq!(decrypted.len(), ok_count);
        for (i, seg) in decrypted.iter().enumerate() {
            assert_eq!(seg, &vec![i as u8; seg_size]);
        }
    }

    #[test]
    fn max_receive_segments_reserves_extra_segment_for_salt() {
        let single = Salamander::new_with_inner(Arc::new(MockUdpSocket::new(1)), b"k".to_vec());
        assert_eq!(single.max_receive_segments(), 2);

        let small = Salamander::new_with_inner(Arc::new(MockUdpSocket::new(4)), b"k".to_vec());
        assert_eq!(small.max_receive_segments(), 5);

        let gro = Salamander::new_with_inner(Arc::new(MockUdpSocket::new(64)), b"k".to_vec());
        assert_eq!(gro.max_receive_segments(), 64);
    }

    #[tokio::test]
    async fn real_udp_socket_gso_gro_roundtrip() {
        use super::super::Handler;
        use crate::config::proxy::OutboundHysteria2;
        use quinn::udp::BATCH_SIZE;
        use std::{future::poll_fn, net::UdpSocket, time::Duration};
        use tokio::time::timeout;

        crate::setup_default_crypto_provider();
        let opts: OutboundHysteria2 = yaml_serde::from_str(
            "name: obfs-recv\nserver: 127.0.0.1\nport: 443\npassword: test-only\nobfs: salamander\nobfs-password: test-only",
        )
        .unwrap();
        let handler = Handler::try_from(opts).unwrap();
        let max_udp_payload = handler.ep_config.get_max_udp_payload_size() as usize;
        assert_eq!(max_udp_payload + SALAMANDER_SALT_LEN, 1472);

        let key = b"real-udp-socket-salamander-key".to_vec();
        let server_std = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server_addr = server_std.local_addr().unwrap();
        let client_std = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();

        let server = Arc::new(Salamander::new(server_std, key.clone()).unwrap());
        let client = Arc::new(Salamander::new(client_std, key).unwrap());

        eprintln!(
            "real_udp_socket_gso_gro_roundtrip: client.max_transmit_segments()={}, server.max_receive_segments()={}",
            client.max_transmit_segments(),
            server.max_receive_segments()
        );

        let seg_size = max_udp_payload;
        let tail_len = 377;
        let seg0 = vec![0x11; seg_size];
        let seg1 = vec![0x22; seg_size];
        let seg2 = vec![0x33; tail_len];
        let mut combined = Vec::with_capacity(seg_size * 2 + tail_len);
        combined.extend_from_slice(&seg0);
        combined.extend_from_slice(&seg1);
        combined.extend_from_slice(&seg2);

        let mut poller = client.clone().create_io_poller();
        poll_fn(|cx| poller.as_mut().poll_writable(cx)).await.unwrap();

        if client.max_transmit_segments() >= 3 {
            client
                .try_send(&Transmit {
                    destination: server_addr,
                    ecn: None,
                    contents: &combined,
                    segment_size: Some(seg_size),
                    src_ip: None,
                })
                .unwrap();
        } else {
            for seg in [&seg0, &seg1, &seg2] {
                poll_fn(|cx| poller.as_mut().poll_writable(cx)).await.unwrap();
                client
                    .try_send(&Transmit {
                        destination: server_addr,
                        ecn: None,
                        contents: seg,
                        segment_size: None,
                        src_ip: None,
                    })
                    .unwrap();
            }
        }

        // Match Quinn's receive allocation so full-size salted packets test the
        // actual socket buffer boundary.
        let slot_len = max_udp_payload.min(64 * 1024) * server.max_receive_segments();
        let mut backing = vec![vec![0u8; slot_len]; BATCH_SIZE];
        let mut received = Vec::new();
        timeout(Duration::from_secs(2), async {
            while received.len() < 3 {
                let count = poll_fn(|cx| {
                    let mut iovs: Vec<IoSliceMut<'_>> = backing
                        .iter_mut()
                        .map(|b| IoSliceMut::new(b.as_mut_slice()))
                        .collect();
                    let mut metas = vec![
                        RecvMeta {
                            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                            len: 0,
                            stride: 0,
                            ecn: None,
                            dst_ip: None,
                        };
                        BATCH_SIZE
                    ];
                    match server.poll_recv(cx, &mut iovs, &mut metas) {
                        Poll::Ready(Ok(n)) => {
                            let mut segs = Vec::new();
                            for i in 0..n {
                                let slice = &backing[i][..metas[i].len];
                                let stride = metas[i].stride.max(1);
                                for seg in slice.chunks(stride) {
                                    segs.push(seg.to_vec());
                                }
                            }
                            Poll::Ready(Ok::<_, io::Error>(segs))
                        }
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                        Poll::Pending => Poll::Pending,
                    }
                })
                .await
                .unwrap();
                received.extend(count);
            }
        })
        .await
        .expect("timed out waiting for real UDP socket GSO/GRO roundtrip");

        assert_eq!(received, vec![seg0, seg1, seg2]);
    }
}

