use std::{
    collections::VecDeque,
    future::poll_fn,
    sync::{Arc, Mutex},
    task::Waker,
};

use tokio::io::{AsyncReadExt, DuplexStream, duplex};
use uuid::Uuid;

use super::*;
use crate::proxy::vmess::vmess_impl::{
    kdf::{
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
    },
    user::new_id,
};

pub(in crate::proxy::vmess::vmess_impl) fn make_server_ciphers(
    req_iv: &[u8; 16],
    req_key: &[u8; 16],
    security: Security,
    is_aead: bool,
) -> (
    Option<AeadCipher>,
    Option<AeadCipher>,
    [u8; 16],
    [u8; 16],
) {
    let (resp_key, resp_iv) = if is_aead {
        (sha256_16(req_key), sha256_16(req_iv))
    } else {
        (md5_16(req_key), md5_16(req_iv))
    };
    let (read_cipher, write_cipher) = match security {
        Security::None => (None, None),
        Security::Aes128Gcm => (
            Some(AeadCipher::new(
                req_iv,
                AeadKey::new(AeadAlgorithm::Aes128Gcm, req_key).unwrap(),
            )),
            Some(AeadCipher::new(
                &resp_iv,
                AeadKey::new(AeadAlgorithm::Aes128Gcm, &resp_key).unwrap(),
            )),
        ),
        Security::ChaCha20Poly1305 => (
            Some(AeadCipher::new(
                req_iv,
                AeadKey::new(AeadAlgorithm::ChaCha20Poly1305, &chacha20_key(req_key)).unwrap(),
            )),
            Some(AeadCipher::new(
                &resp_iv,
                AeadKey::new(AeadAlgorithm::ChaCha20Poly1305, &chacha20_key(&resp_key)).unwrap(),
            )),
        ),
    };
    (read_cipher, write_cipher, resp_key, resp_iv)
}

pub(in crate::proxy::vmess::vmess_impl) async fn decode_aead_request<R>(
    server: &mut R,
    id: &ID,
    auth_cipher: &AesBlockEncryptor,
) -> ([u8; 16], [u8; 16], u8, u8)
where
    R: AsyncRead + Unpin,
{
    let mut prefix = [0u8; 42];
    server.read_exact(&mut prefix).await.unwrap();
    let auth_id: [u8; 16] = prefix[..16].try_into().unwrap();
    let enc_len = &prefix[16..34];
    let conn_nonce = &prefix[34..42];

    let mut auth_block = auth_id;
    auth_cipher.decrypt_block(&mut auth_block);
    let expected_crc = crc32fast::hash(&auth_block[..12]).to_be_bytes();
    assert_eq!(&auth_block[12..16], &expected_crc);

    let len_key = kdf::vmess_kdf_3_one_shot(
        &id.cmd_key,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
        &auth_id,
        conn_nonce,
    );
    let len_iv = kdf::vmess_kdf_3_one_shot(
        &id.cmd_key,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
        &auth_id,
        conn_nonce,
    );
    let plain_len_bytes = crypto::aes_gcm_decrypt(
        &len_key[..16],
        &len_iv[..12],
        enc_len,
        Some(&auth_id),
    )
    .unwrap();
    let payload_len =
        u16::from_be_bytes(plain_len_bytes[..2].try_into().unwrap()) as usize;

    let mut enc_payload = vec![0u8; payload_len + 16];
    server.read_exact(&mut enc_payload).await.unwrap();

    let payload_key = kdf::vmess_kdf_3_one_shot(
        &id.cmd_key,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
        &auth_id,
        conn_nonce,
    );
    let payload_iv = kdf::vmess_kdf_3_one_shot(
        &id.cmd_key,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
        &auth_id,
        conn_nonce,
    );
    let plain = crypto::aes_gcm_decrypt(
        &payload_key[..16],
        &payload_iv[..12],
        &enc_payload,
        Some(&auth_id),
    )
    .unwrap();

    let fnv_offset = plain.len() - 4;
    let expected_sum =
        fnv1a_hash_32(&plain[..fnv_offset], None)
            .to_be_bytes();
    assert_eq!(&plain[fnv_offset..], &expected_sum);
    assert_eq!(plain[0], VERSION);
    let req_iv: [u8; 16] = plain[1..17].try_into().unwrap();
    let req_key: [u8; 16] = plain[17..33].try_into().unwrap();
    let resp_v = plain[33];
    let security = plain[35] & 0x0f;
    (req_iv, req_key, resp_v, security)
}

pub(in crate::proxy::vmess::vmess_impl) async fn send_aead_response_header(
    server: &mut DuplexStream,
    resp_key: &[u8; 16],
    resp_iv: &[u8; 16],
    resp_v: u8,
) {
    let len_key = kdf::vmess_kdf_1_one_shot(
        resp_key,
        KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY,
    );
    let len_iv = kdf::vmess_kdf_1_one_shot(
        resp_iv,
        KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV,
    );
    let enc_len = crypto::aes_gcm_encrypt(
        &len_key[..16],
        &len_iv[..12],
        &4u16.to_be_bytes(),
        None,
    )
    .unwrap();

    let payload_key = kdf::vmess_kdf_1_one_shot(
        resp_key,
        KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY,
    );
    let payload_iv = kdf::vmess_kdf_1_one_shot(
        resp_iv,
        KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV,
    );
    let enc_payload = crypto::aes_gcm_encrypt(
        &payload_key[..16],
        &payload_iv[..12],
        &[resp_v, 0, 0, 0],
        None,
    )
    .unwrap();

    // Drip-feed response header in small fragments to exercise poll_read_exact.
    let mut combined = Vec::with_capacity(enc_len.len() + enc_payload.len());
    combined.extend_from_slice(&enc_len);
    combined.extend_from_slice(&enc_payload);
    for chunk in combined.chunks(5) {
        server.write_all(chunk).await.unwrap();
    }
    server.flush().await.unwrap();
}

async fn roundtrip_for_security(security: Security) {
    let (client, mut server) = duplex(64);
    let id = new_id(&Uuid::nil());
    let auth_cipher = header::new_auth_id_cipher(&id.cmd_key);
    let dst = SocksAddr::Domain("example.com".into(), 443);

    let client_fut = VmessStream::new(
        client,
        &id,
        Some(&auth_cipher),
        &dst,
        security,
        false,
    );
    let server_id = id.clone();
    let server_auth_cipher = header::new_auth_id_cipher(&server_id.cmd_key);
    let server_task = tokio::spawn(async move {
        let (req_iv, req_key, resp_v, parsed_security) =
            decode_aead_request(&mut server, &server_id, &server_auth_cipher)
                .await;
        assert_eq!(parsed_security, security as u8);
        let (mut srv_read, mut srv_write, resp_key, resp_iv) =
            make_server_ciphers(&req_iv, &req_key, security, true);

        // Read 2 chunks from client (large then small).
        let mut got = Vec::new();
        for expected_len in [512usize, 13usize] {
            let mut len_buf = [0u8; 2];
            server.read_exact(&mut len_buf).await.unwrap();
            let chunk_len = u16::from_be_bytes(len_buf) as usize;
            let mut chunk = vec![0u8; chunk_len];
            server.read_exact(&mut chunk).await.unwrap();
            if let Some(ref mut cipher) = srv_read {
                cipher.decrypt_inplace(&mut chunk).unwrap();
                let overhead = cipher.overhead_len();
                chunk.truncate(chunk_len - overhead);
            }
            assert_eq!(chunk.len(), expected_len);
            got.extend_from_slice(&chunk);
        }

        // Send response header + 2 chunks (large then small).
        send_aead_response_header(&mut server, &resp_key, &resp_iv, resp_v)
            .await;

        for payload in [vec![0xABu8; 4096], b"tail-ok".to_vec()] {
            let overhead = srv_write
                .as_ref()
                .map_or(0, |c| c.overhead_len());
            let mut frame = Vec::with_capacity(2 + payload.len() + overhead);
            frame.extend_from_slice(
                &((payload.len() + overhead) as u16).to_be_bytes(),
            );
            frame.extend_from_slice(&payload);
            if let Some(ref mut cipher) = srv_write {
                frame.resize(frame.len() + overhead, 0);
                cipher.encrypt_inplace(&mut frame[2..]).unwrap();
            }
            server.write_all(&frame).await.unwrap();
        }
        server.flush().await.unwrap();
        got
    });

    let mut stream = client_fut.await.unwrap();
    let big_send = vec![0x42u8; 512];
    let small_send = b"hello-vmess!!";
    stream.write_all(&big_send).await.unwrap();
    stream.write_all(small_send).await.unwrap();
    stream.flush().await.unwrap();

    // Read response in small slices to test StreamFlushingData + buffer reuse.
    let mut received = vec![0u8; 4096 + 7];
    let mut read_off = 0;
    while read_off < received.len() {
        let end = (read_off + 11).min(received.len());
        let n = stream.read(&mut received[read_off..end]).await.unwrap();
        assert!(n > 0);
        read_off += n;
    }
    assert_eq!(&received[..4096], &vec![0xABu8; 4096][..]);
    assert_eq!(&received[4096..], b"tail-ok");

    let server_got = server_task.await.unwrap();
    assert_eq!(&server_got[..512], &big_send[..]);
    assert_eq!(&server_got[512..], small_send);
}

#[tokio::test]
async fn aead_roundtrips_all_ciphers() {
    for sec in [
        Security::Aes128Gcm,
        Security::ChaCha20Poly1305,
        Security::None,
    ] {
        roundtrip_for_security(sec).await;
    }
}

#[tokio::test]
async fn non_aead_handshake_and_response_roundtrip() {
    type HmacMd5 = Hmac<Md5>;

    let (client, mut server) = duplex(1024);
    let id = new_id(&Uuid::nil());
    let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());

    let client_fut = VmessStream::new(
        client,
        &id,
        None,
        &dst,
        Security::Aes128Gcm,
        false,
    );

    let (hdr_done_tx, hdr_done_rx) = tokio::sync::oneshot::channel();
    let server_id = id.clone();
    let server_task = tokio::spawn(async move {
        let mut auth = [0u8; 16];
        server.read_exact(&mut auth).await.unwrap();

        // Verify HMAC timestamp within +-2 seconds of current time.
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let matched_ts = (now.saturating_sub(2)..=now + 2)
            .find(|ts| {
                let mut mac =
                    HmacMd5::new_from_slice(server_id.uuid.as_bytes()).unwrap();
                mac.update(&ts.to_be_bytes());
                mac.finalize().into_bytes().as_slice() == auth
            })
            .expect("timestamp HMAC matched");

        // Read non-AEAD handshake body (38B + 7B ipv4 dst + p + 4B fnv1a).
        // Client waits for hdr_done_rx before writing application data.
        let mut rest = vec![0u8; 64];
        let n = server.read(&mut rest).await.unwrap();
        rest.truncate(n);
        let _ = hdr_done_tx.send(());
        crypto::aes_cfb_decrypt(
            &server_id.cmd_key,
            &hash_timestamp(matched_ts),
            &mut rest,
        )
        .unwrap();
        assert_eq!(rest[0], VERSION);
        let req_iv: [u8; 16] = rest[1..17].try_into().unwrap();
        let req_key: [u8; 16] = rest[17..33].try_into().unwrap();
        let resp_v = rest[33];
        let p = (rest[35] >> 4) as usize;
        assert_eq!(rest.len(), 38 + 7 + p + 4);

        let fnv_off = rest.len() - 4;
        let sum = fnv1a_hash_32(&rest[..fnv_off], None)
            .to_be_bytes();
        assert_eq!(&rest[fnv_off..], &sum);

        let (mut srv_read, mut srv_write, resp_key, resp_iv) =
            make_server_ciphers(
                &req_iv,
                &req_key,
                Security::Aes128Gcm,
                false,
            );

        let mut resp_hdr = [resp_v, 0, 0, 0];
        crypto::aes_cfb_encrypt(&resp_key, &resp_iv, &mut resp_hdr).unwrap();
        server.write_all(&resp_hdr).await.unwrap();

        let mut len_buf = [0u8; 2];
        server.read_exact(&mut len_buf).await.unwrap();
        let chunk_len = u16::from_be_bytes(len_buf) as usize;
        let mut chunk = vec![0u8; chunk_len];
        server.read_exact(&mut chunk).await.unwrap();
        srv_read.as_mut().unwrap().decrypt_inplace(&mut chunk).unwrap();
        chunk.truncate(chunk_len - 16);
        assert_eq!(&chunk, b"ping");

        let mut reply = vec![0u8; 2 + 4 + 16];
        reply[..2].copy_from_slice(&(20u16).to_be_bytes());
        reply[2..6].copy_from_slice(b"pong");
        srv_write
            .as_mut()
            .unwrap()
            .encrypt_inplace(&mut reply[2..])
            .unwrap();
        server.write_all(&reply).await.unwrap();
        server.flush().await.unwrap();
    });

    let mut stream = client_fut.await.unwrap();
    hdr_done_rx.await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut resp = [0u8; 4];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"pong");
    server_task.await.unwrap();
}

pub(in crate::proxy::vmess::vmess_impl) fn encode_server_chunk(
    cipher: &mut Option<AeadCipher>,
    payload: &[u8],
) -> Vec<u8> {
    let overhead = cipher.as_ref().map_or(0, |c| c.overhead_len());
    let mut frame = Vec::with_capacity(SIZE_BYTES + payload.len() + overhead);
    frame.extend_from_slice(&((payload.len() + overhead) as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    if let Some(cipher) = cipher {
        frame.resize(frame.len() + overhead, 0);
        cipher.encrypt_inplace(&mut frame[SIZE_BYTES..]).unwrap();
    }
    frame
}

fn decode_client_chunks(
    wire: &[u8],
    cipher: &mut Option<AeadCipher>,
) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    let mut off = 0;
    while off < wire.len() {
        let chunk_len = u16::from_be_bytes([wire[off], wire[off + 1]]) as usize;
        off += SIZE_BYTES;
        let mut chunk = wire[off..off + chunk_len].to_vec();
        off += chunk_len;
        if let Some(cipher) = cipher {
            cipher.decrypt_inplace(&mut chunk).unwrap();
            let overhead = cipher.overhead_len();
            chunk.truncate(chunk_len - overhead);
        }
        chunks.push(chunk);
    }
    chunks
}

pub(in crate::proxy::vmess::vmess_impl) async fn setup_aead_client(
    security: Security,
    duplex_buf: usize,
    is_udp: bool,
) -> (
    VmessStream<DuplexStream>,
    DuplexStream,
    Option<AeadCipher>,
    Option<AeadCipher>,
    [u8; 16],
    [u8; 16],
    u8,
) {
    let (client, mut server) = duplex(duplex_buf);
    let id = new_id(&Uuid::nil());
    let auth_cipher = header::new_auth_id_cipher(&id.cmd_key);
    let dst = SocksAddr::Domain("example.com".into(), 443);

    let client_fut = VmessStream::new(
        client,
        &id,
        Some(&auth_cipher),
        &dst,
        security,
        is_udp,
    );
    let (stream_res, handshake_res) = tokio::join!(client_fut, async {
        let (req_iv, req_key, resp_v, parsed_sec) =
            decode_aead_request(&mut server, &id, &auth_cipher).await;
        assert_eq!(parsed_sec, security as u8);
        let (srv_read, srv_write, resp_key, resp_iv) =
            make_server_ciphers(&req_iv, &req_key, security, true);
        (srv_read, srv_write, resp_key, resp_iv, resp_v)
    });
    let (srv_read, srv_write, resp_key, resp_iv, resp_v) = handshake_res;
    (
        stream_res.unwrap(),
        server,
        srv_read,
        srv_write,
        resp_key,
        resp_iv,
        resp_v,
    )
}

struct RecordingDuplex {
    inner: DuplexStream,
    write_lens: Arc<Mutex<Vec<usize>>>,
}

impl AsyncRead for RecordingDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for RecordingDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                self.write_lens.lock().unwrap().push(n);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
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

#[derive(Clone, Copy)]
enum WriteStep {
    Short(usize),
    Pending,
    Interrupted,
    Unlimited,
}

#[derive(Default)]
struct ScriptedState {
    handshake_done: bool,
    handshake: Vec<u8>,
    steps: VecDeque<WriteStep>,
    written: Vec<u8>,
    written_len_at_shutdown: Option<usize>,
    shutdown_called: bool,
}

struct ScriptedStream(Arc<Mutex<ScriptedState>>);

impl ProxyStream for ScriptedStream {}

impl AsyncRead for ScriptedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for ScriptedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.0.lock().unwrap();
        if !state.handshake_done {
            state.handshake.extend_from_slice(buf);
            return Poll::Ready(Ok(buf.len()));
        }
        match state.steps.pop_front().unwrap_or(WriteStep::Unlimited) {
            WriteStep::Short(max_len) => {
                let n = buf.len().min(max_len);
                state.written.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }
            WriteStep::Pending => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            WriteStep::Interrupted => {
                Poll::Ready(Err(io::ErrorKind::Interrupted.into()))
            }
            WriteStep::Unlimited => {
                state.written.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
        }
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
        let mut state = self.0.lock().unwrap();
        state.written_len_at_shutdown = Some(state.written.len());
        state.shutdown_called = true;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn tcp_16kib_write_coalesces_two_frames_into_single_inner_write() {
    let (client, mut server) = duplex(128 * 1024);
    let write_lens = Arc::new(Mutex::new(Vec::new()));
    let recorded = RecordingDuplex {
        inner: client,
        write_lens: write_lens.clone(),
    };
    let id = new_id(&Uuid::nil());
    let auth_cipher = header::new_auth_id_cipher(&id.cmd_key);
    let dst = SocksAddr::Domain("example.com".into(), 443);

    let (stream_res, (mut srv_read, _, _, _)) = tokio::join!(
        VmessStream::new(
            recorded,
            &id,
            Some(&auth_cipher),
            &dst,
            Security::Aes128Gcm,
            false,
        ),
        async {
            let (req_iv, req_key, _, _) =
                decode_aead_request(&mut server, &id, &auth_cipher).await;
            make_server_ciphers(&req_iv, &req_key, Security::Aes128Gcm, true)
        }
    );
    let mut stream = stream_res.unwrap();
    write_lens.lock().unwrap().clear();

    let payload: Vec<u8> = (0..(16 * 1024)).map(|i| (i % 251) as u8).collect();
    let written = stream.write(&payload).await.unwrap();
    assert_eq!(written, 16 * 1024);
    stream.flush().await.unwrap();

    let recorded_lens = write_lens.lock().unwrap().clone();
    // Frame 1: 2 + 16368 + 16 = 16386, Frame 2: 2 + 16 + 16 = 34 => 16420.
    assert_eq!(recorded_lens, vec![16420]);

    let mut wire = vec![0u8; 16420];
    server.read_exact(&mut wire).await.unwrap();
    let chunks = decode_client_chunks(&wire, &mut srv_read);
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].len(), 16368);
    assert_eq!(chunks[1].len(), 16);
    let mut reconstructed = Vec::with_capacity(16 * 1024);
    reconstructed.extend_from_slice(&chunks[0]);
    reconstructed.extend_from_slice(&chunks[1]);
    assert_eq!(reconstructed, payload);
}

#[tokio::test]
async fn tcp_large_write_respects_batch_limit_and_preserves_order() {
    let (client, mut server) = duplex(256 * 1024);
    let write_lens = Arc::new(Mutex::new(Vec::new()));
    let recorded = RecordingDuplex {
        inner: client,
        write_lens: write_lens.clone(),
    };
    let id = new_id(&Uuid::nil());
    let auth_cipher = header::new_auth_id_cipher(&id.cmd_key);
    let dst = SocksAddr::Domain("example.com".into(), 443);

    let (stream_res, (mut srv_read, _, _, _)) = tokio::join!(
        VmessStream::new(
            recorded,
            &id,
            Some(&auth_cipher),
            &dst,
            Security::Aes128Gcm,
            false,
        ),
        async {
            let (req_iv, req_key, _, _) =
                decode_aead_request(&mut server, &id, &auth_cipher).await;
            make_server_ciphers(&req_iv, &req_key, Security::Aes128Gcm, true)
        }
    );
    let mut stream = stream_res.unwrap();
    write_lens.lock().unwrap().clear();

    let payload: Vec<u8> = (0..(80 * 1024)).map(|i| (i % 241) as u8).collect();
    let first_consumed = stream.write(&payload).await.unwrap();
    let expected_first_plain = 3 * (CHUNK_SIZE - 16);
    let expected_first_wire = 3 * (SIZE_BYTES + CHUNK_SIZE);
    assert_eq!(first_consumed, expected_first_plain);
    assert!(expected_first_wire <= MAX_WRITE_BATCH_BYTES);
    assert_eq!(write_lens.lock().unwrap().as_slice(), &[expected_first_wire]);

    stream.write_all(&payload[first_consumed..]).await.unwrap();
    stream.flush().await.unwrap();
    assert_eq!(
        write_lens.lock().unwrap().as_slice(),
        &[expected_first_wire, 2 * (SIZE_BYTES + CHUNK_SIZE) + SIZE_BYTES + 80 + 16]
    );
    drop(stream);

    let mut wire = Vec::new();
    server.read_to_end(&mut wire).await.unwrap();
    let chunks = decode_client_chunks(&wire, &mut srv_read);
    assert_eq!(chunks.len(), 6);
    assert_eq!(chunks[5].len(), 80);
    let reconstructed: Vec<u8> = chunks.into_iter().flatten().collect();
    assert_eq!(reconstructed, payload);
}

#[tokio::test]
async fn copy_aligns_tcp_to_two_full_vmess_chunks() {
    use crate::{
        app::dispatcher::TrafficTracker,
        common::io::copy_bidirectional,
        proxy::AnyStream,
    };

    for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305, Security::None] {
        let (stream, mut server, mut read, _, key, iv, version) =
            setup_aead_client(security, MAX_WRITE_BATCH_BYTES, false).await;
        let expected = if security == Security::None { 16384 } else { 16368 };
        let outbound = AnyStream::dynamic(stream);
        assert_eq!(outbound.preferred_write_chunk_size(), Some(expected));

        // Queue all plaintext before polling copy so short reads cannot
        // obscure an extra tail record at the default 16 KiB boundary.
        let (mut peer, inbound) = duplex(MAX_WRITE_BATCH_BYTES);
        let payload = vec![0x5a; 2 * expected];
        peer.write_all(&payload).await.unwrap();
        peer.shutdown().await.unwrap();
        send_aead_response_header(&mut server, &key, &iv, version).await;
        server.shutdown().await.unwrap();
        let (up, _) = copy_bidirectional(
            AnyStream::new(inbound), outbound, 16 * 1024, TrafficTracker::noop(),
        ).await.unwrap();
        assert_eq!(up, payload.len() as u64);
        let mut wire = Vec::new();
        server.read_to_end(&mut wire).await.unwrap();
        let chunks = decode_client_chunks(&wire, &mut read);
        assert_eq!(chunks.len(), 2);
        assert!(chunks.iter().all(|chunk| chunk.len() == expected));
        assert_eq!(chunks.concat(), payload);
    }

    let (udp, ..) = setup_aead_client(Security::Aes128Gcm, 4096, true).await;
    assert_eq!(udp.preferred_write_chunk_size(), None);
}

#[tokio::test]
async fn tcp_write_capacity_stays_within_batch_limit() {
    let (mut stream, _server, ..) =
        setup_aead_client(Security::Aes128Gcm, 256 * 1024, false).await;
    let payload = vec![0x12; 50_000];
    let max_payload = CHUNK_SIZE - 16;

    stream.write_all(&payload[..max_payload]).await.unwrap();
    stream.write_all(&payload[..CHUNK_SIZE]).await.unwrap();
    assert_eq!(stream.write_buf.capacity(), CHUNK_SIZE + 2 * (SIZE_BYTES + 16));

    stream.write_all(&payload[..3 * max_payload]).await.unwrap();
    stream.write_all(&payload).await.unwrap();
    assert!(stream.write_buf.capacity() <= MAX_WRITE_BATCH_BYTES);
}

#[tokio::test]
async fn udp_flush_retries_remaining_bytes_after_interrupted_write() {
    use futures::SinkExt;
    use crate::proxy::{AnyStream, datagram::UdpPacket, vmess::OutboundDatagramVmess};

    let state = Arc::new(Mutex::new(ScriptedState::default()));
    let id = new_id(&Uuid::nil());
    let cipher = header::new_auth_id_cipher(&id.cmd_key);
    let dst = SocksAddr::Domain("example.com".into(), 443);
    let stream = VmessStream::new(
        ScriptedStream(state.clone()),
        &id,
        Some(&cipher),
        &dst,
        Security::None,
        true,
    )
    .await
    .unwrap();
    {
        let mut state = state.lock().unwrap();
        state.handshake_done = true;
        state.steps = VecDeque::from([WriteStep::Short(3), WriteStep::Interrupted]);
    }

    let mut dg = OutboundDatagramVmess::new(AnyStream::dynamic(stream), dst.clone());
    dg.feed(UdpPacket {
        data: b"ping".as_slice().into(),
        dst_addr: dst,
        ..Default::default()
    })
    .await
    .unwrap();
    let err = dg.flush().await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    assert_eq!(state.lock().unwrap().written.as_slice(), b"\x00\x04p");

    dg.flush().await.unwrap();
    assert_eq!(state.lock().unwrap().written.as_slice(), b"\x00\x04ping");
}

#[tokio::test]
async fn udp_nonce_exhaustion_terminates_association() {
    use crate::proxy::{
        AnyStream,
        datagram::{UdpPacket, batch::{DatagramBatch, PacketBatch}},
        vmess::OutboundDatagramVmess,
    };

    let (mut stream, _server, ..) =
        setup_aead_client(Security::Aes128Gcm, 512, true).await;
    stream.aead_write_cipher.as_mut().unwrap().use_final_nonce();
    let remote = SocksAddr::Domain("example.com".into(), 443);
    let mut dg = OutboundDatagramVmess::new(AnyStream::dynamic(stream), remote.clone());
    let mut batch = PacketBatch::default();
    for _ in 0..2 {
        batch.push(UdpPacket {
            data: b"ping".as_slice().into(),
            dst_addr: remote.clone(),
            ..Default::default()
        }).unwrap();
    }
    let sent = poll_fn(|cx| dg.poll_send_batch(cx, &mut batch)).await;
    assert_eq!(sent.sent, 1);
    batch.complete();
    let failed = poll_fn(|cx| dg.poll_send_batch(cx, &mut batch)).await;
    assert!(failed.fatal);
    assert_eq!(failed.error.unwrap().kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn tcp_batch_writes_final_nonce_before_reporting_exhaustion() {
    let (mut stream, mut server, mut srv_read, ..) =
        setup_aead_client(Security::Aes128Gcm, 32 * 1024, false).await;
    stream.aead_write_cipher.as_mut().unwrap().use_final_nonce();
    srv_read.as_mut().unwrap().use_final_nonce();
    let payload = vec![0x12; CHUNK_SIZE];

    let consumed = stream.write(&payload).await.unwrap();
    assert_eq!(consumed, CHUNK_SIZE - 16);
    let err = stream.write(&payload[consumed..]).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    stream.flush().await.unwrap();

    let mut wire = vec![0; SIZE_BYTES + CHUNK_SIZE];
    server.read_exact(&mut wire).await.unwrap();
    assert_eq!(
        decode_client_chunks(&wire, &mut srv_read),
        vec![payload[..consumed].to_vec()]
    );
}

#[tokio::test]
async fn tcp_reports_eager_short_write_error_without_reaccepting_batch() {
    let id = new_id(&Uuid::nil());
    let auth_cipher = header::new_auth_id_cipher(&id.cmd_key);
    let dst = SocksAddr::Domain("example.com".into(), 443);
    let payload = vec![0x12; CHUNK_SIZE];

    for operation in 0..3 {
        let state = Arc::new(Mutex::new(ScriptedState::default()));
        let mut stream = VmessStream::new(
            ScriptedStream(state.clone()),
            &id,
            Some(&auth_cipher),
            &dst,
            Security::Aes128Gcm,
            false,
        )
        .await
        .unwrap();
        let handshake = state.lock().unwrap().handshake.clone();
        let (req_iv, req_key, _, _) =
            decode_aead_request(&mut handshake.as_slice(), &id, &auth_cipher)
                .await;
        let (mut srv_read, ..) =
            make_server_ciphers(&req_iv, &req_key, Security::Aes128Gcm, true);
        {
            let mut state = state.lock().unwrap();
            state.handshake_done = true;
            state.steps = VecDeque::from([
                WriteStep::Short(19),
                WriteStep::Interrupted,
            ]);
        }

        assert_eq!(stream.write(&payload).await.unwrap(), payload.len());
        let error = match operation {
            0 => stream.write(b"next").await.unwrap_err(),
            1 => stream.flush().await.unwrap_err(),
            _ => stream.shutdown().await.unwrap_err(),
        };
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(state.lock().unwrap().written.len(), 19);

        stream.write_all(b"next").await.unwrap();
        stream.shutdown().await.unwrap();
        let state = state.lock().unwrap();
        assert_eq!(
            decode_client_chunks(&state.written, &mut srv_read),
            vec![
                payload[..CHUNK_SIZE - 16].to_vec(),
                payload[CHUNK_SIZE - 16..].to_vec(),
                b"next".to_vec(),
            ]
        );
    }
}

#[tokio::test]
async fn tcp_short_write_pending_flush_shutdown_and_cancel_accounting() {
    let id = new_id(&Uuid::nil());
    let auth_cipher = header::new_auth_id_cipher(&id.cmd_key);
    let dst = SocksAddr::Domain("example.com".into(), 443);

    // Subcase A: short write -> Pending -> cancelled second write -> flush -> third write.
    let state_a = Arc::new(Mutex::new(ScriptedState::default()));
    let mut stream_a = VmessStream::new(
        ScriptedStream(state_a.clone()),
        &id,
        Some(&auth_cipher),
        &dst,
        Security::Aes128Gcm,
        false,
    )
    .await
    .unwrap();
    let mut srv_read_a = {
        let mut st = state_a.lock().unwrap();
        let mut hs = &st.handshake[..];
        let (req_iv, req_key, _, _) =
            decode_aead_request(&mut hs, &id, &auth_cipher).await;
        assert!(hs.is_empty());
        st.handshake_done = true;
        st.steps = VecDeque::from([
            WriteStep::Short(19),
            WriteStep::Pending,
            WriteStep::Pending,
            WriteStep::Short(7),
            WriteStep::Pending,
            WriteStep::Unlimited,
        ]);
        make_server_ciphers(&req_iv, &req_key, Security::Aes128Gcm, true).0
    };

    let payload_16k: Vec<u8> = (0..(16 * 1024)).map(|i| (i % 199) as u8).collect();
    let n = stream_a.write(&payload_16k).await.unwrap();
    assert_eq!(n, 16 * 1024);

    // Poll a second write while buffered data is draining; it hits Pending
    // before consuming any bytes of `cancelled-payload`.
    {
        let noop = Waker::noop();
        let mut cx = Context::from_waker(noop);
        let poll = Pin::new(&mut stream_a)
            .poll_write(&mut cx, b"cancelled-payload");
        assert!(poll.is_pending());
    }

    // Flush drains the remainder of the already-accepted 16 KiB batch.
    stream_a.flush().await.unwrap();
    stream_a.write_all(b"after-cancel").await.unwrap();
    stream_a.flush().await.unwrap();

    let written_a = state_a.lock().unwrap().written.clone();
    let chunks_a = decode_client_chunks(&written_a, &mut srv_read_a);
    assert_eq!(chunks_a.len(), 3);
    assert_eq!(chunks_a[0], payload_16k[..16368]);
    assert_eq!(chunks_a[1], payload_16k[16368..]);
    assert_eq!(chunks_a[2], b"after-cancel");

    // Subcase B: short write -> Pending -> direct shutdown drains before inner shutdown.
    let state_b = Arc::new(Mutex::new(ScriptedState::default()));
    let mut stream_b = VmessStream::new(
        ScriptedStream(state_b.clone()),
        &id,
        Some(&auth_cipher),
        &dst,
        Security::Aes128Gcm,
        false,
    )
    .await
    .unwrap();
    let mut srv_read_b = {
        let mut st = state_b.lock().unwrap();
        let mut hs = &st.handshake[..];
        let (req_iv, req_key, _, _) =
            decode_aead_request(&mut hs, &id, &auth_cipher).await;
        st.handshake_done = true;
        st.steps = VecDeque::from([
            WriteStep::Short(5),
            WriteStep::Pending,
            WriteStep::Short(9),
            WriteStep::Pending,
            WriteStep::Unlimited,
        ]);
        make_server_ciphers(&req_iv, &req_key, Security::Aes128Gcm, true).0
    };

    let msg = b"shutdown-drain-test";
    let n = poll_fn(|cx| Pin::new(&mut stream_b).poll_write(cx, msg))
        .await
        .unwrap();
    assert_eq!(n, msg.len());
    stream_b.shutdown().await.unwrap();

    let st_b = state_b.lock().unwrap();
    assert!(st_b.shutdown_called);
    assert_eq!(st_b.written_len_at_shutdown, Some(st_b.written.len()));
    assert!(stream_b.write_buf.is_empty());
    assert_eq!(stream_b.write_pos, 0);
    let chunks_b = decode_client_chunks(&st_b.written, &mut srv_read_b);
    assert_eq!(chunks_b, vec![msg.to_vec()]);
}

#[tokio::test]
async fn read_authenticated_eof_and_invalid_short_or_forged_eof() {
    // Subcase 1: AEAD authenticated empty EOF chunk keeps connection open and yields stable Ok(0).
    let (mut stream, mut server, _, mut srv_write, resp_key, resp_iv, resp_v) =
        setup_aead_client(Security::Aes128Gcm, 4096, false).await;
    send_aead_response_header(&mut server, &resp_key, &resp_iv, resp_v).await;
    server
        .write_all(&encode_server_chunk(&mut srv_write, b"hello-eof"))
        .await
        .unwrap();
    server
        .write_all(&encode_server_chunk(&mut srv_write, b""))
        .await
        .unwrap();
    server.flush().await.unwrap();

    let mut buf = [0u8; 32];
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hello-eof");
    assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    drop(server);

    // Subcase 2: Security::None 0-length EOF chunk keeps connection open and yields stable Ok(0).
    let (mut stream, mut server, _, mut srv_write, resp_key, resp_iv, resp_v) =
        setup_aead_client(Security::None, 4096, false).await;
    send_aead_response_header(&mut server, &resp_key, &resp_iv, resp_v).await;
    server
        .write_all(&encode_server_chunk(&mut srv_write, b"none-eof"))
        .await
        .unwrap();
    server.write_all(&0u16.to_be_bytes()).await.unwrap();
    server.flush().await.unwrap();

    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"none-eof");
    assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    drop(server);

    // Subcase 3: forged AEAD 16-byte tag returns InvalidData.
    let (mut stream, mut server, _, _, resp_key, resp_iv, resp_v) =
        setup_aead_client(Security::Aes128Gcm, 4096, false).await;
    send_aead_response_header(&mut server, &resp_key, &resp_iv, resp_v).await;
    server.write_all(&16u16.to_be_bytes()).await.unwrap();
    server.write_all(&[0xAAu8; 16]).await.unwrap();
    server.flush().await.unwrap();
    let err = stream.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // Subcase 4: AEAD chunk with len == 0 or len == 8 returns InvalidData immediately.
    for bad_len in [0usize, 8] {
        let (mut stream, mut server, _, _, resp_key, resp_iv, resp_v) =
            setup_aead_client(Security::Aes128Gcm, 4096, false).await;
        send_aead_response_header(&mut server, &resp_key, &resp_iv, resp_v)
            .await;
        server
            .write_all(&(bad_len as u16).to_be_bytes())
            .await
            .unwrap();
        if bad_len > 0 {
            server.write_all(&vec![0u8; bad_len]).await.unwrap();
        }
        server.flush().await.unwrap();
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn read_distinguishes_frame_boundary_close_from_truncation() {
    let mut buf = [0u8; 32];

    // Frame boundary close after a complete chunk -> clean EOF (Ok(0)).
    let (mut stream, mut server, _, mut srv_write, resp_key, resp_iv, resp_v) =
        setup_aead_client(Security::Aes128Gcm, 4096, false).await;
    send_aead_response_header(&mut server, &resp_key, &resp_iv, resp_v).await;
    server
        .write_all(&encode_server_chunk(&mut srv_write, b"boundary"))
        .await
        .unwrap();
    server.flush().await.unwrap();
    drop(server);

    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"boundary");
    assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    assert_eq!(stream.read(&mut buf).await.unwrap(), 0);

    // Truncated chunk length header (1 byte out of 2) -> UnexpectedEof.
    let (mut stream, mut server, _, _, resp_key, resp_iv, resp_v) =
        setup_aead_client(Security::Aes128Gcm, 4096, false).await;
    send_aead_response_header(&mut server, &resp_key, &resp_iv, resp_v).await;
    server.write_all(&[0x00]).await.unwrap();
    server.flush().await.unwrap();
    drop(server);

    let err = stream.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // Truncated chunk body (length = 20, only 5 bytes sent) -> UnexpectedEof.
    let (mut stream, mut server, _, _, resp_key, resp_iv, resp_v) =
        setup_aead_client(Security::Aes128Gcm, 4096, false).await;
    send_aead_response_header(&mut server, &resp_key, &resp_iv, resp_v).await;
    server.write_all(&20u16.to_be_bytes()).await.unwrap();
    server.write_all(&[1, 2, 3, 4, 5]).await.unwrap();
    server.flush().await.unwrap();
    drop(server);

    let err = stream.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // Truncated response header (10 bytes out of 18) -> UnexpectedEof.
    let (mut stream, mut server, _, _, _, _, _) =
        setup_aead_client(Security::Aes128Gcm, 4096, false).await;
    server.write_all(&[0u8; 10]).await.unwrap();
    server.flush().await.unwrap();
    drop(server);

    let err = stream.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn rejects_udp_datagram_larger_than_one_chunk() {
    let (client, _server) = duplex(4096);
    let id = new_id(&Uuid::nil());
    let auth_cipher = header::new_auth_id_cipher(&id.cmd_key);
    let dst = SocksAddr::Ip("127.0.0.1:53".parse().unwrap());
    let mut stream = VmessStream::new(
        client,
        &id,
        Some(&auth_cipher),
        &dst,
        Security::Aes128Gcm,
        true,
    )
    .await
    .unwrap();

    let err = stream
        .write(&vec![0; CHUNK_SIZE - 16 + 1])
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}
