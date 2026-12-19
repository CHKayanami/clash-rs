use std::{
    fmt::Debug,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::SystemTime,
};

use bytes::BufMut;
use futures::ready;
use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest as _, Md5};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{
    common::{
        crypto::{self, AeadAlgorithm, AeadKey, AesBlockEncryptor},
        errors::map_io_error,
        utils,
    },
    proxy::{ProxyStream, vmess::vmess_impl::MAX_CHUNK_SIZE},
    session::SocksAddr,
};

use super::{
    CHUNK_SIZE, COMMAND_TCP, COMMAND_UDP, OPTION_CHUNK_STREAM, SECURITY_AES_128_GCM,
    SECURITY_CHACHA20_POLY1305, SECURITY_NONE, Security, VERSION,
    cipher::AeadCipher,
    header,
    kdf::{
        self, KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV,
        KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY,
        KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV,
        KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY,
    },
    user::ID,
};

const SIZE_BYTES: usize = 2;
const MAX_WRITE_BATCH_BYTES: usize = 64 * 1024;

pub struct VmessStream<S> {
    stream: S,
    aead_read_cipher: Option<AeadCipher>,
    aead_write_cipher: Option<AeadCipher>,
    is_udp: bool,

    read_state: ReadState,
    read_pos: usize,
    read_buf: Vec<u8>,

    write_pos: usize,
    write_buf: Vec<u8>,
    deferred_write_error: Option<io::Error>,
}

impl<S: ProxyStream> ProxyStream for VmessStream<S> {
    fn preferred_write_chunk_size(&self) -> Option<usize> {
        (!self.is_udp).then(|| self.max_chunk_payload())
    }
}

impl<S> Debug for VmessStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessStream")
            .field("is_udp", &self.is_udp)
            .finish()
    }
}

#[derive(Clone, Copy)]
struct ResponseHeaderState {
    resp_body_key: [u8; 16],
    resp_body_iv: [u8; 16],
    resp_v: u8,
    is_aead: bool,
}

enum ReadState {
    WaitingHeaderSize(ResponseHeaderState),
    AeadWaitingHeader {
        header_size: usize,
        state: ResponseHeaderState,
    },
    StreamWaitingLength,
    StreamWaitingData(usize),
    StreamFlushingData {
        offset: usize,
        end: usize,
    },
    Eof,
}

fn md5_16(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}

fn sha256_16(data: &[u8]) -> [u8; 16] {
    Sha256::digest(data)[..16].try_into().unwrap()
}

fn chacha20_key(base_key: &[u8; 16]) -> [u8; 32] {
    let mut key = [0u8; 32];
    let first = md5_16(base_key);
    key[..16].copy_from_slice(&first);
    let second = md5_16(&key[..16]);
    key[16..].copy_from_slice(&second);
    key
}

impl<S: AsyncRead + Unpin> VmessStream<S> {
    fn poll_read_exact(
        &mut self,
        cx: &mut Context<'_>,
        size: usize,
    ) -> Poll<io::Result<()>> {
        let _ = ready!(self.poll_read_exact_inner(cx, size, false))?;
        Poll::Ready(Ok(()))
    }

    fn poll_read_exact_or_eof(
        &mut self,
        cx: &mut Context<'_>,
        size: usize,
    ) -> Poll<io::Result<bool>> {
        self.poll_read_exact_inner(cx, size, true)
    }

    fn poll_read_exact_inner(
        &mut self,
        cx: &mut Context<'_>,
        size: usize,
        allow_boundary_eof: bool,
    ) -> Poll<io::Result<bool>> {
        if self.read_buf.len() < size {
            self.read_buf.resize(size, 0);
        }
        while self.read_pos < size {
            let mut buf = ReadBuf::new(&mut self.read_buf[self.read_pos..size]);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buf))?;
            let read = buf.filled().len();
            if read == 0 {
                if allow_boundary_eof && self.read_pos == 0 {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected eof",
                )));
            }
            self.read_pos += read;
        }
        self.read_pos = 0;
        Poll::Ready(Ok(true))
    }
}

impl<S> VmessStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub(crate) async fn new(
        stream: S,
        id: &ID,
        auth_id_cipher: Option<&AesBlockEncryptor>,
        dst: &SocksAddr,
        security: Security,
        is_aead: bool,
        is_udp: bool,
    ) -> io::Result<VmessStream<S>> {
        let mut rand_bytes = [0u8; 33];
        utils::rand_fill(&mut rand_bytes);
        let req_body_iv: [u8; 16] = rand_bytes[0..16].try_into().unwrap();
        let req_body_key: [u8; 16] = rand_bytes[16..32].try_into().unwrap();
        let resp_v = rand_bytes[32];

        let (resp_body_key, resp_body_iv) = if is_aead {
            (sha256_16(&req_body_key), sha256_16(&req_body_iv))
        } else {
            (md5_16(&req_body_key), md5_16(&req_body_iv))
        };

        let (aead_read_cipher, aead_write_cipher) = match security {
            SECURITY_NONE => (None, None),
            SECURITY_AES_128_GCM => {
                let write_key = AeadKey::new(AeadAlgorithm::Aes128Gcm, &req_body_key)?;
                let read_key = AeadKey::new(AeadAlgorithm::Aes128Gcm, &resp_body_key)?;
                (
                    Some(AeadCipher::new(&resp_body_iv, read_key)),
                    Some(AeadCipher::new(&req_body_iv, write_key)),
                )
            }
            SECURITY_CHACHA20_POLY1305 => {
                let write_key = AeadKey::new(
                    AeadAlgorithm::ChaCha20Poly1305, &chacha20_key(&req_body_key),
                )?;
                let read_key = AeadKey::new(
                    AeadAlgorithm::ChaCha20Poly1305, &chacha20_key(&resp_body_key),
                )?;
                (
                    Some(AeadCipher::new(&resp_body_iv, read_key)),
                    Some(AeadCipher::new(&req_body_iv, write_key)),
                )
            }
            _ => {
                return Err(io::Error::other("unsupported security"));
            }
        };

        let mut stream = Self {
            stream,
            aead_read_cipher,
            aead_write_cipher,
            is_udp,

            read_state: ReadState::WaitingHeaderSize(ResponseHeaderState {
                resp_body_key,
                resp_body_iv,
                resp_v,
                is_aead,
            }),
            read_pos: 0,
            read_buf: Vec::new(),

            write_pos: 0,
            write_buf: Vec::new(),
            deferred_write_error: None,
        };

        stream
            .send_handshake_request(
                id,
                auth_id_cipher,
                dst,
                security,
                is_aead,
                &req_body_iv,
                &req_body_key,
                resp_v,
            )
            .await?;

        Ok(stream)
    }
}

impl<S> VmessStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn encode_single_chunk(
        &mut self,
        chunk: &[u8],
        overhead_len: usize,
    ) -> io::Result<()> {
        let start = self.write_buf.len();
        let payload_len = chunk.len() + overhead_len;
        self.write_buf.put_u16(payload_len as u16);
        self.write_buf.put_slice(chunk);

        if let Some(ref mut cipher) = self.aead_write_cipher {
            self.write_buf.put_bytes(0, overhead_len);
            if let Err(err) = cipher.encrypt_inplace(
                &mut self.write_buf
                    [start + SIZE_BYTES..start + SIZE_BYTES + payload_len],
            ) {
                self.write_buf.clear();
                self.write_pos = 0;
                return Err(err);
            }
        }

        Ok(())
    }

    fn max_chunk_payload(&self) -> usize {
        CHUNK_SIZE - self.aead_write_cipher.as_ref().map_or(0, AeadCipher::overhead_len)
    }

    fn encode_write_batch(&mut self, buf: &[u8]) -> io::Result<usize> {
        let max_payload_size = self.max_chunk_payload();
        let overhead_len = CHUNK_SIZE - max_payload_size;

        if self.is_udp && buf.len() > max_payload_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMess UDP datagram exceeds one chunk",
            ));
        }

        self.write_buf.clear();
        self.write_pos = 0;

        if self.is_udp || buf.len() <= max_payload_size {
            self.write_buf
                .reserve_exact(SIZE_BYTES + buf.len() + overhead_len);
            self.encode_single_chunk(buf, overhead_len)?;
            return Ok(buf.len());
        }

        let buf = if let Some(cipher) = &self.aead_write_cipher {
            let allowed = cipher.remaining_nonces()? * max_payload_size;
            &buf[..buf.len().min(allowed)]
        } else {
            buf
        };
        let mut batch_plain = 0;
        let mut batch_encoded = 0;
        while batch_plain < buf.len() {
            let chunk_len = (buf.len() - batch_plain).min(max_payload_size);
            let frame_len = SIZE_BYTES + chunk_len + overhead_len;
            if batch_encoded > 0 && batch_encoded + frame_len > MAX_WRITE_BATCH_BYTES
            {
                break;
            }
            batch_plain += chunk_len;
            batch_encoded += frame_len;
        }

        self.write_buf.reserve_exact(batch_encoded);
        let mut offset = 0;
        while offset < batch_plain {
            let chunk_len = (batch_plain - offset).min(max_payload_size);
            self.encode_single_chunk(
                &buf[offset..offset + chunk_len],
                overhead_len,
            )?;
            offset += chunk_len;
        }

        Ok(batch_plain)
    }

    fn poll_drain_write_buf(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(error) = self.deferred_write_error.take() {
            return Poll::Ready(Err(error));
        }
        while self.write_pos < self.write_buf.len() {
            let nw = ready!(Pin::new(&mut self.stream).poll_write(
                cx,
                &self.write_buf[self.write_pos..],
            ))?;
            if nw == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole data",
                )));
            }
            self.write_pos += nw;
        }

        if !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
        }
        Poll::Ready(Ok(()))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_handshake_request(
        &mut self,
        id: &ID,
        auth_id_cipher: Option<&AesBlockEncryptor>,
        dst: &SocksAddr,
        security: Security,
        is_aead: bool,
        req_body_iv: &[u8; 16],
        req_body_key: &[u8; 16],
        resp_v: u8,
    ) -> io::Result<()> {
        type HmacMd5 = Hmac<Md5>;

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("check your system clock")
            .as_secs();

        let p = utils::rand_range(0..16) as usize;
        let plain_len = 1 + 16 + 16 + 1 + 1 + 1 + 1 + 1 + 2 + dst.size() + p + 4;

        if !is_aead {
            let mut mac = HmacMd5::new_from_slice(id.uuid.as_bytes())
                .expect("key len expected to be 16");
            mac.update(&now.to_be_bytes());

            self.write_buf.clear();
            self.write_buf.reserve_exact(16 + plain_len);
            self.write_buf.put_slice(&mac.finalize().into_bytes());
            let body_start = self.write_buf.len();
            write_handshake_body(
                &mut self.write_buf,
                req_body_iv,
                req_body_key,
                resp_v,
                security,
                self.is_udp,
                dst,
                p,
            );
            let sum = const_fnv1a_hash::fnv1a_hash_32(
                &self.write_buf[body_start..],
                None,
            );
            self.write_buf.put_slice(&sum.to_be_bytes());
            crypto::aes_cfb_encrypt(
                &id.cmd_key,
                &hash_timestamp(now),
                &mut self.write_buf[16..],
            )
            .map_err(map_io_error)?;
        } else {
            let mut plain = Vec::with_capacity(plain_len);
            write_handshake_body(
                &mut plain,
                req_body_iv,
                req_body_key,
                resp_v,
                security,
                self.is_udp,
                dst,
                p,
            );
            let sum = const_fnv1a_hash::fnv1a_hash_32(&plain, None);
            plain.extend_from_slice(&sum.to_be_bytes());

            let computed_cipher;
            let auth_id_cipher = match auth_id_cipher {
                Some(cipher) => cipher,
                None => {
                    computed_cipher = header::new_auth_id_cipher(&id.cmd_key);
                    &computed_cipher
                }
            };
            header::seal_vmess_aead_header(
                &id.cmd_key,
                auth_id_cipher,
                &plain,
                now,
                &mut self.write_buf,
            )?;
        }

        self.stream.write_all(&self.write_buf).await?;
        self.stream.flush().await?;
        self.write_buf.clear();

        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn write_handshake_body<B: BufMut>(
    buf: &mut B,
    req_body_iv: &[u8; 16],
    req_body_key: &[u8; 16],
    resp_v: u8,
    security: Security,
    is_udp: bool,
    dst: &SocksAddr,
    p: usize,
) {
    buf.put_u8(VERSION);
    buf.put_slice(req_body_iv);
    buf.put_slice(req_body_key);
    buf.put_u8(resp_v);
    buf.put_u8(OPTION_CHUNK_STREAM);
    buf.put_u8(((p as u8) << 4) | security);
    buf.put_u8(0);
    buf.put_u8(if is_udp { COMMAND_UDP } else { COMMAND_TCP });
    dst.write_to_buf_vmess(buf);
    if p > 0 {
        let mut padding = [0u8; 16];
        utils::rand_fill(&mut padding[..p]);
        buf.put_slice(&padding[..p]);
    }
}

impl<S> AsyncRead for VmessStream<S>
where
    S: AsyncRead + Unpin + Send,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.read_state {
                ReadState::WaitingHeaderSize(state) => {
                    let this = &mut *self;

                    if !state.is_aead {
                        ready!(this.poll_read_exact(cx, 4))?;
                        crypto::aes_cfb_decrypt(
                            &state.resp_body_key,
                            &state.resp_body_iv,
                            &mut this.read_buf[..4],
                        )
                        .map_err(map_io_error)?;
                        if this.read_buf[0] != state.resp_v {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid response - non aead invalid resp_v",
                            )));
                        }

                        if this.read_buf[2] != 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid response - dynamic port not supported",
                            )));
                        }

                        this.read_state = ReadState::StreamWaitingLength;
                    } else {
                        ready!(this.poll_read_exact(cx, 18))?;

                        let key = kdf::vmess_kdf_1_one_shot(
                            &state.resp_body_key,
                            KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY,
                        );
                        let iv = kdf::vmess_kdf_1_one_shot(
                            &state.resp_body_iv,
                            KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV,
                        );

                        AeadKey::new(AeadAlgorithm::Aes128Gcm, &key[..16])?
                            .open(
                                &iv[..12],
                                &[],
                                &mut this.read_buf[..18],
                            )?;

                        let header_size = u16::from_be_bytes([
                            this.read_buf[0],
                            this.read_buf[1],
                        ]) as usize;
                        this.read_state = ReadState::AeadWaitingHeader {
                            header_size,
                            state,
                        };
                    }
                }

                ReadState::AeadWaitingHeader { header_size, state } => {
                    let this = &mut *self;
                    ready!(this.poll_read_exact(cx, header_size + 16))?;

                    let key = kdf::vmess_kdf_1_one_shot(
                        &state.resp_body_key,
                        KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY,
                    );
                    let iv = kdf::vmess_kdf_1_one_shot(
                        &state.resp_body_iv,
                        KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV,
                    );

                    AeadKey::new(AeadAlgorithm::Aes128Gcm, &key[..16])?
                        .open(
                            &iv[..12],
                            &[],
                            &mut this.read_buf[..header_size + 16],
                        )?;

                    if header_size < 4 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid response - header too short",
                        )));
                    }

                    if this.read_buf[0] != state.resp_v {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid response - version mismatch",
                        )));
                    }

                    if this.read_buf[2] != 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid response - dynamic port not supported",
                        )));
                    }

                    this.read_state = ReadState::StreamWaitingLength;
                }

                ReadState::StreamWaitingLength => {
                    let this = &mut *self;
                    if !ready!(this.poll_read_exact_or_eof(cx, SIZE_BYTES))? {
                        this.read_state = ReadState::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    let len = u16::from_be_bytes([
                        this.read_buf[0],
                        this.read_buf[1],
                    ]) as usize;

                    if len > MAX_CHUNK_SIZE {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid response - chunk size too large",
                        )));
                    }

                    if let Some(ref cipher) = this.aead_read_cipher {
                        if len < cipher.overhead_len() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid response - chunk shorter than AEAD tag",
                            )));
                        }
                    } else if len == 0 {
                        this.read_state = ReadState::Eof;
                        return Poll::Ready(Ok(()));
                    }

                    this.read_state = ReadState::StreamWaitingData(len);
                }

                ReadState::StreamWaitingData(size) => {
                    let this = &mut *self;
                    ready!(this.poll_read_exact(cx, size))?;

                    let data_len = match this.aead_read_cipher {
                        Some(ref mut cipher) => {
                            let overhead = cipher.overhead_len();
                            if size < overhead {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "invalid response - chunk shorter than AEAD tag",
                                )));
                            }
                            cipher.decrypt_inplace(&mut this.read_buf[..size])?;
                            size - overhead
                        }
                        None => size,
                    };

                    if data_len == 0 {
                        this.read_state = ReadState::Eof;
                        return Poll::Ready(Ok(()));
                    }

                    let remaining = buf.remaining();
                    if remaining >= data_len {
                        buf.put_slice(&this.read_buf[..data_len]);
                        this.read_state = ReadState::StreamWaitingLength;
                    } else {
                        buf.put_slice(&this.read_buf[..remaining]);
                        this.read_state = ReadState::StreamFlushingData {
                            offset: remaining,
                            end: data_len,
                        };
                    }

                    return Poll::Ready(Ok(()));
                }

                ReadState::StreamFlushingData { offset, end } => {
                    let available = end - offset;
                    let to_read = buf.remaining().min(available);
                    buf.put_slice(&self.read_buf[offset..offset + to_read]);
                    if to_read < available {
                        // there're unread data, continues in next poll
                        self.read_state = ReadState::StreamFlushingData {
                            offset: offset + to_read,
                            end,
                        };
                    } else {
                        // all data consumed, ready to read next chunk
                        self.read_state = ReadState::StreamWaitingLength;
                    }

                    return Poll::Ready(Ok(()));
                }

                ReadState::Eof => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<S> AsyncWrite for VmessStream<S>
where
    S: AsyncWrite + Unpin + Send,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let this = &mut *self;
        if !this.write_buf.is_empty() {
            ready!(this.poll_drain_write_buf(cx))?;
        }

        let consumed = this.encode_write_batch(buf)?;
        // The batch is already accepted. A later call reports an eager write error.
        if let Poll::Ready(Err(error)) = this.poll_drain_write_buf(cx) {
            this.deferred_write_error = Some(error);
        }
        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = &mut *self;
        ready!(this.poll_drain_write_buf(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = &mut *self;
        ready!(this.poll_drain_write_buf(cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

fn hash_timestamp(timestamp: u64) -> [u8; 16] {
    let mut hasher = Md5::new();
    // TODO Why four times?
    hasher.update(timestamp.to_be_bytes());
    hasher.update(timestamp.to_be_bytes());
    hasher.update(timestamp.to_be_bytes());
    hasher.update(timestamp.to_be_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
pub(super) mod tests {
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
            SECURITY_NONE => (None, None),
            SECURITY_AES_128_GCM => (
                Some(AeadCipher::new(
                    req_iv,
                    AeadKey::new(AeadAlgorithm::Aes128Gcm, req_key).unwrap(),
                )),
                Some(AeadCipher::new(
                    &resp_iv,
                    AeadKey::new(AeadAlgorithm::Aes128Gcm, &resp_key).unwrap(),
                )),
            ),
            SECURITY_CHACHA20_POLY1305 => (
                Some(AeadCipher::new(
                    req_iv,
                    AeadKey::new(AeadAlgorithm::ChaCha20Poly1305, &chacha20_key(req_key)).unwrap(),
                )),
                Some(AeadCipher::new(
                    &resp_iv,
                    AeadKey::new(AeadAlgorithm::ChaCha20Poly1305, &chacha20_key(&resp_key)).unwrap(),
                )),
            ),
            _ => unreachable!(),
        };
        (read_cipher, write_cipher, resp_key, resp_iv)
    }

    pub(in crate::proxy::vmess::vmess_impl) async fn decode_aead_request<R>(
        server: &mut R,
        id: &ID,
        auth_cipher: &AesBlockEncryptor,
    ) -> ([u8; 16], [u8; 16], u8, Security)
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
            const_fnv1a_hash::fnv1a_hash_32(&plain[..fnv_offset], None)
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
        let id = super::super::user::new_id(&uuid::Uuid::nil());
        let auth_cipher = header::new_auth_id_cipher(&id.cmd_key);
        let dst = SocksAddr::Domain("example.com".into(), 443);

        let client_fut = VmessStream::new(
            client,
            &id,
            Some(&auth_cipher),
            &dst,
            security,
            true,
            false,
        );
        let server_id = id.clone();
        let server_auth_cipher = header::new_auth_id_cipher(&server_id.cmd_key);
        let server_task = tokio::spawn(async move {
            let (req_iv, req_key, resp_v, parsed_security) =
                decode_aead_request(&mut server, &server_id, &server_auth_cipher)
                    .await;
            assert_eq!(parsed_security, security);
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
            SECURITY_AES_128_GCM,
            SECURITY_CHACHA20_POLY1305,
            SECURITY_NONE,
        ] {
            roundtrip_for_security(sec).await;
        }
    }

    #[tokio::test]
    async fn non_aead_handshake_and_response_roundtrip() {
        use hmac::{Hmac, KeyInit as _, Mac};
        type HmacMd5 = Hmac<Md5>;

        let (client, mut server) = duplex(1024);
        let id = super::super::user::new_id(&uuid::Uuid::nil());
        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());

        let client_fut = VmessStream::new(
            client,
            &id,
            None,
            &dst,
            SECURITY_AES_128_GCM,
            false,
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
            let sum = const_fnv1a_hash::fnv1a_hash_32(&rest[..fnv_off], None)
                .to_be_bytes();
            assert_eq!(&rest[fnv_off..], &sum);

            let (mut srv_read, mut srv_write, resp_key, resp_iv) =
                make_server_ciphers(
                    &req_iv,
                    &req_key,
                    SECURITY_AES_128_GCM,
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

    async fn setup_aead_client(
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
            true,
            is_udp,
        );
        let (stream_res, handshake_res) = tokio::join!(client_fut, async {
            let (req_iv, req_key, resp_v, parsed_sec) =
                decode_aead_request(&mut server, &id, &auth_cipher).await;
            assert_eq!(parsed_sec, security);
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

    struct ScriptedState {
        handshake_done: bool,
        handshake: Vec<u8>,
        steps: VecDeque<WriteStep>,
        written: Vec<u8>,
        written_len_at_shutdown: Option<usize>,
        shutdown_called: bool,
    }

    struct ScriptedStream(Arc<Mutex<ScriptedState>>);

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
                SECURITY_AES_128_GCM,
                true,
                false,
            ),
            async {
                let (req_iv, req_key, _, _) =
                    decode_aead_request(&mut server, &id, &auth_cipher).await;
                make_server_ciphers(&req_iv, &req_key, SECURITY_AES_128_GCM, true)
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
                SECURITY_AES_128_GCM,
                true,
                false,
            ),
            async {
                let (req_iv, req_key, _, _) =
                    decode_aead_request(&mut server, &id, &auth_cipher).await;
                make_server_ciphers(&req_iv, &req_key, SECURITY_AES_128_GCM, true)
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

        for security in [SECURITY_AES_128_GCM, SECURITY_CHACHA20_POLY1305, SECURITY_NONE] {
            let (stream, mut server, mut read, _, key, iv, version) =
                setup_aead_client(security, MAX_WRITE_BATCH_BYTES, false).await;
            let expected = if security == SECURITY_NONE { 16384 } else { 16368 };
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

        let (udp, ..) = setup_aead_client(SECURITY_AES_128_GCM, 4096, true).await;
        assert_eq!(udp.preferred_write_chunk_size(), None);
    }

    #[tokio::test]
    async fn tcp_write_capacity_stays_within_batch_limit() {
        let (mut stream, _server, ..) =
            setup_aead_client(SECURITY_AES_128_GCM, 256 * 1024, false).await;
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
    async fn tcp_batch_writes_final_nonce_before_reporting_exhaustion() {
        let (mut stream, mut server, mut srv_read, ..) =
            setup_aead_client(SECURITY_AES_128_GCM, 32 * 1024, false).await;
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
            let state = Arc::new(Mutex::new(ScriptedState {
                handshake_done: false,
                handshake: Vec::new(),
                steps: VecDeque::new(),
                written: Vec::new(),
                written_len_at_shutdown: None,
                shutdown_called: false,
            }));
            let mut stream = VmessStream::new(
                ScriptedStream(state.clone()),
                &id,
                Some(&auth_cipher),
                &dst,
                SECURITY_AES_128_GCM,
                true,
                false,
            )
            .await
            .unwrap();
            let handshake = state.lock().unwrap().handshake.clone();
            let (req_iv, req_key, _, _) =
                decode_aead_request(&mut handshake.as_slice(), &id, &auth_cipher)
                    .await;
            let (mut srv_read, ..) =
                make_server_ciphers(&req_iv, &req_key, SECURITY_AES_128_GCM, true);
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
        let state_a = Arc::new(Mutex::new(ScriptedState {
            handshake_done: false,
            handshake: Vec::new(),
            steps: VecDeque::new(),
            written: Vec::new(),
            written_len_at_shutdown: None,
            shutdown_called: false,
        }));
        let mut stream_a = VmessStream::new(
            ScriptedStream(state_a.clone()),
            &id,
            Some(&auth_cipher),
            &dst,
            SECURITY_AES_128_GCM,
            true,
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
            make_server_ciphers(&req_iv, &req_key, SECURITY_AES_128_GCM, true).0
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
        let state_b = Arc::new(Mutex::new(ScriptedState {
            handshake_done: false,
            handshake: Vec::new(),
            steps: VecDeque::new(),
            written: Vec::new(),
            written_len_at_shutdown: None,
            shutdown_called: false,
        }));
        let mut stream_b = VmessStream::new(
            ScriptedStream(state_b.clone()),
            &id,
            Some(&auth_cipher),
            &dst,
            SECURITY_AES_128_GCM,
            true,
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
            make_server_ciphers(&req_iv, &req_key, SECURITY_AES_128_GCM, true).0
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
            setup_aead_client(SECURITY_AES_128_GCM, 4096, false).await;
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

        // Subcase 2: SECURITY_NONE 0-length EOF chunk keeps connection open and yields stable Ok(0).
        let (mut stream, mut server, _, mut srv_write, resp_key, resp_iv, resp_v) =
            setup_aead_client(SECURITY_NONE, 4096, false).await;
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
            setup_aead_client(SECURITY_AES_128_GCM, 4096, false).await;
        send_aead_response_header(&mut server, &resp_key, &resp_iv, resp_v).await;
        server.write_all(&16u16.to_be_bytes()).await.unwrap();
        server.write_all(&[0xAAu8; 16]).await.unwrap();
        server.flush().await.unwrap();
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Subcase 4: AEAD chunk with len == 0 or len == 8 returns InvalidData immediately.
        for bad_len in [0usize, 8] {
            let (mut stream, mut server, _, _, resp_key, resp_iv, resp_v) =
                setup_aead_client(SECURITY_AES_128_GCM, 4096, false).await;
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
            setup_aead_client(SECURITY_AES_128_GCM, 4096, false).await;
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
            setup_aead_client(SECURITY_AES_128_GCM, 4096, false).await;
        send_aead_response_header(&mut server, &resp_key, &resp_iv, resp_v).await;
        server.write_all(&[0x00]).await.unwrap();
        server.flush().await.unwrap();
        drop(server);

        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // Truncated chunk body (length = 20, only 5 bytes sent) -> UnexpectedEof.
        let (mut stream, mut server, _, _, resp_key, resp_iv, resp_v) =
            setup_aead_client(SECURITY_AES_128_GCM, 4096, false).await;
        send_aead_response_header(&mut server, &resp_key, &resp_iv, resp_v).await;
        server.write_all(&20u16.to_be_bytes()).await.unwrap();
        server.write_all(&[1, 2, 3, 4, 5]).await.unwrap();
        server.flush().await.unwrap();
        drop(server);

        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // Truncated response header (10 bytes out of 18) -> UnexpectedEof.
        let (mut stream, mut server, _, _, _, _, _) =
            setup_aead_client(SECURITY_AES_128_GCM, 4096, false).await;
        server.write_all(&[0u8; 10]).await.unwrap();
        server.flush().await.unwrap();
        drop(server);

        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn rejects_udp_datagram_larger_than_one_chunk() {
        let (client, _server) = tokio::io::duplex(4096);
        let id = super::super::user::new_id(&uuid::Uuid::nil());
        let dst = SocksAddr::Ip("127.0.0.1:53".parse().unwrap());
        let mut stream = VmessStream::new(
            client,
            &id,
            None,
            &dst,
            SECURITY_AES_128_GCM,
            true,
            true,
        )
        .await
        .unwrap();

        let err = stream
            .write(&vec![0; CHUNK_SIZE - 16 + 1])
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
