use std::{
    fmt::Debug,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::SystemTime,
};

use bytes::BufMut;
use const_fnv1a_hash::fnv1a_hash_32;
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
    CHUNK_SIZE, COMMAND_TCP, COMMAND_UDP, OPTION_CHUNK_STREAM, Security, VERSION,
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
        if !ready!(self.poll_read_exact_or_eof(cx, size))? {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_read_exact_or_eof(
        &mut self,
        cx: &mut Context<'_>,
        size: usize,
    ) -> Poll<io::Result<bool>> {
        if self.read_buf.len() < size {
            self.read_buf.resize(size, 0);
        }
        while self.read_pos < size {
            let mut buf = ReadBuf::new(&mut self.read_buf[self.read_pos..size]);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buf))?;
            let read = buf.filled().len();
            if read == 0 {
                if self.read_pos == 0 {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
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
    pub(super) async fn new(
        mut stream: S,
        id: &ID,
        auth_id_cipher: Option<&AesBlockEncryptor>,
        dst: &SocksAddr,
        security: Security,
        is_udp: bool,
    ) -> io::Result<VmessStream<S>> {
        let is_aead = auth_id_cipher.is_some();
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
            Security::None => (None, None),
            Security::Aes128Gcm => {
                let write_key = AeadKey::new(AeadAlgorithm::Aes128Gcm, &req_body_key)?;
                let read_key = AeadKey::new(AeadAlgorithm::Aes128Gcm, &resp_body_key)?;
                (
                    Some(AeadCipher::new(&resp_body_iv, read_key)),
                    Some(AeadCipher::new(&req_body_iv, write_key)),
                )
            }
            Security::ChaCha20Poly1305 => {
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
        };

        let request = RequestHeader {
            req_body_iv,
            req_body_key,
            resp_v,
            security,
            is_udp,
            dst,
        };
        let mut write_buf = request.encode(id, auth_id_cipher)?;
        stream.write_all(&write_buf).await?;
        stream.flush().await?;
        write_buf.clear();

        Ok(Self {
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
            write_buf,
            deferred_write_error: None,
        })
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

        debug_assert!(self.write_buf.is_empty());
        debug_assert_eq!(self.write_pos, 0);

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
}

struct RequestHeader<'a> {
    req_body_iv: [u8; 16],
    req_body_key: [u8; 16],
    resp_v: u8,
    security: Security,
    is_udp: bool,
    dst: &'a SocksAddr,
}

impl RequestHeader<'_> {
    fn encode(
        &self,
        id: &ID,
        auth_id_cipher: Option<&AesBlockEncryptor>,
    ) -> io::Result<Vec<u8>> {
        type HmacMd5 = Hmac<Md5>;

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let padding = utils::rand_range(0..16) as usize;
        // Fixed fields before the address take 38 bytes, followed by a 4-byte checksum.
        let plain_len = 38 + self.dst.size() + padding + 4;

        let mut out = Vec::new();
        if let Some(cipher) = auth_id_cipher {
            let mut plain = Vec::with_capacity(plain_len);
            self.write_body(&mut plain, padding);
            header::seal_vmess_aead_header(&id.cmd_key, cipher, &plain, now, &mut out)?;
        } else {
            let mut mac = HmacMd5::new_from_slice(id.uuid.as_bytes())
                .expect("key len expected to be 16");
            mac.update(&now.to_be_bytes());
            out.reserve_exact(16 + plain_len);
            out.put_slice(&mac.finalize().into_bytes());
            self.write_body(&mut out, padding);
            crypto::aes_cfb_encrypt(&id.cmd_key, &hash_timestamp(now), &mut out[16..])
                .map_err(map_io_error)?;
        }
        Ok(out)
    }

    fn write_body(&self, buf: &mut Vec<u8>, padding: usize) {
        let start = buf.len();
        buf.put_u8(VERSION);
        buf.put_slice(&self.req_body_iv);
        buf.put_slice(&self.req_body_key);
        buf.put_u8(self.resp_v);
        buf.put_u8(OPTION_CHUNK_STREAM);
        buf.put_u8(((padding as u8) << 4) | self.security as u8);
        buf.put_u8(0);
        buf.put_u8(if self.is_udp { COMMAND_UDP } else { COMMAND_TCP });
        self.dst.write_to_buf_vmess(buf);
        if padding > 0 {
            let offset = buf.len();
            buf.resize(offset + padding, 0);
            utils::rand_fill(&mut buf[offset..]);
        }
        let sum = fnv1a_hash_32(&buf[start..], None);
        buf.put_u32(sum);
    }
}

impl ResponseHeaderState {
    fn validate(&self, header: &[u8]) -> io::Result<()> {
        let reason = if header.len() < 4 {
            "invalid response - header too short"
        } else if header[0] != self.resp_v {
            "invalid response - verification byte mismatch"
        } else if header[2] != 0 {
            "invalid response - dynamic port not supported"
        } else {
            return Ok(());
        };
        Err(io::Error::new(io::ErrorKind::InvalidData, reason))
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
                        state.validate(&this.read_buf[..4])?;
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

                    state.validate(&this.read_buf[..header_size])?;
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
                            cipher.decrypt_inplace(&mut this.read_buf[..size])?
                        }
                        None => size,
                    };

                    if data_len == 0 {
                        this.read_state = ReadState::Eof;
                        return Poll::Ready(Ok(()));
                    }

                    this.read_state = ReadState::StreamFlushingData {
                        offset: 0,
                        end: data_len,
                    };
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
pub(super) mod tests;
