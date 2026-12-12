//! Authenticated frame decoding and receive state transitions.

use std::{io, mem::replace, pin::Pin, task::{Context, Poll}};
use tokio::io::{AsyncRead, ReadBuf};
use super::{EncryptionStream, ReadPhase};
use super::super::{FRAME_HEADER_LEN, MAX_FRAME_CIPHERTEXT, MAX_NONCE, TAG_LEN};
use super::super::crypto::{AesCtr, StreamAead};

impl EncryptionStream {
    pub(super) fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.direct_read || self.vision.as_ref().is_some_and(|opts| opts.read_direct()) {
            return self.poll_direct_read(cx, output);
        }
        if output.remaining() == 0 || self.copy_plaintext(output) {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            while self.read_offset < self.read_target {
                let start = self.read_offset;
                let (poll, read) = {
                    let this = &mut *self;
                    let mut wire_buf = ReadBuf::new(&mut this.read_buf[start..this.read_target]);
                    let poll = Pin::new(&mut this.inner).poll_read(cx, &mut wire_buf);
                    (poll, wire_buf.filled().len())
                };
                match poll {
                    Poll::Ready(Ok(())) if read == 0 => {
                        if start == 0 && matches!(self.read_phase, ReadPhase::Header)
                            && self.ticket_use.is_none() {
                            self.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        self.invalidate_ticket();
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated VLESS Encryption frame",
                        )));
                    }
                    Poll::Ready(Ok(())) => self.read_offset += read,
                    Poll::Ready(Err(error)) => {
                        self.invalidate_ticket();
                        return Poll::Ready(Err(error));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }

            let target = self.read_target;
            self.read_offset = 0;
            match replace(&mut self.read_phase, ReadPhase::Header) {
                ReadPhase::ServerRandom => {
                    let server_random = &self.read_buf[..target];
                    let recv = StreamAead::new(server_random, &self.united_key, self.use_aes)
                        .map_err(io::Error::other)?;
                    if self.xor_headers {
                        self.recv_xor = Some(AesCtr::new(
                            &self.united_key,
                            server_random.try_into().expect("server random length"),
                        ));
                    }
                    self.recv = Some(recv);
                    self.read_target = FRAME_HEADER_LEN;
                }
                ReadPhase::Header => {
                    let mut header: [u8; FRAME_HEADER_LEN] = self.read_buf[..FRAME_HEADER_LEN]
                        .try_into()
                        .expect("VLESS Encryption frame header length");
                    if let Some(xor) = self.recv_xor.as_mut() {
                        xor.apply(&mut header);
                    }
                    let ciphertext_len = u16::from_be_bytes([header[3], header[4]]) as usize;
                    if header[..3] != [23, 3, 3]
                        || !(TAG_LEN + 1..=MAX_FRAME_CIPHERTEXT).contains(&ciphertext_len)
                    {
                        self.invalidate_ticket();
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid VLESS Encryption frame header",
                        )));
                    }
                    self.read_phase = ReadPhase::Body { header };
                    if self.read_buf.len() < ciphertext_len {
                        self.read_buf.resize(ciphertext_len, 0);
                    }
                    self.read_target = ciphertext_len;
                }
                ReadPhase::Body { header } => {
                    let frame = &mut self.read_buf[..target];
                    let rekey =
                        self.recv.as_ref().expect("receive AEAD initialized").nonce == MAX_NONCE;
                    let rekey_context = rekey.then(|| {
                        let mut context = Vec::with_capacity(header.len() + frame.len());
                        context.extend_from_slice(&header);
                        context.extend_from_slice(frame);
                        context
                    });
                    let result = self
                        .recv
                        .as_mut()
                        .expect("receive AEAD initialized")
                        .open(frame, &header);
                    let Ok(plaintext_len) = result else {
                        self.invalidate_ticket();
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VLESS Encryption frame authentication failed",
                        )));
                    };
                    debug_assert_eq!(plaintext_len + TAG_LEN, target);
                    if let Some(context) = rekey_context {
                        self.recv = Some(
                            StreamAead::new(&context, &self.united_key, self.use_aes)
                                .map_err(io::Error::other)?,
                        );
                    }
                    self.ticket_use = None;
                    self.handshake_deadline = None;
                    self.handshake_timeout = None;
                    self.read_plaintext_len = plaintext_len;
                    self.read_plaintext_offset = 0;
                    self.read_target = FRAME_HEADER_LEN;
                    if self.copy_plaintext(output) {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}
