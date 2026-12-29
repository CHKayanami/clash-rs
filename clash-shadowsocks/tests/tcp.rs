#[cfg(any(feature = "aead-cipher", feature = "aead-cipher-2022"))]
mod tests {
    use std::{io, time::Duration};

    use clash_shadowsocks::{
        ProxyClientStream, ServerConfig,
        context::Context,
        crypto::CipherKind,
        relay::{Address, tcprelay::ProxyServerStream},
    };
    use tokio::{io::{AsyncReadExt, AsyncWriteExt, duplex}, time::timeout};

    #[tokio::test]
    async fn interrupted_header_and_body_reads_resume_without_losing_state() {
        use std::{future::poll_fn, pin::Pin, task::{self, Poll}};
        use clash_shadowsocks::relay::tcprelay::crypto_io::{
            DecryptedReader, EncryptedWriter, StreamType,
        };
        use tokio::io::{AsyncRead, ReadBuf};

        struct Interrupted<'a> {
            input: &'a [u8],
            interrupt: bool,
        }

        impl AsyncRead for Interrupted<'_> {
            fn poll_read(
                mut self: Pin<&mut Self>, _: &mut task::Context<'_>, buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.interrupt = !self.interrupt;
                if self.interrupt {
                    return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
                }
                let n = self.input.len().min(buf.remaining()).min(64);
                buf.put_slice(&self.input[..n]);
                self.input = &self.input[n..];
                Poll::Ready(Ok(()))
            }
        }

        for method in [
            #[cfg(feature = "aead-cipher")]
            CipherKind::AES_256_GCM,
            #[cfg(feature = "aead-cipher-2022")]
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
        ] {
            let mut tx = EncryptedWriter::new(StreamType::Client, method, &[1; 32], &[2; 32]);
            let mut rx = DecryptedReader::new(StreamType::Server, method, &[1; 32]);
            let mut wire = Vec::new();
            let payload = [42; 256];
            poll_fn(|cx| tx.poll_write_encrypted(cx, &mut wire, &payload)).await.unwrap();
            let mut stream = Interrupted { input: &wire, interrupt: false };
            let context = Context::default();
            let mut out = [0; 256];
            let mut buf = ReadBuf::new(&mut out);
            timeout(Duration::from_secs(2), poll_fn(|cx| {
                rx.poll_read_decrypted(cx, &context, &mut stream, &mut buf)
            })).await.unwrap().unwrap();
            assert_eq!(buf.filled(), payload);
            assert!(stream.input.is_empty());
        }
    }

    #[cfg(feature = "aead-cipher-2022")]
    #[tokio::test]
    async fn authenticated_user_survives_manager_release() {
        use std::sync::Arc;
        use base64::{Engine, engine::general_purpose::STANDARD};
        use clash_shadowsocks::config::{ServerUser, ServerUserManager};

        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let server_key = [1u8; 16];
        let user_key = [2u8; 16];
        let password = format!("{}:{}", STANDARD.encode(server_key), STANDARD.encode(user_key));
        let cfg = ServerConfig::new(("127.0.0.1", 8388), password, method).unwrap();
        let mut users = ServerUserManager::new();
        let user = ServerUser::new("alice", user_key.to_vec());
        let name = user.shared_name();
        assert!(users.add_user(user));
        let users = Arc::new(users);
        let weak = Arc::downgrade(&users);
        let (client_io, server_io) = duplex(4096);
        let addr: Address = ("example.test".to_owned(), 443).into();
        let mut client = ProxyClientStream::from_stream(
            Context::new_shared(), client_io, &cfg, addr.clone(),
        );
        let mut server = ProxyServerStream::from_stream_with_user_manager(
            Context::new_shared(), server_io, method, &server_key, Some(users),
        );
        assert!(server.user().is_none());
        client.write_all(b"hello").await.unwrap();
        client.flush().await.unwrap();
        assert_eq!(server.handshake().await.unwrap(), addr);
        assert!(weak.upgrade().is_none());
        assert!(Arc::ptr_eq(&name, &server.user().unwrap().shared_name()));
        server.write_all(b"ok").await.unwrap();
        server.flush().await.unwrap();
        let mut reply = [0; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
    }

    #[cfg(feature = "aead-cipher-2022")]
    #[tokio::test]
    async fn mismatched_response_salt_fails_before_delivering_any_plaintext() {
        use std::{future::poll_fn, pin::Pin};
        use base64::{Engine, engine::general_purpose::STANDARD};
        use clash_shadowsocks::relay::tcprelay::crypto_io::{EncryptedWriter, StreamType};
        use tokio::io::{AsyncRead, ReadBuf};

        let method = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
        let cfg = ServerConfig::new(("127.0.0.1", 8388), STANDARD.encode([7; 32]), method).unwrap();
        let (client, mut server) = duplex(4096);
        let mut rx = ProxyClientStream::from_stream(
            Context::new_shared(), client, &cfg, ("example.test".to_owned(), 443),
        );
        poll_fn(|cx| Pin::new(&mut rx).poll_handshake(cx)).await.unwrap();
        let mut salt = [0; 32];
        server.read_exact(&mut salt).await.unwrap();
        salt[0] ^= 1;
        let mut tx = EncryptedWriter::new(StreamType::Server, method, cfg.key(), &[3; 32]);
        tx.set_request_nonce(&salt);
        for payload in [b"first", b"other"] {
            poll_fn(|cx| tx.poll_write_encrypted(cx, &mut server, payload)).await.unwrap();
        }
        let mut out = [0; 64];
        let mut buf = ReadBuf::new(&mut out);
        buf.put_slice(b"prefix");
        for expected in ["unmatched salt", "already failed"] {
            let err = poll_fn(|cx| Pin::new(&mut rx).poll_read(cx, &mut buf))
                .await.unwrap_err();
            assert!(err.to_string().contains(expected), "{err}");
            assert_eq!(buf.filled(), b"prefix");
        }
    }

    async fn large_first_write(method: CipherKind, password: &str, frame_limit: Option<usize>) {
        let addr: Address = ("example.test".to_owned(), 443).into();
        let header_len = addr.serialized_len();
        #[cfg(feature = "aead-cipher-2022")]
        let header_len = header_len + if method.is_aead_2022() { 2 } else { 0 };
        // Unframed streams use the same test sizes as classic AEAD.
        let test_size = frame_limit.unwrap_or(16383);
        let boundary = test_size - header_len;
        for size in [boundary, boundary + 1, test_size * 3] {
            let cfg = ServerConfig::new(("127.0.0.1", 8388), password.to_owned(), method).unwrap();
            // A tiny transport forces partial writes and Pending while the
            // peer reads, exercising the saved first-packet buffer as well.
            let (client_io, server_io) = duplex(64);
            let mut client = ProxyClientStream::from_stream(
                Context::new_shared(), client_io, &cfg, addr.clone(),
            );
            let mut server = ProxyServerStream::from_stream(
                Context::new_shared(), server_io, method, cfg.key(),
            );
            assert_eq!(client.preferred_write_chunk_size(), frame_limit);
            assert_eq!(server.preferred_write_chunk_size(), frame_limit);
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let send = async {
                let n = client.write(&payload).await?;
                assert_eq!(n, frame_limit.map_or(size, |_| size.min(boundary)));
                client.write_all(&payload[n..]).await?;
                client.shutdown().await
            };
            let receive = async {
                assert_eq!(server.handshake().await?, addr);
                let mut received = Vec::new();
                server.read_to_end(&mut received).await?;
                assert_eq!(received, payload);
                Ok::<(), io::Error>(())
            };
            let (sent, received) = timeout(Duration::from_secs(5), async {
                tokio::join!(send, receive)
            }).await.expect("TCP relay stalled");
            sent.unwrap();
            received.unwrap();
        }
    }

    #[tokio::test]
    async fn plain_large_first_write_preserves_payload() {
        large_first_write(CipherKind::NONE, "", None).await;
    }

    #[cfg(feature = "stream-cipher")]
    #[tokio::test]
    async fn stream_large_first_write_preserves_payload() {
        large_first_write(CipherKind::AES_128_CTR, "test-password", None).await;
    }

    #[cfg(feature = "aead-cipher")]
    #[tokio::test]
    async fn aead_large_first_write_preserves_payload() {
        large_first_write(CipherKind::AES_256_GCM, "test-password", Some(16383)).await;
    }

    #[cfg(feature = "aead-cipher-2022")]
    #[tokio::test]
    async fn aead2022_large_first_write_preserves_payload() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        large_first_write(
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            &STANDARD.encode([7_u8; 32]),
            Some(65535),
        ).await;
    }

    #[cfg(feature = "aead-cipher-2022")]
    #[tokio::test]
    async fn aead2022_request_header_is_bounded_by_first_chunk() {
        use std::{future::poll_fn, pin::Pin};

        use clash_shadowsocks::relay::tcprelay::crypto_io::{CryptoStream, CryptoWrite, StreamType};

        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = [7; 16];
        let target = Address::from(("example.test".to_owned(), 443));
        let mut header = bytes::BytesMut::new();
        target.write_to_buf(&mut header);
        header.extend_from_slice(&[0, 2, 0, 0]);

        for (split, continued) in [(1, true), (header.len() - 1, true), (header.len() - 1, false)] {
            let (client, server) = tokio::io::duplex(4096);
            let client_context = Context::new_shared();
            let mut client = CryptoStream::from_stream(&client_context, client, StreamType::Client, method, &key);
            poll_fn(|cx| Pin::new(&mut client).poll_write_encrypted(cx, &header[..split]))
                .await.unwrap();
            if continued {
                poll_fn(|cx| Pin::new(&mut client).poll_write_encrypted(cx, &header[split..]))
                    .await.unwrap();
            } else {
                client.get_mut().shutdown().await.unwrap();
            }

            let mut server = ProxyServerStream::from_stream(
                Context::new_shared(), server, method, &key,
            );
            assert!(server.handshake().await.is_err());
        }
    }

    async fn read_first_allows_server_greeting(method: CipherKind, password: &str) {
        let cfg = ServerConfig::new(
            ("127.0.0.1", 8388), password.to_owned(), method,
        ).unwrap();
        let addr: Address = ("example.test".to_owned(), 443).into();
        // Keep room for the SS2022 fixed response header while still forcing
        // Pending writes for its padded request.
        let (client_io, server_io) = duplex(128);
        let mut client = ProxyClientStream::from_stream(
            Context::new_shared(), client_io, &cfg, addr.clone(),
        );
        let mut server = ProxyServerStream::from_stream(
            Context::new_shared(), server_io, method, cfg.key(),
        );
        let send = async {
            use std::pin::Pin;
            use futures::future::poll_fn;

            poll_fn(|cx| Pin::new(&mut client).poll_handshake(cx)).await?;
            let mut greeting = [0_u8; 5];
            client.read_exact(&mut greeting).await?;
            assert_eq!(&greeting, b"hello");
            Ok::<(), io::Error>(())
        };
        let receive = async {
            assert_eq!(server.handshake().await?, addr);
            server.write_all(b"hello").await
        };
        let (sent, received) = timeout(Duration::from_secs(5), async {
            tokio::join!(send, receive)
        }).await.expect("server greeting stalled");
        sent.unwrap();
        received.unwrap();
    }
    #[tokio::test]
    async fn plain_read_first_allows_server_greeting() {
        read_first_allows_server_greeting(CipherKind::NONE, "").await;
    }

    #[cfg(feature = "aead-cipher")]
    #[tokio::test]
    async fn aead_read_first_allows_server_greeting() {
        read_first_allows_server_greeting(CipherKind::AES_256_GCM, "test-password").await;
    }

    #[cfg(feature = "aead-cipher-2022")]
    #[tokio::test]
    async fn aead2022_read_first_allows_server_greeting() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        read_first_allows_server_greeting(
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM, &STANDARD.encode([7_u8; 32]),
        ).await;
    }

    #[tokio::test]
    async fn pending_handshake_preserves_following_write() {
        use std::{pin::Pin, task::Poll};
        use futures::future::poll_fn;

        let cfg = ServerConfig::new(("127.0.0.1", 8388), "".to_owned(), CipherKind::NONE).unwrap();
        let addr: Address = ("example.test".to_owned(), 443).into();
        let (client_io, server_io) = duplex(1);
        let mut client = ProxyClientStream::from_stream(
            Context::new_shared(), client_io, &cfg, addr.clone(),
        );
        let mut server = ProxyServerStream::from_stream(
            Context::new_shared(), server_io, CipherKind::NONE, cfg.key(),
        );
        // Leave a partially written explicit handshake before writing data.
        poll_fn(|cx| {
            assert!(Pin::new(&mut client).poll_handshake(cx).is_pending());
            Poll::Ready(())
        }).await;
        let send = async {
            client.write_all(b"request").await?;
            let mut reply = [0; 5];
            client.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"hello");
            Ok::<(), io::Error>(())
        };
        let receive = async {
            assert_eq!(server.handshake().await?, addr);
            let mut request = [0; 7];
            server.read_exact(&mut request).await?;
            assert_eq!(&request, b"request");
            server.write_all(b"hello").await
        };
        let (sent, received) = timeout(Duration::from_secs(5), async {
            tokio::join!(send, receive)
        }).await.expect("interleaved handshake stalled");
        sent.unwrap();
        received.unwrap();
    }

    #[cfg(feature = "aead-cipher")]
    #[tokio::test]
    async fn read_before_write_does_not_block_or_drop_first_request() {
        use std::{pin::Pin, task::Poll};
        use futures::future::poll_fn;
        use tokio::io::{AsyncRead, ReadBuf};

        let cfg = ServerConfig::new(("127.0.0.1", 8388), "test-password".to_owned(), CipherKind::AES_256_GCM).unwrap();
        let addr: Address = ("example.test".to_owned(), 80).into();
        let (client_io, server_io) = duplex(256);
        let client = ProxyClientStream::from_stream(
            Context::new_shared(), client_io, &cfg, addr.clone(),
        );
        let mut server = ProxyServerStream::from_stream(
            Context::new_shared(), server_io, CipherKind::AES_256_GCM, cfg.key(),
        );
        let (mut rd, mut wr) = tokio::io::split(client);
        let (polled_tx, polled_rx) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            poll_fn(|cx| {
                let mut storage = [0; 1];
                assert!(Pin::new(&mut rd).poll_read(cx, &mut ReadBuf::new(&mut storage)).is_pending());
                Poll::Ready(())
            }).await;
            polled_tx.send(()).unwrap();
            let mut reply = [0; 5];
            rd.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"hello");
        });
        polled_rx.await.unwrap();
        let writer = tokio::spawn(async move {
            wr.write_all(b"GET /").await.unwrap();
            wr.flush().await.unwrap();
        });
        let receive = async {
            assert_eq!(server.handshake().await?, addr);
            let mut request = [0; 5];
            server.read_exact(&mut request).await?;
            assert_eq!(&request, b"GET /");
            server.write_all(b"hello").await
        };
        let (_, _, received) = timeout(Duration::from_secs(5), async {
            tokio::join!(reader, writer, receive)
        }).await.expect("split read-before-write stalled");
        received.unwrap();
    }

    #[cfg(feature = "aead-cipher")]
    #[tokio::test]
    async fn server_stream_supports_vectored_writes() {
        use std::io::IoSlice;
        use tokio::io::AsyncWrite;

        let method = CipherKind::AES_256_GCM;
        let cfg = ServerConfig::new(("127.0.0.1", 8388), "test-password", method).unwrap();
        let addr: Address = ("example.test".to_owned(), 443).into();
        let (client_io, server_io) = duplex(128);
        let mut client = ProxyClientStream::from_stream(
            Context::new_shared(), client_io, &cfg, addr.clone(),
        );
        let mut server = ProxyServerStream::from_stream(
            Context::new_shared(), server_io, method, cfg.key(),
        );
        assert!(server.is_write_vectored());
        let payload: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
        let send = async {
            assert_eq!(server.handshake().await?, addr);
            let mut slices = [
                IoSlice::new(&payload[..5]),
                IoSlice::new(&[]),
                IoSlice::new(&payload[5..16_500]),
                IoSlice::new(&payload[16_500..]),
            ];
            let mut remaining = &mut slices[..];
            while !remaining.is_empty() {
                let n = server.write_vectored(remaining).await?;
                assert!(n > 0);
                IoSlice::advance_slices(&mut remaining, n);
            }
            server.shutdown().await
        };
        let receive = async {
            client.write_all(b"hi").await?;
            client.flush().await?;
            let mut got = Vec::new();
            client.read_to_end(&mut got).await?;
            assert_eq!(got, payload);
            Ok::<(), io::Error>(())
        };
        let (sent, received) = timeout(Duration::from_secs(5), async {
            tokio::join!(send, receive)
        }).await.expect("server vectored write stalled");
        sent.unwrap();
        received.unwrap();
    }

    #[tokio::test]
    async fn plain_first_write_error_after_partial_progress_acknowledges_accepted_payload() {
        use std::{
            io::IoSlice,
            pin::Pin,
            task::{self, Poll},
        };
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct FailAfterPartial {
            vectored: bool,
            first_write_limit: usize,
            second_error: Option<io::ErrorKind>,
            written: Vec<u8>,
            calls: usize,
        }

        impl AsyncRead for FailAfterPartial {
            fn poll_read(
                self: Pin<&mut Self>, _: &mut task::Context<'_>, _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        impl AsyncWrite for FailAfterPartial {
            fn poll_write(
                mut self: Pin<&mut Self>, _: &mut task::Context<'_>, buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.calls += 1;
                if self.calls == 1 {
                    let n = buf.len().min(self.first_write_limit);
                    self.written.extend_from_slice(&buf[..n]);
                    return Poll::Ready(Ok(n));
                }
                match self.second_error {
                    Some(kind) => Poll::Ready(Err(io::Error::new(kind, "follow-up write failed"))),
                    None => Poll::Ready(Ok(0)),
                }
            }

            fn is_write_vectored(&self) -> bool {
                self.vectored
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>, _: &mut task::Context<'_>, bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.calls += 1;
                assert_eq!(self.calls, 1);
                let mut remaining = self.first_write_limit;
                let mut written = 0;
                for slice in bufs {
                    if remaining == 0 {
                        break;
                    }
                    let n = slice.len().min(remaining);
                    self.written.extend_from_slice(&slice[..n]);
                    remaining -= n;
                    written += n;
                }
                Poll::Ready(Ok(written))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let cfg = ServerConfig::new(("127.0.0.1", 8388), "".to_owned(), CipherKind::NONE).unwrap();
        let addr: Address = ("example.test".to_owned(), 443).into();
        let header_len = addr.serialized_len();
        let payload = b"hello-world";

        for vectored in [true, false] {
            for (limit, err_kind, expected_kind) in [
                (header_len - 1, Some(io::ErrorKind::BrokenPipe), io::ErrorKind::BrokenPipe),
                (header_len + 3, Some(io::ErrorKind::ConnectionReset), io::ErrorKind::ConnectionReset),
                (header_len + 3, None, io::ErrorKind::WriteZero),
            ] {
                let io = FailAfterPartial {
                    vectored,
                    first_write_limit: limit,
                    second_error: err_kind,
                    written: Vec::new(),
                    calls: 0,
                };
                let mut client = ProxyClientStream::from_stream(
                    Context::new_shared(), io, &cfg, addr.clone(),
                );
                let n = client.write(payload).await.expect("consumed payload must be acknowledged");
                assert_eq!(n, payload.len());
                assert_eq!(client.get_ref().written.len(), limit);

                let err = client.flush().await.unwrap_err();
                assert_eq!(err.kind(), expected_kind);
            }
        }
    }

    async fn encrypted_first_write_error_after_partial_progress(method: CipherKind, password: &str) {
        use std::{
            pin::Pin,
            task::{self, Poll},
        };
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct FailOnceAfterPartial {
            first_write_limit: usize,
            second_error: Option<io::ErrorKind>,
            written: Vec<u8>,
            calls: usize,
        }

        impl AsyncRead for FailOnceAfterPartial {
            fn poll_read(
                self: Pin<&mut Self>, _: &mut task::Context<'_>, _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        impl AsyncWrite for FailOnceAfterPartial {
            fn poll_write(
                mut self: Pin<&mut Self>, _: &mut task::Context<'_>, buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.calls += 1;
                if self.calls == 1 {
                    let n = buf.len().min(self.first_write_limit);
                    self.written.extend_from_slice(&buf[..n]);
                    return Poll::Ready(Ok(n));
                }
                if self.calls == 2 {
                    return match self.second_error {
                        Some(kind) => Poll::Ready(Err(io::Error::new(kind, "follow-up write failed"))),
                        None => Poll::Ready(Ok(0)),
                    };
                }
                self.written.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let cfg = ServerConfig::new(("127.0.0.1", 8388), password.to_owned(), method).unwrap();
        let addr: Address = ("example.test".to_owned(), 443).into();
        let payload = b"hello-world";
        let tail = b"-continued";

        for (err_kind, expected_kind) in [
            (Some(io::ErrorKind::BrokenPipe), io::ErrorKind::BrokenPipe),
            (Some(io::ErrorKind::ConnectionReset), io::ErrorKind::ConnectionReset),
            (None, io::ErrorKind::WriteZero),
        ] {
            let io = FailOnceAfterPartial {
                first_write_limit: 12,
                second_error: err_kind,
                written: Vec::new(),
                calls: 0,
            };
            let mut client = ProxyClientStream::from_stream(
                Context::new_shared(), io, &cfg, addr.clone(),
            );
            let n = client.write(payload).await.expect("encrypted first payload must be acknowledged");
            assert_eq!(n, payload.len());
            assert!(!client.needs_handshake());
            assert_eq!(client.get_ref().written.len(), 12);

            let err = client.flush().await.unwrap_err();
            assert_eq!(err.kind(), expected_kind);

            // Subsequent writes must drain the remaining ciphertext without re-encoding the header.
            client.write_all(tail).await.unwrap();
            client.shutdown().await.unwrap();
            let wire = client.into_inner().written;

            let (mut tx, rx) = duplex(wire.len() + 64);
            tx.write_all(&wire).await.unwrap();
            tx.shutdown().await.unwrap();
            let mut server = ProxyServerStream::from_stream(
                Context::new_shared(), rx, method, cfg.key(),
            );
            assert_eq!(server.handshake().await.unwrap(), addr);
            let mut decoded = Vec::new();
            server.read_to_end(&mut decoded).await.unwrap();
            let mut expected = payload.to_vec();
            expected.extend_from_slice(tail);
            assert_eq!(decoded, expected);
        }
    }

    #[cfg(feature = "aead-cipher")]
    #[tokio::test]
    async fn aead_first_write_error_after_partial_progress_defers_error_without_duplicate_header() {
        encrypted_first_write_error_after_partial_progress(
            CipherKind::AES_256_GCM,
            "test-password",
        ).await;
    }

    #[cfg(feature = "aead-cipher-2022")]
    #[tokio::test]
    async fn aead2022_first_write_error_after_partial_progress_defers_error_without_duplicate_header() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        encrypted_first_write_error_after_partial_progress(
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            &STANDARD.encode([7_u8; 32]),
        ).await;
    }
}
