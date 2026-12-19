//! UDP socket for communicating with shadowsocks' proxy server

#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::{AsRawSocket, AsSocket, BorrowedSocket, RawSocket};
use std::{
    future::poll_fn,
    io::{self, ErrorKind},
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

#[cfg(feature = "aead-cipher-2022")]
use std::sync::{
    OnceLock,
    atomic::{AtomicU64, Ordering},
};

use byte_string::ByteStr;
use bytes::{Bytes, BytesMut};
use log::trace;
use tokio::{io::ReadBuf, time};

use crate::{
    config::{ServerConfig, ServerUserManager},
    context::SharedContext,
    crypto::CipherKind,
    relay::{AddressRef, socks5::Address, udprelay::options::UdpSocketControlData},
};

use super::{
    compat::{DatagramReceive, DatagramSend, DatagramSocket},
    crypto_io::{
        DecodedPacket, DecodedPacketRef, ProtocolError, ProtocolResult, compact_payload,
        decrypt_client_payload_range_ref, decrypt_server_payload_range_ref,
        encrypt_client_payload_impl, encrypt_server_payload_ref,
    },
    current_unix_timestamp,
    options::DecodedControl,
};
#[cfg(feature = "aead-cipher-2022")]
use super::aead_2022::{ClientCipher, UdpCipherCache, encrypt_server_payload_aead_2022};

/// UDP socket type, defining whether the socket is used in Client or Server
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpSocketType {
    /// Socket used for `Client -> Server`
    Client,
    /// Socket used for `Server -> Client`
    Server,
}

/// `ProxySocket` error type
#[derive(thiserror::Error, Debug)]
pub enum ProxySocketError {
    /// std::io::Error
    #[error(transparent)]
    IoError(#[from] io::Error),
    #[error(transparent)]
    ProtocolError(ProtocolError),
    #[error("peer: {0}, {1}")]
    ProtocolErrorWithPeer(SocketAddr, ProtocolError),
    #[error("invalid server user identity {:?}", ByteStr::new(.0))]
    InvalidServerUser(Bytes),
}

impl ProxySocketError {
    /// Whether this error belongs to one consumed datagram. These errors must
    /// not be treated as a persistent socket failure by receive loops.
    pub fn is_packet_error(&self) -> bool {
        matches!(
            self,
            Self::ProtocolError(..)
                | Self::ProtocolErrorWithPeer(..)
                | Self::InvalidServerUser(..)
        )
    }
}

impl From<ProxySocketError> for io::Error {
    fn from(e: ProxySocketError) -> Self {
        match e {
            ProxySocketError::IoError(err) => err,
            ProxySocketError::ProtocolError(err) => io::Error::new(ErrorKind::Other, err),
            ProxySocketError::ProtocolErrorWithPeer(.., err) => io::Error::new(ErrorKind::Other, err),
            ProxySocketError::InvalidServerUser(..) => io::Error::new(ErrorKind::Other, "invalid server user identity"),
        }
    }
}

/// `ProxySocket` result type
pub type ProxySocketResult<T> = Result<T, ProxySocketError>;

#[cfg(feature = "aead-cipher-2022")]
#[derive(Debug)]
struct ClientSendControl {
    session_id: u64,
    next_packet_id: AtomicU64,
}

/// UDP client for communicating with ShadowSocks' server
#[derive(Debug)]
pub struct ProxySocket<S> {
    io: S,
    codec: UdpPacketCodec,
    send_timeout: Option<Duration>,
    recv_timeout: Option<Duration>,
    #[cfg(feature = "aead-cipher-2022")]
    client_send_control: OnceLock<ClientSendControl>,
}

/// Packet codec borrowed separately from its transport during batch I/O.
#[derive(Debug)]
pub struct UdpPacketCodec {
    config: PacketConfig,
    #[cfg(feature = "aead-cipher-2022")]
    cipher_cache: UdpCipherCache,
}

#[derive(Debug)]
struct PacketConfig {
    socket_type: UdpSocketType,
    method: CipherKind,
    key: Box<[u8]>,
    context: SharedContext,
    identity_keys: Arc<Vec<Bytes>>,
    user_manager: Option<Arc<ServerUserManager>>,
}

#[cfg(feature = "aead-cipher-2022")]
enum CacheAccess<'a> {
    Shared(&'a UdpCipherCache),
    Exclusive(&'a mut UdpCipherCache),
}

#[cfg(feature = "aead-cipher-2022")]
impl<'a> CacheAccess<'a> {
    fn client(self, send: bool) -> ClientCipher<'a> {
        match self {
            Self::Shared(cache) => cache.client(send),
            Self::Exclusive(cache) => cache.client_mut(send),
        }
    }

    fn shared(self) -> &'a UdpCipherCache {
        match self {
            Self::Shared(cache) => cache,
            Self::Exclusive(cache) => cache,
        }
    }
}

impl<S> ProxySocket<S> {
    /// Create a `ProxySocket` from a I/O object that impls `DatagramTransport`
    pub fn from_socket(socket_type: UdpSocketType, context: SharedContext, svr_cfg: &ServerConfig, socket: S) -> Self {
        let key = svr_cfg.key().to_vec().into_boxed_slice();
        let method = svr_cfg.method();

        let identity_keys = match socket_type {
            UdpSocketType::Client => svr_cfg.clone_identity_keys(),
            UdpSocketType::Server => Arc::new(Vec::new()),
        };
        #[cfg(feature = "aead-cipher-2022")]
        let cipher_cache = UdpCipherCache::from_shared(
            svr_cfg.udp_aes(socket_type == UdpSocketType::Client),
            svr_cfg.udp_fixed(),
        );
        Self {
            io: socket,
            codec: UdpPacketCodec {
                config: PacketConfig {
                    socket_type,
                    method,
                    key,
                    context,
                    identity_keys,
                    user_manager: match socket_type {
                        UdpSocketType::Client => None,
                        UdpSocketType::Server => svr_cfg.clone_user_manager(),
                    },
                },
                #[cfg(feature = "aead-cipher-2022")]
                cipher_cache,
            },
            send_timeout: None,
            recv_timeout: None,
            #[cfg(feature = "aead-cipher-2022")]
            client_send_control: OnceLock::new(),
        }
    }

    /// Borrow the underlying packet transport.
    pub fn get_ref(&self) -> &S { &self.io }

    /// Borrow the transport and packet codec independently.
    pub fn split_mut(&mut self) -> (&mut S, &mut UdpPacketCodec) {
        (&mut self.io, &mut self.codec)
    }

    /// Set `send` timeout, `None` will clear timeout
    pub fn set_send_timeout(&mut self, t: Option<Duration>) {
        self.send_timeout = t;
    }

    /// Set `recv` timeout, `None` will clear timeout
    pub fn set_recv_timeout(&mut self, t: Option<Duration>) {
        self.recv_timeout = t;
    }
}

impl PacketConfig {
    #[inline]
    fn needs_timestamp(&self) -> bool {
        #[cfg(feature = "aead-cipher-2022")]
        {
            self.method.is_aead_2022()
        }
        #[cfg(not(feature = "aead-cipher-2022"))]
        {
            false
        }
    }

    #[inline]
    fn current_timestamp(&self) -> u64 {
        if self.needs_timestamp() {
            current_unix_timestamp()
        } else {
            0
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn encrypt_send_buffer(
        &self,
        addr: AddressRef<'_>,
        control: &UdpSocketControlData,
        payload: &[u8],
        send_buf: &mut BytesMut,
        now_secs: u64,
        #[cfg(feature = "aead-cipher-2022")]
        cache: CacheAccess<'_>,
    ) {
        match self.socket_type {
            UdpSocketType::Client => encrypt_client_payload_impl(
                &self.context, self.method, &self.key, addr, control,
                &self.identity_keys, payload, send_buf, now_secs,
                #[cfg(feature = "aead-cipher-2022")]
                Some(cache.client(true)),
            ),
            UdpSocketType::Server => {
                let mut key = self.key.as_ref();
                if let Some(ref user) = control.user {
                    trace!("udp encrypt with {:?} identity", user);
                    key = user.key();
                }

                #[cfg(feature = "aead-cipher-2022")]
                if self.method.is_aead_2022() {
                    encrypt_server_payload_aead_2022(
                        &self.context, self.method, key, addr, control, payload, send_buf,
                        Some(cache.shared()), now_secs,
                    );
                    return;
                }
                encrypt_server_payload_ref(&self.context, self.method, key, addr, control, payload, send_buf, now_secs)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_packet_into(
        &self, addr: AddressRef<'_>, control: &UdpSocketControlData, payload: &[u8],
        dst: &mut BytesMut, now_secs: u64,
        #[cfg(feature = "aead-cipher-2022")] cache: CacheAccess<'_>,
    ) -> ProxySocketResult<()> {
        if payload.len() > u16::MAX as usize {
            return Err(io::Error::new(ErrorKind::InvalidInput, "UDP payload too large").into());
        }
        if let AddressRef::DomainNameAddress(host, _) = addr {
            if host.is_empty() || host.len() > u8::MAX as usize {
                return Err(io::Error::new(ErrorKind::InvalidInput, "invalid UDP domain length").into());
            }
        }
        self.encrypt_send_buffer(
            addr, control, payload, dst, now_secs,
            #[cfg(feature = "aead-cipher-2022")]
            cache,
        );
        Ok(())
    }

    fn encode_packet(
        &self, addr: AddressRef<'_>, control: &UdpSocketControlData, payload: &[u8],
        #[cfg(feature = "aead-cipher-2022")] cache: CacheAccess<'_>,
    ) -> ProxySocketResult<Bytes> {
        let mut buffer = BytesMut::new();
        self.encode_packet_into(
            addr, control, payload, &mut buffer, self.current_timestamp(),
            #[cfg(feature = "aead-cipher-2022")]
            cache,
        )?;
        Ok(buffer.freeze())
    }

    fn decode_packet_range_ref<'buf, 'cfg>(
        &'cfg self, recv_buf: &'buf mut [u8], now_secs: u64,
        #[cfg(feature = "aead-cipher-2022")] cache: CacheAccess<'cfg>,
    ) -> ProtocolResult<DecodedPacketRef<'buf, 'cfg>> {
        match self.socket_type {
            UdpSocketType::Client => decrypt_server_payload_range_ref(
                &self.context, self.method, &self.key, recv_buf, now_secs,
                #[cfg(feature = "aead-cipher-2022")]
                Some(cache.client(false)),
            ),
            UdpSocketType::Server => decrypt_client_payload_range_ref(
                &self.context, self.method, &self.key, recv_buf, self.user_manager.as_deref(), now_secs,
                #[cfg(feature = "aead-cipher-2022")]
                Some(cache.shared()),
            ),
        }
    }

    fn decode_packet_range(
        &self, recv_buf: &mut [u8],
        #[cfg(feature = "aead-cipher-2022")] cache: CacheAccess<'_>,
    ) -> ProtocolResult<DecodedPacket> {
        self.decode_packet_range_ref(
            recv_buf, self.current_timestamp(),
            #[cfg(feature = "aead-cipher-2022")]
            cache,
        )
        .map(|(range, addr, control)| (range, addr.to_owned(), control.map(DecodedControl::to_owned)))
    }
}

fn reserve_packet_id<R>(
    control: &mut UdpSocketControlData,
    encode: impl FnOnce(&UdpSocketControlData) -> ProxySocketResult<R>,
) -> ProxySocketResult<R> {
    let next_id = control.packet_id.checked_add(1)
        .ok_or_else(|| io::Error::other("packet_id overflow"))?;
    let packet = encode(control);
    control.packet_id = next_id;
    packet
}

impl UdpPacketCodec {
    /// Whether this cipher requires UNIX/monotonic timestamps per UDP batch.
    #[inline]
    pub fn needs_timestamp(&self) -> bool {
        self.config.needs_timestamp()
    }

    /// Return the current UNIX timestamp when required by the cipher, else `0`.
    #[inline]
    pub fn current_timestamp(&self) -> u64 {
        self.config.current_timestamp()
    }

    /// Reserve a packet ID and encode with exclusive access to the cipher cache.
    pub fn encode_next_packet(
        &mut self, addr: &Address, control: &mut UdpSocketControlData, payload: &[u8],
    ) -> ProxySocketResult<Bytes> {
        self.encode_next_packet_ref(addr.as_ref(), control, payload)
    }

    /// Reserve a packet ID and encode a borrowed address with exclusive access to the cipher cache.
    pub fn encode_next_packet_ref(
        &mut self, addr: AddressRef<'_>, control: &mut UdpSocketControlData, payload: &[u8],
    ) -> ProxySocketResult<Bytes> {
        reserve_packet_id(control, |control| self.config.encode_packet(
            addr, control, payload,
            #[cfg(feature = "aead-cipher-2022")]
            CacheAccess::Exclusive(&mut self.cipher_cache),
        ))
    }

    /// Reserve a packet ID and append an encoded datagram into `dst`.
    pub fn encode_next_packet_into(
        &mut self, addr: AddressRef<'_>, control: &mut UdpSocketControlData, payload: &[u8],
        dst: &mut BytesMut,
    ) -> ProxySocketResult<()> {
        self.encode_next_packet_into_at(addr, control, payload, dst, self.current_timestamp())
    }

    /// Reserve a packet ID and append an encoded datagram into `dst` using `now_secs`.
    pub fn encode_next_packet_into_at(
        &mut self, addr: AddressRef<'_>, control: &mut UdpSocketControlData, payload: &[u8],
        dst: &mut BytesMut, now_secs: u64,
    ) -> ProxySocketResult<()> {
        reserve_packet_id(control, |control| self.config.encode_packet_into(
            addr, control, payload, dst, now_secs,
            #[cfg(feature = "aead-cipher-2022")]
            CacheAccess::Exclusive(&mut self.cipher_cache),
        ))
    }

    /// Decode in place with exclusive access to the cipher cache.
    pub fn decode_packet_range(&mut self, packet: &mut [u8]) -> ProxySocketResult<DecodedPacket> {
        self.config.decode_packet_range(
            packet,
            #[cfg(feature = "aead-cipher-2022")]
            CacheAccess::Exclusive(&mut self.cipher_cache),
        ).map_err(ProxySocketError::ProtocolError)
    }

    /// Decode in place with borrowed address/control using `now_secs`.
    pub fn decode_packet_range_ref_at<'buf, 'cfg>(
        &'cfg mut self, packet: &'buf mut [u8], now_secs: u64,
    ) -> ProxySocketResult<DecodedPacketRef<'buf, 'cfg>> {
        self.config.decode_packet_range_ref(
            packet, now_secs,
            #[cfg(feature = "aead-cipher-2022")]
            CacheAccess::Exclusive(&mut self.cipher_cache),
        ).map_err(ProxySocketError::ProtocolError)
    }
}

impl<S: DatagramSend> ProxySocket<S> {
    /// Encode one independent datagram. Retain these bytes across transport Pending.
    /// Each newly encoded AEAD-2022 packet requires a fresh control packet ID.
    pub fn encode_packet(&self, addr: &Address, control: &UdpSocketControlData,
        payload: &[u8]) -> ProxySocketResult<Bytes> {
        self.codec.config.encode_packet(
            addr.as_ref(), control, payload,
            #[cfg(feature = "aead-cipher-2022")]
            CacheAccess::Shared(&self.codec.cipher_cache),
        )
    }

    /// Reserve the next packet ID and encode the datagram once.
    pub fn encode_next_packet(
        &self, addr: &Address, control: &mut UdpSocketControlData, payload: &[u8],
    ) -> ProxySocketResult<Bytes> {
        self.encode_next_packet_ref(addr.as_ref(), control, payload)
    }

    /// Reserve the next packet ID and encode a borrowed address once.
    pub fn encode_next_packet_ref(
        &self, addr: AddressRef<'_>, control: &mut UdpSocketControlData, payload: &[u8],
    ) -> ProxySocketResult<Bytes> {
        reserve_packet_id(control, |control| self.codec.config.encode_packet(
            addr, control, payload,
            #[cfg(feature = "aead-cipher-2022")]
            CacheAccess::Shared(&self.codec.cipher_cache),
        ))
    }

    /// Poll a send of an already encoded datagram. Keep its bytes across Pending.
    pub fn poll_send_encoded(
        &self, target: SocketAddr, packet: &[u8], cx: &mut Context<'_>,
    ) -> Poll<ProxySocketResult<()>> {
        let sent = ready!(self.io.poll_send_to(cx, packet, target))?;
        if sent != packet.len() {
            return Poll::Ready(Err(io::Error::from(ErrorKind::WriteZero).into()));
        }
        Poll::Ready(Ok(()))
    }

    /// Send using caller-managed control. Each newly encoded packet requires a fresh ID.
    pub async fn send_to_with_ctrl(
        &self, target: SocketAddr, addr: &Address, control: &UdpSocketControlData, payload: &[u8],
    ) -> ProxySocketResult<usize> {
        let packet = self.encode_packet(addr, control, payload)?;
        let fut = poll_fn(|cx| self.poll_send_encoded(target, &packet, cx));
        match self.send_timeout {
            None => fut.await?,
            Some(d) => time::timeout(d, fut).await
                .map_err(|_| io::Error::from(ErrorKind::TimedOut))??,
        }
        Ok(payload.len())
    }

    /// Send a client datagram, assigning control automatically for AEAD 2022.
    pub async fn send_to(&self, target: SocketAddr, addr: &Address, payload: &[u8]) -> ProxySocketResult<usize> {
        #[allow(unused_mut)]
        let mut control = UdpSocketControlData::default();
        #[cfg(feature = "aead-cipher-2022")]
        if self.codec.config.method.is_aead_2022() {
            if self.codec.config.socket_type != UdpSocketType::Client {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput, "AEAD-2022 server send requires session control",
                ).into());
            }
            let state = self.client_send_control.get_or_init(|| ClientSendControl {
                session_id: rand::random(),
                next_packet_id: AtomicU64::new(0),
            });
            control.client_session_id = state.session_id;
            control.packet_id = state.next_packet_id
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .map_err(|_| io::Error::other("packet_id overflow"))?;
        }
        self.send_to_with_ctrl(target, addr, &control, payload).await
    }
}

impl<S> ProxySocket<S>
where
    S: DatagramReceive,
{
    fn decrypt_recv_buffer(&self, recv_buf: &mut [u8]) -> ProtocolResult<DecodedPacket> {
        self.codec.config.decode_packet_range(
            recv_buf,
            #[cfg(feature = "aead-cipher-2022")]
            CacheAccess::Shared(&self.codec.cipher_cache),
        )
    }

    /// Authenticate and decrypt a datagram in place, leaving payload at its wire offset.
    pub fn decode_packet_range(&self, packet: &mut [u8]) -> ProxySocketResult<DecodedPacket> {
        self.decrypt_recv_buffer(packet).map_err(ProxySocketError::ProtocolError)
    }

    /// Authenticate and decrypt a datagram in place, moving plaintext to offset 0.
    pub fn decode_packet(&self, packet: &mut [u8])
        -> ProxySocketResult<(usize, Address, Option<UdpSocketControlData>)> {
        let decoded = self.decode_packet_range(packet)?;
        Ok(compact_payload(packet, decoded))
    }

    /// Poll for a datagram and return the decrypted payload range in the filled buffer.
    pub fn poll_recv_range(
        &self, cx: &mut Context<'_>, recv_buf: &mut ReadBuf<'_>,
    ) -> Poll<ProxySocketResult<DecodedPacket>> {
        ready!(self.io.poll_recv(cx, recv_buf))?;
        Poll::Ready(self.decode_packet_range(recv_buf.filled_mut()))
    }

    /// Poll for a datagram with its source and decrypted payload range in the filled buffer.
    pub fn poll_recv_from_range(
        &self, cx: &mut Context<'_>, recv_buf: &mut ReadBuf<'_>,
    ) -> Poll<ProxySocketResult<(SocketAddr, DecodedPacket)>> {
        let src = ready!(self.io.poll_recv_from(cx, recv_buf))?;
        let decoded = self.decrypt_recv_buffer(recv_buf.filled_mut())
            .map_err(|error| ProxySocketError::ProtocolErrorWithPeer(src, error))?;
        Poll::Ready(Ok((src, decoded)))
    }

    /// Poll family function to receive decrypted packet from Shadowsocks' UDP server with control
    #[allow(clippy::type_complexity)]
    pub fn poll_recv_with_ctrl(
        &self,
        cx: &mut Context<'_>,
        recv_buf: &mut ReadBuf<'_>,
    ) -> Poll<ProxySocketResult<(usize, Address, usize, Option<UdpSocketControlData>)>> {
        let decoded = ready!(self.poll_recv_range(cx, recv_buf))?;
        let received = recv_buf.filled_mut();
        let n_recv = received.len();
        let (len, addr, control) = compact_payload(received, decoded);
        Poll::Ready(Ok((len, addr, n_recv, control)))
    }

    /// Poll family function to receive decrypted packet from Shadowsocks' UDP server
    #[allow(clippy::type_complexity)]
    pub fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        recv_buf: &mut ReadBuf<'_>,
    ) -> Poll<ProxySocketResult<(usize, Address, usize)>> {
        self.poll_recv_with_ctrl(cx, recv_buf)
            .map_ok(|(n, a, nr, _)| (n, a, nr))
    }

    /// Poll family function to receive packet from Shadowsocks' UDP server with source address and control
    #[allow(clippy::type_complexity)]
    pub fn poll_recv_from_with_ctrl(
        &self,
        cx: &mut Context<'_>,
        recv_buf: &mut ReadBuf<'_>,
    ) -> Poll<ProxySocketResult<(usize, SocketAddr, Address, usize, Option<UdpSocketControlData>)>> {
        let (src, decoded) = ready!(self.poll_recv_from_range(cx, recv_buf))?;
        let received = recv_buf.filled_mut();
        let n_recv = received.len();
        let (len, addr, control) = compact_payload(received, decoded);
        Poll::Ready(Ok((len, src, addr, n_recv, control)))
    }

    /// Receive packet from Shadowsocks' UDP server with source address
    #[allow(clippy::type_complexity)]
    pub async fn recv_from(&self, recv_buf: &mut [u8]) -> ProxySocketResult<(usize, SocketAddr, Address, usize)> {
        let fut = poll_fn(|cx| {
            let mut read_buf = ReadBuf::new(recv_buf);
            match ready!(self.poll_recv_from_with_ctrl(cx, &mut read_buf)) {
                Ok((n, sa, a, rn, _)) => Poll::Ready(Ok((n, sa, a, rn))),
                Err(e) => Poll::Ready(Err(e)),
            }
        });

        match self.recv_timeout {
            None => fut.await,
            Some(d) => match time::timeout(d, fut).await {
                Ok(res) => res,
                Err(..) => Err(io::Error::from(ErrorKind::TimedOut).into()),
            },
        }
    }
}

impl<S> ProxySocket<S>
where
    S: DatagramSocket,
{
    /// Get local addr of socket
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
}

#[cfg(unix)]
impl<S> AsRawFd for ProxySocket<S>
where
    S: AsRawFd,
{
    /// Retrieve raw fd of the outbound socket
    fn as_raw_fd(&self) -> RawFd {
        self.io.as_raw_fd()
    }
}

#[cfg(unix)]
impl<S> AsFd for ProxySocket<S>
where
    S: AsFd,
{
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.io.as_fd()
    }
}

#[cfg(windows)]
impl<S> AsRawSocket for ProxySocket<S>
where
    S: AsRawSocket,
{
    fn as_raw_socket(&self) -> RawSocket {
        self.io.as_raw_socket()
    }
}

#[cfg(windows)]
impl<S> AsSocket for ProxySocket<S>
where
    S: AsSocket,
{
    fn as_socket(&self) -> BorrowedSocket<'_> {
        self.io.as_socket()
    }
}


#[cfg(all(test, feature = "aead-cipher-2022"))]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use crate::{config::{ServerType, ServerUser}, context::Context as SsContext, net::UdpSocket};

    #[tokio::test]
    async fn aead2022_socket_send_assigns_ids_and_round_trips_with_prepared_aes() {
        for (method, len) in [
            (CipherKind::AEAD2022_BLAKE3_AES_128_GCM, 16),
            (CipherKind::AEAD2022_BLAKE3_AES_256_GCM, 32),
        ] {
            for multi_user in [false, true] {
                let server_io = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let server_addr = server_io.local_addr().unwrap();
                let server_key = STANDARD.encode(vec![1; len]);
                let mut server_config = ServerConfig::new(server_addr, &server_key, method).unwrap();

                let client_password = if multi_user {
                    let user_key = STANDARD.encode(vec![2; len]);
                    let mut users = ServerUserManager::new();
                    users.add_user(ServerUser::with_encoded_key("test", &user_key).unwrap());
                    server_config.set_user_manager(users);
                    format!("{server_key}:{user_key}")
                } else {
                    server_key
                };
                let client_config = ServerConfig::new(server_addr, client_password, method).unwrap();
                let client_io = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let server = ProxySocket::from_socket(
                    UdpSocketType::Server, SsContext::new_shared(ServerType::Server),
                    &server_config, UdpSocket::from(server_io),
                );
                let client = ProxySocket::from_socket(
                    UdpSocketType::Client, SsContext::new_shared(ServerType::Local),
                    &client_config, UdpSocket::from(client_io),
                );

                let target = Address::from(("example.test".to_owned(), 53));
                let mut session = None;
                let mut wire = [0; 2048];
                for (id, payload) in [&b"test"[..], &b""[..]].into_iter().enumerate() {
                    client.send_to(server_addr, &target, payload).await.unwrap();
                    let (peer, (range, addr, control)) = poll_fn(|cx| {
                        server.poll_recv_from_range(cx, &mut ReadBuf::new(&mut wire))
                    }).await.unwrap();
                    let mut control = control.unwrap();
                    assert_eq!(addr, target);
                    assert_eq!(&wire[range], payload);
                    assert_eq!(control.packet_id, id as u64);
                    assert_eq!(control.user.is_some(), multi_user);
                    assert_eq!(control.client_session_id, *session.get_or_insert(control.client_session_id));

                    control.server_session_id = 101;
                    server.send_to_with_ctrl(peer, &target, &control, payload).await.unwrap();
                    let (range, addr, response) = poll_fn(|cx| {
                        client.poll_recv_from_range(cx, &mut ReadBuf::new(&mut wire))
                    }).await.unwrap().1;
                    assert_eq!(addr, target);
                    assert_eq!(&wire[range], payload);
                    assert_eq!(response.unwrap().client_session_id, control.client_session_id);
                }
            }
        }
    }

    #[tokio::test]
    async fn sockets_share_immutable_udp_ciphers_while_separating_client_and_server_identities() {
        let server_addr: SocketAddr = "127.0.0.1:8388".parse().unwrap();
        let server_key = STANDARD.encode([1_u8; 32]);
        let user_key = STANDARD.encode([2_u8; 32]);
        let multi_password = format!("{server_key}:{user_key}");

        let aes_cfg = ServerConfig::new(
            server_addr,
            &multi_password,
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
        )
        .unwrap();
        let client_a = ProxySocket::from_socket(
            UdpSocketType::Client,
            SsContext::new_shared(ServerType::Local),
            &aes_cfg,
            (),
        );
        let client_b = ProxySocket::from_socket(
            UdpSocketType::Client,
            SsContext::new_shared(ServerType::Local),
            &aes_cfg,
            (),
        );
        let server = ProxySocket::from_socket(
            UdpSocketType::Server,
            SsContext::new_shared(ServerType::Server),
            &aes_cfg,
            (),
        );
        let client_a_aes = client_a.codec.cipher_cache.shared_aes().unwrap();
        let client_b_aes = client_b.codec.cipher_cache.shared_aes().unwrap();
        let server_aes = server.codec.cipher_cache.shared_aes().unwrap();
        assert!(Arc::ptr_eq(client_a_aes, client_b_aes));
        assert!(!Arc::ptr_eq(client_a_aes, server_aes));

        let chacha_cfg = ServerConfig::new(
            server_addr,
            &server_key,
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
        )
        .unwrap();
        let chacha_a = ProxySocket::from_socket(
            UdpSocketType::Client,
            SsContext::new_shared(ServerType::Local),
            &chacha_cfg,
            (),
        );
        let chacha_b = ProxySocket::from_socket(
            UdpSocketType::Server,
            SsContext::new_shared(ServerType::Server),
            &chacha_cfg,
            (),
        );
        assert!(Arc::ptr_eq(
            chacha_a.codec.cipher_cache.shared_fixed().unwrap(),
            chacha_b.codec.cipher_cache.shared_fixed().unwrap(),
        ));
    }
}
