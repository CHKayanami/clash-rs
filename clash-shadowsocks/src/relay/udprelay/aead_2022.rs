//! Shadowsocks UDP AEAD 2022 protocol
//!
//! Payload with AEAD 2022 cipher
//!
//! Client -> Server
//!
//! ```plain
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | Client Session ID                                             |
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | Packet ID                                                     |
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | TYPE  |
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | UNIX Epoch Timestamp                                          |
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | PADDING SIZE  | Padding (Variable ...)
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | Address (Variable ...)
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | Payload (Variable ...)
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! ```
//!
//! Server -> Client
//!
//! ```plain
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | Server Session ID                                             |
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | Packet ID                                                     |
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | TYPE  |
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | UNIX Epoch Timestamp                                          |
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | Client Session ID                                             |
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | PADDING SIZE  | Padding (Variable ...)
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | Address (Variable ...)
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | Payload (Variable ...)
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! ```

use std::{
    cell::RefCell,
    io::{self, Cursor},
    ops::Range,
    sync::{Arc, LazyLock, Mutex, OnceLock},
    time::SystemTime,
};

use aws_lc_rs::cipher::{DecryptingKey, EncryptingKey};
use byte_string::ByteStr;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use log::trace;
use quick_cache::sync::Cache;

use crate::{
    config::{ServerUser, ServerUserManager, method_support_eih},
    context::Context,
    crypto::{CipherKind, v2::udp::UdpCipher},
    relay::{
        AddressRef, get_aead_2022_padding_size, write_aead_2022_padding,
        aead_2022::{aes_block_key, decrypt_aes_block, encrypt_aes_block},
        socks5::Error as Socks5Error,
    },
};

use super::options::{DecodedControl, UdpSocketControlData};

const CLIENT_SOCKET_TYPE: u8 = 0;
const SERVER_SOCKET_TYPE: u8 = 1;
const SERVER_PACKET_TIMESTAMP_MAX_DIFF: u64 = 30;

/// AEAD 2022 protocol error
#[derive(thiserror::Error, Debug)]
pub enum ProtocolError {
    #[error("packet too short, at least {0} bytes, but found {1} bytes")]
    PacketTooShort(usize, usize),
    #[error("invalid address in packet, {0}")]
    InvalidAddress(Socks5Error),
    #[error("decrypt payload error")]
    DecryptPayloadError,
    #[error("invalid client user identity {:?}", ByteStr::new(.0))]
    InvalidClientUser(Bytes),
    #[error("invalid socket type, expecting {0:#x}, but found {1:#x}")]
    InvalidSocketType(u8, u8),
    #[error("invalid timestamp {0} - now {1} = {ts_diff}", ts_diff = *.0 as i64 - *.1 as i64)]
    InvalidTimestamp(u64, u64),
    #[error(transparent)]
    IoError(#[from] io::Error),
}

/// AEAD 2022 protocol result
pub type ProtocolResult<T> = Result<T, ProtocolError>;

#[derive(PartialEq, Eq, Hash, Clone, Copy, Debug)]
struct CipherKey {
    method: CipherKind,
    /// Stable, non-secret identity for the key material. A pointer cannot be
    /// used here because allocator address reuse could return an old cipher.
    key_hash: [u8; 32],
    session_id: u64,
}

impl CipherKey {
    #[inline]
    fn new(method: CipherKind, key_hash: [u8; 32], session_id: u64) -> Self {
        Self {
            method,
            key_hash,
            session_id: cache_session_id(method, session_id),
        }
    }
}

fn cache_session_id(method: CipherKind, session_id: u64) -> u64 {
    match method {
        CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => 0,
        #[cfg(feature = "aead-cipher-2022-extra")]
        CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 => 0,
        _ => session_id,
    }
}

const CIPHER_CACHE_LIMIT: usize = 4096;

pub(crate) struct AesHeaderCipher {
    encrypting: EncryptingKey,
    decrypting: DecryptingKey,
}

impl AesHeaderCipher {
    pub(crate) fn new(method: CipherKind, key: &[u8]) -> Self {
        Self {
            encrypting: EncryptingKey::ecb(aes_block_key(method, key))
                .expect("AES UDP header encryption key"),
            decrypting: DecryptingKey::ecb(aes_block_key(method, key))
                .expect("AES UDP header decryption key"),
        }
    }

    fn encrypt(&self, data: &mut [u8]) {
        let block = <&mut [u8; 16]>::try_from(data).expect("fixed UDP header block");
        encrypt_aes_block(&self.encrypting, block);
    }

    fn decrypt(&self, data: &mut [u8]) {
        let block = <&mut [u8; 16]>::try_from(data).expect("fixed UDP header block");
        decrypt_aes_block(&self.decrypting, block);
    }
}

struct UdpIdentity {
    cipher: AesHeaderCipher,
    next_key_hash: [u8; 16],
}

pub(crate) struct PreparedUdpAes {
    header: AesHeaderCipher,
    identities: Vec<UdpIdentity>,
    key_hash: [u8; 32],
}

impl PreparedUdpAes {
    fn new(method: CipherKind, key: &[u8], identity_keys: &[Bytes]) -> Self {
        let key_hash = *blake3::hash(key).as_bytes();
        let next_hashes = identity_keys.iter().skip(1)
            .map(|key| *blake3::hash(key).as_bytes())
            .chain([key_hash]);
        let identities = identity_keys.iter().zip(next_hashes)
            .map(|(identity_key, hash)| UdpIdentity {
                cipher: AesHeaderCipher::new(method, identity_key),
                next_key_hash: hash[..16].try_into().expect("fixed identity hash"),
            })
            .collect();

        Self { header: AesHeaderCipher::new(method, key), identities, key_hash }
    }

    fn request_header(&self) -> &AesHeaderCipher {
        self.identities.first().map_or(&self.header, |identity| &identity.cipher)
    }
}

pub(crate) struct FixedUdpCipher {
    cipher: UdpCipher,
    #[cfg(debug_assertions)]
    key_hash: blake3::Hash,
}

impl FixedUdpCipher {
    fn new(method: CipherKind, key: &[u8]) -> Self {
        Self {
            cipher: UdpCipher::new(method, key, 0),
            #[cfg(debug_assertions)]
            key_hash: blake3::hash(key),
        }
    }

    fn cipher(&self, key: &[u8]) -> &UdpCipher {
        #[cfg(debug_assertions)]
        debug_assert!(blake3::hash(key) == self.key_hash, "fixed UDP cipher key mismatch");
        #[cfg(not(debug_assertions))]
        let _ = key;
        &self.cipher
    }
}

type SessionCipher = Option<(u64, Arc<UdpCipher>)>;

/// Lazily prepared immutable ciphers shared across UDP sockets of the same config.
#[derive(Clone, Default)]
pub(crate) struct SharedUdpCiphers {
    aes_client: OnceLock<Arc<PreparedUdpAes>>,
    aes_server: OnceLock<Arc<PreparedUdpAes>>,
    fixed: OnceLock<Arc<FixedUdpCipher>>,
}

impl std::fmt::Debug for SharedUdpCiphers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedUdpCiphers").finish()
    }
}

impl SharedUdpCiphers {
    pub(crate) fn aes(
        &self,
        method: CipherKind,
        key: &[u8],
        identity_keys: &[Bytes],
        for_client: bool,
    ) -> Option<Arc<PreparedUdpAes>> {
        if !method_support_eih(method) {
            return None;
        }
        if !for_client || identity_keys.is_empty() {
            Some(Arc::clone(self.aes_server.get_or_init(|| {
                Arc::new(PreparedUdpAes::new(method, key, &[]))
            })))
        } else {
            Some(Arc::clone(self.aes_client.get_or_init(|| {
                Arc::new(PreparedUdpAes::new(method, key, identity_keys))
            })))
        }
    }

    pub(crate) fn fixed(&self, method: CipherKind, key: &[u8]) -> Option<Arc<FixedUdpCipher>> {
        (method.is_aead_2022() && !method_support_eih(method)).then(|| {
            Arc::clone(
                self.fixed
                    .get_or_init(|| Arc::new(FixedUdpCipher::new(method, key))),
            )
        })
    }
}

/// Ciphers for a socket whose method and key are fixed at construction.
/// Callers must use the same method and socket key for all cached operations.
/// Authenticated server users carry their own body key and hash.
pub struct UdpCipherCache {
    aes: Option<Arc<PreparedUdpAes>>,
    fixed: Option<Arc<FixedUdpCipher>>,
    send: Mutex<SessionCipher>,
    recv: Mutex<SessionCipher>,
}

impl std::fmt::Debug for UdpCipherCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpCipherCache").finish()
    }
}

impl UdpCipherCache {
    #[allow(dead_code)]
    pub(super) fn new(method: CipherKind, key: &[u8], identity_keys: &[Bytes]) -> Self {
        let aes = method_support_eih(method);
        Self {
            aes: aes.then(|| Arc::new(PreparedUdpAes::new(method, key, identity_keys))),
            fixed: (method.is_aead_2022() && !aes)
                .then(|| Arc::new(FixedUdpCipher::new(method, key))),
            send: Mutex::default(),
            recv: Mutex::default(),
        }
    }

    pub(super) fn from_shared(
        aes: Option<Arc<PreparedUdpAes>>,
        fixed: Option<Arc<FixedUdpCipher>>,
    ) -> Self {
        Self {
            aes,
            fixed,
            send: Mutex::default(),
            recv: Mutex::default(),
        }
    }

    #[cfg(test)]
    pub(super) fn shared_aes(&self) -> Option<&Arc<PreparedUdpAes>> {
        self.aes.as_ref()
    }

    #[cfg(test)]
    pub(super) fn shared_fixed(&self) -> Option<&Arc<FixedUdpCipher>> {
        self.fixed.as_ref()
    }

    fn aes_header(&self) -> Option<&AesHeaderCipher> {
        self.aes.as_deref().map(|aes| &aes.header)
    }

    pub(super) fn client(&self, send: bool) -> ClientCipher<'_> {
        ClientCipher {
            aes: self.aes.as_deref(),
            fixed: self.fixed.as_deref(),
            slot: ClientSlot::Shared(if send { &self.send } else { &self.recv }),
        }
    }

    pub(super) fn client_mut(&mut self, send: bool) -> ClientCipher<'_> {
        let slot = if send { &mut self.send } else { &mut self.recv };
        ClientCipher {
            aes: self.aes.as_deref(),
            fixed: self.fixed.as_deref(),
            slot: ClientSlot::Exclusive(slot.get_mut().unwrap_or_else(|error| error.into_inner())),
        }
    }
}

enum ClientSlot<'a> {
    Shared(&'a Mutex<SessionCipher>),
    Exclusive(&'a mut SessionCipher),
}

pub(super) struct ClientCipher<'a> {
    aes: Option<&'a PreparedUdpAes>,
    fixed: Option<&'a FixedUdpCipher>,
    slot: ClientSlot<'a>,
}

impl ClientSlot<'_> {
    fn with_cipher<T>(
        self, method: CipherKind, key: &[u8], session_id: u64,
        f: impl FnOnce(&UdpCipher) -> T,
    ) -> T {
        let create = || (session_id, Arc::new(UdpCipher::new(method, key, session_id)));
        match self {
            Self::Exclusive(slot) => {
                if slot.as_ref().is_none_or(|(id, _)| *id != session_id) {
                    *slot = Some(create());
                }
                f(&slot.as_ref().expect("initialized UDP cipher").1)
            }
            Self::Shared(slot) => {
                let cached = {
                    let guard = slot.lock().unwrap_or_else(|error| error.into_inner());
                    guard.as_ref().filter(|(id, _)| *id == session_id)
                        .map(|(_, cipher)| Arc::clone(cipher))
                };
                let cipher = cached.unwrap_or_else(|| {
                    let entry = create();
                    let cipher = Arc::clone(&entry.1);
                    *slot.lock().unwrap_or_else(|error| error.into_inner()) = Some(entry);
                    cipher
                });
                f(&cipher)
            }
        }
    }
}

static CIPHER_CACHE: LazyLock<Cache<CipherKey, Arc<UdpCipher>>> = LazyLock::new(|| {
    Cache::new(CIPHER_CACHE_LIMIT)
});

const FAST_PATH_SLOTS: usize = 4;

struct FastCipherCache {
    slots: [Option<(CipherKey, Arc<UdpCipher>)>; FAST_PATH_SLOTS],
}

impl FastCipherCache {
    const fn new() -> Self {
        Self {
            slots: [const { None }; FAST_PATH_SLOTS],
        }
    }

    #[inline]
    fn get(&mut self, key: CipherKey) -> Option<&UdpCipher> {
        let index = self.slots.iter().position(|entry| {
            entry.as_ref().is_some_and(|(cached_key, _)| *cached_key == key)
        })?;
        if index > 0 {
            self.slots.swap(0, index);
        }
        self.slots[0].as_ref().map(|(_, cipher)| cipher.as_ref())
    }

    #[inline]
    fn insert(&mut self, key: CipherKey, cipher: Arc<UdpCipher>) -> &UdpCipher {
        self.slots.rotate_right(1);
        self.slots[0].insert((key, cipher)).1.as_ref()
    }
}

thread_local! {
    static FAST_PATH: RefCell<FastCipherCache> = const { RefCell::new(FastCipherCache::new()) };
}

#[inline]
pub fn get_now_timestamp() -> u64 {
    match SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        Ok(n) => n.as_secs(),
        Err(_) => panic!("SystemTime::now() is before UNIX Epoch!"),
    }
}

fn with_global_cipher<T>(
    method: CipherKind, key: &[u8], session_id: u64, key_hash: Option<&[u8; 32]>,
    f: impl FnOnce(&UdpCipher) -> T,
) -> T {
    let key_hash = match key_hash {
        Some(hash) => {
            debug_assert!(blake3::hash(key).as_bytes() == hash, "UDP cipher cache key hash mismatch");
            *hash
        }
        None => *blake3::hash(key).as_bytes(),
    };
    let cache_key = CipherKey::new(method, key_hash, session_id);

    FAST_PATH.with_borrow_mut(|fast| {
        if let Some(cipher) = fast.get(cache_key) {
            return f(cipher);
        }

        let cipher = CIPHER_CACHE
            .get_or_insert_with(&cache_key, || {
                Ok::<_, std::convert::Infallible>(Arc::new(UdpCipher::new(method, key, session_id)))
            })
            .unwrap();
        let cipher = fast.insert(cache_key, cipher);
        f(cipher)
    })
}

enum BodyCipher<'a> {
    Client(ClientCipher<'a>),
    Shared(Option<&'a UdpCipherCache>, Option<&'a ServerUser>),
}

impl BodyCipher<'_> {
    fn with_cipher<T>(
        self, method: CipherKind, key: &[u8], session_id: u64,
        f: impl FnOnce(&UdpCipher) -> T,
    ) -> T {
        match self {
            Self::Client(cipher) => match cipher.fixed {
                Some(fixed) => f(fixed.cipher(key)),
                None => cipher.slot.with_cipher(method, key, session_id, f),
            },
            Self::Shared(cache, user) => {
                let hash = if let Some(user) = user {
                    Some(user.key_hash())
                } else {
                    if let Some(fixed) = cache.and_then(|cache| cache.fixed.as_deref()) {
                        return f(fixed.cipher(key));
                    }
                    cache.and_then(|cache| cache.aes.as_deref()).map(|aes| &aes.key_hash)
                };
                with_global_cipher(method, key, session_id, hash, f)
            }
        }
    }
}

fn encrypt_message(
    method: CipherKind, cipher: &UdpCipher, packet: &mut [u8], eih_len: usize,
    aes_header: Option<&AesHeaderCipher>,
) {
    if let Some(aes_header) = aes_header {
        let (header, message) = packet.split_at_mut(16);
        cipher.encrypt_packet(&header[4..], &mut message[eih_len..]);
        aes_header.encrypt(header);
    } else {
        let (nonce, message) = packet.split_at_mut(get_nonce_len(method));
        cipher.encrypt_packet(nonce, message);
    }
}

fn decrypt_message<'u>(
    method: CipherKind,
    key: &[u8],
    packet: &mut [u8],
    user_manager: Option<&'u ServerUserManager>,
    aes_header: Option<&AesHeaderCipher>,
    client_cipher: Option<ClientCipher<'_>>,
    server_cache: Option<&UdpCipherCache>,
) -> ProtocolResult<Option<&'u Arc<ServerUser>>> {
    let (session_id, nonce, message, user) = if method_support_eih(method) {
        let fallback;
        let aes_header = match aes_header {
            Some(aes) => aes,
            None => {
                fallback = AesHeaderCipher::new(method, key);
                &fallback
            }
        };
        let (header, mut message) = packet.split_at_mut(16);
        aes_header.decrypt(header);
        let session_id = u64::from_be_bytes(header[..8].try_into().expect("fixed session ID"));
        let user = if let Some(user_manager) = user_manager {
            let (eih, remainder) = message.split_at_mut(16);
            message = remainder;
            aes_header.decrypt(eih);
            for (byte, mask) in eih.iter_mut().zip(header.iter()) {
                *byte ^= mask;
            }
            Some(user_manager.get_user_arc_by_hash(eih).ok_or_else(|| {
                ProtocolError::InvalidClientUser(Bytes::copy_from_slice(eih))
            })?)
        } else {
            None
        };
        (session_id, &header[4..], message, user)
    } else {
        // ChaCha uses the PSK directly, with a random wire nonce.
        let (nonce, message) = packet.split_at_mut(get_nonce_len(method));
        (0, &*nonce, message, None)
    };
    let payload_key = user.map_or(key, |user| user.key());
    let cipher = match client_cipher {
        Some(cipher) => BodyCipher::Client(cipher),
        None => BodyCipher::Shared(server_cache, user.map(Arc::as_ref)),
    };
    if !cipher.with_cipher(method, payload_key, session_id, |cipher| {
        cipher.decrypt_packet(nonce, message)
    }) {
        return Err(ProtocolError::DecryptPayloadError);
    }
    Ok(user)
}

#[inline]
fn get_nonce_len(method: CipherKind) -> usize {
    match method {
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM | CipherKind::AEAD2022_BLAKE3_AES_256_GCM => 0,
        CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => method.nonce_len(),
        #[cfg(feature = "aead-cipher-2022-extra")]
        CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 => method.nonce_len(),
        _ => unreachable!("{} is not an AEAD 2022 cipher", method),
    }
}

/// Encrypt `Client -> Server` UDP AEAD protocol packet with optional per-socket cipher cache
#[allow(clippy::too_many_arguments)]
pub(super) fn encrypt_client_payload_aead_2022_cached(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    addr: AddressRef<'_>,
    control: &UdpSocketControlData,
    identity_keys: &[Bytes],
    payload: &[u8],
    dst: &mut BytesMut,
    client_cipher: Option<ClientCipher<'_>>,
    now_secs: u64,
) {
    let padding_size = get_aead_2022_padding_size(payload);
    let nonce_size = get_nonce_len(method);
    let fallback;
    let aes = if let Some(prepared) = client_cipher.as_ref().and_then(|cipher| cipher.aes) {
        Some(prepared)
    } else if method_support_eih(method) {
        fallback = PreparedUdpAes::new(method, key, identity_keys);
        Some(&fallback)
    } else {
        None
    };
    let eih_size = aes.map_or(0, |aes| aes.identities.len() * 16);

    dst.reserve(
        nonce_size
            + 8
            + 8
            + eih_size
            + 1
            + 8
            + 2
            + padding_size
            + addr.serialized_len()
            + payload.len()
            + method.tag_len(),
    );

    let start = dst.len();
    // Generate IV
    if nonce_size > 0 {
        dst.resize(start + nonce_size, 0);
        let nonce = &mut dst[start..];

        context.generate_nonce(method, nonce);
        trace!("UDP packet generated aead nonce {:?}", ByteStr::new(nonce));
    }

    // Add header fields
    dst.put_u64(control.client_session_id);
    dst.put_u64(control.packet_id);

    if let Some(aes) = aes {
        for identity in &aes.identities {
            let mut eih = identity.next_key_hash;
            for (byte, mask) in eih.iter_mut().zip(&dst[start..start + 16]) {
                *byte ^= mask;
            }
            identity.cipher.encrypt(&mut eih);
            dst.put_slice(&eih);
        }
    }

    dst.put_u8(CLIENT_SOCKET_TYPE);
    dst.put_u64(now_secs);
    dst.put_u16(padding_size as u16);
    write_aead_2022_padding(dst, padding_size);
    addr.write_to_buf(dst);
    dst.put_slice(payload);

    dst.resize(dst.len() + method.tag_len(), 0);
    let aes_header = aes.map(PreparedUdpAes::request_header);
    let cipher = client_cipher.map_or(BodyCipher::Shared(None, None), BodyCipher::Client);
    cipher.with_cipher(method, key, control.client_session_id, |cipher| {
        encrypt_message(method, cipher, &mut dst[start..], eih_size, aes_header);
    });
}

/// Decrypt `Client -> Server` UDP AEAD protocol packet
pub(super) fn decrypt_client_payload_aead_2022<'buf, 'u>(
    method: CipherKind,
    key: &[u8],
    payload: &'buf mut [u8],
    user_manager: Option<&'u ServerUserManager>,
    server_cache: Option<&UdpCipherCache>,
    now_secs: u64,
) -> ProtocolResult<(Range<usize>, AddressRef<'buf>, DecodedControl<'u>)> {
    let nonce_len = get_nonce_len(method);
    let tag_len = method.tag_len();
    let require_eih = method_support_eih(method) && user_manager.is_some();
    let eih_len = if require_eih { 16 } else { 0 };

    let header_len = nonce_len + tag_len + 8 + 8 + eih_len + 1 + 8 + 2;
    if payload.len() < header_len {
        return Err(ProtocolError::PacketTooShort(header_len, payload.len()));
    }

    let aes_header = server_cache.and_then(UdpCipherCache::aes_header);
    let user = decrypt_message(method, key, payload, user_manager, aes_header, None, server_cache)?;

    let data_end = payload.len() - tag_len;
    let data = &payload[nonce_len..data_end];
    let mut cursor = Cursor::new(data);

    let client_session_id = cursor.get_u64();
    let packet_id = cursor.get_u64();

    if require_eih {
        cursor.advance(16);
    }

    let socket_type = cursor.get_u8();
    if socket_type != CLIENT_SOCKET_TYPE {
        return Err(ProtocolError::InvalidSocketType(CLIENT_SOCKET_TYPE, socket_type));
    }
    let timestamp = cursor.get_u64();

    if now_secs.abs_diff(timestamp) > SERVER_PACKET_TIMESTAMP_MAX_DIFF {
        return Err(ProtocolError::InvalidTimestamp(timestamp, now_secs));
    }

    let padding_size = cursor.get_u16() as usize;
    if padding_size > cursor.remaining() {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    cursor.advance(padding_size);

    let pos = cursor.position() as usize;
    let (addr, consumed) = AddressRef::parse(&data[pos..]).map_err(ProtocolError::InvalidAddress)?;

    let control = DecodedControl {
        client_session_id,
        server_session_id: 0,
        packet_id,
        user,
    };

    let payload_start = nonce_len + pos + consumed;
    Ok((payload_start..data_end, addr, control))
}

/// Encrypt `Server -> Client` UDP AEAD protocol packet
#[allow(clippy::too_many_arguments)]
pub(super) fn encrypt_server_payload_aead_2022(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    addr: AddressRef<'_>,
    control: &UdpSocketControlData,
    payload: &[u8],
    dst: &mut BytesMut,
    server_cache: Option<&UdpCipherCache>,
    now_secs: u64,
) {
    let padding_size = get_aead_2022_padding_size(payload);
    let nonce_size = get_nonce_len(method);

    dst.reserve(
        nonce_size + 8 + 8 + 1 + 8 + 8 + 2 + padding_size + addr.serialized_len() + payload.len() + method.tag_len(),
    );

    let start = dst.len();
    // Generate IV
    if nonce_size > 0 {
        dst.resize(start + nonce_size, 0);
        let nonce = &mut dst[start..];

        context.generate_nonce(method, nonce);
        trace!("UDP packet generated aead nonce {:?}", ByteStr::new(nonce));
    }

    // Add header fields
    dst.put_u64(control.server_session_id);
    dst.put_u64(control.packet_id);
    dst.put_u8(SERVER_SOCKET_TYPE);
    dst.put_u64(now_secs);
    dst.put_u64(control.client_session_id);
    dst.put_u16(padding_size as u16);
    write_aead_2022_padding(dst, padding_size);
    addr.write_to_buf(dst);
    dst.put_slice(payload);

    let aes_header = server_cache.and_then(UdpCipherCache::aes_header).map(|aes| {
        control.user.as_ref().map_or(aes, |user| user.udp_header_cipher(method))
    });
    let fallback;
    let aes_header = if aes_header.is_none() && method_support_eih(method) {
        fallback = AesHeaderCipher::new(method, key);
        Some(&fallback)
    } else {
        aes_header
    };
    dst.resize(dst.len() + method.tag_len(), 0);
    let user = server_cache.and(control.user.as_deref());
    BodyCipher::Shared(server_cache, user).with_cipher(method, key, control.server_session_id, |cipher| {
        encrypt_message(method, cipher, &mut dst[start..], 0, aes_header);
    });
}

/// Decrypt `Server -> Client` UDP AEAD protocol packet with optional per-socket cipher cache
pub(super) fn decrypt_server_payload_aead_2022_cached<'buf>(
    method: CipherKind,
    key: &[u8],
    payload: &'buf mut [u8],
    client_cipher: Option<ClientCipher<'_>>,
    now_secs: u64,
) -> ProtocolResult<(Range<usize>, AddressRef<'buf>, DecodedControl<'static>)> {
    let nonce_len = get_nonce_len(method);
    let tag_len = method.tag_len();
    let header_len = nonce_len + tag_len + 8 + 8 + 1 + 8 + 8 + 2;
    if payload.len() < header_len {
        return Err(ProtocolError::PacketTooShort(header_len, payload.len()));
    }

    let aes_header = client_cipher.as_ref().and_then(|cipher| cipher.aes.map(|aes| &aes.header));
    let user = decrypt_message(method, key, payload, None, aes_header, client_cipher, None)?;
    debug_assert!(user.is_none(), "server respond packet shouldn't have EIH");

    let data_end = payload.len() - tag_len;
    let data = &payload[nonce_len..data_end];
    let mut cursor = Cursor::new(data);

    let server_session_id = cursor.get_u64();
    let packet_id = cursor.get_u64();
    let socket_type = cursor.get_u8();
    if socket_type != SERVER_SOCKET_TYPE {
        return Err(ProtocolError::InvalidSocketType(SERVER_SOCKET_TYPE, socket_type));
    }
    let timestamp = cursor.get_u64();

    if now_secs.abs_diff(timestamp) > SERVER_PACKET_TIMESTAMP_MAX_DIFF {
        return Err(ProtocolError::InvalidTimestamp(timestamp, now_secs));
    }

    let client_session_id = cursor.get_u64();

    let padding_size = cursor.get_u16() as usize;
    if padding_size > cursor.remaining() {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    cursor.advance(padding_size);

    let pos = cursor.position() as usize;
    let (addr, consumed) = AddressRef::parse(&data[pos..]).map_err(ProtocolError::InvalidAddress)?;

    let control = DecodedControl {
        client_session_id,
        server_session_id,
        packet_id,
        user: None,
    };

    let payload_start = nonce_len + pos + consumed;
    Ok((payload_start..data_end, addr, control))
}

#[cfg(test)]
mod tests {
    use super::*;

    const METHOD: CipherKind = CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305;

    #[test]
    fn unaligned_packets_decrypt_for_aes_and_chacha() {
        let context = Context::new(crate::config::ServerType::Local);
        let key = [7_u8; 32];
        let addr = AddressRef::SocketAddress("127.0.0.1:53".parse().unwrap());
        let mut control = UdpSocketControlData::default();
        control.client_session_id = 123;
        control.server_session_id = 456;
        let now_secs = get_now_timestamp();
        for method in [METHOD, CipherKind::AEAD2022_BLAKE3_AES_256_GCM] {
            let mut encrypted = BytesMut::new();
            encrypt_client_payload_aead_2022_cached(
                &context, method, &key, addr, &control, &[], b"request", &mut encrypted, None, now_secs,
            );
            let mut unaligned = vec![0; encrypted.len() + 8];
            let offset = (1..8).find(|offset| (unaligned.as_ptr() as usize + offset) % 8 != 0).unwrap();
            unaligned[offset..offset + encrypted.len()].copy_from_slice(&encrypted);
            let (range, target, _) = decrypt_client_payload_aead_2022(
                method, &key, &mut unaligned[offset..offset + encrypted.len()], None, None, now_secs,
            ).unwrap();
            assert_eq!(range.len(), 7);
            assert_eq!(target, addr);
            assert_eq!(&unaligned[offset..offset + encrypted.len()][range], b"request");
            encrypted.clear();
            encrypt_server_payload_aead_2022(
                &context, method, &key, addr, &control, b"response", &mut encrypted, None, now_secs,
            );
            unaligned.resize(encrypted.len() + 8, 0);
            let offset = (1..8).find(|offset| (unaligned.as_ptr() as usize + offset) % 8 != 0).unwrap();
            unaligned[offset..offset + encrypted.len()].copy_from_slice(&encrypted);
            let (range, target, _) = decrypt_server_payload_aead_2022_cached(
                method, &key, &mut unaligned[offset..offset + encrypted.len()], None, now_secs,
            ).unwrap();
            assert_eq!(target, addr);
            assert_eq!(&unaligned[offset..offset + encrypted.len()][range], b"response");
        }
    }

    #[test]
    fn cipher_key_depends_on_key_material_not_allocation_address() {
        let first = vec![7_u8; 32];
        let same_contents_different_allocation = first.clone();
        let different = vec![8_u8; 32];

        let cache_key = |key| CipherKey::new(METHOD, *blake3::hash(key).as_bytes(), 42);
        assert_eq!(cache_key(&first[..]), cache_key(&same_contents_different_allocation));
        assert_ne!(cache_key(&first), cache_key(&different));
    }

    #[test]
    fn poisoned_shared_slot_keeps_caching_session_ciphers() {
        use std::{panic::catch_unwind, ptr::eq};

        let method = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
        let key = [9_u8; 32];
        let cache = UdpCipherCache::new(method, &key, &[]);
        let slot = &cache.send;

        assert!(catch_unwind(|| {
            let _guard = slot.lock().unwrap();
            panic!("poison UDP cipher slot");
        }).is_err());

        cache.client(true).slot.with_cipher(method, &key, 1, |_| ());
        let guard = slot.lock().unwrap_or_else(|error| error.into_inner());
        let cached = Arc::clone(&guard.as_ref().unwrap().1);
        drop(guard);

        cache.client(true).slot.with_cipher(method, &key, 1, |cipher| {
            assert!(eq(cipher, Arc::as_ptr(&cached)));
        });
    }

    #[test]
    fn mixed_client_cache_access_reuses_fixed_and_session_ciphers() {
        let key = [9_u8; 32];
        let mut cache = UdpCipherCache::new(METHOD, &key, &[]);
        assert!(std::ptr::eq(cache.client(true).fixed.unwrap(), cache.client(false).fixed.unwrap()));
        assert!(cache.client_mut(false).fixed.is_some());

        let aes = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
        let mut cache = UdpCipherCache::new(aes, &key, &[]);
        cache.client(true).slot.with_cipher(aes, &key, 1, |_| ());
        let first = Arc::clone(&cache.send.get_mut().unwrap().as_ref().unwrap().1);
        cache.client_mut(true).slot.with_cipher(aes, &key, 1, |cipher| {
            assert!(std::ptr::eq(cipher, Arc::as_ptr(&first)));
            assert_eq!(Arc::strong_count(&first), 2);
        });
        cache.client_mut(true).slot.with_cipher(aes, &key, 2, |cipher| {
            assert!(!std::ptr::eq(cipher, Arc::as_ptr(&first)));
        });
        assert_eq!(Arc::strong_count(&first), 1);
    }

    #[test]
    fn fast_path_retains_alternating_server_session_ciphers_and_borrowed_user() {
        use crate::config::ServerUser;

        let method = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
        let key = [5_u8; 32];
        let key_hash = *blake3::hash(&key).as_bytes();

        let mut ptr_a = None;
        let mut ptr_b = None;
        for round in 0..4 {
            with_global_cipher(method, &key, 1001, Some(&key_hash), |c| {
                let p = c as *const UdpCipher;
                if let Some(prev) = ptr_a {
                    assert_eq!(prev, p);
                } else {
                    ptr_a = Some(p);
                }
            });
            with_global_cipher(method, &key, 2002, Some(&key_hash), |c| {
                let p = c as *const UdpCipher;
                if let Some(prev) = ptr_b {
                    assert_eq!(prev, p);
                } else {
                    ptr_b = Some(p);
                }
            });
            if round > 0 {
                FAST_PATH.with_borrow(|fast| {
                    assert_eq!(fast.slots[0].as_ref().unwrap().0.session_id, 2002);
                    assert_eq!(fast.slots[1].as_ref().unwrap().0.session_id, 1001);
                });
            }
        }
        assert_ne!(ptr_a, ptr_b);

        let user = ServerUser::new("alice", vec![9_u8; 32]);
        let mut users = ServerUserManager::new();
        users.add_user(user.clone());
        let context = Context::new(crate::config::ServerType::Server);
        let addr = AddressRef::DomainNameAddress("example.test", 53);
        let mut control = UdpSocketControlData::default();
        control.client_session_id = 77;
        control.packet_id = 3;
        let now_secs = get_now_timestamp();
        let cache = UdpCipherCache::new(method, user.key(), &[Bytes::copy_from_slice(&key)]);
        let mut wire = BytesMut::new();
        encrypt_client_payload_aead_2022_cached(
            &context,
            method,
            user.key(),
            addr,
            &control,
            &[Bytes::copy_from_slice(&key)],
            b"ping",
            &mut wire,
            Some(cache.client(true)),
            now_secs,
        );
        let server_cache = UdpCipherCache::new(method, &key, &[]);
        let (range, parsed_addr, decoded_ctrl) = decrypt_client_payload_aead_2022(
            method,
            &key,
            &mut wire,
            Some(&users),
            Some(&server_cache),
            now_secs,
        )
        .unwrap();
        assert_eq!(parsed_addr, addr);
        assert_eq!(&wire[range], b"ping");
        let borrowed_user = decoded_ctrl.user.expect("authenticated user");
        assert_eq!(borrowed_user.name(), "alice");
        assert_eq!(Arc::strong_count(borrowed_user), 1);
    }
}
