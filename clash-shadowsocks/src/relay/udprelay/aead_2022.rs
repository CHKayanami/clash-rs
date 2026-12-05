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
    sync::{Arc, LazyLock},
    time::SystemTime,
};

use aes::{
    Aes128, Aes256, Block,
    cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit},
};
use byte_string::ByteStr;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use log::trace;
use quick_cache::sync::Cache;

use crate::{
    config::{ServerUser, ServerUserManager, method_support_eih},
    context::Context,
    crypto::{CipherKind, v2::udp::UdpCipher},
    relay::{
        get_aead_2022_padding_size, write_aead_2022_padding,
        socks5::{Address, Error as Socks5Error},
    },
};

use super::options::UdpSocketControlData;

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
    fn new(method: CipherKind, key: &[u8], session_id: u64) -> Self {
        Self {
            method,
            key_hash: *blake3::hash(key).as_bytes(),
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

#[derive(Clone)]
pub(crate) enum AesHeaderCipher {
    Aes128(Aes128),
    Aes256(Aes256),
}

impl AesHeaderCipher {
    pub(crate) fn new(method: CipherKind, key: &[u8]) -> Self {
        match method {
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM => {
                Self::Aes128(Aes128::new_from_slice(key).expect("AES-128 key length"))
            }
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM => {
                Self::Aes256(Aes256::new_from_slice(key).expect("AES-256 key length"))
            }
            _ => unreachable!("{} does not use an AES UDP header", method),
        }
    }

    fn encrypt(&self, data: &mut [u8]) {
        let block = <&mut Block>::try_from(data).expect("fixed UDP header block");
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(block),
            Self::Aes256(cipher) => cipher.encrypt_block(block),
        }
    }

    fn decrypt(&self, data: &mut [u8]) {
        let block = <&mut Block>::try_from(data).expect("fixed UDP header block");
        match self {
            Self::Aes128(cipher) => cipher.decrypt_block(block),
            Self::Aes256(cipher) => cipher.decrypt_block(block),
        }
    }
}

struct UdpIdentity {
    cipher: AesHeaderCipher,
    next_key_hash: [u8; 16],
}

struct PreparedUdpAes {
    header: AesHeaderCipher,
    identities: Vec<UdpIdentity>,
}

impl PreparedUdpAes {
    fn new(method: CipherKind, key: &[u8], identity_keys: &[Bytes]) -> Self {
        let identities = identity_keys.iter()
            .zip(identity_keys.iter().map(Bytes::as_ref).skip(1).chain([key]))
            .map(|(identity_key, next_key)| UdpIdentity {
                cipher: AesHeaderCipher::new(method, identity_key),
                next_key_hash: blake3::hash(next_key).as_bytes()[..16].try_into()
                    .expect("fixed identity hash"),
            })
            .collect();

        Self { header: AesHeaderCipher::new(method, key), identities }
    }

    fn request_header(&self) -> &AesHeaderCipher {
        self.identities.first().map_or(&self.header, |identity| &identity.cipher)
    }
}

/// Per-socket / Per-outbound cache for AEAD 2022 UdpCipher
#[derive(Default)]
pub struct UdpCipherCache {
    aes: Option<Box<PreparedUdpAes>>,
    send: std::sync::Mutex<Option<(u64, Arc<UdpCipher>)>>,
    recv: std::sync::Mutex<Option<(u64, Arc<UdpCipher>)>>,
}

impl std::fmt::Debug for UdpCipherCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpCipherCache").finish()
    }
}

impl UdpCipherCache {
    pub(super) fn new(method: CipherKind, key: &[u8], identity_keys: &[Bytes]) -> Self {
        Self {
            aes: method_support_eih(method)
                .then(|| Box::new(PreparedUdpAes::new(method, key, identity_keys))),
            ..Self::default()
        }
    }

    pub(super) fn aes_header(&self) -> Option<&AesHeaderCipher> {
        self.aes.as_deref().map(|aes| &aes.header)
    }

    #[inline]
    pub fn get_or_create(&self, is_send: bool, method: CipherKind, key: &[u8], session_id: u64) -> Arc<UdpCipher> {
        let session_id = cache_session_id(method, session_id);
        let slot = if is_send { &self.send } else { &self.recv };
        {
            if let Ok(guard) = slot.lock()
                && let Some((s_id, ref cipher)) = *guard
                && s_id == session_id
            {
                return cipher.clone();
            }
        }
        // A ProxySocket owns this cache and its method/key never change. Avoid
        // the global multi-session cache on a local one-slot cache miss.
        let cipher = Arc::new(UdpCipher::new(method, key, session_id));
        if let Ok(mut guard) = slot.lock() {
            *guard = Some((session_id, cipher.clone()));
        }
        cipher
    }
}

static CIPHER_CACHE: LazyLock<Cache<CipherKey, Arc<UdpCipher>>> = LazyLock::new(|| {
    Cache::new(CIPHER_CACHE_LIMIT)
});

thread_local! {
    static FAST_PATH: RefCell<Option<(CipherKey, Arc<UdpCipher>)>> = const { RefCell::new(None) };
}

#[inline]
pub fn get_now_timestamp() -> u64 {
    match SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        Ok(n) => n.as_secs(),
        Err(_) => panic!("SystemTime::now() is before UNIX Epoch!"),
    }
}

fn get_cipher(method: CipherKind, key: &[u8], session_id: u64) -> Arc<UdpCipher> {
    let cache_key = CipherKey::new(method, key, session_id);

    FAST_PATH.with(|fast| {
        let mut fast = fast.borrow_mut();

        if let Some((ref k, ref cipher)) = *fast
            && *k == cache_key
        {
            return cipher.clone();
        }

        let cipher = CIPHER_CACHE
            .get_or_insert_with(&cache_key, || Ok::<_, std::convert::Infallible>(Arc::new(UdpCipher::new(method, key, session_id))))
            .unwrap();
        *fast = Some((cache_key, cipher.clone()));
        cipher
    })
}

fn encrypt_message(
    method: CipherKind,
    key: &[u8],
    packet: &mut [u8],
    session_id: u64,
    eih_len: usize,
    aes_header: Option<&AesHeaderCipher>,
    cipher_cache: Option<&UdpCipherCache>,
) {
    let cipher = match cipher_cache {
        Some(cache) => cache.get_or_create(true, method, key, session_id),
        None => get_cipher(method, key, session_id),
    };
    if let Some(aes_header) = aes_header {
        let (header, message) = packet.split_at_mut(16);
        cipher.encrypt_packet(&header[4..], &mut message[eih_len..]);
        aes_header.encrypt(header);
    } else {
        let (nonce, message) = packet.split_at_mut(get_nonce_len(method));
        cipher.encrypt_packet(nonce, message);
    }
}

fn decrypt_message(
    method: CipherKind,
    key: &[u8],
    packet: &mut [u8],
    user_manager: Option<&ServerUserManager>,
    aes_header: Option<&AesHeaderCipher>,
    cipher_cache: Option<&UdpCipherCache>,
) -> ProtocolResult<Option<Arc<ServerUser>>> {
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
            Some(user_manager.clone_user_by_hash(eih).ok_or_else(|| {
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
    let payload_key = user.as_ref().map_or(key, |user| user.key());
    let cipher = match cipher_cache {
        Some(cache) => cache.get_or_create(false, method, payload_key, session_id),
        None => get_cipher(method, payload_key, session_id),
    };
    if !cipher.decrypt_packet(nonce, message) {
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
pub fn encrypt_client_payload_aead_2022_cached(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    addr: &Address,
    control: &UdpSocketControlData,
    identity_keys: &[Bytes],
    payload: &[u8],
    dst: &mut BytesMut,
    cipher_cache: Option<&UdpCipherCache>,
) {
    let padding_size = get_aead_2022_padding_size(payload);
    let nonce_size = get_nonce_len(method);
    let fallback;
    let aes = if let Some(prepared) = cipher_cache.and_then(|cache| cache.aes.as_deref()) {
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
    dst.put_u64(get_now_timestamp());
    dst.put_u16(padding_size as u16);
    write_aead_2022_padding(dst, padding_size);
    addr.write_to_buf(dst);
    dst.put_slice(payload);

    dst.resize(dst.len() + method.tag_len(), 0);
    encrypt_message(method, key, &mut dst[start..], control.client_session_id,
        eih_size, aes.map(PreparedUdpAes::request_header), cipher_cache);
}

/// Decrypt `Client -> Server` UDP AEAD protocol packet
pub(super) fn decrypt_client_payload_aead_2022(
    method: CipherKind,
    key: &[u8],
    payload: &mut [u8],
    user_manager: Option<&ServerUserManager>,
    aes_header: Option<&AesHeaderCipher>,
) -> ProtocolResult<(Range<usize>, Address, UdpSocketControlData)> {
    let nonce_len = get_nonce_len(method);
    let tag_len = method.tag_len();
    let require_eih = method_support_eih(method) && user_manager.is_some();
    let eih_len = if require_eih { 16 } else { 0 };

    let header_len = nonce_len + tag_len + 8 + 8 + eih_len + 1 + 8 + 2;
    if payload.len() < header_len {
        return Err(ProtocolError::PacketTooShort(header_len, payload.len()));
    }

    let user = decrypt_message(method, key, payload, user_manager, aes_header, None)?;

    let data = &payload[nonce_len..payload.len() - tag_len];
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

    let now = get_now_timestamp();
    if now.abs_diff(timestamp) > SERVER_PACKET_TIMESTAMP_MAX_DIFF {
        return Err(ProtocolError::InvalidTimestamp(timestamp, now));
    }

    let padding_size = cursor.get_u16() as usize;
    if padding_size > cursor.remaining() {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    cursor.advance(padding_size);

    let control = UdpSocketControlData {
        client_session_id,
        server_session_id: 0,
        packet_id,
        user,
    };

    let addr = match Address::read_cursor(&mut cursor) {
        Ok(a) => a,
        Err(err) => return Err(ProtocolError::InvalidAddress(err)),
    };

    let payload_start = nonce_len + cursor.position() as usize;
    Ok((payload_start..payload.len() - tag_len, addr, control))
}

/// Encrypt `Server -> Client` UDP AEAD protocol packet
pub(super) fn encrypt_server_payload_aead_2022(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    addr: &Address,
    control: &UdpSocketControlData,
    payload: &[u8],
    dst: &mut BytesMut,
    aes_header: Option<&AesHeaderCipher>,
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
    dst.put_u64(get_now_timestamp());
    dst.put_u64(control.client_session_id);
    dst.put_u16(padding_size as u16);
    write_aead_2022_padding(dst, padding_size);
    addr.write_to_buf(dst);
    dst.put_slice(payload);

    let fallback;
    let aes_header = if aes_header.is_none() && method_support_eih(method) {
        fallback = AesHeaderCipher::new(method, key);
        Some(&fallback)
    } else {
        aes_header
    };
    dst.resize(dst.len() + method.tag_len(), 0);
    encrypt_message(method, key, &mut dst[start..], control.server_session_id, 0, aes_header, None);
}

/// Decrypt `Server -> Client` UDP AEAD protocol packet with optional per-socket cipher cache
pub fn decrypt_server_payload_aead_2022_cached(
    method: CipherKind,
    key: &[u8],
    payload: &mut [u8],
    cipher_cache: Option<&UdpCipherCache>,
) -> ProtocolResult<(Range<usize>, Address, UdpSocketControlData)> {
    let nonce_len = get_nonce_len(method);
    let tag_len = method.tag_len();
    let header_len = nonce_len + tag_len + 8 + 8 + 1 + 8 + 8 + 2;
    if payload.len() < header_len {
        return Err(ProtocolError::PacketTooShort(header_len, payload.len()));
    }

    let user = decrypt_message(method, key, payload, None,
        cipher_cache.and_then(UdpCipherCache::aes_header), cipher_cache)?;
    debug_assert!(user.is_none(), "server respond packet shouldn't have EIH");

    let data = &payload[nonce_len..payload.len() - tag_len];
    let mut cursor = Cursor::new(data);

    let server_session_id = cursor.get_u64();
    let packet_id = cursor.get_u64();
    let socket_type = cursor.get_u8();
    if socket_type != SERVER_SOCKET_TYPE {
        return Err(ProtocolError::InvalidSocketType(SERVER_SOCKET_TYPE, socket_type));
    }
    let timestamp = cursor.get_u64();

    let now = get_now_timestamp();
    if now.abs_diff(timestamp) > SERVER_PACKET_TIMESTAMP_MAX_DIFF {
        return Err(ProtocolError::InvalidTimestamp(timestamp, now));
    }

    let client_session_id = cursor.get_u64();

    let padding_size = cursor.get_u16() as usize;
    if padding_size > cursor.remaining() {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    cursor.advance(padding_size);

    let control = UdpSocketControlData {
        client_session_id,
        server_session_id,
        packet_id,
        user: None,
    };

    let addr = match Address::read_cursor(&mut cursor) {
        Ok(a) => a,
        Err(err) => return Err(ProtocolError::InvalidAddress(err)),
    };

    let payload_start = nonce_len + cursor.position() as usize;
    Ok((payload_start..payload.len() - tag_len, addr, control))
}

#[cfg(test)]
mod tests {
    use super::*;

    const METHOD: CipherKind = CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305;

    #[test]
    fn unaligned_packets_decrypt_for_aes_and_chacha() {
        let context = Context::new(crate::config::ServerType::Local);
        let key = [7_u8; 32];
        let addr = Address::SocketAddress("127.0.0.1:53".parse().unwrap());
        let mut control = UdpSocketControlData::default();
        control.client_session_id = 123;
        control.server_session_id = 456;
        for method in [METHOD, CipherKind::AEAD2022_BLAKE3_AES_256_GCM] {
            let mut encrypted = BytesMut::new();
            encrypt_client_payload_aead_2022_cached(
                &context, method, &key, &addr, &control, &[], b"request", &mut encrypted, None,
            );
            let mut unaligned = vec![0; encrypted.len() + 8];
            let offset = (1..8).find(|offset| (unaligned.as_ptr() as usize + offset) % 8 != 0).unwrap();
            unaligned[offset..offset + encrypted.len()].copy_from_slice(&encrypted);
            let (range, target, _) = decrypt_client_payload_aead_2022(method, &key, &mut unaligned[offset..offset + encrypted.len()], None, None).unwrap();
            assert_eq!(range.len(), 7);
            assert_eq!(target, addr);
            assert_eq!(&unaligned[offset..offset + encrypted.len()][range], b"request");
            encrypted.clear();
            encrypt_server_payload_aead_2022(&context, method, &key, &addr, &control, b"response", &mut encrypted, None);
            unaligned.resize(encrypted.len() + 8, 0);
            let offset = (1..8).find(|offset| (unaligned.as_ptr() as usize + offset) % 8 != 0).unwrap();
            unaligned[offset..offset + encrypted.len()].copy_from_slice(&encrypted);
            let (range, target, _) = decrypt_server_payload_aead_2022_cached(method, &key, &mut unaligned[offset..offset + encrypted.len()], None).unwrap();
            assert_eq!(target, addr);
            assert_eq!(&unaligned[offset..offset + encrypted.len()][range], b"response");
        }
    }

    #[test]
    fn cipher_key_depends_on_key_material_not_allocation_address() {
        let first = vec![7_u8; 32];
        let same_contents_different_allocation = first.clone();
        let different = vec![8_u8; 32];

        let first_key = CipherKey::new(METHOD, &first, 42);
        assert_eq!(first_key, CipherKey::new(METHOD, &same_contents_different_allocation, 42));
        assert_ne!(first_key, CipherKey::new(METHOD, &different, 42));
    }

    #[test]
    fn chacha_cache_reuses_cipher_across_sessions() {
        let cache = UdpCipherCache::default();
        let key = [9_u8; 32];

        let first = cache.get_or_create(true, METHOD, &key, 1);
        let reused = cache.get_or_create(true, METHOD, &key, 1);
        let next_session = cache.get_or_create(true, METHOD, &key, 2);

        assert!(Arc::ptr_eq(&first, &reused));
        assert!(Arc::ptr_eq(&first, &next_session));
        let aes = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
        let first = cache.get_or_create(false, aes, &key, 1);
        let next = cache.get_or_create(false, aes, &key, 2);
        assert!(!Arc::ptr_eq(&first, &next));
    }
}
