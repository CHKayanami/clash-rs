//! Crypto protocol for ShadowSocks UDP
//!
//! Payload with stream cipher
//! ```plain
//! +-------+----------+
//! |  IV   | Payload  |
//! +-------+----------+
//! | Fixed | Variable |
//! +-------+----------+
//! ```
//!
//! Payload with AEAD cipher
//!
//! ```plain
//! UDP (after encryption, *ciphertext*)
//! +--------+-----------+-----------+
//! | NONCE  |  *Data*   |  Data_TAG |
//! +--------+-----------+-----------+
//! | Fixed  | Variable  |   Fixed   |
//! +--------+-----------+-----------+
//! ```
use std::{io::Cursor, ops::Range};

use bytes::{BufMut, Bytes, BytesMut};

use crate::{
    config::ServerUserManager,
    context::Context,
    crypto::{CipherCategory, CipherKind},
    relay::{
        AddressRef,
        socks5::{Address, Error as Socks5Error},
    },
};

#[cfg(feature = "aead-cipher")]
use super::aead::{decrypt_payload_aead, encrypt_payload_aead};
#[cfg(feature = "aead-cipher-2022")]
use super::aead_2022::{
    ClientCipher, UdpCipherCache, decrypt_client_payload_aead_2022, decrypt_server_payload_aead_2022_cached,
    encrypt_client_payload_aead_2022_cached, encrypt_server_payload_aead_2022,
};
use super::options::UdpSocketControlData;
#[cfg(feature = "stream-cipher")]
use super::stream::{decrypt_payload_stream, encrypt_payload_stream};

/// UDP shadowsocks protocol errors
#[derive(thiserror::Error, Debug)]
pub enum ProtocolError {
    #[error("invalid address in packet, {0}")]
    InvalidAddress(Socks5Error),
    #[cfg(feature = "stream-cipher")]
    #[error(transparent)]
    StreamError(#[from] super::stream::ProtocolError),
    #[cfg(feature = "aead-cipher")]
    #[error(transparent)]
    AeadError(#[from] super::aead::ProtocolError),
    #[cfg(feature = "aead-cipher-2022")]
    #[error(transparent)]
    Aead2022Error(#[from] super::aead_2022::ProtocolError),
    #[cfg(feature = "aead-cipher-2022")]
    #[error("replayed or out-of-window UDP packet")]
    UdpReplay,
    #[cfg(feature = "aead-cipher-2022")]
    #[error("UDP response belongs to an unknown client session")]
    UnknownClientSession,
    #[cfg(feature = "aead-cipher-2022")]
    #[error("too many active UDP sessions")]
    TooManyUdpSessions,
    #[cfg(feature = "aead-cipher-2022")]
    #[error("UDP replay state lock is poisoned")]
    ReplayStatePoisoned,
}

/// UDP shadowsocks protocol errors
pub type ProtocolResult<T> = Result<T, ProtocolError>;

/// The decrypted payload range within the packet, its address and session control.
pub type DecodedPacket = (Range<usize>, Address, Option<UdpSocketControlData>);

pub(super) fn compact_payload(packet: &mut [u8], (range, addr, control): DecodedPacket)
    -> (usize, Address, Option<UdpSocketControlData>) {
    let len = range.len();
    packet.copy_within(range, 0);
    (len, addr, control)
}

/// Encrypt `Client -> Server` payload into ShadowSocks UDP encrypted packet
#[allow(clippy::too_many_arguments)]
pub fn encrypt_client_payload(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    addr: &Address,
    control: &UdpSocketControlData,
    identity_keys: &[Bytes],
    payload: &[u8],
    dst: &mut BytesMut,
) {
    #[cfg(feature = "aead-cipher-2022")]
    encrypt_client_payload_cached(context, method, key, addr, control, identity_keys, payload, dst, None);

    #[cfg(not(feature = "aead-cipher-2022"))]
    encrypt_client_payload_cached(context, method, key, addr, control, identity_keys, payload, dst);
}

/// Encrypt `Client -> Server` payload into ShadowSocks UDP encrypted packet with optional per-socket cipher cache
#[allow(clippy::too_many_arguments)]
pub fn encrypt_client_payload_cached(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    addr: &Address,
    control: &UdpSocketControlData,
    identity_keys: &[Bytes],
    payload: &[u8],
    dst: &mut BytesMut,
    #[cfg(feature = "aead-cipher-2022")]
    cipher_cache: Option<&UdpCipherCache>,
) {
    encrypt_client_payload_impl(
        context, method, key, addr.as_ref(), control, identity_keys, payload, dst,
        #[cfg(feature = "aead-cipher-2022")]
        cipher_cache.map(|cache| cache.client(true)),
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encrypt_client_payload_impl(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    addr: AddressRef<'_>,
    control: &UdpSocketControlData,
    identity_keys: &[Bytes],
    payload: &[u8],
    dst: &mut BytesMut,
    #[cfg(feature = "aead-cipher-2022")]
    client_cipher: Option<ClientCipher<'_>>,
) {
    match method.category() {
        CipherCategory::None => {
            let _ = context;
            let _ = key;
            let _ = control;
            let _ = identity_keys;
            dst.reserve(addr.serialized_len() + payload.len());
            addr.write_to_buf(dst);
            dst.put_slice(payload);
        }
        #[cfg(feature = "stream-cipher")]
        CipherCategory::Stream => {
            let _ = control;
            let _ = identity_keys;
            encrypt_payload_stream(context, method, key, addr, payload, dst)
        }
        #[cfg(feature = "aead-cipher")]
        CipherCategory::Aead => {
            let _ = control;
            let _ = identity_keys;
            encrypt_payload_aead(context, method, key, addr, payload, dst)
        }
        #[cfg(feature = "aead-cipher-2022")]
        CipherCategory::Aead2022 => {
            encrypt_client_payload_aead_2022_cached(context, method, key, addr, control, identity_keys, payload, dst, client_cipher)
        }
    }
}

/// Encrypt `Server -> Client` payload into ShadowSocks UDP encrypted packet
pub fn encrypt_server_payload(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    addr: &Address,
    control: &UdpSocketControlData,
    payload: &[u8],
    dst: &mut BytesMut,
) {
    encrypt_server_payload_ref(context, method, key, addr.as_ref(), control, payload, dst);
}

pub(super) fn encrypt_server_payload_ref(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    addr: AddressRef<'_>,
    control: &UdpSocketControlData,
    payload: &[u8],
    dst: &mut BytesMut,
) {
    match method.category() {
        CipherCategory::None => {
            let _ = context;
            let _ = key;
            let _ = control;
            dst.reserve(addr.serialized_len() + payload.len());
            addr.write_to_buf(dst);
            dst.put_slice(payload);
        }
        #[cfg(feature = "stream-cipher")]
        CipherCategory::Stream => {
            let _ = control;
            encrypt_payload_stream(context, method, key, addr, payload, dst)
        }
        #[cfg(feature = "aead-cipher")]
        CipherCategory::Aead => {
            let _ = control;
            encrypt_payload_aead(context, method, key, addr, payload, dst)
        }
        #[cfg(feature = "aead-cipher-2022")]
        CipherCategory::Aead2022 => encrypt_server_payload_aead_2022(context, method, key, addr, control, payload, dst, None),
    }
}

/// Decrypt `Client -> Server` payload from ShadowSocks UDP encrypted packet
pub fn decrypt_client_payload(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    payload: &mut [u8],
    user_manager: Option<&ServerUserManager>,
) -> ProtocolResult<(usize, Address, Option<UdpSocketControlData>)> {
    let decoded = decrypt_client_payload_range(
        context, method, key, payload, user_manager,
        #[cfg(feature = "aead-cipher-2022")]
        None,
    )?;
    Ok(compact_payload(payload, decoded))
}

pub(super) fn decrypt_client_payload_range(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    payload: &mut [u8],
    user_manager: Option<&ServerUserManager>,
    #[cfg(feature = "aead-cipher-2022")]
    server_cache: Option<&UdpCipherCache>,
) -> ProtocolResult<DecodedPacket> {
    match method.category() {
        CipherCategory::None => {
            let _ = context;
            let _ = key;
            let _ = user_manager;
            let mut cur = Cursor::new(payload);
            match Address::read_cursor(&mut cur) {
                Ok(address) => {
                    let pos = cur.position() as usize;
                    Ok((pos..cur.get_ref().len(), address, None))
                }
                Err(err) => Err(ProtocolError::InvalidAddress(err)),
            }
        }
        #[cfg(feature = "stream-cipher")]
        CipherCategory::Stream => {
            let _ = user_manager;
            decrypt_payload_stream(context, method, key, payload)
                .map(|(n, a)| (n, a, None))
                .map_err(Into::into)
        }
        #[cfg(feature = "aead-cipher")]
        CipherCategory::Aead => {
            let _ = user_manager;
            decrypt_payload_aead(context, method, key, payload)
                .map(|(n, a)| (n, a, None))
                .map_err(Into::into)
        }
        #[cfg(feature = "aead-cipher-2022")]
        CipherCategory::Aead2022 => {
            let _ = context;
            decrypt_client_payload_aead_2022(method, key, payload, user_manager, server_cache)
                .map(|(range, addr, control)| (range, addr, Some(control)))
                .map_err(Into::into)
        }
    }
}

/// Decrypt `Server -> Client` payload from ShadowSocks UDP encrypted packet
pub fn decrypt_server_payload(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    payload: &mut [u8],
) -> ProtocolResult<(usize, Address, Option<UdpSocketControlData>)> {
    #[cfg(feature = "aead-cipher-2022")]
    return decrypt_server_payload_cached(context, method, key, payload, None);

    #[cfg(not(feature = "aead-cipher-2022"))]
    return decrypt_server_payload_cached(context, method, key, payload);
}

/// Decrypt `Server -> Client` payload from ShadowSocks UDP encrypted packet with optional per-socket cipher cache
pub fn decrypt_server_payload_cached(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    payload: &mut [u8],
    #[cfg(feature = "aead-cipher-2022")]
    cipher_cache: Option<&UdpCipherCache>,
) -> ProtocolResult<(usize, Address, Option<UdpSocketControlData>)> {
    let decoded = decrypt_server_payload_range(
        context, method, key, payload,
        #[cfg(feature = "aead-cipher-2022")]
        cipher_cache.map(|cache| cache.client(false)),
    )?;
    Ok(compact_payload(payload, decoded))
}

pub(super) fn decrypt_server_payload_range(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    payload: &mut [u8],
    #[cfg(feature = "aead-cipher-2022")]
    client_cipher: Option<ClientCipher<'_>>,
) -> ProtocolResult<DecodedPacket> {
    match method.category() {
        CipherCategory::None => {
            let _ = context;
            let _ = key;

            let mut cur = Cursor::new(payload);
            match Address::read_cursor(&mut cur) {
                Ok(address) => {
                    let pos = cur.position() as usize;
                    Ok((pos..cur.get_ref().len(), address, None))
                }
                Err(err) => Err(ProtocolError::InvalidAddress(err)),
            }
        }
        #[cfg(feature = "stream-cipher")]
        CipherCategory::Stream => decrypt_payload_stream(context, method, key, payload)
            .map(|(n, a)| (n, a, None))
            .map_err(Into::into),
        #[cfg(feature = "aead-cipher")]
        CipherCategory::Aead => decrypt_payload_aead(context, method, key, payload)
            .map(|(n, a)| (n, a, None))
            .map_err(Into::into),
        #[cfg(feature = "aead-cipher-2022")]
        CipherCategory::Aead2022 => {
            let _ = context;
            decrypt_server_payload_aead_2022_cached(method, key, payload, client_cipher)
                .map(|(range, addr, control)| (range, addr, Some(control)))
                .map_err(Into::into)
        }
    }
}
