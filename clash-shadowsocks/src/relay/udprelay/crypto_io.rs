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
use std::ops::Range;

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
use super::aead::{decrypt_payload_aead_ref, encrypt_payload_aead};
#[cfg(feature = "aead-cipher-2022")]
use super::aead_2022::{
    ClientCipher, UdpCipherCache, decrypt_client_payload_aead_2022, decrypt_server_payload_aead_2022_cached,
    encrypt_client_payload_aead_2022_cached, encrypt_server_payload_aead_2022,
};
use super::{
    current_unix_timestamp,
    options::{DecodedControl, UdpSocketControlData},
};
#[cfg(feature = "stream-cipher")]
use super::stream::{decrypt_payload_stream_ref, encrypt_payload_stream};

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

/// The decrypted payload range with borrowed address and session control.
pub type DecodedPacketRef<'buf, 'cfg> = (Range<usize>, AddressRef<'buf>, Option<DecodedControl<'cfg>>);

pub(super) fn compact_payload(packet: &mut [u8], (range, addr, control): DecodedPacket)
    -> (usize, Address, Option<UdpSocketControlData>) {
    let len = range.len();
    packet.copy_within(range, 0);
    (len, addr, control)
}

#[inline]
fn owned_decoded((range, addr, control): DecodedPacketRef<'_, '_>) -> DecodedPacket {
    (range, addr.to_owned(), control.map(DecodedControl::to_owned))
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
        current_unix_timestamp(),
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
    now_secs: u64,
    #[cfg(feature = "aead-cipher-2022")]
    client_cipher: Option<ClientCipher<'_>>,
) {
    match method.category() {
        CipherCategory::None => {
            let _ = (context, key, control, identity_keys, now_secs);
            dst.reserve(addr.serialized_len() + payload.len());
            addr.write_to_buf(dst);
            dst.put_slice(payload);
        }
        #[cfg(feature = "stream-cipher")]
        CipherCategory::Stream => {
            let _ = (control, identity_keys, now_secs);
            encrypt_payload_stream(context, method, key, addr, payload, dst)
        }
        #[cfg(feature = "aead-cipher")]
        CipherCategory::Aead => {
            let _ = (control, identity_keys, now_secs);
            encrypt_payload_aead(context, method, key, addr, payload, dst)
        }
        #[cfg(feature = "aead-cipher-2022")]
        CipherCategory::Aead2022 => {
            encrypt_client_payload_aead_2022_cached(
                context, method, key, addr, control, identity_keys, payload, dst, client_cipher, now_secs,
            )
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
    encrypt_server_payload_ref(context, method, key, addr.as_ref(), control, payload, dst, current_unix_timestamp());
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encrypt_server_payload_ref(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    addr: AddressRef<'_>,
    control: &UdpSocketControlData,
    payload: &[u8],
    dst: &mut BytesMut,
    now_secs: u64,
) {
    match method.category() {
        CipherCategory::None => {
            let _ = (context, key, control, now_secs);
            dst.reserve(addr.serialized_len() + payload.len());
            addr.write_to_buf(dst);
            dst.put_slice(payload);
        }
        #[cfg(feature = "stream-cipher")]
        CipherCategory::Stream => {
            let _ = (control, now_secs);
            encrypt_payload_stream(context, method, key, addr, payload, dst)
        }
        #[cfg(feature = "aead-cipher")]
        CipherCategory::Aead => {
            let _ = (control, now_secs);
            encrypt_payload_aead(context, method, key, addr, payload, dst)
        }
        #[cfg(feature = "aead-cipher-2022")]
        CipherCategory::Aead2022 => {
            encrypt_server_payload_aead_2022(context, method, key, addr, control, payload, dst, None, now_secs)
        }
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
    let decoded = decrypt_client_payload_range_ref(
        context, method, key, payload, user_manager, current_unix_timestamp(),
        #[cfg(feature = "aead-cipher-2022")]
        None,
    ).map(owned_decoded)?;
    Ok(compact_payload(payload, decoded))
}

pub(super) fn decrypt_client_payload_range_ref<'buf, 'u>(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    payload: &'buf mut [u8],
    user_manager: Option<&'u ServerUserManager>,
    now_secs: u64,
    #[cfg(feature = "aead-cipher-2022")]
    server_cache: Option<&UdpCipherCache>,
) -> ProtocolResult<DecodedPacketRef<'buf, 'u>> {
    match method.category() {
        CipherCategory::None => {
            let _ = (context, key, user_manager, now_secs);
            let (address, pos) = AddressRef::parse(payload).map_err(ProtocolError::InvalidAddress)?;
            Ok((pos..payload.len(), address, None))
        }
        #[cfg(feature = "stream-cipher")]
        CipherCategory::Stream => {
            let _ = (user_manager, now_secs);
            decrypt_payload_stream_ref(context, method, key, payload)
                .map(|(n, a)| (n, a, None))
                .map_err(Into::into)
        }
        #[cfg(feature = "aead-cipher")]
        CipherCategory::Aead => {
            let _ = (user_manager, now_secs);
            decrypt_payload_aead_ref(context, method, key, payload)
                .map(|(n, a)| (n, a, None))
                .map_err(Into::into)
        }
        #[cfg(feature = "aead-cipher-2022")]
        CipherCategory::Aead2022 => {
            let _ = context;
            decrypt_client_payload_aead_2022(method, key, payload, user_manager, server_cache, now_secs)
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
    let decoded = decrypt_server_payload_range_ref(
        context, method, key, payload, current_unix_timestamp(),
        #[cfg(feature = "aead-cipher-2022")]
        cipher_cache.map(|cache| cache.client(false)),
    ).map(owned_decoded)?;
    Ok(compact_payload(payload, decoded))
}

pub(super) fn decrypt_server_payload_range_ref<'buf>(
    context: &Context,
    method: CipherKind,
    key: &[u8],
    payload: &'buf mut [u8],
    now_secs: u64,
    #[cfg(feature = "aead-cipher-2022")]
    client_cipher: Option<ClientCipher<'_>>,
) -> ProtocolResult<DecodedPacketRef<'buf, 'static>> {
    match method.category() {
        CipherCategory::None => {
            let _ = (context, key, now_secs);
            let (address, pos) = AddressRef::parse(payload).map_err(ProtocolError::InvalidAddress)?;
            Ok((pos..payload.len(), address, None))
        }
        #[cfg(feature = "stream-cipher")]
        CipherCategory::Stream => {
            let _ = now_secs;
            decrypt_payload_stream_ref(context, method, key, payload)
                .map(|(n, a)| (n, a, None))
                .map_err(Into::into)
        }
        #[cfg(feature = "aead-cipher")]
        CipherCategory::Aead => {
            let _ = now_secs;
            decrypt_payload_aead_ref(context, method, key, payload)
                .map(|(n, a)| (n, a, None))
                .map_err(Into::into)
        }
        #[cfg(feature = "aead-cipher-2022")]
        CipherCategory::Aead2022 => {
            let _ = context;
            decrypt_server_payload_aead_2022_cached(method, key, payload, client_cipher, now_secs)
                .map(|(range, addr, control)| (range, addr, Some(control)))
                .map_err(Into::into)
        }
    }
}
