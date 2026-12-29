//! Shadowsocks service context

use std::sync::Arc;
#[cfg(feature = "aead-cipher-2022")]
use std::io;

#[cfg(feature = "aead-cipher-2022")]
use crate::security::replay::ReplayProtector;

/// Service context
#[derive(Debug, Default)]
pub struct Context {
    #[cfg(feature = "aead-cipher-2022")]
    replay_protector: ReplayProtector,
}

/// `Context` for sharing between services
pub type SharedContext = Arc<Context>;

impl Context {
    pub fn new_shared() -> SharedContext {
        SharedContext::default()
    }

    #[cfg(any(
        feature = "stream-cipher",
        feature = "aead-cipher",
        feature = "aead-cipher-2022",
    ))]
    pub(crate) fn generate_nonce(&self, nonce: &mut [u8]) {
        use crate::crypto::utils::random_iv_or_salt;

        // Outgoing salts are random and are not stored in the replay cache.
        if !nonce.is_empty() {
            random_iv_or_salt(nonce);
        }
    }

    #[cfg(feature = "aead-cipher-2022")]
    pub(crate) fn check_nonce_replay(&self, nonce: &[u8]) -> io::Result<()> {
        self.replay_protector.check_nonce_and_set(nonce)
    }
}
