use std::{
    collections::{HashSet, VecDeque},
    fmt, io,
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::small_bytes::SmallBytes;

const CAPACITY: usize = 16_384;
const RETENTION: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct ReplayProtector(Mutex<NonceSet>);

impl fmt::Debug for ReplayProtector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplayProtector").finish_non_exhaustive()
    }
}

#[derive(Default)]
struct NonceSet {
    salts: HashSet<SmallBytes>,
    expiry: VecDeque<(Instant, SmallBytes)>,
}

impl ReplayProtector {
    pub fn check_nonce_and_set(&self, nonce: &[u8]) -> io::Result<()> {
        self.0.lock().expect("nonce cache lock poisoned")
            .insert(nonce, Instant::now(), CAPACITY)
    }
}

impl NonceSet {
    fn insert(&mut self, nonce: &[u8], now: Instant, capacity: usize) -> io::Result<()> {
        while self.expiry.front().is_some_and(|(expiry, _)| *expiry <= now) {
            let (_, salt) = self.expiry.pop_front().expect("expired salt");
            self.salts.remove(&salt);
        }
        if self.salts.contains(nonce) {
            return Err(io::Error::other("detected repeated nonce (iv/salt)"));
        }
        if self.salts.len() >= capacity {
            return Err(io::Error::other("nonce replay cache capacity exhausted"));
        }
        let salt = SmallBytes::from_slice(nonce);
        self.salts.insert(salt.clone());
        self.expiry.push_back((now + RETENTION, salt));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturation_preserves_live_salts_until_retention_expires() {
        let mut set = NonceSet::default();
        let now = Instant::now();
        assert!(set.insert(b"first", now, 2).is_ok());
        assert!(set.insert(b"second", now, 2).is_ok());
        assert!(set.insert(b"third", now + RETENTION / 2, 2).is_err());
        assert!(set.insert(b"first", now + RETENTION / 2, 2).is_err());
        assert!(set.insert(b"third", now + RETENTION, 2).is_ok());
        assert!(set.insert(b"first", now + RETENTION, 2).is_ok());
    }
}
