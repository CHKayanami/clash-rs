use parking_lot::Mutex;

/// Process-wide reservation bitmap for local ephemeral/preferred source ports.
/// Prevents two ECMP targets (or a probe and a live connection) inside this
/// process from binding the same `(family, local_port)` simultaneously across
/// Linux, macOS, and Windows.
#[derive(Debug)]
pub struct LocalPortGuard {
    v4: Mutex<[u64; 1024]>,
    v6: Mutex<[u64; 1024]>,
}

impl Default for LocalPortGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalPortGuard {
    pub fn new() -> Self {
        Self {
            v4: Mutex::new([0u64; 1024]),
            v6: Mutex::new([0u64; 1024]),
        }
    }

    #[inline]
    fn table(&self, is_v6: bool) -> &Mutex<[u64; 1024]> {
        if is_v6 { &self.v6 } else { &self.v4 }
    }

    pub fn try_acquire(&self, is_v6: bool, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        let mut bits = self.table(is_v6).lock();
        let word = usize::from(port >> 6);
        let mask = 1u64 << (port & 63);
        if (bits[word] & mask) != 0 {
            return false;
        }
        bits[word] |= mask;
        true
    }

    pub fn release(&self, is_v6: bool, port: u16) {
        if port == 0 {
            return;
        }
        let mut bits = self.table(is_v6).lock();
        let word = usize::from(port >> 6);
        let mask = 1u64 << (port & 63);
        bits[word] &= !mask;
    }

    pub fn is_busy(&self, is_v6: bool, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        let bits = self.table(is_v6).lock();
        let word = usize::from(port >> 6);
        let mask = 1u64 << (port & 63);
        (bits[word] & mask) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::LocalPortGuard;

    #[test]
    fn guard_isolates_v4_and_v6_and_prevents_double_acquire() {
        let guard = LocalPortGuard::new();
        assert!(guard.try_acquire(false, 61001));
        assert!(!guard.try_acquire(false, 61001));
        assert!(guard.try_acquire(true, 61001));
        assert!(guard.is_busy(false, 61001));
        assert!(guard.is_busy(true, 61001));

        guard.release(false, 61001);
        assert!(!guard.is_busy(false, 61001));
        assert!(guard.is_busy(true, 61001));
        assert!(guard.try_acquire(false, 61001));
    }
}
