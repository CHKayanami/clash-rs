use std::sync::Arc;

use parking_lot::Mutex;

#[derive(Debug)]
struct Ports {
    busy: [u64; 1024],
    // Allocated only for families that use QUIC. A driver can outlive the
    // lease or probe while the connection drains.
    drivers: Option<Box<[u64; 1024]>>,
}

impl Ports {
    fn new() -> Self {
        Self { busy: [0; 1024], drivers: None }
    }

    fn occupied(&self, word: usize, mask: u64) -> bool {
        self.busy[word] & mask != 0
            || self.drivers.as_ref().is_some_and(|bits| bits[word] & mask != 0)
    }
}

#[derive(Debug)]
pub(super) struct DriverPort {
    guard: Arc<LocalPortGuard>,
    is_v6: bool,
    port: u16,
}

impl Drop for DriverPort {
    fn drop(&mut self) {
        let mut ports = self.guard.table(self.is_v6).lock();
        let bits = ports.drivers.as_mut().expect("driver bitmap initialized");
        bits[usize::from(self.port >> 6)] &= !(1u64 << (self.port & 63));
    }
}

/// Process-wide reservation bitmap for local ephemeral/preferred source ports.
/// Prevents two ECMP targets (or a probe and a live connection) inside this
/// process from binding the same `(transport, family, local_port)` simultaneously across
/// Linux, macOS, and Windows.
#[derive(Debug)]
pub struct LocalPortGuard {
    v4: Mutex<Ports>,
    v6: Mutex<Ports>,
}

impl Default for LocalPortGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalPortGuard {
    pub fn new() -> Self {
        Self {
            v4: Mutex::new(Ports::new()),
            v6: Mutex::new(Ports::new()),
        }
    }

    #[inline]
    fn table(&self, is_v6: bool) -> &Mutex<Ports> {
        if is_v6 { &self.v6 } else { &self.v4 }
    }

    /// Called after binding a port already reserved by a probe or lease.
    pub(super) fn pin_driver(self: &Arc<Self>, is_v6: bool, port: u16) -> DriverPort {
        let mut ports = self.table(is_v6).lock();
        let bits = ports.drivers.get_or_insert_with(|| Box::new([0; 1024]));
        let word = usize::from(port >> 6);
        let mask = 1u64 << (port & 63);
        debug_assert_eq!(bits[word] & mask, 0);
        bits[word] |= mask;
        DriverPort { guard: self.clone(), is_v6, port }
    }

    #[inline]
    pub fn try_acquire(&self, is_v6: bool, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        let mut bits = self.table(is_v6).lock();
        let word = usize::from(port >> 6);
        let mask = 1u64 << (port & 63);
        if bits.occupied(word, mask) {
            return false;
        }
        bits.busy[word] |= mask;
        true
    }

    pub fn release(&self, is_v6: bool, port: u16) {
        if port == 0 {
            return;
        }
        let mut bits = self.table(is_v6).lock();
        let word = usize::from(port >> 6);
        let mask = 1u64 << (port & 63);
        bits.busy[word] &= !mask;
    }

    /// Hold one family lock for a bounded scan. Drop before reserving a port.
    pub(super) fn occupancy(&self, is_v6: bool) -> impl Fn(u16) -> bool + '_ {
        let bits = self.table(is_v6).lock();
        move |port| bits.occupied(usize::from(port >> 6), 1u64 << (port & 63))
    }

    pub fn is_busy(&self, is_v6: bool, port: u16) -> bool {
        self.occupancy(is_v6)(port)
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

#[cfg(test)]
#[test]
fn driver_and_pool_release_in_either_order() {
    let guard = Arc::new(LocalPortGuard::new());
    for driver_first in [true, false] {
        assert!(guard.try_acquire(false, 61234));
        let driver = guard.pin_driver(false, 61234);
        if driver_first {
            drop(driver);
            assert!(!guard.try_acquire(false, 61234));
            guard.release(false, 61234);
        } else {
            guard.release(false, 61234);
            assert!(!guard.try_acquire(false, 61234));
            drop(driver);
        }
        assert!(!guard.is_busy(false, 61234));
    }
}
