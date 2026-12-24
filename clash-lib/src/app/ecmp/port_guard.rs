use std::{
    array::from_fn,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

type Bitmap = [AtomicU64; 1024];

fn new_bitmap() -> Bitmap {
    from_fn(|_| AtomicU64::new(0))
}

fn new_boxed_bitmap() -> Box<Bitmap> {
    let mut vec = Vec::with_capacity(1024);
    vec.resize_with(1024, || AtomicU64::new(0));
    vec.into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

#[derive(Debug)]
struct Ports {
    busy: Bitmap,
    // Allocated only for families that use QUIC. A driver can outlive the
    // lease or probe while the connection drains.
    drivers: OnceLock<Box<Bitmap>>,
}

impl Ports {
    fn new() -> Self {
        Self { busy: new_bitmap(), drivers: OnceLock::new() }
    }

    #[inline]
    fn driver_busy(&self, word: usize, mask: u64, order: Ordering) -> bool {
        self.drivers
            .get()
            .is_some_and(|bits| bits[word].load(order) & mask != 0)
    }

    #[inline]
    fn occupied(&self, word: usize, mask: u64) -> bool {
        // Check `busy` before `drivers` with Acquire ordering: `pin_driver`
        // (Release) happens-before `release` (Release), so observing `busy == 0`
        // guarantees any live driver bit is visible on the subsequent check.
        self.busy[word].load(Ordering::Acquire) & mask != 0
            || self.driver_busy(word, mask, Ordering::Acquire)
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
        let bits = self
            .guard
            .table(self.is_v6)
            .drivers
            .get()
            .expect("driver bitmap initialized");
        bits[usize::from(self.port >> 6)]
            .fetch_and(!(1u64 << (self.port & 63)), Ordering::Release);
    }
}

/// Lock-free process-wide reservation bitmap for local ephemeral/preferred
/// source ports. Prevents two ECMP targets (or a probe and a live connection)
/// inside this process from binding the same `(transport, family, local_port)`
/// simultaneously across Linux, macOS, and Windows.
#[derive(Debug)]
pub struct LocalPortGuard {
    v4: Ports,
    v6: Ports,
}

impl Default for LocalPortGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalPortGuard {
    pub fn new() -> Self {
        Self { v4: Ports::new(), v6: Ports::new() }
    }

    #[inline]
    fn table(&self, is_v6: bool) -> &Ports {
        if is_v6 { &self.v6 } else { &self.v4 }
    }

    /// Called after binding a port already reserved by a probe or lease.
    pub(super) fn pin_driver(self: &Arc<Self>, is_v6: bool, port: u16) -> DriverPort {
        let bits = self.table(is_v6).drivers.get_or_init(new_boxed_bitmap);
        let word = usize::from(port >> 6);
        let mask = 1u64 << (port & 63);
        let prev = bits[word].fetch_or(mask, Ordering::Release);
        debug_assert_eq!(prev & mask, 0);
        DriverPort { guard: self.clone(), is_v6, port }
    }

    #[inline]
    pub fn try_acquire(&self, is_v6: bool, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        let ports = self.table(is_v6);
        let word = usize::from(port >> 6);
        let mask = 1u64 << (port & 63);
        let slot = &ports.busy[word];
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            if cur & mask != 0 || ports.driver_busy(word, mask, Ordering::Acquire) {
                return false;
            }
            match slot.compare_exchange_weak(
                cur,
                cur | mask,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    // Re-check `drivers` after claiming `busy` to close the ABA
                    // window where another thread acquired, pinned a QUIC driver,
                    // and released `busy` between our initial check and CAS.
                    // Because `pin_driver` happens-before `release` (Release) and
                    // our CAS (AcqRel) synchronizes-with `release`, any live
                    // driver bit is guaranteed visible here.
                    if ports.driver_busy(word, mask, Ordering::Acquire) {
                        slot.fetch_and(!mask, Ordering::Release);
                        return false;
                    }
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub fn release(&self, is_v6: bool, port: u16) {
        if port == 0 {
            return;
        }
        let word = usize::from(port >> 6);
        let mask = 1u64 << (port & 63);
        self.table(is_v6).busy[word].fetch_and(!mask, Ordering::Release);
    }

    /// Lock-free occupancy predicate for a bounded scan.
    pub(super) fn occupancy(&self, is_v6: bool) -> impl Fn(u16) -> bool + '_ {
        let ports = self.table(is_v6);
        move |port| {
            let word = usize::from(port >> 6);
            let mask = 1u64 << (port & 63);
            ports.occupied(word, mask)
        }
    }

    #[inline]
    pub fn is_busy(&self, is_v6: bool, port: u16) -> bool {
        self.occupancy(is_v6)(port)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread,
    };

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

    #[test]
    fn concurrent_acquire_and_driver_pin_never_overlap() {
        let guard = Arc::new(LocalPortGuard::new());
        let active = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for tid in 0..4 {
            let guard = guard.clone();
            let active = active.clone();
            handles.push(thread::spawn(move || {
                for iter in 0..4_000 {
                    if !guard.try_acquire(false, 61234) {
                        continue;
                    }
                    assert!(
                        !active.swap(true, Ordering::AcqRel),
                        "port 61234 acquired while still occupied"
                    );
                    let pin = ((tid + iter) % 2 == 0)
                        .then(|| guard.pin_driver(false, 61234));
                    if (tid + iter) % 4 == 0 {
                        // Release lease before driver finishes draining.
                        guard.release(false, 61234);
                        thread::yield_now();
                        active.store(false, Ordering::Release);
                        drop(pin);
                    } else {
                        active.store(false, Ordering::Release);
                        drop(pin);
                        guard.release(false, 61234);
                    }
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert!(!guard.is_busy(false, 61234));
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
