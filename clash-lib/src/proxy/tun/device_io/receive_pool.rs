//! Receive allocations follow packet ownership and return only after its final
//! Bytes reference is dropped. The bounded cache belongs to one device reader.
#[cfg(any(target_os = "macos", test))]
use std::mem::MaybeUninit;
use std::{mem::take, sync::{Arc, Weak}};
use parking_lot::Mutex;

#[cfg(any(target_os = "linux", target_os = "android", test))]
const DEFAULT_MAX_CACHED: usize = 8;

#[cfg(test)]
const FRAME_CAPACITY: usize = 65535 + 80;

struct Cache {
    buffers: Vec<Vec<u8>>,
    max_cached: usize,
}

#[derive(Clone)]
pub(super) struct Pool {
    cached: Arc<Mutex<Cache>>,
    capacity: usize,
}
#[cfg(test)]
impl Default for Pool {
    fn default() -> Self { Self::new(FRAME_CAPACITY) }
}

pub(super) struct Buffer {
    bytes: Vec<u8>,
    length: usize,
    pool: Weak<Mutex<Cache>>,
}
impl Pool {
    #[cfg(any(target_os = "linux", target_os = "android", test))]
    pub fn new(capacity: usize) -> Self { Self::with_limit(capacity, DEFAULT_MAX_CACHED) }

    pub fn with_limit(capacity: usize, max_cached: usize) -> Self {
        Self {
            cached: Arc::new(Mutex::new(Cache {
                buffers: Vec::with_capacity(max_cached),
                max_cached,
            })),
            capacity,
        }
    }

    pub fn acquire(&self) -> Buffer {
        let cached = self.cached.lock().buffers.pop();
        let bytes = cached.unwrap_or_else(|| Vec::with_capacity(self.capacity));
        let length = bytes.len();
        Buffer { bytes, length, pool: Arc::downgrade(&self.cached) }
    }
}
impl Buffer {
    pub fn capacity(&self) -> usize { self.bytes.capacity() }

    #[cfg(any(target_os = "linux", target_os = "android", test))]
    pub fn writable(&mut self, offset: usize, len: usize) -> &mut [u8] {
        let required = offset + len;
        if self.bytes.len() < required {
            self.bytes.resize(required, 0);
        }
        if self.length < required {
            self.length = required;
        }
        &mut self.bytes[offset..required]
    }

    #[cfg(any(target_os = "linux", target_os = "android", test))]
    pub fn truncate(&mut self, length: usize) {
        debug_assert!(length <= self.bytes.len());
        self.length = length;
    }

    #[cfg(any(target_os = "linux", target_os = "android", test))]
    pub fn reset(&mut self) { self.length = self.bytes.len(); }

    #[cfg(any(target_os = "macos", test))]
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.length = 0;
    }

    #[cfg(any(target_os = "macos", test))]
    pub fn spare_capacity_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        self.bytes.spare_capacity_mut()
    }

    /// # Safety
    ///
    /// Callers must initialize every byte in `..len` before calling `set_len`,
    /// and `len` must not exceed `self.capacity()`.
    #[cfg(any(target_os = "macos", test))]
    pub unsafe fn set_len(&mut self, len: usize) {
        debug_assert!(len <= self.bytes.capacity());
        // SAFETY: upheld by caller contract and debug assertion above.
        unsafe { self.bytes.set_len(len); }
        self.length = len;
    }

    #[cfg(any(target_os = "macos", test))]
    pub fn extend_from_slice(&mut self, data: &[u8]) {
        self.bytes.extend_from_slice(data);
        self.length = self.bytes.len();
    }

    #[cfg(test)]
    pub fn as_ptr(&self) -> *const u8 { self.bytes.as_ptr() }
}
impl AsRef<[u8]> for Buffer {
    fn as_ref(&self) -> &[u8] { &self.bytes[..self.length] }
}
impl AsMut<[u8]> for Buffer {
    fn as_mut(&mut self) -> &mut [u8] { &mut self.bytes[..self.length] }
}
impl Drop for Buffer {
    fn drop(&mut self) {
        if self.bytes.capacity() > 0 && let Some(pool) = self.pool.upgrade() {
            let mut pool = pool.lock();
            if pool.buffers.len() < pool.max_cached {
                pool.buffers.push(take(&mut self.bytes));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reset_restores_initialized_capacity_without_clearing_received_data() {
        let pool = Pool::new(1501);
        let mut buffer = pool.acquire();
        assert_eq!(buffer.as_ref().len(), 0);
        assert!(buffer.capacity() >= 1501);
        buffer.writable(0, 64)[0] = 0x45;
        buffer.truncate(40);
        assert_eq!(buffer.as_ref().len(), 40);
        buffer.reset();
        assert_eq!(buffer.as_ref().len(), 64);
        assert_eq!(buffer.as_ref()[0], 0x45);
    }

    #[test]
    fn pool_caches_up_to_limit_and_preserves_high_water_mark() {
        let pool = Pool::with_limit(2048, 8);
        let buffers: Vec<_> = (0..9).map(|_| {
            let mut buffer = pool.acquire();
            buffer.writable(0, 128)[0] = 0x60;
            buffer
        }).collect();
        drop(buffers);
        assert_eq!(pool.cached.lock().buffers.len(), 8);
        let reused = pool.acquire();
        assert_eq!(reused.as_ref().len(), 128);
        assert_eq!(reused.as_ref()[0], 0x60);
    }

    #[test]
    fn spare_capacity_and_extend_update_exposed_slice_without_prezeroing() {
        let pool = Pool::with_limit(128, 2);
        let mut buffer = pool.acquire();
        buffer.spare_capacity_mut()[..4].copy_from_slice(&[
            MaybeUninit::new(1), MaybeUninit::new(2), MaybeUninit::new(3), MaybeUninit::new(4),
        ]);
        // SAFETY: four bytes at the prefix were initialized above.
        unsafe { buffer.set_len(4); }
        buffer.extend_from_slice(&[5, 6]);
        assert_eq!(buffer.as_ref(), &[1, 2, 3, 4, 5, 6]);
        buffer.clear();
        assert!(buffer.as_ref().is_empty());
        assert!(buffer.capacity() >= 128);
    }
}
