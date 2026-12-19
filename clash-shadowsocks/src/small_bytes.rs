use std::{
    borrow::Borrow,
    fmt,
    hash::{Hash, Hasher},
    sync::Arc,
};

const INLINE_CAP: usize = 32;

/// Small byte buffer storing up to 32 bytes inline to avoid heap allocations
/// for keys, salts, and nonces. Debug output intentionally redacts contents.
#[derive(Clone)]
pub(crate) enum SmallBytes {
    Inline { data: [u8; INLINE_CAP], len: u8 },
    Heap(Arc<[u8]>),
}

impl SmallBytes {
    pub(crate) fn from_slice(bytes: &[u8]) -> Self {
        if bytes.len() <= INLINE_CAP {
            let mut data = [0u8; INLINE_CAP];
            data[..bytes.len()].copy_from_slice(bytes);
            Self::Inline {
                data,
                len: bytes.len() as u8,
            }
        } else {
            Self::Heap(Arc::from(bytes))
        }
    }

    #[cfg(feature = "aead-cipher-2022")]
    pub(crate) const fn empty() -> Self {
        Self::Inline {
            data: [0u8; INLINE_CAP],
            len: 0,
        }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { data, len } => &data[..usize::from(*len)],
            Self::Heap(bytes) => bytes.as_ref(),
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Inline { len, .. } => usize::from(*len),
            Self::Heap(bytes) => bytes.len(),
        }
    }
}

impl Borrow<[u8]> for SmallBytes {
    #[inline]
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

impl PartialEq for SmallBytes {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for SmallBytes {}

impl Hash for SmallBytes {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl fmt::Debug for SmallBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmallBytes")
            .field("len", &self.len())
            .finish()
    }
}
