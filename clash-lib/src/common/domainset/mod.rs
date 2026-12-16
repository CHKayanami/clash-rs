//! Immutable domain membership sets backed by a compact label trie.
//! MRS files are validated and converted during loading.

mod compact;
mod mrs;

use compact::{
    CompactDomainSet, EXACT, KeyArena, SUFFIX,
};
use mrs::MrsDomainTrie;
use super::domain::has_valid_domain_labels;
#[cfg(test)]
use super::trie::StringTrie;

pub(crate) const MRS_MEMORY_LIMIT: usize = 512 * 1024 * 1024;
const STACK_LOWER_LIMIT: usize = 256;

#[derive(Default)]
pub struct DomainSet {
    storage: CompactDomainSet,
}

impl DomainSet {
    pub fn has(&self, key: &str) -> bool {
        !self.is_empty() && self.has_checked(key).unwrap_or(false)
    }

    /// Invalid domains must stay unmatched even when a group negates its result.
    pub(crate) fn has_checked(&self, key: &str) -> Option<bool> {
        if self.is_empty() {
            return has_valid_domain_labels(key).then_some(false);
        }
        Some(if inspect_domain(key)? {
            with_lowercased(key.as_bytes(), |lower| self.storage.has(lower))
        } else {
            self.storage.has(key.as_bytes())
        })
    }

    pub(crate) fn has_normalized(&self, key: &str) -> bool {
        !self.is_empty() && DomainSetQuery::from_normalized(key)
            .is_some_and(|query| self.storage.has(query.0))
    }

    pub(crate) fn has_query(&self, query: &DomainSetQuery<'_>) -> bool {
        !self.is_empty() && self.storage.has(query.0)
    }

    pub fn len(&self) -> usize { self.storage.len() }

    pub fn is_empty(&self) -> bool { self.len() == 0 }

    pub(crate) fn from_mrs_parts(
        leaves: Vec<u64>, bitmap: Vec<u64>, labels: Vec<u8>,
    ) -> Result<Self, &'static str> {
        let trie = MrsDomainTrie::from_mrs_parts(leaves, bitmap, labels)?;
        Ok(Self {
            storage: CompactDomainSet::from_mrs(trie, MRS_MEMORY_LIMIT)?,
        })
    }

    #[cfg(test)]
    pub fn traverse<F: FnMut(&String) -> bool>(&self, f: F) {
        self.storage.traverse(f);
    }
}

#[cfg(test)]
impl<T> From<StringTrie<T>> for DomainSet {
    fn from(value: StringTrie<T>) -> Self {
        let mut arena = KeyArena::default();
        value.traverse_parts(|parts, _| {
            let suffix = parts.last() == Some(&"");
            let parts = if suffix { &parts[..parts.len() - 1] } else { parts };
            arena.push_parts(parts, if suffix { SUFFIX } else { EXACT });
            true
        });
        drop(value);
        Self { storage: CompactDomainSet::try_from_arena(arena).unwrap() }
    }
}

/// Build text patterns without an intermediate HashMap-based StringTrie.
#[derive(Default)]
pub struct DomainSetBuilder {
    arena: KeyArena,
}

impl DomainSetBuilder {
    pub fn new() -> Self { Self::default() }

    pub(crate) fn with_capacity(paths: usize) -> Self {
        Self { arena: KeyArena::with_capacity(paths) }
    }

    /// Follow StringTrie pattern validation and '+' base expansion.
    pub fn insert(&mut self, key: &str) -> bool {
        let body = key.strip_prefix('.').unwrap_or(key);
        if !has_valid_domain_labels(body) { return false; }
        let (domain, flags) = if key == "+" {
            ("", SUFFIX)
        } else if let Some(suffix) = key.strip_prefix("+.") {
            (suffix, EXACT | SUFFIX)
        } else if let Some(suffix) = key.strip_prefix('.') {
            (suffix, SUFFIX)
        } else {
            (key, EXACT)
        };
        self.arena.push(domain, flags);
        true
    }

    pub fn try_build(self) -> Result<DomainSet, &'static str> {
        Ok(DomainSet { storage: CompactDomainSet::try_from_arena(self.arena)? })
    }
}

/// Validate labels and detect ASCII uppercase in a single pass.
fn inspect_domain(domain: &str) -> Option<bool> {
    let bytes = domain.as_bytes();
    if bytes.is_empty() || bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
        return None;
    }
    let mut invalid = false;
    let mut prev_dot = false;
    let mut has_upper = false;
    for &byte in bytes {
        let dot = byte == b'.';
        invalid |= dot & prev_dot;
        prev_dot = dot;
        has_upper |= byte.is_ascii_uppercase();
    }
    (!invalid).then_some(has_upper)
}

fn lowercase_bytes(bytes: &[u8]) -> Box<[u8]> {
    bytes.iter().map(u8::to_ascii_lowercase).collect()
}

fn with_lowercased<R>(bytes: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
    if bytes.len() <= STACK_LOWER_LIMIT {
        let mut buf = [0u8; STACK_LOWER_LIMIT];
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        f(&buf[..bytes.len()])
    } else {
        let lower = lowercase_bytes(bytes);
        f(&lower)
    }
}

/// A validated, ASCII-lowercased domain shared across DNS rule sets.
pub(crate) struct DomainSetQuery<'a>(&'a [u8]);

impl<'a> DomainSetQuery<'a> {
    pub(crate) fn from_normalized(key: &'a str) -> Option<Self> {
        debug_assert!(!key.bytes().any(|byte| byte.is_ascii_uppercase()));
        has_valid_domain_labels(key).then_some(Self(key.as_bytes()))
    }
}

#[derive(Clone, Copy, Default)]
struct Cursor {
    node: usize,
    index: usize,
}

#[derive(Default)]
struct CursorStack {
    inline: [Cursor; 8],
    len: usize,
    overflow: Vec<Cursor>,
}

impl CursorStack {
    fn push(&mut self, cursor: Cursor) {
        if self.len < self.inline.len() && self.overflow.is_empty() {
            self.inline[self.len] = cursor;
            self.len += 1;
        } else {
            self.overflow.push(cursor);
        }
    }

    fn pop(&mut self) -> Option<Cursor> {
        self.overflow.pop().or_else(|| {
            if self.len == 0 {
                None
            } else {
                self.len -= 1;
                Some(self.inline[self.len])
            }
        })
    }
}

#[cfg(test)]
mod tests;
