use std::{mem::size_of, sync::Arc};

use super::{CompactDomainSet, KeyArena, Node, PendingNode, EXACT};
use super::wideindex::{HASH_THRESHOLD, hash_label, try_table_size};
use crate::common::{domainset::{DomainSet, DomainSetBuilder, MrsDomainTrie}, trie::StringTrie};

fn from_exact<'a>(domains: impl IntoIterator<Item = &'a str>) -> CompactDomainSet {
    let mut arena = KeyArena::default();
    for domain in domains {
        arena.push(domain, EXACT);
    }
    CompactDomainSet::try_from_arena(arena).unwrap()
}

#[test]
fn test_compact_layout_and_label_sharing() {
    assert_eq!(size_of::<Node>(), 8);
    assert_eq!(size_of::<PendingNode>(), 16);
    let set = from_exact(["a.x", "a.y"]);
    assert_eq!(set.labels.len(), 6);
    assert!(set.has(b"a.x"));
    assert!(set.has(b"a.y"));
}

#[test]
fn test_mrs_wildcard_skips_label_pool_interning() {
    let mut trie = StringTrie::new();
    trie.insert("*.x", Arc::new(()));
    let encoded = MrsDomainTrie::from(trie);
    let set = CompactDomainSet::from_mrs(encoded, 1024).unwrap();
    // Only "x." is stored in the label pool; "*" uses WILDCARD_LABEL directly.
    assert_eq!(&*set.labels, b"x.");
    assert!(set.has(b"a.x"));
    assert!(!set.has(b"x"));
}

#[test]
fn test_builder_expansion_dedup_and_boundaries() {
    let mut builder = DomainSetBuilder::new();
    for key in ["+.EXAMPLE", "example", ".example", "*.x", "foo.a.x"] {
        assert!(builder.insert(key));
    }
    for key in ["", ".", "..example", "a..x", "a.x."] {
        assert!(!builder.insert(key));
    }
    let set = builder.try_build().unwrap();
    assert_eq!(set.len(), 4);
    for query in ["example", "a.EXAMPLE", "a.b.example", "a.x", "foo.a.x"] {
        assert!(set.has(query), "{query}");
    }
    for query in ["badexample", "a.b.x", "", ".example", "a..example", "example."] {
        assert!(!set.has(query), "{query}");
    }
}

#[test]
fn test_literal_plus_labels_survive_expansion_and_conversion() {
    for pattern in ["+.+", "+.+.example", ".+", "a.+.example"] {
        let mut trie = StringTrie::new();
        let mut copy = StringTrie::new();
        let mut builder = DomainSetBuilder::new();
        trie.insert(pattern, Arc::new(()));
        copy.insert(pattern, Arc::new(()));
        assert!(builder.insert(pattern));
        let built = builder.try_build().unwrap();
        let converted: DomainSet = copy.into();
        for query in ["+", "x", "a.+", "a.b.+", "+.example",
            "a.+.example", "x.example", "a.x.example"]
        {
            let expected = trie.search(query).is_some();
            assert_eq!(built.has(query), expected, "{pattern}: {query}");
            assert_eq!(converted.has(query), expected, "{pattern}: {query}");
        }
    }
}

#[test]
fn test_hash_collision_chain_and_absent_key() {
    const SEED: u64 = 0x1234_5678_9abc_def0;
    let mut candidates = Vec::new();
    for i in 0..1_000_000 {
        let label = format!("collision{i}");
        if hash_label(label.as_bytes(), SEED) & 511 == 0 {
            candidates.push(label);
        }
        if candidates.len() == 129 { break; }
    }
    assert_eq!(candidates.len(), 129);
    let mut arena = KeyArena::default();
    for label in &candidates[..128] {
        arena.push(&format!("{label}.example"), EXACT);
    }
    let set = CompactDomainSet::from_arena_with_seed(arena, SEED);
    assert!(set.index.len() > 0);
    for label in &candidates[..128] {
        assert!(set.has(format!("{label}.example").as_bytes()));
    }
    assert!(!set.has(format!("{}.example", candidates[128]).as_bytes()));
    assert_ne!(hash_label(b"example", SEED), hash_label(b"example", SEED ^ 1));
    assert!(try_table_size(usize::MAX).is_err());
}

#[test]
fn test_hash_wide_wildcard_backtracking_matches_string_trie() {
    let mut labels: Vec<_> = (0..256).map(|i| format!("label{i}")).collect();
    labels.extend(["!", "$", "é", "a*", "+"].into_iter().map(str::to_owned));
    let mut patterns: Vec<_> = labels.iter().map(|label| format!("b.{label}.example")).collect();
    patterns.push("a.*.example".to_owned());
    patterns.push("c.*.*.example".to_owned());
    let set = from_exact(patterns.iter().map(String::as_str));
    let mut trie = StringTrie::new();
    for pattern in patterns { assert!(trie.insert(&pattern, Arc::new(()))); }
    assert!(set.index.len() > 0);
    for label in labels {
        for query in [format!("a.{label}.example"), format!("b.{label}.example"),
            format!("d.{label}.example"), format!("c.x.{label}.example")]
        {
            assert_eq!(set.has(query.as_bytes()), trie.search(&query).is_some(), "{query}");
        }
    }
    assert!(!set.has(b"a.foo.bar.example"));
}

#[test]
fn test_hash_threshold_excludes_wildcard_and_ignores_depth() {
    for suffix in ["example", "deep.sub.example"] {
        for count in [HASH_THRESHOLD - 1, HASH_THRESHOLD] {
            let mut arena = KeyArena::default();
            for i in 0..count {
                arena.push(&format!("b.label{i}.{suffix}"), EXACT);
            }
            arena.push(&format!("a.*.{suffix}"), EXACT);
            let set = CompactDomainSet::try_from_arena(arena).unwrap();
            assert_eq!(set.index.len(), usize::from(count == HASH_THRESHOLD));
            for i in 0..count {
                assert!(set.has(format!("b.label{i}.{suffix}").as_bytes()));
                assert!(set.has(format!("a.label{i}.{suffix}").as_bytes()));
            }
            assert!(set.has(format!("a.unknown.{suffix}").as_bytes()));
            assert!(!set.has(format!("b.unknown.{suffix}").as_bytes()));
        }
    }
}

#[test]
fn test_direct_index_preserves_nested_and_wildcard_labels() {
    let mut patterns = Vec::new();
    for i in 0..HASH_THRESHOLD {
        patterns.push(format!("tld{i}"));
        patterns.push(format!("hit.label{i}.example"));
        patterns.push(format!("b.label{i}.*.example"));
    }
    patterns.push("example".to_owned());
    let set = from_exact(patterns.iter().map(String::as_str));
    assert_eq!(set.index.len(), 3);
    for i in 0..HASH_THRESHOLD {
        assert!(set.has(format!("tld{i}").as_bytes()));
        assert!(set.has(format!("hit.label{i}.example").as_bytes()));
        assert!(set.has(format!("b.label{i}.x.example").as_bytes()));
    }
    assert!(set.has(b"example"));
    assert!(!set.has(b"hit.unknown.example"));
    assert!(!set.has(b"b.unknown.x.example"));
    let mut restored = Vec::new();
    set.traverse(|key| { restored.push(key.clone()); true });
    patterns.sort_unstable();
    restored.sort_unstable();
    assert_eq!(restored, patterns);
}
