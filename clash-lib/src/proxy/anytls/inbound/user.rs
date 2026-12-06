//! User authentication map for AnyTLS inbound.

use crate::{
    common::auth::constant_time_eq,
    config::internal::listener::InboundUser,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, hash_map::Entry},
    sync::Arc,
};
use tracing::warn;

pub type UserMap = Arc<[([u8; 32], Arc<str>)]>;

/// Build a compact password lookup table from the user list.
///
/// Maps SHA256(password) -> user name (`""` for single-user mode).
/// If `users` is empty, falls back to `fallback_password`.
pub fn build_user_map(
    users: &[InboundUser],
    fallback_password: &str,
) -> UserMap {
    if users.is_empty() {
        let hash: [u8; 32] = Sha256::digest(fallback_password.as_bytes()).into();
        return Arc::from([(hash, Arc::<str>::from(""))]);
    }

    let mut seen: HashMap<[u8; 32], Arc<str>> = HashMap::with_capacity(users.len());
    let mut entries = Vec::with_capacity(users.len());
    for u in users {
        let hash: [u8; 32] = Sha256::digest(u.password.as_bytes()).into();
        match seen.entry(hash) {
            Entry::Vacant(e) => {
                let name: Arc<str> = Arc::from(u.name.as_str());
                e.insert(Arc::clone(&name));
                entries.push((hash, name));
            }
            Entry::Occupied(e) => {
                warn!(
                    "anytls inbound: duplicate password hash for users '{}' \
                     and '{}'; keeping first",
                    e.get(),
                    u.name
                );
            }
        }
    }
    Arc::from(entries)
}

/// Look up a user by password hash without leaking where the comparison failed.
///
/// The 32 bytes the client sends *are* the credential, and hash-table lookup
/// exits early on mismatch — a timing oracle on the secret. Every entry in
/// the contiguous slice is compared, with no break on a hit, so the work done
/// is independent of both whether and where a match occurred.
pub fn lookup_user<'a>(
    map: &'a [([u8; 32], Arc<str>)],
    hash: &[u8; 32],
) -> Option<&'a Arc<str>> {
    let mut found = None;
    for (candidate, name) in map {
        if constant_time_eq(candidate, hash) {
            found = Some(name);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn make_users(pairs: &[(&str, &str)]) -> Vec<InboundUser> {
        pairs
            .iter()
            .map(|(name, pw)| InboundUser {
                name: name.to_string(),
                password: pw.to_string(),
            })
            .collect()
    }

    #[test]
    fn authenticated_names_share_user_map_storage() {
        let users = make_users(&[("alice", "password")]);
        let map = build_user_map(&users, "ignored");
        let hash: [u8; 32] = Sha256::digest(b"password").into();
        let first = lookup_user(&map, &hash).unwrap().clone();
        let second = lookup_user(&map, &hash).unwrap().clone();
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn test_build_user_map_empty_uses_fallback() {
        let map = build_user_map(&[], "secret");
        let hash: [u8; 32] = Sha256::digest("secret".as_bytes()).into();
        let name = lookup_user(&map, &hash).expect("fallback hash must be in the table");
        assert_eq!(name.as_ref(), "", "fallback user name must be empty");
    }

    #[test]
    fn test_build_user_map_correct_password_found() {
        let users = make_users(&[("alice", "pass123")]);
        let map = build_user_map(&users, "ignored");
        let hash: [u8; 32] = Sha256::digest("pass123".as_bytes()).into();
        assert_eq!(lookup_user(&map, &hash).map(AsRef::as_ref), Some("alice"));
    }

    #[test]
    fn test_build_user_map_wrong_password_not_found() {
        let users = make_users(&[("alice", "correct")]);
        let map = build_user_map(&users, "ignored");
        let bad_hash: [u8; 32] = Sha256::digest("wrong".as_bytes()).into();
        assert!(
            lookup_user(&map, &bad_hash).is_none(),
            "wrong password must not be in table"
        );
    }

    #[test]
    fn test_build_user_map_multi_user() {
        let users = make_users(&[("alice", "pw_a"), ("bob", "pw_b")]);
        let map = build_user_map(&users, "ignored");
        assert_eq!(map.len(), 2);

        let hash_a: [u8; 32] = Sha256::digest("pw_a".as_bytes()).into();
        let hash_b: [u8; 32] = Sha256::digest("pw_b".as_bytes()).into();
        assert_eq!(lookup_user(&map, &hash_a).map(AsRef::as_ref), Some("alice"));
        assert_eq!(lookup_user(&map, &hash_b).map(AsRef::as_ref), Some("bob"));
    }

    #[test]
    fn test_build_user_map_duplicate_password_keeps_first() {
        let users = make_users(&[("alice", "same"), ("bob", "same")]);
        let map = build_user_map(&users, "ignored");
        assert_eq!(map.len(), 1);
        let hash: [u8; 32] = Sha256::digest(b"same").into();
        assert_eq!(lookup_user(&map, &hash).map(AsRef::as_ref), Some("alice"));
    }
}
