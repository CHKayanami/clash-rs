use std::cmp::Ordering;

#[derive(Default)]
pub(in crate::common::domainset) struct KeyArena {
    domains: Vec<u8>,
    labels: Vec<LabelSpan>,
    paths: Vec<Path>,
    error: Option<&'static str>,
}

pub(super) struct PreparedKeys {
    domains: Vec<u8>,
    labels: Vec<LabelSpan>,
    pub(super) paths: Vec<Path>,
}

struct LabelSpan {
    start: u32,
    end: u32,
}

impl LabelSpan {
    fn bytes<'a>(&self, domains: &'a [u8]) -> &'a [u8] {
        &domains[self.start as usize..self.end as usize]
    }
}

pub(super) struct Path {
    start: u32,
    len: u32,
    pub(super) flags: u8,
}

impl Path {
    pub(super) fn len(&self) -> usize { self.len as usize }

    fn labels<'a>(&self, labels: &'a [LabelSpan]) -> &'a [LabelSpan] {
        let start = self.start as usize;
        &labels[start..start + self.len()]
    }

    fn compare(&self, other: &Self, labels: &[LabelSpan], domains: &[u8]) -> Ordering {
        self.labels(labels).iter().zip(other.labels(labels))
            .map(|(a, b)| compare_labels(a.bytes(domains), b.bytes(domains)))
            .find(|order| *order != Ordering::Equal)
            .unwrap_or_else(|| self.len.cmp(&other.len))
    }
}

pub(super) fn compare_labels(a: &[u8], b: &[u8]) -> Ordering {
    match (a == b"*", b == b"*") {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => a.cmp(b),
    }
}

fn try_offset(value: usize) -> Result<u32, &'static str> {
    u32::try_from(value).map_err(|_| "domain construction arena exceeds 32-bit offsets")
}

impl KeyArena {
    pub(in crate::common::domainset) fn with_capacity(paths: usize) -> Self {
        Self { paths: Vec::with_capacity(paths), ..Self::default() }
    }

    pub(in crate::common::domainset) fn push(&mut self, domain: &str, flags: u8) {
        if self.error.is_some() { return; }
        if let Err(err) = self.try_push(domain, flags) {
            self.error = Some(err);
        }
    }

    fn try_push(&mut self, domain: &str, flags: u8) -> Result<(), &'static str> {
        let base = self.domains.len();
        let start = self.labels.len();
        let bytes = domain.as_bytes();
        // Labels are appended right to left, so the last span starts the
        // previous domain. The root suffix has no spans and no bytes.
        if let Some(prev) = self.paths.last_mut() {
            let begin = if prev.len == 0 {
                base
            } else {
                self.labels.last().unwrap().start as usize
            };
            let previous = &self.domains[begin..];
            if previous == bytes || previous.eq_ignore_ascii_case(bytes) {
                prev.flags |= flags;
                return Ok(());
            }
        }
        let end_bytes = base.checked_add(bytes.len())
            .ok_or("domain construction byte size overflow")?;
        try_offset(end_bytes)?;
        self.domains.extend(bytes.iter().map(u8::to_ascii_lowercase));
        if !bytes.is_empty() {
            let mut end = end_bytes;
            for label in bytes.rsplit(|&byte| byte == b'.') {
                let begin = end - label.len();
                self.labels.push(LabelSpan {
                    start: try_offset(begin)?,
                    end: try_offset(end)?,
                });
                end = if begin > base { begin - 1 } else { begin };
            }
        }
        self.try_push_path(start, flags)
    }

    #[cfg(test)]
    pub(in crate::common::domainset) fn push_parts(&mut self, parts: &[&str], flags: u8) {
        if self.error.is_some() { return; }
        if let Err(err) = self.try_push_parts(parts, flags) {
            self.error = Some(err);
        }
    }

    #[cfg(test)]
    fn try_push_parts(&mut self, parts: &[&str], flags: u8) -> Result<(), &'static str> {
        let start = self.labels.len();
        for part in parts {
            let begin = self.domains.len();
            let end = begin.checked_add(part.len())
                .ok_or("domain construction byte size overflow")?;
            try_offset(end)?;
            self.domains.extend(part.as_bytes().iter().map(u8::to_ascii_lowercase));
            self.labels.push(LabelSpan {
                start: try_offset(begin)?,
                end: try_offset(end)?,
            });
        }
        self.try_push_path(start, flags)
    }

    fn try_push_path(
        &mut self, start: usize, flags: u8,
    ) -> Result<(), &'static str> {
        let len = try_offset(self.labels.len() - start)?;
        try_offset(self.labels.len())?;
        let path = Path { start: try_offset(start)?, len, flags };
        self.paths.push(path);
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<PreparedKeys, &'static str> {
        if let Some(err) = self.error {
            return Err(err);
        }
        self.paths.sort_unstable_by(|a, b| a.compare(b, &self.labels, &self.domains));
        self.paths.dedup_by(|a, b| {
            if a.compare(b, &self.labels, &self.domains) == Ordering::Equal {
                b.flags |= a.flags;
                true
            } else { false }
        });
        Ok(PreparedKeys {
            domains: self.domains,
            labels: self.labels,
            paths: self.paths,
        })
    }
}

impl PreparedKeys {
    pub(super) fn label(&self, path: usize, depth: usize) -> &[u8] {
        let label = self.paths[path].start as usize + depth;
        self.labels[label].bytes(&self.domains)
    }
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use super::{KeyArena, Path, LabelSpan};
    use crate::common::domainset::compact::{EXACT, SUFFIX};

    #[test]
    fn test_shared_labels_sort_prefixes_and_merge_flags() {
        assert_eq!(size_of::<Path>(), 12);
        assert_eq!(size_of::<LabelSpan>(), 8);
        let mut arena = KeyArena::default();
        for (domain, flags) in [
            ("A.é.x", EXACT),
            ("*.é.x", EXACT),
            ("a.é.x", SUFFIX),
            ("!a.é.x", EXACT),
            ("é.x", EXACT),
            ("", SUFFIX),
        ] {
            arena.push(domain, flags);
        }
        let keys = arena.finish().unwrap();
        assert_eq!(keys.paths.len(), 5);
        assert_eq!(keys.paths[0].len(), 0);
        assert_eq!(keys.paths[0].flags, SUFFIX);
        assert_eq!(keys.paths[1].len(), 2);
        assert_eq!(keys.label(1, 0), b"x");
        assert_eq!(keys.label(1, 1), "é".as_bytes());
        assert_eq!(keys.label(2, 2), b"*");
        assert_eq!(keys.label(3, 2), b"!a");
        assert_eq!(keys.label(4, 2), b"a");
        assert_eq!(keys.paths[4].flags, EXACT | SUFFIX);
    }

    #[test]
    fn test_root_suffix_does_not_reuse_previous_label_span() {
        let mut arena = KeyArena::with_capacity(4);
        arena.push("x", EXACT);
        arena.push("", SUFFIX);
        arena.push("", SUFFIX);
        arena.push("X", SUFFIX);
        assert_eq!(arena.paths.len(), 3);
        let keys = arena.finish().unwrap();
        assert_eq!(keys.paths.len(), 2);
        assert_eq!(keys.paths[0].flags, SUFFIX);
        assert_eq!(keys.paths[1].flags, EXACT | SUFFIX);
    }

    #[test]
    fn test_adjacent_duplicate_merges_without_retaining_bytes() {
        let mut arena = KeyArena::default();
        arena.push("EXAMPLE.COM", EXACT);
        let bytes_after_first = arena.domains.len();
        let labels_after_first = arena.labels.len();
        arena.push("Example.COM", SUFFIX);
        assert_eq!(arena.labels.len(), labels_after_first);
        assert_eq!(arena.domains.len(), bytes_after_first);
        let keys = arena.finish().unwrap();
        assert_eq!(keys.paths.len(), 1);
        assert_eq!(keys.paths[0].flags, EXACT | SUFFIX);
    }
}
