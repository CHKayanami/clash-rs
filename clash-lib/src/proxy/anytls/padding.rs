//! AnyTLS padding scheme implementation
//!
//! Provides configurable packet padding to obfuscate TLS-in-TLS fingerprints.
//! Based on the AnyTLS protocol specification.

use arc_swap::ArcSwap;
use md5::{Digest, Md5};
use rand::RngExt;
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};

/// Thread-safe shared padding factory handle that allows atomic runtime updates
pub type SharedPaddingFactory = Arc<ArcSwap<PaddingFactory>>;

/// Helper trait to convert various padding factory references into a SharedPaddingFactory
pub trait IntoSharedPadding {
    fn into_shared_padding(self) -> SharedPaddingFactory;
}

impl IntoSharedPadding for SharedPaddingFactory {
    fn into_shared_padding(self) -> SharedPaddingFactory {
        self
    }
}

impl IntoSharedPadding for Arc<PaddingFactory> {
    fn into_shared_padding(self) -> SharedPaddingFactory {
        Arc::new(ArcSwap::from(self))
    }
}

/// Check mark constant - indicates "stop if no more data" in padding scheme
pub const CHECK_MARK: i32 = -1;

#[derive(Debug, Clone)]
enum Step {
    Check,
    Range(i64, i64),
}

impl Step {
    fn parse(spec: &str) -> Option<Self> {
        let spec = spec.trim();
        if spec == "c" {
            return Some(Self::Check);
        }
        let (start, end) = spec.split_once('-')?;
        let start: i64 = start.trim().parse().ok()?;
        let end: i64 = end.trim().parse().ok()?;
        (start > 0 && end > 0).then(|| Self::Range(start.min(end), start.max(end)))
    }

    fn sample(&self) -> i32 {
        let size = match *self {
            Self::Check => return CHECK_MARK,
            Self::Range(start, end) if start == end => start,
            Self::Range(start, end) => rand::rng().random_range(start..=end),
        };
        size.min(i64::from(i32::MAX)) as i32
    }
}

/// Default padding scheme from the AnyTLS specification
pub const DEFAULT_PADDING_SCHEME: &str = r#"stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000"#;

/// PaddingFactory generates padding sizes according to the configured scheme
#[derive(Debug, Clone)]
pub struct PaddingFactory {
    /// Parsed scheme as key-value map
    scheme: HashMap<u32, Box<[Step]>>,
    /// Raw scheme bytes (for transmission)
    #[allow(dead_code)]
    raw_scheme: Vec<u8>,
    /// Stop padding after this many packets
    stop: u32,
    /// MD5 hash of the scheme
    md5: String,
}

impl PaddingFactory {
    /// Create a new PaddingFactory from raw scheme bytes
    pub fn new(raw_scheme: &[u8]) -> Result<Self, String> {
        let text = String::from_utf8_lossy(raw_scheme);
        let entries: HashMap<_, _> = text.lines()
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.trim(), value.trim()))
            .collect();
        let stop = entries
            .get("stop")
            .ok_or_else(|| "missing 'stop' in padding scheme".to_string())?
            .parse::<u32>()
            .map_err(|_| "invalid 'stop' value in padding scheme".to_string())?;
        let scheme = entries.into_iter()
            .filter_map(|(key, spec)| {
                // Packet numbers previously matched their decimal string exactly.
                if !key.bytes().all(|byte| byte.is_ascii_digit())
                    || (key.len() > 1 && key.starts_with('0'))
                {
                    return None;
                }
                let packet: u32 = key.parse().ok()?;
                let steps = spec.split(',').filter_map(Step::parse).collect();
                Some((packet, steps))
            })
            .collect();

        let mut hasher = Md5::new();
        hasher.update(raw_scheme);
        let md5_result: [u8; 16] = hasher.finalize().into();
        let md5 = md5_result
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>();

        Ok(Self {
            scheme,
            raw_scheme: raw_scheme.to_vec(),
            stop,
            md5,
        })
    }

    /// Create the default padding factory
    pub fn default_factory() -> Arc<Self> {
        static DEFAULT: OnceLock<Arc<PaddingFactory>> = OnceLock::new();
        Arc::clone(DEFAULT.get_or_init(|| Arc::new(Self::default())))
    }

    /// Create the default shared padding factory
    pub fn default_shared() -> SharedPaddingFactory {
        Arc::new(ArcSwap::from(Self::default_factory()))
    }

    /// Get the stop value (number of packets to pad)
    pub fn stop(&self) -> u32 {
        self.stop
    }

    /// Get the MD5 hash of the scheme
    pub fn md5(&self) -> &str {
        &self.md5
    }

    /// Get the raw scheme bytes
    #[allow(dead_code)]
    pub fn raw_scheme(&self) -> &[u8] {
        &self.raw_scheme
    }

    /// Generate record payload sizes for a given packet number
    ///
    /// Iterates sizes, where CHECK_MARK (-1) indicates
    /// "stop processing if no more payload data"
    ///
    /// # Arguments
    /// * `pkt` - The packet number (0-indexed)
    pub fn generate_record_payload_sizes(
        &self, pkt: u32,
    ) -> impl Iterator<Item = i32> + '_ {
        self.scheme.get(&pkt).map_or(&[][..], Box::as_ref)
            .iter().map(Step::sample)
    }
}

impl Default for PaddingFactory {
    fn default() -> Self {
        Self::new(DEFAULT_PADDING_SCHEME.as_bytes())
            .expect("default padding scheme should be valid")
    }
}

#[cfg(test)]
mod tests {
    use super::{CHECK_MARK, PaddingFactory};

    #[test]
    fn parsed_padding_preserves_directives_and_decimal_keys() {
        let scheme = PaddingFactory::new(
            b"stop=5\n0=3-3\n0=8-8,c,invalid,0-3,4294967295-4294967295\n1=9-7\n02=2-2\n+3=3-3",
        ).unwrap();
        assert_eq!(scheme.generate_record_payload_sizes(0).collect::<Vec<_>>(),
            [8, CHECK_MARK, i32::MAX]);
        assert!((7..=9).contains(&scheme.generate_record_payload_sizes(1).next().unwrap()));
        assert_eq!(scheme.generate_record_payload_sizes(2).next(), None);
        assert_eq!(scheme.generate_record_payload_sizes(3).next(), None);
    }
}
