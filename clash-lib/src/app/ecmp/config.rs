use std::{fmt, net::IpAddr};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, Visitor},
};

use crate::Error;

pub const DEFAULT_PORT_RANGE_START: u16 = 61000;
pub const DEFAULT_PORT_RANGE_END: u16 = 65535;
pub const MIN_ALLOWED_PORT: u16 = 1024;
pub const MIN_USABLE_PORTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcmpTransport {
    Tcp,
    Quic,
}

impl EcmpTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Quic => "quic",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProbePlan {
    pub transport: EcmpTransport,
    pub default_stock: usize,
    pub initial: usize,
    pub cold_limit: usize,
    pub explore: usize,
    pub recheck: usize,
}

pub const TCP_PLAN: &ProbePlan = &ProbePlan {
    transport: EcmpTransport::Tcp,
    default_stock: 16,
    initial: 48,
    cold_limit: 128,
    explore: 32,
    recheck: 8,
};

// QUIC handshakes cost more, and multiplexing consumes fewer source ports.
pub const QUIC_PLAN: &ProbePlan = &ProbePlan {
    transport: EcmpTransport::Quic,
    default_stock: 4,
    initial: 16,
    cold_limit: 64,
    explore: 8,
    recheck: 4,
};

pub const MIN_STOCK: usize = 4;
pub const MAX_STOCK: usize = 128;
pub const MIN_COOLDOWN_SECS: u64 = 10;
pub const MAX_COOLDOWN_SECS: u64 = 600;
pub const DEFAULT_COOLDOWN_SECS: u64 = 125;
pub const DEFAULT_GLOBAL_RATE: usize = 12;
pub const DEFAULT_GLOBAL_CONCURRENCY: usize = 8;
pub const DEFAULT_PER_TARGET_RATE: usize = 2;
pub const DEFAULT_PER_TARGET_CONCURRENCY: usize = 2;
pub const DEFAULT_SELECTED_RATE: usize = 8;
pub const DEFAULT_SELECTED_CONCURRENCY: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EcmpMode {
    #[default]
    Live,
    Observe,
}

impl EcmpMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Observe => "observe",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EcmpStrategy {
    #[default]
    Auto,
    Percentile,
}

impl EcmpStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Percentile => "percentile",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EcmpIpVersion {
    #[default]
    Auto,
    Ipv4,
    Ipv6,
}

impl EcmpIpVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }

    pub fn allows(self, is_v6: bool) -> bool {
        match self {
            Self::Auto => true,
            Self::Ipv4 => !is_v6,
            Self::Ipv6 => is_v6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl Default for PortRange {
    fn default() -> Self {
        Self {
            start: DEFAULT_PORT_RANGE_START,
            end: DEFAULT_PORT_RANGE_END,
        }
    }
}

impl PortRange {
    pub fn parse(raw: &str) -> Result<Self, Error> {
        let trimmed = raw.trim();
        let (lo, hi) = if let Some((a, b)) = trimmed.split_once('-') {
            let start = a.trim().parse::<u16>().map_err(|_| {
                Error::InvalidConfig(format!("invalid ecmp port-range start: '{raw}'"))
            })?;
            let end = b.trim().parse::<u16>().map_err(|_| {
                Error::InvalidConfig(format!("invalid ecmp port-range end: '{raw}'"))
            })?;
            (start, end)
        } else {
            return Err(Error::InvalidConfig(format!(
                "invalid ecmp port-range '{raw}': expected 'start-end'"
            )));
        };
        if lo < MIN_ALLOWED_PORT || hi < lo {
            return Err(Error::InvalidConfig(format!(
                "invalid ecmp port-range '{raw}': must satisfy {MIN_ALLOWED_PORT} <= start <= end <= 65535"
            )));
        }
        Ok(Self { start: lo, end: hi })
    }

    pub fn len(self) -> usize {
        usize::from(self.end) - usize::from(self.start) + 1
    }

    pub fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }

    pub fn format_range(self) -> String {
        format!("{}-{}", self.start, self.end)
    }
}

/// Compact sorted, merged list of forbidden local source port ranges.
///
/// Applies to both exploration and rechecks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PortExclusions {
    ranges: Vec<(u16, u16)>,
}

impl PortExclusions {
    pub fn parse(entries: &[String]) -> Result<Self, Error> {
        let mut raw = Vec::new();
        for entry in entries {
            for part in entry.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let (lo, hi) = if let Some((a, b)) = part.split_once('-') {
                    let start = a.trim().parse::<u16>().map_err(|_| {
                        Error::InvalidConfig(format!(
                            "invalid ecmp exclude-ports entry: '{part}'"
                        ))
                    })?;
                    let end = b.trim().parse::<u16>().map_err(|_| {
                        Error::InvalidConfig(format!(
                            "invalid ecmp exclude-ports entry: '{part}'"
                        ))
                    })?;
                    if start == 0 || end < start {
                        return Err(Error::InvalidConfig(format!(
                            "invalid ecmp exclude-ports range: '{part}'"
                        )));
                    }
                    (start, end)
                } else {
                    let port = part.parse::<u16>().map_err(|_| {
                        Error::InvalidConfig(format!(
                            "invalid ecmp exclude-ports entry: '{part}'"
                        ))
                    })?;
                    if port == 0 {
                        return Err(Error::InvalidConfig(
                            "invalid ecmp exclude-ports entry: port 0".to_string(),
                        ));
                    }
                    (port, port)
                };
                raw.push((lo, hi));
            }
        }
        raw.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(raw.len());
        for (lo, hi) in raw {
            if let Some(last) = merged.last_mut()
                && lo <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(hi);
            } else {
                merged.push((lo, hi));
            }
        }
        Ok(Self { ranges: merged })
    }

    #[inline]
    pub fn is_excluded(&self, port: u16) -> bool {
        if port == 0 {
            return true;
        }
        let idx = self.ranges.partition_point(|&(lo, _)| lo <= port);
        if idx == 0 {
            return false;
        }
        let (lo, hi) = self.ranges[idx - 1];
        port >= lo && port <= hi
    }

    pub fn excluded_count_in(&self, range: PortRange) -> usize {
        let mut count = 0usize;
        for &(lo, hi) in &self.ranges {
            if hi < range.start {
                continue;
            }
            if lo > range.end {
                break;
            }
            let overlap_lo = lo.max(range.start);
            let overlap_hi = hi.min(range.end);
            if overlap_lo <= overlap_hi {
                count += usize::from(overlap_hi) - usize::from(overlap_lo) + 1;
            }
        }
        count
    }

    pub fn usable_count_in(&self, range: PortRange) -> usize {
        range.len().saturating_sub(self.excluded_count_in(range))
    }
}

/// Top-level `ecmp:` configuration for global defaults and probing budgets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case", default)]
pub struct GlobalEcmpConfig {
    pub port_range: String,
    pub exclude_ports: Vec<String>,
    pub global_rate: usize,
    pub global_concurrency: usize,
    pub per_target_rate: usize,
    pub per_target_concurrency: usize,
    pub selected_rate: usize,
    pub selected_concurrency: usize,
    pub cooldown_secs: u64,
}

impl Default for GlobalEcmpConfig {
    fn default() -> Self {
        Self {
            port_range: PortRange::default().format_range(),
            exclude_ports: Vec::new(),
            global_rate: DEFAULT_GLOBAL_RATE,
            global_concurrency: DEFAULT_GLOBAL_CONCURRENCY,
            per_target_rate: DEFAULT_PER_TARGET_RATE,
            per_target_concurrency: DEFAULT_PER_TARGET_CONCURRENCY,
            selected_rate: DEFAULT_SELECTED_RATE,
            selected_concurrency: DEFAULT_SELECTED_CONCURRENCY,
            cooldown_secs: DEFAULT_COOLDOWN_SECS,
        }
    }
}

/// Effective global and per-tier probing budgets shared by both the background
/// scheduler and `/ecmp` API snapshots so reported limits always match actual
/// runtime enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveEcmpBudgets {
    pub global_rate: usize,
    pub global_concurrency: usize,
    pub selected_rate: usize,
    pub selected_concurrency: usize,
    pub per_target_rate: usize,
    pub per_target_concurrency: usize,
}

impl GlobalEcmpConfig {
    pub fn effective_budgets(&self) -> EffectiveEcmpBudgets {
        let global_rate = self.global_rate.max(1);
        let global_concurrency = self.global_concurrency.max(1);
        EffectiveEcmpBudgets {
            global_rate,
            global_concurrency,
            selected_rate: self.selected_rate.max(1).min(global_rate),
            selected_concurrency: self
                .selected_concurrency
                .max(1)
                .min(global_concurrency),
            per_target_rate: self.per_target_rate.max(1).min(global_rate),
            per_target_concurrency: self
                .per_target_concurrency
                .max(1)
                .min(global_concurrency),
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        let range = PortRange::parse(&self.port_range)?;
        let exclusions = PortExclusions::parse(&self.exclude_ports)?;
        let usable = exclusions.usable_count_in(range);
        if usable < MIN_USABLE_PORTS {
            return Err(Error::InvalidConfig(format!(
                "ecmp usable ports ({usable}) in {} after exclusions must be at least {MIN_USABLE_PORTS}",
                range.format_range()
            )));
        }
        if self.global_rate == 0 || self.global_rate > 64 {
            return Err(Error::InvalidConfig(format!(
                "ecmp.global-rate ({}) must be between 1 and 64",
                self.global_rate
            )));
        }
        if self.global_concurrency == 0 || self.global_concurrency > 64 {
            return Err(Error::InvalidConfig(format!(
                "ecmp.global-concurrency ({}) must be between 1 and 64",
                self.global_concurrency
            )));
        }
        if self.per_target_rate == 0 || self.per_target_rate > 32 {
            return Err(Error::InvalidConfig(format!(
                "ecmp.per-target-rate ({}) must be between 1 and 32",
                self.per_target_rate
            )));
        }
        if self.per_target_concurrency == 0 || self.per_target_concurrency > 32 {
            return Err(Error::InvalidConfig(format!(
                "ecmp.per-target-concurrency ({}) must be between 1 and 32",
                self.per_target_concurrency
            )));
        }
        if self.selected_rate == 0 || self.selected_rate > 64 {
            return Err(Error::InvalidConfig(format!(
                "ecmp.selected-rate ({}) must be between 1 and 64",
                self.selected_rate
            )));
        }
        if self.selected_concurrency == 0 || self.selected_concurrency > 64 {
            return Err(Error::InvalidConfig(format!(
                "ecmp.selected-concurrency ({}) must be between 1 and 64",
                self.selected_concurrency
            )));
        }
        if self.cooldown_secs < MIN_COOLDOWN_SECS || self.cooldown_secs > MAX_COOLDOWN_SECS {
            return Err(Error::InvalidConfig(format!(
                "ecmp.cooldown-secs ({}) must be between {MIN_COOLDOWN_SECS} and {MAX_COOLDOWN_SECS}",
                self.cooldown_secs
            )));
        }
        Ok(())
    }
}

/// Per-outbound `ecmp:` configuration.
/// Accepts either `ecmp: true` / `ecmp: false` or a structured YAML mapping.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct EcmpOption {
    pub enabled: bool,
    pub mode: EcmpMode,
    pub strategy: EcmpStrategy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stock: Option<usize>,
    pub port_range: Option<String>,
    pub exclude_ports: Vec<String>,
    pub ip_version: EcmpIpVersion,
    pub disable_ipv6_autoflowlabel: bool,
}

impl Default for EcmpOption {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: EcmpMode::Live,
            strategy: EcmpStrategy::Auto,
            stock: None,
            port_range: None,
            exclude_ports: Vec::new(),
            ip_version: EcmpIpVersion::Auto,
            disable_ipv6_autoflowlabel: true,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct EcmpOptionMap {
    #[serde(default = "default_true", alias = "enable")]
    enabled: bool,
    #[serde(default)]
    mode: EcmpMode,
    #[serde(default)]
    strategy: EcmpStrategy,
    stock: Option<usize>,
    #[serde(default)]
    port_range: Option<String>,
    #[serde(default)]
    exclude_ports: Vec<String>,
    #[serde(default)]
    ip_version: EcmpIpVersion,
    #[serde(default = "default_true")]
    disable_ipv6_autoflowlabel: bool,
}

impl<'de> Deserialize<'de> for EcmpOption {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EcmpOptionVisitor;

        impl<'de> Visitor<'de> for EcmpOptionVisitor {
            type Value = EcmpOption;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a boolean or an ecmp configuration mapping")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(EcmpOption {
                    enabled: v,
                    ..Default::default()
                })
            }

            fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let parsed = EcmpOptionMap::deserialize(
                    de::value::MapAccessDeserializer::new(map),
                )?;
                Ok(EcmpOption {
                    enabled: parsed.enabled,
                    mode: parsed.mode,
                    strategy: parsed.strategy,
                    stock: parsed.stock,
                    port_range: parsed.port_range,
                    exclude_ports: parsed.exclude_ports,
                    ip_version: parsed.ip_version,
                    disable_ipv6_autoflowlabel: parsed.disable_ipv6_autoflowlabel,
                })
            }
        }

        deserializer.deserialize_any(EcmpOptionVisitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEcmpConfig {
    pub mode: EcmpMode,
    pub strategy: EcmpStrategy,
    pub stock: usize,
    pub plan: &'static ProbePlan,
    pub port_range: PortRange,
    pub exclusions: PortExclusions,
    pub usable_ports: usize,
    pub ip_version: EcmpIpVersion,
    pub disable_ipv6_autoflowlabel: bool,
    pub cooldown_secs: u64,
}

impl ResolvedEcmpConfig {
    pub(super) fn allows_port(&self, port: u16) -> bool {
        self.port_range.contains(port) && !self.exclusions.is_excluded(port)
    }
}

impl EcmpOption {
    pub fn resolve(
        &self,
        global: &GlobalEcmpConfig,
    ) -> Result<ResolvedEcmpConfig, Error> {
        self.resolve_with_plan(global, TCP_PLAN)
    }

    pub(crate) fn resolve_with_plan(
        &self,
        global: &GlobalEcmpConfig,
        plan: &'static ProbePlan,
    ) -> Result<ResolvedEcmpConfig, Error> {
        let stock = self.stock.unwrap_or(plan.default_stock);
        if !(MIN_STOCK..=MAX_STOCK).contains(&stock) {
            return Err(Error::InvalidConfig(format!(
                "ecmp.stock ({}) must be between {MIN_STOCK} and {MAX_STOCK}",
                stock
            )));
        }
        let range_str = self
            .port_range
            .as_deref()
            .unwrap_or(global.port_range.as_str());
        let port_range = PortRange::parse(range_str)?;

        let mut merged_exclusions = global.exclude_ports.clone();
        merged_exclusions.extend(self.exclude_ports.iter().cloned());
        let exclusions = PortExclusions::parse(&merged_exclusions)?;
        let usable_ports = exclusions.usable_count_in(port_range);
        if usable_ports < MIN_USABLE_PORTS {
            return Err(Error::InvalidConfig(format!(
                "ecmp usable ports ({usable_ports}) in {} after exclusions must be at least {MIN_USABLE_PORTS}",
                port_range.format_range()
            )));
        }

        if stock > usable_ports {
            return Err(Error::InvalidConfig(format!(
                "ecmp.stock ({stock}) exceeds usable ports ({usable_ports})"
            )));
        }

        Ok(ResolvedEcmpConfig {
            mode: self.mode,
            strategy: self.strategy,
            stock,
            plan,
            port_range,
            exclusions,
            usable_ports,
            ip_version: self.ip_version,
            disable_ipv6_autoflowlabel: self.disable_ipv6_autoflowlabel,
            cooldown_secs: global.cooldown_secs,
        })
    }

    pub fn resolve_for_server(
        &self,
        server: &str,
        plan: &'static ProbePlan,
        global: &GlobalEcmpConfig,
    ) -> Result<ResolvedEcmpConfig, Error> {
        if let Ok(ip) = server.parse::<IpAddr>()
            && !self.ip_version.allows(ip.is_ipv6())
        {
            return Err(Error::InvalidConfig(format!(
                "ecmp.ip-version '{}' conflicts with literal server address '{server}'",
                self.ip_version.as_str()
            )));
        }
        self.resolve_with_plan(global, plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecmp_option_deserializes_bool_and_map() {
        let on: EcmpOption = yaml_serde::from_str("true").unwrap();
        assert!(on.enabled);
        assert_eq!(on.mode, EcmpMode::Live);
        assert_eq!(on.strategy, EcmpStrategy::Auto);
        assert_eq!(on.stock, None);
        assert!(on.disable_ipv6_autoflowlabel);

        let off: EcmpOption = yaml_serde::from_str("false").unwrap();
        assert!(!off.enabled);

        let map: EcmpOption = yaml_serde::from_str(
            r#"
            mode: observe
            strategy: percentile
            stock: 32
            port-range: "62000-63000"
            exclude-ports: ["62000-62010", "62500", "15000-15010"]
            ip-version: ipv6
            disable-ipv6-autoflowlabel: false
            "#,
        )
        .unwrap();
        assert!(map.enabled);
        assert_eq!(map.mode, EcmpMode::Observe);
        assert_eq!(map.strategy, EcmpStrategy::Percentile);
        assert_eq!(map.stock, Some(32));
        assert_eq!(map.ip_version, EcmpIpVersion::Ipv6);
        assert!(!map.disable_ipv6_autoflowlabel);

        let resolved = map.resolve(&GlobalEcmpConfig::default()).unwrap();
        assert!(!resolved.disable_ipv6_autoflowlabel);
        assert_eq!(resolved.port_range.start, 62000);
        assert_eq!(resolved.port_range.end, 63000);
        assert!(resolved.exclusions.is_excluded(62005));
        assert!(resolved.exclusions.is_excluded(62500));
        // Exclusions outside preferred port_range remain in the parsed exclusion set.
        assert!(resolved.exclusions.is_excluded(15005));
        assert!(!resolved.exclusions.is_excluded(62501));
        assert_eq!(resolved.usable_ports, 1001 - 11 - 1);
    }

    #[test]
    fn ecmp_config_rejects_invalid_ranges_stock_and_ip_version_conflict() {
        assert!(PortRange::parse("80-200").is_err());
        assert!(PortRange::parse("62000-61000").is_err());
        let impossible = EcmpOption {
            stock: Some(65),
            port_range: Some("61000-61064".into()),
            exclude_ports: vec!["61064".into()],
            ..Default::default()
        };
        let err = impossible.resolve(&GlobalEcmpConfig::default()).unwrap_err();
        assert!(err.to_string().contains("exceeds usable ports"));
        let opt = EcmpOption {
            enabled: true,
            stock: Some(2),
            ..Default::default()
        };
        assert!(opt.resolve(&GlobalEcmpConfig::default()).is_err());

        let narrow = EcmpOption {
            enabled: true,
            port_range: Some("61000-61020".to_string()),
            ..Default::default()
        };
        assert!(narrow.resolve(&GlobalEcmpConfig::default()).is_err());

        let v4_only = EcmpOption {
            enabled: true,
            ip_version: EcmpIpVersion::Ipv4,
            ..Default::default()
        };
        assert!(
            v4_only
                .resolve_for_server("2001:db8::1", TCP_PLAN, &GlobalEcmpConfig::default())
                .is_err()
        );
        assert!(
            v4_only
                .resolve_for_server("1.2.3.4", TCP_PLAN, &GlobalEcmpConfig::default())
                .is_ok()
        );

        let mut ok_cooldown = GlobalEcmpConfig::default();
        ok_cooldown.cooldown_secs = MAX_COOLDOWN_SECS;
        assert!(ok_cooldown.validate().is_ok());

        let mut too_high_cooldown = GlobalEcmpConfig::default();
        too_high_cooldown.cooldown_secs = MAX_COOLDOWN_SECS + 1;
        assert!(too_high_cooldown.validate().is_err());

        too_high_cooldown.cooldown_secs = 3600;
        assert!(too_high_cooldown.validate().is_err());
    }

    #[test]
    fn effective_budgets_clamps_selected_and_per_target_to_global() {
        let cfg = GlobalEcmpConfig {
            global_rate: 4,
            global_concurrency: 2,
            per_target_rate: 6,
            per_target_concurrency: 5,
            selected_rate: 8,
            selected_concurrency: 4,
            ..Default::default()
        };
        let eff = cfg.effective_budgets();
        assert_eq!(eff.global_rate, 4);
        assert_eq!(eff.global_concurrency, 2);
        assert_eq!(eff.per_target_rate, 4);
        assert_eq!(eff.per_target_concurrency, 2);
        assert_eq!(eff.selected_rate, 4);
        assert_eq!(eff.selected_concurrency, 2);

        let default_eff = GlobalEcmpConfig::default().effective_budgets();
        assert_eq!(default_eff.global_rate, 12);
        assert_eq!(default_eff.global_concurrency, 8);
        assert_eq!(default_eff.selected_rate, 8);
        assert_eq!(default_eff.selected_concurrency, 4);
        assert_eq!(default_eff.per_target_rate, 2);
        assert_eq!(default_eff.per_target_concurrency, 2);
    }
}
