use std::{collections::HashMap, fmt::Display, sync::{Arc, Weak}, time::Duration};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use erased_serde::Serialize as ESerialize;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace};
use yaml_serde::Value;

use super::cidr_trie::CidrTrie;
use crate::{
    Error, Result as ClashResult,
    app::{
        remote_content_manager::providers::{
            Provider, ProviderType, ProviderVehicleType, ThreadSafeProviderVehicle,
            fetcher::Fetcher,
        },
        router::{GeoDatabases, Rule, RuleMatcher, RuleOffloadKind, map_rule_type},
    },
    common::{
        errors::map_io_error,
        domainset::{DomainSet, DomainSetBuilder},
    },
    config::internal::rule::RuleType,
    session::Session,
};

#[derive(Serialize, Deserialize, Debug, Clone)]
struct ProviderScheme {
    pub payload: Vec<String>,
}

#[derive(Deserialize, Serialize, Debug, Clone, Copy, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuleSetFormat {
    #[default]
    Yaml,
    Text,
    Mrs,
}

impl Display for RuleSetFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleSetFormat::Yaml => write!(f, "yaml"),
            RuleSetFormat::Text => write!(f, "text"),
            RuleSetFormat::Mrs => write!(f, "mrs"),
        }
    }
}

#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum RuleSetBehavior {
    /// Rule contents will be built into a DomainSet
    Domain,
    /// Rule contents will be built into a IpCidr Trie
    Ipcidr,
    /// Classical line based rules
    Classical,
}

impl Display for RuleSetBehavior {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleSetBehavior::Domain => write!(f, "Domain"),
            RuleSetBehavior::Ipcidr => write!(f, "IPCIDR"),
            RuleSetBehavior::Classical => write!(f, "Classical"),
        }
    }
}

pub enum RuleContent {
    // the left will converted into a right
    Domain(DomainSet),
    Ipcidr(Box<CidrTrie>),
    Classical(ClassicalRules),
}

/// Published with the rule list so refreshes replace all derived flags atomically.
#[derive(Default)]
pub struct ClassicalRules {
    rules: Vec<Rule>,
    resolve_ip: bool,
    resolve_process: bool,
    context_sensitive: bool,
    uses_asn: bool,
    uses_country: bool,
}

impl ClassicalRules {
    fn push(&mut self, rule: Rule) {
        self.resolve_ip |= rule.should_resolve_ip();
        self.resolve_process |= rule.should_resolve_process();
        self.context_sensitive |= rule.offload_kind() == RuleOffloadKind::ContextSensitive;
        self.uses_asn |= rule.uses_asn();
        self.uses_country |= rule.uses_country();
        self.rules.push(rule);
    }

    fn search(&self, sess: &Session, geo: Option<&GeoDatabases>) -> bool {
        // Only standalone API/DNS probes need enrichment. A routed miss is final.
        let mut probe = None;
        if let Some(geo) = geo
            && let Some(ip) = sess.resolved_ip.or(sess.destination.ip())
        {
            if self.uses_country && sess.country.is_none()
                && let Some(db) = &geo.country
                && let Ok(record) = db.lookup_country(ip)
            {
                probe.get_or_insert_with(|| sess.clone()).country = Some(record.country_code);
            }
            if self.uses_asn && sess.asn_number.is_none()
                && let Some(db) = &geo.asn
                && let Ok(record) = db.lookup_asn(ip)
                && record.asn_number.is_some()
            {
                probe.get_or_insert_with(|| sess.clone()).asn_number = record.asn_number;
            }
        }
        let sess = probe.as_ref().unwrap_or(sess);
        self.rules.iter().any(|rule| rule.apply(sess))
    }
}

/// Invoked after a [`RuleProvider`]'s contents are replaced. See
/// [`RuleProvider::on_change`]. `Arc` rather than `Box` so the subscriber list
/// can be cloned out before dispatch, keeping the lock un-held while callbacks
/// run.
pub type RuleSetChangeCallback = Arc<dyn Fn() + Send + Sync + 'static>;

/// Clone the subscriber list out before dispatching so the lock is not held
/// while callbacks run — a callback that registered another one would otherwise
/// deadlock on the non-reentrant `RwLock`.
fn notify_subscribers(subscribers: &std::sync::RwLock<Vec<RuleSetChangeCallback>>) {
    let callbacks = match subscribers.read() {
        Ok(guard) => guard.clone(),
        Err(_) => return,
    };
    for cb in callbacks {
        cb();
    }
}

#[async_trait]
pub trait RuleProvider: Provider {
    fn search(&self, sess: &Session) -> bool;
    /// The router already attempted ASN lookup for any known destination IP.
    fn search_routed(&self, sess: &Session) -> bool {
        self.search(sess)
    }
    fn behavior(&self) -> RuleSetBehavior;
    fn format(&self) -> RuleSetFormat;
    /// Whether matching against this provider needs the destination domain to
    /// be resolved to an IP first. Always true for IPCIDR providers; for
    /// classical ones it depends on the rules currently loaded.
    fn should_resolve_ip(&self) -> bool;
    /// Whether matching needs [`Session::process_name`] populated. Only
    /// classical providers can carry PROCESS-NAME/PROCESS-PATH rules.
    fn should_resolve_process(&self) -> bool;
    fn is_context_sensitive(&self) -> bool {
        false
    }
    /// Classify the matched child of a classical provider, when available.
    #[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
    fn matched_classical_offload_kind(&self, _sess: &Session) -> Option<RuleOffloadKind> {
        None
    }
    /// Number of entries currently loaded, for the `/rules` API.
    fn count(&self) -> usize;
    /// Register `cb` to run right after this provider's contents are replaced,
    /// by either a periodic refresh or a manual update. Callers that memoize
    /// [`RuleProvider::search`] results use this to drop their caches instead of
    /// serving verdicts computed against rules that no longer exist (see
    /// `FakeDns::should_skip`).
    ///
    /// Callbacks run synchronously on the updating task, so they must be cheap
    /// and must not block. They are invoked after the new content is published,
    /// so calling back into the provider is safe. Registrations are never
    /// removed — callbacks are expected to live as long as the process.
    fn on_change(&self, cb: RuleSetChangeCallback);
    /// Returns up to `limit` rules as strings. Only Classical providers return
    /// non-empty results; Domain/IPCIDR data structures don't support
    /// enumeration.
    async fn list_rules(&self, limit: usize) -> Vec<String> {
        let _ = limit;
        vec![]
    }
    /// Returns all IP/CIDR subnets contained in this provider if it is an IPCIDR provider.
    #[cfg(all(target_os = "linux", any(feature = "tun", feature = "ebpf")))]
    fn get_ip_cidrs(&self) -> Vec<ipnet::IpNet> {
        vec![]
    }

    /// Whether `run()` performs background polling.
    fn has_background_work(&self) -> bool {
        false
    }

    /// Runs background polling until `cancel` is triggered.
    async fn run(&self, _cancel: CancellationToken) {}
}

pub type ThreadSafeRuleProvider = Arc<dyn RuleProvider + Send + Sync>;
pub type WeakRuleProvider = Weak<dyn RuleProvider + Send + Sync>;

type RuleUpdater =
    Box<dyn Fn(RuleContent) -> BoxFuture<'static, ClashResult<()>> + Send + Sync + 'static>;
type RuleParser =
    Box<dyn Fn(&[u8]) -> anyhow::Result<RuleContent> + Send + Sync + 'static>;

pub struct RuleProviderImpl {
    name: String,
    fetcher: Option<Fetcher<RuleUpdater, RuleParser, RuleContent>>,
    content: Arc<ArcSwap<RuleContent>>,
    behavior: RuleSetBehavior,
    format: RuleSetFormat,
    inline_rules: Option<Vec<String>>,
    /// Notified on every content swap. See [`RuleProvider::on_change`].
    subscribers: Arc<std::sync::RwLock<Vec<RuleSetChangeCallback>>>,

    geo: GeoDatabases,
}

impl RuleProviderImpl {
    pub fn new(
        name: String,
        behavior: RuleSetBehavior,
        format: RuleSetFormat,
        // InlineRuleProvider doesn't have an interval and vehicle
        interval: Option<Duration>,
        vehicle: Option<ThreadSafeProviderVehicle>,
        geo: GeoDatabases,
        inline_rules: Option<Vec<String>>,
    ) -> Self {
        let content = Arc::new(ArcSwap::from_pointee(match behavior {
            RuleSetBehavior::Domain => {
                RuleContent::Domain(DomainSet::default())
            }
            RuleSetBehavior::Ipcidr => {
                RuleContent::Ipcidr(Box::new(CidrTrie::new()))
            }
            RuleSetBehavior::Classical => RuleContent::Classical(ClassicalRules::default()),
        }));

        let content_clone = content.clone();
        let subscribers: Arc<std::sync::RwLock<Vec<RuleSetChangeCallback>>> =
            Arc::new(std::sync::RwLock::new(Vec::new()));
        let subscribers_clone = subscribers.clone();

        let n = name.clone();
        let updater: RuleUpdater =
            Box::new(move |input: RuleContent| -> BoxFuture<'static, ClashResult<()>> {
                let n = n.clone(); // Clone name for the async block
                let content = content_clone.clone();
                let subscribers = subscribers_clone.clone();
                Box::pin(async move {
                    trace!("updated rules for provider: {}", n);
                    content.store(Arc::new(input));
                    // Publish before notifying callbacks that read the provider.
                    notify_subscribers(&subscribers);
                    Ok(())
                })
            });

        let n_parser = name.clone(); // Clone name specifically for the parser closure
        let current_behavior = behavior;
        let current_format = format;
        let inline_rules_clone = inline_rules.clone();
        let parser_geo = geo.clone();
        let parser: RuleParser =
            Box::new(move |input: &[u8]| -> anyhow::Result<RuleContent> {
                match current_format {
                    RuleSetFormat::Yaml => {
                        let mut val: Value = yaml_serde::from_slice(input)
                            .map_err(|x| {
                                Error::InvalidConfig(format!(
                                    "rule provider parse error (yaml) {n_parser}: {x}"
                                ))
                            })?;
                        val.apply_merge().map_err(|x| {
                            Error::InvalidConfig(format!(
                                "rule provider anchor merge error (yaml) {n_parser}: {x}"
                            ))
                        })?;
                        let scheme: ProviderScheme = yaml_serde::from_value(val)
                            .map_err(|x| {
                                Error::InvalidConfig(format!(
                                    "rule provider parse error (yaml) {n_parser}: {x}"
                                ))
                            })?;

                        // Fn: we need to clone the values anyway to avoid moving
                        // `inline_rules` from the "Environment"
                        let mut payload =
                            inline_rules_clone.clone().unwrap_or_default();
                        payload.extend(scheme.payload);

                        // For Yaml, we still need to convert Vec<String> to
                        // RuleContent
                        make_rules(
                            current_behavior,
                            payload,
                            &parser_geo,
                        )
                        .map_err(anyhow::Error::new)
                    }
                    RuleSetFormat::Text => {
                        let text = std::str::from_utf8(input).map_err(|e| {
                            Error::InvalidConfig(format!(
                                "invalid utf-8 in text rule provider {n_parser}: \
                                 {e}"
                            ))
                        })?;

                        let mut payload: Vec<String> = text
                            .lines()
                            .map(str::trim)
                            .filter(|line| {
                                !line.is_empty()
                                    && !line.starts_with('#')
                                    && !line.starts_with("//")
                            })
                            .map(String::from)
                            .collect();

                        if let Some(inline) = inline_rules_clone.clone() {
                            payload.extend(inline);
                        }

                        // For Text, we also convert Vec<String> to RuleContent
                        make_rules(
                            current_behavior,
                            payload,
                            &parser_geo,
                        )
                        .map_err(anyhow::Error::new)
                    }
                    RuleSetFormat::Mrs => {
                        if matches!(current_behavior, RuleSetBehavior::Classical) {
                            return Err(anyhow::Error::new(Error::InvalidConfig(
                                format!(
                                    "MRS format is not supported for classical \
                                     behavior in rule provider {n_parser}"
                                ),
                            )));
                        }
                        // Parse MRS format using the updated function signature.
                        // It directly returns the required RuleContent.
                        super::mrs::rules_mrs_parse(input, current_behavior)
                    }
                }
            });

        let fetcher = if let Some(interval) = interval
            && let Some(vehicle) = vehicle
        {
            Some(Fetcher::new(
                name.clone(),
                interval,
                vehicle,
                parser,
                Some(updater),
            ))
        } else {
            None
        };

        Self {
            name,
            fetcher,
            content,
            behavior,
            format,
            inline_rules,
            subscribers,
            geo,
        }
    }

    fn search_inner(&self, sess: &Session, geo: Option<&GeoDatabases>) -> bool {
        let content = self.content.load();
        match &**content {
            RuleContent::Domain(set) => match sess.destination.domain() {
                Some(domain) => set.has(domain),
                None => false,
            },
            // mirror the standalone IP-CIDR rule: prefer the locally resolved
            // IP, and never fall back to a placeholder address — doing so made
            // every domain connection match a provider containing 0.0.0.0/8.
            RuleContent::Ipcidr(trie) => sess
                .resolved_ip
                .or(sess.destination.ip())
                .is_some_and(|ip| trie.contains(ip)),
            RuleContent::Classical(rules) => rules.search(sess, geo),
        }
    }
}

#[async_trait]
impl RuleProvider for RuleProviderImpl {
    fn search(&self, sess: &Session) -> bool {
        self.search_inner(sess, Some(&self.geo))
    }

    fn search_routed(&self, sess: &Session) -> bool {
        self.search_inner(sess, None)
    }

    fn behavior(&self) -> RuleSetBehavior {
        self.behavior
    }

    fn format(&self) -> RuleSetFormat {
        self.format
    }

    fn should_resolve_ip(&self) -> bool {
        match self.behavior {
            RuleSetBehavior::Domain => false,
            RuleSetBehavior::Ipcidr => true,
            RuleSetBehavior::Classical => matches!(
                &**self.content.load(), RuleContent::Classical(c) if c.resolve_ip
            ),
        }
    }

    fn should_resolve_process(&self) -> bool {
        self.behavior == RuleSetBehavior::Classical && matches!(
            &**self.content.load(), RuleContent::Classical(c) if c.resolve_process
        )
    }

    fn is_context_sensitive(&self) -> bool {
        self.behavior == RuleSetBehavior::Classical && matches!(
            &**self.content.load(), RuleContent::Classical(c) if c.context_sensitive
        )
    }

    #[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
    fn matched_classical_offload_kind(&self, sess: &Session) -> Option<RuleOffloadKind> {
        let content = self.content.load();
        let RuleContent::Classical(classical) = &**content else {
            return None;
        };
        classical.rules
            .iter()
            .find(|rule| rule.apply(sess))
            .map(|rule| rule.matched_offload_kind(sess))
    }

    fn count(&self) -> usize {
        let content = self.content.load();
        match &**content {
            RuleContent::Domain(set) => set.len(),
            RuleContent::Ipcidr(trie) => trie.len(),
            RuleContent::Classical(c) => c.rules.len(),
        }
    }

    fn on_change(&self, cb: RuleSetChangeCallback) {
        if let Ok(mut subscribers) = self.subscribers.write() {
            subscribers.push(cb);
        }
    }

    async fn list_rules(&self, limit: usize) -> Vec<String> {
        let content = self.content.load();
        match &**content {
            RuleContent::Classical(c) => c.rules
                .iter()
                .take(limit)
                .map(|r| format!("{},{}", r.type_name(), r.payload()))
                .collect(),
            _ => vec![],
        }
    }

    #[cfg(all(target_os = "linux", any(feature = "tun", feature = "ebpf")))]
    fn get_ip_cidrs(&self) -> Vec<ipnet::IpNet> {
        let content = self.content.load();
        match &**content {
            RuleContent::Ipcidr(trie) => trie.get_ip_cidrs(),
            _ => vec![],
        }
    }

    fn has_background_work(&self) -> bool {
        self.fetcher
            .as_ref()
            .is_some_and(|fetcher| !fetcher.interval().is_zero())
    }

    async fn run(&self, cancel: CancellationToken) {
        if let Some(fetcher) = &self.fetcher {
            fetcher.run(cancel).await;
        }
    }
}

#[async_trait]
impl Provider for RuleProviderImpl {
    fn name(&self) -> &str {
        &self.name
    }

    fn vehicle_type(&self) -> ProviderVehicleType {
        if let Some(fetcher) = &self.fetcher {
            fetcher.vehicle_type()
        } else {
            ProviderVehicleType::Inline
        }
    }

    fn typ(&self) -> ProviderType {
        ProviderType::Rule
    }

    async fn initialize(&self) -> std::io::Result<()> {
        debug!("initializing rule provider {}", self.name());

        if let Some(fetcher) = &self.fetcher {
            trace!("initializing rule provider {} with fetcher", self.name());
            let ele = fetcher.load_initial().await.map_err(map_io_error)?;
            fetcher.publish(ele).await.map_err(map_io_error)?;
        } else {
            trace!("initializing inline rule provider {}", self.name());
            let rules = make_rules(
                self.behavior,
                self.inline_rules.clone().unwrap_or_default(),
                &self.geo,
            );

            match rules {
                Ok(content) => {
                    self.content.store(Arc::new(content));
                    notify_subscribers(&self.subscribers);
                }
                Err(e) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "failed to initialize inline rule provider {}: {}",
                            self.name(),
                            e
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    async fn update(&self, cancel: &CancellationToken) -> std::io::Result<bool> {
        if let Some(fetcher) = &self.fetcher {
            return fetcher.update(cancel).await.map_err(map_io_error);
        }
        trace!("no fetcher for rule provider {}", self.name());
        Ok(true)
    }

    async fn as_map(&self) -> HashMap<String, Box<dyn ESerialize + Send>> {
        let mut m: HashMap<String, Box<dyn ESerialize + Send>> = HashMap::new();

        m.insert("name".to_owned(), Box::new(self.name().to_string()));
        m.insert("type".to_owned(), Box::new(self.typ().to_string()));
        m.insert(
            "vehicleType".to_owned(),
            Box::new(self.vehicle_type().to_string()),
        );

        if let Some(fetcher) = &self.fetcher {
            m.insert("updatedAt".to_owned(), Box::new(fetcher.updated_at()));
        }

        m.insert("behavior".to_owned(), Box::new(self.behavior().to_string()));
        m.insert("format".to_owned(), Box::new(self.format().to_string()));

        m
    }
}

// --- make_rules is needed for Yaml and Text formats ---
fn make_rules(
    behavior: RuleSetBehavior,
    rules: Vec<String>, // Input is Vec<String> for Yaml/Text
    geo: &GeoDatabases,
) -> Result<RuleContent, Error> {
    match behavior {
        RuleSetBehavior::Domain => {
            Ok(RuleContent::Domain(make_domain_rules(rules)?))
        }
        RuleSetBehavior::Ipcidr => {
            Ok(RuleContent::Ipcidr(Box::new(make_ip_cidr_rules(rules)?)))
        }
        RuleSetBehavior::Classical => Ok(RuleContent::Classical(
            make_classical_rules(rules, geo)?,
        )),
    }
}

fn make_domain_rules(rules: Vec<String>) -> Result<DomainSet, Error> {
    let mut builder = DomainSetBuilder::with_capacity(rules.len());
    for rule in rules {
        builder.insert(&rule);
    }
    builder
        .try_build()
        .map_err(|err| Error::InvalidConfig(format!("invalid domain rule set: {err}")))
}

fn make_ip_cidr_rules(rules: Vec<String>) -> Result<CidrTrie, Error> {
    let nets = rules.iter().filter_map(|rule| rule.parse().ok()).collect();
    Ok(CidrTrie::from_nets(nets))
}

fn make_classical_rules(
    rules: Vec<String>,
    geo: &GeoDatabases,
) -> Result<ClassicalRules, Error> {
    let mut classical = ClassicalRules {
        rules: Vec::with_capacity(rules.len()),
        ..Default::default()
    };
    for rule in rules {
        let rule_type = RuleType::parse_child(&rule)?;
        if matches!(rule_type, RuleType::RuleSet { .. }) {
            return Err(Error::InvalidConfig(format!(
                "nested RULE-SET is not supported in rule provider: {rule}"
            )));
        }

        classical.push(map_rule_type(rule_type, geo, None)?);
    }
    Ok(classical)
}

#[cfg(test)]
mod tests {
    use super::{GeoDatabases, RuleContent, make_ip_cidr_rules};
    use crate::{
        app::remote_content_manager::providers::{
            MockProviderVehicle, Provider, ProviderVehicleType,
            rule_provider::{
                RuleProviderImpl, RuleSetBehavior, RuleSetFormat,
                provider::RuleProvider,
            },
        },
        common::{geodata::MockGeoDataLookupTrait, mmdb::MockMmdbLookupTrait},
        session::{Session, SocksAddr},
    };
    use std::{path::Path, sync::{Arc, atomic::{AtomicBool, Ordering}}, time::Duration};
    use tokio_test::assert_ok;

    #[test]
    fn test_ipcidr_rules_aggregation() {
        let rules = ["10.0.0.0/24", "10.0.1.0/24", "10.0.0.1/32"]
            .into_iter().map(String::from).collect();
        let trie = make_ip_cidr_rules(rules).unwrap();
        assert_eq!(trie.get_ip_cidrs(), vec!["10.0.0.0/23".parse().unwrap()]);
    }

    #[tokio::test]
    async fn test_publish_rules_before_notifying_with_old_snapshot_held() {
        let provider = Arc::new(RuleProviderImpl::new(
            "snapshot".to_owned(),
            RuleSetBehavior::Classical,
            RuleSetFormat::Text,
            None, None, Default::default(),
            Some(vec!["DOMAIN,example.test".to_owned()]),
        ));
        let old = provider.content.load();
        let notified = Arc::new(AtomicBool::new(false));
        let notified_callback = notified.clone();
        let weak = Arc::downgrade(&provider);
        provider.on_change(Arc::new(move || {
            let provider = weak.upgrade().unwrap();
            assert_eq!(provider.count(), 1);
            assert!(provider.search(&Session {
                destination: SocksAddr::Domain("example.test".into(), 443),
                ..Default::default()
            }));
            // Registering during dispatch must also remain safe.
            provider.on_change(Arc::new(|| {}));
            notified_callback.store(true, Ordering::Relaxed);
        }));

        assert_ok!(provider.initialize().await);
        assert!(notified.load(Ordering::Relaxed));
        match &**old {
            RuleContent::Classical(c) => assert!(c.rules.is_empty()),
            _ => panic!("expected the original classical rules snapshot"),
        }
    }

    #[tokio::test]
    async fn classical_flags_follow_the_published_snapshot() {
        let mut provider = RuleProviderImpl::new(
            "flags".into(), RuleSetBehavior::Classical, RuleSetFormat::Text,
            None, None, Default::default(),
            Some(vec!["AND,((PROCESS-NAME,test),(IP-CIDR,192.0.2.0/24))".into()]),
        );
        provider.initialize().await.unwrap();
        assert!(provider.should_resolve_ip());
        assert!(provider.should_resolve_process());
        assert!(provider.is_context_sensitive());

        provider.inline_rules = Some(vec!["IP-CIDR,192.0.2.0/24,no-resolve".into()]);
        provider.initialize().await.unwrap();
        assert!(!provider.should_resolve_ip());
        assert!(!provider.should_resolve_process());
        assert!(!provider.is_context_sensitive());

        provider.inline_rules = Some(vec!["IP-ASN,64512".into()]);
        assert!(provider.initialize().await.is_err());
        assert!(!provider.should_resolve_ip());
        assert!(provider.search(&Session {
            destination: "192.0.2.1:443".parse().unwrap(),
            ..Default::default()
        }));
    }

    #[tokio::test]
    async fn test_inline_provider() {
        let mock_mmdb = MockMmdbLookupTrait::new();
        let mock_geodata = MockGeoDataLookupTrait::new();

        let provider = RuleProviderImpl::new(
            "test".to_string(),
            RuleSetBehavior::Classical,
            RuleSetFormat::Text,
            None,
            None,
            GeoDatabases {
                country: Some(Arc::new(mock_mmdb)),
                geosite: Some(Arc::new(mock_geodata)),
                ..Default::default()
            },
            Some(vec!["DOMAIN-SUFFIX, google.com".to_owned()]),
        );

        assert_ok!(provider.initialize().await);

        let sess = Session {
            destination: SocksAddr::Domain("test.google.com".into(), 443),
            ..Default::default()
        };
        assert!(provider.search(&sess));
    }

    #[tokio::test]
    async fn test_file_provider_with_inline_rules() {
        let mock_mmdb = MockMmdbLookupTrait::new();
        let mock_geodata = MockGeoDataLookupTrait::new();
        let mut mock_vehicle = MockProviderVehicle::new();

        let mock_file = std::env::temp_dir().join(format!(
            "{}-{}",
            "mock_provider_vehicle",
            uuid::Uuid::new_v4()
        ));
        if Path::new(mock_file.to_str().unwrap()).exists() {
            std::fs::remove_file(&mock_file).unwrap();
        }
        std::fs::write(&mock_file, "twitter.com").unwrap();

        mock_vehicle
            .expect_path()
            .return_const(mock_file.to_str().unwrap().to_owned());
        mock_vehicle
            .expect_read()
            .returning(|| Ok("twitter.com".into()));
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::File);

        let provider = RuleProviderImpl::new(
            "test".to_string(),
            RuleSetBehavior::Domain,
            RuleSetFormat::Text,
            Some(Duration::from_secs(5)),
            Some(Arc::new(mock_vehicle)),
            GeoDatabases {
                country: Some(Arc::new(mock_mmdb)),
                geosite: Some(Arc::new(mock_geodata)),
                ..Default::default()
            },
            Some(vec!["+.google.com".to_owned()]),
        );

        assert_ok!(provider.initialize().await);

        assert!(provider.search(&Session {
            destination: SocksAddr::Domain("test.google.com".into(), 443),
            ..Default::default()
        }));
    }

    #[tokio::test]
    async fn test_rule_provider_yaml_with_anchor() {
        let mock_mmdb = MockMmdbLookupTrait::new();
        let mock_geodata = MockGeoDataLookupTrait::new();
        let mut mock_vehicle = MockProviderVehicle::new();

        let yaml = r#"
anchors:
  - &item "DOMAIN,example.com"
payload:
  - *item
"#;
        mock_vehicle
            .expect_path()
            .return_const("/tmp/mock_rule_provider_anchor".to_owned());
        mock_vehicle
            .expect_read()
            .returning(move || Ok(yaml.as_bytes().to_vec()));
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::File);

        let provider = RuleProviderImpl::new(
            "test_anchor".to_string(),
            RuleSetBehavior::Classical,
            RuleSetFormat::Yaml,
            Some(Duration::from_secs(5)),
            Some(Arc::new(mock_vehicle)),
            GeoDatabases {
                country: Some(Arc::new(mock_mmdb)),
                geosite: Some(Arc::new(mock_geodata)),
                ..Default::default()
            },
            None,
        );

        assert_ok!(provider.initialize().await);
        assert!(provider.search(&Session {
            destination: SocksAddr::Domain("example.com".into(), 80),
            ..Default::default()
        }));
    }

    #[tokio::test]
    async fn test_nested_rule_set_rejected() {
        use super::make_classical_rules;

        let rules = vec!["RULE-SET,nested-provider".to_string()];
        let result = make_classical_rules(rules, &Default::default());
        let err_msg = match result {
            Err(e) => e.to_string(),
            Ok(_) => panic!("expected make_classical_rules to fail on nested RULE-SET"),
        };
        assert!(
            err_msg.contains("nested RULE-SET is not supported"),
            "unexpected error message: {}",
            err_msg
        );
    }

    #[tokio::test]
    async fn test_classical_rules_with_commas_in_regex() {
        use super::make_classical_rules;
        use crate::app::router::RuleMatcher;
        use crate::session::{Session, SocksAddr};

        let rules = vec![
            "DOMAIN-REGEX,^foo,bar$".to_string(),
            "IP-CIDR,10.0.0.0/8,no-resolve".to_string(),
        ];
        let result = make_classical_rules(rules, &Default::default());
        assert!(result.is_ok());
        let matchers = result.unwrap().rules;
        assert_eq!(matchers.len(), 2);

        let sess1 = Session {
            destination: SocksAddr::Domain("foo,bar".into(), 80),
            ..Default::default()
        };
        assert!(matchers[0].apply(&sess1));

        let sess2 = Session {
            destination: SocksAddr::Domain("foo".into(), 80),
            ..Default::default()
        };
        assert!(!matchers[0].apply(&sess2));
    }
}
