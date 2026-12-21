use super::{Router, RuleMatcher};
use crate::{
    Error,
    app::{
        dns::MockClashResolver,
        remote_content_manager::providers::rule_provider::RuleSetBehavior,
    },
    common::mmdb::{MmdbLookup, MmdbLookupAsn, MmdbLookupCountry, MockMmdbLookupTrait},
    config::internal::config::{InlineRuleProvider, RuleProviderDef},
    session::{Session, SocksAddr},
};
use std::{collections::HashMap, io::ErrorKind, net::IpAddr, num::NonZeroU32, sync::Arc};

async fn router(
    lines: &[&str],
    classical: &[&str],
    resolver: MockClashResolver,
    db: Option<MmdbLookup>,
) -> Result<Router, Error> {
    let mut providers = HashMap::new();
    if !classical.is_empty() {
        providers.insert("test".into(), RuleProviderDef::Inline(InlineRuleProvider {
            path: "test".into(),
            behavior: RuleSetBehavior::Classical,
            inline_rules: classical.iter().map(|s| s.to_string()).collect(),
        }));
    }
    Router::new(
        lines.iter().map(|s| s.parse().unwrap()).collect(),
        providers,
        Arc::new(resolver),
        None, None, None, db, None, String::new(),
    ).await
}

fn asn_db(ip: IpAddr) -> MmdbLookup {
    let mut db = MockMmdbLookupTrait::new();
    db.expect_lookup_asn().times(1).returning(move |addr| {
        assert_eq!(addr, ip);
        Ok(MmdbLookupAsn {
            asn_number: NonZeroU32::new(64512),
            asn_name: "Example Network".into(),
        })
    });
    Arc::new(db)
}

#[tokio::test]
async fn asn_lookup_is_shared_after_dns() {
    let ip: IpAddr = "192.0.2.1".parse().unwrap();
    let mut resolver = MockClashResolver::new();
    resolver.expect_resolve().times(1).returning(move |_, _| Ok(Some(ip)));
    let router = router(&[
        "IP-ASN,64512,EARLY,no-resolve",
        "IP-ASN,64513,OTHER",
        "AND,((DOMAIN-WILDCARD,*.example),(IP-ASN,64512,no-resolve)),DIRECT",
    ], &[], resolver, Some(asn_db(ip))).await.unwrap();
    let (sess, target, rule) = router.match_domain_probe("a.example", &[]).await;
    assert_eq!(target, "DIRECT");
    assert_eq!(sess.asn.as_deref(), Some("Example Network"));
    assert_eq!(sess.clone().asn_number, NonZeroU32::new(64512));
    assert!(rule.unwrap().has_domain_condition());
    assert!(!rule.unwrap().should_resolve_ip());
}

#[tokio::test]
async fn classical_asn_uses_known_ipv6_without_dns() {
    let ip = "2001:db8::1".parse().unwrap();
    let router = router(
        &["RULE-SET,test,DIRECT", "MATCH,OTHER"],
        &["DOMAIN-WILDCARD,cdn?.example", "IP-ASN,64512,no-resolve"],
        MockClashResolver::new(), Some(asn_db(ip)),
    ).await.unwrap();
    assert_eq!(router.match_domain_probe("a.example", &[]).await.1, "OTHER");
    assert_eq!(router.match_domain_probe("cdn1.example", &[]).await.1, "DIRECT");
    assert_eq!(router.match_domain_probe("a.example", &[ip]).await.1, "DIRECT");
}

#[tokio::test]
async fn missing_asn_database_rejected() {
    for (line, provider) in [
        ("IP-ASN,64512,DIRECT", vec![]),
        ("NOT,((IP-ASN,64512)),DIRECT", vec![]),
        ("RULE-SET,test,DIRECT", vec!["IP-ASN,64512"]),
    ] {
        let result = router(&[line], &provider, MockClashResolver::new(), None).await;
        assert!(result.err().unwrap().to_string().contains("asn-mmdb"), "{line}");
    }
}

#[tokio::test]
async fn wildcard_guards_only_final_ip_offload() {
    let ip: IpAddr = "192.0.2.1".parse().unwrap();
    for wildcard in [true, false] {
        let mut lines = vec!["IP-ASN,64512,DIRECT", "MATCH,DIRECT"];
        if wildcard {
            lines.insert(0, "DOMAIN-WILDCARD,*.example,PROXY");
        }
        let mut db = MockMmdbLookupTrait::new();
        db.expect_lookup_asn().times(2).returning(move |addr| {
            Ok(MmdbLookupAsn {
                asn_number: NonZeroU32::new(64512).filter(|_| addr == ip),
                asn_name: String::new(),
            })
        });
        let router = router(&lines, &[], MockClashResolver::new(), Some(Arc::new(db)))
            .await.unwrap();
        for (addr, allowed) in [("192.0.2.1:443", true), ("192.0.2.2:443", !wildcard)] {
            let mut sess = Session {
                destination: SocksAddr::Ip(addr.parse().unwrap()),
                ..Default::default()
            };
            let (_, rule) = router.match_route(&mut sess).await;
            assert_eq!(router.is_match_offloadable(&sess, rule, false), allowed);
        }
    }
}

#[tokio::test]
async fn standalone_provider_probes_share_asn_across_nested_leaves() {
    let ip = "2001:db8::7".parse().unwrap();
    let router = router(
        &[],
        &["OR,((IP-ASN,64513,no-resolve),(IP-ASN,64512,no-resolve))"],
        MockClashResolver::new(),
        Some(asn_db(ip)),
    ).await.unwrap();
    let provider = &router.get_rule_providers()["test"];
    assert!(!provider.should_resolve_ip());
    assert!(!provider.search(&Session {
        destination: SocksAddr::Domain("unknown.example".into(), 443),
        ..Default::default()
    }));
    let mut sess = Session {
        destination: "[2001:db8::7]:443".parse().unwrap(),
        ..Default::default()
    };
    assert!(provider.search(&sess));
    assert_eq!(sess.asn_number, None);
    sess.asn_number = NonZeroU32::new(64512);
    assert!(provider.search(&sess));
}

#[tokio::test]
async fn asn_misses_are_not_retried_by_classical_rules() {
    let mut db = MockMmdbLookupTrait::new();
    // One standalone search and one router lookup, including failed lookups.
    db.expect_lookup_asn().times(2).returning(|_| {
        Err(ErrorKind::NotFound.into())
    });
    let router = router(
        &["RULE-SET,test,OTHER", "IP-ASN,64514,OTHER", "MATCH,DIRECT"],
        &["IP-ASN,64512", "IP-ASN,64513"],
        MockClashResolver::new(),
        Some(Arc::new(db)),
    ).await.unwrap();
    let mut sess = Session {
        destination: "192.0.2.1:443".parse().unwrap(),
        ..Default::default()
    };
    assert!(!router.get_rule_providers()["test"].search(&sess));
    assert_eq!(router.match_route(&mut sess).await.0, "DIRECT");
}

#[tokio::test]
async fn country_probes_share_hits_and_misses_across_geoip_rules() {
    let mut db = MockMmdbLookupTrait::new();
    // One standalone and one routed search for each address.
    db.expect_lookup_country().times(4).returning(|ip| {
        if ip.is_loopback() {
            return Err(ErrorKind::NotFound.into());
        }
        Ok(MmdbLookupCountry { country_code: "US".into() })
    });
    let provider = RuleProviderDef::Inline(InlineRuleProvider {
        path: "test".into(),
        behavior: RuleSetBehavior::Classical,
        inline_rules: vec!["GEOIP,DE".into(), "GEOIP,US".into()],
    });
    let router = Router::new(
        ["GEOIP,FR,OTHER", "RULE-SET,test,PROXY", "GEOIP,JP,OTHER", "MATCH,DIRECT"]
            .into_iter().map(|s| s.parse().unwrap()).collect(),
        HashMap::from([("test".into(), provider)]),
        Arc::new(MockClashResolver::new()), None, None, Some(Arc::new(db)),
        None, None, String::new(),
    ).await.unwrap();
    for (addr, target) in [("127.0.0.1:80", "DIRECT"), ("192.0.2.1:80", "PROXY")] {
        let mut sess = Session { destination: addr.parse().unwrap(), ..Default::default() };
        assert_eq!(router.get_rule_providers()["test"].search(&sess), target == "PROXY");
        assert_eq!(router.match_route(&mut sess).await.0, target);
    }
}
