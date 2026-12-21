use std::{
    collections::HashMap,
    fmt::{Debug, Display},
};

use crate::{
    app::{
        remote_content_manager::providers::rule_provider::ThreadSafeRuleProvider,
        router::{GeoDatabases, Rule, RuleMatcher, rules::RuleOffloadKind, map_rule_type},
    },
    config::internal::rule::{RuleType, parse_children},
    session,
};

/// Represents a node in the composite rule expression tree
enum RuleExpression {
    /// A leaf node containing an actual rule matcher
    Rule(Box<Rule>),

    /// AND operator - all sub-expressions must match
    And(Vec<RuleExpression>),

    /// OR operator - at least one sub-expression must match
    Or(Vec<RuleExpression>),

    /// NOT operator - inverts the result of the sub-expression
    Not(Box<RuleExpression>),
}

impl RuleExpression {
    /// Evaluate this expression against a session
    fn evaluate(&self, sess: &session::Session) -> bool {
        match self {
            RuleExpression::Rule(matcher) => matcher.apply(sess),
            RuleExpression::And(exprs) => exprs.iter().all(|e| e.evaluate(sess)),
            RuleExpression::Or(exprs) => exprs.iter().any(|e| e.evaluate(sess)),
            RuleExpression::Not(expr) => !expr.evaluate(sess),
        }
    }

    fn any(&self, predicate: fn(&Rule) -> bool) -> bool {
        match self {
            Self::Rule(rule) => predicate(rule),
            Self::And(exprs) | Self::Or(exprs) => exprs.iter().any(|e| e.any(predicate)),
            Self::Not(expr) => expr.any(predicate),
        }
    }

    /// Number of leaf rules in the tree.
    fn leaf_count(&self) -> usize {
        match self {
            RuleExpression::Rule(_) => 1,
            RuleExpression::And(exprs) | RuleExpression::Or(exprs) => {
                exprs.iter().map(|e| e.leaf_count()).sum()
            }
            RuleExpression::Not(expr) => expr.leaf_count(),
        }
    }
}

pub struct CompositeRule {
    operator: String,
    expression: RuleExpression,
    target: String,
    raw_expression: String, // Keep the original string for payload()
}

impl CompositeRule {
    pub(super) fn uses_asn(&self) -> bool {
        self.expression.any(Rule::uses_asn)
    }

    pub(super) fn uses_country(&self) -> bool {
        self.expression.any(Rule::uses_country)
    }

    /// Create a new CompositeRule
    ///
    /// # Arguments
    /// * `operator` - The operator type: "AND", "OR", or "NOT"
    /// * `expression` - The expression string to parse
    /// * `target` - The target proxy name
    pub fn new(
        operator: &str,
        expression: &str,
        target: &str,
        geo: &GeoDatabases,
        rule_provider_registry: Option<&HashMap<String, ThreadSafeRuleProvider>>,
    ) -> Result<Self, crate::Error> {
        let parsed_expr = Self::parse_expression(
            operator,
            expression,
            geo,
            rule_provider_registry,
        )?;

        Ok(Self {
            operator: operator.to_string(),
            expression: parsed_expr,
            target: target.to_string(),
            raw_expression: expression.to_string(),
        })
    }

    /// Parse the expression string into a RuleExpression tree
    /// Supports nested composite rules via recursion
    fn parse_expression(
        operator: &str,
        expression: &str,
        geo: &GeoDatabases,
        rule_provider_registry: Option<&HashMap<String, ThreadSafeRuleProvider>>,
    ) -> Result<RuleExpression, crate::Error> {
        let sub_exprs = parse_children(expression, |child| {
            if let RuleType::Composite { operator, expression, .. } = child {
                return Self::parse_expression(
                    &operator, &expression, geo, rule_provider_registry,
                );
            }
            let matcher = map_rule_type(child, geo, rule_provider_registry)?;
            Ok(RuleExpression::Rule(Box::new(matcher)))
        })?;

        match operator.to_ascii_uppercase().as_str() {
            "AND" => Ok(RuleExpression::And(sub_exprs)),
            "OR" => Ok(RuleExpression::Or(sub_exprs)),
            "NOT" => {
                if sub_exprs.len() != 1 {
                    return Err(crate::Error::InvalidConfig(
                        "NOT operator requires exactly one sub-expression"
                            .to_string(),
                    ));
                }
                Ok(RuleExpression::Not(Box::new(
                    sub_exprs.into_iter().next().unwrap(),
                )))
            }
            _ => Err(crate::Error::InvalidConfig(format!(
                "unknown composite operator: {}",
                operator
            ))),
        }
    }
}

impl Display for CompositeRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} {}",
            self.target,
            self.operator.to_lowercase(),
            self.raw_expression
        )
    }
}

impl Debug for CompositeRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CompositeRule {{ operator: {}, expression: {}, target: {} }}",
            self.operator, self.raw_expression, self.target
        )
    }
}

impl RuleMatcher for CompositeRule {
    fn apply(&self, sess: &session::Session) -> bool {
        self.expression.evaluate(sess)
    }

    fn target(&self) -> &str {
        &self.target
    }

    fn should_resolve_ip(&self) -> bool {
        self.expression.any(Rule::should_resolve_ip)
    }

    fn should_resolve_process(&self) -> bool {
        self.expression.any(Rule::should_resolve_process)
    }

    fn size(&self) -> u16 {
        self.expression.leaf_count().try_into().unwrap_or(u16::MAX)
    }

    fn payload(&self) -> String {
        self.raw_expression.clone()
    }

    fn type_name(&self) -> &str {
        &self.operator
    }

    fn offload_kind(&self) -> RuleOffloadKind {
        if self.expression.any(|r| r.offload_kind() == RuleOffloadKind::ContextSensitive) {
            RuleOffloadKind::ContextSensitive
        } else {
            RuleOffloadKind::Destination
        }
    }

    #[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
    fn has_domain_condition(&self) -> bool {
        self.expression.any(Rule::has_domain_condition)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Network, Session, SocksAddr};

    fn create_test_session(domain: &str, port: u16, network: Network) -> Session {
        Session {
            destination: SocksAddr::Domain(domain.into(), port),
            network,
            ..Default::default()
        }
    }

    #[test]
    fn test_regex_parentheses_in_composite() {
        for (pattern, matching, nonmatching) in [
            (r"^[)]$", ")", "("),
            (r"^[(]$", "(", ")"),
            (r"^\($", "(", ")"),
            (r"^\)$", ")", "("),
            (r"^(foo|bar)$", "foo", "other"),
            (r"^[a-z&&[^()]]$", "a", "("),
            (r"^[])]$", ")", "("),
            (r"^[^](]$", "a", "("),
            (r"^\\(foo)$", r"\foo", "foo"),
        ] {
            let expression = format!(
                "((OR,((DOMAIN-REGEX,{pattern}),(DOMAIN,other.example))),(NETWORK,TCP))"
            );
            let rule = CompositeRule::new(
                "AND", &expression, "PROXY", &Default::default(), None,
            ).unwrap();
            assert!(rule.apply(&create_test_session(matching, 443, Network::Tcp)), "{pattern}");
            assert!(!rule.apply(&create_test_session(nonmatching, 443, Network::Tcp)), "{pattern}");
            assert!(!rule.apply(&create_test_session(matching, 443, Network::Udp)), "{pattern}");
            assert!(rule.apply(&create_test_session("other.example", 443, Network::Tcp)), "{pattern}");
        }
    }

    #[test]
    fn test_no_resolve_preserved_in_leaf_payloads() {
        for proto in ["DOMAIN-REGEX", "DOMAIN", "DOMAIN-KEYWORD"] {
            let payload = if proto == "DOMAIN-REGEX" {
                "^foo,no-resolve"
            } else {
                "foo,no-resolve"
            };
            let expression = format!("(({proto},{payload}),(NETWORK,TCP))");
            let rule = CompositeRule::new(
                "AND", &expression, "PROXY", &Default::default(), None,
            ).unwrap();
            assert!(rule.apply(&create_test_session("foo,no-resolve", 443, Network::Tcp)));
            assert!(!rule.apply(&create_test_session("foo", 443, Network::Tcp)));
        }
    }

    #[test]
    fn test_composite_ip_rule_no_resolve() {
        for proto in ["IP-CIDR", "ip-cidr"] {
            let expression = format!("(({proto},10.0.0.0/8,No-Resolve),(NETWORK,TCP))");
            let rule = CompositeRule::new(
                "AND", &expression, "DIRECT", &Default::default(), None,
            ).unwrap();
            assert!(!rule.should_resolve_ip());
            let mut sess = create_test_session("example.com", 443, Network::Tcp);
            assert!(!rule.apply(&sess));
            sess.resolved_ip = Some("10.1.2.3".parse().unwrap());
            assert!(rule.apply(&sess));
        }
    }

    #[test]
    fn test_and_operator_both_match() {
        let rule = CompositeRule::new(
            "AND",
            "((DOMAIN,baidu.com),(NETWORK,UDP))",
            "DIRECT",
            &Default::default(),
            None,
        )
        .unwrap();

        let sess = create_test_session("baidu.com", 53, Network::Udp);
        assert!(rule.apply(&sess));
        assert_eq!(rule.target(), "DIRECT");
        assert_eq!(rule.type_name(), "AND");
    }

    #[test]
    fn test_and_operator_one_fails() {
        let rule = CompositeRule::new(
            "AND",
            "((DOMAIN,baidu.com),(NETWORK,UDP))",
            "DIRECT",
            &Default::default(),
            None,
        )
        .unwrap();

        // Wrong network
        let sess = create_test_session("baidu.com", 53, Network::Tcp);
        assert!(!rule.apply(&sess));

        // Wrong domain
        let sess = create_test_session("google.com", 53, Network::Udp);
        assert!(!rule.apply(&sess));
    }

    #[test]
    fn test_or_operator_one_matches() {
        let rule = CompositeRule::new(
            "OR",
            "((DOMAIN,baidu.com),(NETWORK,UDP))",
            "DIRECT",
            &Default::default(),
            None,
        )
        .unwrap();

        // Domain matches, network doesn't
        let sess = create_test_session("baidu.com", 443, Network::Tcp);
        assert!(rule.apply(&sess));

        // Network matches, domain doesn't
        let sess = create_test_session("google.com", 53, Network::Udp);
        assert!(rule.apply(&sess));

        // Both match
        let sess = create_test_session("baidu.com", 53, Network::Udp);
        assert!(rule.apply(&sess));
    }

    #[test]
    fn test_or_operator_none_match() {
        let rule = CompositeRule::new(
            "OR",
            "((DOMAIN,baidu.com),(NETWORK,UDP))",
            "DIRECT",
            &Default::default(),
            None,
        )
        .unwrap();

        let sess = create_test_session("google.com", 443, Network::Tcp);
        assert!(!rule.apply(&sess));
    }

    #[test]
    fn test_not_operator() {
        let rule = CompositeRule::new(
            "NOT",
            "((DOMAIN,baidu.com))",
            "PROXY",
            &Default::default(),
            None,
        )
        .unwrap();

        // Should match everything except baidu.com
        let sess = create_test_session("google.com", 443, Network::Tcp);
        assert!(rule.apply(&sess));

        let sess = create_test_session("baidu.com", 443, Network::Tcp);
        assert!(!rule.apply(&sess));
    }

    #[test]
    fn test_not_operator_multiple_subrules_error() {
        let result = CompositeRule::new(
            "NOT",
            "((DOMAIN,baidu.com),(NETWORK,UDP))",
            "PROXY",
            &Default::default(),
            None,
        );

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("exactly one sub-expression")
        );
    }

    #[test]
    fn test_nested_and_with_or() {
        // AND with nested OR: domain=example.com AND (network=UDP OR network=TCP)
        let rule = CompositeRule::new(
            "AND",
            "((DOMAIN,example.com),(OR,((NETWORK,UDP),(NETWORK,TCP))))",
            "DIRECT",
            &Default::default(),
            None,
        )
        .unwrap();

        // Matches: correct domain + UDP
        let sess = create_test_session("example.com", 53, Network::Udp);
        assert!(rule.apply(&sess));

        // Matches: correct domain + TCP
        let sess = create_test_session("example.com", 443, Network::Tcp);
        assert!(rule.apply(&sess));

        // Doesn't match: wrong domain
        let sess = create_test_session("other.com", 53, Network::Udp);
        assert!(!rule.apply(&sess));
    }

    #[test]
    fn test_nested_or_with_and() {
        // OR with nested AND: (domain=a.com AND network=UDP) OR (domain=b.com AND
        // network=TCP)
        let rule = CompositeRule::new(
            "OR",
            "((AND,((DOMAIN,a.com),(NETWORK,UDP))),(AND,((DOMAIN,b.com),(NETWORK,\
             TCP))))",
            "PROXY",
            &Default::default(),
            None,
        )
        .unwrap();

        // First AND matches
        let sess = create_test_session("a.com", 53, Network::Udp);
        assert!(rule.apply(&sess));

        // Second AND matches
        let sess = create_test_session("b.com", 443, Network::Tcp);
        assert!(rule.apply(&sess));

        // Neither matches: wrong combination
        let sess = create_test_session("a.com", 443, Network::Tcp);
        assert!(!rule.apply(&sess));

        let sess = create_test_session("b.com", 53, Network::Udp);
        assert!(!rule.apply(&sess));
    }

    #[test]
    fn test_nested_not_in_and() {
        // domain=example.com AND NOT(network=TCP)
        let rule = CompositeRule::new(
            "AND",
            "((DOMAIN,example.com),(NOT,((NETWORK,TCP))))",
            "DIRECT",
            &Default::default(),
            None,
        )
        .unwrap();

        // Matches: correct domain + UDP (not TCP)
        let sess = create_test_session("example.com", 53, Network::Udp);
        assert!(rule.apply(&sess));

        // Doesn't match: correct domain but TCP
        let sess = create_test_session("example.com", 443, Network::Tcp);
        assert!(!rule.apply(&sess));
    }

    #[test]
    fn test_multiple_rules_in_or() {
        let rule = CompositeRule::new(
            "OR",
            "((DOMAIN,a.com),(DOMAIN,b.com),(DOMAIN,c.com))",
            "PROXY",
            &Default::default(),
            None,
        )
        .unwrap();

        assert!(rule.apply(&create_test_session("a.com", 443, Network::Tcp)));
        assert!(rule.apply(&create_test_session("b.com", 443, Network::Tcp)));
        assert!(rule.apply(&create_test_session("c.com", 443, Network::Tcp)));
        assert!(!rule.apply(&create_test_session("d.com", 443, Network::Tcp)));
    }

    #[test]
    fn test_domain_suffix_in_composite() {
        let rule = CompositeRule::new(
            "AND",
            "((DOMAIN-SUFFIX,example.com),(NETWORK,TCP))",
            "DIRECT",
            &Default::default(),
            None,
        )
        .unwrap();

        assert!(rule.apply(&create_test_session(
            "test.example.com",
            443,
            Network::Tcp
        )));
        assert!(rule.apply(&create_test_session(
            "api.example.com",
            443,
            Network::Tcp
        )));
        assert!(!rule.apply(&create_test_session(
            "test.example.com",
            53,
            Network::Udp
        )));
        assert!(!rule.apply(&create_test_session("other.com", 443, Network::Tcp)));
    }

    #[test]
    fn test_domain_keyword_in_composite() {
        let rule = CompositeRule::new(
            "OR",
            "((DOMAIN-KEYWORD,google),(DOMAIN-KEYWORD,youtube))",
            "PROXY",
            &Default::default(),
            None,
        )
        .unwrap();

        assert!(rule.apply(&create_test_session(
            "www.google.com",
            443,
            Network::Tcp
        )));
        assert!(rule.apply(&create_test_session("youtube.com", 443, Network::Tcp)));
        assert!(rule.apply(&create_test_session(
            "m.youtube.com",
            443,
            Network::Tcp
        )));
        assert!(!rule.apply(&create_test_session(
            "facebook.com",
            443,
            Network::Tcp
        )));
    }

    #[test]
    fn test_port_rules_in_composite() {
        let rule = CompositeRule::new(
            "AND",
            "((DST-PORT,443),(NETWORK,TCP))",
            "HTTPS-PROXY",
            &Default::default(),
            None,
        )
        .unwrap();

        assert!(rule.apply(&create_test_session("example.com", 443, Network::Tcp)));
        assert!(!rule.apply(&create_test_session("example.com", 80, Network::Tcp)));
        assert!(!rule.apply(&create_test_session("example.com", 443, Network::Udp)));
    }

    #[test]
    fn test_error_missing_parentheses() {
        let result = CompositeRule::new(
            "AND",
            "(DOMAIN,baidu.com),(NETWORK,UDP)",
            "DIRECT",
            &Default::default(),
            None,
        );

        assert!(result.is_err());
        // This will fail because it doesn't start with (( and end with ))
        let err = result.unwrap_err().to_string();
        assert!(err.contains("parentheses") || err.contains("expected"));
    }

    #[test]
    fn test_error_unbalanced_parentheses_too_many_closing() {
        let result = CompositeRule::new(
            "AND",
            "((DOMAIN,baidu.com)),(NETWORK,UDP)))",
            "DIRECT",
            &Default::default(),
            None,
        );

        assert!(result.is_err());
        // Extra closing paren at the end
        let err = result.unwrap_err().to_string();
        assert!(err.contains("parentheses") || err.contains("expected"));
    }

    #[test]
    fn test_error_unbalanced_parentheses_unclosed() {
        let result = CompositeRule::new(
            "AND",
            "((DOMAIN,baidu.com),(NETWORK,UDP)",
            "DIRECT",
            &Default::default(),
            None,
        );

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("unbalanced parentheses")
        );
    }

    #[test]
    fn test_error_invalid_operator() {
        let result = CompositeRule::new(
            "XOR",
            "((DOMAIN,baidu.com),(NETWORK,UDP))",
            "DIRECT",
            &Default::default(),
            None,
        );

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("unknown composite operator")
        );
    }

    #[test]
    fn test_error_empty_expression() {
        let result = CompositeRule::new("AND", "()", "DIRECT", &Default::default(), None);

        assert!(result.is_err());
    }

    #[test]
    fn test_payload_and_display() {
        let expression = "((DOMAIN,baidu.com),(NETWORK,UDP))";
        let rule = CompositeRule::new("AND", expression, "DIRECT", &Default::default(), None)
            .unwrap();

        assert_eq!(rule.payload(), expression);
        assert!(rule.to_string().contains("DIRECT"));
        assert!(rule.to_string().contains("and"));
    }

    #[test]
    fn test_deeply_nested_expression() {
        // (domain=a.com AND network=TCP) OR (domain=b.com AND network=UDP)
        let rule = CompositeRule::new(
            "OR",
            "((AND,((DOMAIN,a.com),(NETWORK,TCP))),(AND,((DOMAIN,b.com),(NETWORK,\
             UDP))))",
            "COMPLEX",
            &Default::default(),
            None,
        )
        .unwrap();

        // Matches: a.com + TCP (first AND is true)
        let sess = create_test_session("a.com", 443, Network::Tcp);
        assert!(rule.apply(&sess));

        // Matches: b.com + UDP (second AND is true)
        let sess = create_test_session("b.com", 53, Network::Udp);
        assert!(rule.apply(&sess));

        // Doesn't match: wrong combinations
        let sess = create_test_session("a.com", 53, Network::Udp);
        assert!(!rule.apply(&sess));

        let sess = create_test_session("b.com", 443, Network::Tcp);
        assert!(!rule.apply(&sess));
    }

    #[test]
    fn test_lowercase_nested_composite_rule() {
        let rule = CompositeRule::new(
            "or",
            "((and,((DOMAIN,a.com),(NETWORK,TCP))),(not,((DOMAIN,b.com))))",
            "TEST",
            &Default::default(),
            None,
        )
        .unwrap();

        // Matches a.com + TCP
        let sess = create_test_session("a.com", 443, Network::Tcp);
        assert!(rule.apply(&sess));

        // Matches c.com because not b.com is true
        let sess = create_test_session("c.com", 80, Network::Tcp);
        assert!(rule.apply(&sess));

        // Does not match b.com + UDP
        let sess = create_test_session("b.com", 53, Network::Udp);
        assert!(!rule.apply(&sess));
    }
}
