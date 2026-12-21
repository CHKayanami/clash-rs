use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use tracing::debug;

use crate::app::dns::{
    domain::{DomainMatcher, normalize_domain},
    query::QType,
};
use crate::common::domainset::DomainSetQuery;
use crate::session::Session;
use crate::app::remote_content_manager::providers::rule_provider::ThreadSafeRuleProvider;

use super::config::{
    RejectCode, RequestAction, RequestRule, ResponseAction, ResponseRule, RouterConfig,
};
use super::matcher::{
    IpNetMatcher, QTypeMatcher, RuleSetMatcher,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct UpstreamId(pub(super) usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CompiledRequestAction {
    Route(UpstreamId),
    Reject(RejectCode),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CompiledResponseAction {
    Accept,
    Reject,
    Requery(UpstreamId),
}

fn lookup_tag(index: &HashMap<&str, UpstreamId>, tag: &str) -> UpstreamId {
    *index
        .get(tag)
        .unwrap_or_else(|| panic!("validated dns2 upstream '{tag}' missing"))
}

fn compile_request_action(
    action: &RequestAction,
    index: &HashMap<&str, UpstreamId>,
) -> CompiledRequestAction {
    match action {
        RequestAction::Route(tag) => CompiledRequestAction::Route(lookup_tag(index, tag)),
        RequestAction::Reject(code) => CompiledRequestAction::Reject(*code),
    }
}

fn compile_response_action(
    action: &ResponseAction,
    index: &HashMap<&str, UpstreamId>,
) -> CompiledResponseAction {
    match action {
        ResponseAction::Accept => CompiledResponseAction::Accept,
        ResponseAction::Reject => CompiledResponseAction::Reject,
        ResponseAction::Requery(tag) => CompiledResponseAction::Requery(lookup_tag(index, tag)),
    }
}

#[derive(Clone)]
pub struct CompiledRequestRule {
    domain: DomainMatcher,
    rule_set: RuleSetMatcher,
    query_type: QTypeMatcher,
    source_ip: IpNetMatcher,
    action: CompiledRequestAction,
    invert: bool,
    has_domain: bool,
    has_rule_set: bool,
    has_query_type: bool,
    has_source_ip: bool,
}

impl CompiledRequestRule {
    fn new(rule: &RequestRule, index: &HashMap<&str, UpstreamId>) -> Self {
        Self {
            has_domain: !rule.domain.is_empty(),
            domain: DomainMatcher::new(&rule.domain),
            has_rule_set: !rule.rule_set.is_empty(),
            rule_set: RuleSetMatcher::new(&rule.rule_set),
            has_query_type: !rule.query_type.is_empty(),
            query_type: QTypeMatcher::new(rule.query_type.clone()),
            has_source_ip: !rule.source_ip_cidr.is_empty(),
            source_ip: IpNetMatcher::new(rule.source_ip_cidr.clone()),
            action: compile_request_action(&rule.action, index),
            invert: rule.invert,
        }
    }

    fn matches_source_ip(&self, source_ip: Option<IpAddr>) -> bool {
        match source_ip {
            Some(ip) => self.source_ip.matches(&ip),
            None => false,
        }
    }

    fn matches(
        &self,
        domain: &str,
        query: Option<&DomainSetQuery<'_>>,
        session: &OnceCell<Session>,
        qtype: QType,
        source_ip: Option<IpAddr>,
    ) -> bool {
        // 1. 无任何匹配条件的空规则不生效
        if !self.has_domain && !self.has_rule_set && !self.has_query_type && !self.has_source_ip {
            return false;
        }

        // Cheap predicates precede domain/provider matching; invert applies to
        // the conjunction of all conditions regardless of evaluation order.
        if self.has_query_type && !self.query_type.matches(qtype) {
            return self.invert;
        }
        if self.has_source_ip && !self.matches_source_ip(source_ip) {
            return self.invert;
        }
        if (self.has_domain || self.has_rule_set)
            && !(self.has_domain && query.is_some_and(|q| self.domain.matches_query(q)))
            && !(self.has_rule_set && self.rule_set.matches_domain(domain, session))
        {
            return self.invert;
        }

        !self.invert
    }

    fn action(&self) -> CompiledRequestAction {
        self.action
    }
}

#[derive(Clone)]
pub struct CompiledResponseRule {
    from_upstream: Option<UpstreamId>,
    domain: DomainMatcher,
    rule_set: RuleSetMatcher,
    query_type: QTypeMatcher,
    rcode: HashSet<u16>,
    ip_cidr: IpNetMatcher,
    action: CompiledResponseAction,
    invert: bool,
    has_domain: bool,
    has_rule_set: bool,
    has_query_type: bool,
    has_ip_cidr: bool,
}

impl CompiledResponseRule {
    fn new(rule: &ResponseRule, index: &HashMap<&str, UpstreamId>) -> Self {
        Self {
            from_upstream: rule.from_upstream.as_deref().map(|tag| lookup_tag(index, tag)),
            has_domain: !rule.domain.is_empty(),
            domain: DomainMatcher::new(&rule.domain),
            has_rule_set: !rule.rule_set.is_empty(),
            rule_set: RuleSetMatcher::new(&rule.rule_set),
            has_query_type: !rule.query_type.is_empty(),
            query_type: QTypeMatcher::new(rule.query_type.clone()),
            rcode: rule.rcode.clone(),
            has_ip_cidr: !rule.ip_cidr.is_empty(),
            ip_cidr: IpNetMatcher::new(rule.ip_cidr.clone()),
            action: compile_response_action(&rule.action, index),
            invert: rule.invert,
        }
    }

    fn matches_ip(&self, ip: &IpAddr) -> bool {
        (self.has_ip_cidr && self.ip_cidr.matches(ip))
            || (self.has_rule_set && self.rule_set.matches_ip(ip))
    }

    fn matches(
        &self,
        from_upstream: Option<UpstreamId>,
        query: Option<&DomainSetQuery<'_>>,
        qtype: QType,
        rcode: u16,
        answer_ips: &[IpAddr],
    ) -> bool {
        // 1. 无任何匹配条件的空规则不生效
        if self.from_upstream.is_none()
            && !self.has_domain
            && !self.has_query_type
            && self.rcode.is_empty()
            && !self.has_ip_cidr
            && !self.has_rule_set
        {
            return false;
        }

        // 2. 来源上游检查
        if let Some(expected) = self.from_upstream
            && from_upstream != Some(expected)
        {
            return false;
        }

        // 无答案 IP 时跳过 IP 规则，避免类型、域名或状态码不匹配触发反选。
        let checks_answer_ips = self.has_ip_cidr || self.has_rule_set;
        if checks_answer_ips && answer_ips.is_empty() {
            return false;
        }

        if self.has_query_type && !self.query_type.matches(qtype) {
            return self.invert;
        }
        if self.has_domain
            && !query.is_some_and(|query| self.domain.matches_query(query))
        {
            return self.invert;
        }

        if !self.rcode.is_empty() && !self.rcode.contains(&rcode) {
            return self.invert;
        }
        if checks_answer_ips && !answer_ips.iter().any(|ip| self.matches_ip(ip)) {
            return self.invert;
        }

        !self.invert
    }

    fn action(&self) -> CompiledResponseAction {
        self.action
    }
}

#[derive(Clone)]
pub struct DnsRouter {
    upstream_tags: Box<[Arc<str>]>,
    request_rules: Vec<CompiledRequestRule>,
    request_fallback: CompiledRequestAction,
    response_rules: Vec<CompiledResponseRule>,
    response_fallback: CompiledResponseAction,
    has_request_domains: bool,
    has_response_domains: bool,
}

impl DnsRouter {
    #[cfg(test)]
    pub fn new(cfg: &RouterConfig) -> Self {
        let tags: Box<[Arc<str>]> = cfg
            .upstreams
            .iter()
            .map(|u| Arc::from(u.tag.as_str()))
            .collect();
        Self::new_with_tags(cfg, tags)
    }

    pub(super) fn new_with_tags(cfg: &RouterConfig, upstream_tags: Box<[Arc<str>]>) -> Self {
        let tag_index: HashMap<&str, UpstreamId> = upstream_tags
            .iter()
            .enumerate()
            .map(|(index, tag)| (tag.as_ref(), UpstreamId(index)))
            .collect();
        let request_rules = cfg
            .request_rules
            .iter()
            .map(|r| CompiledRequestRule::new(r, &tag_index))
            .collect();
        let request_fallback = compile_request_action(&cfg.request_fallback, &tag_index);
        let response_rules = cfg
            .response_rules
            .iter()
            .map(|r| CompiledResponseRule::new(r, &tag_index))
            .collect();
        let response_fallback = compile_response_action(&cfg.response_fallback, &tag_index);

        Self {
            upstream_tags,
            request_rules,
            request_fallback,
            response_rules,
            response_fallback,
            has_request_domains: cfg.request_rules.iter().any(|rule| !rule.domain.is_empty()),
            has_response_domains: cfg.response_rules.iter().any(|rule| !rule.domain.is_empty()),
        }
    }

    pub fn bind_rule_providers(&self, map: &HashMap<String, ThreadSafeRuleProvider>) {
        for rule in &self.request_rules {
            rule.rule_set.bind_providers(map);
        }
        for rule in &self.response_rules {
            rule.rule_set.bind_providers(map);
        }
    }

    pub(super) fn upstream_tag(&self, id: UpstreamId) -> &str {
        &self.upstream_tags[id.0]
    }

    pub(super) fn route_request_id(
        &self,
        domain: &str,
        qtype: QType,
        source_ip: Option<IpAddr>,
    ) -> CompiledRequestAction {
        let domain = normalize_domain(domain);
        let query = if self.has_request_domains {
            DomainSetQuery::from_normalized(&domain)
        } else {
            None
        };
        let session = OnceCell::new();
        for rule in &self.request_rules {
            if rule.matches(&domain, query.as_ref(), &session, qtype, source_ip) {
                let action = rule.action();
                debug!(domain = %domain, ?qtype, ?action, "matched request rule");
                return action;
            }
        }
        debug!(domain = %domain, ?qtype, action = ?self.request_fallback, "using request fallback");
        self.request_fallback
    }

    pub(super) fn route_response_id(
        &self,
        from_upstream: Option<UpstreamId>,
        domain: &str,
        qtype: QType,
        rcode: u16,
        answer_ips: &[IpAddr],
    ) -> CompiledResponseAction {
        let domain = normalize_domain(domain);
        let query = if self.has_response_domains {
            DomainSetQuery::from_normalized(&domain)
        } else {
            None
        };
        for rule in &self.response_rules {
            if rule.matches(from_upstream, query.as_ref(), qtype, rcode, answer_ips) {
                let action = rule.action();
                debug!(
                    from_upstream = from_upstream.map(|id| self.upstream_tag(id)),
                    domain = %domain,
                    ?qtype,
                    rcode,
                    ?action,
                    "matched response rule"
                );
                return action;
            }
        }
        self.response_fallback
    }

    #[cfg(test)]
    pub fn route_request(
        &self,
        domain: &str,
        qtype: QType,
        source_ip: Option<IpAddr>,
    ) -> RequestAction {
        match self.route_request_id(domain, qtype, source_ip) {
            CompiledRequestAction::Route(id) => {
                RequestAction::Route(self.upstream_tag(id).to_owned())
            }
            CompiledRequestAction::Reject(code) => RequestAction::Reject(code),
        }
    }

    #[cfg(test)]
    pub fn route_response(
        &self,
        from_upstream: &str,
        domain: &str,
        qtype: QType,
        rcode: u16,
        answer_ips: &[IpAddr],
    ) -> ResponseAction {
        let from_id = self
            .upstream_tags
            .iter()
            .position(|tag| tag.as_ref() == from_upstream)
            .map(UpstreamId);
        match self.route_response_id(from_id, domain, qtype, rcode, answer_ips) {
            CompiledResponseAction::Accept => ResponseAction::Accept,
            CompiledResponseAction::Reject => ResponseAction::Reject,
            CompiledResponseAction::Requery(id) => {
                ResponseAction::Requery(self.upstream_tag(id).to_owned())
            }
        }
    }
}
