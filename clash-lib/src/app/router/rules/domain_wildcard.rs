use super::{RuleMatcher, matching_domain};
use crate::{common::utils::wildcard_match, session::Session};
use std::fmt::{self, Display};

#[derive(Clone)]
pub struct DomainWildcard {
    pub pattern: String,
    pub target: String,
}

impl Display for DomainWildcard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} wildcard {}", self.target, self.pattern)
    }
}

impl RuleMatcher for DomainWildcard {
    fn apply(&self, sess: &Session) -> bool {
        matching_domain(sess).is_some_and(|domain| wildcard_match(&self.pattern, domain))
    }

    fn target(&self) -> &str {
        &self.target
    }

    fn payload(&self) -> String {
        self.pattern.clone()
    }

    fn type_name(&self) -> &str {
        "DomainWildcard"
    }

    #[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
    fn has_domain_condition(&self) -> bool {
        true
    }
}
