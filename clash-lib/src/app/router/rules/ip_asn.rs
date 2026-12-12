use super::RuleMatcher;
use crate::session::Session;
use std::{fmt::{self, Display}, num::NonZeroU32};

#[derive(Clone)]
pub struct IpAsn {
    pub asn: NonZeroU32,
    pub target: String,
    pub no_resolve: bool,
}

impl Display for IpAsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IP-ASN({} - {})", self.target, self.asn)
    }
}

impl RuleMatcher for IpAsn {
    fn apply(&self, sess: &Session) -> bool {
        sess.asn_number == Some(self.asn)
    }

    fn target(&self) -> &str {
        &self.target
    }

    fn payload(&self) -> String {
        self.asn.to_string()
    }

    fn type_name(&self) -> &str {
        "IPASN"
    }

    fn should_resolve_ip(&self) -> bool {
        !self.no_resolve
    }
}
