use super::RuleMatcher;
use crate::session::Session;

#[derive(Clone)]
pub struct GeoIP {
    pub target: String,
    pub country_code: String,
    pub no_resolve: bool,
}

impl std::fmt::Display for GeoIP {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GeoIP({} - {})", self.target, self.country_code)
    }
}

impl RuleMatcher for GeoIP {
    fn apply(&self, sess: &Session) -> bool {
        // Router and standalone provider probes enrich once, including misses.
        sess.country.as_ref().is_some_and(|country| {
            country.eq_ignore_ascii_case(&self.country_code)
        })
    }

    fn target(&self) -> &str {
        self.target.as_str()
    }

    fn payload(&self) -> String {
        self.country_code.clone()
    }

    fn type_name(&self) -> &str {
        "GeoIP"
    }

    fn should_resolve_ip(&self) -> bool {
        !self.no_resolve
    }
}
