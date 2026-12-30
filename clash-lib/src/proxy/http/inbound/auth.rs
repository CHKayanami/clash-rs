use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::{HeaderMap, header::PROXY_AUTHORIZATION};
use std::str;

use crate::common::auth::Authenticator;

fn credentials(headers: &HeaderMap) -> Option<Vec<u8>> {
    let value = headers.get(PROXY_AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    STANDARD.decode(token.trim_start()).ok()
}

pub(super) fn authorized(headers: &HeaderMap, auth: &dyn Authenticator) -> bool {
    if !auth.enabled() {
        return true;
    }
    let Some(decoded) = credentials(headers) else {
        return false;
    };
    let Ok(value) = str::from_utf8(&decoded) else {
        return false;
    };
    let Some((user, pass)) = value.split_once(':') else {
        return false;
    };
    auth.authenticate(user, pass)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::auth::{PlainAuthenticator, User};

    #[test]
    fn basic_auth_accepts_colons_in_password_and_rejects_invalid_headers() {
        let auth = PlainAuthenticator::new(vec![User::new("a".into(), "b:c".into())]);
        let mut headers = HeaderMap::new();
        assert!(authorized(&headers, &PlainAuthenticator::new(vec![])));
        assert!(!authorized(&headers, &auth));
        for value in [
            "Bearer YTpiOmM=", "Basic !", "Basic /w==", "Basic YQ==", "Basic YTpi",
        ] {
            headers.insert(PROXY_AUTHORIZATION, value.parse().unwrap());
            assert!(!authorized(&headers, &auth));
        }
        headers.insert(PROXY_AUTHORIZATION, "bAsIc  YTpiOmM=".parse().unwrap());
        assert!(authorized(&headers, &auth));
    }
}
