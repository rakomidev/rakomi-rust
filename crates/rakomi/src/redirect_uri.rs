//! The shapes of `redirect_uri` and `post_logout_redirect_uri` a Rakomi OAuth client can register, checked before a
//! value is put in a URL, so a refused value fails at the call site with its reason:
//!
//! - https with a host;
//! - http only on 127.0.0.1, [::1] or localhost (RFC 8252, sections 7.3 and 8.3);
//! - a private-use scheme in reverse-DNS form (RFC 8252, section 7.1, for example `com.example.app:/callback`) with
//!   a host or a path beyond "/", outside the script and local-resource schemes and the namespaces of
//!   operating-system and browser vendors;
//! - never a fragment (RFC 6749, section 3.1.2) and never a `*`.
//!
//! Whether a client registered the exact value is decided by the server.

use crate::is_loopback;

const DENIED_SCHEMES: [&str; 11] = [
    "javascript",
    "data",
    "file",
    "blob",
    "about",
    "vbscript",
    "intent",
    "filesystem",
    "chrome",
    "ms-appx",
    "ms-appx-web",
];
const VENDOR_NAMESPACES: [&str; 14] = [
    "apple",
    "com.apple",
    "microsoft",
    "com.microsoft",
    "windows",
    "com.windows",
    "google",
    "com.google",
    "android",
    "com.android",
    "chrome",
    "org.chromium",
    "mozilla",
    "org.mozilla",
];
const VENDOR_LABEL_PREFIXES: [&str; 3] = ["ms-", "x-apple", "android-"];

/// The reason `uri` cannot be registered, or `None` when its shape can.
pub(crate) fn shape_error(uri: &str) -> Option<&'static str> {
    const INVALID: Option<&str> = Some("is not a valid URL");
    if uri.is_empty() {
        return Some("must be a non-empty string");
    }
    if uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return INVALID;
    }
    if uri.contains('#') {
        return Some("must not carry a fragment");
    }
    if uri.contains('*') {
        return Some("must not carry a wildcard");
    }
    let Some((scheme, rest)) = uri.split_once(':') else {
        return INVALID;
    };
    let scheme_is_valid = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b));
    if !scheme_is_valid {
        return INVALID;
    }
    let scheme = scheme.to_ascii_lowercase();
    // The authority, when there is one, and what follows it.
    let (authority, rest) = match rest.strip_prefix("//") {
        Some(rest) => rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len())),
        None => ("", rest),
    };
    if scheme == "http" || scheme == "https" {
        if authority.contains(['@', '\\']) {
            return INVALID;
        }
        let host = match authority.rsplit_once(':') {
            Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
            _ => authority,
        };
        if host.is_empty() {
            return INVALID;
        }
        return (scheme == "http" && !is_loopback(host))
            .then_some("must use https (http only on 127.0.0.1, [::1] or localhost)");
    }
    if !scheme.contains('.') {
        return Some(
            "has a private-use scheme that is not a reverse-DNS name, e.g. com.example.app",
        );
    }
    if DENIED_SCHEMES.contains(&scheme.as_str()) {
        return Some("has a scheme that is not allowed");
    }
    if is_vendor_scheme(&scheme) {
        return Some("has a scheme that belongs to an operating-system or browser vendor");
    }
    let path = rest.split('?').next().unwrap_or_default();
    (authority.is_empty() && matches!(path, "" | "/"))
        .then_some("must carry a host or a path beyond \"/\"")
}

fn is_vendor_scheme(scheme: &str) -> bool {
    VENDOR_NAMESPACES.iter().any(|ns| {
        scheme
            .strip_prefix(ns)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    }) || VENDOR_LABEL_PREFIXES
        .iter()
        .any(|prefix| scheme.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::shape_error;

    #[test]
    fn refuses_what_no_client_can_register() {
        for uri in [
            "",
            "https://",
            "https://:443/",
            "https://u@app.test/cb",
            "https://app.test\\@evil.test/",
            "https://app.test/a b",
            "https://app.test/\n",
            "https://app.test/#f",
            "https://*.app.test/",
            "http://127.0.0.1.evil.test/cb",
            "http://app.test/cb",
            "/cb",
            "1x:/cb",
            "myapp:/cb",
            "javascript:alert(1)",
            "com.example.app:",
            "com.example.app:/",
            "com.example.app://",
            "com.example.app:/?x=1",
            "com.apple.app:/cb",
            "ms-app.x:/cb",
            "data.x",
        ] {
            assert!(shape_error(uri).is_some(), "{uri:?}");
        }
    }

    #[test]
    fn accepts_what_a_client_can_register() {
        for uri in [
            "https://app.test",
            "HTTPS://app.test:8443/cb?x=1",
            "http://[::1]:8080/cb",
            "http://127.0.0.1/cb",
            "http://localhost:3000/cb",
            "com.example.app:/cb",
            "com.example.app://x",
            "com.appleseed.app:/cb",
        ] {
            assert_eq!(shape_error(uri), None, "{uri:?}");
        }
    }
}
