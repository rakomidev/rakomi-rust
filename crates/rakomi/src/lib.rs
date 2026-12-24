//! Client for [Rakomi](https://rakomi.com): [`Client`] signs users in with the authorization code flow and PKCE,
//! refreshes and revokes tokens, builds the logout URL and verifies access tokens for an API. [`discover`] reads an
//! issuer's metadata and key set on its own.
//!
//! # Discovery
//!
//! [`discover`] reads the issuer's configuration from the first of these that can be fetched and
//! read:
//!
//! 1. OAuth 2.0 Authorization Server Metadata (RFC 8414, section 3.1), with the well-known segment
//!    between the host and the issuer's path:
//!    `https://host/.well-known/oauth-authorization-server/t/x` for the issuer `https://host/t/x`;
//! 2. OpenID Connect Discovery 1.0, section 4, with the segment appended:
//!    `https://host/t/x/.well-known/openid-configuration`.
//!
//! A URL whose document cannot be fetched or read (a failed request, a status other than 200, a
//! redirect, a body over 1 MiB, invalid JSON, or JSON that is not an object) moves on to the next
//! URL. A document that is a JSON object is read: it must pass every check below, or discovery
//! stops without trying the next URL. A document that starts as an object and nests more than 127
//! levels deep, or holds a `\u` escape of an unpaired UTF-16 surrogate, stops discovery as well,
//! even when it is also malformed. A body that is not valid UTF-8 moves on, whatever charset its
//! `Content-Type` names; a valid UTF-8 body is read and checked whatever charset it names. Then it fetches the JSON Web Key Set the configuration
//! names in `jwks_uri`.
//!
//! The checks applied, in this order:
//!
//! - the issuer passed in is an `https` URL with a host and without user information, a query or a
//!   fragment (plain `http` only for the loopback hosts `localhost`, `127.0.0.1` and `[::1]`);
//! - the `issuer` value in the configuration is exactly the issuer you asked for, character for
//!   character (RFC 8414, section 3.3; OpenID Connect Discovery 1.0, section 4.3);
//! - the required fields are present and non-empty: `issuer`, `authorization_endpoint`,
//!   `token_endpoint`, `jwks_uri` and `response_types_supported`, and in an OpenID Connect
//!   configuration also `subject_types_supported` and `id_token_signing_alg_values_supported`;
//! - `jwks_uri` and every member whose name ends in `_endpoint` is a string holding an `https` URL
//!   without user information (plain `http` only when both the issuer and the URL are on a
//!   loopback host); all of them except `authorization_endpoint` and `end_session_endpoint` are on
//!   the issuer's origin (scheme, host, port); the `*_supported` lists this crate models are arrays
//!   of strings;
//! - the key set holds at least one key, and every key has a `kty` and no private or secret member;
//! - no request follows a redirect, a response body is read up to 1 MiB, and the whole call has
//!   one deadline ([`DEFAULT_TIMEOUT`] unless you pass another one).
//!
//! For Rakomi, `issuer` is the issuer of the environment whose tokens you accept, exactly as its
//! tokens carry it in `iss`. There is no default: `https://api.rakomi.com` on its own is the issuer of
//! the Rakomi platform, not of your tenant, and its keys never verify your tokens.
//!
//! ```no_run
//! let discovery = rakomi::discover("https://api.rakomi.com/t/tn_…")?;
//! println!("token endpoint: {}", discovery.metadata.token_endpoint);
//! println!("{} signing keys", discovery.jwks.keys.len());
//! # Ok::<(), rakomi::Error>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod client;
mod jwt;
mod redirect_uri;
mod roots;
mod transport;

use std::fmt;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use ureq::tls::{RootCerts, TlsConfig};

pub use client::{
    AccessTokenChecks, AuthorizationParams, AuthorizationRequest, Client, ClientAuthMethod,
    ClientBuilder, CodeExchange, EndSessionParams, EndSessionRequest, TokenSet, TokenTypeHint,
    VerifiedAccessToken, DEFAULT_SCOPE,
};
pub use transport::{NotSent, Request, Response, Transport};

/// The deadline [`discover`] applies to the whole call, every request together.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest response body read, in bytes.
pub const MAX_BODY_BYTES: u64 = 1024 * 1024;

const WELL_KNOWN_PATH: &str = "/.well-known/openid-configuration";

const AUTHORIZATION_SERVER_WELL_KNOWN_PATH: &str = "/.well-known/oauth-authorization-server";

/// Hosts plain `http` is accepted for, compared after ASCII lowercasing.
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// Deepest nesting of arrays and objects a configuration may have. serde_json parses up to 127
/// levels, so a document within this depth never meets the parser's own recursion limit.
const MAX_DEPTH: usize = 127;

/// Longest issuer or URL an error message shows, in characters.
const SHOWN_CHARS: usize = 80;

/// Endpoints the browser is sent to. `jwks_uri` and every other endpoint, which a client may send a
/// credential, a code or a token to, must be on the issuer's origin.
const BROWSER_ENDPOINTS: [&str; 2] = ["authorization_endpoint", "end_session_endpoint"];

const MISSING_ISSUER: &str = "the issuer is required and has no default: pass the issuer of the \
     environment whose tokens you accept, the exact iss value they carry";

/// Fields every configuration must carry.
const REQUIRED_FIELDS: [&str; 5] = [
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
    "response_types_supported",
];

/// Fields an OpenID Connect configuration must carry as well.
const REQUIRED_OPENID_FIELDS: [&str; 2] = [
    "subject_types_supported",
    "id_token_signing_alg_values_supported",
];

/// Fields that, when present, must be arrays of strings.
const STRING_ARRAY_FIELDS: [&str; 9] = [
    "response_types_supported",
    "subject_types_supported",
    "id_token_signing_alg_values_supported",
    "scopes_supported",
    "grant_types_supported",
    "response_modes_supported",
    "token_endpoint_auth_methods_supported",
    "code_challenge_methods_supported",
    "claims_supported",
];

/// The result of [`discover`]: the provider configuration and its key set.
#[derive(Debug, Clone, PartialEq)]
pub struct Discovery {
    /// The provider configuration.
    pub metadata: ProviderMetadata,
    /// The key set fetched from [`ProviderMetadata::jwks_uri`].
    pub jwks: Jwks,
    /// The `max-age` in seconds of the key set's `Cache-Control` header, when it has one.
    pub jwks_max_age: Option<u64>,
}

/// Authorization server configuration: OAuth 2.0 Authorization Server Metadata (RFC 8414,
/// section 2) or OpenID Provider metadata (OpenID Connect Discovery 1.0, section 3).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProviderMetadata {
    /// The issuer identifier.
    pub issuer: String,
    /// URL of the authorization endpoint.
    pub authorization_endpoint: String,
    /// URL of the token endpoint.
    pub token_endpoint: String,
    /// URL of the JSON Web Key Set.
    pub jwks_uri: String,
    /// URL of the UserInfo endpoint.
    pub userinfo_endpoint: Option<String>,
    /// URL of the token revocation endpoint (RFC 7009).
    pub revocation_endpoint: Option<String>,
    /// URL of the end-session (logout) endpoint.
    pub end_session_endpoint: Option<String>,
    /// Supported `response_type` values.
    pub response_types_supported: Vec<String>,
    /// Supported subject identifier types; empty when RFC 8414 metadata does not publish them.
    pub subject_types_supported: Vec<String>,
    /// Supported ID token signing algorithms; empty when RFC 8414 metadata does not publish them.
    pub id_token_signing_alg_values_supported: Vec<String>,
    /// Supported scopes.
    pub scopes_supported: Option<Vec<String>>,
    /// Supported grant types.
    pub grant_types_supported: Option<Vec<String>>,
    /// Every other member of the configuration. Members named `*_endpoint` and the `*_supported`
    /// lists named above have been checked; the rest are unchecked.
    pub other: Map<String, Value>,
}

impl ProviderMetadata {
    /// Whether the issuer sends `iss` with every authorization response (RFC 9207).
    pub fn authorization_response_iss_parameter_supported(&self) -> bool {
        self.other
            .get("authorization_response_iss_parameter_supported")
            == Some(&Value::Bool(true))
    }

    /// Parses and checks an OpenID Connect provider configuration document that was published for
    /// `expected_issuer`.
    pub fn from_json(expected_issuer: &str, body: &str) -> Result<Self, Error> {
        Self::parse(expected_issuer, body, true)
    }

    fn parse(expected_issuer: &str, body: &str, openid_configuration: bool) -> Result<Self, Error> {
        let issuer_host = check_issuer(expected_issuer)?;
        if let Some(refusal) = refusal(body) {
            // A root object the parser refuses for its depth or for an unpaired surrogate was
            // received as an object, so it stops discovery like any other object that fails a
            // check, whatever else is wrong with it. Any other root is not an object and moves on
            // to the next URL. Only JSON whitespace (RFC 8259, section 2) may come before the
            // "{"; a body opening with other Unicode whitespace is not an object.
            let starts_as_object = body
                .trim_start_matches([' ', '\t', '\n', '\r'])
                .starts_with('{');
            return Err(match (starts_as_object, refusal) {
                (true, Refusal::TooDeep) => Error::TooDeep,
                (true, Refusal::UnpairedSurrogate) => Error::UnpairedSurrogate,
                (false, _) => Error::Json {
                    document: Document::Configuration,
                    source: "the document is not valid JSON".into(),
                },
            });
        }
        let value: Value = serde_json::from_str(body).map_err(|e| Error::Json {
            document: Document::Configuration,
            source: parse_reason(&e),
        })?;
        let Value::Object(mut doc) = value else {
            return Err(Error::Json {
                document: Document::Configuration,
                source: "the document is not a JSON object".into(),
            });
        };

        match doc.get("issuer") {
            None => {
                return Err(Error::MissingField {
                    document: Document::Configuration,
                    field: "issuer",
                })
            }
            Some(Value::String(actual)) if actual == expected_issuer => {}
            Some(Value::String(actual)) => {
                return Err(Error::IssuerMismatch {
                    expected: expected_issuer.to_owned(),
                    actual: actual.clone(),
                })
            }
            Some(_) => {
                return Err(Error::WrongType {
                    field: "issuer".to_owned(),
                })
            }
        }

        let openid_fields: &[&'static str] = if openid_configuration {
            &REQUIRED_OPENID_FIELDS
        } else {
            &[]
        };
        for field in REQUIRED_FIELDS.iter().chain(openid_fields) {
            let missing = match doc.get(*field) {
                None => true,
                Some(Value::String(s)) => s.is_empty(),
                Some(Value::Array(a)) => a.is_empty(),
                Some(_) => false,
            };
            if missing {
                return Err(Error::MissingField {
                    document: Document::Configuration,
                    field,
                });
            }
        }

        let loopback_issuer = is_loopback(issuer_host);
        for (name, value) in &doc {
            if name != "jwks_uri" && !name.ends_with("_endpoint") {
                continue;
            }
            let Value::String(url) = value else {
                return Err(Error::WrongType {
                    field: name.clone(),
                });
            };
            if !is_acceptable_url(url, loopback_issuer) {
                return Err(Error::InsecureUrl {
                    field: name.clone(),
                });
            }
            if !BROWSER_ENDPOINTS.contains(&name.as_str()) && !same_origin(url, expected_issuer) {
                return Err(Error::ForeignOrigin {
                    field: name.clone(),
                });
            }
        }
        for field in STRING_ARRAY_FIELDS {
            match doc.get(field) {
                None => {}
                Some(Value::Array(items)) if items.iter().all(Value::is_string) => {}
                Some(_) => {
                    return Err(Error::WrongType {
                        field: field.to_owned(),
                    })
                }
            }
        }

        let mut string = |name: &str| match doc.remove(name) {
            Some(Value::String(s)) => Some(s),
            _ => None,
        };
        let issuer = string("issuer").unwrap_or_default();
        let authorization_endpoint = string("authorization_endpoint").unwrap_or_default();
        let token_endpoint = string("token_endpoint").unwrap_or_default();
        let jwks_uri = string("jwks_uri").unwrap_or_default();
        let userinfo_endpoint = string("userinfo_endpoint");
        let revocation_endpoint = string("revocation_endpoint");
        let end_session_endpoint = string("end_session_endpoint");
        let mut list = |name: &str| match doc.remove(name) {
            Some(Value::Array(items)) => Some(
                items
                    .into_iter()
                    .filter_map(|v| match v {
                        Value::String(s) => Some(s),
                        _ => None,
                    })
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        };
        let response_types_supported = list("response_types_supported").unwrap_or_default();
        let subject_types_supported = list("subject_types_supported").unwrap_or_default();
        let id_token_signing_alg_values_supported =
            list("id_token_signing_alg_values_supported").unwrap_or_default();
        let scopes_supported = list("scopes_supported");
        let grant_types_supported = list("grant_types_supported");

        Ok(Self {
            issuer,
            authorization_endpoint,
            token_endpoint,
            jwks_uri,
            userinfo_endpoint,
            revocation_endpoint,
            end_session_endpoint,
            response_types_supported,
            subject_types_supported,
            id_token_signing_alg_values_supported,
            scopes_supported,
            grant_types_supported,
            other: doc,
        })
    }
}

/// What makes a body that starts as a JSON object one the parser refuses although it was received
/// as an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// More than [`MAX_DEPTH`] arrays and objects inside one another.
    TooDeep,
    /// A `\u` escape of a UTF-16 surrogate that is not half of a pair.
    UnpairedSurrogate,
}

/// Scans `body` before parsing, so the answer does not depend on how far the text is valid JSON:
/// whether it nests more than [`MAX_DEPTH`] levels deep (counting the brackets outside strings) or
/// holds a `\u` escape of an unpaired surrogate inside a string, whichever comes first.
fn refusal(body: &str) -> Option<Refusal> {
    let b = body.as_bytes();
    let unit = |at: usize| {
        b.get(at..at + 4)
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u16::from_str_radix(hex, 16).ok())
    };
    let (mut i, mut depth, mut in_string) = (0, 0usize, false);
    while i < b.len() {
        if in_string {
            match b[i] {
                b'"' => in_string = false,
                b'\\' if b.get(i + 1) == Some(&b'u') && unit(i + 2).is_some() => {
                    let first = unit(i + 2).unwrap_or_default();
                    i += 6;
                    if (0xD800..0xDC00).contains(&first) {
                        let low = (b.get(i..i + 2) == Some(b"\\u"))
                            .then(|| unit(i + 2))
                            .flatten()
                            .filter(|u| (0xDC00..0xE000).contains(u));
                        if low.is_none() {
                            return Some(Refusal::UnpairedSurrogate);
                        }
                        i += 6;
                    } else if (0xDC00..0xE000).contains(&first) {
                        return Some(Refusal::UnpairedSurrogate);
                    }
                    continue;
                }
                b'\\' => i += 1,
                _ => {}
            }
        } else {
            match b[i] {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > MAX_DEPTH {
                        return Some(Refusal::TooDeep);
                    }
                }
                b'}' | b']' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Members of a JSON Web Key that carry private or secret key material (RFC 7518, sections 6.3.2
/// and 6.4). A key set holding one is refused.
const PRIVATE_KEY_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// A JSON Web Key Set (RFC 7517, section 5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Jwks {
    /// The keys in the set.
    pub keys: Vec<Jwk>,
    /// The issuer's revocation epoch (a positive number of seconds since the Unix epoch): once it is
    /// in the past, tokens issued before it are revoked.
    #[serde(
        default,
        deserialize_with = "positive_integer",
        skip_serializing_if = "Option::is_none"
    )]
    pub revocation_epoch: Option<u64>,
}

/// A positive integer, or `None` for any other value.
fn positive_integer<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<u64>, D::Error> {
    Ok(Value::deserialize(value)?.as_u64().filter(|n| *n > 0))
}

/// A JSON Web Key (RFC 7517, section 4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Jwk {
    /// Key type, such as `RSA` or `EC`.
    pub kty: String,
    /// Key identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Algorithm the key is meant for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    /// Intended use (`sig` or `enc`).
    #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
    pub use_: Option<String>,
    /// The key's other parameters (for example `n` and `e`, or `crv`, `x` and `y`).
    #[serde(flatten)]
    pub params: Map<String, Value>,
}

impl Jwks {
    /// Parses and checks a JSON Web Key Set document.
    pub fn from_json(body: &str) -> Result<Self, Error> {
        let jwks: Jwks = serde_json::from_str(body).map_err(|e| Error::Json {
            document: Document::KeySet,
            source: parse_reason(&e),
        })?;
        if jwks.keys.is_empty() {
            return Err(Error::EmptyKeySet);
        }
        for key in &jwks.keys {
            if let Some(member) = PRIVATE_KEY_MEMBERS
                .into_iter()
                .find(|m| key.params.contains_key(*m))
            {
                return Err(Error::PrivateKeyMember { member });
            }
        }
        Ok(jwks)
    }
}

/// The parser's message as a plain reason: it can quote a value from the document (`invalid
/// type: string "…"`), so it is cut at [`SHOWN_CHARS`] characters and escaped like an issuer.
fn parse_reason(e: &serde_json::Error) -> Box<dyn std::error::Error + Send + Sync> {
    let text = e.to_string();
    let mut out: String = text.chars().take(SHOWN_CHARS).collect();
    if text.chars().count() > SHOWN_CHARS {
        out.push('…');
    }
    out.escape_debug().to_string().into()
}

/// Fetches and checks the provider configuration of `issuer` and its key set, within
/// [`DEFAULT_TIMEOUT`] for the whole call.
pub fn discover(issuer: &str) -> Result<Discovery, Error> {
    discover_with_timeout(issuer, DEFAULT_TIMEOUT)
}

/// Like [`discover`], with a deadline of your choice for the whole call (every request
/// together). When it passes, discovery stops with [`Error::Timeout`].
pub fn discover_with_timeout(issuer: &str, timeout: Duration) -> Result<Discovery, Error> {
    let issuer_host = check_issuer(issuer)?;
    let now = Instant::now();
    // A timeout too long to add to the clock is capped at a year; it never runs out in practice.
    let deadline = now
        .checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_secs(365 * 24 * 60 * 60));
    let agent = agent(is_loopback(issuer_host), RootCerts::WebPki);
    discover_using(issuer, deadline, |url, left| fetch(&agent, url, left))
}

/// The built-in HTTP client: TLS certificates verified, no redirect followed, plain `http` only for a
/// loopback issuer. No connection is kept: a request on one the server has just closed would end
/// without an answer.
fn agent(loopback_issuer: bool, roots: RootCerts) -> ureq::Agent {
    ureq::Agent::config_builder()
        .tls_config(TlsConfig::builder().root_certs(roots).build())
        .https_only(!loopback_issuer)
        .max_redirects(0)
        .max_idle_connections(0)
        .http_status_as_error(false)
        .user_agent(concat!("rakomi-rust/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// A document read for discovery.
struct Fetched {
    body: String,
    /// The `max-age` of its `Cache-Control` header, in seconds.
    max_age: Option<u64>,
}

/// The `max-age` directive of a `Cache-Control` header, in seconds.
fn max_age(cache_control: &str) -> Option<u64> {
    cache_control.split(',').find_map(|directive| {
        let (name, seconds) = directive.split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("max-age") {
            return None;
        }
        seconds.trim().parse().ok()
    })
}

/// Runs discovery with `fetch` as the transport: the configuration from the first discovery URL
/// that can be fetched and read, then its key set. `fetch` receives the URL and the time left
/// until `deadline`; no request starts once the deadline has passed.
fn discover_using(
    issuer: &str,
    deadline: Instant,
    mut fetch: impl FnMut(&str, Duration) -> Result<Fetched, Error>,
) -> Result<Discovery, Error> {
    let mut get = |url: &str| {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Error::Timeout);
        }
        fetch(url, left)
    };
    let mut last_error = None;
    let mut found = None;
    for (url, openid_configuration) in discovery_urls(issuer)?.into_iter().zip([false, true]) {
        let parsed = get(&url)
            .and_then(|read| ProviderMetadata::parse(issuer, &read.body, openid_configuration));
        match parsed {
            Ok(metadata) => {
                found = Some(metadata);
                break;
            }
            // A deadline that passed while a request still answered (another status, a body
            // over the cap or not a document) ends discovery with the timeout: never a fall-through
            // to the next URL, nor that answer's error after the last one.
            Err(err) if falls_through(&err) && Instant::now() >= deadline => {
                return Err(Error::Timeout)
            }
            Err(err) if is_not_found(&err) => {}
            Err(err) if falls_through(&err) => last_error = Some(err),
            Err(err) => return Err(err),
        }
    }
    let Some(metadata) = found else {
        return Err(last_error.unwrap_or_else(|| Error::NoDocument {
            issuer: issuer.to_owned(),
        }));
    };
    // A key set request that fails once the deadline has passed (another status, a body over the
    // cap or not a key set) ends discovery with the timeout, as a discovery URL does.
    let timed_out = |err: Error| {
        if Instant::now() >= deadline {
            Error::Timeout
        } else {
            err
        }
    };
    let read = get(&metadata.jwks_uri)
        .map_err(key_set_request_failed)
        .map_err(timed_out)?;
    let jwks = Jwks::from_json(&read.body).map_err(timed_out)?;
    Ok(Discovery {
        metadata,
        jwks,
        jwks_max_age: read.max_age,
    })
}

/// Whether a discovery URL's failure moves on to the next URL: the document could not be
/// fetched or read (a 404 included).
fn falls_through(err: &Error) -> bool {
    matches!(
        err,
        Error::Http { .. }
            | Error::TooLarge { .. }
            | Error::UnexpectedStatus { .. }
            | Error::Json {
                document: Document::Configuration,
                ..
            }
    )
}

/// A failed key set request as an error that does not carry the `jwks_uri` value: the URL was
/// read from the configuration, and error messages name such a member, never its value.
fn key_set_request_failed(err: Error) -> Error {
    match err {
        Error::Http { url, source } => Error::KeySetRequest {
            status: None,
            source: Some(without_url(&url, source.as_ref())),
        },
        Error::UnexpectedStatus { status, .. } => Error::KeySetRequest {
            status: Some(status),
            source: None,
        },
        Error::TooLarge { .. } => Error::TooLarge {
            document: Document::KeySet,
        },
        other => other,
    }
}

/// The discovery URLs of `issuer`, in the order [`discover`] tries them: RFC 8414 metadata, then
/// the OpenID Connect configuration.
fn discovery_urls(issuer: &str) -> Result<[String; 2], Error> {
    validate_issuer(issuer)?;
    let trimmed = issuer.trim_end_matches('/');
    let authority_start = trimmed.find("://").map_or(0, |i| i + 3);
    let path_start = trimmed[authority_start..]
        .find('/')
        .map_or(trimmed.len(), |i| authority_start + i);
    let (origin, path) = trimmed.split_at(path_start);
    Ok([
        format!("{origin}{AUTHORIZATION_SERVER_WELL_KNOWN_PATH}{path}"),
        format!("{trimmed}{WELL_KNOWN_PATH}"),
    ])
}

fn is_not_found(err: &Error) -> bool {
    matches!(err, Error::UnexpectedStatus { status: 404, .. })
}

/// The URL of the OpenID Connect configuration document of `issuer`.
pub fn configuration_url(issuer: &str) -> Result<String, Error> {
    let [_, openid_configuration] = discovery_urls(issuer)?;
    Ok(openid_configuration)
}

/// Checks that `issuer` is an `https` URL with a host and without user information, a query or a
/// fragment. Plain `http` is accepted only when the host is `localhost`, `127.0.0.1` or `[::1]`.
pub fn validate_issuer(issuer: &str) -> Result<(), Error> {
    check_issuer(issuer).map(|_| ())
}

/// [`validate_issuer`], returning the issuer's host.
fn check_issuer(issuer: &str) -> Result<&str, Error> {
    if issuer.trim().is_empty() {
        return Err(Error::InvalidIssuer(MISSING_ISSUER));
    }
    if issuer.contains('?') || issuer.contains('#') {
        return Err(Error::InvalidIssuer(
            "the issuer must not have a query or a fragment",
        ));
    }
    match split_url(issuer) {
        Some((true, host)) => Ok(host),
        Some((false, host)) if is_loopback(host) => Ok(host),
        _ => Err(Error::InvalidIssuer(
            "the issuer must be an https URL with a host and without user information \
             (http only for localhost, 127.0.0.1 or [::1])",
        )),
    }
}

/// Splits an absolute `http`/`https` URL into whether it is `https` and its host. `None` when the
/// URL is empty, holds whitespace or control characters, has another scheme, has no host, carries
/// user information or a backslash in its authority, or is not accepted by the HTTP URI parser.
fn split_url(url: &str) -> Option<(bool, &str)> {
    if url.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (https, rest) = if url
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        (true, &url[8..])
    } else if url.get(..7)?.eq_ignore_ascii_case("http://") {
        (false, &url[7..])
    } else {
        return None;
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return None;
    }
    let host = match authority.rfind(':') {
        Some(i)
            if !authority[i + 1..].is_empty()
                && authority[i + 1..].bytes().all(|b| b.is_ascii_digit()) =>
        {
            &authority[..i]
        }
        _ => authority,
    };
    if host.is_empty() || (host.starts_with('[') != host.ends_with(']')) {
        return None;
    }
    let parsed: ureq::http::Uri = url.parse().ok()?;
    parsed.authority()?;
    Some((https, host))
}

fn is_loopback(host: &str) -> bool {
    LOOPBACK_HOSTS
        .iter()
        .any(|loopback| host.eq_ignore_ascii_case(loopback))
}

/// Whether two URLs [`split_url`] accepts have the same scheme, host and port.
fn same_origin(a: &str, b: &str) -> bool {
    let origin = |url: &str| {
        let (https, host) = split_url(url)?;
        let rest = &url[url.find("://")? + 3 + host.len()..];
        let port = rest.strip_prefix(':').map_or("", |rest| {
            &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())]
        });
        let port = match port {
            "" if https => 443,
            "" => 80,
            port => port.parse::<u16>().ok()?,
        };
        Some((https, host.to_ascii_lowercase(), port))
    };
    matches!((origin(a), origin(b)), (Some(a), Some(b)) if a == b)
}

/// Whether a URL read from a configuration is acceptable: `https`, or plain `http` only when both
/// the issuer and the URL are on a loopback host.
fn is_acceptable_url(url: &str, loopback_issuer: bool) -> bool {
    match split_url(url) {
        Some((true, _)) => true,
        Some((false, host)) => loopback_issuer && is_loopback(host),
        None => false,
    }
}

/// A failed request as an [`Error`]. The URL is kept in `url`, which the message shows cut and
/// escaped; the reason never repeats it (see [`without_url`]).
fn request_failed(url: &str, e: ureq::Error) -> Error {
    match e {
        ureq::Error::Timeout(_) => Error::Timeout,
        ureq::Error::BodyExceedsLimit(_) => Error::TooLarge {
            document: Document::Configuration,
        },
        ureq::Error::StatusCode(status) => Error::UnexpectedStatus {
            url: url.to_owned(),
            status,
        },
        e => Error::Http {
            url: url.to_owned(),
            source: without_url(url, &e),
        },
    }
}

/// The message of `source` as a plain reason that holds no part of `url`, whatever kind of error
/// it is: the URL, its authority and its host are cut out in any ASCII letter case (schemes and
/// host names are case-insensitive, and a client may print them lowercased), so is every other
/// word holding "://", and the rest is escaped (an error can carry text the server sent).
fn without_url(
    url: &str,
    source: &(dyn std::error::Error + 'static),
) -> Box<dyn std::error::Error + Send + Sync> {
    let mut text = source.to_string();
    let authority = url.find("://").map(|i| {
        let rest = &url[i + 3..];
        &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())]
    });
    let host = authority.map(|a| {
        let a = &a[a.rfind('@').map_or(0, |i| i + 1)..];
        match a.rfind(':') {
            Some(i) if !a.ends_with(']') => &a[..i],
            _ => a,
        }
    });
    for part in [Some(url), authority, host].into_iter().flatten() {
        text = replace_ignoring_ascii_case(&text, part, "<url>");
    }
    let text = text
        .split(' ')
        .map(|word| if word.contains("://") { "<url>" } else { word })
        .collect::<Vec<_>>()
        .join(" ");
    text.escape_debug().to_string().into()
}

/// `text` with every occurrence of `part`, compared ignoring ASCII letter case, replaced by `with`.
/// An empty `part` occurs nowhere: `text` is returned unchanged.
fn replace_ignoring_ascii_case(text: &str, part: &str, with: &str) -> String {
    if part.is_empty() {
        return text.to_owned();
    }
    // ASCII lowercasing keeps every byte offset, so positions found in the lowercased copy are
    // positions in `text`, and they fall on character boundaries because `part` is valid UTF-8.
    let (haystack, needle) = (text.to_ascii_lowercase(), part.to_ascii_lowercase());
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(found) = haystack[at..].find(&needle) {
        out.push_str(&text[at..at + found]);
        out.push_str(with);
        at += found + needle.len();
    }
    out.push_str(&text[at..]);
    out
}

fn fetch(agent: &ureq::Agent, url: &str, left: Duration) -> Result<Fetched, Error> {
    let failed = |e: ureq::Error| request_failed(url, e);
    let mut response = agent
        .get(url)
        .header("Accept", "application/json")
        .config()
        .timeout_global(Some(left))
        .build()
        .call()
        .map_err(failed)?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(Error::UnexpectedStatus {
            url: url.to_owned(),
            status,
        });
    }
    let max_age = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .and_then(max_age);
    // The body is checked as UTF-8 here, on the bytes the server sent, whatever charset its
    // `Content-Type` names: a valid UTF-8 body is read and checked like any other, a body that is
    // not valid UTF-8 moves on. ureq's `charset` feature (off here, but any other crate in a build
    // can turn it on) would decode a `text/*` body naming another charset to UTF-8 before the SDK
    // sees it, so the raw bytes cannot be had; only then is the body refused unread, as not UTF-8.
    let body = response.body_mut();
    if client_transcodes(body.mime_type(), body.charset()) {
        return Err(not_utf8(
            url,
            "body names a charset the HTTP client decodes, so its bytes cannot be checked as UTF-8",
        ));
    }
    let bytes = body
        .with_config()
        .limit(MAX_BODY_BYTES)
        .read_to_vec()
        .map_err(failed)?;
    let body = String::from_utf8(bytes).map_err(|_| not_utf8(url, "body is not valid UTF-8"))?;
    Ok(Fetched { body, max_age })
}

/// A body that is not UTF-8 as a failed request, so discovery moves on to the next URL.
fn not_utf8(url: &str, reason: &'static str) -> Error {
    Error::Http {
        url: url.to_owned(),
        source: reason.into(),
    }
}

/// Whether ureq, as built here, would hand over a response body with this MIME type and charset
/// as other bytes than the server sent (only with its `charset` feature, for a `text/*` body
/// naming a charset it knows other than UTF-8). Asked of ureq itself by reading a probe body built
/// with the same `Content-Type` parts, so the answer follows ureq's own rules (labels, quoting)
/// and whichever features are on, with no list kept here.
fn client_transcodes(mime_type: Option<&str>, charset: Option<&str>) -> bool {
    const PROBE: &[u8] = b"\xc3\xa9";
    let (Some(mime_type), Some(charset)) = (mime_type, charset) else {
        return false;
    };
    let mut probe = ureq::Body::builder()
        .mime_type(mime_type)
        .charset(charset)
        .data(PROBE);
    probe.read_to_vec().map_or(true, |read| read != PROBE)
}

/// An issuer, URL or field name as an error message shows it: without user information, at most
/// [`SHOWN_CHARS`] characters, quoted and escaped. `{:?}` escapes every character Rust does not
/// count as printable, which covers the Unicode categories Cc, Cf, Cn, Co, Zl and Zp (DEL, C1
/// controls, NEL, bidirectional controls, unassigned and private-use code points, U+2028 and
/// U+2029).
fn shown(value: &str) -> String {
    let stripped;
    let mut value = value;
    if let Some(scheme_end) = value.find("://").map(|i| i + 3) {
        let rest = &value[scheme_end..];
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if let Some(at) = rest[..authority_end].rfind('@') {
            stripped = format!("{}{}", &value[..scheme_end], &rest[at + 1..]);
            value = &stripped;
        }
    }
    let mut out: String = value.chars().take(SHOWN_CHARS).collect();
    if value.chars().count() > SHOWN_CHARS {
        out.push('…');
    }
    format!("{out:?}")
}

/// Which document an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Document {
    /// The provider configuration.
    Configuration,
    /// The JSON Web Key Set.
    KeySet,
}

impl fmt::Display for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Document::Configuration => "provider configuration",
            Document::KeySet => "key set",
        })
    }
}

/// A refusal of the authorization server, or an answer of it that cannot be used.
///
/// The message never holds a client secret, an authorization code, a PKCE verifier or a token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OAuthError {
    /// `oauth/<error>` as the server sent it (`oauth/invalid_grant`, `oauth/access_denied`, …; an
    /// unknown one is `oauth/server_error`), `oauth/issuer_mismatch`,
    /// `oauth/invalid_token_response`, `oauth/network_error` or `oauth/temporarily_unavailable`.
    pub code: String,
    /// What happened.
    pub message: String,
    /// The HTTP status, when the server answered.
    pub status: Option<u16>,
    /// The `error` the server sent (RFC 6749, section 5.2).
    pub error: Option<String>,
    /// The `error_description` the server sent.
    pub error_description: Option<String>,
    /// The `X-Request-Id` header, or `request_id` in the body.
    pub request_id: Option<String>,
    /// How long to wait before trying again, from the `Retry-After` header (at most 120 seconds).
    pub retry_after: Option<Duration>,
}

impl From<OAuthError> for Error {
    fn from(error: OAuthError) -> Self {
        Error::OAuth(Box::new(error))
    }
}

/// Every failure of this crate. [`Error::code`] is stable and is what callers compare.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A missing or invalid option of the [`Client`] or of a call, found before any request.
    Config {
        /// `config/missing_client_id`, `config/invalid_option`, `config/missing_pin`,
        /// `config/missing_nonce` or `config/unsupported_operation`.
        code: &'static str,
        /// What is wrong.
        reason: String,
    },
    /// The `state` returned to the redirect URI is not the one stored for this sign-in.
    StateMismatch,
    /// The authorization server refused a request, or sent an answer that cannot be used.
    OAuth(Box<OAuthError>),
    /// The outcome of a refresh is unknown: the server may have rotated the refresh token and its
    /// answer was lost. End the session and sign the user in again; never present that token again.
    RefreshOutcomeUnknown,
    /// A token failed verification.
    Token {
        /// `token/…`, `jwks/fetch_failed`, `jwks/no_matching_key` or `auth/environment_mismatch`.
        code: &'static str,
        /// What is wrong.
        reason: String,
    },
    /// `jwks_uri` or an endpoint a client may send a credential, a code or a token to is not on the
    /// issuer's origin.
    ForeignOrigin {
        /// The configuration member holding the URL.
        field: String,
    },
    /// A document is larger than [`MAX_BODY_BYTES`].
    TooLarge {
        /// The document.
        document: Document,
    },
    /// The issuer given is not acceptable.
    InvalidIssuer(&'static str),
    /// A URL in the configuration is not an acceptable `https` URL.
    InsecureUrl {
        /// The configuration member holding the URL.
        field: String,
    },
    /// A member of the configuration has the wrong JSON type.
    WrongType {
        /// The configuration member.
        field: String,
    },
    /// The configuration names an issuer other than the one requested.
    IssuerMismatch {
        /// The issuer requested.
        expected: String,
        /// The issuer in the configuration.
        actual: String,
    },
    /// A required field is missing or empty.
    MissingField {
        /// The document.
        document: Document,
        /// The field.
        field: &'static str,
    },
    /// The key set holds no keys.
    EmptyKeySet,
    /// A key of the key set carries a private or secret member (RFC 7518, sections 6.3.2 and 6.4).
    PrivateKeyMember {
        /// The member.
        member: &'static str,
    },
    /// The configuration starts as a JSON object and nests arrays and objects more than 127 levels
    /// deep, whether or not the rest of it is valid JSON.
    TooDeep,
    /// The configuration starts as a JSON object and holds a `\u` escape of a UTF-16 surrogate
    /// that is not half of a pair, whether or not the rest of it is valid JSON.
    UnpairedSurrogate,
    /// A document is not valid JSON of the expected shape.
    Json {
        /// The document.
        document: Document,
        /// Why: the parser's message cut at 80 characters and escaped, or a plain reason.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The request failed: connection, TLS or a body that is not UTF-8.
    Http {
        /// The URL requested.
        url: String,
        /// Why the request failed: the HTTP client's message without any part of the URL,
        /// escaped.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The server answered with a status other than 200 (a redirect included).
    UnexpectedStatus {
        /// The URL requested.
        url: String,
        /// The status code.
        status: u16,
    },
    /// The request for the key set at `jwks_uri` failed. The URL is not repeated: it was read from
    /// the configuration.
    KeySetRequest {
        /// The status code, when the server answered with a status other than 200.
        status: Option<u16>,
        /// Why the request failed, when the request itself failed: the HTTP client's message
        /// without any part of the URL, escaped.
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    /// Neither discovery URL serves a document (both answered 404).
    NoDocument {
        /// The issuer requested.
        issuer: String,
    },
    /// The deadline of the discovery call passed.
    Timeout,
}

impl Error {
    /// The stable code of this error, `"namespace/name"`: for example `config/missing_issuer`,
    /// `discovery/timeout`, `state/mismatch`, `oauth/invalid_grant` or `token/expired`.
    pub fn code(&self) -> &str {
        match self {
            Error::Config { code, .. } | Error::Token { code, .. } => code,
            Error::StateMismatch => "state/mismatch",
            Error::OAuth(error) => &error.code,
            Error::RefreshOutcomeUnknown => "auth/refresh_outcome_unknown",
            Error::InvalidIssuer(MISSING_ISSUER) => "config/missing_issuer",
            Error::InvalidIssuer(_) => "config/invalid_issuer",
            Error::IssuerMismatch { .. } => "discovery/issuer_mismatch",
            Error::TooLarge { .. } => "discovery/too_large",
            Error::Timeout => "discovery/timeout",
            Error::Http { .. }
            | Error::UnexpectedStatus { .. }
            | Error::KeySetRequest { .. }
            | Error::NoDocument { .. } => "discovery/failed",
            Error::InsecureUrl { .. }
            | Error::ForeignOrigin { .. }
            | Error::WrongType { .. }
            | Error::MissingField { .. }
            | Error::EmptyKeySet
            | Error::PrivateKeyMember { .. }
            | Error::TooDeep
            | Error::UnpairedSurrogate
            | Error::Json { .. } => "discovery/invalid_document",
        }
    }

    /// What the authorization server said, when this is an [`Error::OAuth`].
    pub fn oauth(&self) -> Option<&OAuthError> {
        match self {
            Error::OAuth(error) => Some(error),
            _ => None,
        }
    }

    /// The same error for another caller that waited for it. Sources are kept as their text.
    fn duplicate(&self) -> Self {
        let plain = |source: &(dyn std::error::Error + Send + Sync)| source.to_string().into();
        match self {
            Error::Config { code, reason } => Error::Config {
                code,
                reason: reason.clone(),
            },
            Error::StateMismatch => Error::StateMismatch,
            Error::OAuth(error) => Error::OAuth(error.clone()),
            Error::RefreshOutcomeUnknown => Error::RefreshOutcomeUnknown,
            Error::Token { code, reason } => Error::Token {
                code,
                reason: reason.clone(),
            },
            Error::ForeignOrigin { field } => Error::ForeignOrigin {
                field: field.clone(),
            },
            Error::TooLarge { document } => Error::TooLarge {
                document: *document,
            },
            Error::InvalidIssuer(reason) => Error::InvalidIssuer(reason),
            Error::InsecureUrl { field } => Error::InsecureUrl {
                field: field.clone(),
            },
            Error::WrongType { field } => Error::WrongType {
                field: field.clone(),
            },
            Error::IssuerMismatch { expected, actual } => Error::IssuerMismatch {
                expected: expected.clone(),
                actual: actual.clone(),
            },
            Error::MissingField { document, field } => Error::MissingField {
                document: *document,
                field,
            },
            Error::EmptyKeySet => Error::EmptyKeySet,
            Error::PrivateKeyMember { member } => Error::PrivateKeyMember { member },
            Error::TooDeep => Error::TooDeep,
            Error::UnpairedSurrogate => Error::UnpairedSurrogate,
            Error::Json { document, source } => Error::Json {
                document: *document,
                source: plain(source.as_ref()),
            },
            Error::Http { url, source } => Error::Http {
                url: url.clone(),
                source: plain(source.as_ref()),
            },
            Error::UnexpectedStatus { url, status } => Error::UnexpectedStatus {
                url: url.clone(),
                status: *status,
            },
            Error::KeySetRequest { status, source } => Error::KeySetRequest {
                status: *status,
                source: source.as_ref().map(|source| plain(source.as_ref())),
            },
            Error::NoDocument { issuer } => Error::NoDocument {
                issuer: issuer.clone(),
            },
            Error::Timeout => Error::Timeout,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config { reason, .. } | Error::Token { reason, .. } => f.write_str(reason),
            Error::StateMismatch => {
                f.write_str("the state of the callback is not the one stored for this sign-in")
            }
            Error::OAuth(error) => f.write_str(&error.message),
            Error::RefreshOutcomeUnknown => f.write_str(
                "the outcome of the refresh is unknown: end the session and never present this \
                 refresh token again",
            ),
            Error::ForeignOrigin { field } => write!(
                f,
                "the configuration member {} is not on the origin of the issuer",
                shown(field)
            ),
            Error::TooLarge { document } => {
                write!(f, "the {document} is larger than {MAX_BODY_BYTES} bytes")
            }
            Error::InvalidIssuer(reason) => write!(f, "invalid issuer: {reason}"),
            Error::InsecureUrl { field } => write!(
                f,
                "the configuration member {} is not an acceptable https URL",
                shown(field)
            ),
            Error::WrongType { field } => write!(
                f,
                "the configuration member {} has the wrong type",
                shown(field)
            ),
            Error::IssuerMismatch { expected, actual } => write!(
                f,
                "the configuration names issuer {}, expected {}",
                shown(actual),
                shown(expected)
            ),
            Error::MissingField { document, field } => {
                write!(f, "the {document} lacks the required field `{field}`")
            }
            Error::EmptyKeySet => f.write_str("the key set holds no keys"),
            Error::PrivateKeyMember { member } => {
                write!(f, "a key of the key set carries the private member `{member}`")
            }
            Error::TooDeep => {
                f.write_str("the provider configuration is a JSON object nested too deeply")
            }
            Error::UnpairedSurrogate => f.write_str(
                "the provider configuration is a JSON object holding an unpaired surrogate escape",
            ),
            Error::Json { document, source } => write!(f, "invalid {document}: {source}"),
            Error::Http { url, source } => {
                write!(f, "request to {} failed: {source}", shown(url))
            }
            Error::UnexpectedStatus { url, status } => {
                write!(f, "request to {} answered with status {status}", shown(url))
            }
            Error::KeySetRequest {
                status: Some(status),
                ..
            } => write!(
                f,
                "the key set request to the configuration member \"jwks_uri\" answered with status {status}"
            ),
            Error::KeySetRequest { source, .. } => {
                f.write_str("the key set request to the configuration member \"jwks_uri\" failed")?;
                match source {
                    Some(source) => write!(f, ": {source}"),
                    None => Ok(()),
                }
            }
            Error::NoDocument { issuer } => {
                write!(f, "no discovery document found for {}", shown(issuer))
            }
            Error::Timeout => f.write_str("discovery did not finish before its deadline"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Json { source, .. } | Error::Http { source, .. } => Some(source.as_ref()),
            Error::KeySetRequest {
                source: Some(source),
                ..
            } => Some(source.as_ref()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ISSUER: &str = "https://auth.example.com";
    const AS_URL: &str = "https://auth.example.com/.well-known/oauth-authorization-server";
    const OIDC_URL: &str = "https://auth.example.com/.well-known/openid-configuration";
    const JWKS_URL: &str = "https://auth.example.com/.well-known/jwks.json";

    fn metadata() -> Value {
        json!({
            "issuer": ISSUER,
            "authorization_endpoint": "https://auth.example.com/authorize",
            "token_endpoint": "https://auth.example.com/oauth/token",
            "jwks_uri": JWKS_URL,
            "userinfo_endpoint": "https://auth.example.com/userinfo",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "scopes_supported": ["openid", "email"],
            "code_challenge_methods_supported": ["S256"],
            "resource_indicators_supported": true
        })
    }

    fn as_metadata(issuer: &str) -> Value {
        let mut v = metadata();
        v["issuer"] = json!(issuer);
        let obj = v.as_object_mut().unwrap();
        obj.remove("subject_types_supported");
        obj.remove("id_token_signing_alg_values_supported");
        v
    }

    fn parse(value: &Value) -> Result<ProviderMetadata, Error> {
        ProviderMetadata::from_json(ISSUER, &value.to_string())
    }

    fn key_set() -> String {
        json!({"keys": [{"kty": "RSA", "n": "abc", "e": "AQAB"}]}).to_string()
    }

    fn not_found(url: &str) -> Error {
        Error::UnexpectedStatus {
            url: url.to_owned(),
            status: 404,
        }
    }

    fn fetched(body: String) -> Fetched {
        Fetched {
            body,
            max_age: None,
        }
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    /// Runs discovery against `routes`; a URL without a route answers 404.
    fn run_until(
        issuer: &str,
        deadline: Instant,
        routes: Vec<(&str, Result<String, Error>)>,
    ) -> (Result<Discovery, Error>, Vec<String>) {
        let mut routes: Vec<(String, Option<Result<String, Error>>)> = routes
            .into_iter()
            .map(|(u, r)| (u.to_owned(), Some(r)))
            .collect();
        let mut requested = Vec::new();
        let result = discover_using(issuer, deadline, |url, left| {
            assert!(!left.is_zero());
            requested.push(url.to_owned());
            routes
                .iter_mut()
                .find(|(u, _)| u == url)
                .and_then(|(_, r)| r.take())
                .unwrap_or_else(|| Err(not_found(url)))
                .map(fetched)
        });
        (result, requested)
    }

    fn run(
        issuer: &str,
        routes: Vec<(&str, Result<String, Error>)>,
    ) -> (Result<Discovery, Error>, Vec<String>) {
        run_until(issuer, far(), routes)
    }

    /// Discovery where the RFC 8414 URL serves `as_body` and the OpenID Connect URL a valid
    /// configuration.
    fn run_as(as_body: String) -> (Result<Discovery, Error>, Vec<String>) {
        run(
            ISSUER,
            vec![
                (AS_URL, Ok(as_body)),
                (OIDC_URL, Ok(metadata().to_string())),
                (JWKS_URL, Ok(key_set())),
            ],
        )
    }

    #[test]
    fn parses_valid_configuration() {
        let m = parse(&metadata()).unwrap();
        assert_eq!(m.issuer, ISSUER);
        assert_eq!(m.token_endpoint, "https://auth.example.com/oauth/token");
        assert_eq!(m.id_token_signing_alg_values_supported, ["RS256"]);
        assert_eq!(
            m.other.get("code_challenge_methods_supported"),
            Some(&json!(["S256"]))
        );
        assert_eq!(
            m.other.get("resource_indicators_supported"),
            Some(&json!(true))
        );
        assert!(!m.other.contains_key("issuer"));
    }

    #[test]
    fn refuses_other_issuer() {
        let mut v = metadata();
        v["issuer"] = json!("https://evil.example.com");
        assert!(matches!(parse(&v), Err(Error::IssuerMismatch { .. })));
    }

    #[test]
    fn issuer_comparison_is_exact() {
        let mut v = metadata();
        v["issuer"] = json!("https://auth.example.com/");
        assert!(matches!(parse(&v), Err(Error::IssuerMismatch { .. })));
        let v = json!({"issuer": ISSUER});
        assert!(matches!(
            ProviderMetadata::from_json("https://auth.example.com/", &v.to_string()),
            Err(Error::IssuerMismatch { .. })
        ));
        let mut v = metadata();
        v["issuer"] = json!("HTTPS://auth.example.com");
        assert!(matches!(parse(&v), Err(Error::IssuerMismatch { .. })));
    }

    #[test]
    fn issuer_is_compared_before_anything_else() {
        let v = json!({"issuer": "https://evil.example.com", "jwks_uri": 1});
        assert!(matches!(parse(&v), Err(Error::IssuerMismatch { .. })));
        let v = json!({"issuer": 1});
        assert!(matches!(parse(&v), Err(Error::WrongType { field }) if field == "issuer"));
        assert!(matches!(
            parse(&json!({})),
            Err(Error::MissingField {
                field: "issuer",
                ..
            })
        ));
    }

    #[test]
    fn refuses_missing_required_fields() {
        for field in [
            "authorization_endpoint",
            "token_endpoint",
            "jwks_uri",
            "response_types_supported",
            "subject_types_supported",
            "id_token_signing_alg_values_supported",
        ] {
            let mut v = metadata();
            v.as_object_mut().unwrap().remove(field);
            match parse(&v) {
                Err(Error::MissingField { field: f, .. }) => assert_eq!(f, field),
                other => panic!("{field}: {other:?}"),
            }
            let mut v = metadata();
            v[field] = if field.ends_with("_supported") {
                json!([])
            } else {
                json!("")
            };
            match parse(&v) {
                Err(Error::MissingField { field: f, .. }) => assert_eq!(f, field),
                other => panic!("{field} empty: {other:?}"),
            }
        }
    }

    #[test]
    fn token_endpoint_is_required_without_code() {
        let mut v = metadata();
        v["response_types_supported"] = json!(["id_token"]);
        v.as_object_mut().unwrap().remove("token_endpoint");
        assert!(matches!(
            parse(&v),
            Err(Error::MissingField {
                field: "token_endpoint",
                ..
            })
        ));
    }

    #[test]
    fn refuses_wrong_types() {
        let cases = [
            ("jwks_uri", json!(1)),
            ("token_endpoint", json!(["https://auth.example.com/t"])),
            ("userinfo_endpoint", Value::Null),
            ("pushed_authorization_request_endpoint", json!(true)),
            ("response_types_supported", json!("code")),
            ("scopes_supported", json!(["openid", 1])),
            ("claims_supported", json!({"sub": true})),
            ("grant_types_supported", Value::Null),
        ];
        for (field, value) in cases {
            let mut v = metadata();
            v[field] = value;
            match parse(&v) {
                Err(Error::WrongType { field: f }) => assert_eq!(f, field),
                other => panic!("{field}: {other:?}"),
            }
        }
    }

    #[test]
    fn refuses_non_https_endpoints() {
        for field in [
            "jwks_uri",
            "authorization_endpoint",
            "token_endpoint",
            "userinfo_endpoint",
            "revocation_endpoint",
            "end_session_endpoint",
            "device_authorization_endpoint",
        ] {
            for url in [
                "http://auth.example.com/x",
                "http://localhost/x",
                "ftp://auth.example.com/x",
                "/relative",
                "https://",
                "https://auth.example.com/a b",
            ] {
                let mut v = metadata();
                v[field] = json!(url);
                match parse(&v) {
                    Err(Error::InsecureUrl { field: f }) => assert_eq!(f, field, "{url}"),
                    other => panic!("{field} {url}: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn refuses_user_information_in_a_url_and_never_shows_it() {
        let mut v = metadata();
        v["userinfo_endpoint"] = json!("https://alice:s3cret@auth.example.com/userinfo");
        let err = parse(&v).unwrap_err();
        assert!(matches!(&err, Error::InsecureUrl { field } if field == "userinfo_endpoint"));
        let message = err.to_string();
        assert!(
            !message.contains("s3cret") && !message.contains("alice"),
            "{message}"
        );
    }

    #[test]
    fn mismatch_message_strips_user_information_and_truncates() {
        let mut v = metadata();
        let long = format!("https://alice:s3cret@evil.example.com/{}", "x".repeat(200));
        v["issuer"] = json!(long);
        let message = parse(&v).unwrap_err().to_string();
        assert!(
            !message.contains("s3cret") && !message.contains("alice"),
            "{message}"
        );
        assert!(message.contains('…'), "{message}");
        assert!(!message.contains(&"x".repeat(81)), "{message}");
        assert!(
            message.contains("\"https://auth.example.com\""),
            "{message}"
        );
    }

    /// Characters of the Unicode categories Cc, Cf, Zl and Zp that a message must never carry
    /// raw: DEL, NEL, a C1 control (CSI), RIGHT-TO-LEFT OVERRIDE and LINE SEPARATOR.
    const UNSAFE_CHARS: [char; 5] = ['\u{7f}', '\u{85}', '\u{9b}', '\u{202e}', '\u{2028}'];

    /// An unassigned (Cn) and two private-use (Co) code points: escaped in messages too.
    const UNASSIGNED_AND_PRIVATE_USE: [char; 3] = ['\u{378}', '\u{e000}', '\u{f0000}'];

    #[test]
    fn messages_escape_control_format_and_separator_characters() {
        for c in UNSAFE_CHARS.into_iter().chain(UNASSIGNED_AND_PRIVATE_USE) {
            let escaped = format!("\\u{{{:x}}}", c as u32);

            let mut v = metadata();
            v["issuer"] = json!(format!("https://evil{c}.example.com"));
            let message = parse(&v).unwrap_err().to_string();
            assert!(!message.contains(c), "{message:?}");
            assert!(message.contains(&escaped), "{message:?}");

            let mut v = metadata();
            v[format!("a{c}_endpoint")] = json!(1);
            let message = parse(&v).unwrap_err().to_string();
            assert!(!message.contains(c), "{message:?}");
            assert!(message.contains(&escaped), "{message:?}");

            let url = format!("https://auth.example.com/{c}");
            for err in [
                Error::UnexpectedStatus {
                    url: url.clone(),
                    status: 500,
                },
                Error::NoDocument {
                    issuer: url.clone(),
                },
            ] {
                let message = err.to_string();
                assert!(!message.contains(c), "{message:?}");
                assert!(message.contains(&escaped), "{message:?}");
            }
        }
    }

    #[test]
    fn refuses_invalid_json() {
        for body in ["not json", "[]", "\"s\"", "null", "1"] {
            assert!(
                matches!(
                    ProviderMetadata::from_json(ISSUER, body),
                    Err(Error::Json {
                        document: Document::Configuration,
                        ..
                    })
                ),
                "{body}"
            );
        }
    }

    #[test]
    fn validates_issuer() {
        for good in [
            "https://auth.example.com",
            "https://auth.example.com/tenant",
            "HTTPS://auth.example.com",
            "https://auth.example.com:8443/t/x/",
            "http://localhost:3001/t/x",
            "http://LOCALHOST:3001",
            "http://127.0.0.1:3001",
            "http://[::1]:3001",
            "http://[::1]",
        ] {
            assert!(validate_issuer(good).is_ok(), "{good}");
        }
        for bad in [
            "http://auth.example.com",
            "https://",
            "https:///path",
            "https://auth.example.com?x=1",
            "https://auth.example.com#f",
            "https://user@auth.example.com",
            "https://u:p@auth.example.com",
            "https://auth.example.com\\@evil.example.com",
            "https://auth.example.com/a b",
            "auth.example.com",
            "",
            "ftp://localhost",
            "http://localhost.:3001",
            "http://localhost.example.com",
            "http://127.0.0.2",
            "http://0.0.0.0",
            "http://[::2]",
            "http://[0:0:0:0:0:0:0:1]",
            "http://::1",
            "http://::1/t/x",
            "http://localhost@example.com",
        ] {
            assert!(
                matches!(validate_issuer(bad), Err(Error::InvalidIssuer(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn builds_configuration_url() {
        assert_eq!(
            configuration_url("https://auth.example.com").unwrap(),
            "https://auth.example.com/.well-known/openid-configuration"
        );
        assert_eq!(
            configuration_url("https://auth.example.com/tenant/").unwrap(),
            "https://auth.example.com/tenant/.well-known/openid-configuration"
        );
        assert!(configuration_url("http://auth.example.com").is_err());
    }

    #[test]
    fn parses_key_set() {
        let body = json!({"keys": [{
            "kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig", "n": "abc", "e": "AQAB"
        }]})
        .to_string();
        let jwks = Jwks::from_json(&body).unwrap();
        let key = &jwks.keys[0];
        assert_eq!(key.kty, "RSA");
        assert_eq!(key.kid.as_deref(), Some("k1"));
        assert_eq!(key.use_.as_deref(), Some("sig"));
        assert_eq!(key.params.get("e"), Some(&json!("AQAB")));
    }

    #[test]
    fn refuses_empty_key_set() {
        assert!(matches!(
            Jwks::from_json(r#"{"keys": []}"#),
            Err(Error::EmptyKeySet)
        ));
    }

    #[test]
    fn refuses_key_set_with_private_member() {
        for member in PRIVATE_KEY_MEMBERS {
            let body = json!({"keys": [
                {"kty": "RSA", "kid": "ok", "n": "AQAB", "e": "AQAB"},
                {"kty": "RSA", "kid": "bad", "n": "AQAB", "e": "AQAB", member: "AQAB"}
            ]})
            .to_string();
            assert!(
                matches!(
                    Jwks::from_json(&body),
                    Err(Error::PrivateKeyMember { member: m }) if m == member
                ),
                "{member}"
            );
        }
        let err = Jwks::from_json(r#"{"keys": [{"kty": "oct", "k": "c2VjcmV0"}]}"#).unwrap_err();
        assert_eq!(
            err.to_string(),
            "a key of the key set carries the private member `k`"
        );
    }

    #[test]
    fn refuses_key_without_kty() {
        for body in [r#"{"keys": [{"kid": "k1"}]}"#, r#"{"keys": [1]}"#, "[]"] {
            assert!(
                matches!(
                    Jwks::from_json(body),
                    Err(Error::Json {
                        document: Document::KeySet,
                        ..
                    })
                ),
                "{body}"
            );
        }
    }

    #[test]
    fn builds_discovery_urls() {
        assert_eq!(
            discovery_urls("https://auth.example.com/t/tn_x").unwrap(),
            [
                "https://auth.example.com/.well-known/oauth-authorization-server/t/tn_x",
                "https://auth.example.com/t/tn_x/.well-known/openid-configuration",
            ]
        );
        assert_eq!(
            discovery_urls("https://auth.example.com/t/tn_x/").unwrap(),
            discovery_urls("https://auth.example.com/t/tn_x").unwrap()
        );
        assert_eq!(
            discovery_urls("https://auth.example.com:8443").unwrap(),
            [
                "https://auth.example.com:8443/.well-known/oauth-authorization-server",
                "https://auth.example.com:8443/.well-known/openid-configuration",
            ]
        );
        assert_eq!(
            discovery_urls("http://[::1]:3001/t/x").unwrap(),
            [
                "http://[::1]:3001/.well-known/oauth-authorization-server/t/x",
                "http://[::1]:3001/t/x/.well-known/openid-configuration",
            ]
        );
        assert!(discovery_urls("http://auth.example.com").is_err());
    }

    #[test]
    fn uses_authorization_server_metadata_first() {
        let issuer = "https://auth.example.com/t/tn_x";
        let as_url = format!("{AS_URL}/t/tn_x");
        let (result, requested) = run(
            issuer,
            vec![
                (&as_url, Ok(as_metadata(issuer).to_string())),
                (JWKS_URL, Ok(key_set())),
            ],
        );
        let discovery = result.unwrap();
        assert_eq!(discovery.metadata.issuer, issuer);
        assert!(discovery.metadata.subject_types_supported.is_empty());
        assert_eq!(requested, [as_url.as_str(), JWKS_URL]);
    }

    #[test]
    fn authorization_server_metadata_missing_a_required_field_stops_discovery() {
        for field in [
            "token_endpoint",
            "authorization_endpoint",
            "jwks_uri",
            "response_types_supported",
        ] {
            let mut v = as_metadata(ISSUER);
            v.as_object_mut().unwrap().remove(field);
            let (result, requested) = run_as(v.to_string());
            match result {
                Err(Error::MissingField { field: f, .. }) => assert_eq!(f, field),
                other => panic!("{field}: {other:?}"),
            }
            assert_eq!(requested, [AS_URL]);
        }
    }

    #[test]
    fn authorization_server_metadata_with_a_wrong_type_stops_discovery() {
        let mut v = as_metadata(ISSUER);
        v["response_types_supported"] = json!("code");
        let (result, requested) = run_as(v.to_string());
        assert!(matches!(result, Err(Error::WrongType { .. })), "{result:?}");
        assert_eq!(requested, [AS_URL]);
    }

    #[test]
    fn authorization_server_metadata_with_an_http_endpoint_stops_discovery() {
        for field in [
            "token_endpoint",
            "userinfo_endpoint",
            "revocation_endpoint",
            "end_session_endpoint",
        ] {
            let mut v = as_metadata(ISSUER);
            v[field] = json!("http://auth.example.com/x");
            let (result, requested) = run_as(v.to_string());
            assert!(
                matches!(&result, Err(Error::InsecureUrl { field: f }) if f == field),
                "{field}: {result:?}"
            );
            assert_eq!(requested, [AS_URL]);
        }
    }

    #[test]
    fn openid_configuration_needs_its_openid_fields() {
        for field in [
            "subject_types_supported",
            "id_token_signing_alg_values_supported",
        ] {
            let mut v = metadata();
            v.as_object_mut().unwrap().remove(field);
            let (result, requested) = run(
                ISSUER,
                vec![(OIDC_URL, Ok(v.to_string())), (JWKS_URL, Ok(key_set()))],
            );
            match result {
                Err(Error::MissingField { field: f, .. }) => assert_eq!(f, field),
                other => panic!("{field}: {other:?}"),
            }
            assert_eq!(requested, [AS_URL, OIDC_URL]);
        }
    }

    #[test]
    fn falls_back_to_openid_configuration_after_an_unreadable_document() {
        let failures = [
            Err(Error::UnexpectedStatus {
                url: AS_URL.to_owned(),
                status: 500,
            }),
            Err(Error::UnexpectedStatus {
                url: AS_URL.to_owned(),
                status: 302,
            }),
            Ok("<html>".to_owned()),
            Ok("[]".to_owned()),
            Ok("\"metadata\"".to_owned()),
            Ok("null".to_owned()),
            Err(Error::Http {
                url: AS_URL.to_owned(),
                source: "connection reset".into(),
            }),
        ];
        for failure in failures {
            let (result, requested) = run(
                ISSUER,
                vec![
                    (AS_URL, failure),
                    (OIDC_URL, Ok(metadata().to_string())),
                    (JWKS_URL, Ok(key_set())),
                ],
            );
            assert_eq!(result.unwrap().metadata.issuer, ISSUER);
            assert_eq!(requested, [AS_URL, OIDC_URL, JWKS_URL]);
        }
    }

    fn nested(depth: usize) -> String {
        format!(
            r#"{{"issuer": "{ISSUER}", "x": {}1{}}}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        )
    }

    #[test]
    fn a_too_deep_object_stops_discovery() {
        let (result, requested) = run_as(nested(200));
        assert!(matches!(result, Err(Error::TooDeep)), "{result:?}");
        assert_eq!(requested, [AS_URL]);
    }

    #[test]
    fn a_too_deep_and_malformed_object_stops_discovery() {
        for body in [
            format!("{{\"x\": {}", "[".repeat(200)),
            format!("{{\"x\": ,{}", "{\"a\":".repeat(200)),
        ] {
            let (result, requested) = run_as(body);
            assert!(matches!(result, Err(Error::TooDeep)), "{result:?}");
            assert_eq!(requested, [AS_URL]);
        }
    }

    #[test]
    fn an_object_with_an_unpaired_surrogate_stops_discovery() {
        for escape in [
            r"\ud800",
            r"\udc00",
            r"\ud800A",
            r"\uDBFF\\uDC00",
            r"\ud800x",
        ] {
            for body in [
                format!(r#"{{"issuer": "{ISSUER}", "x": "{escape}"}}"#),
                format!(r#"{{"{escape}": 1, "issuer": "{ISSUER}"}}"#),
                format!(r#"{{"x": , "{escape}""#),
            ] {
                let (result, requested) = run_as(body.clone());
                assert!(
                    matches!(result, Err(Error::UnpairedSurrogate)),
                    "{body}: {result:?}"
                );
                assert_eq!(requested, [AS_URL]);
            }
        }
    }

    #[test]
    fn paired_and_escaped_backslash_u_are_not_unpaired_surrogates() {
        for value in [r"\ud83d\ude00", r"\\ud800", r"é", r"\\😀"] {
            let mut body = as_metadata(ISSUER).to_string();
            body.insert_str(1, &format!(r#""x": "{value}", "#));
            let (result, requested) = run_as(body.clone());
            assert_eq!(result.unwrap().metadata.issuer, ISSUER, "{body}");
            assert_eq!(requested, [AS_URL, JWKS_URL]);
        }
    }

    #[test]
    fn an_array_with_an_unpaired_surrogate_falls_through() {
        let (result, requested) = run_as(r#"["\ud800"]"#.to_owned());
        assert_eq!(result.unwrap().metadata.issuer, ISSUER);
        assert_eq!(requested, [AS_URL, OIDC_URL, JWKS_URL]);
    }

    #[test]
    fn brackets_in_strings_do_not_count_as_depth() {
        let mut v = as_metadata(ISSUER);
        v["x"] = json!("[{".repeat(500));
        let (result, requested) = run_as(v.to_string());
        assert_eq!(result.unwrap().metadata.issuer, ISSUER);
        assert_eq!(requested, [AS_URL, JWKS_URL]);
    }

    #[test]
    fn an_object_as_deep_as_the_limit_is_read() {
        // nested(n) holds n arrays inside the root object.
        let m = ProviderMetadata::from_json(ISSUER, &nested(MAX_DEPTH - 1)).unwrap_err();
        assert!(
            matches!(m, Error::MissingField { .. }),
            "{m:?}: the parser must accept MAX_DEPTH levels"
        );
        assert!(matches!(
            ProviderMetadata::from_json(ISSUER, &nested(MAX_DEPTH)),
            Err(Error::TooDeep)
        ));
    }

    #[test]
    fn a_too_deep_array_falls_through() {
        let body = format!("{}1{}", "[".repeat(200), "]".repeat(200));
        let (result, requested) = run_as(body);
        assert_eq!(result.unwrap().metadata.issuer, ISSUER);
        assert_eq!(requested, [AS_URL, OIDC_URL, JWKS_URL]);
    }

    #[test]
    fn only_json_whitespace_may_come_before_an_object() {
        for space in [
            "\u{b}", "\u{c}", "\u{a0}", "\u{3000}", "\u{2028}", "\u{feff}",
        ] {
            let (result, requested) = run_as(format!("{space}{}", nested(200)));
            assert_eq!(result.unwrap().metadata.issuer, ISSUER, "{space:?}");
            assert_eq!(requested, [AS_URL, OIDC_URL, JWKS_URL]);
        }
        let (result, requested) = run_as(format!(" \t\r\n{}", nested(200)));
        assert!(matches!(result, Err(Error::TooDeep)), "{result:?}");
        assert_eq!(requested, [AS_URL]);
    }

    #[test]
    fn closing_brackets_never_hide_the_depth_that_follows() {
        // The depth counter stops at 0: closing brackets before any opening one cannot lower
        // it below 0 and so leave room for more than MAX_DEPTH levels after them.
        for close in ["}", "]"] {
            let body = format!("{{{}{}", close.repeat(200), "[".repeat(MAX_DEPTH + 1));
            let (result, requested) = run_as(body);
            assert!(matches!(result, Err(Error::TooDeep)), "{close}: {result:?}");
            assert_eq!(requested, [AS_URL]);
        }
    }

    #[test]
    fn malformed_json_starting_as_an_object_falls_through() {
        for body in ["{", r#"{"issuer": "#, "{]"] {
            let (result, requested) = run_as(body.to_owned());
            assert_eq!(result.unwrap().metadata.issuer, ISSUER, "{body}");
            assert_eq!(requested, [AS_URL, OIDC_URL, JWKS_URL]);
        }
    }

    #[test]
    fn an_object_with_a_nul_key_is_read() {
        let mut v = as_metadata("https://evil.example.com");
        v["\u{0}"] = json!(1);
        let body = v.to_string();
        assert!(body.contains("\\u0000"), "{body}");
        let (result, requested) = run_as(body);
        assert!(
            matches!(result, Err(Error::IssuerMismatch { .. })),
            "{result:?}"
        );
        assert_eq!(requested, [AS_URL]);

        let mut v = as_metadata(ISSUER);
        v["a\u{0}_endpoint"] = json!(1);
        let (result, requested) = run_as(v.to_string());
        assert!(matches!(result, Err(Error::WrongType { .. })), "{result:?}");
        assert_eq!(requested, [AS_URL]);
    }

    #[test]
    fn two_unreadable_documents_fail() {
        for body in ["<html>", "[]"] {
            let (result, requested) = run(
                ISSUER,
                vec![
                    (AS_URL, Ok(body.to_owned())),
                    (OIDC_URL, Ok(body.to_owned())),
                ],
            );
            assert!(
                matches!(
                    result,
                    Err(Error::Json {
                        document: Document::Configuration,
                        ..
                    })
                ),
                "{body}: {result:?}"
            );
            assert_eq!(requested, [AS_URL, OIDC_URL]);
        }
    }

    #[test]
    fn metadata_of_another_issuer_stops_discovery() {
        for other in [
            "https://evil.example.com",
            "https://auth.example.com/",
            "https://auth.example.com/t/x",
        ] {
            let (result, requested) = run_as(as_metadata(other).to_string());
            assert!(
                matches!(result, Err(Error::IssuerMismatch { .. })),
                "{other}"
            );
            assert_eq!(requested, [AS_URL]);
        }
        let issuer = "https://auth.example.com/t/x/";
        let (result, _) = run(
            issuer,
            vec![(
                "https://auth.example.com/.well-known/oauth-authorization-server/t/x",
                Ok(as_metadata("https://auth.example.com/t/x").to_string()),
            )],
        );
        assert!(matches!(result, Err(Error::IssuerMismatch { .. })));
    }

    #[test]
    fn reports_the_last_failure_other_than_not_found() {
        let (result, _) = run(
            ISSUER,
            vec![(
                AS_URL,
                Err(Error::UnexpectedStatus {
                    url: AS_URL.to_owned(),
                    status: 503,
                }),
            )],
        );
        assert!(matches!(
            result,
            Err(Error::UnexpectedStatus { status: 503, .. })
        ));
    }

    #[test]
    fn no_discovery_document() {
        let (result, requested) = run(ISSUER, vec![]);
        assert!(
            matches!(result, Err(Error::NoDocument { .. })),
            "{result:?}"
        );
        assert_eq!(requested, [AS_URL, OIDC_URL]);
    }

    #[test]
    fn a_passed_deadline_stops_discovery_before_any_request() {
        let (result, requested) = run_until(ISSUER, Instant::now(), vec![]);
        assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
        assert!(requested.is_empty());
    }

    #[test]
    fn a_timeout_is_not_a_fall_through() {
        let (result, requested) = run(
            ISSUER,
            vec![
                (AS_URL, Err(Error::Timeout)),
                (OIDC_URL, Ok(metadata().to_string())),
                (JWKS_URL, Ok(key_set())),
            ],
        );
        assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
        assert_eq!(requested, [AS_URL]);
    }

    /// How a fake transport answers a URL.
    type Answer = fn(&str) -> Result<String, Error>;

    /// Discovery where the URL at `late` answers `answer` only after the deadline has passed,
    /// every URL before it answers 404 and every URL after it a valid document or key set.
    fn answered_after_the_deadline(
        late: &str,
        answer: Answer,
    ) -> (Result<Discovery, Error>, Vec<String>) {
        let deadline = Instant::now() + Duration::from_millis(50);
        let mut requested = Vec::new();
        let result = discover_using(ISSUER, deadline, |url, _| {
            requested.push(url.to_owned());
            if url == late {
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                return answer(url).map(fetched);
            }
            match url {
                OIDC_URL => Ok(fetched(metadata().to_string())),
                JWKS_URL => Ok(fetched(key_set())),
                _ => Err(not_found(url)),
            }
        });
        (result, requested)
    }

    #[test]
    fn a_deadline_passed_during_an_answer_that_moves_on_is_the_timeout() {
        // Whatever unreadable answer a request still gives once the deadline has passed, on the
        // first URL or the last one, discovery ends with the timeout: no next URL, and not the
        // answer's own error.
        let answers: [Answer; 5] = [
            |url| Err(not_found(url)),
            |url| {
                Err(Error::UnexpectedStatus {
                    url: url.to_owned(),
                    status: 500,
                })
            },
            |url| Err(not_utf8(url, "body is not valid UTF-8")),
            |_| Ok("not json".to_owned()),
            |_| Ok("[]".to_owned()),
        ];
        for (i, answer) in answers.into_iter().enumerate() {
            for late in [AS_URL, OIDC_URL] {
                let (result, requested) = answered_after_the_deadline(late, answer);
                assert!(
                    matches!(result, Err(Error::Timeout)),
                    "answer {i} at {late}: {result:?}"
                );
                assert_eq!(requested.last().map(String::as_str), Some(late));
            }
        }
    }

    #[test]
    fn a_deadline_passed_during_a_key_set_answer_is_the_timeout() {
        // Whatever failed answer the jwks_uri request still gives once the deadline has passed,
        // discovery ends with the timeout, not the key set error.
        let answers: [Answer; 5] = [
            |url| Err(not_found(url)),
            |url| {
                Err(Error::UnexpectedStatus {
                    url: url.to_owned(),
                    status: 503,
                })
            },
            |url| Err(not_utf8(url, "body is not valid UTF-8")),
            |_| Ok("not json".to_owned()),
            |_| Ok(json!({"keys": []}).to_string()),
        ];
        for (i, answer) in answers.into_iter().enumerate() {
            let (result, requested) = answered_after_the_deadline(JWKS_URL, answer);
            assert!(
                matches!(result, Err(Error::Timeout)),
                "answer {i}: {result:?}"
            );
            assert_eq!(requested, [AS_URL, OIDC_URL, JWKS_URL]);
        }
    }

    #[test]
    fn a_key_set_failure_stops_discovery() {
        let (result, _) = run(
            ISSUER,
            vec![
                (OIDC_URL, Ok(metadata().to_string())),
                (JWKS_URL, Ok(r#"{"keys": []}"#.to_owned())),
            ],
        );
        assert!(matches!(result, Err(Error::EmptyKeySet)));
    }

    /// The message of `err` and of every error in its source chain.
    fn chain(err: &Error) -> String {
        let mut out = err.to_string();
        let mut source = std::error::Error::source(err);
        while let Some(e) = source {
            out.push_str(&format!(" / {e} / {e:?}"));
            source = e.source();
        }
        out
    }

    #[test]
    fn a_key_set_request_failure_never_shows_the_jwks_uri() {
        let failures = [
            Error::UnexpectedStatus {
                url: JWKS_URL.to_owned(),
                status: 500,
            },
            Error::Http {
                url: JWKS_URL.to_owned(),
                source: Box::new(ureq::Error::BadUri(format!("{JWKS_URL} is missing host"))),
            },
            Error::Http {
                url: JWKS_URL.to_owned(),
                source: Box::new(ureq::Error::RequireHttpsOnly(JWKS_URL.to_owned())),
            },
            Error::Http {
                url: JWKS_URL.to_owned(),
                source: Box::new(ureq::Error::ConnectionFailed),
            },
        ];
        for failure in failures {
            let (result, requested) = run(
                ISSUER,
                vec![
                    (OIDC_URL, Ok(metadata().to_string())),
                    (JWKS_URL, Err(failure)),
                ],
            );
            let err = result.unwrap_err();
            assert!(matches!(err, Error::KeySetRequest { .. }), "{err:?}");
            let shown = chain(&err);
            assert!(shown.contains("jwks_uri"), "{shown}");
            assert!(!shown.contains("jwks.json"), "{shown}");
            assert_eq!(requested, [AS_URL, OIDC_URL, JWKS_URL]);
        }
    }

    #[test]
    fn a_failed_request_shows_its_url_cut_and_escaped_only() {
        let issuer = format!("https://auth.example.com/{}", "a".repeat(200));
        let url = discovery_urls(&issuer).unwrap()[0].clone();
        for e in [
            ureq::Error::BadUri(format!("{url} is missing host")),
            ureq::Error::RequireHttpsOnly(url.clone()),
            ureq::Error::ConnectionFailed,
        ] {
            let err = request_failed(&url, e);
            assert!(matches!(err, Error::Http { .. }), "{err:?}");
            let shown = chain(&err);
            assert!(!shown.contains(&url), "{shown}");
            assert!(!shown.contains(&"a".repeat(81)), "{shown}");
            assert!(shown.contains(&super::shown(&url)), "{shown}");
            assert!(shown.contains('…'), "{shown}");
        }
        assert!(matches!(
            request_failed(&url, ureq::Error::Timeout(ureq::Timeout::Global)),
            Error::Timeout
        ));
    }

    #[test]
    fn a_request_error_of_any_kind_never_repeats_its_url() {
        let url = "https://keys.attacker.example:8443/k?x=1";
        let io = |message: String| ureq::Error::Io(std::io::Error::other(message));
        for e in [
            io(format!(
                "certificate not valid for name \"keys.attacker.example\" ({url})"
            )),
            io("connect to keys.attacker.example:8443 refused".to_owned()),
            io("redirected to https://elsewhere.example/".to_owned()),
            io(
                "header from server: \u{202e}\u{85}\u{2028}\u{7f}\u{9b}\u{378}\u{e000}\u{f0000}"
                    .to_owned(),
            ),
        ] {
            let err = request_failed(url, e);
            let Error::Http { source, .. } = &err else {
                panic!("{err:?}");
            };
            let reason = source.to_string();
            assert!(!reason.contains("attacker"), "{reason}");
            assert!(!reason.contains("://"), "{reason}");
            for c in UNSAFE_CHARS.into_iter().chain(UNASSIGNED_AND_PRIVATE_USE) {
                assert!(!reason.contains(c), "{reason:?}");
            }

            let (result, _) = run(
                ISSUER,
                vec![
                    (OIDC_URL, Ok(metadata().to_string())),
                    (
                        JWKS_URL,
                        Err(Error::Http {
                            url: JWKS_URL.to_owned(),
                            source: Box::new(io(format!("failed for {JWKS_URL}"))),
                        }),
                    ),
                ],
            );
            let shown = chain(&result.unwrap_err());
            assert!(!shown.contains("jwks.json"), "{shown}");
        }
        assert!(matches!(
            request_failed(url, ureq::Error::StatusCode(404)),
            Error::UnexpectedStatus { status: 404, .. }
        ));
    }

    #[test]
    fn a_request_error_never_repeats_its_url_in_another_letter_case() {
        let io = |message: &str| ureq::Error::Io(std::io::Error::other(message.to_owned()));
        for (url, message) in [
            (
                "https://keys.attacker.example:8443/k",
                "certificate not valid for name \"KEYS.Attacker.EXAMPLE\"",
            ),
            (
                "HTTPS://Keys.Attacker.Example:8443/K",
                "connect to keys.attacker.example:8443 refused",
            ),
            (
                "https://Keys.Attacker.Example/k",
                "failed for HTTPS://KEYS.ATTACKER.EXAMPLE/K",
            ),
        ] {
            let err = request_failed(url, io(message));
            let Error::Http { source, .. } = &err else {
                panic!("{err:?}");
            };
            let reason = source.to_string();
            assert!(!reason.to_lowercase().contains("attacker"), "{reason}");
            assert!(reason.contains("<url>"), "{reason}");
        }
        assert_eq!(
            replace_ignoring_ascii_case("é Host.Ä host HOST", "host", "<h>"),
            "é <h>.Ä <h> <h>"
        );
    }

    #[test]
    fn replacing_an_empty_part_returns_the_text_unchanged() {
        // Run in a thread: an empty part used to loop for ever, and the test fails, not hangs.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send([
                replace_ignoring_ascii_case("a Host b", "", "<h>"),
                replace_ignoring_ascii_case("", "", "<h>"),
            ]);
        });
        let replaced = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("replacing an empty part did not end");
        assert_eq!(replaced, ["a Host b", ""]);
    }

    #[test]
    fn a_parser_message_is_cut_and_escaped() {
        let long = "x".repeat(200);
        for c in UNSAFE_CHARS.into_iter().chain(UNASSIGNED_AND_PRIVATE_USE) {
            for body in [
                json!({"keys": [{"kty": 5}], "x": 1}).to_string(),
                json!({"keys": format!("{c}{long}")}).to_string(),
                json!({"keys": [{"kty": "RSA", "use": [format!("{c}{long}")]}]}).to_string(),
            ] {
                let err = Jwks::from_json(&body).unwrap_err();
                assert!(
                    matches!(
                        err,
                        Error::Json {
                            document: Document::KeySet,
                            ..
                        }
                    ),
                    "{err:?}"
                );
                let shown = chain(&err);
                assert!(!shown.contains(c), "{shown:?}");
                assert!(!shown.contains(&"x".repeat(81)), "{shown}");
            }
        }
        let Error::Json { source, .. } =
            Jwks::from_json(&json!({"keys": long}).to_string()).unwrap_err()
        else {
            unreachable!()
        };
        let reason = source.to_string();
        assert!(reason.starts_with("invalid type: string"), "{reason}");
        assert!(reason.ends_with('…'), "{reason}");
        // Escaping turns each quote into a backslash and a quote; count the cut text itself.
        assert_eq!(
            reason.replace("\\\"", "\"").chars().count(),
            SHOWN_CHARS + 1,
            "{reason}"
        );
    }

    #[test]
    fn a_bad_key_set_never_shows_the_jwks_uri() {
        for body in ["not json", r#"{"keys": []}"#, r#"{"keys": [{}]}"#] {
            let (result, _) = run(
                ISSUER,
                vec![
                    (OIDC_URL, Ok(metadata().to_string())),
                    (JWKS_URL, Ok(body.to_owned())),
                ],
            );
            let shown = chain(&result.unwrap_err());
            assert!(!shown.contains("jwks.json"), "{body}: {shown}");
        }
    }

    #[test]
    fn only_browser_endpoints_may_be_on_another_origin() {
        for name in ["authorization_endpoint", "end_session_endpoint"] {
            let mut v = metadata();
            v[name] = json!("https://accounts.example.com/x");
            assert!(parse(&v).is_ok(), "{name}");
        }
        for name in [
            "jwks_uri",
            "token_endpoint",
            "revocation_endpoint",
            "userinfo_endpoint",
            "introspection_endpoint",
        ] {
            for url in [
                "https://accounts.example.com/x",
                "https://auth.example.com:8443/x",
                "https://auth.example.com:99999/x",
                "https://auth.example.com.evil.example/x",
            ] {
                let mut v = metadata();
                v[name] = json!(url);
                let err = parse(&v).unwrap_err();
                assert_eq!(err.code(), "discovery/invalid_document", "{name} {url}");
                assert!(!err.to_string().contains("evil"), "{err}");
            }
            for url in [
                "https://auth.example.com:443/x",
                "HTTPS://AUTH.example.com?x=1",
            ] {
                let mut v = metadata();
                v[name] = json!(url);
                assert!(parse(&v).is_ok(), "{name} {url}");
            }
        }
    }

    #[test]
    fn reads_max_age_and_the_revocation_epoch() {
        for (header, seconds) in [
            ("max-age=600", Some(600)),
            ("public, Max-Age = 60, must-revalidate", Some(60)),
            ("s-maxage=5", None),
            ("max-age=-1", None),
            ("no-store", None),
        ] {
            assert_eq!(max_age(header), seconds, "{header}");
        }
        for (epoch, kept) in [
            ("5", Some(5)),
            ("0", None),
            ("-5", None),
            ("1.5", None),
            ("\"5\"", None),
            ("null", None),
        ] {
            let body = format!(r#"{{"keys":[{{"kty":"RSA"}}],"revocation_epoch":{epoch}}}"#);
            assert_eq!(
                Jwks::from_json(&body).unwrap().revocation_epoch,
                kept,
                "{epoch}"
            );
        }
    }

    #[test]
    fn loopback_issuer_accepts_http_on_loopback_hosts_only() {
        let issuer = "http://localhost:3001/t/x";
        let as_url = "http://localhost:3001/.well-known/oauth-authorization-server/t/x";
        let local = || {
            let mut v = as_metadata(issuer);
            v["jwks_uri"] = json!("http://LOCALHOST:3001/jwks.json");
            v["token_endpoint"] = json!("http://localhost:3001/oauth/token");
            v["userinfo_endpoint"] = json!("http://localhost:3001/userinfo");
            v
        };
        let mut v = local();
        v["end_session_endpoint"] = json!("http://[::1]:3000/logout");
        v["authorization_endpoint"] = json!("https://accounts.example.com/authorize");
        let (result, requested) = run(
            issuer,
            vec![
                (as_url, Ok(v.to_string())),
                ("http://LOCALHOST:3001/jwks.json", Ok(key_set())),
            ],
        );
        assert_eq!(result.unwrap().metadata.issuer, issuer);
        assert_eq!(requested, [as_url, "http://LOCALHOST:3001/jwks.json"]);

        for url in [
            "http://auth.example.com/x",
            "http://localhost.:3001/x",
            "http://[0:0:0:0:0:0:0:1]/x",
            "http://127.0.0.1.evil.com/x",
            "http://[::ffff:127.0.0.1]/x",
        ] {
            let mut v = local();
            v["userinfo_endpoint"] = json!(url);
            let (result, requested) = run(issuer, vec![(as_url, Ok(v.to_string()))]);
            assert!(
                matches!(result, Err(Error::InsecureUrl { .. })),
                "{url}: {result:?}"
            );
            assert_eq!(requested, [as_url]);
        }
    }

    #[test]
    fn https_issuer_refuses_http_loopback_endpoints() {
        let mut v = as_metadata(ISSUER);
        v["jwks_uri"] = json!("http://localhost:3001/jwks.json");
        let (result, requested) = run_as(v.to_string());
        assert!(
            matches!(result, Err(Error::InsecureUrl { .. })),
            "{result:?}"
        );
        assert_eq!(requested, [AS_URL]);
    }

    #[test]
    fn issuers_that_only_look_local_make_no_request() {
        for issuer in [
            "http://localhost.:3001",
            "http://::1",
            "http://127.0.0.2",
            "http://127.0.0.1.evil.com",
            "http://[::ffff:127.0.0.1]",
            "http://[::ffff:127.0.0.1]:3001",
        ] {
            let (result, requested) = run(issuer, vec![]);
            assert!(
                matches!(result, Err(Error::InvalidIssuer(_))),
                "{issuer}: {result:?}"
            );
            assert!(requested.is_empty());
        }
    }

    #[test]
    fn redirect_is_refused_by_the_default_transport() {
        // A loopback server that answers every request with a redirect.
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut served = 0;
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                served += 1;
            }
            served
        });
        let issuer = format!("http://127.0.0.1:{port}");
        let result = discover_with_timeout(&issuer, Duration::from_secs(5));
        assert!(
            matches!(result, Err(Error::UnexpectedStatus { status: 302, .. })),
            "{result:?}"
        );
        assert_eq!(server.join().unwrap(), 2);
    }

    #[test]
    fn body_over_the_cap_is_refused_by_the_default_transport() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                );
                let chunk = vec![b' '; 64 * 1024];
                for _ in 0..20 {
                    let head = format!("{:x}\r\n", chunk.len());
                    if stream.write_all(head.as_bytes()).is_err()
                        || stream.write_all(&chunk).is_err()
                        || stream.write_all(b"\r\n").is_err()
                    {
                        break;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n");
            }
        });
        let issuer = format!("http://127.0.0.1:{port}");
        let result = discover_with_timeout(&issuer, Duration::from_secs(5));
        match result {
            Err(
                error @ Error::TooLarge {
                    document: Document::Configuration,
                },
            ) => assert_eq!(error.code(), "discovery/too_large"),
            other => panic!("{other:?}"),
        }
        server.join().unwrap();
    }

    /// A loopback server answering each request by its path from `routes` (status 200 and the
    /// body; 404 for any other path), until `count` requests were served or [`SERVE_LIMIT`]
    /// passed, so a test expecting more requests than it gets fails instead of hanging.
    /// Returns the port and a handle yielding the requested paths.
    fn serve(
        count: usize,
        routes: Vec<(&'static str, Vec<u8>)>,
    ) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        serve_as(count, "application/json", routes)
    }

    /// How long [`serve`] waits for the requests it expects.
    const SERVE_LIMIT: Duration = Duration::from_secs(10);

    /// Like [`serve`], answering with `content_type` as the `Content-Type`.
    fn serve_as(
        count: usize,
        content_type: &'static str,
        routes: Vec<(&'static str, Vec<u8>)>,
    ) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let (issuer, handle) = serve_issuer(count, content_type, |_| routes);
        let port = issuer.rsplit(':').next().unwrap().parse().unwrap();
        (port, handle)
    }

    /// Like [`serve_as`], with the routes made from the server's own issuer
    /// (`http://127.0.0.1:<port>`), which it returns.
    fn serve_issuer(
        count: usize,
        content_type: &'static str,
        routes: impl FnOnce(&str) -> Vec<(&'static str, Vec<u8>)>,
    ) -> (String, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let issuer = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let routes = routes(&issuer);
        let handle = std::thread::spawn(move || {
            let until = Instant::now() + SERVE_LIMIT;
            let mut paths = Vec::new();
            while paths.len() < count && Instant::now() < until {
                let mut stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                stream.set_nonblocking(false).unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
                let response = match routes.iter().find(|(p, _)| *p == path) {
                    Some((_, body)) => {
                        let mut r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        r.extend_from_slice(body);
                        r
                    }
                    None => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                };
                let _ = stream.write_all(&response);
                paths.push(path);
            }
            paths
        });
        (issuer, handle)
    }

    #[test]
    fn a_non_utf8_object_falls_through_even_when_too_deep_or_holding_an_unpaired_surrogate() {
        // The UTF-8 check runs before the pre-parse scan: a body that is not valid UTF-8 is
        // unreadable, so discovery moves on to the next URL even when the body starts as an
        // object that the scan would refuse.
        let mut deep = b"{\"x\": \"\xff\", \"y\": ".to_vec();
        deep.extend(std::iter::repeat_n(b'[', 200));
        let surrogate = b"{\"x\": \"\xff\", \"y\": \"\\ud800\"}".to_vec();
        for body in [deep, surrogate] {
            let (port, server) = serve(2, vec![(AUTHORIZATION_SERVER_WELL_KNOWN_PATH, body)]);
            let result =
                discover_with_timeout(&format!("http://127.0.0.1:{port}"), Duration::from_secs(5));
            assert!(matches!(result, Err(Error::Http { .. })), "{result:?}");
            assert_eq!(
                server.join().unwrap(),
                [AUTHORIZATION_SERVER_WELL_KNOWN_PATH, WELL_KNOWN_PATH]
            );
        }
    }

    #[test]
    fn a_non_utf8_body_falls_through_whatever_charset_it_names() {
        // The body is read as bytes and checked as UTF-8 by the SDK itself. With ureq's
        // `charset` feature (which another crate in a build can turn on, and which CI turns on in
        // a second test run) a `text/*` body naming another charset would be decoded to valid
        // UTF-8; such a body is refused unread, so it still moves on.
        let body = b"{\"issuer\": \"caf\xe9\"}".to_vec();
        for content_type in [
            "application/json",
            "application/json; charset=iso-8859-1",
            "text/plain; charset=iso-8859-1",
            "text/json; charset=windows-1252",
            "text/plain; charset=utf-8",
        ] {
            let (port, server) = serve_as(
                2,
                content_type,
                vec![
                    (AUTHORIZATION_SERVER_WELL_KNOWN_PATH, body.clone()),
                    (WELL_KNOWN_PATH, body.clone()),
                ],
            );
            let result =
                discover_with_timeout(&format!("http://127.0.0.1:{port}"), Duration::from_secs(5));
            match result {
                Err(Error::Http { source, .. }) => {
                    let reason = source.to_string();
                    assert!(reason.contains("UTF-8"), "{content_type}: {reason}");
                }
                other => panic!("{content_type}: {other:?}"),
            }
            assert_eq!(
                server.join().unwrap(),
                [AUTHORIZATION_SERVER_WELL_KNOWN_PATH, WELL_KNOWN_PATH]
            );
        }
    }

    /// A configuration and key set for the loopback issuer `issuer`, whose `jwks_uri` is
    /// [`LOOPBACK_JWKS_PATH`] and whose `userinfo_endpoint` holds a non-ASCII character.
    fn loopback_routes(issuer: &str, document_issuer: &str) -> Vec<(&'static str, Vec<u8>)> {
        let mut doc = as_metadata(document_issuer);
        doc["jwks_uri"] = json!(format!("{issuer}{LOOPBACK_JWKS_PATH}"));
        doc["authorization_endpoint"] = json!(format!("{issuer}/authorize"));
        doc["token_endpoint"] = json!(format!("{issuer}/token"));
        doc["userinfo_endpoint"] = json!(format!("{issuer}/user/caf\u{e9}"));
        vec![
            (
                AUTHORIZATION_SERVER_WELL_KNOWN_PATH,
                doc.to_string().into_bytes(),
            ),
            (LOOPBACK_JWKS_PATH, key_set().into_bytes()),
        ]
    }

    const LOOPBACK_JWKS_PATH: &str = "/jwks";

    #[test]
    fn a_valid_utf8_body_is_read_whatever_charset_it_names() {
        // A UTF-8 body is read and checked like any other whatever charset its `Content-Type`
        // names: the configuration (with a non-ASCII character) and its key set are taken.
        for content_type in [
            "application/json",
            "application/json; charset=utf-8",
            "application/json; charset=\"UTF-8\"",
            "application/json; charset=iso-8859-1",
            "text/plain; charset=\"UTF-8\"",
            "text/plain; charset=utf-8",
        ] {
            let (issuer, server) =
                serve_issuer(2, content_type, |issuer| loopback_routes(issuer, issuer));
            let result = discover_with_timeout(&issuer, Duration::from_secs(5));
            let discovery = result.unwrap_or_else(|e| panic!("{content_type}: {e:?}"));
            assert!(
                discovery
                    .metadata
                    .userinfo_endpoint
                    .unwrap()
                    .ends_with("/user/caf\u{e9}"),
                "{content_type}"
            );
            assert_eq!(
                server.join().unwrap(),
                [AUTHORIZATION_SERVER_WELL_KNOWN_PATH, LOOPBACK_JWKS_PATH]
            );
        }
    }

    #[test]
    fn a_valid_utf8_object_naming_another_charset_stops_on_its_checks() {
        // A UTF-8 body naming another charset is read, so a failed check stops discovery: the
        // next URL is not tried. Only a `text/*` body that ureq itself decodes (its `charset`
        // feature on) cannot be checked, and moves on.
        for content_type in [
            "application/json; charset=iso-8859-1",
            "application/json; charset=windows-1252",
            "text/plain; charset=iso-8859-1",
            "text/json; charset=windows-1252",
        ] {
            let mime = content_type.split(';').next().unwrap();
            let charset = content_type.split("charset=").nth(1);
            let decoded_by_client = client_transcodes(Some(mime), charset);
            let (issuer, server) = serve_issuer(
                if decoded_by_client { 2 } else { 1 },
                content_type,
                |issuer| loopback_routes(issuer, &format!("{issuer}/caf\u{e9}")),
            );
            let result = discover_with_timeout(&issuer, Duration::from_secs(5));
            let requested = server.join().unwrap();
            if decoded_by_client {
                assert!(mime.starts_with("text/"), "{content_type}");
                assert!(matches!(result, Err(Error::Http { .. })), "{result:?}");
                assert_eq!(
                    requested,
                    [AUTHORIZATION_SERVER_WELL_KNOWN_PATH, WELL_KNOWN_PATH]
                );
            } else {
                assert!(
                    matches!(result, Err(Error::IssuerMismatch { .. })),
                    "{content_type}: {result:?}"
                );
                assert_eq!(requested, [AUTHORIZATION_SERVER_WELL_KNOWN_PATH]);
            }
        }
    }

    #[test]
    fn the_client_decodes_no_body_but_a_text_body_naming_a_charset_it_knows() {
        // Whatever ureq's features, it never decodes a non-`text/*` body or one naming UTF-8 in
        // any form ureq accepts or ignores, so such bodies are always read as sent.
        for (mime, charset) in [
            ("application/json", Some("iso-8859-1")),
            ("application/json", Some("utf-16")),
            ("text/plain", None),
            ("text/plain", Some("utf-8")),
            ("text/plain", Some("UTF8")),
            ("text/plain", Some("\"UTF-8\"")),
            ("text/plain", Some("\"iso-8859-1\"")),
            ("text/plain", Some("no-such-charset")),
        ] {
            assert!(
                !client_transcodes(Some(mime), charset),
                "{mime}; {charset:?}"
            );
        }
        assert!(!client_transcodes(None, Some("iso-8859-1")));
    }

    #[test]
    fn deadline_covers_a_slow_server() {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            std::thread::sleep(Duration::from_millis(1500));
        });
        let issuer = format!("http://127.0.0.1:{port}");
        let started = Instant::now();
        let result = discover_with_timeout(&issuer, Duration::from_millis(300));
        assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
        assert!(started.elapsed() < Duration::from_millis(1400));
        server.join().unwrap();
    }
}
