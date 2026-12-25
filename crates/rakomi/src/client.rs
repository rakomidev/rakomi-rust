//! The client of one issuer: sign-in, token refresh, revocation, logout and access-token verification.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use ureq::tls::RootCerts;

use crate::jwt::{self, malformed, token_error, VerifyingKey};
use crate::transport::{Http, Response, Transport};
use crate::{redirect_uri, Discovery, Error, Jwks, OAuthError, DEFAULT_TIMEOUT};

/// The scope of an authorization request that names none.
pub const DEFAULT_SCOPE: &str = "openid profile email";

const PLATFORM_AUDIENCE: &str = "https://api.rakomi.com";
const DEFAULT_CLOCK_TOLERANCE: Duration = Duration::from_secs(30);
const MAX_CLOCK_TOLERANCE: Duration = Duration::from_secs(120);
const DISCOVERY_TTL: Duration = Duration::from_secs(300);
/// Longest time a key set is used, whatever its `max-age`.
const JWKS_MAX_AGE: Duration = Duration::from_secs(3600);
/// Age at which a key set that is still usable is read again.
const JWKS_REFRESH_AGE: Duration = Duration::from_secs(300);
/// Shortest time between two reads of the key set while the one kept is usable.
const JWKS_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// Time a failed read answers every call that needs its document, before the issuer is asked again.
const FAILURE_PAUSE: Duration = Duration::from_secs(5);
const MAX_ACCESS_TOKEN_AGE: f64 = 3660.0;
/// The server hands a rotation whose answer was lost to an identical retry for 10 s: a refresh request ends within
/// 6 s, and its one retry starts within 8 s.
const REFRESH_TIMEOUT: Duration = Duration::from_secs(6);
const RETRY_DEADLINE: Duration = Duration::from_secs(8);
const MAX_RETRY_AFTER: u64 = 120;

const EXTRA_PARAMETERS: [&str; 6] = [
    "prompt",
    "login_hint",
    "resource",
    "ui_locales",
    "max_age",
    "acr_values",
];
const TRANSIENT_STATUSES: [u16; 6] = [408, 429, 503, 521, 522, 523];
const DEFINITIVE_REFRESH_ERRORS: [&str; 4] = [
    "invalid_grant",
    "invalid_client",
    "unauthorized_client",
    "access_denied",
];

/// RFC 6749 section 5.2, RFC 7009, OpenID Connect Core 3.1.2.6, RFC 8707 and RFC 9449 error codes, kept as
/// `oauth/<error>`; any other value becomes `oauth/server_error` with the value in `error`.
const OAUTH_ERRORS: [&str; 25] = [
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
    "access_denied",
    "unsupported_response_type",
    "server_error",
    "temporarily_unavailable",
    "unsupported_token_type",
    "invalid_token",
    "insufficient_scope",
    "interaction_required",
    "login_required",
    "account_selection_required",
    "consent_required",
    "invalid_request_uri",
    "invalid_request_object",
    "request_not_supported",
    "request_uri_not_supported",
    "registration_not_supported",
    "invalid_target",
    "invalid_dpop_proof",
    "use_dpop_nonce",
];

/// How a confidential client authenticates at the token and revocation endpoints (RFC 6749, section 2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientAuthMethod {
    /// `client_secret_basic`: an `Authorization: Basic` header. The default.
    ClientSecretBasic,
    /// `client_secret_post`: `client_id` and `client_secret` in the body.
    ClientSecretPost,
}

impl FromStr for ClientAuthMethod {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Error> {
        match value {
            "client_secret_basic" => Ok(Self::ClientSecretBasic),
            "client_secret_post" => Ok(Self::ClientSecretPost),
            _ => Err(invalid_option(
                "the client authentication method must be client_secret_basic or client_secret_post",
            )),
        }
    }
}

/// The kind of token [`Client::revoke_token`] revokes (RFC 7009, section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenTypeHint {
    /// `refresh_token`
    RefreshToken,
    /// `access_token`
    AccessToken,
}

impl TokenTypeHint {
    fn as_str(self) -> &'static str {
        match self {
            Self::RefreshToken => "refresh_token",
            Self::AccessToken => "access_token",
        }
    }
}

/// Input of [`Client::build_authorization_request`].
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthorizationParams<'a> {
    /// Where the browser comes back to: `https`; `http` only on `127.0.0.1`, `[::1]` or `localhost`; or a
    /// reverse-DNS private-use scheme such as `com.example.app:/callback`; never a fragment or a `*`.
    pub redirect_uri: &'a str,
    /// The scope; [`DEFAULT_SCOPE`] when `None`.
    pub scope: Option<&'a str>,
    /// More parameters: `prompt`, `login_hint`, `resource`, `ui_locales`, `max_age` and `acr_values` only.
    pub extra: &'a [(&'a str, &'a str)],
}

/// An authorization request. Redirect the browser to `url`; keep `state`, `nonce` and `code_verifier` on the server
/// side (the user's session) until the callback. Its `Debug` shows none of the three.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthorizationRequest {
    /// The URL to send the browser to.
    pub url: String,
    /// The value to compare in the callback.
    pub state: String,
    /// The value the ID token must carry.
    pub nonce: String,
    /// The PKCE code verifier (RFC 7636).
    pub code_verifier: String,
}

impl fmt::Debug for AuthorizationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationRequest")
            .field("url", &without_query(&self.url))
            .finish_non_exhaustive()
    }
}

/// Input of [`Client::exchange_code`]. Its `Debug` shows only the redirect URI.
#[derive(Clone, Copy)]
pub struct CodeExchange<'a> {
    /// The code [`Client::validate_callback`] returned.
    pub code: &'a str,
    /// The code verifier stored for this sign-in.
    pub code_verifier: &'a str,
    /// The redirect URI of the authorization request.
    pub redirect_uri: &'a str,
    /// The nonce stored for this sign-in.
    pub nonce: &'a str,
}

impl fmt::Debug for CodeExchange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeExchange")
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

/// Input of [`Client::build_end_session_url`]. Its `Debug` does not show the ID token.
#[derive(Clone, Copy, Default)]
pub struct EndSessionParams<'a> {
    /// The ID token of the session to end.
    pub id_token_hint: Option<&'a str>,
    /// Where the browser comes back to after the logout.
    pub post_logout_redirect_uri: Option<&'a str>,
    /// The state to send; a fresh random value when `None`.
    pub state: Option<&'a str>,
    /// The languages the user prefers.
    pub ui_locales: Option<&'a str>,
}

impl fmt::Debug for EndSessionParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndSessionParams")
            .field("post_logout_redirect_uri", &self.post_logout_redirect_uri)
            .field("ui_locales", &self.ui_locales)
            .finish_non_exhaustive()
    }
}

/// A logout request. Redirect the browser to `url`; compare `state` with the one returned to the
/// `post_logout_redirect_uri`.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EndSessionRequest {
    /// The URL to send the browser to.
    pub url: String,
    /// The value to compare when the browser comes back.
    pub state: String,
}

impl fmt::Debug for EndSessionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The query may hold the ID token.
        f.debug_struct("EndSessionRequest")
            .field("url", &without_query(&self.url))
            .finish_non_exhaustive()
    }
}

/// The tokens of a code exchange or a refresh. Its `Debug` shows no token.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub struct TokenSet {
    /// The access token.
    pub access_token: String,
    /// `Bearer` or `DPoP`, as the server sent it.
    pub token_type: String,
    /// Seconds the access token is valid for.
    pub expires_in: Option<i64>,
    /// The refresh token. After a refresh it is a new one: store it before you use the access token.
    pub refresh_token: Option<String>,
    /// The ID token.
    pub id_token: Option<String>,
    /// The scope granted.
    pub scope: Option<String>,
    /// The claims of the verified ID token, when the answer had one.
    pub id_token_claims: Option<Map<String, Value>>,
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .field("has_refresh_token", &self.refresh_token.is_some())
            .finish_non_exhaustive()
    }
}

/// What [`Client::verify_access_token`] requires of a token besides its signature, issuer and times.
#[derive(Debug, Clone, Copy, Default)]
pub struct AccessTokenChecks<'a> {
    /// The resource your API is registered as; `aud` must be exactly this string. When `None`, `aud` must be the
    /// Rakomi platform audience and `required_tenant_id` is mandatory.
    pub audience: Option<&'a str>,
    /// The tenant the token must be for.
    pub required_tenant_id: Option<&'a str>,
    /// The client the token must have been issued to.
    pub required_client_id: Option<&'a str>,
}

/// A verified access token.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub struct VerifiedAccessToken {
    /// The payload.
    pub claims: Map<String, Value>,
    /// The client the token was issued to: `client_id` (RFC 9068, section 2.2), else `azp` (OpenID Connect Core,
    /// section 2).
    pub client_id: Option<String>,
    /// `sub` of a user token. `None` for a machine-to-machine token, whose `sub` names the client, not a user.
    pub user_id: Option<String>,
    /// Whether this is a machine-to-machine token.
    pub is_m2m: bool,
    /// Whether the user is a guest (anonymous sign-in), who has no `email` until the account is claimed.
    pub is_anonymous: bool,
}

impl fmt::Debug for VerifiedAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedAccessToken")
            .field("client_id", &self.client_id)
            .field("user_id", &self.user_id)
            .field("is_m2m", &self.is_m2m)
            .field("is_anonymous", &self.is_anonymous)
            .finish_non_exhaustive()
    }
}

/// Builds a [`Client`]; see [`Client::builder`].
pub struct ClientBuilder {
    issuer: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    client_auth_method: Option<ClientAuthMethod>,
    transport: Option<Arc<dyn Transport>>,
    extra_roots: Vec<Vec<u8>>,
    timeout: Duration,
    clock: Option<Clock>,
    clock_tolerance: Duration,
}

type Clock = Box<dyn Fn() -> SystemTime + Send + Sync>;

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("issuer", &crate::shown(&self.issuer))
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl ClientBuilder {
    /// The OAuth client. Needed by every operation but [`Client::discover`] and [`Client::verify_access_token`].
    #[must_use]
    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// The secret of a confidential client. Without it the client is public and sends `client_id` in the body.
    #[must_use]
    pub fn client_secret(mut self, client_secret: impl Into<String>) -> Self {
        self.client_secret = Some(client_secret.into());
        self
    }

    /// How a client with a secret authenticates; [`ClientAuthMethod::ClientSecretBasic`] by default.
    #[must_use]
    pub fn client_auth_method(mut self, method: ClientAuthMethod) -> Self {
        self.client_auth_method = Some(method);
        self
    }

    /// A transport of your own instead of the built-in one.
    #[must_use]
    pub fn transport(mut self, transport: impl Transport + 'static) -> Self {
        self.transport = Some(Arc::new(transport));
        self
    }

    /// Certificate authorities the built-in transport trusts besides Mozilla's roots, as PEM (one or more
    /// certificates): for an issuer behind a private authority, such as a company's own. It adds to the roots at every
    /// call and never replaces them; certificates and host names are verified as before. [`ClientBuilder::build`]
    /// refuses anything that is not a readable certificate, and the use with a [`ClientBuilder::transport`] of your
    /// own, which decides itself what it trusts.
    #[must_use]
    pub fn extra_root_certificates(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.extra_roots.push(pem.into());
        self
    }

    /// The time one token or revocation request, one discovery (the metadata and the key set together) or one later
    /// read of the key set may take in all; [`DEFAULT_TIMEOUT`] by default. A refresh request takes at most 6 seconds
    /// whatever the value, so that its one retry still finds the rotation the server keeps for 10 seconds.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The source of the current time; [`SystemTime::now`] by default.
    #[must_use]
    pub fn clock(mut self, clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.clock = Some(Box::new(clock));
        self
    }

    /// The skew accepted on `exp`, `nbf` and `iat`: 30 seconds by default, at most 120.
    #[must_use]
    pub fn clock_tolerance(mut self, tolerance: Duration) -> Self {
        self.clock_tolerance = tolerance.min(MAX_CLOCK_TOLERANCE);
        self
    }

    /// Checks the options and builds the client. Sends no request.
    pub fn build(self) -> Result<Client, Error> {
        let host = crate::check_issuer(&self.issuer)?;
        for (value, name) in [
            (&self.client_id, "client_id"),
            (&self.client_secret, "client_secret"),
        ] {
            if let Some(value) = value {
                text(value, name)?;
            }
        }
        if self.client_auth_method.is_some() && self.client_secret.is_none() {
            return Err(invalid_option(
                "client_auth_method needs a client_secret; without one the client is public",
            ));
        }
        if self.timeout.is_zero() {
            return Err(invalid_option("timeout must be longer than zero"));
        }
        let http = match self.transport {
            Some(_) if !self.extra_roots.is_empty() => {
                return Err(invalid_option(
                    "extra_root_certificates has no effect on a transport of your own",
                ))
            }
            Some(transport) => Http::Custom(transport),
            None => {
                let roots = if self.extra_roots.is_empty() {
                    RootCerts::WebPki
                } else {
                    crate::roots::with_extra(&self.extra_roots).map_err(invalid_option)?
                };
                Http::BuiltIn(crate::agent(crate::is_loopback(host), roots))
            }
        };
        Ok(Client {
            issuer: self.issuer,
            client_id: self.client_id,
            client_secret: self.client_secret,
            client_auth_method: self
                .client_auth_method
                .unwrap_or(ClientAuthMethod::ClientSecretBasic),
            http,
            timeout: self.timeout,
            clock: self.clock,
            clock_tolerance: self.clock_tolerance.as_secs_f64(),
            monotonic: Box::new(Instant::now),
            discovery: Mutex::default(),
            discovery_read: Mutex::default(),
            keys: Mutex::default(),
            keys_read: Mutex::default(),
            flights: Mutex::default(),
        })
    }
}

/// A client of one Rakomi issuer: the authorization code flow with PKCE, the callback check, the code exchange,
/// refresh with rotation, revocation, RP-initiated logout, and access-token verification for an API.
///
/// Build one per issuer and OAuth client and share it (in an [`Arc`], for example): it is safe to use from many
/// threads. Its calls block; in an async program run them on a blocking thread (for example with tokio's
/// `spawn_blocking`).
///
/// ```no_run
/// # fn query_string() -> String { String::new() }
/// use rakomi::{AuthorizationParams, Client, CodeExchange};
///
/// let client = Client::builder("https://api.rakomi.com/t/tn_…")
///     .client_id("your-client-id")
///     .client_secret(std::env::var("RAKOMI_CLIENT_SECRET").unwrap_or_default())
///     .build()?;
///
/// // Sign-in: redirect the browser to `request.url`; keep the other three values in the user's session.
/// let request = client.build_authorization_request(&AuthorizationParams {
///     redirect_uri: "https://app.example.com/callback",
///     ..Default::default()
/// })?;
///
/// // Callback: check it, then exchange the code.
/// let code = client.validate_callback(&query_string(), &request.state)?;
/// let tokens = client.exchange_code(&CodeExchange {
///     code: &code,
///     code_verifier: &request.code_verifier,
///     redirect_uri: "https://app.example.com/callback",
///     nonce: &request.nonce,
/// })?;
/// # Ok::<(), rakomi::Error>(())
/// ```
pub struct Client {
    issuer: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    client_auth_method: ClientAuthMethod,
    http: Http,
    timeout: Duration,
    /// The caller's; `None` is the system's.
    clock: Option<Clock>,
    clock_tolerance: f64,
    monotonic: Box<dyn Fn() -> Instant + Send + Sync>,
    // `discovery` and `keys` are held only to look at or replace what is kept; `discovery_read` and `keys_read` are
    // held during a request, so that one thread asks the issuer. Order: keys_read, discovery_read, then either.
    discovery: Mutex<Kept<Discovery>>,
    discovery_read: Mutex<()>,
    keys: Mutex<Kept<KeySet>>,
    keys_read: Mutex<()>,
    /// By refresh token alone: a token is good for one request, whatever scope that request asks for.
    flights: Mutex<HashMap<String, Arc<Flight>>>,
}

/// A document of the issuer and the last failure to read it.
struct Kept<T> {
    value: Option<(Arc<T>, Instant)>,
    failure: Option<(Error, Instant)>,
}

impl<T> Default for Kept<T> {
    fn default() -> Self {
        Self {
            value: None,
            failure: None,
        }
    }
}

impl<T> Kept<T> {
    /// The failure of a read that ended less than [`FAILURE_PAUSE`] ago.
    fn recent_failure(&self, now: Instant) -> Option<Error> {
        self.failure
            .as_ref()
            .filter(|(_, at)| now < *at + FAILURE_PAUSE)
            .map(|(error, _)| error.duplicate())
    }

    /// When the document was last asked for, whether or not it could be read.
    fn last_read(&self) -> Option<Instant> {
        let read = self.value.as_ref().map(|(_, at)| *at);
        read.max(self.failure.as_ref().map(|(_, at)| *at))
    }
}

struct KeySet {
    jwks: Jwks,
    uri: String,
    max_age: Duration,
}

impl KeySet {
    fn new(jwks: Jwks, uri: String, max_age: Option<u64>) -> Self {
        let max_age = max_age.map_or(JWKS_MAX_AGE, |s| Duration::from_secs(s).min(JWKS_MAX_AGE));
        Self { jwks, uri, max_age }
    }

    fn find(&self, kid: &str) -> Option<VerifyingKeyOf<'_>> {
        let jwk = self
            .jwks
            .keys
            .iter()
            .find(|key| key.kid.as_deref() == Some(kid))?;
        Some(VerifyingKeyOf {
            key: VerifyingKey::from_jwk(jwk)?,
            alg: jwk.alg.as_deref()?,
        })
    }
}

struct VerifyingKeyOf<'a> {
    key: VerifyingKey,
    alg: &'a str,
}

/// One refresh in progress, shared by the threads that ask to refresh the same token at the same time.
#[derive(Default)]
struct Flight {
    outcome: Mutex<Option<Result<TokenSet, Error>>>,
    done: Condvar,
}

impl Flight {
    fn wait(&self) -> Result<TokenSet, Error> {
        let mut outcome = lock(&self.outcome);
        loop {
            match &*outcome {
                Some(Ok(tokens)) => return Ok(tokens.clone()),
                Some(Err(error)) => return Err(error.duplicate()),
                None => {
                    outcome = self
                        .done
                        .wait(outcome)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
        }
    }
}

/// Ends a flight when it goes out of scope, a panic of the thread that sends the request included: the threads that
/// wait then get an unknown outcome.
struct FlightEnd<'a> {
    client: &'a Client,
    refresh_token: &'a str,
    flight: &'a Flight,
}

impl Drop for FlightEnd<'_> {
    fn drop(&mut self) {
        lock(&self.client.flights).remove(self.refresh_token);
        lock(&self.flight.outcome).get_or_insert(Err(Error::RefreshOutcomeUnknown));
        self.flight.done.notify_all();
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Starts a client of `issuer`: the exact `iss` of the environment whose users sign in or whose tokens you
    /// accept. An `https` URL without user information, query or fragment (plain `http` only for `localhost`,
    /// `127.0.0.1` or `[::1]`), never normalised. There is no default.
    pub fn builder(issuer: impl Into<String>) -> ClientBuilder {
        ClientBuilder {
            issuer: issuer.into(),
            client_id: None,
            client_secret: None,
            client_auth_method: None,
            transport: None,
            extra_roots: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
            clock: None,
            clock_tolerance: DEFAULT_CLOCK_TOLERANCE,
        }
    }

    /// The issuer this client was built for.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The OAuth client this client was built for.
    pub fn client_id(&self) -> Option<&str> {
        self.client_id.as_deref()
    }

    // ── operations ──────────────────────────────────────────────────────────────────────────────────────────────

    /// The issuer's metadata (RFC 8414, else OpenID Connect discovery) and key set, kept for 300 seconds.
    ///
    /// Concurrent calls that miss share one discovery, and its failure when it fails; the issuer is asked again
    /// 5 seconds later at the earliest.
    pub fn discover(&self) -> Result<Arc<Discovery>, Error> {
        self.discovered().map(|(discovery, _)| discovery)
    }

    /// A new authorization request: the URL to send the browser to, with PKCE S256 and a fresh state and nonce.
    ///
    /// The client keeps none of them: store `state`, `nonce` and `code_verifier` on the server side.
    pub fn build_authorization_request(
        &self,
        params: &AuthorizationParams<'_>,
    ) -> Result<AuthorizationRequest, Error> {
        let client_id = self.required_client_id()?;
        for (name, value) in params.extra {
            if !EXTRA_PARAMETERS.contains(name) {
                return Err(invalid_option(format!(
                    "extra may only set {}",
                    EXTRA_PARAMETERS.join(", ")
                )));
            }
            text(value, name)?;
        }
        check_redirect_uri(params.redirect_uri, "redirect_uri")?;
        let scope = text(params.scope.unwrap_or(DEFAULT_SCOPE), "scope")?;
        let (code_verifier, state, nonce) = (random_value(), random_value(), random_value());
        let challenge = jwt::b64url(
            ring::digest::digest(&ring::digest::SHA256, code_verifier.as_bytes()).as_ref(),
        );
        let mut query = vec![
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", params.redirect_uri),
            ("scope", scope),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ];
        query.extend_from_slice(params.extra);
        let url = with_query(&self.discover()?.metadata.authorization_endpoint, &query);
        Ok(AuthorizationRequest {
            url,
            state,
            nonce,
            code_verifier,
        })
    }

    /// Checks the query string sent to the redirect URI (with or without its `?`) and returns the code.
    ///
    /// `state` must equal `expected_state` (compared in constant time). `iss` must be present when the issuer
    /// advertises RFC 9207, and must equal the issuer exactly whenever it is present. An `error` parameter is an
    /// [`Error::OAuth`] with its code. A repeated `code`, `state` or `iss` is refused (RFC 6749, section 3.1).
    pub fn validate_callback(&self, query: &str, expected_state: &str) -> Result<String, Error> {
        let params = form_decode(query.strip_prefix('?').unwrap_or(query));
        let all = |name: &'static str| {
            params
                .iter()
                .filter(move |(n, _)| n == name)
                .map(|(_, value)| value.as_str())
        };
        for name in ["code", "state", "iss"] {
            if all(name).count() > 1 {
                return Err(OAuthError::refused(
                    "oauth/invalid_request",
                    format!("the callback repeats {name}"),
                ));
            }
        }
        let first = |name| all(name).next();
        let state = first("state").unwrap_or_default();
        if expected_state.is_empty() || !same_secret(state, expected_state) {
            return Err(Error::StateMismatch);
        }
        let iss_is_right = match first("iss") {
            Some(iss) => iss == self.issuer,
            None => !self
                .discover()?
                .metadata
                .authorization_response_iss_parameter_supported(),
        };
        if !iss_is_right {
            return Err(OAuthError::refused(
                "oauth/issuer_mismatch",
                "the callback does not name the configured issuer in iss",
            ));
        }
        if let Some(error) = first("error") {
            return Err(OAuthError::sent(
                "the authorization server answered with an error",
                Some(error),
                first("error_description"),
            )
            .into());
        }
        match first("code") {
            Some(code) if !code.is_empty() => Ok(code.to_owned()),
            _ => Err(OAuthError::refused(
                "oauth/invalid_request",
                "the callback carries no authorization code",
            )),
        }
    }

    /// Exchanges an authorization code and verifies the ID token of the answer with the nonce you stored.
    ///
    /// An empty nonce is refused before any request (`config/missing_nonce`).
    pub fn exchange_code(&self, exchange: &CodeExchange<'_>) -> Result<TokenSet, Error> {
        self.required_client_id()?;
        if exchange.nonce.is_empty() {
            return Err(config_error(
                "config/missing_nonce",
                "exchange_code needs the nonce stored for this sign-in",
            ));
        }
        let form = [
            ("grant_type", "authorization_code"),
            ("code", text(exchange.code, "code")?),
            ("redirect_uri", text(exchange.redirect_uri, "redirect_uri")?),
            (
                "code_verifier",
                text(exchange.code_verifier, "code_verifier")?,
            ),
        ];
        let discovery = self.discover()?;
        let response = self
            .post_form(&discovery.metadata.token_endpoint, &form, self.timeout)?
            .ok_or_else(network_error)?;
        self.token_answer(&response, Some(exchange.nonce), false)
    }

    /// Refreshes tokens. Rakomi rotates the refresh token on every use: store the new refresh token BEFORE you use
    /// the new access token.
    ///
    /// Concurrent calls of one client with the same token share one request, also when their scopes differ: the first
    /// one's scope is asked for. When the answer is lost (none arrived, or a 5xx other than 503 and 521 to 523) within
    /// 8 seconds, the request is sent once more at once; when that does not settle it, the error is
    /// [`Error::RefreshOutcomeUnknown`]: end the session and never present that refresh token again.
    /// `oauth/network_error` and every `discovery/` error mean that nothing was sent: the refresh token is still good,
    /// try again later.
    pub fn refresh_token(
        &self,
        refresh_token: &str,
        scope: Option<&str>,
    ) -> Result<TokenSet, Error> {
        self.required_client_id()?;
        text(refresh_token, "refresh_token")?;
        if let Some(scope) = scope {
            text(scope, "scope")?;
        }
        let flight = {
            let mut flights = lock(&self.flights);
            if let Some(flight) = flights.get(refresh_token).cloned() {
                drop(flights);
                return flight.wait();
            }
            let flight = Arc::new(Flight::default());
            flights.insert(refresh_token.to_owned(), Arc::clone(&flight));
            flight
        };
        let end = FlightEnd {
            client: self,
            refresh_token,
            flight: &flight,
        };
        let outcome = self.refresh_once(refresh_token, scope);
        *lock(&flight.outcome) = Some(match &outcome {
            Ok(tokens) => Ok(tokens.clone()),
            Err(error) => Err(error.duplicate()),
        });
        drop(end);
        outcome
    }

    /// Revokes a token (RFC 7009). It succeeds for an unknown token too.
    pub fn revoke_token(&self, token: &str, hint: TokenTypeHint) -> Result<(), Error> {
        self.required_client_id()?;
        let form = [
            ("token", text(token, "token")?),
            ("token_type_hint", hint.as_str()),
        ];
        let discovery = self.discover()?;
        let endpoint = discovery
            .metadata
            .revocation_endpoint
            .as_deref()
            .ok_or_else(|| unsupported("revocation_endpoint"))?;
        let response = self
            .post_form(endpoint, &form, self.timeout)?
            .ok_or_else(network_error)?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(self.endpoint_error(&response, "revocation_endpoint"))
        }
    }

    /// The logout URL to send the browser to (OpenID Connect RP-Initiated Logout 1.0). The URL itself is not
    /// requested.
    pub fn build_end_session_url(
        &self,
        params: &EndSessionParams<'_>,
    ) -> Result<EndSessionRequest, Error> {
        let mut query = vec![("client_id", self.required_client_id()?)];
        if let Some(hint) = params.id_token_hint {
            query.push(("id_token_hint", text(hint, "id_token_hint")?));
        }
        if let Some(uri) = params.post_logout_redirect_uri {
            check_redirect_uri(uri, "post_logout_redirect_uri")?;
            query.push(("post_logout_redirect_uri", uri));
        }
        if let Some(locales) = params.ui_locales {
            query.push(("ui_locales", text(locales, "ui_locales")?));
        }
        let state = match params.state {
            Some(state) => text(state, "state")?.to_owned(),
            None => random_value(),
        };
        query.push(("state", &state));
        let discovery = self.discover()?;
        let endpoint = discovery
            .metadata
            .end_session_endpoint
            .as_deref()
            .ok_or_else(|| unsupported("end_session_endpoint"))?;
        let url = with_query(endpoint, &query);
        Ok(EndSessionRequest { url, state })
    }

    /// Verifies an access token for your API.
    ///
    /// The key is chosen by `kid` from the issuer's key set and names the algorithm (RS256, PS256 or ES256). The key
    /// set is read again every 5 minutes; while the issuer cannot be reached, the keys kept are used until their
    /// `max-age` (at most 1 hour) has passed.
    pub fn verify_access_token(
        &self,
        token: &str,
        checks: &AccessTokenChecks<'_>,
    ) -> Result<VerifiedAccessToken, Error> {
        if checks.audience.is_none() && checks.required_tenant_id.is_none() {
            return Err(config_error(
                "config/missing_pin",
                "without an audience, required_tenant_id is mandatory",
            ));
        }
        for (pin, name) in [
            (checks.audience, "audience"),
            (checks.required_tenant_id, "required_tenant_id"),
            (checks.required_client_id, "required_client_id"),
        ] {
            if let Some(pin) = pin {
                text(pin, name)?;
            }
        }

        let (claims, epoch) = self.verified_claims(token, true)?;
        // iss and aud first: a token without one has a wrong issuer or audience.
        self.check_token_issuer(&claims)?;
        let audience = checks.audience.unwrap_or(PLATFORM_AUDIENCE);
        if claims.get("aud").and_then(Value::as_str) != Some(audience) {
            return Err(token_error(
                "token/invalid_audience",
                "the token is not for this audience",
            ));
        }
        let client_id = token_client_id(&claims)?;
        let is_true = |name: &str| claims.get(name) == Some(&Value::Bool(true));
        let (is_m2m, is_anonymous) = (is_true("m2m"), is_true("is_anonymous"));
        if is_m2m && client_id.is_none() {
            return Err(token_error(
                "token/missing_claims",
                "a machine-to-machine token names no client",
            ));
        }
        let mut required = vec!["sub", "tenant_id", "jti"];
        if !is_m2m {
            required.push("sid");
            // A guest token has no email until the account is claimed.
            if !is_anonymous {
                required.push("email");
            }
        }
        require_strings(&claims, &required)?;
        let iat = self.check_times(&claims)?;
        let now = self.now();
        if iat < now - MAX_ACCESS_TOKEN_AGE - self.clock_tolerance {
            return Err(token_error(
                "token/expired",
                "the token was issued too long ago",
            ));
        }
        if non_empty(claims.get("rkm_env")).is_none() {
            return Err(token_error(
                "auth/environment_mismatch",
                "the token names no environment",
            ));
        }
        if epoch.is_some_and(|epoch| epoch as f64 <= now && iat < epoch as f64) {
            return Err(token_error(
                "token/revoked",
                "the token was issued before the issuer's revocation epoch",
            ));
        }
        if claims.get("cnf").and_then(|cnf| cnf.get("jkt")).is_some() {
            return Err(token_error(
                "token/invalid_dpop_proof",
                "DPoP-bound tokens are not verified by this method",
            ));
        }
        if checks
            .required_tenant_id
            .is_some_and(|tenant| non_empty(claims.get("tenant_id")) != Some(tenant))
        {
            return Err(token_error(
                "token/tenant_mismatch",
                "the token is for another tenant",
            ));
        }
        if checks.required_client_id.is_some() && client_id.as_deref() != checks.required_client_id
        {
            return Err(token_error(
                "token/client_mismatch",
                "the token was issued to another client",
            ));
        }
        let user_id = non_empty(claims.get("sub"))
            .filter(|_| !is_m2m)
            .map(str::to_owned);
        Ok(VerifiedAccessToken {
            claims,
            client_id,
            user_id,
            is_m2m,
            is_anonymous,
        })
    }

    fn required_client_id(&self) -> Result<&str, Error> {
        self.client_id.as_deref().ok_or_else(|| {
            config_error(
                "config/missing_client_id",
                "this operation needs a client_id",
            )
        })
    }

    /// The current time in seconds since the epoch.
    fn now(&self) -> f64 {
        let now = self
            .clock
            .as_ref()
            .map_or_else(SystemTime::now, |clock| clock());
        match now.duration_since(UNIX_EPOCH) {
            Ok(after) => after.as_secs_f64(),
            Err(before) => -before.duration().as_secs_f64(),
        }
    }

    // ── discovery and keys ──────────────────────────────────────────────────────────────────────────────────────

    /// The discovery kept, or a new one, and when it was read.
    fn discovered(&self) -> Result<(Arc<Discovery>, Instant), Error> {
        let kept = || {
            let (discovery, at) = lock(&self.discovery).value.clone()?;
            ((self.monotonic)() < at + DISCOVERY_TTL).then_some((discovery, at))
        };
        if let Some(found) = kept() {
            return Ok(found);
        }
        let _reading = lock(&self.discovery_read);
        // Another thread may have read it, or failed to, while this one waited.
        if let Some(found) = kept() {
            return Ok(found);
        }
        if let Some(error) = lock(&self.discovery).recent_failure((self.monotonic)()) {
            return Err(error);
        }
        let result =
            crate::discover_using(&self.issuer, Instant::now() + self.timeout, |url, left| {
                self.http.get(url, left)
            });
        let now = (self.monotonic)();
        let mut state = lock(&self.discovery);
        match result {
            Ok(discovery) => {
                let discovery = Arc::new(discovery);
                state.value = Some((Arc::clone(&discovery), now));
                state.failure = None;
                Ok((discovery, now))
            }
            Err(error) => {
                state.failure = Some((error.duplicate(), now));
                Err(error)
            }
        }
    }

    /// The key set kept while its max-age has not passed.
    fn usable_keys(&self) -> Option<(Arc<KeySet>, Instant)> {
        let (keys, at) = lock(&self.keys).value.clone()?;
        ((self.monotonic)() < at + keys.max_age).then_some((keys, at))
    }

    /// Whether the key set was asked for less than [`JWKS_REFRESH_INTERVAL`] ago.
    fn keys_read_lately(&self) -> bool {
        lock(&self.keys)
            .last_read()
            .is_some_and(|at| (self.monotonic)() < at + JWKS_REFRESH_INTERVAL)
    }

    fn key_set(&self) -> Result<Arc<KeySet>, Error> {
        if let Some((keys, at)) = self.usable_keys() {
            // One thread at a time reads them again; the others, and this one when it fails, use the keys kept.
            if (self.monotonic)() >= at + JWKS_REFRESH_AGE {
                let reading = match self.keys_read.try_lock() {
                    Ok(guard) => Some(guard),
                    Err(TryLockError::Poisoned(error)) => Some(error.into_inner()),
                    Err(TryLockError::WouldBlock) => None,
                };
                if reading.is_some() && !self.keys_read_lately() {
                    return Ok(self.read_keys(&keys.uri).unwrap_or_else(|error| {
                        log::warn!(
                            target: "rakomi",
                            "{error}; the keys kept are used until their max-age has passed"
                        );
                        keys
                    }));
                }
            }
            return Ok(keys);
        }
        let _reading = lock(&self.keys_read);
        // Another thread may have read them, or failed to, while this one waited.
        if let Some((keys, _)) = self.usable_keys() {
            return Ok(keys);
        }
        if let Some(error) = lock(&self.keys).recent_failure((self.monotonic)()) {
            return Err(error);
        }
        let (discovery, at) = self.discovered()?;
        let uri = discovery.metadata.jwks_uri.clone();
        let is_newer = lock(&self.keys).last_read().is_none_or(|last| last < at);
        if is_newer {
            let keys = Arc::new(KeySet::new(
                discovery.jwks.clone(),
                uri,
                discovery.jwks_max_age,
            ));
            *lock(&self.keys) = Kept {
                value: Some((Arc::clone(&keys), at)),
                failure: None,
            };
            if (self.monotonic)() < at + keys.max_age {
                return Ok(keys);
            }
            return self.read_keys(&keys.uri);
        }
        self.read_keys(&uri)
    }

    /// Reads the key set. The caller holds `keys_read`.
    fn read_keys(&self, uri: &str) -> Result<Arc<KeySet>, Error> {
        let read = self.http.get(uri, self.timeout).and_then(|fetched| {
            let jwks = Jwks::from_json(&fetched.body)?;
            Ok(Arc::new(KeySet::new(jwks, uri.to_owned(), fetched.max_age)))
        });
        let now = (self.monotonic)();
        let mut state = lock(&self.keys);
        match read {
            Ok(keys) => {
                state.value = Some((Arc::clone(&keys), now));
                state.failure = None;
                Ok(keys)
            }
            Err(error) => {
                let error = token_error(
                    "jwks/fetch_failed",
                    format!(
                        "the issuer's key set could not be read ({})",
                        crate::key_set_request_failed(error).code()
                    ),
                );
                state.failure = Some((error.duplicate(), now));
                Err(error)
            }
        }
    }

    /// The key set that has a usable key for `kid`. For an unknown kid the key set is read again, at most once per
    /// 30 s; while the last read is a failed one, the kid may be a new key's, and that failure is the error.
    fn key_set_for(&self, kid: &str) -> Result<Arc<KeySet>, Error> {
        let keys = self.key_set()?;
        if keys.find(kid).is_some() {
            return Ok(keys);
        }
        if !self.keys_read_lately() {
            let _reading = lock(&self.keys_read);
            if !self.keys_read_lately() {
                self.read_keys(&keys.uri)?;
            }
        }
        // Another thread may have read a newer set meanwhile.
        match self.usable_keys() {
            Some((keys, _)) if keys.find(kid).is_some() => Ok(keys),
            _ => Err(match &lock(&self.keys).failure {
                Some((error, _)) => error.duplicate(),
                None => token_error(
                    "jwks/no_matching_key",
                    "the issuer publishes no usable key with the token's kid",
                ),
            }),
        }
    }

    // ── verification ────────────────────────────────────────────────────────────────────────────────────────────

    /// The payload of a token whose signature verifies with a key of the issuer, and the revocation epoch.
    fn verified_claims(
        &self,
        token: &str,
        access_token: bool,
    ) -> Result<(Map<String, Value>, Option<u64>), Error> {
        let decoded = jwt::decode(token)?;
        let header = |name: &str| decoded.header.get(name).and_then(Value::as_str);
        let Some(alg) = header("alg").filter(|alg| jwt::ALGORITHMS.contains(alg)) else {
            return Err(token_error(
                "token/invalid_algorithm",
                "alg must be RS256, PS256 or ES256",
            ));
        };
        if decoded.header.contains_key("crit") {
            // RFC 7515, section 4.1.11: a critical extension this crate does not know must be refused.
            return Err(malformed(
                "the token has a critical header extension (crit)",
            ));
        }
        let kid = header("kid")
            .filter(|kid| !kid.is_empty())
            .ok_or_else(|| malformed("the token names no kid"))?;
        let is_access_token = header("typ").is_some_and(|typ| {
            typ.eq_ignore_ascii_case("at+jwt") || typ.eq_ignore_ascii_case("application/at+jwt")
        });
        if access_token && !is_access_token {
            return Err(token_error("token/invalid_type", "typ must be at+jwt"));
        }
        let keys = self.key_set_for(kid)?;
        let found = keys.find(kid).ok_or_else(|| {
            token_error(
                "jwks/no_matching_key",
                "the issuer publishes no usable key with the token's kid",
            )
        })?;
        if found.alg != alg {
            return Err(token_error(
                "token/invalid_algorithm",
                "alg differs from the algorithm of the key",
            ));
        }
        if !found
            .key
            .verifies(decoded.signing_input.as_bytes(), &decoded.signature)
        {
            return Err(token_error(
                "token/invalid_signature",
                "the signature does not verify",
            ));
        }
        Ok((decoded.payload, keys.jwks.revocation_epoch))
    }

    fn verify_id_token(
        &self,
        id_token: &str,
        nonce: Option<&str>,
    ) -> Result<Map<String, Value>, Error> {
        let client_id = self.required_client_id()?;
        let (claims, _) = self.verified_claims(id_token, false)?;
        self.check_token_issuer(&claims)?;
        let is_client = |value: &Value| value.as_str() == Some(client_id);
        let for_this_client = match claims.get("aud") {
            Some(Value::Array(audiences)) => {
                audiences.iter().any(is_client) && claims.get("azp").is_some_and(is_client)
            }
            aud => aud.is_some_and(is_client),
        };
        if !for_this_client {
            return Err(token_error(
                "token/invalid_audience",
                "the ID token is not for this client",
            ));
        }
        require_strings(&claims, &["sub"])?;
        self.check_times(&claims)?;
        if let Some(nonce) = nonce {
            let sent = claims
                .get("nonce")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !same_secret(sent, nonce) {
                return Err(token_error(
                    "token/invalid_nonce",
                    "the ID token's nonce is not the one stored for this sign-in",
                ));
            }
        }
        Ok(claims)
    }

    fn check_token_issuer(&self, claims: &Map<String, Value>) -> Result<(), Error> {
        if claims.get("iss").and_then(Value::as_str) == Some(self.issuer.as_str()) {
            return Ok(());
        }
        Err(token_error(
            "token/invalid_issuer",
            "the token's iss is not the configured issuer",
        ))
    }

    /// Checks `exp`, `nbf` and `iat`; returns `iat`.
    fn check_times(&self, claims: &Map<String, Value>) -> Result<f64, Error> {
        let missing: Vec<_> = ["exp", "iat"]
            .into_iter()
            .filter(|name| claims.get(*name).is_none_or(Value::is_null))
            .collect();
        if !missing.is_empty() {
            return Err(missing_claims(&missing));
        }
        let exp = numeric_date(claims, "exp")?;
        let iat = numeric_date(claims, "iat")?;
        let now = self.now();
        if exp < now - self.clock_tolerance {
            return Err(token_error("token/expired", "the token has expired"));
        }
        let latest = now + self.clock_tolerance;
        let nbf = match claims.get("nbf") {
            None | Some(Value::Null) => iat,
            Some(_) => numeric_date(claims, "nbf")?,
        };
        if iat > latest || nbf > latest {
            return Err(token_error(
                "token/not_yet_valid",
                "the token is not valid yet",
            ));
        }
        Ok(iat)
    }

    // ── token and revocation endpoints ──────────────────────────────────────────────────────────────────────────

    /// POSTs a form with the client's authentication (RFC 6749, section 2.3). `Ok(None)`: no answer arrived, and the
    /// form may have been sent. The error is `oauth/network_error` when it was certainly not sent.
    fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<Option<Response>, Error> {
        let client_id = self.required_client_id()?;
        let mut fields = form.to_vec();
        let mut headers = vec![
            (
                "content-type",
                "application/x-www-form-urlencoded".to_owned(),
            ),
            ("accept", "application/json".to_owned()),
        ];
        match (&self.client_secret, self.client_auth_method) {
            (None, _) => fields.push(("client_id", client_id)),
            (Some(secret), ClientAuthMethod::ClientSecretPost) => {
                fields.push(("client_id", client_id));
                fields.push(("client_secret", secret));
            }
            (Some(secret), ClientAuthMethod::ClientSecretBasic) => {
                let pair = format!("{}:{}", form_encode(client_id), form_encode(secret));
                headers.push(("authorization", format!("Basic {}", STANDARD.encode(pair))));
            }
        }
        self.http
            .post(url, &headers, &encode_pairs(&fields), timeout)
            .map_err(|_| {
                OAuthError::refused(
                    "oauth/network_error",
                    "the request was not sent to the authorization server",
                )
            })
    }

    fn refresh_once(&self, refresh_token: &str, scope: Option<&str>) -> Result<TokenSet, Error> {
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ];
        if let Some(scope) = scope {
            form.push(("scope", scope));
        }
        let timeout = self.timeout.min(REFRESH_TIMEOUT);
        let discovery = self.discover()?;
        let endpoint = &discovery.metadata.token_endpoint;
        let started = ((self.monotonic)(), self.now());
        // An error here means that nothing was sent: the refresh token is still good.
        let response = match self.post_form(endpoint, &form, timeout)? {
            Some(response) if !may_have_rotated(response.status) => response,
            _ => {
                if self.seconds_since(started) > RETRY_DEADLINE.as_secs_f64() {
                    return Err(Error::RefreshOutcomeUnknown);
                }
                // One that was not sent settles nothing either: the first one may have rotated the token.
                self.post_form(endpoint, &form, timeout)
                    .unwrap_or_default()
                    .filter(is_settled)
                    .ok_or(Error::RefreshOutcomeUnknown)?
            }
        };
        self.token_answer(&response, None, true)
    }

    /// Seconds since `started`: the larger of the monotonic clock's and the system (or the caller's) clock's answer.
    /// The first can stop while the machine sleeps, the second can be set back; either alone could allow a retry the
    /// server treats as reuse.
    fn seconds_since(&self, started: (Instant, f64)) -> f64 {
        (self.monotonic)()
            .saturating_duration_since(started.0)
            .as_secs_f64()
            .max(self.now() - started.1)
    }

    fn token_answer(
        &self,
        response: &Response,
        nonce: Option<&str>,
        refresh: bool,
    ) -> Result<TokenSet, Error> {
        if !(200..300).contains(&response.status) {
            return Err(self.endpoint_error(response, "token_endpoint"));
        }
        let body = json_body(response);
        self.usable_tokens(&body, nonce, refresh).inspect_err(|_| {
            // The session the dropped answer started must not outlive the error.
            if let Some(token) = non_empty(body.get("refresh_token")) {
                self.revoke_dropped(token, TokenTypeHint::RefreshToken);
            }
            if let Some(token) = non_empty(body.get("access_token")).filter(|_| !refresh) {
                self.revoke_dropped(token, TokenTypeHint::AccessToken);
            }
        })
    }

    fn usable_tokens(
        &self,
        body: &Map<String, Value>,
        nonce: Option<&str>,
        refresh: bool,
    ) -> Result<TokenSet, Error> {
        let unusable = |reason: &str| {
            OAuthError::refused(
                "oauth/invalid_token_response",
                format!("the token answer {reason}"),
            )
        };
        let present = |name: &str| body.get(name).filter(|value| !value.is_null());
        let owned = |name: &str| non_empty(body.get(name)).map(str::to_owned);

        let access_token = owned("access_token").ok_or_else(|| unusable("has no access_token"))?;
        let token_type = owned("token_type")
            .filter(|t| t.eq_ignore_ascii_case("bearer") || t.eq_ignore_ascii_case("dpop"))
            .ok_or_else(|| unusable("has no usable token_type"))?;
        let expires_in = present("expires_in")
            .map(|value| {
                value
                    .as_i64()
                    .ok_or_else(|| unusable("has an expires_in that is not an integer"))
            })
            .transpose()?;
        let id_token = present("id_token")
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| unusable("has an id_token that is not a string"))
            })
            .transpose()?;
        let refresh_token = owned("refresh_token");
        if refresh && refresh_token.is_none() {
            return Err(unusable("has no new refresh_token"));
        }
        let id_token_claims = id_token
            .map(|token| self.verify_id_token(token, nonce))
            .transpose()
            .map_err(|error| match error.code() {
                // A `discovery/` error would say that nothing was sent.
                code if code.starts_with("discovery/") => token_error(
                    "jwks/fetch_failed",
                    format!("the issuer's key set could not be read ({code})"),
                ),
                _ => error,
            })?;
        Ok(TokenSet {
            access_token,
            token_type,
            expires_in,
            refresh_token,
            id_token: id_token.map(str::to_owned),
            scope: owned("scope"),
            id_token_claims,
        })
    }

    /// Revokes a token of a dropped answer. A failure is logged without the token and changes nothing.
    fn revoke_dropped(&self, token: &str, hint: TokenTypeHint) {
        if let Err(error) = self.revoke_token(token, hint) {
            log::warn!(
                target: "rakomi",
                "the {} of a dropped token answer was not revoked ({})",
                hint.as_str(),
                error.code()
            );
        }
    }

    fn endpoint_error(&self, response: &Response, endpoint: &str) -> Error {
        let body = json_body(response);
        let string = |name: &str| body.get(name).and_then(Value::as_str);
        let error = string("error").filter(|error| !error.is_empty());
        let description = string("error_description");
        let status = response.status;
        let mut result = if TRANSIENT_STATUSES.contains(&status) {
            OAuthError {
                code: "oauth/temporarily_unavailable".to_owned(),
                message: format!("the {endpoint} is temporarily unavailable (HTTP {status})"),
                error: error.map(str::to_owned),
                error_description: description.map(str::to_owned),
                retry_after: response
                    .header("retry-after")
                    .and_then(|value| retry_after(value, self.now())),
                ..OAuthError::default()
            }
        } else {
            let bare_401 = status == 401 && body.get("error").is_none_or(Value::is_null);
            let error = if bare_401 {
                Some("invalid_client")
            } else {
                error
            };
            OAuthError::sent(
                &format!("the {endpoint} answered HTTP {status}"),
                error,
                description,
            )
        };
        result.status = Some(status);
        result.request_id = response
            .header("x-request-id")
            .filter(|id| !id.is_empty())
            .or_else(|| string("request_id").filter(|id| !id.is_empty()))
            .map(str::to_owned);
        result.into()
    }
}

impl OAuthError {
    /// A refusal of this crate.
    fn refused(code: &str, message: impl Into<String>) -> Error {
        Self {
            code: code.to_owned(),
            message: message.into(),
            ..Self::default()
        }
        .into()
    }

    /// An error the authorization server sent.
    fn sent(message: &str, error: Option<&str>, description: Option<&str>) -> Self {
        let known = error.filter(|error| OAUTH_ERRORS.contains(error));
        Self {
            code: format!("oauth/{}", known.unwrap_or("server_error")),
            message: match known {
                Some(known) => format!("{message} ({known})"),
                None => message.to_owned(),
            },
            error: error.map(str::to_owned),
            error_description: description.map(str::to_owned),
            ..Self::default()
        }
    }
}

// ── helpers ─────────────────────────────────────────────────────────────────────────────────────────────────────

/// A lock whatever happened to the thread that held it: every value is replaced whole.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn config_error(code: &'static str, reason: impl Into<String>) -> Error {
    Error::Config {
        code,
        reason: reason.into(),
    }
}

fn invalid_option(reason: impl Into<String>) -> Error {
    config_error("config/invalid_option", reason)
}

fn unsupported(endpoint: &str) -> Error {
    config_error(
        "config/unsupported_operation",
        format!("the issuer publishes no {endpoint}"),
    )
}

fn network_error() -> Error {
    OAuthError::refused(
        "oauth/network_error",
        "no answer arrived from the authorization server",
    )
}

/// `value` when it is not blank. The error never quotes it.
fn text<'a>(value: &'a str, name: &str) -> Result<&'a str, Error> {
    if value.trim().is_empty() {
        return Err(invalid_option(format!("{name} must be a non-empty string")));
    }
    Ok(value)
}

fn check_redirect_uri(uri: &str, name: &str) -> Result<(), Error> {
    match redirect_uri::shape_error(uri) {
        Some(reason) => Err(OAuthError::refused(
            "oauth/invalid_request",
            format!("{name} {reason}"),
        )),
        None => Ok(()),
    }
}

/// Constant-time comparison.
fn same_secret(value: &str, expected: &str) -> bool {
    value.as_bytes().ct_eq(expected.as_bytes()).into()
}

/// 32 random bytes as base64url.
fn random_value() -> String {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("the operating system gave no random bytes");
    jwt::b64url(&bytes)
}

/// `value` as application/x-www-form-urlencoded.
fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn encode_pairs(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(name, value)| format!("{}={}", form_encode(name), form_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The pairs of an application/x-www-form-urlencoded string.
fn form_decode(query: &str) -> Vec<(String, String)> {
    let decode = |part: &str| {
        let bytes = part.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            let hex = |at: usize| bytes.get(at).and_then(|b| char::from(*b).to_digit(16));
            match (bytes[i], hex(i + 1), hex(i + 2)) {
                (b'%', Some(high), Some(low)) => {
                    out.push((high * 16 + low) as u8);
                    i += 2;
                }
                (b'+', ..) => out.push(b' '),
                (byte, ..) => out.push(byte),
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(name), decode(value))
        })
        .collect()
}

/// The URL with its own query kept and `params` appended.
fn with_query(url: &str, params: &[(&str, &str)]) -> String {
    let url = url.split('#').next().unwrap_or_default();
    let separator = match url.split_once('?') {
        None => "?",
        Some((_, "")) => "",
        Some(_) => "&",
    };
    format!("{url}{separator}{}", encode_pairs(params))
}

fn without_query(url: &str) -> &str {
    url.split('?').next().unwrap_or_default()
}

fn non_empty(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// The client the token was issued to: `client_id`, else `azp`; `None` when it names none. A claim that is there
/// (even null) must be a non-empty string, and two different ones conflict.
fn token_client_id(claims: &Map<String, Value>) -> Result<Option<String>, Error> {
    let mut found = None;
    for name in ["client_id", "azp"] {
        let Some(claim) = claims.get(name) else {
            continue;
        };
        let value = non_empty(Some(claim)).ok_or_else(|| {
            token_error(
                "token/missing_claims",
                "client_id and azp, when present, must be non-empty strings",
            )
        })?;
        match found {
            None => found = Some(value),
            Some(first) if first != value => {
                return Err(token_error(
                    "token/client_id_conflict",
                    "client_id and azp name different clients",
                ))
            }
            Some(_) => {}
        }
    }
    Ok(found.map(str::to_owned))
}

fn missing_claims(names: &[&str]) -> Error {
    token_error(
        "token/missing_claims",
        format!("the token lacks a usable {}", names.join(", ")),
    )
}

fn require_strings(claims: &Map<String, Value>, names: &[&str]) -> Result<(), Error> {
    let missing: Vec<_> = names
        .iter()
        .copied()
        .filter(|name| non_empty(claims.get(*name)).is_none())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing_claims(&missing))
    }
}

fn numeric_date(claims: &Map<String, Value>, name: &str) -> Result<f64, Error> {
    claims
        .get(name)
        .and_then(Value::as_f64)
        .filter(|date| date.is_finite())
        .ok_or_else(|| malformed(&format!("{name} must be a number")))
}

/// The JSON object of an answer, empty when it has none.
fn json_body(response: &Response) -> Map<String, Value> {
    serde_json::from_slice(&response.body).unwrap_or_default()
}

/// A 5xx after which the server may have rotated the token.
fn may_have_rotated(status: u16) -> bool {
    (500..600).contains(&status) && !TRANSIENT_STATUSES.contains(&status)
}

/// A success, or a rejection that ends the session.
fn is_settled(response: &Response) -> bool {
    match response.status {
        200..=299 => true,
        status if status >= 500 || TRANSIENT_STATUSES.contains(&status) => false,
        status => match json_body(response).get("error") {
            None | Some(Value::Null) => status == 401,
            Some(error) => error
                .as_str()
                .is_some_and(|error| DEFINITIVE_REFRESH_ERRORS.contains(&error)),
        },
    }
}

/// The time a Retry-After header names (seconds or a date), at most 120 seconds.
fn retry_after(value: &str, now: f64) -> Option<Duration> {
    let value = value.trim();
    let seconds = if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        value.parse::<u64>().unwrap_or(MAX_RETRY_AFTER)
    } else {
        let date = httpdate::parse_http_date(value).ok()?;
        let at = date.duration_since(UNIX_EPOCH).ok()?.as_secs_f64();
        (at - now).ceil().max(0.0) as u64
    };
    Some(Duration::from_secs(seconds.min(MAX_RETRY_AFTER)))
}

#[cfg(test)]
mod tests;
