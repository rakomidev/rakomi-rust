//! Behaviour of [`Client`] that the shared conformance vectors cannot express: threads, caches, time limits,
//! randomness, what is shown, header and claim shapes the vectors do not sign, and the built-in transport.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Barrier;
use std::thread;

use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use serde_json::json;

use super::*;
use crate::transport::{NotSent, Request};

const ISSUER: &str = "https://issuer.test/t/tn_test";
const METADATA_URL: &str = "https://issuer.test/.well-known/oauth-authorization-server/t/tn_test";
const TOKEN_URL: &str = "https://issuer.test/t/tn_test/oauth/token";
const REVOKE_URL: &str = "https://issuer.test/t/tn_test/oauth/revoke";
const JWKS_URL: &str = "https://issuer.test/t/tn_test/.well-known/jwks.json";
const NOW: u64 = 1_798_761_600;
const AUDIENCE: &str = "https://api.example.test";
const API: AccessTokenChecks<'static> = AccessTokenChecks {
    audience: Some(AUDIENCE),
    required_tenant_id: None,
    required_client_id: None,
};
const EXCHANGE: CodeExchange<'static> = CodeExchange {
    code: "code-1",
    code_verifier: "verifier-1",
    redirect_uri: "https://app.test/cb",
    nonce: "nonce-1",
};

fn vector(name: &str) -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/v1/");
    serde_json::from_str(&std::fs::read_to_string(format!("{path}{name}")).unwrap()).unwrap()
}

fn vector_token(name: &str) -> String {
    let vector = vector(&format!("verify/{name}.json"));
    vector["input"]["token"].as_str().unwrap().to_owned()
}

fn answer(status: u16, body: impl Into<Vec<u8>>) -> Response {
    Response {
        status,
        headers: Vec::new(),
        body: body.into(),
    }
}

fn token_body(refresh_token: &str) -> Value {
    json!({"access_token": "at-1", "token_type": "Bearer", "expires_in": 900, "refresh_token": refresh_token})
}

type Answer = Box<dyn Fn(&HashMap<String, String>) -> Option<Response> + Send + Sync>;

/// An in-memory issuer: the full discovery fixture, a token endpoint and a revocation endpoint. A route that answers
/// `None` gives no answer.
#[derive(Clone)]
struct Server(Arc<ServerState>);

struct ServerState {
    routes: Mutex<HashMap<String, Arc<Answer>>>,
    requests: Mutex<Vec<(String, HashMap<String, String>)>>,
}

impl Server {
    fn new() -> Self {
        let server = Self(Arc::new(ServerState {
            routes: Mutex::default(),
            requests: Mutex::default(),
        }));
        for exchange in vector("discovery/fixtures/full.json")["exchanges"]
            .as_array()
            .unwrap()
        {
            let mut response = answer(200, exchange["response"]["body"].to_string());
            if exchange["request"]["url"] == JWKS_URL {
                response.headers = vec![("Cache-Control".into(), "public, max-age=600".into())];
            }
            let url = exchange["request"]["url"].as_str().unwrap();
            server.serve(url, move |_| Some(response.clone()));
        }
        server.serve(TOKEN_URL, |_| {
            Some(answer(200, token_body("rt-2").to_string()))
        });
        server.serve(REVOKE_URL, |_| Some(answer(200, "")));
        server
    }

    fn serve(
        &self,
        url: &str,
        answer: impl Fn(&HashMap<String, String>) -> Option<Response> + Send + Sync + 'static,
    ) {
        lock(&self.0.routes).insert(url.to_owned(), Arc::new(Box::new(answer)));
    }

    fn forms(&self, url: &str) -> Vec<HashMap<String, String>> {
        let requests = lock(&self.0.requests);
        let of_url = requests.iter().filter(|(requested, _)| requested == url);
        of_url.map(|(_, form)| form.clone()).collect()
    }

    fn count(&self, url: &str) -> usize {
        self.forms(url).len()
    }

    fn client(&self) -> Client {
        self.client_with(|builder| builder)
    }

    fn client_with(&self, options: impl FnOnce(ClientBuilder) -> ClientBuilder) -> Client {
        let builder = Client::builder(ISSUER)
            .client_id("client-1")
            .client_secret("s3cret")
            .transport(self.clone())
            .clock(|| UNIX_EPOCH + Duration::from_secs(NOW));
        options(builder).build().unwrap()
    }
}

impl Transport for Server {
    fn send(
        &self,
        request: &Request<'_>,
    ) -> Result<Response, Box<dyn std::error::Error + Send + Sync>> {
        let form: HashMap<_, _> = form_decode(request.body.unwrap_or_default())
            .into_iter()
            .collect();
        lock(&self.0.requests).push((request.url.to_owned(), form.clone()));
        let route = lock(&self.0.routes).get(request.url).cloned();
        let response = route.and_then(|route| route(&form));
        response.ok_or_else(|| "https://user:pw@host".into())
    }
}

/// A client whose monotonic clock runs `offset` seconds ahead.
fn with_offset(mut client: Client) -> (Client, Arc<AtomicU64>) {
    let offset = Arc::new(AtomicU64::new(0));
    let seconds = Arc::clone(&offset);
    client.monotonic =
        Box::new(move || Instant::now() + Duration::from_secs(seconds.load(Ordering::SeqCst)));
    (client, offset)
}

#[track_caller]
fn code<T>(result: Result<T, Error>) -> String {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(error) => error.code().to_owned(),
    }
}

/// Signs tokens the vectors do not have, with the vectors' own test key.
struct Signer(RsaKeyPair);

impl Signer {
    fn new() -> Self {
        let jwk = &vector("keys.json")["keys"]["rsa-rs256"]["private"];
        let member = |name: &str| {
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            URL_SAFE_NO_PAD.decode(jwk[name].as_str().unwrap()).unwrap()
        };
        let components = ring::rsa::KeyPairComponents {
            public_key: ring::rsa::PublicKeyComponents {
                n: member("n"),
                e: member("e"),
            },
            d: member("d"),
            p: member("p"),
            q: member("q"),
            dP: member("dp"),
            dQ: member("dq"),
            qInv: member("qi"),
        };
        Self(RsaKeyPair::from_components(&components).unwrap())
    }

    /// A token with the usual header and claims changed by `header` and `claims`; `"-"` removes a claim.
    fn token(&self, header: &Value, claims: &Value) -> String {
        let mut head = json!({"alg": "RS256", "kid": "rsa-rs256", "typ": "at+jwt"});
        let mut payload = json!({
            "iss": ISSUER, "sub": "user-1", "aud": AUDIENCE, "tenant_id": "tenant-1", "client_id": "client-1",
            "email": "user@example.test", "sid": "sid-1", "rkm_env": "live", "iat": NOW - 60, "exp": NOW + 840,
            "jti": "jti-1",
        });
        for (all, changes) in [(&mut head, header), (&mut payload, claims)] {
            for (name, value) in changes.as_object().unwrap() {
                if value == "-" {
                    all.as_object_mut().unwrap().remove(name);
                } else {
                    all[name] = value.clone();
                }
            }
        }
        self.sign(&head.to_string(), &payload.to_string())
    }

    fn sign(&self, header: &str, payload: &str) -> String {
        let signed = format!(
            "{}.{}",
            jwt::b64url(header.as_bytes()),
            jwt::b64url(payload.as_bytes())
        );
        let mut signature = vec![0; self.0.public().modulus_len()];
        self.0
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signed.as_bytes(),
                &mut signature,
            )
            .unwrap();
        format!("{signed}.{}", jwt::b64url(&signature))
    }
}

// ── refresh: one flight per token, one retry ────────────────────────────────────────────────────────────────────

/// Refreshes every token of `asked` at once.
fn in_parallel(client: &Client, asked: &[&str]) -> Vec<Result<TokenSet, Error>> {
    client.discover().unwrap();
    thread::scope(|scope| {
        let threads: Vec<_> = asked
            .iter()
            .map(|token| scope.spawn(move || client.refresh_token(token, None)))
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    })
}

#[test]
fn concurrent_refreshes_of_one_token_send_one_request() {
    let server = Server::new();
    server.serve(TOKEN_URL, |_| {
        thread::sleep(Duration::from_millis(300));
        Some(answer(200, token_body("rt-2").to_string()))
    });
    let client = server.client();
    for result in in_parallel(&client, &["rt-1"; 5]) {
        assert_eq!(result.unwrap().refresh_token.as_deref(), Some("rt-2"));
    }
    assert_eq!(server.count(TOKEN_URL), 1);
    assert!(lock(&client.flights).is_empty());
    // A later refresh sends a new request.
    client.refresh_token("rt-1", None).unwrap();
    assert_eq!(server.count(TOKEN_URL), 2);
}

#[test]
fn concurrent_refreshes_of_one_token_with_different_scopes_send_one_request() {
    let server = Server::new();
    server.serve(TOKEN_URL, |_| {
        thread::sleep(Duration::from_millis(300));
        Some(answer(200, token_body("rt-2").to_string()))
    });
    let client = server.client();
    client.discover().unwrap();
    thread::scope(|scope| {
        let client = &client;
        let threads = [None, Some("openid"), Some("openid email")]
            .map(|asked| scope.spawn(move || client.refresh_token("rt-1", asked)));
        for thread in threads {
            let tokens = thread.join().unwrap().unwrap();
            assert_eq!(tokens.refresh_token.as_deref(), Some("rt-2"));
        }
    });
    assert_eq!(server.count(TOKEN_URL), 1);
}

#[test]
fn two_clients_never_share_the_refresh_of_one_token() {
    let server = Server::new();
    server.serve(TOKEN_URL, |form| {
        thread::sleep(Duration::from_millis(300));
        let next = format!("for-{}", form["client_id"]);
        Some(answer(200, token_body(&next).to_string()))
    });
    let clients = ["client-a", "client-b"].map(|id| {
        let client = Client::builder(ISSUER)
            .client_id(id)
            .transport(server.clone())
            .build()
            .unwrap();
        client.discover().unwrap();
        client
    });
    thread::scope(|scope| {
        let threads = clients
            .each_ref()
            .map(|client| scope.spawn(move || client.refresh_token("rt-1", None)));
        let next = threads.map(|t| t.join().unwrap().unwrap().refresh_token.unwrap());
        assert_eq!(next, ["for-client-a", "for-client-b"]);
    });
    assert_eq!(server.count(TOKEN_URL), 2);
}

#[test]
fn concurrent_refreshes_share_the_error() {
    let server = Server::new();
    server.serve(TOKEN_URL, |_| {
        thread::sleep(Duration::from_millis(300));
        Some(answer(400, r#"{"error":"invalid_grant"}"#))
    });
    for result in in_parallel(&server.client(), &["rt-1"; 4]) {
        let error = result.unwrap_err();
        assert_eq!(error.code(), "oauth/invalid_grant");
        assert_eq!(error.oauth().unwrap().status, Some(400));
    }
    assert_eq!(server.count(TOKEN_URL), 1);
}

#[test]
fn different_tokens_refresh_in_parallel() {
    let server = Server::new();
    let both = Barrier::new(2);
    server.serve(TOKEN_URL, move |form| {
        both.wait();
        let next = format!("{}-next", form["refresh_token"]);
        Some(answer(200, token_body(&next).to_string()))
    });
    let results = in_parallel(&server.client(), &["a", "b"]);
    let next: Vec<_> = results
        .into_iter()
        .map(|result| result.unwrap().refresh_token.unwrap())
        .collect();
    assert_eq!(next, ["a-next", "b-next"]);
}

#[test]
fn a_panic_of_the_sending_thread_leaves_the_others_with_an_unknown_outcome() {
    let server = Server::new();
    server.serve(TOKEN_URL, |_| {
        thread::sleep(Duration::from_millis(300));
        panic!("the transport panics on purpose");
    });
    let client = server.client();
    client.discover().unwrap();
    thread::scope(|scope| {
        let first = scope.spawn(|| client.refresh_token("rt-1", None));
        while server.count(TOKEN_URL) == 0 {
            thread::sleep(Duration::from_millis(5));
        }
        let second = scope.spawn(|| client.refresh_token("rt-1", None));
        assert!(first.join().is_err());
        assert_eq!(code(second.join().unwrap()), "auth/refresh_outcome_unknown");
    });
    assert!(lock(&client.flights).is_empty());
}

#[test]
fn a_refresh_request_takes_at_most_six_seconds() {
    struct Timeouts(Server, Arc<Mutex<Vec<Duration>>>);
    impl Transport for Timeouts {
        fn send(
            &self,
            request: &Request<'_>,
        ) -> Result<Response, Box<dyn std::error::Error + Send + Sync>> {
            if request.method == "POST" {
                lock(&self.1).push(request.timeout);
            }
            self.0.send(request)
        }
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let transport = Timeouts(Server::new(), Arc::clone(&seen));
    let client =
        Server::new().client_with(|b| b.transport(transport).timeout(Duration::from_secs(60)));
    client.refresh_token("rt-1", None).unwrap();
    client.exchange_code(&EXCHANGE).unwrap();
    assert_eq!(*lock(&seen), [6, 60].map(Duration::from_secs));
}

/// A transport whose token requests end one after another as `ends` says; `false` was not sent, `true` was lost.
struct Ends(Server, Mutex<Vec<bool>>);

impl Transport for Ends {
    fn send(
        &self,
        request: &Request<'_>,
    ) -> Result<Response, Box<dyn std::error::Error + Send + Sync>> {
        if request.url != TOKEN_URL {
            return self.0.send(request);
        }
        match lock(&self.1).remove(0) {
            true => Err("lost".into()),
            false => Err(NotSent.into()),
        }
    }
}

#[test]
fn a_refresh_that_was_not_sent_keeps_its_token_unless_the_one_before_was_lost() {
    for (ends, expected) in [
        (vec![false], "oauth/network_error"),
        (vec![true, false], "auth/refresh_outcome_unknown"),
        (vec![true, true], "auth/refresh_outcome_unknown"),
    ] {
        let transport = Ends(Server::new(), Mutex::new(ends));
        let client = Server::new().client_with(|b| b.transport(transport));
        assert_eq!(code(client.refresh_token("rt-1", None)), expected);
    }
}

#[test]
fn the_retry_deadline_counts_the_larger_of_the_two_clocks() {
    // The answer is lost after 9 seconds of the monotonic clock, while a clock of the caller stands still.
    let server = Server::new();
    let (client, offset) = with_offset(server.client());
    let seconds = Arc::clone(&offset);
    server.serve(TOKEN_URL, move |_| {
        seconds.fetch_add(9, Ordering::SeqCst);
        None
    });
    assert_eq!(
        code(client.refresh_token("rt-1", None)),
        "auth/refresh_outcome_unknown"
    );
    assert_eq!(server.count(TOKEN_URL), 1);

    // Without a clock of the caller the system time counts: it shows the time the monotonic clock slept through, and
    // one that was set back changes nothing.
    let mut client = Server::new().client();
    client.clock = None;
    let started = (Instant::now(), client.now());
    assert!(client.seconds_since((started.0, started.1 - 100.0)) >= 100.0);
    assert!((0.0..8.0).contains(&client.seconds_since((started.0, started.1 + 60.0))));

    // A caller's clock that shows more than 8 seconds counts too.
    let server = Server::new();
    let now = Arc::new(AtomicU64::new(NOW));
    let shown = Arc::clone(&now);
    server.serve(TOKEN_URL, move |_| {
        now.fetch_add(9, Ordering::SeqCst);
        None
    });
    let client = server.client_with(|b| {
        b.clock(move || UNIX_EPOCH + Duration::from_secs(shown.load(Ordering::SeqCst)))
    });
    assert_eq!(
        code(client.refresh_token("rt-1", None)),
        "auth/refresh_outcome_unknown"
    );
    assert_eq!(server.count(TOKEN_URL), 1);
}

#[test]
fn a_discovery_error_of_a_refresh_means_that_nothing_was_sent() {
    let server = Server::new();
    let (client, offset) = with_offset(server.client());
    client.discover().unwrap();
    let (issuer, seconds) = (server.clone(), Arc::clone(&offset));
    server.serve(TOKEN_URL, move |_| {
        // The discovery and the keys kept expire, and the issuer goes silent, while the answer is on its way.
        seconds.store(4000, Ordering::SeqCst);
        issuer.serve(METADATA_URL, |_| None);
        let mut body = token_body("rt-2");
        body["id_token"] = vector_token("user-token-shape").into();
        Some(answer(200, body.to_string()))
    });
    assert_eq!(
        code(client.refresh_token("rt-1", None)),
        "jwks/fetch_failed"
    );
    assert_eq!(server.count(TOKEN_URL), 1);
    offset.store(4006, Ordering::SeqCst);
    assert_eq!(code(client.refresh_token("rt-1", None)), "discovery/failed");
    assert_eq!(server.count(TOKEN_URL), 1);
}

// ── code exchange and dropped answers ───────────────────────────────────────────────────────────────────────────

#[test]
fn blank_values_are_refused_before_any_request() {
    let server = Server::new();
    let client = server.client();
    let missing_nonce = CodeExchange {
        nonce: "",
        ..EXCHANGE
    };
    assert_eq!(
        code(client.exchange_code(&missing_nonce)),
        "config/missing_nonce"
    );
    for exchange in [
        CodeExchange {
            code: " ",
            ..EXCHANGE
        },
        CodeExchange {
            code_verifier: "",
            ..EXCHANGE
        },
        CodeExchange {
            redirect_uri: "",
            ..EXCHANGE
        },
    ] {
        assert_eq!(
            code(client.exchange_code(&exchange)),
            "config/invalid_option"
        );
    }
    assert_eq!(
        code(client.refresh_token("", None)),
        "config/invalid_option"
    );
    assert_eq!(
        code(client.refresh_token("rt-1", Some(" "))),
        "config/invalid_option"
    );
    assert!(lock(&server.0.requests).is_empty());
}

#[test]
fn a_failed_revocation_does_not_change_the_error() {
    let server = Server::new();
    server.serve(TOKEN_URL, |_| {
        let mut body = token_body("rt-9");
        body["token_type"] = json!("mac");
        Some(answer(200, body.to_string()))
    });
    server.serve(REVOKE_URL, |_| None);
    let client = server.client();
    assert_eq!(
        code(client.exchange_code(&EXCHANGE)),
        "oauth/invalid_token_response"
    );
    let revoked = |server: &Server| -> Vec<String> {
        let forms = server.forms(REVOKE_URL);
        forms
            .into_iter()
            .map(|form| form["token"].clone())
            .collect()
    };
    assert_eq!(revoked(&server), ["rt-9", "at-1"]);
    // A dropped refresh answer revokes only its refresh token.
    assert_eq!(
        code(client.refresh_token("rt-1", None)),
        "oauth/invalid_token_response"
    );
    assert_eq!(revoked(&server), ["rt-9", "at-1", "rt-9"]);
}

#[test]
fn unusable_answers() {
    let deep = "[".repeat(100_000);
    let expires_in = |value: Value| {
        let mut body = token_body("rt-2");
        body["expires_in"] = value;
        body.to_string()
    };
    let bodies = [
        String::new(),
        "[]".to_owned(),
        "{".to_owned(),
        deep,
        expires_in(json!(true)),
        expires_in(json!(1.5)),
        expires_in(json!("900")),
    ];
    for body in bodies {
        let server = Server::new();
        server.serve(TOKEN_URL, move |_| Some(answer(200, body.clone())));
        assert_eq!(
            code(server.client().exchange_code(&EXCHANGE)),
            "oauth/invalid_token_response"
        );
    }
}

#[test]
fn retry_after_is_seconds_or_a_date_and_at_most_120() {
    let now = 1_767_225_600.0; // Thu, 01 Jan 2026 00:00:00 GMT
    for (value, seconds) in [
        ("7", Some(7)),
        (" 7 ", Some(7)),
        ("9999999999", Some(120)),
        ("99999999999999999999999", Some(120)),
        ("Thu, 01 Jan 2026 00:00:30 GMT", Some(30)),
        ("Wed, 31 Dec 2025 00:00:00 GMT", Some(0)),
        ("Fri, 02 Jan 2026 00:00:00 GMT", Some(120)),
        ("soon", None),
        ("-5", None),
        ("", None),
        ("\u{664}", None),
    ] {
        assert_eq!(
            retry_after(value, now).map(|d| d.as_secs()),
            seconds,
            "{value:?}"
        );
    }
}

// ── authorization request and callback ──────────────────────────────────────────────────────────────────────────

#[test]
fn every_authorization_request_is_fresh() {
    let client = Server::new().client();
    let mut seen = HashSet::new();
    for _ in 0..20 {
        let request = client
            .build_authorization_request(&AuthorizationParams {
                redirect_uri: "https://app.test/cb",
                ..Default::default()
            })
            .unwrap();
        for value in [request.state, request.nonce, request.code_verifier] {
            assert_eq!(value.len(), 43);
            assert!(seen.insert(value));
        }
    }
}

#[test]
fn a_callback_is_read_from_the_query_string() {
    let client = Server::new().client();
    let query = format!("?code=c%2B1&state=s&iss={}", form_encode(ISSUER));
    assert_eq!(client.validate_callback(&query, "s").unwrap(), "c+1");
}

#[test]
fn a_repeated_callback_parameter_is_refused() {
    let client = Server::new().client();
    let iss = form_encode(ISSUER);
    for repeated in ["code=c", "state=s", &format!("iss={iss}"), "c%6Fde=other"] {
        let query = format!("code=c&state=s&iss={iss}&{repeated}");
        assert_eq!(
            code(client.validate_callback(&query, "s")),
            "oauth/invalid_request",
            "{repeated}"
        );
    }
    let query = format!("code=c&state=s&iss={iss}&other=1&other=2");
    assert_eq!(client.validate_callback(&query, "s").unwrap(), "c");
}

#[test]
fn a_state_that_was_not_stored_never_matches() {
    let client = Server::new().client();
    for query in ["code=c", "code=c&state=", "code=c&state=t"] {
        for expected in ["", "s"] {
            assert_eq!(
                code(client.validate_callback(query, expected)),
                "state/mismatch"
            );
        }
    }
}

#[test]
fn urls_keep_their_query_and_lose_their_fragment() {
    let params = [("a", "x y"), ("b", "1&2=ż~")];
    for (url, want) in [
        ("https://h/p", "https://h/p?a=x+y&b=1%262%3D%C5%BC~"),
        ("https://h/p?", "https://h/p?a=x+y&b=1%262%3D%C5%BC~"),
        (
            "https://h/p?k=v#f",
            "https://h/p?k=v&a=x+y&b=1%262%3D%C5%BC~",
        ),
    ] {
        assert_eq!(with_query(url, &params), want);
    }
}

// ── caches and an issuer that does not answer ───────────────────────────────────────────────────────────────────

#[test]
fn concurrent_misses_share_one_discovery_kept_for_300_seconds() {
    let server = Server::new();
    let (client, offset) = with_offset(server.client());
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| client.discover().unwrap());
        }
    });
    assert_eq!(server.count(METADATA_URL), 1);
    offset.store(299, Ordering::SeqCst);
    client.discover().unwrap();
    assert_eq!(server.count(METADATA_URL), 1);
    offset.store(301, Ordering::SeqCst);
    client.discover().unwrap();
    assert_eq!(server.count(METADATA_URL), 2);
}

#[test]
fn threads_that_waited_for_a_failed_discovery_share_its_failure() {
    let server = Server::new();
    server.serve(METADATA_URL, |_| {
        thread::sleep(Duration::from_millis(200));
        None
    });
    let (client, offset) = with_offset(server.client());
    let started = Instant::now();
    thread::scope(|scope| {
        let threads: Vec<_> = (0..10).map(|_| scope.spawn(|| client.discover())).collect();
        for thread in threads {
            let error = thread.join().unwrap().unwrap_err();
            assert_eq!(error.code(), "discovery/failed");
            assert!(!format!("{error} {error:?}").contains("pw"), "{error:?}");
        }
    });
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(server.count(METADATA_URL), 1);
    // The issuer is asked again after 5 seconds, not before.
    offset.store(4, Ordering::SeqCst);
    assert_eq!(code(client.discover()), "discovery/failed");
    assert_eq!(server.count(METADATA_URL), 1);
    offset.store(6, Ordering::SeqCst);
    assert_eq!(code(client.discover()), "discovery/failed");
    assert_eq!(server.count(METADATA_URL), 2);
}

#[test]
fn an_unknown_kid_reads_the_key_set_again_at_most_once_per_30_seconds() {
    let server = Server::new();
    let (client, offset) = with_offset(server.client());
    let unknown = vector_token("unknown-kid");
    let verify = || code(client.verify_access_token(&unknown, &API));

    assert_eq!([verify(), verify()], ["jwks/no_matching_key"; 2]);
    assert_eq!(server.count(JWKS_URL), 1);
    offset.store(31, Ordering::SeqCst);
    assert_eq!([verify(), verify()], ["jwks/no_matching_key"; 2]);
    assert_eq!(server.count(JWKS_URL), 2);
    // A read that fails counts as the read of these 30 seconds, and known keys still verify.
    offset.store(62, Ordering::SeqCst);
    let answered = lock(&server.0.routes)[JWKS_URL].clone();
    server.serve(JWKS_URL, |_| Some(answer(500, "")));
    // The unknown kid may be a new key's: that is not the token's fault until the key set could be read again.
    assert_eq!([verify(), verify()], ["jwks/fetch_failed"; 2]);
    offset.store(91, Ordering::SeqCst);
    assert_eq!(verify(), "jwks/fetch_failed");
    assert_eq!(server.count(JWKS_URL), 3);
    client
        .verify_access_token(&vector_token("user-token-shape"), &API)
        .unwrap();
    offset.store(93, Ordering::SeqCst);
    server.serve(JWKS_URL, move |form| answered(form));
    assert_eq!(verify(), "jwks/no_matching_key");
    assert_eq!(server.count(JWKS_URL), 4);
}

/// The warnings of each thread.
struct Warnings(Mutex<Vec<(thread::ThreadId, String)>>);

impl log::Log for Warnings {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        if record.target() == "rakomi" {
            lock(&self.0).push((thread::current().id(), record.args().to_string()));
        }
    }

    fn flush(&self) {}
}

static WARNINGS: Warnings = Warnings(Mutex::new(Vec::new()));

fn warnings() -> Vec<String> {
    let all = lock(&WARNINGS.0);
    let own = all.iter().filter(|(id, _)| *id == thread::current().id());
    own.map(|(_, text)| text.clone()).collect()
}

#[test]
fn keys_are_read_again_after_5_minutes_and_outlive_an_issuer_that_does_not_answer() {
    let server = Server::new();
    let (client, offset) = with_offset(server.client());
    let token = vector_token("user-token-shape");
    let verify = || client.verify_access_token(&token, &API).map(|_| ());
    log::set_logger(&WARNINGS).unwrap(); // the only test that reads the log
    log::set_max_level(log::LevelFilter::Warn);

    verify().unwrap();
    offset.store(299, Ordering::SeqCst);
    verify().unwrap();
    assert_eq!(server.count(JWKS_URL), 1);
    offset.store(301, Ordering::SeqCst);
    verify().unwrap();
    verify().unwrap();
    assert_eq!((server.count(JWKS_URL), server.count(METADATA_URL)), (2, 1));

    assert!(warnings().is_empty());

    // From here on the issuer does not answer: the keys read at 301 s are good for their 600 s.
    for url in [METADATA_URL, JWKS_URL] {
        server.serve(url, |_| None);
    }
    offset.store(602, Ordering::SeqCst);
    verify().unwrap();
    verify().unwrap();
    assert_eq!(server.count(JWKS_URL), 3); // asked at most once per 30 s
    offset.store(633, Ordering::SeqCst);
    verify().unwrap();
    assert_eq!(server.count(JWKS_URL), 4);
    let warned = warnings();
    assert_eq!(warned.len(), 2);
    assert!(warned[0].contains("the keys kept are used"), "{warned:?}");
    offset.store(902, Ordering::SeqCst);
    let metadata_reads = server.count(METADATA_URL);
    assert_eq!(code(verify()), "discovery/failed");
    assert_eq!(code(verify()), "discovery/failed");
    assert_eq!(server.count(METADATA_URL), metadata_reads + 1);
}

#[test]
fn one_thread_reads_old_keys_again_while_the_others_use_them() {
    let server = Server::new();
    let (client, offset) = with_offset(server.client());
    let token = vector_token("user-token-shape");
    client.verify_access_token(&token, &API).unwrap();
    server.serve(JWKS_URL, |_| {
        thread::sleep(Duration::from_millis(500));
        None
    });
    offset.store(301, Ordering::SeqCst);
    let slow = AtomicU64::new(0);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let started = Instant::now();
                client.verify_access_token(&token, &API).unwrap();
                if started.elapsed() > Duration::from_millis(400) {
                    slow.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(slow.load(Ordering::SeqCst), 1);
    assert_eq!(server.count(JWKS_URL), 2);
}

#[test]
fn threads_that_waited_for_expired_keys_share_one_failure() {
    let server = Server::new();
    let full = vector("discovery/fixtures/full.json");
    let mut short_lived = answer(200, full["exchanges"][1]["response"]["body"].to_string());
    short_lived.headers = vec![("cache-control".into(), "max-age=60".into())];
    server.serve(JWKS_URL, move |_| Some(short_lived.clone()));
    let (client, offset) = with_offset(server.client());
    let token = vector_token("user-token-shape");
    client.verify_access_token(&token, &API).unwrap();
    // Discovery is still kept, the keys are not.
    offset.store(61, Ordering::SeqCst);
    server.serve(JWKS_URL, |_| {
        thread::sleep(Duration::from_millis(200));
        None
    });
    let started = Instant::now();
    thread::scope(|scope| {
        let threads: Vec<_> = (0..10)
            .map(|_| scope.spawn(|| code(client.verify_access_token(&token, &API))))
            .collect();
        for thread in threads {
            assert_eq!(thread.join().unwrap(), "jwks/fetch_failed");
        }
    });
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(server.count(JWKS_URL), 2);
    offset.store(67, Ordering::SeqCst);
    assert_eq!(
        code(client.verify_access_token(&token, &API)),
        "jwks/fetch_failed"
    );
    assert_eq!(server.count(JWKS_URL), 3);
}

#[test]
fn new_keys_are_used_as_soon_as_a_token_names_them() {
    let server = Server::new();
    let full = vector("discovery/fixtures/full.json");
    let set = full["exchanges"][1]["response"]["body"].clone();
    server.serve(JWKS_URL, |_| {
        Some(answer(
            200,
            r#"{"keys":[{"kty":"RSA","kid":"old","n":"AQAB","e":"AQAB"}]}"#,
        ))
    });
    let (client, offset) = with_offset(server.client());
    let token = vector_token("user-token-shape");
    let verify = || client.verify_access_token(&token, &API);
    assert_eq!(code(verify()), "jwks/no_matching_key");
    server.serve(JWKS_URL, move |_| Some(answer(200, set.to_string())));
    offset.store(31, Ordering::SeqCst);
    assert_eq!(verify().unwrap().user_id.as_deref(), Some("user-1"));
}

// ── access tokens ───────────────────────────────────────────────────────────────────────────────────────────────

#[test]
fn the_verified_token() {
    let (signer, client) = (Signer::new(), Server::new().client());
    let verify = |claims: Value| {
        client
            .verify_access_token(&signer.token(&json!({}), &claims), &API)
            .unwrap()
    };
    let user = verify(json!({}));
    assert_eq!(user.user_id.as_deref(), Some("user-1"));
    assert_eq!(user.client_id.as_deref(), Some("client-1"));
    assert!(!user.is_m2m && !user.is_anonymous);
    let guest = verify(json!({"is_anonymous": true, "email": "-"}));
    assert!(guest.is_anonymous);
    let not_guest = verify(json!({"is_anonymous": 1}));
    assert!(!not_guest.is_anonymous);
    let machine = verify(json!({"m2m": true, "email": "-", "sid": "-"}));
    assert!(machine.is_m2m && machine.user_id.is_none());
}

#[test]
fn header_shapes() {
    let (signer, client) = (Signer::new(), Server::new().client());
    for (header, want) in [
        (json!({"crit": ["exp"]}), "token/malformed"),
        (json!({"crit": []}), "token/malformed"),
        (json!({"alg": ["RS256"]}), "token/invalid_algorithm"),
        (json!({"alg": "rs256"}), "token/invalid_algorithm"),
        (json!({"alg": "PS256"}), "token/invalid_algorithm"),
        (json!({"alg": "none"}), "token/invalid_algorithm"),
        (json!({"kid": ["rsa-rs256"]}), "token/malformed"),
        (json!({"kid": ""}), "token/malformed"),
        (json!({"typ": ["at+jwt"]}), "token/invalid_type"),
        (json!({"typ": "JWT"}), "token/invalid_type"),
    ] {
        let token = signer.token(&header, &json!({}));
        let got = code(client.verify_access_token(&token, &API));
        assert_eq!(got, want, "{header}");
    }
}

#[test]
fn claim_shapes() {
    let (signer, client) = (Signer::new(), Server::new().client());
    for (claims, want) in [
        (json!({"sub": ""}), "token/missing_claims"),
        (json!({"sub": 5}), "token/missing_claims"),
        (json!({"tenant_id": {}}), "token/missing_claims"),
        (json!({"jti": 5}), "token/missing_claims"),
        (json!({"sid": ""}), "token/missing_claims"),
        (
            json!({"client_id": null, "azp": "client-1"}),
            "token/missing_claims",
        ),
        (json!({"m2m": "true", "sid": "-"}), "token/missing_claims"),
        (json!({"m2m": 1, "email": "-"}), "token/missing_claims"),
        (json!({"exp": true}), "token/malformed"),
        (json!({"exp": "1798762440"}), "token/malformed"),
        (json!({"exp": null}), "token/missing_claims"),
        (json!({"exp": -1e300}), "token/expired"),
        (json!({"iat": 1e300}), "token/not_yet_valid"),
        (json!({"iat": -1e300}), "token/expired"),
        (json!({"nbf": true}), "token/malformed"),
        (json!({"nbf": NOW + 31}), "token/not_yet_valid"),
        (json!({"rkm_env": 1}), "auth/environment_mismatch"),
        (json!({"aud": null}), "token/invalid_audience"),
        (json!({"aud": [AUDIENCE]}), "token/invalid_audience"),
        (json!({"iss": [ISSUER]}), "token/invalid_issuer"),
        (json!({"cnf": {"jkt": "x"}}), "token/invalid_dpop_proof"),
    ] {
        let token = signer.token(&json!({}), &claims);
        let got = code(client.verify_access_token(&token, &API));
        assert_eq!(got, want, "{claims}");
    }
    let header = r#"{"alg":"RS256","kid":"rsa-rs256","typ":"at+jwt"}"#;
    for exp in ["1e999", "NaN", "Infinity", &"9".repeat(5000)] {
        let token = signer.sign(header, &format!(r#"{{"exp":{exp}}}"#));
        let got = code(client.verify_access_token(&token, &API));
        assert_eq!(got, "token/malformed", "{exp}");
    }
}

#[test]
fn what_is_not_a_compact_jws_is_malformed() {
    let client = Server::new().client();
    let token = Signer::new().token(&json!({}), &json!({}));
    let deep = jwt::b64url("[".repeat(200_000).as_bytes());
    // 256 bytes leave unused bits in the last character: only the spelling with zeros there is accepted.
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = alphabet.find(token.chars().last().unwrap()).unwrap();
    let other_spelling = format!(
        "{}{}",
        &token[..token.len() - 1],
        &alphabet[last + 1..=last + 1]
    );
    for wrong in [
        format!("{token}="),
        format!("{token}."),
        format!("{token}.x.y"),
        format!(" {token}"),
        format!("{token}\n"),
        other_spelling,
        format!("{deep}.e30."),
        String::new(),
        "é.é.é".to_owned(),
        "..".to_owned(),
        "...".to_owned(),
        "W10.W10.".to_owned(),
    ] {
        assert_eq!(
            code(client.verify_access_token(&wrong, &API)),
            "token/malformed"
        );
    }
}

#[test]
fn a_changed_signature_does_not_verify() {
    let client = Server::new().client();
    let signer = Signer::new();
    let (token, other) = (
        signer.token(&json!({}), &json!({})),
        signer.token(&json!({}), &json!({"sub": "user-2"})),
    );
    let (signed, _) = token.rsplit_once('.').unwrap();
    let (_, signature) = other.rsplit_once('.').unwrap();
    for wrong in [format!("{signed}.{signature}"), format!("{signed}.")] {
        assert_eq!(
            code(client.verify_access_token(&wrong, &API)),
            "token/invalid_signature"
        );
    }
}

#[test]
fn unusable_keys_match_nothing() {
    let token = Signer::new().token(&json!({}), &json!({}));
    let public = vector("keys.json")["keys"]["rsa-rs256"]["public"].clone();
    let padded_e = "AAEAAQ"; // 0x00010001: a leading zero changes nothing
    for (change, want) in [
        (json!({}), None),
        (json!({"use": null}), None),
        (json!({"e": padded_e}), None),
        (json!({"use": "enc"}), Some("jwks/no_matching_key")),
        (json!({"alg": "RS512"}), Some("jwks/no_matching_key")),
        (json!({"alg": null}), Some("jwks/no_matching_key")),
        (json!({"kty": "EC"}), Some("jwks/no_matching_key")),
        (json!({"n": 5}), Some("jwks/no_matching_key")),
        (json!({"n": ""}), Some("jwks/no_matching_key")),
        (json!({"n": "AQAB"}), Some("jwks/no_matching_key")),
        (json!({"n": "!"}), Some("jwks/no_matching_key")),
        (json!({"e": "AQ"}), Some("jwks/no_matching_key")), // 1
        (json!({"e": "Aw"}), Some("jwks/no_matching_key")), // 3
        (json!({"e": "AP__"}), Some("jwks/no_matching_key")), // 65535
        (json!({"e": "AQAC"}), Some("jwks/no_matching_key")), // 65538
        (json!({"e": ""}), Some("jwks/no_matching_key")),
    ] {
        let mut key = public.clone();
        key["kid"] = json!("rsa-rs256");
        key["alg"] = json!("RS256");
        for (name, value) in change.as_object().unwrap() {
            key[name] = value.clone();
        }
        let server = Server::new();
        let set = json!({ "keys": [key] }).to_string();
        server.serve(JWKS_URL, move |_| Some(answer(200, set.clone())));
        let result = server.client().verify_access_token(&token, &API);
        assert_eq!(
            result.as_ref().err().map(Error::code),
            want,
            "{change}: {result:?}"
        );
    }
}

#[test]
fn a_blank_pin_is_refused_not_skipped() {
    let client = Server::new().client();
    for blank in ["", " "] {
        for checks in [
            AccessTokenChecks {
                audience: Some(blank),
                ..API
            },
            AccessTokenChecks {
                required_tenant_id: Some(blank),
                ..API
            },
            AccessTokenChecks {
                required_client_id: Some(blank),
                ..API
            },
        ] {
            assert_eq!(
                code(client.verify_access_token("x", &checks)),
                "config/invalid_option"
            );
        }
    }
}

// ── configuration and what is shown ─────────────────────────────────────────────────────────────────────────────

#[test]
fn invalid_options() {
    let build = |change: fn(ClientBuilder) -> ClientBuilder| {
        code(change(Client::builder(ISSUER).client_id("c")).build())
    };
    for got in [
        build(|b| b.client_id("")),
        build(|b| b.client_secret(" ")),
        build(|b| b.timeout(Duration::ZERO)),
        build(|b| b.client_auth_method(ClientAuthMethod::ClientSecretPost)),
        build(|b| b.client_auth_method(ClientAuthMethod::ClientSecretBasic)),
    ] {
        assert_eq!(got, "config/invalid_option");
    }
    assert_eq!(code(Client::builder(" ").build()), "config/missing_issuer");
    assert_eq!(code(crate::discover("")), "config/missing_issuer");
    let client = Client::builder(ISSUER)
        .clock_tolerance(Duration::from_secs(500))
        .build()
        .unwrap();
    assert_eq!(client.clock_tolerance, 120.0);
}

#[test]
fn nothing_secret_is_shown() {
    let server = Server::new();
    server.serve(TOKEN_URL, |_| {
        let mut body = token_body("rt-hidden");
        body["access_token"] = json!("at-hidden");
        Some(answer(200, body.to_string()))
    });
    let builder = Client::builder(ISSUER)
        .client_id("client-1")
        .client_secret("cs-hidden");
    let mut shown = format!("{builder:?}");
    let client = server.client_with(|b| b.client_secret("cs-hidden"));
    let request = client
        .build_authorization_request(&AuthorizationParams {
            redirect_uri: "https://app.test/cb",
            ..Default::default()
        })
        .unwrap();
    let end = EndSessionParams {
        id_token_hint: Some("id-hidden"),
        ..Default::default()
    };
    let logout = client.build_end_session_url(&end).unwrap();
    let tokens = client.exchange_code(&EXCHANGE).unwrap();
    let headers = [("authorization", "Basic hidden".to_owned())];
    let sent = Request {
        method: "POST",
        url: TOKEN_URL,
        headers: &headers,
        body: Some("hidden"),
        timeout: Duration::from_secs(1),
    };
    let exchange = CodeExchange {
        code: "code-hidden",
        code_verifier: "cv-hidden",
        redirect_uri: "https://app.test/cb",
        nonce: "n-hidden",
    };
    let answered = answer(200, "hidden");
    shown += &format!(
        "{client:?}{request:?}{end:?}{logout:?}{tokens:?}{sent:?}{exchange:?}{answered:?}"
    );
    for value in [
        "hidden",
        &request.state,
        &request.nonce,
        &request.code_verifier,
        &logout.state,
    ] {
        assert!(!shown.contains(value), "{shown}");
    }
}

#[test]
fn the_client_and_its_errors_can_be_shared_between_threads() {
    fn shared<T: Send + Sync + 'static>() {}
    shared::<Client>();
    shared::<Error>();
}

#[test]
fn the_known_error_codes_are_the_shared_ones() {
    let shared = vector("oauth-errors.json");
    let shared: Vec<_> = shared["errors"].as_array().unwrap().iter().collect();
    assert_eq!(shared, OAUTH_ERRORS);
}

// ── the built-in transport, against a server on 127.0.0.1 ───────────────────────────────────────────────────────

/// A loopback issuer that answers a POST with `post` (the raw response; `None` keeps the connection open without an
/// answer for a while). Returns a client of it and the raw requests it got.
fn loopback(post: Option<Vec<u8>>, timeout: Duration) -> (Client, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let metadata = json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "revocation_endpoint": format!("{base}/revoke"),
        "jwks_uri": format!("{base}/jwks"),
        "response_types_supported": ["code"],
    });
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    // The thread ends with the test process.
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            let complete = |request: &[u8]| {
                let text = String::from_utf8_lossy(request).to_ascii_lowercase();
                text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .map_or(0, |n| n.trim().parse().unwrap());
                    body.len() >= length
                })
            };
            while !complete(&request) {
                match stream.read(&mut buffer) {
                    Ok(n) if n > 0 => request.extend_from_slice(&buffer[..n]),
                    _ => break,
                }
            }
            let request = String::from_utf8(request).unwrap();
            let json = |body: &str| {
                http_answer(
                    "200 OK",
                    "Content-Type: application/json\r\n",
                    body.as_bytes(),
                )
            };
            let response = if request.starts_with("POST") {
                post.clone()
            } else if request.starts_with("GET /jwks") {
                Some(json(r#"{"keys":[{"kty":"RSA"}]}"#))
            } else {
                Some(json(&metadata.to_string()))
            };
            lock(&seen).push(request);
            match response {
                Some(response) => drop(stream.write_all(&response)),
                None => drop(thread::spawn(move || {
                    thread::sleep(Duration::from_secs(5));
                    drop(stream);
                })),
            }
        }
    });
    let client = Client::builder(base)
        .client_id("client-1")
        .client_secret("s /+")
        .timeout(timeout)
        .build()
        .unwrap();
    (client, requests)
}

fn http_answer(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

fn posts(requests: &Mutex<Vec<String>>) -> Vec<String> {
    let requests = lock(requests);
    let posts = requests.iter().filter(|r| r.starts_with("POST"));
    posts.cloned().collect()
}

const LONG: Duration = Duration::from_secs(5);

#[test]
fn a_refresh_is_one_form_post() {
    let body = token_body("rt-2").to_string();
    let (client, requests) = loopback(Some(http_answer("200 OK", "", body.as_bytes())), LONG);
    let tokens = client.refresh_token("rt 1&", None).unwrap();
    assert_eq!(tokens.refresh_token.as_deref(), Some("rt-2"));
    let posts = posts(&requests);
    assert_eq!(posts.len(), 1);
    let (head, body) = posts[0].split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("POST /token HTTP/1.1"), "{head}");
    assert_eq!(body, "grant_type=refresh_token&refresh_token=rt+1%26");
    let head = head.to_ascii_lowercase();
    assert!(head.contains("content-type: application/x-www-form-urlencoded"));
    let basic = format!("Basic {}", STANDARD.encode("client-1:s+%2F%2B"));
    assert!(posts[0].contains(&basic));
}

#[test]
fn an_error_answer_and_a_redirect_are_answers() {
    let refused = http_answer(
        "400 Bad Request",
        "X-Request-Id: r-1\r\n",
        br#"{"error":"invalid_grant"}"#,
    );
    let (client, _) = loopback(Some(refused), LONG);
    let error = client.refresh_token("rt-1", None).unwrap_err();
    let details = error.oauth().unwrap();
    assert_eq!(details.code, "oauth/invalid_grant");
    assert_eq!(details.status, Some(400));
    assert_eq!(details.request_id.as_deref(), Some("r-1"));

    for status in ["301 M", "302 F", "303 S", "307 T", "308 P"] {
        let redirect = http_answer(status, "Location: /elsewhere\r\n", b"");
        let (client, requests) = loopback(Some(redirect), LONG);
        let error = client.refresh_token("rt-1", None).unwrap_err();
        assert_eq!(error.code(), "oauth/server_error", "{status}");
        assert_eq!(
            error.oauth().unwrap().status,
            status[..3].parse().ok(),
            "{status}"
        );
        assert_eq!(posts(&requests).len(), 1);
        assert!(!lock(&requests).iter().any(|r| r.contains("/elsewhere")));
    }
}

#[test]
fn an_answer_over_1_mib_or_cut_short_is_no_answer() {
    let large = http_answer("200 OK", "", &vec![b' '; 1024 * 1024 + 1]);
    let cut_short = b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{\"access_token\":".to_vec();
    for response in [large, cut_short] {
        let (client, requests) = loopback(Some(response), LONG);
        assert_eq!(code(client.exchange_code(&EXCHANGE)), "oauth/network_error");
        assert_eq!(posts(&requests).len(), 1);
    }
}

#[test]
fn a_server_that_never_answers_ends_with_the_timeout() {
    let (client, requests) = loopback(None, Duration::from_millis(300));
    let started = Instant::now();
    assert_eq!(
        code(client.refresh_token("rt-1", None)),
        "auth/refresh_outcome_unknown"
    );
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(posts(&requests).len(), 2);
}

/// How a form posted by the built-in transport to `url` ends when no answer arrives.
fn post(url: &str, timeout: Duration) -> Result<(), NotSent> {
    let loopback = url.starts_with("http://127.0.0.1");
    let http = Http::BuiltIn(crate::agent(loopback, RootCerts::WebPki));
    let answer = http.post(url, &[], "refresh_token=rt-1", timeout)?;
    assert!(answer.is_none());
    Ok(())
}

#[test]
fn a_request_without_a_connection_was_not_sent() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = closed.local_addr().unwrap();
    drop(closed);
    assert_eq!(post(&format!("http://{at}/token"), LONG), Err(NotSent));
    let unknown = "https://name-that-does-not-exist.invalid/token";
    assert_eq!(post(unknown, LONG), Err(NotSent));
}

#[test]
fn a_request_whose_handshake_does_not_end_was_not_sent() {
    let refusing = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = refusing.local_addr().unwrap();
    thread::spawn(move || {
        for stream in refusing.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n"); // does not speak TLS
        }
    });
    assert_eq!(post(&format!("https://{at}/token"), LONG), Err(NotSent));

    // Accepts the connection and never answers. Without TLS the request has left, and no answer is a lost one.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = silent.local_addr().unwrap();
    let short = Duration::from_millis(300);
    assert_eq!(post(&format!("https://{at}/token"), short), Err(NotSent));
    assert_eq!(post(&format!("http://{at}/token"), short), Ok(()));
}

#[test]
fn a_revocation_accepts_an_empty_answer() {
    let (client, requests) = loopback(Some(http_answer("200 OK", "", b"")), LONG);
    client
        .revoke_token("t-1", TokenTypeHint::AccessToken)
        .unwrap();
    assert!(posts(&requests)[0].ends_with("\r\n\r\ntoken=t-1&token_type_hint=access_token"));
}

// ── certificate authorities ─────────────────────────────────────────────────────────────────────────────────────────

/// Certificates that live for a century, signed with test keys of the vectors (`conformance/v1/keys.json`): `ca` with
/// `rsa-rs256`, `localhost` (signed by `ca`) with `rsa-ps256`, `other-ca` with `other-rsa`.
fn certificate(name: &str) -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/certificates/");
    std::fs::read_to_string(format!("{path}{name}.pem")).unwrap()
}

/// A private key of the vectors as an RSAPrivateKey (RFC 8017, appendix A.1.2) in DER.
fn rsa_private_key(id: &str) -> Vec<u8> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let length = u16::try_from(value.len()).unwrap().to_be_bytes();
        [&[tag, 0x82], &length[..], value].concat()
    }
    let jwk = &vector("keys.json")["keys"][id]["private"];
    let mut sequence = vec![2, 1, 0]; // version 0
    for name in ["n", "e", "d", "p", "q", "dp", "dq", "qi"] {
        let number = URL_SAFE_NO_PAD.decode(jwk[name].as_str().unwrap()).unwrap();
        // A leading zero keeps the number positive.
        let zero: &[u8] = if number[0] < 0x80 { &[] } else { &[0] };
        let number = [zero, &number].concat();
        sequence.extend(match u8::try_from(number.len()) {
            Ok(length @ 0..=0x7f) => [&[2, length], &number[..]].concat(),
            Ok(length) => [&[2, 0x81, length], &number[..]].concat(),
            Err(_) => tlv(2, &number),
        });
    }
    tlv(0x30, &sequence)
}

/// An issuer over TLS on 127.0.0.1 that serves its discovery document and key set. Returns its port.
fn tls_issuer() -> u16 {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = rustls::pki_types::PrivatePkcs1KeyDer::from(rsa_private_key("rsa-ps256")).into();
    let pem = certificate("localhost");
    let leaf = ureq::tls::Certificate::from_pem(pem.as_bytes()).unwrap();
    let leaf = rustls::pki_types::CertificateDer::from(leaf.der().to_vec());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf], key)
        .unwrap();
    let config = Arc::new(config);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let connection = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, stream.unwrap());
            let mut request = [0u8; 4096];
            let Ok(n) = stream.read(&mut request) else {
                continue; // the client refused the certificate
            };
            let request = String::from_utf8_lossy(&request[..n]).into_owned();
            let host = request
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("host: ")
                        .map(str::to_owned)
                })
                .unwrap();
            let base = format!("https://{host}");
            let body = if request.starts_with("GET /jwks") {
                json!({"keys": [{"kty": "RSA"}]})
            } else {
                json!({
                    "issuer": base,
                    "authorization_endpoint": format!("{base}/authorize"),
                    "token_endpoint": format!("{base}/token"),
                    "jwks_uri": format!("{base}/jwks"),
                    "response_types_supported": ["code"],
                })
            };
            let _ = stream.write_all(&http_answer("200 OK", "", body.to_string().as_bytes()));
            stream.conn.send_close_notify();
            let _ = stream.flush();
        }
    });
    port
}

#[test]
fn a_private_authority_is_trusted_only_when_it_is_added_and_only_for_its_names() {
    let (ca, other) = (certificate("ca"), certificate("other-ca"));
    let port = tls_issuer();
    let discover = |host: &str, pem: &[&str]| {
        let builder = Client::builder(format!("https://{host}:{port}"));
        let builder = pem
            .iter()
            .fold(builder, |b, pem| b.extra_root_certificates(*pem));
        builder.build().unwrap().discover().map(|_| ())
    };
    assert_eq!(code(discover("localhost", &[])), "discovery/failed");
    assert_eq!(code(discover("localhost", &[&other])), "discovery/failed");
    discover("localhost", &[&ca]).unwrap();
    // Every call adds, and one PEM may hold several certificates.
    discover("localhost", &[&ca, &other]).unwrap();
    discover("localhost", &[&format!("{other}{}", ca)]).unwrap();
    // The certificate names localhost, not the address.
    assert_eq!(code(discover("127.0.0.1", &[&ca])), "discovery/failed");
}

#[test]
fn extra_roots_keep_the_built_in_ones_and_every_other_setting() {
    let RootCerts::Specific(roots) = crate::roots::with_extra(&[certificate("ca").into()]).unwrap()
    else {
        panic!("not a list of certificates");
    };
    let mozilla = webpki_root_certs::TLS_SERVER_ROOT_CERTS;
    assert!(mozilla.len() > 100);
    assert_eq!(roots.len(), mozilla.len() + 1);
    for root in mozilla {
        assert!(roots.iter().any(|r| r.der() == &root[..]));
    }
    let before = crate::agent(false, RootCerts::WebPki);
    let after = crate::agent(false, RootCerts::Specific(roots));
    for agent in [&before, &after] {
        assert!(agent.config().https_only());
        assert_eq!(agent.config().max_redirects(), 0);
        assert!(!agent.config().tls_config().disable_verification());
    }
    assert_eq!(
        format!("{:?}", before.config().proxy()),
        format!("{:?}", after.config().proxy())
    );
}

#[test]
fn extra_roots_that_are_no_certificates_are_refused_at_build() {
    let good = certificate("ca");
    let key = good.replace("CERTIFICATE", "PRIVATE KEY");
    let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let cut = good.replace("-----END CERTIFICATE-----", "");
    let build = |pem: &str| {
        Client::builder(ISSUER)
            .extra_root_certificates(pem)
            .build()
            .map(|_| ())
    };
    build(&good).unwrap();
    for pem in [
        "",
        "no certificate",
        broken,
        &cut,
        &key,
        &format!("{good}{key}"),
        &format!("{good}{broken}"),
    ] {
        let error = build(pem).unwrap_err();
        assert_eq!(error.code(), "config/invalid_option", "{pem}");
        assert!(!error.to_string().contains("AAAA"), "{error}");
    }
    let own = Client::builder(ISSUER)
        .extra_root_certificates(good)
        .transport(Server::new());
    assert_eq!(code(own.build().map(|_| ())), "config/invalid_option");
}
