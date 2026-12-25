# rakomi

Rust client for [Rakomi](https://rakomi.com): sign users in with the authorization code flow and PKCE, exchange and
refresh tokens, revoke them, build the logout URL, and verify access tokens in your API.

```toml
[dependencies]
rakomi = "0.3"
```

```rust,no_run
use rakomi::{AccessTokenChecks, AuthorizationParams, Client, CodeExchange};

# fn query_string() -> String { String::new() }
# fn bearer_token() -> String { String::new() }
let client = Client::builder(std::env::var("RAKOMI_ISSUER").unwrap()) // e.g. https://api.rakomi.com/t/tn_…
    .client_id(std::env::var("RAKOMI_CLIENT_ID").unwrap())
    .client_secret(std::env::var("RAKOMI_CLIENT_SECRET").unwrap()) // leave out for a public client
    .build()?;

// 1. Sign-in: redirect the browser to `request.url`, keep the other three values on the server side.
let request = client.build_authorization_request(&AuthorizationParams {
    redirect_uri: "https://app.example.com/callback",
    ..Default::default()
})?;

// 2. Callback: check it, then exchange the code. `query_string()` is the query of the callback URL.
let code = client.validate_callback(&query_string(), &request.state)?;
let tokens = client.exchange_code(&CodeExchange {
    code: &code,
    code_verifier: &request.code_verifier,
    redirect_uri: "https://app.example.com/callback",
    nonce: &request.nonce,
})?;
println!("{:?}", tokens.id_token_claims.map(|claims| claims["sub"].clone())); // the user

// In your API: verify the access token of a request.
let verified = client.verify_access_token(&bearer_token(), &AccessTokenChecks {
    audience: Some("https://api.example.com"),
    ..Default::default()
})?;
println!("{:?} {:?}", verified.user_id, verified.client_id);
# Ok::<(), rakomi::Error>(())
```

`issuer` is the issuer of the environment whose tokens you accept, exactly as its tokens carry it in `iss`.
There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your
tenant, and its keys never verify your tokens.

Build one `Client` per issuer and OAuth client and share it (in an `Arc`, for example): it is safe to use from many
threads. Its calls block; in an async program run them on a blocking thread (for example with tokio's
`spawn_blocking`).

| Option of `Client::builder(issuer)` | Default | |
|---|---|---|
| `client_id` | none | Needed by every operation except `discover` and `verify_access_token`. |
| `client_secret` | none | A confidential client. Without it the client is public and sends `client_id` in the body. |
| `client_auth_method` | `ClientSecretBasic` | Or `ClientSecretPost`. Both need a secret. |
| `timeout` | 10 s | The time one token or revocation request, one discovery or one later read of the keys may take in all. A refresh request takes at most 6 seconds. |
| `transport` | built-in | Your own `Transport`. It must verify TLS certificates, must not follow redirects (a followed one would send the code, the verifier or a token to another host), must not send a request again on its own, and must keep to `Request::timeout`. When a request was certainly not sent, its error is `rakomi::NotSent`: a refresh is then `oauth/network_error` and its token is still good. |
| `extra_root_certificates` | none | Certificate authorities to trust besides Mozilla's roots, as PEM: for an issuer behind a private authority, such as a company's own. It never replaces the built-in roots or relaxes verification; `build` refuses anything that is not a readable certificate. |
| `clock` | `SystemTime::now` | The source of the current time. |
| `clock_tolerance` | 30 s | The clock skew accepted on `exp`, `nbf` and `iat`, at most 120 seconds. |

## Sign-in

- `build_authorization_request` returns `url`, `state`, `nonce` and `code_verifier`: 32 random bytes each from the
  operating system; the challenge is always S256. `extra` may set `prompt`, `login_hint`, `resource`, `ui_locales`,
  `max_age` and `acr_values`, nothing else.
- `validate_callback` compares `state` in constant time, then `iss`: when the issuer advertises RFC 9207, a callback
  without `iss` is refused; an `iss` that is present is always compared (`oauth/issuer_mismatch`). A repeated `code`,
  `state` or `iss` is refused (`oauth/invalid_request`). An `error` parameter is an error with the code
  `oauth/<error>`, for example `oauth/access_denied`.
- `exchange_code` verifies the ID token of the answer: its signature with the issuer's keys, `iss`, `aud` (your
  `client_id`; a list must contain it and `azp` must be it), `exp`, `iat` and the `nonce` you stored.
- When a token answer cannot be used, or its ID token fails verification, the client revokes the tokens that answer
  carried before it returns the error (RFC 7009), so the session it started does not outlive the error. A failed
  revocation is logged with the `log` crate, without the token.

## Refresh tokens

```rust,no_run
# fn save(_: Option<&str>) {}
# fn run(client: rakomi::Client, stored: &str) -> Result<(), rakomi::Error> {
let tokens = client.refresh_token(stored, None)?;
save(tokens.refresh_token.as_deref()); // first; then use tokens.access_token
# Ok(())
# }
```

Rakomi rotates the refresh token on every use. **Store the new refresh token before you use the new access
token**; the old one is spent.

- Concurrent calls with the same token on one client send one request and all get its result, also when their scopes
  differ: the first one's scope is asked for.
- When the answer is lost (no response, or a 5xx other than 503 and 521 to 523, arriving within 8 seconds), the
  request is sent once more at once; the server hands a rotation whose answer was lost to an identical retry. If
  that retry does not settle it, the error is `Error::RefreshOutcomeUnknown`: end the session and sign the user in
  again. Never present that refresh token again.
- A 503, 521 to 523, 429 or 408 is `oauth/temporarily_unavailable` with `retry_after`. The token was not used; try
  again later.
- `oauth/network_error` means the request was never sent (the issuer's name was not found, or no connection could be
  made): the refresh token is still good. Keep the session and try again later. The same holds for every `discovery/`
  error: the token endpoint was not known, so nothing was sent.
- `oauth/invalid_token_response`, a `token/` or a `jwks/` error means the answer could not be used: the old refresh
  token is spent and the new one was given up. Sign the user in again.
- `oauth/invalid_grant` means the refresh token is no longer valid: sign the user in again.

## Revoke and sign out

`revoke_token(token, TokenTypeHint::RefreshToken)` revokes a token (RFC 7009); it succeeds for an unknown token too.
`build_end_session_url` returns the logout URL (OpenID Connect RP-Initiated Logout) and a new `state`, which you
compare with the one returned to `post_logout_redirect_uri`. It does not request the logout URL.

## Verify access tokens in your API

- `audience`: the resource your API is known as; `aud` must be exactly that string.
- Without `audience`, `aud` must be the Rakomi platform audience and `required_tenant_id` is mandatory.
- `required_client_id` also pins the client the token was issued to: its `client_id` claim (RFC 9068 section 2.2),
  else `azp`. Two different ones are refused.

`user_id` is `None` for a machine-to-machine token (`is_m2m`), whose `sub` names the client. `is_anonymous` is true
for a guest, who has no `email` until the account is claimed.

Verification accepts only RS256, PS256 and ES256 (never `none` or `HS*`). The key is chosen by `kid` from the
issuer's own key set only, and the algorithm is the key's: a header naming another one is refused, and so is a header
with `crit`. An RSA key needs at least 2048 bits and an odd exponent of at least 65537. It checks `typ` (`at+jwt`),
`iss` exactly, `aud`, `exp`, `nbf`, `iat` (at most 3660 seconds old), the required claims, `rkm_env` and the issuer's
`revocation_epoch`. Tokens bound to a DPoP key (`cnf.jkt`) are refused.

## Caching, and an issuer that does not answer

- The discovery document is kept for 5 minutes. Sign-in, refresh, revocation and logout need it: when it is older and
  cannot be read again, they fail.
- The key set is read again every 5 minutes, by one thread while the others use the keys kept, and at most once per
  30 seconds for an unknown `kid` (`jwks/no_matching_key`, or `jwks/fetch_failed` while the last read is a failed
  one). While the issuer does not answer, `verify_access_token` goes on with the keys kept until their `max-age` has
  passed (at most 1 hour), with a warning through the `log` crate; then it fails. In that time a new
  `revocation_epoch` cannot arrive, so tokens it revokes are still accepted until then.
- When a document that is needed cannot be read, every thread that waited for it gets that one failure, and so does
  every call in the next 5 seconds; then the issuer is asked again.

## Errors

Every failure is a `rakomi::Error`; `Error::code()` is stable and is what your code compares:

| Namespace | Codes |
|---|---|
| `config/` | `missing_issuer`, `invalid_issuer`, `missing_client_id`, `invalid_option`, `missing_pin`, `missing_nonce`, `unsupported_operation` |
| `discovery/` | `failed`, `issuer_mismatch`, `timeout`, `too_large`, `invalid_document` |
| `state/` | `mismatch` |
| `oauth/` | the error as the server sent it (an unknown one as `server_error`), `issuer_mismatch`, `invalid_token_response`, `network_error`, `temporarily_unavailable` |
| `auth/` | `refresh_outcome_unknown`, `environment_mismatch` |
| `token/` | `malformed`, `invalid_algorithm`, `invalid_signature`, `invalid_issuer`, `invalid_audience`, `invalid_type`, `expired`, `not_yet_valid`, `missing_claims`, `revoked`, `tenant_mismatch`, `client_mismatch`, `client_id_conflict`, `invalid_nonce`, `invalid_dpop_proof` |
| `jwks/` | `fetch_failed`, `no_matching_key` |

`Error::oauth()` gives the details of an `oauth/` error: `status`, `error`, `error_description`, `request_id` and
`retry_after`. Messages never contain the client secret, a code, a PKCE verifier or a token.

## Discovery

```rust,no_run
let discovery = rakomi::discover("https://api.rakomi.com/t/tn_…")?;
println!("token endpoint: {}", discovery.metadata.token_endpoint);
println!("{} signing keys", discovery.jwks.keys.len());
# Ok::<(), rakomi::Error>(())
```

`discover(issuer)` and `client.discover()` read the issuer's OAuth 2.0 Authorization Server Metadata (RFC 8414,
`https://host/.well-known/oauth-authorization-server/t/tn_…` for the issuer `https://host/t/tn_…`) and, when
that cannot be fetched or read, its OpenID Connect configuration
(`https://host/t/tn_…/.well-known/openid-configuration`). Then they fetch the key set named by its
`jwks_uri`.

A document cannot be read when the request fails, the status is not 200 (a redirect included), the body is
over 1 MiB, or it is not JSON with an object at its root; discovery then tries the next URL. A document that
is a JSON object is checked, and the first failed check below stops discovery without trying the next URL.
`discover` returns an error when:

- the issuer is not an `https` URL with a host, or has user information, a query or a fragment
  (plain `http` is accepted only for `localhost`, `127.0.0.1` and `[::1]`, for local development);
- the `issuer` in the configuration is not exactly the issuer requested, character for character
  (`https://host/t/x` and `https://host/t/x/` are different issuers);
- a required field is missing or empty: `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`
  and `response_types_supported`, in an OpenID Connect configuration also `subject_types_supported` and
  `id_token_signing_alg_values_supported` (empty when RFC 8414 metadata does not publish them);
- `jwks_uri` or any member whose name ends in `_endpoint` is not a string holding an `https` URL without
  user information (plain `http` only when both the issuer and the URL are on one of the loopback hosts
  above), or a `*_supported` list this crate reads is not an array of strings;
- `jwks_uri` or any `*_endpoint` other than `authorization_endpoint` and `end_session_endpoint` is not on the
  issuer's origin (scheme, host, port);
- the key set is empty, a key has no `kty`, or a key carries a private or secret member;
- the whole call takes longer than its deadline (10 seconds by default; see `discover_with_timeout`).

Requests follow no redirects.

Requests use `ureq` with `rustls` and the Mozilla root certificates; a `Client` can trust more authorities with
`extra_root_certificates`. The certificate store of the operating system and `SSL_CERT_FILE` are not read.

## Status

Version 0.3. The API may change between `0.x` minor versions.

## License

MIT, see [LICENSE](https://github.com/rakomidev/rakomi-rust/blob/main/LICENSE).
