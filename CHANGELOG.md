# Changelog

Both crates, `rakomi` and `rakomi-sdk`, share one version.

## 0.3.0

The full sign-in flow: `rakomi::Client`.

- `Client::builder(issuer)` with `discover`, `build_authorization_request` (PKCE S256, state, nonce),
  `validate_callback` (constant-time state, RFC 9207 `iss`, repeated parameters refused), `exchange_code` (ID token
  verification with the nonce), `refresh_token` (rotation required, one request for concurrent calls with the same
  token, one immediate retry of a lost answer, `Error::RefreshOutcomeUnknown`), `revoke_token` (RFC 7009),
  `build_end_session_url` and `verify_access_token` (RS256, PS256 and ES256, by the key's own algorithm).
- A token answer the client cannot use has its tokens revoked before the error is returned.
- While the issuer does not answer, access tokens are verified with the keys kept until their `max-age` has passed;
  threads that waited for a read that failed share its failure.
- The 8 seconds within which a lost refresh is retried are measured with the monotonic clock and the system clock
  together, and the larger answer counts.
- A refresh request that was never sent (the issuer's name not found, connection refused or timed out, TLS handshake
  failed) is `oauth/network_error` and its refresh token is still good; a transport of your own says so with the
  error `NotSent`.
- `ClientBuilder::extra_root_certificates` adds certificate authorities (PEM) to the built-in Mozilla roots, for an
  issuer behind a private authority.
- `Error::code()` gives every error a stable code; `Error::oauth()` gives what the server said.
- `Discovery` gains `jwks_max_age`, `Jwks` gains `revocation_epoch`, and `ProviderMetadata` gains
  `authorization_response_iss_parameter_supported()`.
- Breaking: `Discovery` and `Jwks` have a new field each, so a struct literal of them needs it.
- Breaking: discovery refuses, with the new `Error::ForeignOrigin`, a document whose `jwks_uri` or any `*_endpoint`
  other than `authorization_endpoint` and `end_session_endpoint` is not on the issuer's origin (scheme, host, port),
  so a client secret, a code or a token never goes to another host. Providers that publish such endpoints on another
  host cannot be used with this crate any more.
- Breaking: a document over 1 MiB is the new `Error::TooLarge` instead of `Error::Http`.
- Breaking: a key set in which any key carries a private or secret member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` or
  `k`; RFC 7517 section 4, RFC 7518 sections 6.3.2 and 6.4) is refused, the whole set, with the new
  `Error::PrivateKeyMember`. Before, such a set was returned as it was.
- The tests run the shared conformance vectors of the Rakomi server-side SDKs (`conformance/v1`).

## 0.2.5

- A valid UTF-8 body is read and checked like any other whatever charset its `Content-Type` names: a configuration
  served as `text/plain; charset=iso-8859-1` or with a quoted `charset="UTF-8"` whose issuer does not match stops
  discovery instead of moving on to the next URL. A body that is not valid UTF-8 still moves on. Only when another
  crate in the build turns on ureq's `charset` feature, a `text/*` body naming a charset ureq decodes cannot be
  checked as sent and moves on unread; CI runs the tests with that feature on as well.
- A deadline that passes while the last discovery URL still answers (another status, a 404, a body that is not a
  document) ends discovery with `Error::Timeout`, as it already did on the first URL, instead of that answer's error
  or `Error::NoDocument`.
- A `jwks_uri` request that fails once the deadline has passed (another status, a body over the cap or not a key
  set) ends discovery with `Error::Timeout` instead of the key set error.

## 0.2.4

- A response body is read as bytes and checked as UTF-8 by the SDK itself, and a `text/*` body whose
  `Content-Type` names a charset other than UTF-8 is refused before it is read. Both move on to the next URL with
  `Error::Http`, whether or not another crate in the build turns on ureq's `charset` feature; before, with that
  feature on, such a body was decoded to UTF-8 and read as a document.
- The reason of a failed request no longer depends on a guard outside the function that cuts the URL out of it:
  an empty part is ignored there instead of looping.
- Tests: a vertical tab or form feed before the `{` of a deep object is not JSON whitespace and moves on; the
  loopback test server gives up after 10 seconds, so a missing request fails a test instead of hanging it.
- `discover` and `discover_with_timeout` take no caller-supplied transport: every request goes through the
  built-in client, whose error reasons hold no part of the requested URL.

## 0.2.3

Security: error messages never repeat a URL in another letter case or a long or raw parser message.

- Breaking: `Error::Json` carries the parser's message as a plain reason, cut at 80 characters and escaped, for
  the configuration and the key set alike (the parser can quote a value from the document). The source is no
  longer a `serde_json::Error` you can downcast.
- `Error::Http` and `Error::KeySetRequest` cut the requested URL, its authority and its host out of the HTTP
  client's message in any ASCII letter case (`HTTPS://Keys.Example` as well as `https://keys.example`).
- Only JSON whitespace (space, tab, line feed, carriage return) may come before the `{` of a configuration that
  starts as an object; a body opening with other Unicode whitespace (such as U+00A0) is not an object and moves on
  to the next URL, as in the other Rakomi SDKs.
- Tests pin that a body that is not valid UTF-8 moves on to the next URL even when it starts as a too deep object
  or holds an unpaired surrogate escape (the UTF-8 check runs first), that closing brackets before an opening one
  never hide the depth that follows, and that messages escape unassigned (Cn) and private-use (Co) code points.

## 0.2.2

Security: error messages never carry raw control characters, and no part of a URL leaks through the HTTP
client's error.

- Breaking: `Error::Http` and `Error::KeySetRequest` carry the HTTP client's message as a plain reason, with
  the requested URL, its authority, its host and every other word holding `://` cut out, whatever kind of error
  it is, and escaped. The source is no longer a `ureq::Error` you can downcast. A status error from the client
  becomes `Error::UnexpectedStatus`.
- A configuration that starts as a JSON object and nests more than 127 levels deep stops discovery with
  `Error::TooDeep` even when it is also malformed. The depth is counted before parsing instead of being read
  from the parser's error text. A deep array still moves on to the next URL.
- A configuration that starts as a JSON object and holds a `\u` escape of an unpaired UTF-16 surrogate (such as
  `"\ud800"`) stops discovery with the new `Error::UnpairedSurrogate`, as in the other Rakomi SDKs; it used to move
  on to the next URL as invalid JSON. A body that is not valid UTF-8 still moves on.
- Tests pin that every text from the document or the issuer in an error message escapes the Unicode categories
  Cc, Cf, Zl and Zp (DEL, NEL, C1 controls, bidirectional controls such as U+202E, U+2028 and U+2029).

## 0.2.1

Security: error messages do not repeat the `jwks_uri` read from the configuration.

- A failed key set request gives the new `Error::KeySetRequest`, which names the member `jwks_uri` and carries
  the status or the underlying error, but not the URL. Errors from the HTTP client that repeat a URL they
  refused are replaced by a plain reason.
- A failed request for a discovery URL no longer repeats that URL in full through the HTTP client's error; the
  message shows it only cut at 80 characters and escaped, like an issuer.
- A configuration that is a JSON object nested deeper than the parser accepts was received as an object, so it
  stops discovery with the new `Error::TooDeep` instead of moving on to the next well-known URL, as in the other
  Rakomi SDKs. Malformed JSON and a root that is not an object still move on.
- Tests pin that `127.0.0.1.evil.com` and `[::ffff:127.0.0.1]` are not loopback hosts, and that an object with a
  `\u0000` key is read. Loopback stays exactly `localhost`, `127.0.0.1` and `[::1]`; other `127.0.0.0/8`
  addresses are deliberately not included.

## 0.2.0

Security: discovery checks every document it reads in full, and a failed check stops it.

- Breaking: a configuration that is a JSON object is read. Any failed check on it (another issuer, a missing
  required field, a member of the wrong type, a URL that is not acceptable) stops discovery; the next
  well-known URL is not tried. Previously a member of the wrong type made the document count as unreadable and
  discovery moved on to the next URL. A document that cannot be fetched or read (failed request, status other
  than 200, body over 1 MiB, invalid JSON, a root that is not an object) still moves on to the next URL.
- Breaking: `token_endpoint` is required in every configuration, and `ProviderMetadata::token_endpoint` is a
  `String`. It used to be required only when a supported response type included `code`.
- Breaking: `jwks_uri` and every member whose name ends in `_endpoint` must be a string holding an `https` URL
  without user information; before, only six named members were checked. The `*_supported` lists the crate
  reads must be arrays of strings.
- Breaking: `discover_with_timeout` and `DEFAULT_TIMEOUT` (10 seconds) bound the whole call, every request
  together, instead of each request. When the deadline passes, discovery stops with the new `Error::Timeout`.
- Breaking: new error variants `Error::WrongType`, `Error::NoDocument` (neither URL serves a document) and
  `Error::Timeout`; `Error::InsecureUrl::field` is a `String`.
- Plain `http` is accepted for the issuer only on `localhost`, `127.0.0.1` or `[::1]`, for local development,
  and for a URL in the configuration only when both the issuer and that URL are on one of those hosts.
  `localhost.`, other `127.x` addresses and other spellings of `::1` are not treated as loopback.
- Error messages show issuers and URLs without user information and cut at 80 characters, and name a refused
  member without repeating its value.
