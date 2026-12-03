# rakomi

Authorization server metadata discovery (RFC 8414, OpenID Connect) and JSON Web Key Set retrieval for
Rust, for [Rakomi](https://rakomi.com) and other OpenID providers.

```toml
[dependencies]
rakomi = "0.2"
```

```rust,no_run
let discovery = rakomi::discover("https://api.rakomi.com/t/tn_…")?;
println!("token endpoint: {}", discovery.metadata.token_endpoint);
println!("{} signing keys", discovery.jwks.keys.len());
# Ok::<(), rakomi::Error>(())
```

`issuer` is the issuer of the environment whose tokens you accept, exactly as its tokens carry it in `iss`.
There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your
tenant, and its keys never verify your tokens.

`discover(issuer)` is blocking. It reads the issuer's OAuth 2.0 Authorization Server Metadata (RFC 8414,
`https://host/.well-known/oauth-authorization-server/t/tn_…` for the issuer `https://host/t/tn_…`) and, when
that cannot be fetched or read, its OpenID Connect configuration
(`https://host/t/tn_…/.well-known/openid-configuration`). Then it fetches the key set named by its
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
- the key set is empty or a key has no `kty`;
- the whole call takes longer than its deadline (10 seconds by default; see `discover_with_timeout`).

Requests follow no redirects.

Requests use `ureq` with `rustls` and the Mozilla root certificates.

This crate does not verify tokens; it gives you the provider configuration and keys to verify them with.

## Status

Version 0.2. The API may change between `0.x` minor versions.

## License

MIT, see [LICENSE](https://github.com/rakomidev/rakomi-rust/blob/main/LICENSE).
