# rakomi

Authorization server metadata discovery (RFC 8414, OpenID Connect) and JSON Web Key Set retrieval for
Rust, for [Rakomi](https://rakomi.com) and other OpenID providers.

```toml
[dependencies]
rakomi = "0.1"
```

```rust,no_run
let discovery = rakomi::discover("https://api.rakomi.com/t/tn_…")?;
println!("token endpoint: {:?}", discovery.metadata.token_endpoint);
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
`jwks_uri`. It returns an error when:

- the issuer or any endpoint URL in the configuration is not `https`, or the issuer has a query or a
  fragment;
- the `issuer` in the configuration is not exactly the issuer requested (discovery then stops; the next
  URL is not tried);
- a required field is missing or empty: `authorization_endpoint`, `jwks_uri` and
  `response_types_supported`, in an OpenID Connect configuration also `subject_types_supported` and
  `id_token_signing_alg_values_supported` (empty when RFC 8414 metadata does not publish them);
  `token_endpoint` counts as required when a supported response type includes `code`;
- the key set is empty or a key has no `kty`;
- a request times out (10 seconds by default; see `discover_with_timeout`), redirects, answers with a
  status other than 200, or returns more than 1 MiB.

Requests use `ureq` with `rustls` and the Mozilla root certificates.

This crate does not verify tokens; it gives you the provider configuration and keys to verify them with.

## Status

Version 0.1. The API may change between `0.x` minor versions.

## License

MIT, see [LICENSE](https://github.com/rakomidev/rakomi-rust/blob/main/LICENSE).
