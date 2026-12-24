# rakomi-sdk

[Rakomi](https://rakomi.com) SDK for Rust: sign users in with the authorization code flow and PKCE, refresh and revoke
tokens, sign out, and verify access tokens in your API. It re-exports the [`rakomi`](https://crates.io/crates/rakomi)
crate, whose page describes every operation; depending on either crate gives you the same API.

```toml
[dependencies]
rakomi-sdk = "0.3"
```

```rust,no_run
use rakomi_sdk::{AccessTokenChecks, AuthorizationParams, Client, CodeExchange};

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
# Ok::<(), rakomi_sdk::Error>(())
```

`issuer` is the issuer of the environment whose tokens you accept, exactly as its tokens carry it in `iss`.
There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your
tenant, and its keys never verify your tokens.

## License

MIT, see [LICENSE](https://github.com/rakomidev/rakomi-rust/blob/main/LICENSE).
