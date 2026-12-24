# Rakomi for Rust

Rust crates for [Rakomi](https://rakomi.com).

| Crate | What it does |
|---|---|
| [`rakomi`](crates/rakomi) | Sign-in with the authorization code flow and PKCE, token refresh and revocation, logout, access-token verification for an API, RFC 8414 and OpenID Connect discovery |
| [`rakomi-sdk`](crates/rakomi-sdk) | Re-exports `rakomi` |

```rust,no_run
use rakomi::{AccessTokenChecks, Client};

# fn bearer_token() -> String { String::new() }
let client = Client::builder("https://api.rakomi.com/t/tn_…").build()?;
let verified = client.verify_access_token(&bearer_token(), &AccessTokenChecks {
    audience: Some("https://api.example.com"),
    ..Default::default()
})?;
println!("{:?} {:?}", verified.user_id, verified.client_id);
# Ok::<(), rakomi::Error>(())
```

The sign-in flow and every option are in the [`rakomi` README](crates/rakomi/README.md).

`issuer` is the issuer of the environment whose tokens you accept, exactly as its tokens carry it in `iss`.
There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your
tenant, and its keys never verify your tokens.

Run the example against an issuer:

```sh
cargo run --example discover -- https://api.rakomi.com/t/tn_…
```

Minimum supported Rust version: 1.85. Both crates are at `0.3`; the API may change between `0.x` minor
versions.

The tests run the shared conformance vectors of the Rakomi server-side SDKs (`conformance/v1`) and tests of their
own. They connect to nothing but local servers on the loopback interface.

Security reports: see [SECURITY.md](SECURITY.md).

Licensed under the [MIT License](LICENSE).
