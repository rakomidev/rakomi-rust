# Rakomi for Rust

Rust crates for [Rakomi](https://rakomi.com).

| Crate | What it does |
|---|---|
| [`rakomi`](crates/rakomi) | RFC 8414 and OpenID Connect discovery and JSON Web Key Set retrieval |
| [`rakomi-sdk`](crates/rakomi-sdk) | Re-exports `rakomi`; nothing of its own yet |

```rust,no_run
let discovery = rakomi::discover("https://api.rakomi.com/t/tn_…")?;
# Ok::<(), rakomi::Error>(())
```

`issuer` is the issuer of the environment whose tokens you accept, exactly as its tokens carry it in `iss`.
There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your
tenant, and its keys never verify your tokens.

Run the example against an issuer:

```sh
cargo run --example discover -- https://api.rakomi.com/t/tn_…
```

Minimum supported Rust version: 1.85. Both crates are at `0.1`; the API may change between `0.x` minor
versions.

Security reports: see [SECURITY.md](SECURITY.md).

Licensed under the [MIT License](LICENSE).
