# rakomi-sdk

Rakomi SDK for Rust.

This crate currently re-exports the [`rakomi`](https://crates.io/crates/rakomi) crate and adds nothing of its
own: today it gives you authorization server metadata discovery (RFC 8414 and OpenID Connect) and JSON Web Key Set retrieval, nothing more. If that is
all you need, depending on `rakomi` directly is equivalent.

```toml
[dependencies]
rakomi-sdk = "0.2"
```

```rust,no_run
let discovery = rakomi_sdk::discover("https://api.rakomi.com/t/tn_…")?;
println!("issuer: {}", discovery.metadata.issuer);
# Ok::<(), rakomi_sdk::Error>(())
```

`issuer` is the issuer of the environment whose tokens you accept, exactly as its tokens carry it in `iss`.
There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your
tenant, and its keys never verify your tokens.

## Status

Version 0.2. The API may change between `0.x` minor versions.

## License

MIT, see [LICENSE](https://github.com/rakomidev/rakomi-rust/blob/main/LICENSE).
