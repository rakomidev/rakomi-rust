//! Prints what discovery finds for an issuer:
//! `cargo run --example discover -- https://api.rakomi.com/t/tn_…`
//!
//! The issuer is the one of the environment whose tokens you accept, exactly as its tokens carry it
//! in `iss`. There is no default.

use std::process::ExitCode;

fn main() -> ExitCode {
    let Some(issuer) = issuer_arg(std::env::args().skip(1)) else {
        eprintln!("usage: discover <issuer>");
        return ExitCode::from(2);
    };
    match run(&issuer) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("discover: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(issuer: &str) -> Result<(), rakomi::Error> {
    let discovery = rakomi::discover(issuer)?;
    let m = &discovery.metadata;
    println!("issuer:                 {}", m.issuer);
    println!("authorization_endpoint: {}", m.authorization_endpoint);
    if let Some(token) = &m.token_endpoint {
        println!("token_endpoint:         {token}");
    }
    println!("jwks_uri:               {}", m.jwks_uri);
    for key in &discovery.jwks.keys {
        println!(
            "key: kty={} kid={} alg={}",
            key.kty,
            key.kid.as_deref().unwrap_or("-"),
            key.alg.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

/// The issuer given on the command line; `None` when there is none.
fn issuer_arg(mut args: impl Iterator<Item = String>) -> Option<String> {
    args.next()
}

#[cfg(test)]
mod tests {
    use super::issuer_arg;

    #[test]
    fn has_no_default_issuer() {
        assert_eq!(issuer_arg(std::iter::empty()), None);
    }

    #[test]
    fn takes_the_issuer_given() {
        let issuer = "https://api.rakomi.com/t/tn_0123456789abcdef0123456789abcdef".to_owned();
        assert_eq!(issuer_arg([issuer.clone()].into_iter()), Some(issuer));
    }
}
