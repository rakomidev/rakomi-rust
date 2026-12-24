//! Compact JWS decoding and signature checks. The algorithm is always the key's own `alg`; the token's header only
//! has to name the same one.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature;
use serde_json::{Map, Value};

use crate::{Error, Jwk};

pub(crate) const ALGORITHMS: [&str; 3] = ["RS256", "PS256", "ES256"];

pub(crate) struct Decoded<'a> {
    pub(crate) header: Map<String, Value>,
    pub(crate) payload: Map<String, Value>,
    pub(crate) signing_input: &'a str,
    pub(crate) signature: Vec<u8>,
}

pub(crate) fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub(crate) fn token_error(code: &'static str, reason: impl Into<String>) -> Error {
    Error::Token {
        code,
        reason: reason.into(),
    }
}

pub(crate) fn malformed(reason: &str) -> Error {
    token_error("token/malformed", reason)
}

/// `token/malformed` unless `token` is three base64url parts whose first two are JSON objects. The base64url decoder
/// refuses padding and non-zero unused bits, so a signature has one spelling.
pub(crate) fn decode(token: &str) -> Result<Decoded<'_>, Error> {
    let refused = || malformed("the token is not a compact JWS");
    let object = |part: &str| -> Option<Map<String, Value>> {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
    };
    let (signing_input, signature) = token.rsplit_once('.').ok_or_else(refused)?;
    let (header, payload) = signing_input.split_once('.').ok_or_else(refused)?;
    // A fourth part leaves a "." in `payload`, which is not base64url.
    Ok(Decoded {
        header: object(header).ok_or_else(refused)?,
        payload: object(payload).ok_or_else(refused)?,
        signing_input,
        signature: URL_SAFE_NO_PAD.decode(signature).map_err(|_| refused())?,
    })
}

/// A public key this crate verifies with, with the algorithm its JWK names.
pub(crate) enum VerifyingKey {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
        params: &'static signature::RsaParameters,
    },
    /// An uncompressed P-256 point.
    Ec(Vec<u8>),
}

impl VerifyingKey {
    /// The key of a JWK, or `None` when it cannot be used: `use` absent or `sig`, an allowed `alg` and the key type
    /// of that alg (RSA of 2048 to 8192 bits with an odd exponent from 65537 for RS256 and PS256, EC P-256 for ES256).
    pub(crate) fn from_jwk(jwk: &Jwk) -> Option<Self> {
        if !matches!(jwk.use_.as_deref(), None | Some("sig")) {
            return None;
        }
        let member = |name: &str| -> Option<Vec<u8>> {
            URL_SAFE_NO_PAD.decode(jwk.params.get(name)?.as_str()?).ok()
        };
        let params = match (jwk.alg.as_deref()?, jwk.kty.as_str()) {
            ("RS256", "RSA") => &signature::RSA_PKCS1_2048_8192_SHA256,
            ("PS256", "RSA") => &signature::RSA_PSS_2048_8192_SHA256,
            ("ES256", "EC") if jwk.params.get("crv")?.as_str() == Some("P-256") => {
                let (x, y) = (member("x")?, member("y")?);
                return (x.len() == 32 && y.len() == 32)
                    .then(|| Self::Ec([&[4], x.as_slice(), y.as_slice()].concat()));
            }
            _ => return None,
        };
        let (n, e) = (
            without_leading_zeros(member("n")?),
            without_leading_zeros(member("e")?),
        );
        let bits = n.len() * 8 - n.first()?.leading_zeros() as usize;
        let odd = |number: &[u8]| number.last().is_some_and(|byte| byte & 1 == 1);
        // NIST SP 800-56B Rev. 2, section 6.2: an exponent of at least 65537. An odd number of three bytes or more,
        // the first not zero, is one.
        let strong_e = odd(&e) && e.len() >= 3;
        (odd(&n) && strong_e && (2048..=8192).contains(&bits)).then_some(Self::Rsa { n, e, params })
    }

    /// Whether `signature` over `signing_input` verifies with this key.
    pub(crate) fn verifies(&self, signing_input: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Rsa { n, e, params } => signature::RsaPublicKeyComponents { n, e }
                .verify(params, signing_input, signature)
                .is_ok(),
            // A raw r || s signature (RFC 7518, section 3.4).
            Self::Ec(point) => {
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(signing_input, signature)
                    .is_ok()
            }
        }
    }
}

fn without_leading_zeros(mut number: Vec<u8>) -> Vec<u8> {
    let zeros = number.iter().take_while(|byte| **byte == 0).count();
    number.split_off(zeros)
}
