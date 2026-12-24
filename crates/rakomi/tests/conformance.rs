//! Runs every shared conformance vector of the Rakomi server-side SDKs (`conformance/v1` at the root of the
//! repository, synced from their source and never edited here) against [`rakomi::Client`].

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use rakomi::{
    AccessTokenChecks, AuthorizationParams, Client, CodeExchange, EndSessionParams, Error, NotSent,
    Request, Response, TokenSet, TokenTypeHint, Transport,
};
use serde_json::{json, Map, Value};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/v1")
}

fn read(name: &str) -> Value {
    let text = std::fs::read_to_string(dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    serde_json::from_str(&text).unwrap()
}

/// The pairs of a form or query string, by the test's own decoder.
fn pairs(form: &str) -> Vec<(String, String)> {
    let decode = |part: &str| {
        let mut bytes = part.bytes();
        let mut out = Vec::new();
        while let Some(byte) = bytes.next() {
            out.push(match byte {
                b'+' => b' ',
                b'%' => {
                    let hex = [bytes.next().unwrap(), bytes.next().unwrap()];
                    u8::from_str_radix(std::str::from_utf8(&hex).unwrap(), 16).unwrap()
                }
                byte => byte,
            });
        }
        String::from_utf8(out).unwrap()
    };
    form.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split_once('=').unwrap())
        .map(|(name, value)| (decode(name), decode(value)))
        .collect()
}

fn percent_encode(value: &str) -> String {
    value.bytes().map(|byte| format!("%{byte:02X}")).collect()
}

/// Answers the requests of the discovery fixture any number of times, and every other request with the next scripted
/// exchange after checking it.
#[derive(Default)]
struct Script {
    fixture: Vec<Value>,
    exchanges: Vec<Value>,
    now: f64,
    failures: Vec<String>,
}

#[derive(Clone)]
struct Scripted(Arc<Mutex<Script>>);

fn response(scripted: &Value) -> Response {
    let body = match scripted.get("body") {
        None => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(body) => body.to_string(),
    };
    let headers = scripted.get("headers").and_then(Value::as_object);
    Response {
        status: scripted["status"].as_u64().unwrap() as u16,
        headers: headers
            .into_iter()
            .flatten()
            .map(|(name, value)| (name.clone(), value.as_str().unwrap().to_owned()))
            .collect(),
        body: body.into_bytes(),
    }
}

impl Script {
    fn check(&mut self, want: &Value, request: &Request<'_>) {
        let mut failures = Vec::new();
        if want["method"] != request.method || want["url"] != request.url {
            failures.push(format!("expected {want}, got {request:?}"));
        }
        let header = |name: &str| {
            request
                .headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        };
        let form = pairs(request.body.unwrap_or_default());
        let values = |name: &str| -> Vec<&str> {
            form.iter()
                .filter(|(n, _)| n == name)
                .map(|(_, value)| value.as_str())
                .collect()
        };
        let entries = |field: &str| {
            want.get(field)
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
        };
        let names = |field: &str| {
            let list = want.get(field).and_then(Value::as_array);
            list.into_iter()
                .flatten()
                .map(|name| name.as_str().unwrap())
        };
        for (name, value) in entries("headers") {
            if header(name) != value.as_str() {
                failures.push(format!("header {name}: {:?}", header(name)));
            }
        }
        for name in names("headers_absent") {
            if header(name).is_some() {
                failures.push(format!("header {name} must be absent"));
            }
        }
        for (name, value) in entries("form") {
            if values(name) != [value.as_str().unwrap()] {
                failures.push(format!("form {name}: {:?}", values(name)));
            }
        }
        for name in names("form_absent") {
            if !values(name).is_empty() {
                failures.push(format!("form {name} must be absent"));
            }
        }
        self.failures.extend(failures);
    }
}

impl Transport for Scripted {
    fn send(
        &self,
        request: &Request<'_>,
    ) -> Result<Response, Box<dyn std::error::Error + Send + Sync>> {
        let mut script = self.0.lock().unwrap();
        let served = script.fixture.iter().find(|exchange| {
            exchange["request"]["method"] == request.method
                && exchange["request"]["url"] == request.url
        });
        if let Some(exchange) = served {
            return Ok(response(&exchange["response"]));
        }
        if script.exchanges.is_empty() {
            script.failures.push(format!("unexpected {request:?}"));
            return Err("unexpected request".into());
        }
        let exchange = script.exchanges.remove(0);
        script.check(&exchange["request"], request);
        let answer = &exchange["response"];
        script.now += answer
            .get("delay_seconds")
            .and_then(Value::as_f64)
            .unwrap_or_default();
        if answer.get("not_sent") == Some(&Value::Bool(true)) {
            return Err(NotSent.into());
        }
        if answer.get("network_error") == Some(&Value::Bool(true)) {
            return Err("no answer".into());
        }
        Ok(response(answer))
    }
}

fn build(config: &Value, script: &Scripted) -> Result<Client, Error> {
    let string = |name: &str| config.get(name).and_then(Value::as_str);
    let clock = script.clone();
    // An issuer that is absent or null is the empty string here: `builder` takes no Option.
    let mut builder = Client::builder(string("issuer").unwrap_or_default())
        .transport(script.clone())
        .clock(move || UNIX_EPOCH + Duration::from_secs_f64(clock.0.lock().unwrap().now));
    for (name, _) in config.as_object().unwrap() {
        let known = [
            "issuer",
            "client_id",
            "client_secret",
            "client_auth_method",
            "clock_tolerance",
        ];
        assert!(known.contains(&name.as_str()), "unknown option {name}");
    }
    if let Some(client_id) = string("client_id") {
        builder = builder.client_id(client_id);
    }
    if let Some(secret) = string("client_secret") {
        builder = builder.client_secret(secret);
    }
    if let Some(method) = string("client_auth_method") {
        builder = builder.client_auth_method(method.parse()?);
    }
    if let Some(tolerance) = config.get("clock_tolerance") {
        builder = builder.clock_tolerance(Duration::from_secs(tolerance.as_u64().unwrap()));
    }
    builder.build()
}

fn tokens(set: TokenSet) -> Value {
    json!({
        "access_token": set.access_token,
        "token_type": set.token_type,
        "expires_in": set.expires_in,
        "refresh_token": set.refresh_token,
        "id_token": set.id_token,
        "scope": set.scope,
        "id_token_claims": set.id_token_claims,
    })
}

/// Runs one operation; an operation or an input this runner does not know fails the run.
fn run(client: &Client, operation: &str, input: &Map<String, Value>) -> Result<Value, Error> {
    let known = |names: &[&str]| {
        for name in input.keys() {
            assert!(names.contains(&name.as_str()), "unknown input {name}");
        }
    };
    let optional = |name: &str| input.get(name).and_then(Value::as_str);
    let string = |name: &str| optional(name).unwrap_or_else(|| panic!("no {name}"));
    Ok(match operation {
        "new_client" => json!({}),
        "discover" => {
            let metadata = &client.discover()?.metadata;
            json!({
                "issuer": metadata.issuer,
                "authorization_endpoint": metadata.authorization_endpoint,
                "token_endpoint": metadata.token_endpoint,
                "revocation_endpoint": metadata.revocation_endpoint,
                "end_session_endpoint": metadata.end_session_endpoint,
                "jwks_uri": metadata.jwks_uri,
                "userinfo_endpoint": metadata.userinfo_endpoint,
                "authorization_response_iss_parameter_supported":
                    metadata.authorization_response_iss_parameter_supported(),
                "code_challenge_methods_supported":
                    metadata.other.get("code_challenge_methods_supported"),
            })
        }
        "build_authorization_request" => {
            known(&["redirect_uri", "scope", "extra"]);
            let extra: Vec<(&str, &str)> = input
                .get("extra")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .map(|(name, value)| (name.as_str(), value.as_str().unwrap()))
                .collect();
            let request = client.build_authorization_request(&AuthorizationParams {
                redirect_uri: string("redirect_uri"),
                scope: optional("scope"),
                extra: &extra,
            })?;
            json!({
                "url": request.url,
                "state": request.state,
                "nonce": request.nonce,
                "code_verifier": request.code_verifier,
            })
        }
        "validate_callback" => {
            known(&["query", "expected_state"]);
            let query: Vec<String> = input["query"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(name, value)| format!("{name}={}", percent_encode(value.as_str().unwrap())))
                .collect();
            json!({ "code": client.validate_callback(&query.join("&"), string("expected_state"))? })
        }
        "exchange_code" => {
            known(&["code", "code_verifier", "redirect_uri", "nonce"]);
            tokens(client.exchange_code(&CodeExchange {
                code: string("code"),
                code_verifier: string("code_verifier"),
                redirect_uri: string("redirect_uri"),
                nonce: string("nonce"),
            })?)
        }
        "refresh_token" => {
            known(&["refresh_token", "scope"]);
            tokens(client.refresh_token(string("refresh_token"), optional("scope"))?)
        }
        "revoke_token" => {
            known(&["token", "token_type_hint"]);
            let hint = match optional("token_type_hint") {
                None | Some("refresh_token") => TokenTypeHint::RefreshToken,
                Some("access_token") => TokenTypeHint::AccessToken,
                Some(hint) => panic!("unknown hint {hint}"),
            };
            client.revoke_token(string("token"), hint)?;
            json!({})
        }
        "build_end_session_url" => {
            known(&[
                "id_token_hint",
                "post_logout_redirect_uri",
                "state",
                "ui_locales",
            ]);
            let request = client.build_end_session_url(&EndSessionParams {
                id_token_hint: optional("id_token_hint"),
                post_logout_redirect_uri: optional("post_logout_redirect_uri"),
                state: optional("state"),
                ui_locales: optional("ui_locales"),
            })?;
            json!({ "url": request.url, "state": request.state })
        }
        "verify_access_token" => {
            known(&[
                "token",
                "audience",
                "required_tenant_id",
                "required_client_id",
            ]);
            let verified = client.verify_access_token(
                string("token"),
                &AccessTokenChecks {
                    audience: optional("audience"),
                    required_tenant_id: optional("required_tenant_id"),
                    required_client_id: optional("required_client_id"),
                },
            )?;
            json!({
                "claims": verified.claims,
                "client_id": verified.client_id,
                "user_id": verified.user_id,
                "is_m2m": verified.is_m2m,
            })
        }
        operation => panic!("unknown operation {operation}"),
    })
}

/// Checks a value against a matcher; `got` is null when there is none.
fn check(label: &str, want: &Value, got: &Value, result: &Value) -> Result<(), String> {
    let is = |ok: bool| {
        ok.then_some(())
            .ok_or(format!("{label}: {got}, want {want}"))
    };
    let Some(object) = want.as_object() else {
        return is(got == want);
    };
    match object.iter().next() {
        Some((kind, argument)) if object.len() == 1 && kind.starts_with('$') => {
            let argument = argument.as_str().unwrap_or_default();
            match kind.as_str() {
                "$pattern" => {
                    let regex = regex_lite::Regex::new(argument).unwrap();
                    is(got.as_str().is_some_and(|got| regex.is_match(got)))
                }
                "$s256" => {
                    use base64::Engine;
                    let verifier = result[argument].as_str().unwrap();
                    let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
                    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
                    is(got.as_str() == Some(challenge.as_str()))
                }
                "$result" => is(*got == result[argument]),
                "$absent" => is(got.is_null()),
                kind => Err(format!("{label}: unknown matcher {kind}")),
            }
        }
        _ => {
            is(got.is_object())?;
            object.iter().try_for_each(|(name, want)| {
                check(&format!("{label}.{name}"), want, &got[name], result)
            })
        }
    }
}

fn check_url(want: &Value, result: &Value) -> Result<(), String> {
    let url = result["url"].as_str().unwrap();
    let (base, query) = url.split_once('?').unwrap();
    if want["base"] != base {
        return Err(format!("url base {base}"));
    }
    let params = pairs(query);
    let wanted = want["params"].as_object().unwrap();
    if want.get("params_exact") == Some(&Value::Bool(true)) {
        let mut names: Vec<_> = params.iter().map(|(name, _)| name).collect();
        names.sort();
        let mut wanted: Vec<_> = wanted.keys().collect();
        wanted.sort();
        if names != wanted {
            return Err(format!("url parameters {names:?}"));
        }
    }
    wanted.iter().try_for_each(|(name, want)| {
        let got = params.iter().find(|(n, _)| n == name);
        let got = got.map_or(Value::Null, |(_, value)| json!(value));
        check(&format!("url {name}"), want, &got, result)
    })
}

fn check_error(want: &Value, error: &Error) -> Result<(), String> {
    let details = error.oauth().cloned();
    let got = json!({
        "code": error.code(),
        "status": details.as_ref().and_then(|d| d.status),
        "error": details.as_ref().and_then(|d| d.error.clone()),
        "error_description": details.as_ref().and_then(|d| d.error_description.clone()),
        "request_id": details.as_ref().and_then(|d| d.request_id.clone()),
        "retry_after_seconds": details.as_ref().and_then(|d| d.retry_after).map(|d| d.as_secs()),
    });
    for (field, want) in want.as_object().unwrap() {
        if field == "message_excludes" {
            for secret in want.as_array().unwrap() {
                let secret = secret.as_str().unwrap();
                if error.to_string().contains(secret) || format!("{error:?}").contains(secret) {
                    return Err(format!("the error shows {secret:?}"));
                }
            }
        } else if got.get(field) != Some(want) {
            return Err(format!("error {field}: {:?}, want {want}", got.get(field)));
        }
    }
    Ok(())
}

fn run_vector(name: &str) -> Result<(), String> {
    let vector = read(name);
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let fixture = vector["discovery"]
        .as_str()
        .map(|fixture| list(&read(fixture)["exchanges"]));
    let script = Scripted(Arc::new(Mutex::new(Script {
        fixture: fixture.unwrap_or_default(),
        exchanges: list(&vector["exchanges"]),
        now: vector["now"].as_f64().unwrap(),
        failures: Vec::new(),
    })));
    let outcome = build(&vector["config"], &script).and_then(|client| {
        run(
            &client,
            vector["operation"].as_str().unwrap(),
            vector["input"].as_object().unwrap(),
        )
    });

    let script = script.0.lock().unwrap();
    if !script.failures.is_empty() {
        return Err(script.failures.join("; "));
    }
    if !script.exchanges.is_empty() {
        return Err(format!(
            "{} exchanges never requested",
            script.exchanges.len()
        ));
    }
    let want = vector["expect"].as_object().unwrap();
    for field in want.keys() {
        assert!(
            ["error", "result", "url"].contains(&field.as_str()),
            "{field}"
        );
    }
    match (want.get("error"), outcome) {
        (Some(want), Err(error)) => check_error(want, &error),
        (Some(want), Ok(result)) => Err(format!("expected {want}, got {result}")),
        (None, Err(error)) => Err(format!("unexpected {}: {error}", error.code())),
        (None, Ok(result)) => {
            if let Some(want) = want.get("result") {
                check("result", want, &result, &result)?;
            }
            want.get("url")
                .map_or(Ok(()), |want| check_url(want, &result))
        }
    }
}

fn names(manifest: &Value, field: &str) -> Vec<String> {
    let list = manifest[field].as_array().unwrap();
    list.iter()
        .map(|name| name.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn every_vector_of_the_manifest_passes() {
    let files = names(&read("manifest.json"), "files");
    assert!(files.len() > 200);
    let failures: Vec<String> = files
        .iter()
        .filter_map(|name| Some(format!("{name}: {}", run_vector(name).err()?)))
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} vectors failed:\n{}",
        failures.len(),
        files.len(),
        failures.join("\n")
    );
}

#[test]
fn the_manifest_names_every_file() {
    fn walk(at: &Path, found: &mut BTreeSet<String>) {
        for entry in std::fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|ext| ext == "json") {
                let name = path.strip_prefix(dir()).unwrap().components();
                let name: Vec<_> = name.map(|c| c.as_os_str().to_str().unwrap()).collect();
                found.insert(name.join("/"));
            }
        }
    }
    let manifest = read("manifest.json");
    let mut listed: BTreeSet<String> = ["files", "fixtures", "data"]
        .iter()
        .flat_map(|field| names(&manifest, field))
        .collect();
    listed.insert("manifest.json".to_owned());
    let mut found = BTreeSet::new();
    walk(&dir(), &mut found);
    assert_eq!(found, listed);
}
