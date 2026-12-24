//! The HTTP transport of [`Client`](crate::Client).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::{Error, Fetched, MAX_BODY_BYTES};

/// Longest time to connect (TLS included) to the token and revocation endpoints.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// A transport of your own, passed to [`ClientBuilder::transport`](crate::ClientBuilder::transport).
///
/// It returns a [`Response`] whatever the status, and an error when no answer arrives (the error's text is never
/// shown). It must verify TLS certificates, must not follow redirects (a followed one would send the code, the
/// verifier or a token to another host), must not send a request again on its own, and must return within
/// [`Request::timeout`]: the client waits for it.
pub trait Transport: Send + Sync {
    /// Sends one request and returns its answer.
    fn send(
        &self,
        request: &Request<'_>,
    ) -> Result<Response, Box<dyn std::error::Error + Send + Sync>>;
}

/// One HTTP request for a [`Transport`]. Its `Debug` shows no header and no body: they may hold secrets.
#[non_exhaustive]
pub struct Request<'a> {
    /// `GET` or `POST`.
    pub method: &'a str,
    /// The absolute URL.
    pub url: &'a str,
    /// The headers to send.
    pub headers: &'a [(&'a str, String)],
    /// The body of a `POST`.
    pub body: Option<&'a str>,
    /// The time the whole request may take, reading the body included.
    pub timeout: Duration,
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// One HTTP answer. Its `Debug` shows only the status: the body may hold tokens.
#[derive(Clone, Default)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The headers; names are compared ignoring case.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Response {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// The transport a client uses.
pub(crate) enum Http {
    BuiltIn(ureq::Agent),
    Custom(Arc<dyn Transport>),
}

impl Http {
    /// Reads one JSON document for discovery: the body and max-age of an answer with status 200.
    pub(crate) fn get(&self, url: &str, timeout: Duration) -> Result<Fetched, Error> {
        let transport = match self {
            Self::BuiltIn(agent) => return crate::fetch(agent, url, timeout),
            Self::Custom(transport) => transport,
        };
        let failed = |reason: &'static str| Error::Http {
            url: url.to_owned(),
            source: reason.into(),
        };
        let response = transport
            .send(&Request {
                method: "GET",
                url,
                headers: &[("accept", "application/json".to_owned())],
                body: None,
                timeout,
            })
            .map_err(|_| failed("the transport failed"))?;
        if response.status != 200 {
            return Err(Error::UnexpectedStatus {
                url: url.to_owned(),
                status: response.status,
            });
        }
        if response.body.len() as u64 > MAX_BODY_BYTES {
            return Err(Error::TooLarge {
                document: crate::Document::Configuration,
            });
        }
        let max_age = response.header("cache-control").and_then(crate::max_age);
        let body =
            String::from_utf8(response.body).map_err(|_| failed("body is not valid UTF-8"))?;
        Ok(Fetched { body, max_age })
    }

    /// Sends one form. `None`: no answer arrived.
    pub(crate) fn post(
        &self,
        url: &str,
        headers: &[(&str, String)],
        body: &str,
        timeout: Duration,
    ) -> Option<Response> {
        let agent = match self {
            Self::BuiltIn(agent) => agent,
            Self::Custom(transport) => {
                return transport
                    .send(&Request {
                        method: "POST",
                        url,
                        headers,
                        body: Some(body),
                        timeout,
                    })
                    .ok()
            }
        };
        let mut request = agent.post(url);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let mut response = request
            .config()
            .timeout_global(Some(timeout))
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .build()
            .send(body)
            .ok()?;
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
                (name.as_str().to_owned(), value)
            })
            .collect();
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_BODY_BYTES)
            .read_to_vec()
            .ok()?;
        Some(Response {
            status: response.status().as_u16(),
            headers,
            body,
        })
    }
}
