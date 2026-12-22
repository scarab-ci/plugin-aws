//! The CredentialBroker, as this plugin reaches it (ADR-0090): the one
//! address its network allows. It signs the plugin's CSR, and forwards the
//! one request `manifest.json` declares to the host an org admin bound.
//!
//! The broker token is a projected ServiceAccount token the kubelet rotates,
//! so it is read from its file for every request.

use std::path::PathBuf;
use std::time::Duration;

use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Deserialize;
use serde_json::json;

use crate::refusal::Refusal;
use crate::{sigv4, Config};

/// Where the broker's step credential routes are.
const STEP_CREDENTIAL_ROUTES: &str = "/_scarab/plugin/v1/step-credential";
/// The passthrough connection slot `manifest.json` declares.
pub const CONNECTION: &str = "rolesanywhere";

/// The header the plugin's broker token travels in on a forwarded request,
/// whose `Authorization` is AWS's.
const BROKER_TOKEN: HeaderName = HeaderName::from_static("x-scarab-broker-token");
/// The header the exchange token travels in on a forwarded request.
const EXCHANGE_TOKEN: HeaderName = HeaderName::from_static("x-scarab-exchange-token");
const X_AMZ_DATE: HeaderName = HeaderName::from_static("x-amz-date");
const X_AMZ_X509: HeaderName = HeaderName::from_static("x-amz-x509");
/// AWS's name for an error. The broker passes it back because
/// `manifest.json` declares it in `response_headers`.
const X_AMZN_ERRORTYPE: HeaderName = HeaderName::from_static("x-amzn-errortype");
/// The broker sets it on an answer it forwarded, whatever the status, and
/// never on a refusal of its own.
const CONNECTION_MARK: HeaderName = HeaderName::from_static("x-scarab-connection");

/// The largest answer read: the broker passes on at most 64 KiB.
const MAX_ANSWER_BYTES: usize = 64 * 1024;
/// How long one request may take. Core waits 60 s for a launch and 15 s for
/// a refresh; an exchange is two of these requests, or three.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// A client of the broker.
pub struct Broker {
    http: reqwest::Client,
    base: String,
    token_file: PathBuf,
}

/// The certificate core signed for the plugin's key.
#[derive(Deserialize)]
pub struct Leaf {
    /// Base64 of its DER.
    pub certificate: String,
}

/// An answer the broker gave, its own or AWS's, read whole.
pub struct Answer {
    pub status: u16,
    /// Whether AWS gave it, rather than the broker.
    pub from_aws: bool,
    /// AWS's name for the error, when it gave one.
    pub aws_error_type: Option<String>,
    pub body: Vec<u8>,
}

impl Broker {
    pub fn new(cfg: &Config) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(REQUEST_TIMEOUT)
            // A redirect or a proxy would send the tokens elsewhere.
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        Ok(Self {
            http,
            base: cfg.broker_url.clone(),
            token_file: cfg.broker_token_file.clone(),
        })
    }

    /// Have core sign the CSR `csr_der`. An exchange token signs once.
    pub async fn sign(&self, exchange_token: &str, csr_der: &[u8]) -> Result<Leaf, Refusal> {
        let token = self.token()?;
        let request = self
            .http
            .post(format!("{}{STEP_CREDENTIAL_ROUTES}/sign", self.base))
            .bearer_auth(token)
            .json(&json!({
                "exchange_token": exchange_token,
                "csr": STANDARD.encode(csr_der),
            }));
        let answer = read(request).await?;
        if answer.status != 200 {
            return Err(Refusal::from_broker(
                "to sign the certificate request",
                &answer,
            ));
        }
        serde_json::from_slice(&answer.body).map_err(|_| {
            Refusal::Broker("the broker's answer to the certificate request holds no leaf".into())
        })
    }

    /// Send the signed CreateSession request: every header `manifest.json`
    /// declares and no other, since the broker refuses one it does not name.
    pub async fn create_session(
        &self,
        exchange_token: &str,
        request: &sigv4::SessionRequest<'_>,
        authorization: &str,
    ) -> Result<Answer, Refusal> {
        let mut headers = HeaderMap::new();
        headers.insert(BROKER_TOKEN, sensitive(&self.token()?)?);
        headers.insert(EXCHANGE_TOKEN, sensitive(exchange_token)?);
        headers.insert(AUTHORIZATION, sensitive(authorization)?);
        headers.insert(X_AMZ_X509, sensitive(request.certificate)?);
        headers.insert(X_AMZ_DATE, sensitive(request.amz_date)?);
        headers.insert(ACCEPT, HeaderValue::from_static("*/*"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(sigv4::CONTENT_TYPE));
        let request = self
            .http
            .post(format!(
                "{}{STEP_CREDENTIAL_ROUTES}/connections/{CONNECTION}{}",
                self.base,
                sigv4::PATH
            ))
            .headers(headers)
            .body(request.body.to_vec());
        read(request).await
    }

    fn token(&self) -> Result<String, Refusal> {
        let raw = std::fs::read_to_string(&self.token_file).map_err(|e| {
            Refusal::Internal(format!(
                "the broker token at {}: {e}",
                self.token_file.display()
            ))
        })?;
        let token = raw.trim();
        if token.is_empty() {
            return Err(Refusal::Internal("the broker token file is empty".into()));
        }
        Ok(token.to_string())
    }
}

/// `value` as a header no `Debug` output shows.
fn sensitive(value: &str) -> Result<HeaderValue, Refusal> {
    let mut value = HeaderValue::from_str(value)
        .map_err(|_| Refusal::Internal("a header value is not visible ASCII".into()))?;
    value.set_sensitive(true);
    Ok(value)
}

async fn read(request: reqwest::RequestBuilder) -> Result<Answer, Refusal> {
    let unreachable = |e: reqwest::Error| {
        Refusal::Broker(format!(
            "the broker could not be reached: {}",
            e.without_url()
        ))
    };
    let mut resp = request.send().await.map_err(unreachable)?;
    let header = |name: HeaderName| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let status = resp.status().as_u16();
    let from_aws = resp.headers().contains_key(CONNECTION_MARK);
    let aws_error_type = header(X_AMZN_ERRORTYPE);
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(unreachable)? {
        if body.len() + chunk.len() > MAX_ANSWER_BYTES {
            return Err(Refusal::Broker(format!(
                "the broker answered with more than {MAX_ANSWER_BYTES} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Answer {
        status,
        from_aws,
        aws_error_type,
        body,
    })
}
