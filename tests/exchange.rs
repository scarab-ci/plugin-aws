//! The exchange from core's request to core's answer, over loopback.
//!
//! [`Fake`] is the broker and AWS behind it. The broker does what core's
//! does (`crates/scarab-server/src/plugin/broker_proxy/exchange.rs`): it
//! counts the calls of an exchange token, signs once for it, and admits a
//! request with core's own rule matcher and this repository's manifest. AWS
//! checks the signature over the bytes that arrived.
//!
//! Needs a `scarab-plugin` that knows `exchange.host`, `response_headers` and
//! `error_type_header`: README, "Release".
//!
//! Every exchange here also checks that nothing secret is in the log or in
//! the refusal ([`Fake::assert_no_secret_in`]), and that core can log the
//! refusal ([`support::Answer::refusal`]).

mod support;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use scarab_plugin::{
    match_exchange_request, ExchangeBindings, PluginManifest, StepCredentialAnswer,
    StepCredentialIdentity, StepCredentialRegistration, StepCredentialRequest,
    MAX_EXCHANGE_BODY_BYTES, PLUGIN_BROKER_TOKEN_HEADER, PLUGIN_EXCHANGE_TOKEN_HEADER,
};
use scarab_plugin_aws::broker::REQUEST_TIMEOUT;
use scarab_plugin_aws::sigv4::amz_date;
use serde_json::{json, Map, Value};
use support::{log, secret, serve, settings, Answer, Plugin, ACCOUNT};
use time::OffsetDateTime;
use x509_parser::prelude::{FromDer, X509CertificationRequest};

const ROUTES: &str = "/_scarab/plugin/v1/step-credential/";
/// Core's limit for one exchange token.
const MAX_CALLS: usize = 5;
/// Core's serials are 16 bytes. This one has every bit set, so its DER has a
/// leading zero byte, and it is the longest in decimal.
const SERIAL: [u8; 16] = [0xff; 16];
const SERIAL_DECIMAL: &str = "340282366920938463463374607431768211455";

/// What answers one CreateSession request the broker gets.
enum Reply {
    /// AWS creates a session.
    Session,
    /// AWS's answer.
    Aws {
        status: u16,
        error_type: Option<&'static str>,
        body: String,
    },
    /// AWS refuses, and its message quotes the request it got.
    AwsQuotesTheRequest,
    /// The broker refuses, in text and without its mark.
    Broker(u16, String),
    /// The connection closes without an answer.
    Close,
    /// Nothing answers.
    Silence,
}

/// What answers the sign call.
enum SignReply {
    Leaf,
    Refused(u16),
    Body(Value),
}

/// A certificate the broker signed.
struct Leaf {
    /// Base64 of its DER.
    certificate: String,
    /// The plugin's public key, as an uncompressed point.
    public_key: Vec<u8>,
}

/// One exchange: what core starts for each Step credential it asks for.
struct Exchange {
    token: String,
    calls: usize,
    sign_calls: usize,
    /// CreateSession requests the broker got.
    sends: usize,
    /// Those it forwarded to AWS.
    forwarded: usize,
    leaf: Option<Leaf>,
    signature: Option<String>,
    /// What was wrong with a request, by the broker's rules or AWS's.
    faults: Vec<String>,
    sign_reply: SignReply,
    replies: VecDeque<Reply>,
}

struct Fake {
    registration: StepCredentialRegistration,
    settings: Map<String, Value>,
    /// The host the identity's settings lead to.
    host: String,
    broker_token: String,
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    expiration: String,
    exchange: Mutex<Exchange>,
}

/// The plugin and the [`Fake`] it talks to.
struct Stack {
    plugin: Plugin,
    fake: Arc<Fake>,
    identity_id: String,
}

impl Stack {
    async fn start(request_timeout: Duration) -> Self {
        let manifest: PluginManifest =
            serde_json::from_str(include_str!("../manifest.json")).unwrap();
        let registration = manifest.step_credential().unwrap().clone();
        let Value::Object(settings) = settings() else {
            unreachable!()
        };
        let bound = registration.exchange.base_url_template().unwrap();
        let url = registration.exchange_base_url(&bound, &settings).unwrap();
        let fake = Arc::new(Fake {
            registration,
            settings,
            host: url.strip_prefix("https://").unwrap().to_string(),
            broker_token: secret(700),
            access_key_id: format!("ASIA{}", secret(16).to_uppercase().replace(['-', '_'], "X")),
            secret_access_key: secret(40),
            session_token: secret(800),
            // With a fraction, which another way to write the same time
            // would not keep.
            expiration: rfc3339(OffsetDateTime::now_utc() + Duration::from_secs(900)),
            exchange: Mutex::new(Exchange::new(SignReply::Leaf, vec![])),
        });
        let router = Router::new().fallback(broker).with_state(fake.clone());
        let plugin = Plugin::start(&serve(router).await, &fake.broker_token, request_timeout).await;
        Self {
            plugin,
            fake,
            identity_id: format!("ci-{}", secret(16)),
        }
    }

    /// AWS's message on the line the plugin logged for this identity's
    /// refusal, whose identity is this test's own.
    fn aws_said(&self) -> Option<String> {
        let log = log();
        let line = log
            .lines()
            .filter(|l| l.contains(&self.identity_id))
            .find(|l| l.contains("aws: no session"))
            .expect("the refusal is in the log");
        let line: Value = serde_json::from_str(line).unwrap();
        line["fields"]["aws_said"].as_str().map(String::from)
    }

    /// A new exchange, answered with `sign_reply` and then `replies`.
    async fn exchange(&self, sign_reply: SignReply, replies: Vec<Reply>) -> Answer {
        let exchange = Exchange::new(sign_reply, replies);
        let request = StepCredentialRequest {
            exchange_token: exchange.token.clone(),
            identity: StepCredentialIdentity {
                id: self.identity_id.clone(),
                name: "deploy-aws".into(),
            },
            settings: self.fake.settings.clone(),
            destination: Some(self.fake.host.clone()),
        };
        *self.fake.exchange.lock().unwrap() = exchange;
        let answer = self
            .plugin
            .ask(&serde_json::to_value(&request).unwrap())
            .await;

        self.fake.with_exchange(|exchange| {
            assert_eq!(exchange.faults, Vec::<String>::new());
            assert!(exchange.calls <= MAX_CALLS);
        });
        let log = log();
        // The line the plugin logs for each exchange: the capture works.
        assert!(log.contains(&self.identity_id));
        self.fake.assert_no_secret_in("the log", &log);
        if let Some(document) = answer.body["credential_document"].as_str() {
            assert!(!log.contains(document), "the document is in the log");
        } else {
            let refusal = answer.body.to_string();
            self.fake.assert_no_secret_in("the refusal", &refusal);
        }
        answer
    }
}

impl Exchange {
    fn new(sign_reply: SignReply, replies: Vec<Reply>) -> Self {
        Self {
            token: secret(43),
            calls: 0,
            sign_calls: 0,
            sends: 0,
            forwarded: 0,
            leaf: None,
            signature: None,
            faults: vec![],
            sign_reply,
            replies: replies.into(),
        }
    }
}

impl Fake {
    fn with_exchange<T>(&self, f: impl FnOnce(&mut Exchange) -> T) -> T {
        f(&mut self.exchange.lock().unwrap())
    }

    /// Fail when `text` holds a token, the certificate, the signature or a
    /// part of the credential. The value is not printed.
    fn assert_no_secret_in(&self, what: &str, text: &str) {
        self.with_exchange(|exchange| {
            let mut secrets = vec![
                ("the broker token", self.broker_token.as_str()),
                ("the exchange token", exchange.token.as_str()),
                ("the access key id", self.access_key_id.as_str()),
                ("the secret access key", self.secret_access_key.as_str()),
                ("the session token", self.session_token.as_str()),
            ];
            if let Some(leaf) = &exchange.leaf {
                secrets.push(("the certificate", &leaf.certificate));
            }
            if let Some(signature) = &exchange.signature {
                secrets.push(("the signature", signature));
            }
            for (name, secret) in secrets {
                assert!(!text.contains(secret), "{name} is in {what}");
            }
        });
    }

    /// The sign call: the leaf for the CSR's key, once.
    fn sign(&self, headers: &HeaderMap, body: &[u8]) -> Response {
        self.with_exchange(|exchange| {
            exchange.calls += 1;
            exchange.sign_calls += 1;
            let sent: Value = serde_json::from_slice(body).unwrap_or_default();
            if header(headers, "authorization") != format!("Bearer {}", self.broker_token)
                || sent["exchange_token"] != exchange.token.as_str()
                || exchange.leaf.is_some()
            {
                exchange.faults.push("a sign call core refuses".into());
                return StatusCode::FORBIDDEN.into_response();
            }
            match &exchange.sign_reply {
                SignReply::Refused(status) => (
                    StatusCode::from_u16(*status).unwrap(),
                    "the identity is not served",
                )
                    .into_response(),
                SignReply::Body(body) => Json(body.clone()).into_response(),
                SignReply::Leaf => match Leaf::of(sent["csr"].as_str().unwrap_or_default()) {
                    Ok(leaf) => {
                        let answer = json!({
                            "certificate": leaf.certificate,
                            "chain": [],
                            "expires_at": 0,
                        });
                        exchange.leaf = Some(leaf);
                        Json(answer).into_response()
                    }
                    Err(why) => {
                        exchange.faults.push(why);
                        StatusCode::BAD_REQUEST.into_response()
                    }
                },
            }
        })
    }

    /// Check a CreateSession request by core's rules and then by AWS's, and
    /// take the next reply.
    fn create_session(&self, request: &axum::http::request::Parts, body: &[u8]) -> Reply {
        let path = request.uri.path();
        let path = &path[ROUTES.len() + "connections/rolesanywhere".len()..];
        let headers: Vec<(String, String)> = request
            .headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_string()))
            .collect();
        self.with_exchange(|exchange| {
            exchange.calls += 1;
            exchange.sends += 1;
            let checked = || -> Result<String, String> {
                let token = |name, expected: &str| {
                    (header(&request.headers, name) == expected)
                        .then_some(())
                        .ok_or(format!("header `{name}` is not the token"))
                };
                token(PLUGIN_BROKER_TOKEN_HEADER, &self.broker_token)?;
                token(PLUGIN_EXCHANGE_TOKEN_HEADER, &exchange.token)?;
                let leaf = exchange.leaf.as_ref().ok_or("no certificate was signed")?;
                let matched = match_exchange_request(
                    &self.registration,
                    &ExchangeBindings {
                        settings: &self.settings,
                        issued_certificate: Some(&leaf.certificate),
                    },
                    request.method.as_str(),
                    path,
                    request.uri.query(),
                    &headers,
                    body,
                )
                .map_err(|refusal| refusal.to_string())?;
                verified_signature(&self.host, path, &matched.headers, body, leaf)
            };
            match checked() {
                Ok(signature) => exchange.signature = Some(signature),
                Err(fault) => exchange.faults.push(fault),
            }
            let reply = exchange
                .replies
                .pop_front()
                .unwrap_or_else(|| Reply::Broker(500, "one request too many".into()));
            if matches!(
                reply,
                Reply::Session | Reply::Aws { .. } | Reply::AwsQuotesTheRequest
            ) {
                exchange.forwarded += 1;
            }
            reply
        })
    }

    /// CreateSession's 201, in the form of AWS's docs.
    fn session(&self) -> Value {
        json!({
            "credentialSet": [{
                "assumedRoleUser": {
                    "arn": format!("arn:aws:sts::{ACCOUNT}:assumed-role/Deploy1/ffff"),
                    "assumedRoleId": "AROAEXAMPLE:ffff",
                },
                "credentials": {
                    "accessKeyId": self.access_key_id,
                    "expiration": self.expiration,
                    "secretAccessKey": self.secret_access_key,
                    "sessionToken": self.session_token,
                },
                "packedPolicySize": 10,
                "roleArn": self.settings["role_arn"],
                "sourceIdentity": "CN=ci0",
            }],
            "subjectArn": format!("arn:aws:rolesanywhere:us-east-1:{ACCOUNT}:subject/1"),
        })
    }

    /// AWS's answer with the headers core's broker passes on: its content
    /// type, the one the rule declares for the error type, and the broker's
    /// mark.
    fn aws_answer(&self, status: u16, error_type: Option<&str>, body: String) -> Response {
        let mut response =
            (StatusCode::from_u16(status).unwrap(), Bytes::from(body)).into_response();
        let headers = response.headers_mut();
        headers.insert("content-type", "application/json".parse().unwrap());
        headers.insert("x-scarab-connection", "default".parse().unwrap());
        let rule = &self.registration.exchange.requests["create_session"];
        if let (Some(name), Some(value)) = (&rule.error_type_header, error_type) {
            let name = HeaderName::from_bytes(name.as_bytes()).unwrap();
            headers.insert(name, value.parse().unwrap());
        }
        response
    }
}

async fn broker(State(fake): State<Arc<Fake>>, request: Request) -> Response {
    let (request, body) = request.into_parts();
    let body = axum::body::to_bytes(body, MAX_EXCHANGE_BODY_BYTES)
        .await
        .unwrap();
    match request.uri.path().strip_prefix(ROUTES) {
        Some("sign") => return fake.sign(&request.headers, &body),
        Some(rest) if rest.starts_with("connections/rolesanywhere/") => {}
        _ => {
            let fault = format!("no broker route {}", request.uri.path());
            fake.with_exchange(|exchange| exchange.faults.push(fault));
            return StatusCode::NOT_FOUND.into_response();
        }
    }
    match fake.create_session(&request, &body) {
        Reply::Session => fake.aws_answer(201, None, fake.session().to_string()),
        Reply::Aws {
            status,
            error_type,
            body,
        } => fake.aws_answer(status, error_type, body),
        Reply::AwsQuotesTheRequest => {
            let quoted = format!(
                "The canonical request should have been 'POST\n/sessions\n\nx-amz-x509:{}\n' with \
                 {}. {}",
                header(&request.headers, "x-amz-x509"),
                header(&request.headers, "authorization"),
                fake.session_token,
            );
            let body = json!({ "message": quoted }).to_string();
            fake.aws_answer(403, Some("AccessDeniedException"), body)
        }
        Reply::Broker(status, text) => {
            (StatusCode::from_u16(status).unwrap(), text).into_response()
        }
        // Unwinds the connection's task, which drops the connection. Unlike
        // `panic!` it prints nothing.
        Reply::Close => std::panic::resume_unwind(Box::new("connection closed")),
        Reply::Silence => std::future::pending().await,
    }
}

impl Leaf {
    /// The certificate core would sign for `csr` (base64 of its DER), once
    /// the CSR proves that its sender has the key.
    fn of(csr: &str) -> Result<Self, String> {
        let der = STANDARD.decode(csr).map_err(|_| "the CSR is not base64")?;
        let (_, csr) =
            X509CertificationRequest::from_der(&der).map_err(|_| "the CSR cannot be read")?;
        let info = &csr.certification_request_info;
        let public_key = info.subject_pki.subject_public_key.data.to_vec();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &public_key)
            .verify(info.raw, &csr.signature_value.data)
            .map_err(|_| "the CSR's signature is not its key's")?;

        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let issuer = rcgen::Issuer::new(rcgen::CertificateParams::default(), ca_key);
        let mut params = rcgen::CertificateParams::default();
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&SERIAL));
        let certificate = params
            .signed_by(&PublicKey(public_key.clone()), &issuer)
            .unwrap();
        Ok(Self {
            certificate: STANDARD.encode(certificate.der()),
            public_key,
        })
    }
}

struct PublicKey(Vec<u8>);

impl rcgen::PublicKeyData for PublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

/// AWS's check of a CreateSession at `host`, with the canonical request
/// built again from what arrived: the signature, or why it is refused.
fn verified_signature(
    host: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    leaf: &Leaf,
) -> Result<String, String> {
    let value = |name: &str| match name {
        "host" => Ok(host),
        _ => headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .ok_or(format!("no header `{name}`")),
    };
    let after = |text: &'_ str, prefix: &str| {
        text.strip_prefix(prefix)
            .map(str::to_string)
            .ok_or(format!("the authorization has no `{prefix}`"))
    };
    let parts: Vec<&str> = value("authorization")?.split(", ").collect();
    let [credential, signed, signature] = parts[..] else {
        return Err("the authorization has not three parts".into());
    };
    let credential = after(credential, "AWS4-X509-ECDSA-SHA256 Credential=")?;
    let signed = after(signed, "SignedHeaders=")?;
    let signature = after(signature, "Signature=")?;

    let (serial, scope) = credential.split_once('/').ok_or("no scope")?;
    if serial != SERIAL_DECIMAL {
        return Err(format!("serial {serial}"));
    }
    let date = value("x-amz-date")?;
    let region = host.split('.').nth(1).unwrap();
    if scope != format!("{}/{region}/rolesanywhere/aws4_request", &date[..8]) {
        return Err(format!("scope {scope}"));
    }
    let now = OffsetDateTime::now_utc();
    let minute = Duration::from_secs(60);
    if date < amz_date(now - minute).as_str() || date > amz_date(now + minute).as_str() {
        return Err(format!("x-amz-date {date} is not now"));
    }

    let mut canonical = format!("POST\n{path}\n\n");
    for name in signed.split(';') {
        canonical.push_str(&format!("{name}:{}\n", value(name)?));
    }
    canonical.push_str(&format!("\n{signed}\n{}", sha256_hex(body)));
    let to_sign = format!(
        "AWS4-X509-ECDSA-SHA256\n{date}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &leaf.public_key)
        .verify(to_sign.as_bytes(), &unhex(&signature))
        .map_err(|_| "the signature is not over what arrived".to_string())?;
    Ok(signature)
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let hash = digest(&SHA256, bytes);
    hash.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect()
}

fn rfc3339(at: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// Kills: one body signed and another sent; a header core refuses; a
/// signature for another host; a value of the credential changed on the way;
/// a key used for two exchanges.
#[tokio::test]
async fn a_certificate_becomes_the_credential_document_the_sdk_reads() {
    let stack = Stack::start(REQUEST_TIMEOUT).await;
    let fake = &stack.fake;
    let mut keys = Vec::new();
    for _ in 0..2 {
        let answer = stack.exchange(SignReply::Leaf, vec![Reply::Session]).await;
        assert_eq!(answer.status, 200, "{}", answer.body["error"]);
        let answer: StepCredentialAnswer = serde_json::from_value(answer.body).unwrap();
        let document = STANDARD.decode(&answer.credential_document).unwrap();
        // Not `assert_eq!`, which would print the credential.
        assert!(
            serde_json::from_slice::<Value>(&document).unwrap()
                == json!({
                    "AccessKeyId": fake.access_key_id,
                    "SecretAccessKey": fake.secret_access_key,
                    "Token": fake.session_token,
                    "Expiration": fake.expiration,
                }),
            "the document is not the session's"
        );
        let expires_at = OffsetDateTime::from_unix_timestamp(answer.expires_at).unwrap();
        assert_eq!(rfc3339(expires_at), fake.expiration);
        fake.with_exchange(|exchange| {
            assert_eq!((exchange.sign_calls, exchange.forwarded), (1, 1));
            assert_eq!(exchange.calls, 2);
            keys.push(exchange.leaf.take().unwrap().public_key);
        });
    }
    assert_ne!(keys[0], keys[1], "two exchanges used one key");
}

/// One exchange that fails, or that a second CreateSession saves.
struct Row {
    name: &'static str,
    sign: SignReply,
    replies: Vec<Reply>,
    /// How the refusal starts, or `None` for a credential.
    refusal: Option<&'static str>,
    /// CreateSession requests the broker gets, and those it forwards.
    sends: usize,
    forwarded: usize,
}

/// Run `rows` side by side, since some wait for the plugin's pause before a
/// second attempt.
async fn check(rows: Vec<Row>) {
    let running: Vec<_> = rows
        .into_iter()
        .map(|row| {
            tokio::spawn(async move {
                let stack = Stack::start(REQUEST_TIMEOUT).await;
                let answer = stack.exchange(row.sign, row.replies).await;
                match row.refusal {
                    None => {
                        assert_eq!(answer.status, 200, "{}: {}", row.name, answer.body["error"])
                    }
                    Some(start) => {
                        let refusal = answer.refusal(502);
                        assert!(refusal.starts_with(start), "{}: {refusal}", row.name);
                    }
                }
                stack.fake.with_exchange(|exchange| {
                    assert_eq!(
                        (exchange.sign_calls, exchange.sends, exchange.forwarded),
                        (1, row.sends, row.forwarded),
                        "{}",
                        row.name
                    );
                });
            })
        })
        .collect();
    for row in running {
        row.await.unwrap();
    }
}

fn aws(status: u16, body: impl Into<String>) -> Reply {
    Reply::Aws {
        status,
        error_type: None,
        body: body.into(),
    }
}

/// Kills: a refusal of AWS's sent again; a second attempt that is not made,
/// or a third; an answer of another form taken for a session.
#[tokio::test]
async fn what_aws_answers_is_sent_again_only_for_a_5xx() {
    let row = |name, replies, refusal, sends| Row {
        name,
        sign: SignReply::Leaf,
        replies,
        refusal,
        sends,
        forwarded: sends,
    };
    let session_until = |expiration: String| {
        json!({ "credentialSet": [{ "credentials": {
            "accessKeyId": "ASIAEXAMPLE",
            "secretAccessKey": "secret",
            "sessionToken": "token",
            "expiration": expiration,
        }}]})
        .to_string()
    };
    let in_an_hour = rfc3339(OffsetDateTime::now_utc() + Duration::from_secs(3600));
    check(vec![
        row(
            "403",
            vec![aws(403, "{}"), Reply::Session],
            Some("HTTP 403 from AWS"),
            1,
        ),
        row(
            "429",
            vec![aws(429, "{}"), Reply::Session],
            Some("HTTP 429 from AWS"),
            1,
        ),
        row(
            "500, then a session",
            vec![aws(500, "{}"), Reply::Session],
            None,
            2,
        ),
        row(
            "503, then a session",
            vec![aws(503, "{}"), Reply::Session],
            None,
            2,
        ),
        row(
            "500 twice",
            vec![aws(500, "{}"), aws(500, "{}"), Reply::Session],
            Some("HTTP 500 from AWS, with no error type: AWS could not serve the request"),
            2,
        ),
        row(
            "200",
            vec![aws(200, session_until(rfc3339(OffsetDateTime::now_utc())))],
            Some("HTTP 200 from AWS"),
            1,
        ),
        row(
            "201 without JSON",
            vec![aws(201, "<html>")],
            Some("AWS answered CreateSession with a body that holds no `credentialSet`"),
            1,
        ),
        row(
            "201 with no session",
            vec![aws(201, r#"{"credentialSet":[]}"#)],
            Some("AWS answered CreateSession with an empty `credentialSet`"),
            1,
        ),
        row(
            "201 with no date",
            vec![aws(201, session_until("soon".into()))],
            Some("AWS answered CreateSession with an `expiration` that is not RFC 3339"),
            1,
        ),
        row(
            "201 for an hour",
            vec![aws(201, session_until(in_an_hour))],
            Some("AWS answered CreateSession with an `expiration` more than 20 minutes ahead"),
            1,
        ),
    ])
    .await;
}

/// Kills: the broker's failure given as AWS's; a sign call sent again, which
/// a token that signs once never survives.
#[tokio::test]
async fn what_the_broker_fails_at_is_the_brokers() {
    let sent = |name, replies, refusal, sends, forwarded| Row {
        name,
        sign: SignReply::Leaf,
        replies,
        refusal,
        sends,
        forwarded,
    };
    let sign = |name, sign, refusal| Row {
        name,
        sign,
        replies: vec![Reply::Session],
        refusal: Some(refusal),
        sends: 0,
        forwarded: 0,
    };
    let busy = || Reply::Broker(503, "the broker is busy; retry".into());
    check(vec![
        sent(
            "503, then a session",
            vec![busy(), Reply::Session],
            None,
            2,
            1,
        ),
        sent(
            "503 twice",
            vec![busy(), busy()],
            Some(
                "the broker refused the CreateSession request with 503: the broker is busy; retry",
            ),
            2,
            0,
        ),
        sent(
            "closed, then a session",
            vec![Reply::Close, Reply::Session],
            None,
            2,
            1,
        ),
        sent(
            "closed twice",
            vec![Reply::Close, Reply::Close],
            Some("the broker could not be reached: "),
            2,
            0,
        ),
        sign(
            "sign refused",
            SignReply::Refused(409),
            "the broker refused to sign the certificate request with 409: the identity",
        ),
        sign(
            "sign busy",
            SignReply::Refused(503),
            "the broker refused to sign the certificate request with 503",
        ),
        sign(
            "no certificate",
            SignReply::Body(json!({ "chain": [] })),
            "the broker's answer to the certificate request holds no leaf",
        ),
        sign(
            "not a certificate",
            SignReply::Body(json!({ "certificate": STANDARD.encode("no certificate") })),
            "the leaf the broker signed cannot be read",
        ),
    ])
    .await;
}

/// Kills: a slow AWS given as a broker that cannot be reached. How often the
/// request is sent is not checked: with a timeout this short it is sent
/// again, and with the real one, longer than `RETRY_WITHIN`, it is not.
#[tokio::test]
async fn no_answer_in_time_says_so() {
    let stack = Stack::start(Duration::from_millis(500)).await;
    let answer = stack
        .exchange(SignReply::Leaf, vec![Reply::Silence, Reply::Silence])
        .await;
    assert_eq!(
        answer.refusal(502),
        "the broker gave no answer within 500ms; AWS may be slow or out of the broker's reach"
    );
}

/// Kills: AWS's error type lost on the way to the person who has to fix the
/// trust policy, or the broker's refusal given as AWS's.
#[tokio::test]
async fn a_refusal_starts_with_awss_error_type() {
    let body = r#"{"message":"Untrusted certificate"}"#;
    let named = |error_type, body: &str| Reply::Aws {
        status: 403,
        error_type: Some(error_type),
        body: body.into(),
    };
    let row = |name, reply: Reply, refusal| Row {
        name,
        sign: SignReply::Leaf,
        forwarded: usize::from(matches!(reply, Reply::Aws { .. })),
        replies: vec![reply],
        refusal: Some(refusal),
        sends: 1,
    };
    let denied = "AccessDeniedException: Check that profile_arn and trust_anchor_arn exist";
    let in_body =
        r#"{"__type":"com.amazonaws.x#AccessDeniedException","message":"Untrusted certificate"}"#;
    check(vec![
        row("the header", named("AccessDeniedException", body), denied),
        row(
            "the header with a URL",
            named(
                "AccessDeniedException:http://internal.amazon.com/coral/",
                body,
            ),
            denied,
        ),
        row("the body", aws(403, in_body), denied),
        row("a header that is no name", named("-", in_body), denied),
        row(
            "neither",
            aws(403, body),
            "HTTP 403 from AWS, with no error type: Check ",
        ),
        row(
            "neither, from the broker",
            Reply::Broker(403, body.into()),
            "the broker refused the CreateSession request with 403",
        ),
    ])
    .await;
}

/// The first three messages are the ones AWS gave on a live install.
///
/// Kills: the three causes of one error type given as one, or as each other;
/// a reason read from another error type's message; a message this plugin does not know given a reason; AWS's message in what
/// core gets, or lost from the log.
#[tokio::test]
async fn awss_message_picks_the_reason_and_stays_in_the_log() {
    const DENIED: &str = "AccessDeniedException";
    for (error_type, message, reason, check) in [
        (
            DENIED,
            "Unable to assume role for role_arn",
            Some("role_refused"),
            "Check that role_arn exists",
        ),
        (
            DENIED,
            "Invalid or empty profile provided.",
            Some("profile_not_found"),
            "Check that profile_arn exists",
        ),
        (
            DENIED,
            "Specified Trust Anchor wasn't found.",
            Some("ca_registration_not_found"),
            "Check that trust_anchor_arn exists",
        ),
        (
            DENIED,
            "Untrusted certificate",
            None,
            "Check that profile_arn and trust_anchor_arn exist",
        ),
        (
            "ValidationException",
            "Invalid or empty profile provided",
            None,
            "Check role_arn, profile_arn, trust_anchor_arn and region",
        ),
    ] {
        let stack = Stack::start(REQUEST_TIMEOUT).await;
        let reply = Reply::Aws {
            status: 403,
            error_type: Some(error_type),
            body: json!({ "message": message }).to_string(),
        };
        let answer = stack.exchange(SignReply::Leaf, vec![reply]).await;
        assert_eq!(answer.body["reason"].as_str(), reason, "{message}");
        let refusal = answer.refusal(502);
        assert!(
            refusal.starts_with(&format!("{error_type}: {check}")),
            "{message}: {refusal}"
        );
        assert!(!refusal.contains(message), "{refusal}");
        assert_eq!(stack.aws_said().as_deref(), Some(message));
    }
}

/// Kills: a log that shows the account, or that loses AWS's message because
/// of an ARN's id.
#[tokio::test]
async fn an_arn_in_awss_message_becomes_its_settings_name() {
    let stack = Stack::start(REQUEST_TIMEOUT).await;
    let setting = |name: &str| stack.fake.settings[name].as_str().unwrap().to_string();
    let message = format!(
        "{} may not take {} with {} as arn:aws:sts::{ACCOUNT}:assumed-role/Deploy1/ffffffffffffffff\
         ffffffffffffffff",
        setting("trust_anchor_arn"),
        setting("role_arn"),
        setting("profile_arn"),
    );
    let reply = Reply::Aws {
        status: 403,
        error_type: Some("AccessDeniedException"),
        body: json!({ "message": message }).to_string(),
    };
    stack.exchange(SignReply::Leaf, vec![reply]).await;
    assert_eq!(
        stack.aws_said().as_deref(),
        Some("trust_anchor_arn may not take role_arn with profile_arn as an ARN")
    );
}

/// Kills: AWS's message, or the broker's, quoted when it holds the signed
/// request, the session token or the exchange token.
#[tokio::test]
async fn a_message_that_quotes_a_secret_is_left_out() {
    // Whatever a crate logs at the lowest level would be in the log.
    let stack = Stack::start(REQUEST_TIMEOUT).await;
    tracing::trace!(target: "some_crate", "the lowest level is kept");
    assert!(log().contains("the lowest level is kept"));

    let refusal = stack
        .exchange(SignReply::Leaf, vec![Reply::AwsQuotesTheRequest])
        .await
        .refusal(502);
    assert!(
        refusal.starts_with("AccessDeniedException: Check "),
        "{refusal}"
    );
    assert_eq!(stack.aws_said(), None);

    let text = format!("a bad broker quotes {}", stack.fake.broker_token);
    let refusal = stack
        .exchange(SignReply::Leaf, vec![Reply::Broker(403, text)])
        .await
        .refusal(502);
    assert_eq!(
        refusal,
        "the broker refused the CreateSession request with 403"
    );
}
