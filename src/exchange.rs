//! One exchange (ADR-0090): core asks for a Step's credential; the plugin
//! makes a key, has core sign a certificate for it, trades the certificate
//! for an AWS session, and returns the credential document.
//!
//! The key lives in this process's memory for the length of the exchange and
//! is never sent. Each exchange makes a new one.

use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::time::Instant;
use zeroize::Zeroize;

use crate::broker::Broker;
use crate::refusal::Refusal;
use crate::settings::Settings;
use crate::{session, sigv4};

/// A first CreateSession that failed within this time is sent once more:
/// this, the pause and `broker::REQUEST_TIMEOUT` fit in the 15 s core waits
/// for a refresh. Core tries a slower one again itself.
const RETRY_WITHIN: Duration = Duration::from_secs(4);
const RETRY_PAUSE: Duration = Duration::from_millis(500);

/// What core sends at `POST /step-credential`. No `Debug`: it holds the
/// exchange token.
#[derive(Deserialize)]
pub struct StepCredentialRequest {
    /// The single-use token for the sign call and the forwarded request.
    pub exchange_token: String,
    pub identity: Identity,
    pub settings: Settings,
    /// The host the broker sends the request to, which the signature
    /// covers. Core sends it because the manifest declares `exchange.host`.
    pub destination: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Identity {
    pub id: String,
    pub name: String,
}

/// What the plugin answers.
#[derive(Serialize)]
pub struct StepCredentialAnswer {
    /// Base64 of the document the Step's AWS SDK reads.
    pub credential_document: String,
    /// Unix seconds.
    pub expires_at: i64,
}

pub async fn exchange(
    broker: &Broker,
    request: &StepCredentialRequest,
) -> Result<StepCredentialAnswer, Refusal> {
    let settings = &request.settings;
    settings.check().map_err(Refusal::Request)?;
    let host = request.destination.as_deref().ok_or_else(|| {
        Refusal::Request(
            "Scarab named no `destination` host to sign for; this plugin needs a Scarab release \
             whose manifests have `exchange.host`"
                .into(),
        )
    })?;

    if !is_host(host) {
        return Err(Refusal::Request(
            "the `destination` Scarab named is not a host this plugin can sign for".into(),
        ));
    }

    let key = KeyPair::generate()?;
    let leaf = broker.sign(&request.exchange_token, &key.csr()?).await?;
    let serial = serial_of(&leaf.certificate)?;
    let body = session::request_body(settings).map_err(Refusal::Internal)?;
    let amz_date = sigv4::amz_date(OffsetDateTime::now_utc());
    let signed = sigv4::SessionRequest {
        host,
        region: &settings.region,
        amz_date: &amz_date,
        certificate: &leaf.certificate,
        body: &body,
    };
    let authorization = signed
        .authorization(&serial, &key.0)
        .map_err(|_| Refusal::Internal("the request could not be signed".into()))?;
    // Signed: nothing below needs the key.
    drop(key);

    let started = Instant::now();
    let mut answer = broker
        .create_session(&request.exchange_token, &signed, &authorization)
        .await;
    if worth_a_retry(&answer) && started.elapsed() < RETRY_WITHIN {
        tokio::time::sleep(RETRY_PAUSE).await;
        // The signature is good for minutes, so the same request goes again.
        answer = broker
            .create_session(&request.exchange_token, &signed, &authorization)
            .await;
    }
    let answer = answer?;
    if !answer.from_aws {
        return Err(Refusal::from_broker(
            "the CreateSession request",
            &answer,
            &request.exchange_token,
        ));
    }
    if answer.status != 201 {
        return Err(Refusal::from_aws(
            &answer,
            settings,
            &request.exchange_token,
        ));
    }
    let document = session::credential_document(&answer.body, OffsetDateTime::now_utc())
        .map_err(Refusal::unusable)?;
    Ok(StepCredentialAnswer {
        credential_document: STANDARD.encode(&document.json),
        expires_at: document.expires_at,
    })
}

/// Is `destination` a DNS name or an IPv4 address, with or without a port?
/// It goes into the canonical request, where a line break would start
/// another header.
fn is_host(destination: &str) -> bool {
    let (host, port) = match destination.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (destination, None),
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && port.is_none_or(|p| p.parse::<u16>().is_ok())
}

/// A failure that may pass: no connection to the broker, or a 5xx.
fn worth_a_retry(answer: &Result<crate::broker::Answer, Refusal>) -> bool {
    match answer {
        Ok(answer) => matches!(answer.status, 500 | 502 | 503),
        Err(refusal) => matches!(refusal, Refusal::Broker(_)),
    }
}

/// A P-256 key for one exchange, wiped from memory when it is dropped: the
/// encoded copy `rcgen` keeps here, the key itself by AWS-LC.
struct KeyPair(rcgen::KeyPair);

impl KeyPair {
    fn generate() -> Result<Self, Refusal> {
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map(Self)
            .map_err(|_| Refusal::Internal("no P-256 key could be made".into()))
    }

    /// A CSR that proves the plugin holds the key. Its subject is left
    /// empty: core sets the leaf's.
    fn csr(&self) -> Result<Vec<u8>, Refusal> {
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .serialize_request(&self.0)
            .map(|csr| csr.der().to_vec())
            .map_err(|_| Refusal::Internal("the certificate request could not be written".into()))
    }
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The serial number of the certificate `leaf` (base64 of its DER), in
/// decimal, as the `Credential` part of the `Authorization` header has it.
pub fn serial_of(leaf: &str) -> Result<String, Refusal> {
    let unreadable = || Refusal::Broker("the leaf the broker signed cannot be read".into());
    let der = STANDARD.decode(leaf).map_err(|_| unreadable())?;
    let (_, certificate) = x509_parser::parse_x509_certificate(&der).map_err(|_| unreadable())?;
    Ok(certificate.tbs_certificate.serial.to_string())
}
