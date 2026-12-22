//! Why there is no credential, in words that are safe to log and to answer
//! core with. Core writes at most 300 characters of them to its server's
//! log. They are not on the Run page: that has the status and the error type
//! core itself saw in AWS's answer.
//!
//! What AWS or the broker wrote is quoted only when it passes [`quotable`].
//! An ARN in AWS's message is replaced with the name of the setting that
//! holds it: core would take the id in it for a secret and drop the reason.

use serde_json::Value;

use crate::broker::Answer;
use crate::quote::{one_line, quotable, MAX_OPAQUE_RUN};
use crate::settings::Settings;

/// Why an exchange gave no credential. The text names no credential, key,
/// certificate or signed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The request core sent cannot be served: its settings or its shape.
    Request(String),
    /// The broker could not be reached, or refused.
    Broker(String),
    /// AWS refused, or its answer could not be read.
    Aws(String),
    /// A fault in this plugin.
    Internal(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Request(m) | Refusal::Broker(m) | Refusal::Aws(m) | Refusal::Internal(m) => {
                f.write_str(m)
            }
        }
    }
}

impl Refusal {
    /// The broker's own refusal of `what`, in the exchange that
    /// `exchange_token` is for.
    pub fn from_broker(what: &str, answer: &Answer, exchange_token: &str) -> Self {
        let mut text = format!("the broker refused {what} with {}", answer.status);
        if let Some(why) = quotable(&String::from_utf8_lossy(&answer.body), exchange_token) {
            text.push_str(": ");
            text.push_str(&why);
        }
        Refusal::Broker(text)
    }

    /// AWS's refusal of CreateSession for an identity with `settings`, in the
    /// exchange that `exchange_token` is for:
    /// `AccessDeniedException: <AWS's message>. Check ...`.
    pub fn from_aws(answer: &Answer, settings: &Settings, exchange_token: &str) -> Self {
        let body: Value = serde_json::from_slice(&answer.body).unwrap_or(Value::Null);
        let field = |names: &[&str]| {
            names
                .iter()
                .find_map(|n| body.get(*n))
                .and_then(Value::as_str)
        };
        let named = answer
            .aws_error_type
            .as_deref()
            .and_then(error_type_name)
            .or_else(|| field(&["__type", "code", "Code"]).and_then(error_type_name));
        let mut text = match named {
            Some(name) => format!("{name}: "),
            None => format!("HTTP {} from AWS, with no error type: ", answer.status),
        };
        if let Some(message) = field(&["message", "Message"])
            .and_then(|m| quotable(&without_arns(&one_line(m), settings), exchange_token))
        {
            text.push_str(message.trim_end_matches('.'));
            text.push_str(". ");
        }
        text.push_str(match named {
            Some("AccessDeniedException") => {
                "Check the trust policy of role_arn, that profile_arn lists the role, and that \
                 trust_anchor_arn holds Scarab's CA"
            }
            Some("ResourceNotFoundException") => {
                "Check that profile_arn and trust_anchor_arn exist in region"
            }
            Some("ThrottlingException") => "AWS limits CreateSession calls per account and region",
            _ if answer.status >= 500 => "AWS could not serve the request",
            _ => "Check role_arn, profile_arn, trust_anchor_arn and region",
        });
        Refusal::Aws(text)
    }
}

/// `message` with each ARN of `settings` replaced with its setting's name,
/// and any other with `an ARN`.
fn without_arns(message: &str, settings: &Settings) -> String {
    let mut text = message.to_string();
    for (name, arn) in [
        ("role_arn", &settings.role_arn),
        ("profile_arn", &settings.profile_arn),
        ("trust_anchor_arn", &settings.trust_anchor_arn),
    ] {
        text = text.replace(arn.as_str(), name);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find("arn:") {
        out.push_str(&rest[..at]);
        out.push_str("an ARN");
        let arn = &rest[at..];
        let end = arn
            .find(|c: char| c.is_whitespace() || "\"'`()[]{}<>;".contains(c))
            .unwrap_or(arn.len());
        rest = &arn[end..];
    }
    out.push_str(rest);
    out
}

/// `raw` as an error type name: AWS may put a namespace before it
/// (`com.amazonaws.x#Name`) and a URL after it (`Name:http://...`).
fn error_type_name(raw: &str) -> Option<&str> {
    let name = raw.split(':').next()?;
    let name = name.rsplit('#').next()?.trim();
    (!name.is_empty()
        && name.len() <= MAX_OPAQUE_RUN
        && name.bytes().all(|b| b.is_ascii_alphanumeric()))
    .then_some(name)
}
