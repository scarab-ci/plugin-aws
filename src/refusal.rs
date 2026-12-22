//! Why there is no credential, in words that are safe to log and to answer
//! core with. Core keeps at most 300 characters of them, inside its own
//! sentence that the plugin gave no credential.
//!
//! AWS's answer to a signature it does not accept can hold the canonical
//! request, certificate included. So a text from AWS or the broker is quoted
//! only when it holds nothing that could be a certificate, a signature, a
//! hash or a token ([`quotable`]). Core has the same rule and drops the whole
//! reason, so an ARN in AWS's message is replaced with the name of the
//! setting that holds it.

use serde_json::Value;

use crate::broker::Answer;
use crate::settings::Settings;

/// The longest text quoted from an answer, in characters: it leaves room
/// for the error type and what to check in the 300 core keeps.
const MAX_QUOTED_CHARS: usize = 140;
/// The longest run of characters that is not taken for a secret
/// ([`holds_opaque_run`]). An error type name is held to it too.
const MAX_OPAQUE_RUN: usize = 31;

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
    /// The broker's own refusal of `what`.
    pub fn from_broker(what: &str, answer: &Answer) -> Self {
        let mut text = format!("the broker refused {what} with {}", answer.status);
        if let Some(why) = quotable(&String::from_utf8_lossy(&answer.body)) {
            text.push_str(": ");
            text.push_str(&why);
        }
        Refusal::Broker(text)
    }

    /// AWS's refusal of CreateSession for an identity with `settings`:
    /// `AccessDeniedException: <AWS's message>. Check ...`.
    pub fn from_aws(answer: &Answer, settings: &Settings) -> Self {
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
            .or_else(|| field(&["__type", "code", "Code"]))
            .and_then(error_type_name);
        let mut text = match named {
            Some(name) => format!("{name}: "),
            None => format!("HTTP {} from AWS, with no error type: ", answer.status),
        };
        if let Some(message) =
            field(&["message", "Message"]).and_then(|m| quotable(&without_arns(m, settings)))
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

/// `text` as one line of at most [`MAX_QUOTED_CHARS`], or `None` when it is
/// empty or holds an opaque run anywhere, the part that would be cut off
/// included.
pub fn quotable(text: &str) -> Option<String> {
    if holds_opaque_run(text) {
        return None;
    }
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let line: String = line
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_QUOTED_CHARS)
        .collect();
    (!line.is_empty()).then_some(line)
}

/// Does `text` hold a run longer than [`MAX_OPAQUE_RUN`] that could be a
/// secret, as core judges it: any run of `[A-Za-z0-9+=]`, or one of
/// `[A-Za-z0-9+/=_-]` that mixes upper case, lower case and digits?
fn holds_opaque_run(text: &str) -> bool {
    let narrow = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '=');
    let wide = |c: char| narrow(c) || matches!(c, '/' | '_' | '-');
    let mixed = |run: &str| {
        run.bytes().any(|b| b.is_ascii_uppercase())
            && run.bytes().any(|b| b.is_ascii_lowercase())
            && run.bytes().any(|b| b.is_ascii_digit())
    };
    text.split(|c| !narrow(c))
        .any(|run| run.len() > MAX_OPAQUE_RUN)
        || text
            .split(|c| !wide(c))
            .any(|run| run.len() > MAX_OPAQUE_RUN && mixed(run))
}
