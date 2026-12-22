//! Why there is no credential, in words that are safe to log and to answer
//! core with.
//!
//! AWS's answer to a signature it does not accept can hold the canonical
//! request, certificate included. So a text from AWS or the broker is quoted
//! only when it holds no run of characters long enough to be a certificate,
//! a signature, a hash or a token ([`quotable`]).

use serde_json::Value;

use crate::broker::Answer;

/// The longest text quoted from an answer, in characters.
const MAX_QUOTED_CHARS: usize = 300;
/// The longest run of base64 or hex characters in a quoted text: longer than
/// an account id, a region or one part of a UUID, shorter than a hash.
const MAX_OPAQUE_RUN: usize = 31;
/// The longest error type name AWS is taken to have.
const MAX_ERROR_TYPE_CHARS: usize = 64;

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

    /// The refusal in the broker's answer to CreateSession: AWS's, passed
    /// through, or the broker's own. Nothing in the answer marks which; the
    /// broker's are `text/plain` and AWS's are JSON.
    pub fn from_create_session(answer: &Answer) -> Self {
        if answer.is_plain_text() {
            return Self::from_broker("the CreateSession request", answer);
        }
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
        let kind = match (named, documented_types(answer.status)) {
            (Some(name), _) => format!("{} {name}", answer.status),
            (None, Some(types)) => format!(
                "{} (the error type was not passed on; AWS documents {types} for this status)",
                answer.status
            ),
            (None, None) => format!("{} (the error type was not passed on)", answer.status),
        };
        let mut text = format!("AWS refused CreateSession with {kind}");
        match field(&["message", "Message"])
            .filter(|m| !m.trim().is_empty())
            .map(quotable)
        {
            Some(Some(message)) => {
                text.push_str(": ");
                text.push_str(&message);
            }
            Some(None) => {
                text.push_str("; its message is withheld, since it may hold the signed request")
            }
            None => {}
        }
        Refusal::Aws(text)
    }
}

/// The error types AWS documents for `status`
/// ([common errors](https://docs.aws.amazon.com/rolesanywhere/latest/APIReference/CommonErrors.html)
/// and the ones of the API's own calls). AWS names the type in the
/// `x-amzn-errortype` header, which the broker does not pass on, so the
/// status and the message are often all there is.
fn documented_types(status: u16) -> Option<&'static str> {
    match status {
        400 => Some("ValidationException and ThrottlingException"),
        403 => Some("AccessDeniedException and its signature errors"),
        404 => Some("ResourceNotFoundException"),
        500 => Some("InternalFailure"),
        503 => Some("ServiceUnavailable"),
        _ => None,
    }
}

/// `raw` as an error type name: AWS may put a namespace before it
/// (`com.amazonaws.x#Name`) and a URL after it (`Name:http://...`).
fn error_type_name(raw: &str) -> Option<&str> {
    let name = raw.split(':').next()?;
    let name = name.rsplit('#').next()?.trim();
    (!name.is_empty()
        && name.len() <= MAX_ERROR_TYPE_CHARS
        && name.bytes().all(|b| b.is_ascii_alphanumeric()))
    .then_some(name)
}

/// `text` as one line of at most [`MAX_QUOTED_CHARS`], or `None` when it is
/// empty or holds a run of more than [`MAX_OPAQUE_RUN`] base64 or hex
/// characters anywhere, the part that would be cut off included.
pub fn quotable(text: &str) -> Option<String> {
    let opaque = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '=');
    if text
        .split(|c| !opaque(c))
        .any(|run| run.len() > MAX_OPAQUE_RUN)
    {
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
