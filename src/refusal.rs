//! Why there is no credential, in words that are safe to log and to answer
//! core with. Core writes at most 300 characters of them to its server's
//! log. They are not on the Run page: that has the status and the error type
//! core itself saw in AWS's answer, and core's own sentence for the
//! [`Reason`], when this plugin can tell one from AWS's message.
//!
//! AWS's message itself goes to this plugin's log only. What AWS or the
//! broker wrote is quoted only when it passes [`quotable`]. An ARN in AWS's
//! message is replaced with the name of the setting that holds it, so the log
//! has no account number.

use serde::Serialize;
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
    Aws {
        text: String,
        /// AWS's message, for this plugin's log only.
        said: Option<String>,
        reason: Option<Reason>,
    },
    /// A fault in this plugin.
    Internal(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Request(m)
            | Refusal::Broker(m)
            | Refusal::Aws { text: m, .. }
            | Refusal::Internal(m) => f.write_str(m),
        }
    }
}

/// One of the reasons core has a sentence for. A Scarab older than the field
/// ignores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    RoleRefused,
    ProfileNotFound,
    /// The trust anchor: AWS's record of Scarab's CA.
    CaRegistrationNotFound,
}

impl Reason {
    /// The reason in the `message` of an `AccessDeniedException`. AWS gives
    /// that type for all three, and only its message tells them apart. `None` for any other
    /// message, and for one AWS has reworded.
    fn of(message: &str) -> Option<Self> {
        let message = message.to_lowercase();
        [
            ("unable to assume role", Reason::RoleRefused),
            ("invalid or empty profile", Reason::ProfileNotFound),
            // Without the rest of "wasn't found": its apostrophe may change.
            (
                "specified trust anchor wasn",
                Reason::CaRegistrationNotFound,
            ),
        ]
        .into_iter()
        .find_map(|(text, reason)| message.contains(text).then_some(reason))
    }

    fn check(self) -> &'static str {
        match self {
            Reason::RoleRefused => {
                "Check that role_arn exists and that its trust policy admits this identity"
            }
            Reason::ProfileNotFound => "Check that profile_arn exists in region",
            Reason::CaRegistrationNotFound => "Check that trust_anchor_arn exists in region",
        }
    }
}

impl Refusal {
    /// A success of AWS's that holds no session this plugin can use.
    pub fn unusable(text: String) -> Self {
        Refusal::Aws {
            text,
            said: None,
            reason: None,
        }
    }

    /// Which of core's reasons this is.
    pub fn reason(&self) -> Option<Reason> {
        match self {
            Refusal::Aws { reason, .. } => *reason,
            _ => None,
        }
    }

    /// AWS's message, for the log.
    pub fn aws_said(&self) -> Option<&str> {
        match self {
            Refusal::Aws { said, .. } => said.as_deref(),
            _ => None,
        }
    }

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
    /// `AccessDeniedException: Check ...`.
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
        let message = field(&["message", "Message"]).map(one_line);
        let reason = message
            .as_deref()
            .filter(|_| named == Some("AccessDeniedException"))
            .and_then(Reason::of);
        text.push_str(match (reason, named) {
            (Some(reason), _) => reason.check(),
            (None, Some("AccessDeniedException")) => {
                "Check that profile_arn and trust_anchor_arn exist in region and are enabled, \
                 that the profile lists role_arn, the role's trust policy, and that the trust \
                 anchor holds Scarab's CA"
            }
            (None, Some("ThrottlingException")) => {
                "AWS limits CreateSession calls per account and region"
            }
            _ if answer.status >= 500 => "AWS could not serve the request",
            _ => "Check role_arn, profile_arn, trust_anchor_arn and region",
        });
        Refusal::Aws {
            text,
            said: message.and_then(|m| quotable(&without_arns(&m, settings), exchange_token)),
            reason,
        }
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
