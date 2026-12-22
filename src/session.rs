//! The bodies of AWS's `CreateSession`
//! ([docs](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-create-session.html))
//! and the credential document the Step's AWS SDK reads.
//!
//! No type here that holds a credential implements `Debug`, and no error
//! quotes what was read.

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::settings::Settings;

/// How long the session lasts: AWS's shortest, and the constant
/// `manifest.json` holds the request to. AWS takes the smaller of this and
/// the profile's duration, which is 900 s or more.
pub const DURATION_SECONDS: u32 = 900;
/// The latest expiry taken, from now: [`DURATION_SECONDS`] and five minutes
/// for clocks that differ. A credential that lasts longer is not the one the
/// plugin asked for.
const LATEST_EXPIRY: Duration = Duration::minutes(20);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateSession<'a> {
    duration_seconds: u32,
    profile_arn: &'a str,
    role_arn: &'a str,
    trust_anchor_arn: &'a str,
}

/// The request's body: the fields `manifest.json` declares, no other. The
/// bytes hashed for the signature are the bytes sent.
pub fn request_body(settings: &Settings) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&CreateSession {
        duration_seconds: DURATION_SECONDS,
        profile_arn: &settings.profile_arn,
        role_arn: &settings.role_arn,
        trust_anchor_arn: &settings.trust_anchor_arn,
    })
    .map_err(|_| "the CreateSession body could not be written".to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateSessionAnswer {
    credential_set: Vec<CredentialSetEntry>,
}

#[derive(Deserialize)]
struct CredentialSetEntry {
    credentials: Credentials,
}

/// Read in AWS's spelling, written in the one the SDKs' container
/// credential provider expects.
#[derive(Deserialize, Serialize)]
#[serde(rename_all(deserialize = "camelCase", serialize = "PascalCase"))]
struct Credentials {
    access_key_id: String,
    secret_access_key: String,
    #[serde(rename(deserialize = "sessionToken", serialize = "Token"))]
    session_token: String,
    /// As AWS wrote it: core refuses a document with a string of 16 bytes
    /// or more that AWS's answer did not hold.
    expiration: String,
}

/// A credential document and when the credential expires.
pub struct CredentialDocument {
    pub json: Vec<u8>,
    /// Unix seconds.
    pub expires_at: i64,
}

/// The credential document for the session in `answer`, the body of
/// CreateSession's 201, read at `now`.
pub fn credential_document(
    answer: &[u8],
    now: OffsetDateTime,
) -> Result<CredentialDocument, String> {
    // serde_json's message can quote a value, so it is left out.
    let answer: CreateSessionAnswer = serde_json::from_slice(answer).map_err(|_| {
        "AWS answered CreateSession with a body that holds no `credentialSet` this plugin can read"
            .to_string()
    })?;
    let credentials = answer
        .credential_set
        .into_iter()
        .next()
        .ok_or("AWS answered CreateSession with an empty `credentialSet`")?
        .credentials;
    let expires_at = OffsetDateTime::parse(&credentials.expiration, &Rfc3339)
        .map_err(|_| "AWS answered CreateSession with an `expiration` that is not RFC 3339")?;
    if expires_at > now + LATEST_EXPIRY {
        return Err(
            "AWS answered CreateSession with an `expiration` more than 20 minutes ahead; the              plugin asks for 15. Check the clock of the plugin's node"
                .into(),
        );
    }
    let json = serde_json::to_vec(&credentials)
        .map_err(|_| "the credential document could not be written")?;
    Ok(CredentialDocument {
        json,
        expires_at: expires_at.unix_timestamp(),
    })
}
