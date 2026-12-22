//! AWS Signature Version 4 with an X.509 certificate, for the one request
//! this plugin sends: `POST /sessions`, no query, four signed headers.
//!
//! The rules are in AWS's
//! [signing process](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-sign-process.html).
//! That page says the signature is the hex of the `SHA256WithECDSA` output
//! and does not say which encoding of (r, s) it means; AWS's
//! [helper](https://github.com/aws/rolesanywhere-credential-helper) sends the
//! ASN.1 DER one, and so does this module. `tests/signing_vectors.rs`
//! compares both.
//!
//! The signature covers the host, so it is only good at the host the request
//! was signed for. Core says which one that is (`destination`), since the
//! broker, not the plugin, decides where the request goes.

use aws_lc_rs::digest::{digest, SHA256};
use rcgen::SigningKey;
use time::OffsetDateTime;

pub const ALGORITHM: &str = "AWS4-X509-ECDSA-SHA256";
/// Every header the signature covers, sorted.
pub const SIGNED_HEADERS: &str = "content-type;host;x-amz-date;x-amz-x509";
pub const CONTENT_TYPE: &str = "application/json";
/// The request's path, as `manifest.json` declares it.
pub const PATH: &str = "/sessions";
/// The service name in the credential scope.
const SERVICE: &str = "rolesanywhere";

/// What a signature covers.
pub struct SessionRequest<'a> {
    /// `host` or `host:port`, as the request's `Host` header has it.
    pub host: &'a str,
    pub region: &'a str,
    /// [`amz_date`] of the signing time: the `x-amz-date` header.
    pub amz_date: &'a str,
    /// Base64 of the leaf's DER: the `x-amz-x509` header.
    pub certificate: &'a str,
    /// The body's bytes, as sent.
    pub body: &'a [u8],
}

impl SessionRequest<'_> {
    /// `<date>/<region>/rolesanywhere/aws4_request`.
    fn scope(&self) -> String {
        let date = self.amz_date.split('T').next().unwrap_or_default();
        format!("{date}/{}/{SERVICE}/aws4_request", self.region)
    }

    pub fn canonical_request(&self) -> String {
        format!(
            "POST\n{PATH}\n\ncontent-type:{CONTENT_TYPE}\nhost:{}\nx-amz-date:{}\n\
             x-amz-x509:{}\n\n{SIGNED_HEADERS}\n{}",
            self.host,
            self.amz_date,
            self.certificate,
            sha256_hex(self.body)
        )
    }

    pub fn string_to_sign(&self) -> String {
        format!(
            "{ALGORITHM}\n{}\n{}\n{}",
            self.amz_date,
            self.scope(),
            sha256_hex(self.canonical_request().as_bytes())
        )
    }

    /// The `Authorization` header: `serial` is the leaf's serial number in
    /// decimal, `key` the P-256 key the leaf is for.
    pub fn authorization(
        &self,
        serial: &str,
        key: &impl SigningKey,
    ) -> Result<String, rcgen::Error> {
        // DER of (r, s) over the SHA-256 of the message.
        let signature = key.sign(self.string_to_sign().as_bytes())?;
        Ok(format!(
            "{ALGORITHM} Credential={serial}/{}, SignedHeaders={SIGNED_HEADERS}, Signature={}",
            self.scope(),
            hex(&signature)
        ))
    }
}

/// `at` as SigV4 writes a time: `20211103T120000Z`.
pub fn amz_date(at: OffsetDateTime) -> String {
    let at = at.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(digest(&SHA256, bytes).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
