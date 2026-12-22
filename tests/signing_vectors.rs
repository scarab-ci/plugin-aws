//! The SigV4 signature, against what AWS publishes.
//!
//! - The canonical request and the `Credential` form are the examples of
//!   <https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-sign-process.html>.
//! - [`HELPER_STRING_TO_SIGN`] and [`HELPER_AUTHORIZATION`] were made with
//!   AWS's own code: `createCanonicalRequest`, `CreateStringToSign` and
//!   `BuildAuthorizationHeader` of `aws_signing_helper/signer.go` in
//!   <https://github.com/aws/rolesanywhere-credential-helper> at commit
//!   de6e086c9c0857e62969c6d7b50be1034c4ede40, unchanged, and Go's
//!   `ecdsa.SignASN1`, which its `FileSystemSigner.Sign` calls. The input was
//!   the request below. The key was made for this and thrown away; the
//!   certificate has the serial number of AWS's example, which needs a
//!   leading zero byte in DER.

use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use base64::Engine;
use scarab_plugin_aws::exchange::serial_of;
use scarab_plugin_aws::session;
use scarab_plugin_aws::settings::Settings;
use scarab_plugin_aws::sigv4::{amz_date, SessionRequest, SIGNED_HEADERS};

const HOST: &str = "rolesanywhere.us-east-1.amazonaws.com";
const REGION: &str = "us-east-1";
/// The docs' example date, 2021-11-03T12:00:00Z.
const AMZ_DATE: &str = "20211103T120000Z";
const SERIAL: &str = "11111222223333344444";

const CERTIFICATE: &str = "MIIBvDCCAWGgAwIBAgIJAJoy/b4KNcS8MAoGCCqGSM49BAMCMDIxDTALBgNVBAoMBGFjbWUxDTALBgNVBAsMBG5vbmUxEjAQBgNVBAMMCWNpZXhhbXBsZTAeFw0yNjEyMjIwOTI1MDFaFw0zNjEyMTkwOTI1MDFaMDIxDTALBgNVBAoMBGFjbWUxDTALBgNVBAsMBG5vbmUxEjAQBgNVBAMMCWNpZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABMEWLohJ/8EXbger1eN4FPaBeqhb2A9HDcRu774zTHbIIbNqMpwWYDfB0uygJfQMS4Qga81L5SGV0ZmB+DRwgVGjYDBeMB0GA1UdDgQWBBRgR1WXFDu2aw5vi4hGmgbBjnPqgTAfBgNVHSMEGDAWgBRgR1WXFDu2aw5vi4hGmgbBjnPqgTAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAKBggqhkjOPQQDAgNJADBGAiEA56wHdnGMsAJV04UDp92KlrTU+a0/WzbhrctR6ad7ewwCIQDaYeklCfYPxMuYoUT8afQCMUbq/ypohXd+NFjTBrP5Aw==";
const BODY: &str = r#"{"durationSeconds":900,"profileArn":"arn:aws:rolesanywhere:us-east-1:123456789012:profile/11111111-2222-3333-4444-555555555555","roleArn":"arn:aws:iam::123456789012:role/deploy","trustAnchorArn":"arn:aws:rolesanywhere:us-east-1:123456789012:trust-anchor/66666666-7777-8888-9999-000000000000"}"#;

const HELPER_STRING_TO_SIGN: &str = "AWS4-X509-ECDSA-SHA256\n20211103T120000Z\n20211103/us-east-1/rolesanywhere/aws4_request\n5c202c168860ad89b4b88248be5af2b813ccf415f9c1d22260eff6e1bac44f67";
const HELPER_AUTHORIZATION: &str = "AWS4-X509-ECDSA-SHA256 Credential=11111222223333344444/20211103/us-east-1/rolesanywhere/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-x509, Signature=3045022075d24aab0bca416bb9e28f0524c0a224c3e357ce0af388a7d4f2ac5c0e61fd2e0221008375f22bb22b38934da35870753d7b572e834e9bad28a9d25065f9adfa886e23";

fn request() -> SessionRequest<'static> {
    SessionRequest {
        host: HOST,
        region: REGION,
        amz_date: AMZ_DATE,
        certificate: CERTIFICATE,
        body: BODY.as_bytes(),
    }
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// Kills: a header or a blank line out of place in the canonical request.
/// The docs' example has the payload hash of an empty body.
#[test]
fn the_canonical_request_is_the_one_in_the_docs() {
    let example = "\
POST
/sessions

content-type:application/json
host:rolesanywhere.us-east-1.amazonaws.com
x-amz-date:20211103T120000Z
x-amz-x509:{base64-encoded DER data}

content-type;host;x-amz-date;x-amz-x509
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let request = SessionRequest {
        certificate: "{base64-encoded DER data}",
        body: b"",
        ..request()
    };
    assert_eq!(request.canonical_request(), example);
}

/// Kills: a string to sign, scope, serial or header form that AWS's helper
/// does not send.
#[test]
fn the_string_to_sign_and_the_header_are_the_ones_the_helper_makes() {
    assert_eq!(request().string_to_sign(), HELPER_STRING_TO_SIGN);
    assert_eq!(serial_of(CERTIFICATE).unwrap(), SERIAL);

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ours = request().authorization(SERIAL, &key).unwrap();
    let unsigned = |header: &str| header.split_once("Signature=").unwrap().0.to_string();
    assert_eq!(unsigned(&ours), unsigned(HELPER_AUTHORIZATION));
    assert!(ours.contains(SIGNED_HEADERS));
}

/// Kills: a signature in another encoding than the helper's (hex of ASN.1
/// DER), or over other bytes. The same check admits the helper's signature
/// and ours, each with its own key.
#[test]
fn the_signature_is_encoded_as_the_helpers_is() {
    let verifies = |public_key: &[u8], authorization: &str| {
        let signature = unhex(authorization.split_once("Signature=").unwrap().1);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_key)
            .verify(request().string_to_sign().as_bytes(), &signature)
            .is_ok()
    };
    let der = base64::engine::general_purpose::STANDARD
        .decode(CERTIFICATE)
        .unwrap();
    let (_, certificate) = x509_parser::parse_x509_certificate(&der).unwrap();
    assert!(verifies(
        &certificate.public_key().subject_public_key.data,
        HELPER_AUTHORIZATION
    ));

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ours = request().authorization(SERIAL, &key).unwrap();
    assert!(verifies(key.public_key_raw(), &ours));
}

/// The bytes the vectors were made for are the bytes the plugin sends.
#[test]
fn the_body_and_the_date_are_the_vectors() {
    let settings = Settings {
        region: REGION.into(),
        role_arn: "arn:aws:iam::123456789012:role/deploy".into(),
        profile_arn: "arn:aws:rolesanywhere:us-east-1:123456789012:profile/\
                      11111111-2222-3333-4444-555555555555"
            .into(),
        trust_anchor_arn: "arn:aws:rolesanywhere:us-east-1:123456789012:trust-anchor/\
                           66666666-7777-8888-9999-000000000000"
            .into(),
    };
    settings.check().unwrap();
    assert_eq!(session::request_body(&settings).unwrap(), BODY.as_bytes());
    let at = time::OffsetDateTime::from_unix_timestamp(1_635_940_800).unwrap();
    assert_eq!(amz_date(at), AMZ_DATE);
}
