//! `manifest.json`, as core reads it.
//!
//! Needs a `scarab-plugin` that knows `exchange.host`, `response_headers` and
//! `error_type_header`: README, "Before the first release".

mod support;

use std::collections::BTreeSet;

use scarab_plugin::{admit_for_mmp, PluginManifest, StepCredentialRegistration, ValueBinding};
use scarab_plugin_aws::settings::Settings;
use scarab_plugin_aws::{broker, session, sigv4};
use serde_json::{Map, Value};
use support::settings;

fn manifest() -> PluginManifest {
    serde_json::from_str(include_str!("../manifest.json")).unwrap()
}

fn object(settings: Value) -> Map<String, Value> {
    match settings {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// Kills: a release that no Org can install.
#[test]
fn core_admits_the_manifest() {
    let manifest = manifest();
    assert_eq!(manifest.validate(), Ok(()));
    assert_eq!(admit_for_mmp(&manifest), Ok(()));
    assert!(manifest.provides_step_credentials());
}

/// The base URL core sends the exchange to for `settings`, or why it refuses
/// them when the identity is saved.
fn destination(
    registration: &StepCredentialRegistration,
    settings: &Map<String, Value>,
) -> Result<String, String> {
    registration
        .check_identity_settings(settings)
        .map_err(|refusal| refusal.reason().to_string())?;
    let bound = registration.exchange.base_url_template().unwrap();
    registration
        .exchange_base_url(&bound, settings)
        .map_err(|refusal| refusal.to_string())
}

/// Kills: a pattern that keeps a customer's own ARNs out, or lets a
/// partition in whose host is under another domain.
#[test]
fn the_settings_admit_the_two_partitions_under_amazonaws_com() {
    let manifest = manifest();
    let registration = manifest.step_credential().unwrap();
    let moved = |region: &str, partition: &str| {
        let text = settings()
            .to_string()
            .replace("us-east-1", region)
            .replace("arn:aws:", &format!("arn:{partition}:"));
        object(serde_json::from_str(&text).unwrap())
    };
    for (region, partition) in [
        ("us-east-1", "aws"),
        ("ap-southeast-7", "aws"),
        ("us-gov-west-1", "aws-us-gov"),
    ] {
        let settings = moved(region, partition);
        assert_eq!(
            destination(registration, &settings).as_deref(),
            Ok(format!("https://rolesanywhere.{region}.amazonaws.com").as_str())
        );
        let ours: Settings = serde_json::from_value(Value::Object(settings)).unwrap();
        assert_eq!(
            ours.check(),
            Ok(()),
            "core admits it and the plugin does not"
        );
    }
    for (region, partition, setting) in [
        ("cn-north-1", "aws-cn", "`"),
        ("cn-north-1", "aws", "`region`"),
        ("us-iso-east-1", "aws", "`region`"),
        ("eusc-de-east-1", "aws", "`region`"),
        ("us-east-1", "aws-cn", "_arn`"),
        ("s3", "aws", "`region`"),
    ] {
        let refusal = destination(registration, &moved(region, partition)).unwrap_err();
        assert!(refusal.contains(setting), "{region} {partition}: {refusal}");
    }

    // An id is a UUID: an alias ARN is refused, and so is a letter past `f`.
    for (name, arn) in [
        ("profile_arn", "arn:aws:rolesanywhere:us-east-1:123456789012:profile/alias/scarab"),
        (
            "trust_anchor_arn",
            "arn:aws:rolesanywhere:us-east-1:123456789012:trust-anchor/66666666-7777-8888-9999-00000000000g",
        ),
    ] {
        let mut settings = object(settings());
        settings.insert(name.into(), arn.into());
        assert!(destination(registration, &settings).is_err(), "{arn}");
    }
}

/// Kills: a rule that names another request than the one the code writes.
#[test]
fn the_exchange_rule_is_the_request_the_plugin_sends() {
    let manifest = manifest();
    let registration = manifest.step_credential().unwrap();
    assert_eq!(registration.exchange.connection, broker::CONNECTION);
    let rules: Vec<_> = registration.exchange.requests.values().collect();
    let [rule] = rules[..] else {
        panic!("{} exchange rules", rules.len());
    };
    assert_eq!(
        (rule.method.as_str(), rule.path.as_str()),
        ("POST", sigv4::PATH)
    );

    let declared: BTreeSet<&str> = rule.headers.keys().map(String::as_str).collect();
    let signed = sigv4::SIGNED_HEADERS.split(';').filter(|h| *h != "host");
    assert_eq!(
        declared,
        signed.chain(["accept", "authorization"]).collect()
    );
    assert_eq!(
        rule.headers["content-type"],
        ValueBinding::Constant(sigv4::CONTENT_TYPE.into())
    );

    let ours: Settings = serde_json::from_value(settings()).unwrap();
    let body: Map<String, Value> =
        serde_json::from_slice(&session::request_body(&ours).unwrap()).unwrap();
    assert_eq!(
        rule.body.keys().collect::<BTreeSet<_>>(),
        body.keys().collect()
    );
    assert_eq!(
        rule.body["durationSeconds"],
        ValueBinding::Constant(session::DURATION_SECONDS.into())
    );

    // The one header the plugin reads the error type from is the one the
    // Run page has it from.
    let error_type = broker::X_AMZN_ERRORTYPE;
    let error_type = error_type.as_str();
    assert_eq!(rule.response_headers, [error_type]);
    assert_eq!(rule.error_type_header.as_deref(), Some(error_type));
}
