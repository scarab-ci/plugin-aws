//! Requests of core's that the plugin refuses before it asks the broker for
//! anything.

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::Router;
use scarab_plugin_aws::broker::REQUEST_TIMEOUT;
use serde_json::{json, Value};
use support::{log, secret, serve, settings, Plugin, ACCOUNT};

const HOST: &str = "rolesanywhere.us-east-1.amazonaws.com";

/// `settings()` with `name` set to `value`.
fn with(name: &str, value: impl Into<String>) -> Value {
    let mut settings = settings();
    settings[name] = Value::String(value.into());
    settings
}

/// The ARN in setting `name`, with `from` in it replaced.
fn arn(name: &str, from: &str, to: &str) -> String {
    let arn = settings()[name].as_str().unwrap().replace(from, to);
    assert_ne!(settings()[name], arn);
    arn
}

/// Kills: a certificate asked for, or a request signed, for settings that
/// AWS cannot serve together; a refusal that does not say which setting.
#[tokio::test]
async fn settings_that_do_not_belong_together_are_refused_before_any_call() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let broker = serve(Router::new().fallback(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        async { axum::http::StatusCode::IM_A_TEAPOT }
    }))
    .await;
    let broker_token = secret(120);
    let plugin = Plugin::start(&broker, &broker_token, REQUEST_TIMEOUT).await;

    let mut without_region = settings();
    without_region.as_object_mut().unwrap().remove("region");
    let other = "210987654321";
    let rows = [
        ("no destination", settings(), None, "`destination`"),
        (
            "a destination that would add a header",
            settings(),
            Some("aws.example\nx-amz-date:1"),
            "`destination`",
        ),
        (
            "the profile in another region",
            with("profile_arn", arn("profile_arn", "us-east-1", "eu-west-1")),
            Some(HOST),
            "setting `profile_arn` is in region `eu-west-1`",
        ),
        (
            "the trust anchor in another region",
            with(
                "trust_anchor_arn",
                arn("trust_anchor_arn", "us-east-1", "eu-west-1"),
            ),
            Some(HOST),
            "setting `trust_anchor_arn` is in region `eu-west-1`",
        ),
        (
            "the trust anchor in another account",
            with("trust_anchor_arn", arn("trust_anchor_arn", ACCOUNT, other)),
            Some(HOST),
            "settings `profile_arn` and `trust_anchor_arn` are in two AWS accounts",
        ),
        (
            "the role in another partition",
            with("role_arn", arn("role_arn", "arn:aws:", "arn:aws-us-gov:")),
            Some(HOST),
            "setting `role_arn` is in partition `aws-us-gov`",
        ),
        (
            "a region in China",
            with("region", "cn-north-1"),
            Some(HOST),
            "setting `region`: AWS China",
        ),
        (
            "no region",
            without_region,
            Some(HOST),
            "not one this plugin can read",
        ),
    ];
    for (row, settings, destination, expected) in rows {
        let exchange_token = secret(43);
        let mut request = json!({
            "exchange_token": exchange_token,
            "identity": { "id": "ci0", "name": "deploy-aws" },
            "settings": settings,
        });
        if let Some(destination) = destination {
            request["destination"] = destination.into();
        }
        let refusal = plugin.ask(&request).await.refusal(400);
        assert!(refusal.contains(expected), "{row}: {refusal}");
        assert!(!refusal.contains(other), "{row}: {refusal}");
        assert!(!log().contains(&exchange_token), "{row}: token logged");
    }
    assert!(log().contains("aws: no session"));
    assert!(!log().contains(&broker_token));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
