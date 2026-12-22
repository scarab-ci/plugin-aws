//! The plugin on a loopback port, with everything it logs kept. Each test
//! file uses its own part of it.

#![allow(dead_code)]

use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use scarab_plugin_aws::broker::Broker;
use scarab_plugin_aws::Config;
use serde_json::{json, Value};

/// The account of every ARN here: AWS's example account.
pub const ACCOUNT: &str = "123456789012";

/// The plugin's router, and a client of it.
pub struct Plugin {
    url: String,
    http: reqwest::Client,
}

/// What the plugin answered core.
pub struct Answer {
    pub status: u16,
    pub body: Value,
}

impl Plugin {
    pub async fn start(broker_url: &str, broker_token: &str, request_timeout: Duration) -> Self {
        static STARTED: AtomicUsize = AtomicUsize::new(0);
        log();
        let token_file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "broker-token-{}-{}",
            std::process::id(),
            STARTED.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&token_file, format!("{broker_token}\n")).unwrap();
        let cfg = Config {
            broker_url: broker_url.to_string(),
            broker_token_file: token_file,
            port: 0,
        };
        let broker = Broker::new(&cfg, request_timeout).unwrap();
        Self {
            url: serve(scarab_plugin_aws::router(Arc::new(broker))).await,
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
        }
    }

    /// `POST /step-credential`, as core sends it.
    pub async fn ask(&self, request: &Value) -> Answer {
        let response = self
            .http
            .post(format!("{}/step-credential", self.url))
            .json(request)
            .send()
            .await
            .unwrap();
        Answer {
            status: response.status().as_u16(),
            body: response.json().await.unwrap(),
        }
    }
}

impl Answer {
    /// The reason in a refusal with `status`. Core has to be able to log
    /// every one whole, so that is checked here, for each refusal of each test.
    pub fn refusal(&self, status: u16) -> String {
        let text = self.body["error"].as_str().unwrap_or_else(|| {
            panic!("status {} and no `error`", self.status);
        });
        assert_eq!(self.status, status, "{text}");
        assert_core_can_log(text);
        text.to_string()
    }
}

/// Fail when core would drop `text` or cut its end off. Core's rule is
/// private to its server (`PluginWords` in
/// `crates/scarab-server/src/exec/step_credential.rs`), so it is stated here
/// again. No account number either, which is this plugin's own rule.
pub fn assert_core_can_log(text: &str) {
    assert!(text.chars().count() <= 300, "over 300 characters: {text}");
    assert!(!text.contains(ACCOUNT), "names the account: {text}");
    let (mut narrow, mut wide) = (String::new(), String::new());
    for c in text.chars().chain([' ']) {
        let plain = c.is_ascii_alphanumeric() || "+=".contains(c);
        if plain {
            narrow.push(c);
        } else {
            narrow.clear();
        }
        if plain || "/_-".contains(c) {
            wide.push(c);
        } else {
            wide.clear();
        }
        let mixed = wide.contains(|c: char| c.is_ascii_uppercase())
            && wide.contains(|c: char| c.is_ascii_lowercase())
            && wide.contains(|c: char| c.is_ascii_digit());
        assert!(narrow.len() < 32, "core drops `{narrow}`: {text}");
        assert!(wide.len() < 32 || !mixed, "core drops `{wide}`: {text}");
    }
}

/// Serve `router` on a free loopback port: its base URL.
pub async fn serve(router: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    format!("http://{addr}")
}

/// A random value of `len` base64url characters, with an upper case letter,
/// a lower case letter and a digit, as AWS's and Scarab's secrets have.
pub fn secret(len: usize) -> String {
    let mut bytes = vec![0; len];
    aws_lc_rs::rand::fill(&mut bytes).unwrap();
    let mut value = format!("Aa1{}", URL_SAFE_NO_PAD.encode(bytes));
    value.truncate(len);
    value
}

/// An identity's settings that belong together.
pub fn settings() -> Value {
    json!({
        "region": "us-east-1",
        "role_arn": format!("arn:aws:iam::{ACCOUNT}:role/Deploy1"),
        "profile_arn": format!(
            "arn:aws:rolesanywhere:us-east-1:{ACCOUNT}:profile/11111111-2222-3333-4444-555555555555"
        ),
        "trust_anchor_arn": format!(
            "arn:aws:rolesanywhere:us-east-1:{ACCOUNT}:trust-anchor/66666666-7777-8888-9999-aaaaaaaaaaaa"
        ),
    })
}

/// Everything logged in this process so far, at every level and from every
/// crate.
pub fn log() -> String {
    static LOG: OnceLock<Buffer> = OnceLock::new();
    let buffer = LOG.get_or_init(|| {
        let buffer = Buffer::default();
        let writer = buffer.clone();
        tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .init();
        buffer
    });
    let bytes = buffer.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
