//! The plugin's configuration, from the environment core sets on its Pod.
//!
//! - `SCARAB_BROKER_URL`: the broker, by IP (a plugin has no DNS).
//! - `SCARAB_BROKER_TOKEN_FILE`: the projected `scarab-broker` token, which
//!   proves the installation.
//! - `SCARAB_ENDPOINT_PORT`: the port core asks for step credentials on.

use std::path::PathBuf;

/// The port when the environment does not say.
pub const DEFAULT_ENDPOINT_PORT: u16 = 8080;

/// Where the kubelet projects the broker token when the environment does not
/// say.
pub const DEFAULT_TOKEN_FILE: &str = "/var/run/secrets/scarab/broker/token";

#[derive(Debug, Clone)]
pub struct Config {
    pub broker_url: String,
    pub broker_token_file: PathBuf,
    pub port: u16,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let set = |k: &str| {
            get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let broker_url = set("SCARAB_BROKER_URL").ok_or("SCARAB_BROKER_URL is not set")?;
        let lower = broker_url.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            return Err(format!(
                "SCARAB_BROKER_URL must be an http(s) URL, got {broker_url:?}"
            ));
        }
        let broker_token_file =
            set("SCARAB_BROKER_TOKEN_FILE").unwrap_or_else(|| DEFAULT_TOKEN_FILE.into());
        let port = match set("SCARAB_ENDPOINT_PORT") {
            None => DEFAULT_ENDPOINT_PORT,
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("SCARAB_ENDPOINT_PORT must be a port, got {p:?}"))?,
        };
        Ok(Self {
            broker_url: broker_url.trim_end_matches('/').to_string(),
            broker_token_file: PathBuf::from(broker_token_file),
            port,
        })
    }
}
