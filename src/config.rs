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

#[cfg(test)]
mod tests {
    use super::*;

    fn read(env: &[(&str, &str)]) -> Result<Config, String> {
        Config::from_lookup(|key| {
            env.iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.to_string())
        })
    }

    #[test]
    fn what_is_not_set_has_a_default_and_a_trailing_slash_goes() {
        let cfg = read(&[("SCARAB_BROKER_URL", " http://10.0.0.1:9000/ ")]).unwrap();
        assert_eq!(cfg.broker_url, "http://10.0.0.1:9000");
        assert_eq!(cfg.broker_token_file, PathBuf::from(DEFAULT_TOKEN_FILE));
        assert_eq!(cfg.port, DEFAULT_ENDPOINT_PORT);

        let cfg = read(&[
            ("SCARAB_BROKER_URL", "https://broker"),
            ("SCARAB_BROKER_TOKEN_FILE", "/token"),
            ("SCARAB_ENDPOINT_PORT", "9090"),
        ])
        .unwrap();
        assert_eq!(cfg.broker_token_file, PathBuf::from("/token"));
        assert_eq!(cfg.port, 9090);
    }

    /// Kills: a plugin that starts and cannot be reached or cannot reach the
    /// broker.
    #[test]
    fn a_value_that_cannot_work_is_refused_by_name() {
        let url = ("SCARAB_BROKER_URL", "http://broker");
        for (name, env) in [
            ("SCARAB_BROKER_URL", vec![]),
            ("SCARAB_BROKER_URL", vec![("SCARAB_BROKER_URL", "  ")]),
            (
                "SCARAB_BROKER_URL",
                vec![("SCARAB_BROKER_URL", "broker:9000")],
            ),
            (
                "SCARAB_ENDPOINT_PORT",
                vec![url, ("SCARAB_ENDPOINT_PORT", "0")],
            ),
            (
                "SCARAB_ENDPOINT_PORT",
                vec![url, ("SCARAB_ENDPOINT_PORT", "x")],
            ),
        ] {
            let refusal = read(&env).unwrap_err();
            assert!(refusal.contains(name), "{env:?}: {refusal}");
        }
    }
}
