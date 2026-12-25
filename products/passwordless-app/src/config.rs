//! Settings from the environment. Only `PUBLIC_URL` and `APP_SECRET` matter in production.

use std::path::PathBuf;

use url::Url;

pub struct Config {
    /// Address people open. Passkeys are bound to its host name for good.
    pub origin: Url,
    pub rp_id: String,
    pub port: u16,
    pub data_dir: PathBuf,
    pub web_dir: PathBuf,
    /// Take the client address from the last `X-Forwarded-For` entry, set by one trusted proxy.
    pub trust_proxy: bool,
    secret: [u8; 32],
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        Self::load(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty()))
    }

    pub fn load(env: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let port = env("PORT").map_or(Ok(8080), |p| p.parse()).map_err(|_| "PORT must be a number")?;
        let raw = env("PUBLIC_URL")
            .or_else(|| env("RENDER_EXTERNAL_URL"))
            .unwrap_or_else(|| format!("http://localhost:{port}"));
        let origin = Url::parse(&raw).map_err(|e| format!("PUBLIC_URL is not a valid address: {e}"))?;
        let host = origin.host_str().ok_or("PUBLIC_URL needs a host name")?.to_string();
        let local = host == "localhost";
        if origin.scheme() != "https" && !local {
            return Err("PUBLIC_URL must start with https:// (browsers only allow passkeys there)".into());
        }
        if matches!(origin.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))) {
            return Err("PUBLIC_URL must use a host name: passkeys do not work with IP addresses".into());
        }

        let data_dir = PathBuf::from(env("DATA_DIR").unwrap_or_else(|| "data".into()));
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| format!("cannot create DATA_DIR {}: {e}", data_dir.display()))?;
        let secret = match env("APP_SECRET") {
            Some(s) if s.trim().len() >= 32 => s.trim().to_string(),
            Some(_) => return Err("APP_SECRET must be at least 32 characters".into()),
            None if local => local_secret(&data_dir)?,
            None => return Err("APP_SECRET is required (try: openssl rand -base64 32)".into()),
        };

        Ok(Self {
            origin,
            rp_id: host,
            port,
            data_dir,
            web_dir: PathBuf::from(env("WEB_DIR").unwrap_or_else(|| "site/dist".into())),
            trust_proxy: env("TRUST_PROXY").is_some_and(|v| v == "1" || v == "true")
                || env("RENDER_EXTERNAL_URL").is_some(),
            secret: blake3::derive_key("torn-note-app/v1/app-secret", secret.as_bytes()),
        })
    }

    /// Independent key for one purpose, so no two subsystems share key material.
    pub fn subkey(&self, purpose: &str) -> [u8; 32] {
        *blake3::keyed_hash(&self.secret, purpose.as_bytes()).as_bytes()
    }

    pub fn secure_cookies(&self) -> bool {
        self.origin.scheme() == "https"
    }
}

/// On localhost, make a secret once and keep it, so restarts do not sign everyone out.
fn local_secret(data_dir: &std::path::Path) -> Result<String, String> {
    let path = data_dir.join("app-secret");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        if existing.len() >= 32 {
            return Ok(existing);
        }
    }
    let fresh = hex::encode(crate::random::<32>());
    std::fs::write(&path, &fresh).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(fresh)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(vars: &[(&str, &str)]) -> Result<Config, String> {
        let dir = std::env::temp_dir().join("torn-note-app-config");
        Config::load(|k| match k {
            "DATA_DIR" => Some(dir.to_string_lossy().into_owned()),
            _ => vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string()),
        })
    }

    #[test]
    fn refuses_unsafe_production_settings() {
        let secret = "x".repeat(32);
        let https = ("PUBLIC_URL", "https://id.example.com");
        assert!(load(&[https]).is_err(), "missing secret");
        assert!(load(&[https, ("APP_SECRET", "short")]).is_err());
        assert!(load(&[("PUBLIC_URL", "http://id.example.com"), ("APP_SECRET", &secret)]).is_err());
        assert!(load(&[("PUBLIC_URL", "https://10.0.0.1"), ("APP_SECRET", &secret)]).is_err());
        let ok = load(&[https, ("APP_SECRET", &secret)]).unwrap();
        assert_eq!(ok.rp_id, "id.example.com");
        assert!(ok.secure_cookies());
        assert_ne!(ok.subkey("a"), ok.subkey("b"));
    }

    #[test]
    fn localhost_needs_no_settings_and_keeps_its_secret() {
        let (a, b) = (load(&[]).unwrap(), load(&[]).unwrap());
        assert_eq!(a.rp_id, "localhost");
        assert_eq!(a.subkey("x"), b.subkey("x"));
    }
}
