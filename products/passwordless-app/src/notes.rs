//! The embedded Torn Note server: enrolls a device's book of notes and spends notes from it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use torn_note_adapter::codec::parse_form_urlencoded;
use torn_note_adapter::http::HttpRequest;
use torn_note_server::{launch_server, ServerBootstrapSecrets, TornNoteServer};

use crate::config::Config;

/// Notes in one book, and how long the book lasts.
pub const BOOK_NOTES: u32 = 256;
pub const BOOK_TTL: Duration = Duration::from_secs(30 * 24 * 3600);

/// What a note is spent on. A note minted for one purpose is refused for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    Renew,
    Approve,
}

impl Purpose {
    fn audience(self) -> &'static str {
        match self {
            Purpose::Renew => "app:renew",
            Purpose::Approve => "app:approve",
        }
    }
}

/// Binds a renewal note to one session.
pub fn renew_binding(session_ref: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"torn-note-app/v1/renew\0");
    h.update(session_ref.as_bytes());
    h.finalize().into()
}

/// Binds an approval note to the exact passkey assertion and the exact action shown.
pub fn approve_binding(auth_data: &[u8], client_data: &[u8], action_digest: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"torn-note-app/v1/approve\0");
    h.update(Sha256::digest(auth_data));
    h.update(Sha256::digest(client_data));
    h.update(action_digest);
    h.finalize().into()
}

#[derive(Deserialize)]
pub struct DeviceKeys {
    pub c0_hex: String,
    pub holder_pk_hex: String,
    pub holder_pq_pk_hex: String,
    pub hw_gate_pk_hex: String,
}

/// All calls block for tens of milliseconds, so run them on a blocking thread.
#[derive(Clone)]
pub struct Notes {
    server: Arc<TornNoteServer>,
    admin_token: Arc<str>,
    rp_secret: Arc<str>,
}

impl Notes {
    pub fn start(cfg: &Config) -> Self {
        let admin_token = hex::encode(cfg.subkey("notes/admin"));
        let rp_secret = hex::encode(cfg.subkey("notes/rp"));
        let secrets = ServerBootstrapSecrets {
            admin_token: admin_token.clone(),
            rp_secret: rp_secret.clone(),
            k_trap: cfg.subkey("notes/k-trap"),
            master_seed: cfg.subkey("notes/master"),
            challenge_secret: cfg.subkey("notes/challenge"),
            mesh_auth_key: cfg.subkey("notes/mesh"),
            // Unused: every device is checked against the key certified at its enrollment.
            hw_gate_pk: ed25519_basepoint(),
            wal_dir: Some(cfg.data_dir.join("notes")),
            mesh_peers: Vec::new(),
            mesh_headless_srv: None,
            cluster_size: None,
            enrollment_ttl: BOOK_TTL,
            padder_floor_us: 0,
            // Outcomes are only visible to the signed-in owner, so there is no timing to hide.
            disable_padder: true,
            max_concurrent_requests: 1,
            is_dev_ephemeral: false,
        };
        Self {
            server: launch_server(&secrets, "embedded"),
            admin_token: admin_token.into(),
            rp_secret: rp_secret.into(),
        }
    }

    fn call(&self, path: &str, content_type: &str, auth: Option<&str>, body: Vec<u8>) -> Option<Value> {
        let mut headers = BTreeMap::from([("content-type".to_string(), content_type.to_string())]);
        if let Some(token) = auth {
            headers.insert("authorization".into(), format!("Bearer {token}"));
        }
        let request = HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            headers,
            body,
        };
        let response = self.server.handle_http_request(&request, crate::now_ms());
        (response.status == 200).then(|| serde_json::from_slice(&response.body).ok()).flatten()
    }

    /// Certify a device's keys. Returns the credentials it needs to spend notes, or `None` if the
    /// keys are malformed.
    pub fn enroll(&self, keys: &DeviceKeys, batch_id: &str) -> Option<Value> {
        let body = json!({
            "c0_hex": keys.c0_hex,
            "holder_pk_hex": keys.holder_pk_hex,
            "holder_pq_pk_hex": keys.holder_pq_pk_hex,
            "hw_gate_pk_hex": keys.hw_gate_pk_hex,
            "max_k": BOOK_NOTES,
            "batch_id": batch_id,
        });
        self.call("/admin/v1/enroll", "application/json", Some(&self.admin_token), body.to_string().into())
    }

    pub fn challenge(&self, purpose: Purpose, binding: &[u8; 32]) -> Option<String> {
        let body = json!({ "aud": purpose.audience(), "channel_binding": hex::encode(binding) });
        self.call("/v1/auth/challenge", "application/json", None, body.to_string().into())?
            .get("nonce")?
            .as_str()
            .map(str::to_string)
    }

    /// Spend a note that must have been minted for exactly this purpose and binding.
    /// Returns the book it came from (`C_0`, hex).
    pub fn spend(&self, note: &str, purpose: Purpose, binding: &[u8; 32]) -> Option<String> {
        // Checked before spending, so a note sent to the wrong place is not used up.
        let form = parse_form_urlencoded(note.as_bytes()).ok()?;
        if form.get("audience")? != purpose.audience()
            || *form.get("channel_binding")? != hex::encode(binding)
        {
            return None;
        }
        let token = self.call(
            "/v1/oauth/token",
            "application/x-www-form-urlencoded",
            None,
            note.as_bytes().to_vec(),
        )?;
        let claims = self.call(
            "/v1/oauth/introspect",
            "application/json",
            Some(&self.rp_secret),
            json!({ "token": token.get("access_token")? }).to_string().into(),
        )?;
        if claims.get("active")? != true || claims.get("aud")?.as_str()? != purpose.audience() {
            return None;
        }
        claims.get("sub")?.as_str()?.strip_prefix("urn:torn-note:c0:").map(str::to_string)
    }
}

/// A valid Ed25519 point for a field this embedding never consults.
fn ed25519_basepoint() -> [u8; 32] {
    let mut y = [0x66; 32];
    y[0] = 0x58;
    y
}
