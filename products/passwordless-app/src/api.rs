//! Account rules. Every function here is one API call.
//!
//! A session is signed in by one of three methods:
//! - `passkey`: full access. Changing security settings also needs a passkey check in the last ten
//!   minutes ("fresh").
//! - `totp`: an authenticator code. Codes can be phished, so this session can look but not change.
//! - `recovery`: a recovery code. It can do one thing: add a new passkey.
//!
//! A session lasts 15 minutes. A device holding a book of notes renews it by spending one, so a
//! copied cookie stops working on its own.

use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::config::Config;
use crate::db::Db;
use crate::limits::{Flows, Limits, MINUTE};
use crate::notes::{self, DeviceKeys, Notes, Purpose};
use crate::{now_ms, random, totp};

const SESSION_MS: u64 = 15 * MINUTE;
pub const SESSION_MAX_MS: u64 = 30 * 24 * 60 * MINUTE;
const FRESH_MS: u64 = 10 * MINUTE;
const APPROVAL_MS: u64 = 5 * MINUTE;
const RECOVERY_CODES: usize = 10;
const MAX_PASSKEYS: i64 = 20;
const MAX_DEVICES: i64 = 20;

#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(status: u16, code: &'static str, message: &str) -> Self {
        Self { status, code, message: message.into() }
    }

    pub fn internal() -> Self {
        Self::new(500, "internal", "Something went wrong on the server. Try again.")
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        eprintln!("database error: {e}");
        Self::internal()
    }
}

type Result<T> = std::result::Result<T, ApiError>;

fn bad(code: &'static str, message: &str) -> ApiError {
    ApiError::new(400, code, message)
}

fn too_many() -> ApiError {
    ApiError::new(429, "too_many_attempts", "Too many attempts. Wait 15 minutes, then try again.")
}

fn passkey_failed() -> ApiError {
    bad("passkey_failed", "That passkey could not be checked. Try again.")
}

/// Who is calling, as far as HTTP can tell.
pub struct Client {
    pub session: Option<String>,
    pub ip: String,
    pub device: String,
}

#[derive(Clone)]
pub enum NewSession {
    Set(String),
    Clear,
}

pub struct Reply {
    pub body: Value,
    pub session: Option<NewSession>,
}

impl From<Value> for Reply {
    fn from(body: Value) -> Self {
        Self { body, session: None }
    }
}

struct Registering {
    /// The signed-in account a passkey is being added to, or `None` for a new account.
    existing: Option<String>,
    user_id: Uuid,
    username: String,
    state: PasskeyRegistration,
}

struct Approving {
    id: String,
    user_id: String,
    digest: [u8; 32],
    state: PasskeyAuthentication,
}

pub struct App {
    db: Db,
    notes: Notes,
    webauthn: Webauthn,
    limits: Limits,
    registering: Flows<Registering>,
    signing_in: Flows<DiscoverableAuthentication>,
    rechecking: Flows<(String, PasskeyAuthentication)>,
    approving: Flows<Approving>,
    totp_key: [u8; 32],
    recovery_key: [u8; 32],
}

impl App {
    pub fn start(cfg: &Config) -> std::result::Result<Self, String> {
        let db = Db::open(&cfg.data_dir.join("app.db")).map_err(|e| format!("cannot open the database: {e}"))?;
        let origin = Url::parse(&cfg.origin.origin().ascii_serialization()).map_err(|e| e.to_string())?;
        let webauthn = WebauthnBuilder::new(&cfg.rp_id, &origin)
            .and_then(|b| b.rp_name("Torn Note").build())
            .map_err(|e| format!("PUBLIC_URL cannot be used for passkeys: {e:?}"))?;
        Ok(Self {
            db,
            notes: Notes::start(cfg),
            webauthn,
            limits: Limits::default(),
            registering: Flows::default(),
            signing_in: Flows::default(),
            rechecking: Flows::default(),
            approving: Flows::default(),
            totp_key: cfg.subkey("totp"),
            recovery_key: cfg.subkey("recovery"),
        })
    }

    fn limit(&self, client: &Client, what: &str, max: u32) -> Result<()> {
        if self.limits.allow(format!("{what}:{}", client.ip), max, 15 * MINUTE, now_ms()) {
            Ok(())
        } else {
            Err(too_many())
        }
    }
}

/// "Chrome on Android" and the like, from a user agent string.
pub fn device_name(ua: &str) -> String {
    let find = |table: &[(&str, &str)]| table.iter().find(|(k, _)| ua.contains(k)).map(|(_, v)| v.to_string());
    let browser = find(&[
        ("Edg", "Edge"),
        ("OPR", "Opera"),
        ("SamsungBrowser", "Samsung Internet"),
        ("Firefox", "Firefox"),
        ("FxiOS", "Firefox"),
        ("CriOS", "Chrome"),
        ("Chrome", "Chrome"),
        ("Safari", "Safari"),
    ]);
    let system = find(&[
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Android"),
        ("Windows", "Windows"),
        ("Mac OS", "Mac"),
        ("CrOS", "ChromeOS"),
        ("Linux", "Linux"),
    ]);
    match (browser, system) {
        (Some(b), Some(s)) => format!("{b} on {s}"),
        (Some(one), None) | (None, Some(one)) => one,
        (None, None) => "Unknown device".into(),
    }
}

// Sessions

struct Session {
    hash: Vec<u8>,
    reference: String,
    user_id: String,
    username: String,
    method: String,
    book: Option<String>,
    passkey_at: u64,
    expires_at: u64,
}

impl Session {
    fn fresh(&self) -> bool {
        self.method == "passkey" && now_ms() < self.passkey_at + FRESH_MS
    }

    fn require_passkey(self) -> Result<Self> {
        if self.method == "passkey" {
            Ok(self)
        } else {
            Err(ApiError::new(403, "passkey_required", "Sign in with a passkey to do this."))
        }
    }

    fn require_fresh(self) -> Result<Self> {
        let session = self.require_passkey()?;
        if session.fresh() {
            Ok(session)
        } else {
            Err(ApiError::new(403, "fresh_passkey_required", "Confirm it's you with your passkey."))
        }
    }
}

fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

fn signed_out() -> ApiError {
    ApiError::new(401, "signed_out", "Sign in to continue.")
}

/// The caller's session, even if it is past its 15 minutes and waiting to be renewed.
fn session_or_renewable(app: &App, client: &Client) -> Result<Session> {
    let token = client.session.as_deref().ok_or_else(signed_out)?;
    app.db
        .all(
            "SELECT s.token_hash, s.ref, s.user_id, u.username, s.method, s.book, s.passkey_at, s.expires_at
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = ?1 AND s.ends_at > ?2",
            (token_hash(token), now_ms() as i64),
            |r| {
                Ok(Session {
                    hash: r.get(0)?,
                    reference: r.get(1)?,
                    user_id: r.get(2)?,
                    username: r.get(3)?,
                    method: r.get(4)?,
                    book: r.get(5)?,
                    passkey_at: r.get::<_, i64>(6)? as u64,
                    expires_at: r.get::<_, i64>(7)? as u64,
                })
            },
        )?
        .pop()
        .ok_or_else(signed_out)
}

fn session(app: &App, client: &Client) -> Result<Session> {
    let session = session_or_renewable(app, client)?;
    if session.expires_at > now_ms() {
        Ok(session)
    } else {
        Err(ApiError::new(401, "session_expired", "Your session ended. Sign in again."))
    }
}

fn open_session(app: &App, client: &Client, user_id: &str, method: &str) -> Result<NewSession> {
    let now = now_ms();
    let token = hex::encode(random::<32>());
    app.db.run("DELETE FROM sessions WHERE ends_at <= ?1", [now as i64])?;
    let ends = if method == "passkey" { now + SESSION_MAX_MS } else { now + SESSION_MS };
    app.db.run(
        "INSERT INTO sessions (token_hash, ref, user_id, method, device, passkey_at, created_at, expires_at, ends_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        (
            token_hash(&token),
            hex::encode(random::<16>()),
            user_id,
            method,
            &client.device,
            if method == "passkey" { now as i64 } else { 0 },
            now as i64,
            (now + SESSION_MS) as i64,
            ends as i64,
        ),
    )?;
    Ok(NewSession::Set(token))
}

fn mark_fresh(app: &App, session: &Session) -> Result<()> {
    let now = now_ms();
    app.db.run(
        "UPDATE sessions SET method = 'passkey', passkey_at = ?2, expires_at = ?3, ends_at = ?4 WHERE token_hash = ?1",
        (&session.hash, now as i64, (now + SESSION_MS) as i64, (now + SESSION_MAX_MS) as i64),
    )?;
    Ok(())
}

// Passkeys

fn load_passkeys(app: &App, user_id: &str) -> Result<Vec<Passkey>> {
    let rows: Vec<String> =
        app.db.all("SELECT credential FROM passkeys WHERE user_id = ?1", [user_id], |r| r.get(0))?;
    Ok(rows.iter().filter_map(|json| serde_json::from_str(json).ok()).collect())
}

fn passkey_id(id: &[u8]) -> String {
    hex::encode(id)
}

/// Record a successful check: usage time, and the authenticator's counter if it keeps one.
fn passkey_used(app: &App, user_id: &str, result: &AuthenticationResult) -> Result<()> {
    let id = passkey_id(result.cred_id().as_ref());
    let stored: Option<String> =
        app.db.get("SELECT credential FROM passkeys WHERE id = ?1 AND user_id = ?2", (&id, user_id))?;
    let mut passkey: Passkey =
        stored.and_then(|s| serde_json::from_str(&s).ok()).ok_or_else(passkey_failed)?;
    passkey.update_credential(result);
    let json = serde_json::to_string(&passkey).map_err(|_| ApiError::internal())?;
    app.db.run(
        "UPDATE passkeys SET credential = ?2, last_used_at = ?3 WHERE id = ?1",
        (&id, json, now_ms() as i64),
    )?;
    Ok(())
}

fn begin_registration(
    app: &App,
    existing: Option<String>,
    user_id: Uuid,
    username: &str,
    exclude: Vec<CredentialID>,
) -> Result<Reply> {
    let (options, state) = app
        .webauthn
        .start_passkey_registration(user_id, username, username, Some(exclude))
        .map_err(|_| ApiError::internal())?;
    let mut options = serde_json::to_value(options).map_err(|_| ApiError::internal())?;
    // Sign-in never asks for a username, so the passkey has to be one the device can list.
    let selection = &mut options["publicKey"]["authenticatorSelection"];
    selection["residentKey"] = json!("required");
    selection["requireResidentKey"] = json!(true);
    let flow = app
        .registering
        .put(Registering { existing, user_id, username: username.into(), state }, now_ms())
        .ok_or_else(too_many)?;
    Ok(json!({ "flow": flow, "options": options }).into())
}

fn save_passkey(
    tx: &rusqlite::Transaction<'_>,
    user_id: &str,
    name: &str,
    passkey: &Passkey,
) -> Result<()> {
    let id = passkey_id(passkey.cred_id().as_ref());
    let taken = tx.query_row("SELECT 1 FROM passkeys WHERE id = ?1", [&id], |_| Ok(())).optional()?;
    if taken.is_some() {
        return Err(bad("passkey_exists", "That passkey is already in use."));
    }
    tx.execute(
        "INSERT INTO passkeys (id, user_id, name, credential, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        (&id, user_id, name, serde_json::to_string(passkey).map_err(|_| ApiError::internal())?, now_ms() as i64),
    )?;
    Ok(())
}

#[derive(Deserialize)]
pub struct Username {
    username: String,
}

fn clean_username(raw: &str) -> Result<String> {
    let name = raw.trim().to_lowercase();
    let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-');
    if (3..=32).contains(&name.len()) && name.chars().all(allowed) {
        Ok(name)
    } else {
        Err(bad("invalid_username", "Use 3 to 32 letters, numbers, dots, dashes or underscores."))
    }
}

fn username_free(app: &App, username: &str) -> Result<()> {
    match app.db.get::<String>("SELECT id FROM users WHERE username = ?1", [username])? {
        None => Ok(()),
        Some(_) => Err(ApiError::new(409, "username_taken", "That username is taken. Try another.")),
    }
}

pub fn register_start(app: &App, client: &Client, body: Username) -> Result<Reply> {
    app.limit(client, "register", 30)?;
    let username = clean_username(&body.username)?;
    username_free(app, &username)?;
    begin_registration(app, None, Uuid::new_v4(), &username, Vec::new())
}

#[derive(Deserialize)]
pub struct Registered {
    flow: String,
    credential: RegisterPublicKeyCredential,
}

fn finish_registration(app: &App, body: &Registered) -> Result<(Registering, Passkey)> {
    let flow = app.registering.take(&body.flow, now_ms()).ok_or_else(passkey_failed)?;
    let passkey = app
        .webauthn
        .finish_passkey_registration(&body.credential, &flow.state)
        .map_err(|_| passkey_failed())?;
    Ok((flow, passkey))
}

pub fn register_finish(app: &App, client: &Client, body: Registered) -> Result<Reply> {
    let (flow, passkey) = finish_registration(app, &body)?;
    if flow.existing.is_some() {
        return Err(passkey_failed());
    }
    let user_id = flow.user_id.to_string();
    username_free(app, &flow.username)?;
    app.db.tx(|tx| {
        tx.execute(
            "INSERT INTO users (id, username, created_at) VALUES (?1, ?2, ?3)",
            (&user_id, &flow.username, now_ms() as i64),
        )?;
        save_passkey(tx, &user_id, &client.device, &passkey)
    })?;
    app.db.log(&user_id, "account_created", &client.device)?;
    let session = open_session(app, client, &user_id, "passkey")?;
    Ok(Reply { body: json!({ "ok": true }), session: Some(session) })
}

#[derive(Deserialize)]
pub struct Empty {}

pub fn login_start(app: &App, client: &Client, _: Empty) -> Result<Reply> {
    app.limit(client, "login", 300)?;
    let (options, state) =
        app.webauthn.start_discoverable_authentication().map_err(|_| ApiError::internal())?;
    let mut options = serde_json::to_value(options).map_err(|_| ApiError::internal())?;
    // Always show the passkey sheet; the library defaults to autofill.
    if let Some(map) = options.as_object_mut() {
        map.remove("mediation");
    }
    let flow = app.signing_in.put(state, now_ms()).ok_or_else(too_many)?;
    Ok(json!({ "flow": flow, "options": options }).into())
}

#[derive(Deserialize)]
pub struct Asserted {
    flow: String,
    credential: PublicKeyCredential,
}

pub fn login_finish(app: &App, client: &Client, body: Asserted) -> Result<Reply> {
    let state = app.signing_in.take(&body.flow, now_ms()).ok_or_else(passkey_failed)?;
    let (user, _) = app
        .webauthn
        .identify_discoverable_authentication(&body.credential)
        .map_err(|_| passkey_failed())?;
    let user_id = user.to_string();
    let used = body.credential.get_credential_id();
    let passkey = load_passkeys(app, &user_id)?
        .into_iter()
        .find(|k| k.cred_id()[..] == *used)
        .ok_or_else(|| bad("unknown_passkey", "No account here uses that passkey. It may have been removed."))?;
    let result = app
        .webauthn
        .finish_discoverable_authentication_v2(&body.credential, state, &passkey)
        .map_err(|_| passkey_failed())?;
    passkey_used(app, &user_id, &result)?;
    app.db.log(&user_id, "signed_in", &format!("Passkey, {}", client.device))?;
    let session = open_session(app, client, &user_id, "passkey")?;
    Ok(Reply { body: json!({ "ok": true }), session: Some(session) })
}

fn begin_check(app: &App, user_id: &str) -> Result<(Value, PasskeyAuthentication)> {
    let keys = load_passkeys(app, user_id)?;
    if keys.is_empty() {
        return Err(bad("no_passkey", "This account has no passkey."));
    }
    let (options, state) =
        app.webauthn.start_passkey_authentication(&keys).map_err(|_| ApiError::internal())?;
    Ok((serde_json::to_value(options).map_err(|_| ApiError::internal())?, state))
}

pub fn reauth_start(app: &App, client: &Client, _: Empty) -> Result<Reply> {
    let session = session(app, client)?;
    let (options, state) = begin_check(app, &session.user_id)?;
    let flow = app.rechecking.put((session.user_id, state), now_ms()).ok_or_else(too_many)?;
    Ok(json!({ "flow": flow, "options": options }).into())
}

pub fn reauth_finish(app: &App, client: &Client, body: Asserted) -> Result<Reply> {
    let session = session(app, client)?;
    let (user_id, state) = app.rechecking.take(&body.flow, now_ms()).ok_or_else(passkey_failed)?;
    if user_id != session.user_id {
        return Err(passkey_failed());
    }
    let result = app
        .webauthn
        .finish_passkey_authentication(&body.credential, &state)
        .map_err(|_| passkey_failed())?;
    passkey_used(app, &user_id, &result)?;
    mark_fresh(app, &session)?;
    Ok(json!({ "ok": true }).into())
}

/// Adding a passkey is the one thing a recovery session may do.
fn may_add_passkey(app: &App, client: &Client) -> Result<Session> {
    let session = session(app, client)?;
    if session.method == "recovery" { Ok(session) } else { session.require_fresh() }
}

pub fn passkey_start(app: &App, client: &Client, _: Empty) -> Result<Reply> {
    let session = may_add_passkey(app, client)?;
    let keys = load_passkeys(app, &session.user_id)?;
    if keys.len() as i64 >= MAX_PASSKEYS {
        return Err(bad("too_many_passkeys", "Remove a passkey before adding another."));
    }
    let exclude = keys.iter().map(|k| k.cred_id().clone()).collect();
    let user = Uuid::parse_str(&session.user_id).map_err(|_| ApiError::internal())?;
    begin_registration(app, Some(session.user_id), user, &session.username, exclude)
}

pub fn passkey_finish(app: &App, client: &Client, body: Registered) -> Result<Reply> {
    let session = may_add_passkey(app, client)?;
    let (flow, passkey) = finish_registration(app, &body)?;
    if flow.existing.as_ref() != Some(&session.user_id) {
        return Err(passkey_failed());
    }
    app.db.tx(|tx| save_passkey(tx, &session.user_id, &client.device, &passkey))?;
    app.db.log(&session.user_id, "passkey_added", &client.device)?;
    mark_fresh(app, &session)?;
    Ok(json!({ "ok": true }).into())
}

pub fn passkey_remove(app: &App, client: &Client, id: &str) -> Result<Reply> {
    let session = session(app, client)?.require_fresh()?;
    let name = app.db.tx(|tx| {
        let count: i64 =
            tx.query_row("SELECT count(*) FROM passkeys WHERE user_id = ?1", [&session.user_id], |r| r.get(0))?;
        let name: Option<String> = tx
            .query_row("SELECT name FROM passkeys WHERE id = ?1 AND user_id = ?2", (id, &session.user_id), |r| r.get(0))
            .optional()?;
        let name = name.ok_or_else(|| ApiError::new(404, "not_found", "That passkey was already removed."))?;
        if count == 1 {
            return Err(bad("last_passkey", "This is your only passkey. Add another before removing it."));
        }
        tx.execute("DELETE FROM passkeys WHERE id = ?1", [id])?;
        Ok(name)
    })?;
    app.db.log(&session.user_id, "passkey_removed", &name)?;
    Ok(json!({ "ok": true }).into())
}

// Backup sign-in

#[derive(Deserialize)]
pub struct BackupCode {
    username: String,
    code: String,
}

fn wrong_code() -> ApiError {
    bad("wrong_code", "That username and code don't match.")
}

/// Same limits and same answer whether or not the account exists.
fn backup_attempt(app: &App, client: &Client, body: &BackupCode) -> Result<(String, Option<String>)> {
    app.limit(client, "backup", 30)?;
    let username = body.username.trim().to_lowercase();
    let key = format!("backup-user:{username}");
    if username.len() > 32 || !app.limits.allow(key.clone(), 5, 15 * MINUTE, now_ms()) {
        return Err(too_many());
    }
    Ok((key, app.db.get("SELECT id FROM users WHERE username = ?1", [&username])?))
}

/// Accept a code once. Returns false if it is wrong or its 30-second step was already used.
fn use_totp(app: &App, user_id: &str, code: &str, confirmed: bool) -> Result<bool> {
    let sealed: Option<Option<Vec<u8>>> = app
        .db
        .get("SELECT totp_secret FROM users WHERE id = ?1 AND totp_confirmed = ?2", (user_id, confirmed))?;
    let step = sealed
        .flatten()
        .and_then(|s| totp::open(&app.totp_key, user_id, &s))
        .and_then(|secret| totp::build(&secret, "account"))
        .and_then(|t| totp::matching_step(&t, code, now_ms()));
    let Some(step) = step else { return Ok(false) };
    let changed = app.db.run(
        "UPDATE users SET totp_last_step = ?2, totp_confirmed = 1 WHERE id = ?1 AND totp_last_step < ?2",
        (user_id, step as i64),
    )?;
    Ok(changed == 1)
}

pub fn backup_totp(app: &App, client: &Client, body: BackupCode) -> Result<Reply> {
    let (key, user) = backup_attempt(app, client, &body)?;
    let user_id = user.ok_or_else(wrong_code)?;
    if !use_totp(app, &user_id, &body.code, true)? {
        return Err(wrong_code());
    }
    app.limits.clear(&key);
    app.db.log(&user_id, "signed_in", &format!("Authenticator code, {}", client.device))?;
    let session = open_session(app, client, &user_id, "totp")?;
    Ok(Reply { body: json!({ "ok": true }), session: Some(session) })
}

fn recovery_hash(app: &App, user_id: &str, code: &str) -> Vec<u8> {
    let clean: String =
        code.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect();
    blake3::keyed_hash(&app.recovery_key, format!("{user_id}:{clean}").as_bytes()).as_bytes().to_vec()
}

pub fn backup_recovery(app: &App, client: &Client, body: BackupCode) -> Result<Reply> {
    let (key, user) = backup_attempt(app, client, &body)?;
    let user_id = user.ok_or_else(wrong_code)?;
    let used = app.db.run(
        "DELETE FROM recovery_codes WHERE hash = ?1 AND user_id = ?2",
        (recovery_hash(app, &user_id, &body.code), &user_id),
    )?;
    if used == 0 {
        return Err(wrong_code());
    }
    app.limits.clear(&key);
    app.db.log(&user_id, "recovery_code_used", &client.device)?;
    let session = open_session(app, client, &user_id, "recovery")?;
    Ok(Reply { body: json!({ "ok": true }), session: Some(session) })
}

pub fn totp_start(app: &App, client: &Client, _: Empty) -> Result<Reply> {
    let session = session(app, client)?.require_fresh()?;
    let secret = random::<20>();
    let sealed = totp::seal(&app.totp_key, &session.user_id, &secret);
    let changed = app.db.run(
        "UPDATE users SET totp_secret = ?2, totp_last_step = 0 WHERE id = ?1 AND totp_confirmed = 0",
        (&session.user_id, sealed),
    )?;
    if changed == 0 {
        return Err(bad("totp_on", "Authenticator codes are already on. Turn them off first."));
    }
    let totp = totp::build(&secret, &session.username).ok_or_else(ApiError::internal)?;
    let uri = totp.to_url().map_err(|_| ApiError::internal())?;
    let qr = qrcode::QrCode::new(uri.as_bytes()).map_err(|_| ApiError::internal())?;
    let svg = qr.render::<qrcode::render::svg::Color>().min_dimensions(240, 240).build();
    Ok(json!({ "secret": totp.secret().to_base32(), "uri": uri, "qr_svg": svg }).into())
}

#[derive(Deserialize)]
pub struct Code {
    code: String,
}

pub fn totp_confirm(app: &App, client: &Client, body: Code) -> Result<Reply> {
    let session = session(app, client)?.require_fresh()?;
    let key = format!("totp-confirm:{}", session.user_id);
    if !app.limits.allow(key, 10, 15 * MINUTE, now_ms()) {
        return Err(too_many());
    }
    if !use_totp(app, &session.user_id, &body.code, false)? {
        return Err(bad("wrong_code", "That code didn't match. Check your phone's clock and try the next one."));
    }
    app.db.log(&session.user_id, "totp_on", "")?;
    Ok(json!({ "ok": true }).into())
}

pub fn totp_remove(app: &App, client: &Client, _: Empty) -> Result<Reply> {
    let session = session(app, client)?.require_fresh()?;
    app.db.run(
        "UPDATE users SET totp_secret = NULL, totp_confirmed = 0, totp_last_step = 0 WHERE id = ?1",
        [&session.user_id],
    )?;
    app.db.log(&session.user_id, "totp_off", "")?;
    Ok(json!({ "ok": true }).into())
}

/// Replace all recovery codes. They are shown once and stored only as hashes.
pub fn recovery_codes(app: &App, client: &Client, _: Empty) -> Result<Reply> {
    // No 0, 1, I or O, which are easy to misread. 32 symbols, so 80 bits per code.
    const SYMBOLS: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let session = session(app, client)?.require_fresh()?;
    let codes: Vec<String> = (0..RECOVERY_CODES)
        .map(|_| {
            let raw: String = random::<16>().iter().map(|b| SYMBOLS[(b % 32) as usize] as char).collect();
            format!("{}-{}-{}-{}", &raw[0..4], &raw[4..8], &raw[8..12], &raw[12..16])
        })
        .collect();
    app.db.tx(|tx| {
        tx.execute("DELETE FROM recovery_codes WHERE user_id = ?1", [&session.user_id])?;
        for code in &codes {
            tx.execute(
                "INSERT INTO recovery_codes (hash, user_id) VALUES (?1, ?2)",
                (recovery_hash(app, &session.user_id, code), &session.user_id),
            )?;
        }
        Ok::<_, ApiError>(())
    })?;
    app.db.log(&session.user_id, "recovery_codes_made", "")?;
    Ok(json!({ "codes": codes }).into())
}

// Notes

pub fn notes_enroll(app: &App, client: &Client, keys: DeviceKeys) -> Result<Reply> {
    let session = session(app, client)?.require_fresh()?;
    let c0 = keys.c0_hex.trim().to_lowercase();
    let known = app.db.get::<i64>("SELECT 1 FROM books WHERE c0 = ?1", [&c0])?.is_some();
    let count: i64 = app
        .db
        .get(
            "SELECT count(*) FROM books WHERE user_id = ?1 AND revoked = 0 AND expires_at > ?2",
            (&session.user_id, now_ms() as i64),
        )?
        .unwrap_or(0);
    if known {
        return Err(bad("invalid_device", "This device could not be set up. Try again."));
    }
    // A device replacing its own used-up book does not add to the count.
    if count >= MAX_DEVICES && session.book.is_none() {
        return Err(bad("too_many_devices", "Remove a trusted device before adding another."));
    }
    let batch_id = format!("book-{}", hex::encode(random::<12>()));
    let credentials = app
        .notes
        .enroll(&DeviceKeys { c0_hex: c0.clone(), ..keys }, &batch_id)
        .ok_or_else(|| bad("invalid_device", "This device could not be set up. Try again."))?;
    let now = now_ms();
    let expires = now + notes::BOOK_TTL.as_millis() as u64;
    app.db.tx(|tx| {
        if let Some(old) = &session.book {
            tx.execute("UPDATE books SET revoked = 1 WHERE c0 = ?1", [old])?;
        }
        tx.execute(
            "INSERT INTO books (c0, user_id, device, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            (&c0, &session.user_id, &client.device, now as i64, expires as i64),
        )?;
        tx.execute("UPDATE sessions SET book = ?2 WHERE token_hash = ?1", (&session.hash, &c0))?;
        Ok::<_, ApiError>(())
    })?;
    if session.book.is_none() {
        app.db.log(&session.user_id, "device_trusted", &client.device)?;
    }
    Ok(json!({
        "batch_id": batch_id,
        "delegation_vc_hex": credentials["delegation_vc_hex"],
        "batch_manifest_vc_hex": credentials["batch_manifest_vc_hex"],
        "pq_enrollment_cert_hex": credentials["pq_enrollment_cert_hex"],
        "notes": notes::BOOK_NOTES,
        "expires_at": expires,
    })
    .into())
}

#[derive(Deserialize)]
pub struct NoteChallenge {
    purpose: Purpose,
    /// Only for approvals. A renewal is bound to the caller's session by the server.
    binding_hex: Option<String>,
}

pub fn notes_challenge(app: &App, client: &Client, body: NoteChallenge) -> Result<Reply> {
    let session = session_or_renewable(app, client)?;
    let binding = match body.purpose {
        Purpose::Renew => notes::renew_binding(&session.reference),
        Purpose::Approve => body
            .binding_hex
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| bad("invalid_binding", "The approval was incomplete. Start again."))?,
    };
    let nonce = app.notes.challenge(body.purpose, &binding).ok_or_else(ApiError::internal)?;
    Ok(json!({ "nonce": nonce, "binding_hex": hex::encode(binding) }).into())
}

/// Spend a note and check that it came from a live book on this account, and from this session's
/// own device once the session has one.
fn spend(app: &App, session: &Session, note: &str, purpose: Purpose, binding: &[u8; 32]) -> Result<String> {
    let refused = || ApiError::new(403, "note_refused", "This device's note was not accepted.");
    let book = app.notes.spend(note, purpose, binding).ok_or_else(refused)?;
    if session.book.as_ref().is_some_and(|own| *own != book) {
        return Err(refused());
    }
    let changed = app.db.run(
        "UPDATE books SET notes_used = notes_used + 1, last_used_at = ?3
         WHERE c0 = ?1 AND user_id = ?2 AND revoked = 0 AND expires_at > ?3",
        (&book, &session.user_id, now_ms() as i64),
    )?;
    if changed == 1 { Ok(book) } else { Err(refused()) }
}

#[derive(Deserialize)]
pub struct Renewal {
    note: String,
}

/// Swap an ending passkey session for a new 15 minutes, and replace its cookie.
pub fn session_renew(app: &App, client: &Client, body: Renewal) -> Result<Reply> {
    let session = session_or_renewable(app, client)?.require_passkey()?;
    let book = spend(app, &session, &body.note, Purpose::Renew, &notes::renew_binding(&session.reference))?;
    let token = hex::encode(random::<32>());
    let expires = now_ms() + SESSION_MS;
    app.db.run(
        "UPDATE sessions SET token_hash = ?2, ref = ?3, expires_at = min(?4, ends_at), book = ?5 WHERE token_hash = ?1",
        (&session.hash, token_hash(&token), hex::encode(random::<16>()), expires as i64, book),
    )?;
    Ok(Reply { body: json!({ "expires_at": expires }), session: Some(NewSession::Set(token)) })
}

pub fn device_remove(app: &App, client: &Client, id: &str) -> Result<Reply> {
    let session = session(app, client)?.require_fresh()?;
    let device: String = app
        .db
        .get("SELECT device FROM books WHERE c0 = ?1 AND user_id = ?2 AND revoked = 0", (id, &session.user_id))?
        .ok_or_else(|| ApiError::new(404, "not_found", "That device was already removed."))?;
    app.db.tx(|tx| {
        tx.execute("UPDATE books SET revoked = 1 WHERE c0 = ?1", [id])?;
        tx.execute("DELETE FROM sessions WHERE book = ?1 AND token_hash != ?2", (id, &session.hash))?;
        tx.execute("UPDATE sessions SET book = NULL WHERE book = ?1", [id])?;
        Ok::<_, ApiError>(())
    })?;
    app.db.log(&session.user_id, "device_removed", &device)?;
    Ok(json!({ "ok": true }).into())
}

// Approvals

#[derive(Deserialize)]
pub struct NewApproval {
    payee: String,
    amount_minor: i64,
    memo: String,
}

/// The browser rebuilds this from what it displayed, so a changed amount cannot be approved.
fn action_digest(id: &str, payee: &str, amount_minor: i64, memo: &str) -> [u8; 32] {
    Sha256::digest(format!("torn-note-app/v1/action\n{id}\n{payee}\n{amount_minor}\n{memo}")).into()
}

pub fn approval_start(app: &App, client: &Client, body: NewApproval) -> Result<Reply> {
    let session = session(app, client)?.require_passkey()?;
    let (payee, memo) = (body.payee.trim(), body.memo.trim());
    let tidy = |s: &str, max: usize| s.chars().count() <= max && !s.chars().any(char::is_control);
    if payee.is_empty() || !tidy(payee, 60) || !tidy(memo, 120) {
        return Err(bad("invalid_payee", "Enter who to pay, up to 60 characters."));
    }
    if !(1..=100_000_000).contains(&body.amount_minor) {
        return Err(bad("invalid_amount", "Enter an amount between 0.01 and 1,000,000."));
    }
    let (options, state) = begin_check(app, &session.user_id)?;
    let id = hex::encode(random::<12>());
    app.db.run(
        "INSERT INTO approvals (id, user_id, payee, amount_minor, memo, status, created_at) VALUES (?1, ?2, ?3, ?4, ?5, 'waiting', ?6)",
        (&id, &session.user_id, payee, body.amount_minor, memo, now_ms() as i64),
    )?;
    let digest = action_digest(&id, payee, body.amount_minor, memo);
    let flow = app
        .approving
        .put(Approving { id: id.clone(), user_id: session.user_id, digest, state }, now_ms())
        .ok_or_else(too_many)?;
    Ok(json!({ "id": id, "flow": flow, "options": options, "payee": payee, "amount_minor": body.amount_minor, "memo": memo }).into())
}

#[derive(Deserialize)]
pub struct Approved {
    flow: String,
    credential: PublicKeyCredential,
    note: String,
}

/// Needs both: a passkey check by the person, and one note from the device, bound to each other and
/// to this exact action.
pub fn approval_finish(app: &App, client: &Client, body: Approved) -> Result<Reply> {
    let session = session(app, client)?.require_passkey()?;
    let flow = app
        .approving
        .take(&body.flow, now_ms())
        .filter(|f| f.user_id == session.user_id)
        .ok_or_else(|| bad("approval_expired", "This approval ran out of time. Start again."))?;
    let decide = |status: &str| {
        app.db.run(
            "UPDATE approvals SET status = ?2, decided_at = ?3 WHERE id = ?1 AND status = 'waiting'",
            (&flow.id, status, now_ms() as i64),
        )
    };
    let checked = app
        .webauthn
        .finish_passkey_authentication(&body.credential, &flow.state)
        .map_err(|_| passkey_failed())
        .and_then(|result| passkey_used(app, &session.user_id, &result))
        .and_then(|()| {
            let response = &body.credential.response;
            let binding = notes::approve_binding(
                response.authenticator_data.as_ref(),
                response.client_data_json.as_ref(),
                &flow.digest,
            );
            spend(app, &session, &body.note, Purpose::Approve, &binding)
        });
    if let Err(e) = checked {
        decide("refused")?;
        app.db.log(&session.user_id, "approval_refused", &client.device)?;
        return Err(e);
    }
    decide("approved")?;
    mark_fresh(app, &session)?;
    app.db.log(&session.user_id, "approved", &client.device)?;
    Ok(json!({ "ok": true, "id": flow.id }).into())
}

pub fn approvals(app: &App, client: &Client) -> Result<Reply> {
    let session = session(app, client)?;
    let expired = (now_ms() - APPROVAL_MS) as i64;
    app.db.run("UPDATE approvals SET status = 'expired' WHERE status = 'waiting' AND created_at < ?1", [expired])?;
    let list = app.db.all(
        "SELECT id, payee, amount_minor, memo, status, created_at FROM approvals WHERE user_id = ?1 ORDER BY created_at DESC LIMIT 50",
        [&session.user_id],
        |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?, "payee": r.get::<_, String>(1)?, "amount_minor": r.get::<_, i64>(2)?,
                "memo": r.get::<_, String>(3)?, "status": r.get::<_, String>(4)?, "created_at": r.get::<_, i64>(5)?,
            }))
        },
    )?;
    Ok(json!({ "approvals": list }).into())
}

// Account

#[derive(Serialize)]
struct Listed {
    id: String,
    name: String,
    created_at: i64,
    last_used_at: Option<i64>,
}

pub fn me(app: &App, client: &Client) -> Result<Reply> {
    let session = session_or_renewable(app, client)?;
    // A device with notes can renew this session; the app needs to know which session to renew.
    if session.expires_at <= now_ms() {
        return Err(if session.method == "passkey" {
            ApiError::new(401, "session_expired", "Your session ended. Sign in again.")
        } else {
            signed_out()
        });
    }
    let user = &session.user_id;
    let passkeys = app.db.all(
        "SELECT id, name, created_at, last_used_at FROM passkeys WHERE user_id = ?1 ORDER BY created_at",
        [user],
        |r| Ok(Listed { id: r.get(0)?, name: r.get(1)?, created_at: r.get(2)?, last_used_at: r.get(3)? }),
    )?;
    let devices = app.db.all(
        "SELECT c0, device, notes_used, created_at, expires_at, last_used_at FROM books
         WHERE user_id = ?1 AND revoked = 0 AND expires_at > ?2 ORDER BY created_at",
        (user, now_ms() as i64),
        |r| {
            let id: String = r.get(0)?;
            Ok(json!({
                "current": session.book.as_ref() == Some(&id), "id": id, "name": r.get::<_, String>(1)?,
                "notes_left": notes::BOOK_NOTES as i64 - r.get::<_, i64>(2)?, "created_at": r.get::<_, i64>(3)?,
                "expires_at": r.get::<_, i64>(4)?, "last_used_at": r.get::<_, Option<i64>>(5)?,
            }))
        },
    )?;
    let totp: bool = app.db.get("SELECT totp_confirmed FROM users WHERE id = ?1", [user])?.unwrap_or(false);
    let recovery_left: i64 =
        app.db.get("SELECT count(*) FROM recovery_codes WHERE user_id = ?1", [user])?.unwrap_or(0);
    Ok(json!({
        "username": session.username,
        "method": session.method,
        "fresh": session.fresh(),
        "expires_at": session.expires_at,
        "passkeys": passkeys,
        "devices": devices,
        "totp": totp,
        "recovery_left": recovery_left,
    })
    .into())
}

pub fn activity(app: &App, client: &Client) -> Result<Reply> {
    let session = session(app, client)?;
    let list = app.db.all(
        "SELECT at, kind, detail FROM activity WHERE user_id = ?1 ORDER BY id DESC LIMIT 100",
        [&session.user_id],
        |r| Ok(json!({ "at": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "detail": r.get::<_, String>(2)? })),
    )?;
    Ok(json!({ "activity": list }).into())
}

#[derive(Deserialize)]
pub struct Logout {
    /// Also end every other session on the account and stop trusting every device.
    #[serde(default)]
    everywhere: bool,
}

pub fn logout(app: &App, client: &Client, body: Logout) -> Result<Reply> {
    if let Ok(session) = session_or_renewable(app, client) {
        if body.everywhere {
            app.db.run("UPDATE books SET revoked = 1 WHERE user_id = ?1", [&session.user_id])?;
            app.db.run("DELETE FROM sessions WHERE user_id = ?1", [&session.user_id])?;
            app.db.log(&session.user_id, "signed_out_everywhere", &client.device)?;
        } else {
            // The app erases this device's notes when it signs out, so stop trusting them too.
            app.db.run("UPDATE books SET revoked = 1 WHERE c0 = ?1", [&session.book])?;
            app.db.run("DELETE FROM sessions WHERE token_hash = ?1", [&session.hash])?;
        }
    }
    Ok(Reply { body: json!({ "ok": true }), session: Some(NewSession::Clear) })
}

pub fn account_remove(app: &App, client: &Client, _: Empty) -> Result<Reply> {
    let session = session(app, client)?.require_fresh()?;
    app.db.run("DELETE FROM users WHERE id = ?1", [&session.user_id])?;
    Ok(Reply { body: json!({ "ok": true }), session: Some(NewSession::Clear) })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn usernames_are_normalised_and_checked() {
        assert_eq!(clean_username(" Ada.Lovelace ").unwrap(), "ada.lovelace");
        for bad in ["ab", "", "has space", "é-accent", "a/b", &"x".repeat(33)] {
            assert!(clean_username(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn devices_get_readable_names() {
        let names: HashMap<&str, &str> = HashMap::from([
            ("Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/140.0 Mobile Safari/537.36", "Chrome on Android"),
            ("Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) Version/26.0 Safari/604.1", "Safari on iPhone"),
            ("Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36 Edg/140.0", "Edge on Windows"),
            ("curl/8", "Unknown device"),
        ]);
        for (ua, name) in names {
            assert_eq!(device_name(ua), name);
        }
    }

    #[test]
    fn any_change_to_an_action_changes_its_digest() {
        let base = action_digest("id", "Ada", 100, "rent");
        for other in [
            action_digest("i", "Ada", 100, "rent"),
            action_digest("id", "Eve", 100, "rent"),
            action_digest("id", "Ada", 101, "rent"),
            action_digest("id", "Ada", 100, ""),
        ] {
            assert_ne!(base, other);
        }
    }
}
