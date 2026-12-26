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
//!
//! When a device is reported stolen, this server destroys its halves of that device's notes, and the
//! device's session becomes a `shadow`: it keeps getting ordinary answers, but sees nothing new and
//! can do nothing. Whoever holds it isn't told; the owner is.

use std::time::Instant;

use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use torn_note_split_note::{Offer, ServerBook, SplitError};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::config::Config;
use crate::db::Db;
use crate::limits::{network, Flows, Limits, MINUTE};
use crate::notes::{self, Notes, Purpose, SHAPE};
use crate::{now_ms, random, seal, totp};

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

struct Letting {
    id: String,
    user_id: String,
    state: PasskeyAuthentication,
}

/// How long a new device may wait to be let in, and how many may wait at once.
const JOIN_MS: u64 = 10 * MINUTE;
const MAX_JOINS: i64 = 3;
/// Wrong numbers typed before a waiting device is turned away.
const JOIN_TRIES: i64 = 3;

/// Passkey prompts that may be open at once, per account and per network. An office can share one.
const FLOWS_PER_ACCOUNT: usize = 5;
const FLOWS_PER_NETWORK: usize = 300;

pub struct App {
    db: Db,
    notes: Notes,
    webauthn: Webauthn,
    limits: Limits,
    registering: Flows<Registering>,
    signing_in: Flows<DiscoverableAuthentication>,
    rechecking: Flows<(String, PasskeyAuthentication)>,
    approving: Flows<Approving>,
    letting: Flows<Letting>,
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
            notes: Notes::new(cfg),
            webauthn,
            limits: Limits::default(),
            registering: Flows::default(),
            signing_in: Flows::default(),
            rechecking: Flows::default(),
            approving: Flows::default(),
            letting: Flows::default(),
            totp_key: cfg.subkey("totp"),
            recovery_key: cfg.subkey("recovery"),
        })
    }

    fn limit(&self, client: &Client, what: &str, max: u32) -> Result<()> {
        if self.limits.allow(format!("{what}:{}", network(&client.ip)), max, 15 * MINUTE, now_ms()) {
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
    /// Held by a device that was reported stolen.
    fn shadow(&self) -> bool {
        self.method == "shadow"
    }

    /// Has shown the account's passkey, but no trusted device has let it in.
    fn waiting(&self) -> bool {
        self.method == "new"
    }

    fn fresh(&self) -> bool {
        self.method == "passkey" && now_ms() < self.passkey_at + FRESH_MS
    }

    fn require_passkey(self) -> Result<Self> {
        if self.method == "passkey" || self.shadow() {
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
    if session.expires_at <= now_ms() {
        Err(ApiError::new(401, "session_expired", "Your session ended. Sign in again."))
    } else if session.waiting() {
        Err(ApiError::new(403, "device_not_approved", "Approve this device from one you already trust."))
    } else {
        Ok(session)
    }
}

fn waiting_session(app: &App, client: &Client) -> Result<Session> {
    let session = session_or_renewable(app, client)?;
    if session.waiting() { Ok(session) } else { Err(bad("not_waiting", "This device isn't waiting to be approved.")) }
}

/// A passkey is copied to all of a person's devices by their phone's maker, so whoever steals it there
/// can show it from anywhere. Once an account has a trusted device or recovery codes, a passkey alone
/// no longer opens it: a device must also tear a note, be let in by one that can, or use a code.
///
/// An account with neither has nothing else to ask for, and would otherwise be lost.
fn passkey_is_not_enough(app: &App, user_id: &str) -> Result<bool> {
    let held: bool = app
        .db
        .get(
            "SELECT EXISTS (SELECT 1 FROM books WHERE user_id = ?1 AND revoked = 0 AND expires_at > ?2)
                 OR EXISTS (SELECT 1 FROM recovery_codes WHERE user_id = ?1)",
            (user_id, now_ms() as i64),
        )?
        .unwrap_or(true);
    Ok(held)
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
        "UPDATE sessions SET method = 'passkey', passkey_at = ?2, expires_at = ?3, ends_at = ?4 WHERE token_hash = ?1 AND method != 'shadow'",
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
    client: &Client,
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
    let (owner, max) = match &existing {
        Some(user) => (user.clone(), FLOWS_PER_ACCOUNT),
        None => (network(&client.ip), FLOWS_PER_NETWORK),
    };
    let flow = app
        .registering
        .put(owner, max, Registering { existing, user_id, username: username.into(), state }, now_ms());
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
    begin_registration(app, client, None, Uuid::new_v4(), &username, Vec::new())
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
    let flow = app.signing_in.put(network(&client.ip), FLOWS_PER_NETWORK, state, now_ms());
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
    let waiting = passkey_is_not_enough(app, &user_id)?;
    if !waiting {
        app.db.log(&user_id, "signed_in", &format!("Passkey, {}", client.device))?;
    }
    let session = open_session(app, client, &user_id, if waiting { "new" } else { "passkey" })?;
    Ok(Reply { body: json!({ "ok": true, "waiting": waiting }), session: Some(session) })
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
    let flow = app.rechecking.put(session.user_id.clone(), FLOWS_PER_ACCOUNT, (session.user_id, state), now_ms());
    Ok(json!({ "flow": flow, "options": options }).into())
}

pub fn reauth_finish(app: &App, client: &Client, body: Asserted) -> Result<Reply> {
    let session = session(app, client)?;
    let (user_id, state) = app.rechecking.take(&body.flow, now_ms()).ok_or_else(passkey_failed)?;
    if user_id != session.user_id || session.shadow() {
        return Err(passkey_failed());
    }
    let result = app
        .webauthn
        .finish_passkey_authentication(&body.credential, &state)
        .map_err(|_| passkey_failed())?;
    passkey_used(app, &user_id, &result)?;
    // An authenticator code and a passkey are still not a trusted device.
    if session.method == "totp" && passkey_is_not_enough(app, &user_id)? {
        app.db.run("UPDATE sessions SET method = 'new' WHERE token_hash = ?1", [&session.hash])?;
        return Err(ApiError::new(403, "device_not_approved", "Approve this device from one you already trust."));
    }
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
    begin_registration(app, client, Some(session.user_id), user, &session.username, exclude)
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
        .and_then(|s| seal::open(&app.totp_key, user_id, &s))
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
    let sealed = seal::seal(&app.totp_key, &session.user_id, &secret);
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

/// Destroy this server's halves of a book. Nothing the device holds works after this, and no setting
/// brings it back.
fn destroy_halves(tx: &rusqlite::Transaction<'_>, user_id: &str, book: &str) -> Result<()> {
    tx.execute(
        "UPDATE books SET halves = NULL, revoked = 1 WHERE user_id = ?1 AND c0 = ?2",
        (user_id, book),
    )?;
    Ok(())
}

#[derive(Deserialize)]
pub struct Enroll {
    #[serde(flatten)]
    offer: Offer,
    /// One of the last notes of the device's old book, torn for exactly this new one.
    #[serde(default)]
    note: Option<TornNote>,
}

fn offer_digest(offer: &Offer) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"torn-note-app/v1/book\0");
    h.update(offer.pk_seed);
    offer.half_a.iter().for_each(|half| h.update(half));
    h.finalize().into()
}

/// Open a book for this device, on a recent passkey check or on a note from the book it replaces.
pub fn notes_enroll(app: &App, client: &Client, body: Enroll) -> Result<Reply> {
    let offer = body.offer;
    let session = session(app, client)?;
    let session = match &body.note {
        Some(note) if session.method == "passkey" && session.book.is_some() => {
            spend(app, &session, note, Purpose::Book, notes::session_binding(&session.reference), offer_digest(&offer))?;
            session
        }
        _ => session.require_fresh()?,
    };
    let count: i64 = app
        .db
        .get(
            "SELECT count(*) FROM books WHERE user_id = ?1 AND revoked = 0 AND expires_at > ?2",
            (&session.user_id, now_ms() as i64),
        )?
        .unwrap_or(0);
    // A device replacing its own book does not add to the count.
    if count >= MAX_DEVICES && session.book.is_none() {
        return Err(bad("too_many_devices", "Remove a trusted device before adding another."));
    }
    let (book, answer) = app
        .notes
        .open_book(&offer)
        .ok_or_else(|| bad("invalid_device", "This device could not be set up. Try again."))?;
    let id = hex::encode(book.root());
    let sealed = app.notes.seal(&id, &book);
    let now = now_ms();
    app.db.tx(|tx| {
        if let Some(old) = &session.book {
            destroy_halves(tx, &session.user_id, old)?;
        }
        tx.execute(
            "INSERT INTO books (c0, user_id, device, created_at, expires_at, halves) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            (&id, &session.user_id, &client.device, now as i64, (now + notes::BOOK_MS) as i64, sealed),
        )?;
        tx.execute("UPDATE sessions SET book = ?2 WHERE token_hash = ?1", (&session.hash, &id))?;
        Ok::<_, ApiError>(())
    })?;
    if session.book.is_none() {
        app.db.log(&session.user_id, "device_trusted", &client.device)?;
    }
    Ok(json!(answer).into())
}

#[derive(Deserialize)]
pub struct NoteChallenge {
    purpose: Purpose,
    /// The book the caller is about to tear a note from.
    book: String,
}

/// The nonce to tear a note off for, and the day the book is in.
pub fn notes_challenge(app: &App, client: &Client, body: NoteChallenge) -> Result<Reply> {
    let session = session_or_renewable(app, client)?;
    let created: i64 = app
        .db
        .get("SELECT created_at FROM books WHERE c0 = ?1 AND user_id = ?2", (&body.book, &session.user_id))?
        .ok_or_else(note_refused)?;
    let now = now_ms();
    Ok(json!({
        "nonce": app.notes.challenge(body.purpose, &session.reference, now),
        "epoch": notes::epoch_at(created as u64, now),
        "session_binding_hex": hex::encode(notes::session_binding(&session.reference)),
    })
    .into())
}

#[derive(Deserialize)]
pub struct TornNote {
    book: String,
    nonce: String,
    note_hex: String,
}

fn note_refused() -> ApiError {
    ApiError::new(403, "note_refused", "This device's note was not accepted.")
}

/// Spend a note from a live book on this account, and from this session's own device once the
/// session has one. The half is destroyed in the same transaction that reads it.
fn spend(app: &App, session: &Session, torn: &TornNote, purpose: Purpose, binding: [u8; 32], action: [u8; 32]) -> Result<()> {
    let now = now_ms();
    if session.shadow() {
        app.db.run("UPDATE books SET notes_used = notes_used + 1, last_used_at = ?2 WHERE c0 = ?1", (&session.book, now as i64))?;
        return Ok(());
    }
    if session.book.as_ref().is_some_and(|own| *own != torn.book)
        || !app.notes.challenge_valid(purpose, &session.reference, &torn.nonce, now)
    {
        return Err(note_refused());
    }
    app.db.tx(|tx| {
        let stored: Option<(Option<Vec<u8>>, i64)> = tx
            .query_row(
                "SELECT halves, created_at FROM books WHERE c0 = ?1 AND user_id = ?2 AND revoked = 0 AND expires_at > ?3",
                (&torn.book, &session.user_id, now as i64),
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (sealed, created) = stored.and_then(|(h, c)| Some((h?, c))).ok_or_else(note_refused)?;
        let mut book = app.notes.unseal(&torn.book, &sealed).ok_or_else(ApiError::internal)?;
        let epoch = notes::epoch_at(created as u64, now);
        app.notes.spend(&mut book, epoch, &torn.note_hex, purpose, &torn.nonce, binding, action).map_err(|e| match e {
            SplitError::HalfGone => ApiError::new(403, "note_used", "That note was already used. Try again with a new one."),
            _ => note_refused(),
        })?;
        tx.execute(
            "UPDATE books SET halves = ?2, last_used_at = ?3 WHERE c0 = ?1",
            (&torn.book, app.notes.seal(&torn.book, &book), now as i64),
        )?;
        Ok(())
    })
}

/// Swap an ending passkey session for a new 15 minutes, and replace its cookie.
pub fn session_renew(app: &App, client: &Client, torn: TornNote) -> Result<Reply> {
    let started = Instant::now();
    let session = session_or_renewable(app, client)?.require_passkey()?;
    let spent = spend(app, &session, &torn, Purpose::Renew, notes::session_binding(&session.reference), [0; 32]);
    app.notes.level(started);
    spent?;
    let token = hex::encode(random::<32>());
    let expires = now_ms() + SESSION_MS;
    app.db.run(
        "UPDATE sessions SET token_hash = ?2, ref = ?3, expires_at = min(?4, ends_at), book = coalesce(book, ?5) WHERE token_hash = ?1",
        (&session.hash, token_hash(&token), hex::encode(random::<16>()), expires as i64, &torn.book),
    )?;
    Ok(Reply { body: json!({ "expires_at": expires }), session: Some(NewSession::Set(token)) })
}

/// A device signing in again shows it is a trusted one by tearing a note.
pub fn session_known(app: &App, client: &Client, torn: TornNote) -> Result<Reply> {
    let started = Instant::now();
    let session = waiting_session(app, client)?;
    // Reported stolen: it goes back to being told that everything works.
    let stolen: bool = app
        .db
        .get("SELECT stolen FROM books WHERE c0 = ?1 AND user_id = ?2", (&torn.book, &session.user_id))?
        .unwrap_or(false);
    let spent = if stolen {
        Ok(())
    } else {
        spend(app, &session, &torn, Purpose::Renew, notes::session_binding(&session.reference), [0; 32])
    };
    app.notes.level(started);
    spent?;
    let now = now_ms();
    let token = hex::encode(random::<32>());
    app.db.tx(|tx| {
        tx.execute("DELETE FROM joins WHERE session = ?1", [&session.hash])?;
        tx.execute(
            "UPDATE sessions SET token_hash = ?2, ref = ?3, method = ?4, passkey_at = ?5, expires_at = ?6, ends_at = ?7, book = ?8
             WHERE token_hash = ?1",
            (
                &session.hash,
                token_hash(&token),
                hex::encode(random::<16>()),
                if stolen { "shadow" } else { "passkey" },
                if stolen { 0 } else { now as i64 },
                (now + SESSION_MS) as i64,
                (now + SESSION_MAX_MS) as i64,
                &torn.book,
            ),
        )?;
        Ok::<_, ApiError>(())
    })?;
    if !stolen {
        app.db.log(&session.user_id, "signed_in", &format!("Passkey and note, {}", client.device))?;
    }
    Ok(Reply { body: json!({ "ok": true }), session: Some(NewSession::Set(token)) })
}

/// Give a new device a number to show. Someone holding both devices types it into the trusted one.
pub fn join_start(app: &App, client: &Client, _: Empty) -> Result<Reply> {
    let session = waiting_session(app, client)?;
    let now = now_ms();
    let made = app.db.tx(|tx| {
        tx.execute("DELETE FROM joins WHERE created_at <= ?1", [(now - JOIN_MS) as i64])?;
        let mine: Option<String> =
            tx.query_row("SELECT code FROM joins WHERE session = ?1", [&session.hash], |r| r.get(0)).optional()?;
        if let Some(code) = mine {
            return Ok((code, false));
        }
        let open: i64 =
            tx.query_row("SELECT count(*) FROM joins WHERE user_id = ?1", [&session.user_id], |r| r.get(0))?;
        if open >= MAX_JOINS {
            return Err(too_many());
        }
        let code = format!("{:04}", u32::from_be_bytes(random::<4>()) % 10_000);
        tx.execute(
            "INSERT INTO joins (id, user_id, session, device, code, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            (hex::encode(random::<12>()), &session.user_id, &session.hash, &client.device, &code, now as i64),
        )?;
        Ok((code, true))
    })?;
    if made.1 {
        app.db.log(&session.user_id, "device_waiting", &client.device)?;
    }
    Ok(json!({ "code": made.0 }).into())
}

/// Let this device in with a recovery code, when no trusted device is at hand.
pub fn join_recovery(app: &App, client: &Client, body: Code) -> Result<Reply> {
    let session = waiting_session(app, client)?;
    app.limit(client, "backup", 30)?;
    let key = format!("backup-user:{}", session.username);
    if !app.limits.allow(key.clone(), 5, 15 * MINUTE, now_ms()) {
        return Err(too_many());
    }
    let used = app.db.run(
        "DELETE FROM recovery_codes WHERE hash = ?1 AND user_id = ?2",
        (recovery_hash(app, &session.user_id, &body.code), &session.user_id),
    )?;
    if used == 0 {
        return Err(bad("wrong_code", "That recovery code didn't match."));
    }
    app.limits.clear(&key);
    app.db.log(&session.user_id, "recovery_code_used", &client.device)?;
    app.db.run("DELETE FROM joins WHERE session = ?1", [&session.hash])?;
    mark_fresh(app, &session)?;
    Ok(json!({ "ok": true }).into())
}

struct Join {
    session: Vec<u8>,
    device: String,
    code: String,
}

fn join_named(app: &App, session: &Session, id: &str) -> Result<Join> {
    let gone = || ApiError::new(404, "not_found", "That device is no longer waiting.");
    // A stolen device never learns that another one is waiting, and can't let one in.
    if session.shadow() {
        return Err(gone());
    }
    app.db
        .all(
            "SELECT session, device, code FROM joins WHERE id = ?1 AND user_id = ?2 AND created_at > ?3",
            (id, &session.user_id, (now_ms() - JOIN_MS) as i64),
            |r| Ok(Join { session: r.get(0)?, device: r.get(1)?, code: r.get(2)? }),
        )?
        .pop()
        .ok_or_else(gone)
}

/// New devices waiting to be let in. Their numbers are not included: only the new device shows it.
pub fn joins(app: &App, client: &Client) -> Result<Reply> {
    let session = session(app, client)?;
    let list = if session.method == "passkey" {
        app.db.all(
            "SELECT id, device, created_at FROM joins WHERE user_id = ?1 AND created_at > ?2 ORDER BY created_at",
            (&session.user_id, (now_ms() - JOIN_MS) as i64),
            |r| Ok(json!({ "id": r.get::<_, String>(0)?, "device": r.get::<_, String>(1)?, "created_at": r.get::<_, i64>(2)? })),
        )?
    } else {
        Vec::new()
    };
    Ok(json!({ "joins": list }).into())
}

/// What a trusted device signs to let another in: this request, this device name, this number.
fn join_digest(id: &str, device: &str, code: &str) -> [u8; 32] {
    Sha256::digest(format!("torn-note-app/v1/join\n{id}\n{device}\n{code}")).into()
}

#[derive(Deserialize)]
pub struct JoinId {
    id: String,
}

pub fn join_approve_start(app: &App, client: &Client, body: JoinId) -> Result<Reply> {
    let session = session(app, client)?.require_passkey()?;
    join_named(app, &session, &body.id)?;
    let (options, state) = begin_check(app, &session.user_id)?;
    let flow = app.letting.put(
        session.user_id.clone(),
        FLOWS_PER_ACCOUNT,
        Letting { id: body.id, user_id: session.user_id, state },
        now_ms(),
    );
    Ok(json!({ "flow": flow, "options": options }).into())
}

/// Needs the person's passkey and a note from this device, both over this exact request. The number is
/// not compared here: it is part of what the note signs, so a wrong one makes the note not fit.
pub fn join_approve_finish(app: &App, client: &Client, body: Approved) -> Result<Reply> {
    let session = session(app, client)?.require_passkey()?;
    let flow = app
        .letting
        .take(&body.flow, now_ms())
        .filter(|f| f.user_id == session.user_id)
        .ok_or_else(|| bad("approval_expired", "This approval ran out of time. Start again."))?;
    let join = join_named(app, &session, &flow.id)?;
    let result = app
        .webauthn
        .finish_passkey_authentication(&body.credential, &flow.state)
        .map_err(|_| passkey_failed())?;
    passkey_used(app, &session.user_id, &result)?;
    let response = &body.credential.response;
    let binding = notes::passkey_binding(response.authenticator_data.as_ref(), response.client_data_json.as_ref());
    let digest = join_digest(&flow.id, &join.device, &join.code);
    if let Err(e) = spend(app, &session, &body.note, Purpose::Join, binding, digest) {
        app.db.run("UPDATE joins SET tries = tries + 1 WHERE id = ?1", [&flow.id])?;
        let ended = app.db.run(
            "DELETE FROM sessions WHERE token_hash = (SELECT session FROM joins WHERE id = ?1 AND tries >= ?2)",
            (&flow.id, JOIN_TRIES),
        )?;
        if ended > 0 {
            app.db.log(&session.user_id, "device_refused", &join.device)?;
            return Err(bad("not_waiting", "Too many wrong numbers. That device was turned away."));
        }
        return Err(if e.code == "note_refused" {
            bad("wrong_number", "That isn't the number on the new device. Check it and try again.")
        } else {
            e
        });
    }
    let now = now_ms();
    app.db.tx(|tx| {
        tx.execute("DELETE FROM joins WHERE id = ?1", [&flow.id])?;
        tx.execute(
            "UPDATE sessions SET method = 'passkey', passkey_at = ?2, expires_at = ?3, ends_at = ?4 WHERE token_hash = ?1 AND method = 'new'",
            (&join.session, now as i64, (now + SESSION_MS) as i64, (now + SESSION_MAX_MS) as i64),
        )?;
        Ok::<_, ApiError>(())
    })?;
    app.db.log(&session.user_id, "device_approved", &join.device)?;
    mark_fresh(app, &session)?;
    Ok(json!({ "ok": true }).into())
}

pub fn join_refuse(app: &App, client: &Client, body: JoinId) -> Result<Reply> {
    let session = session(app, client)?.require_passkey()?;
    let join = join_named(app, &session, &body.id)?;
    app.db.run("DELETE FROM sessions WHERE token_hash = ?1 AND method = 'new'", [&join.session])?;
    app.db.log(&session.user_id, "device_refused", &join.device)?;
    Ok(json!({ "ok": true }).into())
}

fn device_named(app: &App, session: &Session, id: &str) -> Result<String> {
    app.db
        .get("SELECT device FROM books WHERE c0 = ?1 AND user_id = ?2 AND revoked = 0", (id, &session.user_id))?
        .ok_or_else(|| ApiError::new(404, "not_found", "That device was already removed."))
}

pub fn device_remove(app: &App, client: &Client, id: &str) -> Result<Reply> {
    let session = session(app, client)?.require_fresh()?;
    let device = device_named(app, &session, id)?;
    app.db.tx(|tx| {
        destroy_halves(tx, &session.user_id, id)?;
        tx.execute("DELETE FROM sessions WHERE book = ?1 AND token_hash != ?2", (id, &session.hash))?;
        tx.execute("UPDATE sessions SET book = NULL WHERE book = ?1", [id])?;
        Ok::<_, ApiError>(())
    })?;
    app.db.log(&session.user_id, "device_removed", &device)?;
    Ok(json!({ "ok": true }).into())
}

/// Report a device stolen. A recovery code is enough, because the stolen device may hold the only
/// passkey, and all this can do is destroy.
pub fn device_stolen(app: &App, client: &Client, id: &str) -> Result<Reply> {
    let session = session(app, client)?;
    let session = if session.method == "recovery" { session } else { session.require_fresh()? };
    if session.book.as_deref() == Some(id) {
        return Err(bad("this_device", "You're using this device. Report it from another one."));
    }
    let device = device_named(app, &session, id)?;
    app.db.tx(|tx| {
        destroy_halves(tx, &session.user_id, id)?;
        tx.execute("UPDATE books SET stolen = 1, notes_used = 0 WHERE c0 = ?1", [id])?;
        tx.execute("UPDATE sessions SET method = 'shadow', passkey_at = 0 WHERE book = ?1", [id])?;
        Ok::<_, ApiError>(())
    })?;
    app.db.forget_old_pages()?;
    app.db.log(&session.user_id, "device_stolen", &device)?;
    Ok(json!({ "ok": true }).into())
}

/// Move every book's window to today: destroy the halves of days gone by, and drop ended books. A
/// device that never comes back would otherwise leave its halves here.
pub fn sweep(app: &App) -> Result<()> {
    let now = now_ms();
    let ids: Vec<String> = app.db.all("SELECT c0 FROM books WHERE halves IS NOT NULL", [], |r| r.get(0))?;
    for id in ids {
        app.db.tx(|tx| {
            let row: Option<(Vec<u8>, i64)> = tx
                .query_row("SELECT halves, created_at FROM books WHERE c0 = ?1 AND halves IS NOT NULL", [&id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let Some((sealed, created)) = row else { return Ok(()) };
            let Some(mut book) = app.notes.unseal(&id, &sealed) else { return Ok(()) };
            if book.move_to(notes::epoch_at(created as u64, now)) {
                tx.execute("UPDATE books SET halves = ?2 WHERE c0 = ?1", (&id, app.notes.seal(&id, &book)))?;
            }
            Ok::<_, ApiError>(())
        })?;
    }
    app.db.run("DELETE FROM books WHERE expires_at <= ?1 OR (revoked = 1 AND stolen = 0)", [now as i64])?;
    app.db.forget_old_pages()?;
    Ok(())
}

/// Notes this device can still use today.
fn notes_left(book: Option<ServerBook>, created_at: i64) -> u32 {
    let epoch = notes::epoch_at(created_at as u64, now_ms());
    book.map_or(0, |mut b| {
        b.move_to(epoch);
        b.halves_left(epoch)
    })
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
    if session.shadow() {
        app.db.run("UPDATE approvals SET status = 'trap' WHERE id = ?1", [&id])?;
    }
    let flow = app
        .approving
        .put(
            session.user_id.clone(),
            FLOWS_PER_ACCOUNT,
            Approving { id: id.clone(), user_id: session.user_id, digest, state },
            now_ms(),
        );
    Ok(json!({ "id": id, "flow": flow, "options": options, "payee": payee, "amount_minor": body.amount_minor, "memo": memo }).into())
}

#[derive(Deserialize)]
pub struct Approved {
    flow: String,
    credential: PublicKeyCredential,
    note: TornNote,
}

/// Needs all three: the person's passkey, the device's half of a note, and this server's half, each
/// over this exact action.
pub fn approval_finish(app: &App, client: &Client, body: Approved) -> Result<Reply> {
    let started = Instant::now();
    let session = session(app, client)?.require_passkey()?;
    let flow = app
        .approving
        .take(&body.flow, now_ms())
        .filter(|f| f.user_id == session.user_id)
        .ok_or_else(|| bad("approval_expired", "This approval ran out of time. Start again."))?;
    let decide = |status: &str| {
        app.db.run(
            "UPDATE approvals SET status = ?2, decided_at = ?3 WHERE id = ?1 AND status IN ('waiting', 'trap')",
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
            let binding =
                notes::passkey_binding(response.authenticator_data.as_ref(), response.client_data_json.as_ref());
            spend(app, &session, &body.note, Purpose::Approve, binding, flow.digest)
        });
    let (kind, status) = match (&checked, session.shadow()) {
        (_, true) => ("stolen_blocked", "blocked"),
        (Ok(()), false) => ("approved", "approved"),
        (Err(_), false) => ("approval_refused", "refused"),
    };
    decide(status)?;
    app.db.log(&session.user_id, kind, &client.device)?;
    if status == "approved" {
        mark_fresh(app, &session)?;
    }
    app.notes.level(started);
    checked?;
    Ok(json!({ "ok": true, "id": flow.id }).into())
}

pub fn approvals(app: &App, client: &Client) -> Result<Reply> {
    let session = session(app, client)?;
    let expired = (now_ms() - APPROVAL_MS) as i64;
    app.db.run("UPDATE approvals SET status = 'expired' WHERE status = 'waiting' AND created_at < ?1", [expired])?;
    // A stolen device sees only what it asked for itself, looking just as it would have. The owner sees
    // that those were blocked.
    let columns = if session.shadow() {
        "CASE status WHEN 'blocked' THEN 'approved' ELSE 'waiting' END FROM approvals WHERE status IN ('trap', 'blocked') AND"
    } else {
        "status FROM approvals WHERE status != 'trap' AND"
    };
    let list = app.db.all(
        &format!("SELECT id, payee, amount_minor, memo, created_at, {columns} user_id = ?1 ORDER BY created_at DESC LIMIT 50"),
        [&session.user_id],
        |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?, "payee": r.get::<_, String>(1)?, "amount_minor": r.get::<_, i64>(2)?,
                "memo": r.get::<_, String>(3)?, "status": r.get::<_, String>(5)?, "created_at": r.get::<_, i64>(4)?,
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
        return Err(if session.method == "passkey" || session.shadow() {
            ApiError::new(401, "session_expired", "Your session ended. Sign in again.")
        } else {
            signed_out()
        });
    }
    if session.shadow() {
        return shadow_me(app, &session);
    }
    if session.waiting() {
        return Ok(json!({
            "username": session.username, "method": "new", "fresh": false, "expires_at": session.expires_at,
            "passkeys": [], "devices": [], "totp": false, "recovery_left": 0,
        })
        .into());
    }
    let user = &session.user_id;
    let passkeys = app.db.all(
        "SELECT id, name, created_at, last_used_at FROM passkeys WHERE user_id = ?1 ORDER BY created_at",
        [user],
        |r| Ok(Listed { id: r.get(0)?, name: r.get(1)?, created_at: r.get(2)?, last_used_at: r.get(3)? }),
    )?;
    let devices = app.db.all(
        "SELECT c0, device, halves, created_at, expires_at, last_used_at FROM books
         WHERE user_id = ?1 AND revoked = 0 AND expires_at > ?2 ORDER BY created_at",
        (user, now_ms() as i64),
        |r| {
            let id: String = r.get(0)?;
            let book = r.get::<_, Option<Vec<u8>>>(2)?.and_then(|sealed| app.notes.unseal(&id, &sealed));
            Ok(json!({
                "current": session.book.as_ref() == Some(&id), "id": id, "name": r.get::<_, String>(1)?,
                "notes_left": notes_left(book, r.get(3)?), "created_at": r.get::<_, i64>(3)?,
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

/// What a stolen device is told about the account: its own name back, and nothing it could learn from.
fn shadow_me(app: &App, session: &Session) -> Result<Reply> {
    let devices = app.db.all(
        "SELECT c0, device, notes_used, created_at, expires_at, last_used_at FROM books WHERE c0 = ?1",
        [&session.book],
        |r| {
            Ok(json!({
                "current": true, "id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?,
                "notes_left": (SHAPE.notes_per_epoch as i64 - r.get::<_, i64>(2)?).max(1), "created_at": r.get::<_, i64>(3)?,
                "expires_at": r.get::<_, i64>(4)?, "last_used_at": r.get::<_, Option<i64>>(5)?,
            }))
        },
    )?;
    let first = devices.first().cloned().unwrap_or_default();
    Ok(json!({
        "username": session.username,
        "method": "passkey",
        "fresh": false,
        "expires_at": session.expires_at,
        "passkeys": [{ "id": &session.reference, "name": first["name"], "created_at": first["created_at"], "last_used_at": first["created_at"] }],
        "devices": devices,
        "totp": true,
        "recovery_left": RECOVERY_CODES,
    })
    .into())
}

pub fn activity(app: &App, client: &Client) -> Result<Reply> {
    let session = session(app, client)?;
    if session.shadow() {
        let at = session.expires_at - SESSION_MS;
        return Ok(json!({ "activity": [{ "at": at, "kind": "signed_in", "detail": client.device }] }).into());
    }
    let list = app.db.all(
        "SELECT at, kind, detail FROM activity WHERE user_id = ?1 ORDER BY id DESC LIMIT 100",
        [&session.user_id],
        |r| Ok(json!({ "at": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "detail": r.get::<_, String>(2)? })),
    )?;
    Ok(json!({ "activity": list }).into())
}

#[derive(Deserialize)]
pub struct Logout {
    /// Also end every other session on the account and stop trusting every other device.
    #[serde(default)]
    everywhere: bool,
    /// Also stop trusting this device.
    #[serde(default)]
    forget: bool,
}

/// Signing out here always works. Everywhere is a change to other devices, so like removing one it
/// needs a live session and a recent passkey check. This device stays trusted unless asked otherwise,
/// so that it can sign in again and let others in.
pub fn logout(app: &App, client: &Client, body: Logout) -> Result<Reply> {
    let caller = if body.everywhere {
        Some(session(app, client)?.require_fresh()?)
    } else {
        match session_or_renewable(app, client) {
            Ok(session) => Some(session),
            // Saying "signed out" while the session lives on would be worse than an error.
            Err(e) if e.status >= 500 => return Err(e),
            Err(_) => None,
        }
    };
    if let Some(session) = caller {
        if body.everywhere && !session.shadow() {
            app.db.tx(|tx| {
                let own = if body.forget { None } else { session.book.as_deref() };
                tx.execute(
                    "UPDATE books SET halves = NULL, revoked = 1 WHERE user_id = ?1 AND c0 IS NOT ?2",
                    (&session.user_id, own),
                )?;
                tx.execute("DELETE FROM sessions WHERE user_id = ?1", [&session.user_id])?;
                Ok::<_, ApiError>(())
            })?;
            app.db.forget_old_pages()?;
            app.db.log(&session.user_id, "signed_out_everywhere", &client.device)?;
        } else {
            app.db.tx(|tx| {
                // The app erases this device's halves when it signs out, so destroy ours too.
                if let Some(book) = session.book.as_ref().filter(|_| body.forget) {
                    destroy_halves(tx, &session.user_id, book)?;
                }
                tx.execute("DELETE FROM sessions WHERE token_hash = ?1", [&session.hash])?;
                Ok::<_, ApiError>(())
            })?;
        }
    }
    Ok(Reply { body: json!({ "ok": true }), session: Some(NewSession::Clear) })
}

pub fn account_remove(app: &App, client: &Client, _: Empty) -> Result<Reply> {
    let session = session(app, client)?.require_fresh()?;
    app.db.run("DELETE FROM users WHERE id = ?1", [&session.user_id])?;
    app.db.forget_old_pages()?;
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
    fn letting_a_device_in_covers_its_request_name_and_number() {
        let base = join_digest("id", "Chrome on Android", "4821");
        for other in [
            join_digest("i", "Chrome on Android", "4821"),
            join_digest("id", "Safari on iPhone", "4821"),
            join_digest("id", "Chrome on Android", "4822"),
        ] {
            assert_ne!(base, other);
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
