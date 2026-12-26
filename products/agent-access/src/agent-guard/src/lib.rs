use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey, B32};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use torn_note_klein_edge::{KleinEdgeEngine, KleinTransitionOutput, Orientation};
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::{batch_lifetime_note_spend_key, NullifierRegistry};
use torn_note_nullifier_registry::surgical_decoy::{LeafAddress, SurgicalDecoyTable};
use torn_note_vc_envelope::hash_native::{
    derive_hash_native_action_digest, derive_hash_native_nullifier, verify_hash_native_spend,
    HashNativeSpendProof,
};

use crate::hash_native_inner::HashNativeVerifyError;

pub mod hash_native_inner {
    use thiserror::Error;

    #[derive(Debug, Error)]
    pub enum HashNativeVerifyError {
        #[error("{0}")]
        Failed(String),
    }
}

const MCP_TX_DOMAIN: &[u8] = b"TORN-MCP/tx-digest/v1\0";
const MCP_CHALLENGE_DOMAIN: &[u8] = b"TORN-MCP/challenge-mac/v1\0";
const AGENT_CALL_CONTEXT: &[u8] = b"TORN-MCP/agent-call/v1";
const DEFAULT_CHALLENGE_TTL_MS: u64 = 300_000;
const MAX_HTTP_HEADER_BYTES: usize = 16_384;
const MAX_HTTP_BODY_BYTES: usize = 524_288;

/// RFC 8693 / IETF Transaction Token request for a single AI Agent MCP tool invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTransactionRequest {
    pub agent_id: String,
    #[serde(default = "default_session_id")]
    pub agent_session_id: String,
    #[serde(default)]
    pub step_index: u64,
    pub tool_name: String,
    pub args_canonical_json: String,
    pub aud: String,
    pub nonce: String,
    pub channel_binding: [u8; 32],
    pub root_c0: [u8; 32],
    pub nullifier: [u8; 32],
    pub proof: HashNativeSpendProof,
    pub delegation_depth: u32,
    /// ML-DSA-65 signature by the agent's registered key over [`Self::signing_bytes`].
    pub agent_signature: Vec<u8>,
}

impl McpTransactionRequest {
    /// Every field the guard acts on. The note proof reveals the note's secret, so on its own it
    /// would let whoever sees one call build a different one.
    pub fn signing_bytes(&self, canonical_args: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for field in [
            self.agent_id.as_bytes(),
            self.agent_session_id.as_bytes(),
            &self.step_index.to_be_bytes(),
            self.tool_name.as_bytes(),
            canonical_args.as_bytes(),
            self.aud.as_bytes(),
            self.nonce.as_bytes(),
            &self.channel_binding,
            &self.root_c0,
            &self.nullifier,
            &self.proof.epoch_t.to_be_bytes(),
            &self.proof.note_j.to_be_bytes(),
            &self.delegation_depth.to_be_bytes(),
        ] {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    pub fn sign(&mut self, key: &AgentSigningKey) -> Result<(), HashNativeVerifyError> {
        let args = canonicalize_json_str(&self.args_canonical_json)?;
        self.agent_signature = key.sign(&self.signing_bytes(&args));
        Ok(())
    }
}

/// An agent's own ML-DSA-65 key. The guard only ever learns the public half.
pub struct AgentSigningKey(SigningKey<MlDsa65>);

impl AgentSigningKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_seed(&B32::from(seed)))
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.0.expanded_key().verifying_key().encode().to_vec()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.0
            .expanded_key()
            .sign_deterministic(message, AGENT_CALL_CONTEXT)
            .expect("context is shorter than 256 bytes")
            .encode()
            .to_vec()
    }
}

/// What an administrator vouches for about one agent. Several agents may share a note root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRegistration {
    pub agent_id: String,
    pub root_c0_hex: String,
    pub public_key_hex: String,
    pub delegation_depth: u32,
}

struct Agent {
    root_c0: [u8; 32],
    key: VerifyingKey<MlDsa65>,
    delegation_depth: u32,
}

impl Agent {
    fn signed(&self, req: &McpTransactionRequest, canonical_args: &str) -> bool {
        self.root_c0 == req.root_c0
            && self.delegation_depth == req.delegation_depth
            && EncodedSignature::<MlDsa65>::try_from(req.agent_signature.as_slice())
                .ok()
                .and_then(|enc| Signature::decode(&enc))
                .is_some_and(|sig| {
                    self.key
                        .verify_with_context(&req.signing_bytes(canonical_args), AGENT_CALL_CONTEXT, &sig)
                })
    }
}

fn default_session_id() -> String {
    "default-agent-session".to_string()
}

/// Verified IETF Transaction Token (`txn_token`) claim summary (emitted only when `active == true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTxnToken {
    pub active: bool,
    pub txn_id: String,
    pub sub: String,
    pub agent_session_id: String,
    pub step_index: u64,
    pub aud: String,
    pub tool_name: String,
    pub tx_digest_hex: String,
    pub args_digest_hex: String,
    pub delegation_depth: u32,
    pub expires_at_ms: u64,
}

/// Recursively canonicalize JSON with sorted object keys (RFC 8785-compatible key ordering).
pub fn canonicalize_json(val: &Value) -> String {
    match val {
        Value::Null => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonicalize_json).collect();
            format!("[{}]", items.join(","))
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut parts = Vec::with_capacity(sorted.len());
            for (k, v) in sorted {
                let key_json = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string());
                parts.push(format!("{key_json}:{}", canonicalize_json(v)));
            }
            format!("{{{}}}", parts.join(","))
        }
    }
}

/// Parse raw JSON text and return its recursively sorted canonical string.
pub fn canonicalize_json_str(raw_json: &str) -> Result<String, HashNativeVerifyError> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| HashNativeVerifyError::Failed(format!("invalid tool arguments JSON: {e}")))?;
    Ok(canonicalize_json(&val))
}

fn push_len(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u32).to_be_bytes());
    h.update(bytes);
}

/// Anchor #4 (`tx_digest`): canonical BLAKE3 commitment over `(tool_name, sorted_arguments_json, agent_session_id, step_index)`.
pub fn derive_mcp_tx_digest(
    tool_name: &str,
    canonical_args_json: &str,
    agent_session_id: &str,
    step_index: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(MCP_TX_DOMAIN);
    push_len(&mut h, tool_name.as_bytes());
    push_len(&mut h, canonical_args_json.as_bytes());
    push_len(&mut h, agent_session_id.as_bytes());
    h.update(&step_index.to_be_bytes());
    *h.finalize().as_bytes()
}

/// Derive `(aud_digest, nonce_digest)` context anchors matching `McpAgentAccessGuard`.
pub fn derive_mcp_action_context(
    aud: &str,
    nonce: &str,
    tool_name: &str,
    canonical_args_json: &str,
    agent_session_id: &str,
    step_index: u64,
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let tx_digest = derive_mcp_tx_digest(tool_name, canonical_args_json, agent_session_id, step_index);
    let (aud_dig, nonce_dig) =
        derive_hash_native_action_digest(aud, nonce, tool_name, &tx_digest);
    (aud_dig, nonce_dig, tx_digest)
}

pub fn b64url_encode(data: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(TBL[((n >> 6) & 63) as usize] as char);
        out.push(TBL[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = (data[i] as u32) << 16;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(TBL[((n >> 6) & 63) as usize] as char);
    }
    out
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>, HashNativeVerifyError> {
    fn val(b: u8) -> Result<u32, HashNativeVerifyError> {
        match b {
            b'A'..=b'Z' => Ok((b - b'A') as u32),
            b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err(HashNativeVerifyError::Failed("invalid base64url char".into())),
        }
    }
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(HashNativeVerifyError::Failed("invalid base64url length".into()));
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let n = (val(bytes[i])? << 18)
            | (val(bytes[i + 1])? << 12)
            | (val(bytes[i + 2])? << 6)
            | val(bytes[i + 3])?;
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let n = (val(bytes[i])? << 18) | (val(bytes[i + 1])? << 12);
        out.push((n >> 16) as u8);
    } else if rem == 3 {
        let n = (val(bytes[i])? << 18) | (val(bytes[i + 1])? << 12) | (val(bytes[i + 2])? << 6);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
    }
    Ok(out)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeIssueResponse {
    pub nonce: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Administrator decisions, kept across restarts when a state file is configured.
#[derive(Default, Serialize, Deserialize)]
struct SavedState {
    agents: BTreeMap<String, AgentRegistration>,
    decoys: BTreeSet<(u64, u64)>,
}

/// Stateful-window AI Agent & MCP Execution Guard backing single-use Transaction Tokens
/// with `01-core` Hash-Native capabilities and `02-klein-bottle` non-orientable absorption.
pub struct McpAgentAccessGuard {
    pub klein: KleinEdgeEngine,
    pub registry: NullifierRegistry,
    pub decoys: SurgicalDecoyTable,
    pub window: EpochWindow,
    pub max_delegation_depth: u32,
    pub route_scope: String,
    aud: String,
    agents: BTreeMap<String, Agent>,
    saved: SavedState,
    state_file: Option<PathBuf>,
    challenge_mac_key: [u8; 32],
    nonce_seq: u64,
    spent_nonces: BTreeMap<String, u64>,
}

impl McpAgentAccessGuard {
    /// `aud` is this gateway's own name. Calls addressed to any other name are refused.
    pub fn new(
        aud: impl Into<String>,
        klein: KleinEdgeEngine,
        registry: NullifierRegistry,
        window: EpochWindow,
        max_delegation_depth: u32,
    ) -> Self {
        let mac_key = blake3::derive_key("TORN-MCP/stateless-nonce-key/v1", &klein.k_trap);
        Self {
            klein,
            registry,
            decoys: SurgicalDecoyTable::new(window.delta),
            window,
            max_delegation_depth,
            route_scope: "/mcp/tools/call".to_string(),
            aud: aud.into(),
            agents: BTreeMap::new(),
            saved: SavedState::default(),
            state_file: None,
            challenge_mac_key: mac_key,
            nonce_seq: 0,
            spent_nonces: BTreeMap::new(),
        }
    }

    /// Restore registrations and decoys from `path`, and save every later change there.
    pub fn with_state_file(mut self, path: PathBuf) -> Result<Self, HashNativeVerifyError> {
        let fail = |e: String| HashNativeVerifyError::Failed(format!("{}: {e}", path.display()));
        match std::fs::read(&path) {
            Ok(raw) => {
                let state: SavedState = serde_json::from_slice(&raw).map_err(|e| fail(e.to_string()))?;
                for agent in state.agents.into_values() {
                    self.register_agent(agent)?;
                }
                for (epoch_t, note_j) in state.decoys {
                    self.decoy_agent_leaf(epoch_t, note_j)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(fail(e.to_string())),
        }
        self.state_file = Some(path);
        self.save()?;
        Ok(self)
    }

    fn save(&self) -> Result<(), HashNativeVerifyError> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        let tmp = path.with_extension("tmp");
        let write = || -> std::io::Result<()> {
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&serde_json::to_vec(&self.saved)?)?;
            file.sync_all()?;
            std::fs::rename(&tmp, path)
        };
        write().map_err(|e| HashNativeVerifyError::Failed(format!("saving guard state: {e}")))
    }

    pub fn register_agent(&mut self, agent: AgentRegistration) -> Result<(), HashNativeVerifyError> {
        let invalid = |what: &str| HashNativeVerifyError::Failed(what.to_string());
        if agent.agent_id.is_empty() {
            return Err(invalid("agent_id is required"));
        }
        if agent.delegation_depth > self.max_delegation_depth {
            return Err(invalid("delegation_depth is above this guard's limit"));
        }
        let key = hex::decode(agent.public_key_hex.trim())
            .ok()
            .and_then(|raw| EncodedVerifyingKey::<MlDsa65>::try_from(raw.as_slice()).ok())
            .map(|enc| VerifyingKey::decode(&enc))
            .ok_or_else(|| invalid("public_key_hex must be an ML-DSA-65 public key"))?;
        let entry = Agent {
            root_c0: decode_hex_32(&agent.root_c0_hex, "root_c0_hex")?,
            key,
            delegation_depth: agent.delegation_depth,
        };
        self.agents.insert(agent.agent_id.clone(), entry);
        self.saved.agents.insert(agent.agent_id.clone(), agent);
        self.save()
    }

    fn leaf_address(&self, epoch_t: u64, note_j: u64) -> LeafAddress {
        LeafAddress::derive(&self.aud, &self.route_scope, epoch_t, note_j)
    }

    pub fn decoy_agent_leaf(&mut self, epoch_t: u64, note_j: u64) -> Result<LeafAddress, HashNativeVerifyError> {
        let addr = self.leaf_address(epoch_t, note_j);
        self.decoys.decoy_leaf(addr, epoch_t);
        self.saved.decoys.insert((epoch_t, note_j));
        self.save()?;
        Ok(addr)
    }

    /// The proof does not commit to its epoch, so a decoyed note stays decoyed in every live epoch.
    fn is_decoyed(&self, note_j: u64) -> bool {
        (self.window.min_accepted()..=self.window.max_accepted())
            .any(|epoch| self.decoys.is_decoyed(self.leaf_address(epoch, note_j), epoch))
    }

    /// Issue a `tn4_`-prefixed stateless challenge nonce authenticated with `challenge_mac_key`
    /// (`0` bytes pre-auth server state; prevents unauthenticated challenge-flood FIFO eviction).
    pub fn issue_challenge(&mut self, now_ms: u64) -> ChallengeIssueResponse {
        self.nonce_seq = self.nonce_seq.wrapping_add(1);
        let expires_at_ms = now_ms.saturating_add(DEFAULT_CHALLENGE_TTL_MS);
        let mut h = blake3::Hasher::new_keyed(&self.challenge_mac_key);
        h.update(b"id:");
        h.update(&now_ms.to_be_bytes());
        h.update(&self.nonce_seq.to_be_bytes());
        let id_hash = h.finalize();
        let id12 = &id_hash.as_bytes()[..12];

        let mut payload = Vec::with_capacity(12 + 8 + 8 + 16);
        payload.extend_from_slice(id12);
        payload.extend_from_slice(&now_ms.to_be_bytes());
        payload.extend_from_slice(&expires_at_ms.to_be_bytes());

        let mut mac_h = blake3::Hasher::new_keyed(&self.challenge_mac_key);
        mac_h.update(MCP_CHALLENGE_DOMAIN);
        mac_h.update(&payload);
        payload.extend_from_slice(&mac_h.finalize().as_bytes()[..16]);

        ChallengeIssueResponse {
            nonce: format!("tn4_{}", b64url_encode(&payload)),
            issued_at_ms: now_ms,
            expires_at_ms,
        }
    }

    fn verify_and_check_nonce(&self, nonce: &str, now_ms: u64) -> Result<u64, ()> {
        if self.spent_nonces.contains_key(nonce) {
            return Err(());
        }
        let raw = b64url_decode(nonce.strip_prefix("tn4_").ok_or(())?).map_err(|_| ())?;
        if raw.len() != 44 {
            return Err(());
        }
        let (body, tag) = raw.split_at(28);
        let mut mac_h = blake3::Hasher::new_keyed(&self.challenge_mac_key);
        mac_h.update(MCP_CHALLENGE_DOMAIN);
        mac_h.update(body);
        if !ct_eq(tag, &mac_h.finalize().as_bytes()[..16]) {
            return Err(());
        }
        let expires_at_ms = u64::from_be_bytes(body[20..28].try_into().map_err(|_| ())?);
        (now_ms < expires_at_ms).then_some(expires_at_ms).ok_or(())
    }

    /// Evaluate an MCP tool execution request.
    /// Valid single-use capabilities consume 1 nullifier on `sigma = +1` (`203 B` token).
    /// Replays, tampered args, depth escalation, expired/invalid nonces, or decoyed leaves
    /// silently twist to `sigma = -1` (`verified_txn = None`) with zero registry mutations.
    pub fn authorize_tool_call(
        &mut self,
        req: &McpTransactionRequest,
        now_ms: u64,
        session_ttl_ms: u64,
    ) -> Result<(KleinTransitionOutput, Option<VerifiedTxnToken>), HashNativeVerifyError> {
        self.spent_nonces.retain(|_, exp| *exp > now_ms);
        let nonce_expiry = self.verify_and_check_nonce(&req.nonce, now_ms);
        let canon_args_res = canonicalize_json_str(&req.args_canonical_json);

        let signed = req.aud == self.aud
            && canon_args_res.as_ref().is_ok_and(|args| {
                self.agents.get(&req.agent_id).is_some_and(|agent| agent.signed(req, args))
            });
        // One leaf authorizes one tool call, whatever nonce or epoch the caller presents.
        let spend_key = batch_lifetime_note_spend_key(&req.root_c0, req.proof.note_j as u64, req.proof.t_max);
        let pre_blocked = nonce_expiry.is_err()
            || canon_args_res.is_err()
            || self.registry.is_nullifier_spent(&spend_key)
            || self.is_decoyed(req.proof.note_j as u64)
            || !signed
            || self.window.validate(req.proof.epoch_t as u64, 0).is_err();

        let canonical_args = canon_args_res.unwrap_or_else(|_| req.args_canonical_json.clone());
        let (aud_dig, nonce_dig, tx_digest) = derive_mcp_action_context(
            &req.aud,
            &req.nonce,
            &req.tool_name,
            &canonical_args,
            &req.agent_session_id,
            req.step_index,
        );
        let expected_eta = derive_hash_native_nullifier(
            &req.proof.leaf_secret,
            &aud_dig,
            &nonce_dig,
            &req.channel_binding,
        );

        let verify_ok = !pre_blocked
            && expected_eta == req.nullifier
            && verify_hash_native_spend(
                &req.proof,
                &req.root_c0,
                &aud_dig,
                &nonce_dig,
                &req.channel_binding,
                &req.nullifier,
            )
            .is_ok();

        let chan_fp =
            KleinEdgeEngine::channel_fingerprint(&req.aud, &req.nonce, &req.channel_binding);
        let salt = *blake3::hash(canonical_args.as_bytes()).as_bytes();
        let provenance_ok = signed;

        let admitted = if verify_ok {
            let batch_label = format!("mcp:{}", req.tool_name);
            let ok = self
                .registry
                .spend_note_once(
                    spend_key,
                    tx_digest,
                    &batch_label,
                    Some((req.proof.epoch_t as u64, &self.window, None)),
                )
                .is_ok();
            if ok {
                if let Ok(exp) = nonce_expiry {
                    self.spent_nonces.insert(req.nonce.clone(), exp);
                }
            }
            ok
        } else {
            false
        };

        let scope = format!("mcp:{}", req.tool_name);
        let (orientation, session_key, has_sealed, issued, expires, verified_txn) = if admitted {
            let key = self.klein.derive_real_key(&req.nullifier, 0);
            let args_digest_hex = hex::encode(blake3::hash(canonical_args.as_bytes()).as_bytes());
            let txn = VerifiedTxnToken {
                active: true,
                txn_id: hex::encode(&req.nullifier[..12]),
                sub: format!("agent:{}", req.agent_id),
                agent_session_id: req.agent_session_id.clone(),
                step_index: req.step_index,
                aud: req.aud.clone(),
                tool_name: req.tool_name.clone(),
                tx_digest_hex: hex::encode(tx_digest),
                args_digest_hex,
                delegation_depth: req.delegation_depth,
                expires_at_ms: now_ms.saturating_add(session_ttl_ms),
            };
            (
                Orientation::RealPlusOne,
                key,
                true,
                now_ms,
                txn.expires_at_ms,
                Some(txn),
            )
        } else {
            let key = self.klein.derive_shadow_key(&req.nullifier, 0);
            (
                Orientation::ShadowMinusOne,
                key,
                false,
                0,
                0,
                None,
            )
        };

        let tok = self
            .klein
            .seal_token(
                orientation,
                0,
                &req.root_c0,
                &req.nullifier,
                &chan_fp,
                &session_key,
                &salt,
                provenance_ok,
                false,
                has_sealed,
                issued,
                expires,
                req.proof.epoch_t as u64,
                &req.aud,
                &scope,
                "hash-native",
            )
            .map_err(|e| HashNativeVerifyError::Failed(e.to_string()))?;

        let (chall, _) = self
            .klein
            .build_challenge_envelope_with_mirror(
                &session_key,
                &req.nullifier,
                (req.proof.epoch_t as u64).saturating_add(1),
                torn_note_klein_edge::INITIAL_SCOPE_BLOB_LEN,
                0,
                false,
            )
            .map_err(|e| HashNativeVerifyError::Failed(e.to_string()))?;

        Ok((
            KleinTransitionOutput {
                http_status: if admitted { 200 } else { 401 },
                opaque_token_cbor: tok,
                next_challenge_cbor: chall,
            },
            verified_txn,
        ))
    }
}

/// Wire JSON request body for `POST /mcp/v1/tools/call` reverse-proxy middleware.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpHttpToolCallBody {
    pub agent_id: String,
    pub agent_session_id: String,
    pub step_index: u64,
    pub tool_name: String,
    pub arguments: Value,
    pub aud: String,
    pub nonce: String,
    pub channel_binding_hex: String,
    pub root_c0_hex: String,
    pub nullifier_hex: String,
    pub proof: HashNativeSpendProof,
    #[serde(default = "default_depth_1")]
    pub delegation_depth: u32,
    pub agent_signature_b64url: String,
}

fn default_depth_1() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpHttpToolCallResponse {
    pub admitted: bool,
    pub orientation: i8,
    pub token_b64url: String,
    pub txn_token: Option<VerifiedTxnToken>,
    pub tool_result: Option<Value>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpHttpDecoyRequest {
    pub aud: String,
    pub epoch_t: u64,
    pub note_j: u64,
}

pub fn wall_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn decode_hex_32(s: &str, label: &str) -> Result<[u8; 32], HashNativeVerifyError> {
    let raw = hex::decode(s.trim())
        .map_err(|e| HashNativeVerifyError::Failed(format!("invalid hex for {label}: {e}")))?;
    if raw.len() != 32 {
        return Err(HashNativeVerifyError::Failed(format!(
            "{label} must be 32 bytes (got {})",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub type ToolExecutor = Arc<dyn Fn(&VerifiedTxnToken, &Value) -> Value + Send + Sync>;

/// Fail-closed HTTP/1.1 MCP reverse-proxy guard wrapping `McpAgentAccessGuard`.
/// Downstream tool execution ONLY fires when `sigma == +1`; replays and tampered calls
/// return HTTP `401 Unauthorized` with a fixed `271 B` base64url token (`sigma == -1`).
pub struct McpHttpGateway {
    pub guard: Arc<Mutex<McpAgentAccessGuard>>,
    pub admin_token: Option<String>,
    pub executor: ToolExecutor,
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl McpHttpGateway {
    pub fn new(guard: McpAgentAccessGuard, executor: ToolExecutor) -> Self {
        Self {
            guard: Arc::new(Mutex::new(guard)),
            admin_token: None,
            executor,
            clock: Arc::new(wall_clock_ms),
        }
    }

    pub fn with_admin_token(mut self, token: impl Into<String>) -> Self {
        self.admin_token = Some(token.into());
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    fn is_admin_authorized(&self, headers: &BTreeMap<String, String>) -> bool {
        let Some(expected) = &self.admin_token else {
            return false;
        };
        let Some(auth) = headers.get("authorization") else {
            return false;
        };
        let Some(tok) = auth.strip_prefix("Bearer ") else {
            return false;
        };
        ct_eq(tok.as_bytes(), expected.as_bytes())
    }

    pub fn handle_request(
        &self,
        method: &str,
        path: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> (u16, String, Vec<u8>) {
        match (method, path) {
            ("GET", "/healthz") | ("GET", "/readyz") => (
                200,
                "application/json".into(),
                b"{\"status\":\"ok\",\"service\":\"torn-note-agent-guard\"}".to_vec(),
            ),
            ("POST", "/mcp/v1/challenge") => {
                let now_ms = (self.clock)();
                let resp = {
                    let mut g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
                    g.issue_challenge(now_ms)
                };
                let bytes = serde_json::to_vec(&resp).unwrap_or_default();
                (200, "application/json".into(), bytes)
            }
            ("POST", "/mcp/v1/register-agent") => {
                if !self.is_admin_authorized(headers) {
                    return (
                        401,
                        "application/json".into(),
                        b"{\"error\":\"unauthorized\"}".to_vec(),
                    );
                }
                let Ok(agent) = serde_json::from_slice::<AgentRegistration>(body) else {
                    return (
                        400,
                        "application/json".into(),
                        b"{\"error\":\"malformed_json\"}".to_vec(),
                    );
                };
                let registered = self
                    .guard
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .register_agent(agent);
                match registered {
                    Ok(()) => (200, "application/json".into(), b"{\"registered\":true}".to_vec()),
                    Err(e) => (
                        400,
                        "application/json".into(),
                        serde_json::to_vec(&serde_json::json!({"error": e.to_string()})).unwrap(),
                    ),
                }
            }
            ("POST", "/mcp/v1/decoy") => {
                if !self.is_admin_authorized(headers) {
                    return (
                        401,
                        "application/json".into(),
                        b"{\"error\":\"unauthorized\"}".to_vec(),
                    );
                }
                let Ok(req) = serde_json::from_slice::<McpHttpDecoyRequest>(body) else {
                    return (
                        400,
                        "application/json".into(),
                        b"{\"error\":\"malformed_json\"}".to_vec(),
                    );
                };
                let addr = {
                    let mut g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
                    if req.aud != g.aud {
                        return (
                            400,
                            "application/json".into(),
                            b"{\"error\":\"aud is not this gateway\"}".to_vec(),
                        );
                    }
                    g.decoy_agent_leaf(req.epoch_t, req.note_j)
                };
                let addr = match addr {
                    Ok(addr) => addr,
                    Err(e) => {
                        return (
                            500,
                            "application/json".into(),
                            serde_json::to_vec(&serde_json::json!({"error": e.to_string()})).unwrap(),
                        )
                    }
                };
                let json = serde_json::json!({
                    "decoyed": true,
                    "leaf_addr_hex": hex::encode(addr.0),
                    "epoch_t": req.epoch_t,
                    "note_j": req.note_j,
                });
                (200, "application/json".into(), serde_json::to_vec(&json).unwrap())
            }
            ("POST", "/mcp/v1/tools/call") => {
                let Ok(call) = serde_json::from_slice::<McpHttpToolCallBody>(body) else {
                    return (
                        400,
                        "application/json".into(),
                        b"{\"error\":\"malformed_tool_call_json\"}".to_vec(),
                    );
                };
                let (Ok(cb), Ok(c0), Ok(eta)) = (
                    decode_hex_32(&call.channel_binding_hex, "channel_binding_hex"),
                    decode_hex_32(&call.root_c0_hex, "root_c0_hex"),
                    decode_hex_32(&call.nullifier_hex, "nullifier_hex"),
                ) else {
                    return (
                        400,
                        "application/json".into(),
                        b"{\"error\":\"invalid_hex_anchor\"}".to_vec(),
                    );
                };
                let Ok(agent_signature) = b64url_decode(&call.agent_signature_b64url) else {
                    return (
                        400,
                        "application/json".into(),
                        b"{\"error\":\"invalid_agent_signature\"}".to_vec(),
                    );
                };
                let canon_args = canonicalize_json(&call.arguments);
                let now_ms = (self.clock)();
                let req = McpTransactionRequest {
                    agent_id: call.agent_id,
                    agent_session_id: call.agent_session_id,
                    step_index: call.step_index,
                    tool_name: call.tool_name,
                    args_canonical_json: canon_args,
                    aud: call.aud,
                    nonce: call.nonce,
                    channel_binding: cb,
                    root_c0: c0,
                    nullifier: eta,
                    proof: call.proof,
                    delegation_depth: call.delegation_depth,
                    agent_signature,
                };
                let res = {
                    let mut g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
                    g.authorize_tool_call(&req, now_ms, DEFAULT_CHALLENGE_TTL_MS)
                };
                match res {
                    Ok((out, Some(txn))) => {
                        let tool_result = (self.executor)(&txn, &call.arguments);
                        let resp = McpHttpToolCallResponse {
                            admitted: true,
                            orientation: 1,
                            token_b64url: b64url_encode(&out.opaque_token_cbor),
                            txn_token: Some(txn),
                            tool_result: Some(tool_result),
                            error: None,
                        };
                        (200, "application/json".into(), serde_json::to_vec(&resp).unwrap())
                    }
                    Ok((out, None)) => {
                        let resp = McpHttpToolCallResponse {
                            admitted: false,
                            orientation: -1,
                            token_b64url: b64url_encode(&out.opaque_token_cbor),
                            txn_token: None,
                            tool_result: None,
                            error: Some("unauthorized_or_replayed".into()),
                        };
                        (401, "application/json".into(), serde_json::to_vec(&resp).unwrap())
                    }
                    Err(e) => (
                        400,
                        "application/json".into(),
                        serde_json::to_vec(&serde_json::json!({"error": e.to_string()})).unwrap(),
                    ),
                }
            }
            _ => (404, "application/json".into(), b"{\"error\":\"not_found\"}".to_vec()),
        }
    }

    pub fn serve_connection(&self, mut stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        match read_http_request(&mut stream) {
            Ok((method, path, headers, body)) => {
                let (status, ctype, resp_body) =
                    self.handle_request(&method, &path, &headers, &body);
                write_http_response(&mut stream, status, &ctype, &resp_body);
            }
            Err((status, msg)) => {
                let body = serde_json::to_vec(&serde_json::json!({"error": msg})).unwrap_or_default();
                write_http_response(&mut stream, status, "application/json", &body);
            }
        }
    }
}

pub fn serve_mcp_gateway(
    listener: TcpListener,
    gateway: Arc<McpHttpGateway>,
) -> std::io::Result<()> {
    for stream in listener.incoming() {
        let stream = stream?;
        let gw = Arc::clone(&gateway);
        std::thread::spawn(move || gw.serve_connection(stream));
    }
    Ok(())
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String, (u16, &'static str)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1];
    loop {
        match reader.read(&mut tmp) {
            Ok(0) => break,
            Ok(_) => {
                buf.push(tmp[0]);
                if buf.len() > max_bytes {
                    return Err((431, "header_too_large"));
                }
                if tmp[0] == b'\n' {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err((408, "request_timeout"));
            }
            Err(_) => return Err((400, "io_error")),
        }
    }
    String::from_utf8(buf).map_err(|_| (400, "invalid_utf8"))
}

fn read_http_request(
    stream: &mut TcpStream,
) -> Result<(String, String, BTreeMap<String, String>, Vec<u8>), (u16, &'static str)> {
    let mut reader = BufReader::new(stream.try_clone().map_err(|_| (500, "clone_failed"))?);
    let req_line = read_bounded_line(&mut reader, 4_096)?;
    let parts: Vec<&str> = req_line.trim_end().split_whitespace().collect();
    if parts.len() < 2 {
        return Err((400, "bad_request_line"));
    }
    let method = parts[0].to_string();
    let path = parts[1].split('?').next().unwrap_or("/").to_string();

    let mut headers = BTreeMap::new();
    let mut total_bytes = req_line.len();
    let mut content_len: Option<usize> = None;
    for _ in 0..64 {
        let line = read_bounded_line(&mut reader, 4_096)?;
        total_bytes += line.len();
        if total_bytes > MAX_HTTP_HEADER_BYTES {
            return Err((431, "headers_too_large"));
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            let mut body = vec![0u8; content_len.unwrap_or(0)];
            if !body.is_empty() {
                reader.read_exact(&mut body).map_err(|_| (400, "truncated_body"))?;
            }
            return Ok((method, path, headers, body));
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err((400, "malformed_header"));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "transfer-encoding" {
            return Err((400, "transfer_encoding_rejected"));
        }
        if key == "content-length" {
            if content_len.is_some() {
                return Err((400, "duplicate_content_length"));
            }
            let len: usize = val.parse().map_err(|_| (400, "invalid_content_length"))?;
            if len > MAX_HTTP_BODY_BYTES {
                return Err((413, "payload_too_large"));
            }
            content_len = Some(len);
        }
        headers.insert(key, val);
    }
    Err((431, "too_many_headers"))
}

fn write_http_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}
