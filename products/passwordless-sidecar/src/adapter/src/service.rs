use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use ed25519_dalek::VerifyingKey;
use thiserror::Error;
use torn_note_nullifier_registry::epoch::{EpochGate, EpochWindow, HardwareCounterEpochGate};
use torn_note_nullifier_registry::gossip::RevocationDeltaFilter;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::shard::SpendReceipt;
use torn_note_nullifier_registry::surgical_decoy::{
    AddressBlindLeafContext, LeafAddress, SurgicalDecoyTable, SINGLE_PASS_TTL,
};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::{RevocationReceiptEntry, RevocationView};
use torn_note_vc_envelope::klein_manifold::{
    KleinBottleStateMachine, KleinError, KleinExpectedContext, KleinNeckSink, Orientation,
    SurgicalDecoyCheck, DEFAULT_SESSION_TTL_MS,
};

pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

use crate::codec::{b64url_decode, b64url_encode, derive_oidc_login_action_digest, parse_channel_binding_32};
use crate::pq::{verify_pq_login_proof, PqLoginContext, PqVerifyingKey};
use crate::jwks::{build_isolated_jwks, LegacyJwksDocument, PqcJwksDocument};

pub const GRANT_TYPE_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const SUBJECT_TOKEN_TYPE_COSE_VP: &str = "urn:torn-note:params:oauth:token-type:cose-vp";
pub const ISSUED_TOKEN_TYPE_ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const DEFAULT_EXPIRES_IN_SECS: u64 = 300;
pub const MAX_OPAQUE_ACCESS_TOKEN_BYTES: usize = 300;
pub const MAX_PENDING_CHALLENGES: usize = 16_384;
pub const MAX_SPENT_CHALLENGES: usize = 65_536;
pub const MAX_CACHED_REAL_SESSIONS: usize = 16_384;
/// Most shadow session steps reported to the log per process, besides those that revoke a device.
const MAX_REPORTED_SHADOWS: usize = 1_000;
const CHALLENGE_TOKEN_PREFIX: &str = "tn4_";
const CHALLENGE_TOKEN_DOMAIN: &[u8] = b"TORN-ADAPTER/stateless-challenge/v2\0";
const CONSUMED_OR_UNKNOWN_NONCE_SENTINEL: &str = "__TORN_ADAPTER_REPLAYED_OR_UNKNOWN_NONCE__";

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("invalid challenge request: {0}")]
    InvalidChallengeRequest(String),
    #[error("forbidden ingress: {0}")]
    ForbiddenIngress(String),
    #[error("unsupported media type: {0}")]
    UnsupportedMediaType(String),
    #[error("payload exceeds max body cap")]
    PayloadTooLarge,
    #[error("invalid token exchange request: {0}")]
    InvalidTokenRequest(String),
    #[error("klein manifold transition error: {0}")]
    Klein(#[from] KleinError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeRequest {
    pub aud: String,
    pub channel_binding: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeResponse {
    pub nonce: String,
    pub epoch_t: u64,
    pub delta: u64,
    pub base_action_digest_hex: String,
    pub hash_profiles: Vec<String>,
    pub d_neck: u32,
    pub expires_in: u64,
}

#[derive(Debug, Clone)]
pub struct TokenExchangeInput {
    pub grant_type: String,
    pub subject_token_type: String,
    pub subject_token_cose: Vec<u8>,
    pub audience: String,
    pub nonce: String,
    pub channel_binding: [u8; 32],
    pub base_action_digest: Option<[u8; 32]>,
    pub epoch_t: Option<u64>,
    pub pqc_profile: String,
    pub scope: String,
    pub now_ms: u64,
    pub leaf_context: Option<AddressBlindLeafContext>,
    pub hw_epoch_token: Option<Vec<u8>>,
    /// ML-DSA-65 login proof (`pq::build_pq_login_proof`), required once `pq_issuer` is set.
    pub pq_proof: Option<Vec<u8>>,
}

/// Structurally identical RFC 8693 OAuth 2.0 Token Exchange payload returned for BOTH `sigma = +1`
/// and `sigma = -1` (ALWAYS HTTP 200 OK, fixed key order, identical field lengths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenExchangeResponse {
    pub access_token: String,
    pub issued_token_type: String,
    pub token_type: String,
    pub expires_in: u64,
    pub next_challenge: String,
}

#[derive(Debug, Clone)]
pub struct RealSessionClaims {
    pub sub: String,
    pub aud: String,
    pub scope: String,
    pub pqc_profile: String,
    pub epoch_t: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct IntrospectInput {
    pub token: String,
    pub rp_secret: Option<String>,
    pub probe_payload: Vec<u8>,
    pub now_ms: u64,
}

/// RFC 7662 Opaque Token Introspection response.
/// Honest authenticated RPs receive `active: true` ONLY for `sigma = +1` tokens, and `active: false`
/// for all `sigma = -1` tokens. Unauthenticated probes receive `active: false` plus escalating
/// shadow labyrinth payloads until `D_neck` triggers `TrustLog` + `RevocationDeltaFilter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntrospectResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pqc_profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch_t: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_challenge: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labyrinth_context: Option<String>,
}

pub struct TornNoteAdapterConfig {
    pub trusted_root_pk: [u8; 32],
    pub trusted_log_pk: [u8; 32],
    pub trusted_log_origin: String,
    pub witness_policy: WitnessPolicy,
    pub revocation_view: RevocationView,
    pub epoch_window: EpochWindow,
    pub rp_introspect_secret: String,
    pub challenge_secret: [u8; 32],
    pub legacy_ed25519_pk: [u8; 32],
    pub mldsa65_pk_bytes: Vec<u8>,
    pub mldsa44_pk_bytes: Vec<u8>,
}

/// Drop-in Post-Quantum Passwordless OIDC / OAuth 2.0 Sidecar (`v0.4.0`) wrapping
/// `KleinBottleStateMachine` + `verify_and_spend_vp_channel_bound`.
pub struct TornNoteAdapter {
    pub klein: KleinBottleStateMachine,
    pub config: TornNoteAdapterConfig,
    pub hw_epoch_gate: Option<HardwareCounterEpochGate>,
    pq_issuer: Option<PqVerifyingKey>,
    pub registry: NullifierRegistry,
    pub trust_log: TrustLog,
    pub witnesses: Vec<Witness>,
    pub revocation_filter: RevocationDeltaFilter,
    pub surgical_decoys: SurgicalDecoyTable,
    pub route_scope: String,
    challenge_counter: u64,
    /// TTL-swept set of redeemed single-use challenge IDs (`nonce_id -> expires_at_ms`).
    /// Unauthenticated `POST /v1/auth/challenge` calls allocate ZERO state here (`GAP-018`).
    spent_challenges: BTreeMap<[u8; 16], u64>,
    /// Bounded cache of authenticated `sigma = +1` session claims (`GAP-032`).
    /// Zero allocations happen on `Orientation::ShadowMinusOne`.
    real_sessions: BTreeMap<[u8; 32], RealSessionClaims>,
    last_spent_receipt: Option<(u64, SpendReceipt)>,
    /// Shadow session steps already reported to the log.
    reported_shadows: BTreeSet<[u8; 32]>,
    legacy_jwks: LegacyJwksDocument,
    pqc_jwks: PqcJwksDocument,
}

impl TornNoteAdapter {
    pub fn new(
        klein: KleinBottleStateMachine,
        config: TornNoteAdapterConfig,
        registry: NullifierRegistry,
        trust_log: TrustLog,
        witnesses: Vec<Witness>,
    ) -> Self {
        let (legacy_jwks, pqc_jwks) = build_isolated_jwks(
            &config.legacy_ed25519_pk,
            &config.mldsa65_pk_bytes,
            &config.mldsa44_pk_bytes,
        );
        let surgical_delta = config.epoch_window.delta;
        Self {
            klein,
            config,
            hw_epoch_gate: None,
            pq_issuer: None,
            registry,
            trust_log,
            witnesses,
            revocation_filter: RevocationDeltaFilter::new(2048, 4),
            surgical_decoys: SurgicalDecoyTable::new(surgical_delta),
            route_scope: "/v1/oauth/token".to_string(),
            challenge_counter: 0,
            spent_challenges: BTreeMap::new(),
            reported_shadows: BTreeSet::new(),
            real_sessions: BTreeMap::new(),
            last_spent_receipt: None,
            legacy_jwks,
            pqc_jwks,
        }
    }

    pub fn real_session_count(&self) -> usize {
        self.real_sessions.len()
    }

    pub fn nullifier_count(&self) -> usize {
        self.registry.total_retained_nullifiers()
    }

    pub fn take_last_spent_receipt(&mut self) -> Option<(u64, SpendReceipt)> {
        self.last_spent_receipt.take()
    }

    pub fn with_route_scope(mut self, scope: impl Into<String>) -> Self {
        self.route_scope = scope.into();
        self
    }

    pub fn with_hw_epoch_gate(mut self, gate: HardwareCounterEpochGate) -> Self {
        self.hw_epoch_gate = Some(gate);
        self
    }

    /// Require an ML-DSA-65 login proof certified by `issuer` on every token exchange. Each device's
    /// epoch tokens are then checked against the hardware key in its own certificate.
    pub fn with_pq_issuer(mut self, issuer: PqVerifyingKey) -> Self {
        self.pq_issuer = Some(issuer);
        self
    }

    pub fn requires_pq_login(&self) -> bool {
        self.pq_issuer.is_some()
    }

    pub fn set_hw_epoch_gate(&mut self, gate: HardwareCounterEpochGate) {
        self.hw_epoch_gate = Some(gate);
    }

    pub fn decoy_leaf(&mut self, leaf_addr: LeafAddress, epoch_t: u64) {
        self.surgical_decoys.decoy_leaf(leaf_addr, epoch_t);
    }

    pub fn is_leaf_decoyed(&self, leaf_addr: LeafAddress, epoch_t: u64) -> bool {
        self.surgical_decoys.is_decoyed(leaf_addr, epoch_t)
    }

    pub fn advance_surgical_epoch(&mut self, active_epoch: u64) -> usize {
        self.config.epoch_window.active_epoch = active_epoch;
        if let Some(gate) = self.hw_epoch_gate.as_mut() {
            gate.advance_counter(active_epoch);
        }
        let _ = self
            .registry
            .advance_epoch(active_epoch, self.config.epoch_window.delta);
        self.surgical_decoys.advance_epoch(active_epoch)
    }

    pub fn legacy_jwks(&self) -> &LegacyJwksDocument {
        &self.legacy_jwks
    }

    pub fn pqc_jwks(&self) -> &PqcJwksDocument {
        &self.pqc_jwks
    }

    pub fn verify_rp_secret(&self, candidate: Option<&str>) -> bool {
        let Some(cand) = candidate else {
            return false;
        };
        let expected = self.config.rp_introspect_secret.as_bytes();
        let actual = cand.as_bytes();
        if expected.len() != actual.len() {
            return false;
        }
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(actual.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    fn sweep_spent_challenges(&mut self, now_ms: u64) {
        self.spent_challenges
            .retain(|_, &mut expires_at_ms| now_ms < expires_at_ms);
    }

    fn challenge_mac_key(&self) -> [u8; 32] {
        let mut material = [0u8; 64];
        material[0..32].copy_from_slice(&self.klein.challenge_mac_key());
        material[32..64].copy_from_slice(&self.config.challenge_secret);
        blake3::derive_key("TORN-ADAPTER/challenge-key-v2", &material)
    }

    fn compute_stateless_challenge_mac(
        &self,
        nonce_id: &[u8; 16],
        issued_at_ms: u64,
        expires_at_ms: u64,
        aud: &str,
        cb: &[u8; 32],
    ) -> [u8; 32] {
        let mac_key = self.challenge_mac_key();
        let mut h = blake3::Hasher::new_keyed(&mac_key);
        h.update(CHALLENGE_TOKEN_DOMAIN);
        h.update(nonce_id);
        h.update(&issued_at_ms.to_be_bytes());
        h.update(&expires_at_ms.to_be_bytes());
        h.update(&(aud.len() as u32).to_be_bytes());
        h.update(aud.as_bytes());
        h.update(cb);
        *h.finalize().as_bytes()
    }

    fn verify_and_consume_stateless_challenge(
        &mut self,
        nonce: &str,
        aud: &str,
        cb: &[u8; 32],
        now_ms: u64,
    ) -> bool {
        let Some(encoded) = nonce.strip_prefix(CHALLENGE_TOKEN_PREFIX) else {
            return false;
        };
        let Ok(raw) = b64url_decode(encoded) else {
            return false;
        };
        if raw.len() != 64 {
            return false;
        }
        let nonce_id: [u8; 16] = raw[0..16].try_into().unwrap();
        let issued_at_ms = u64::from_be_bytes(raw[16..24].try_into().unwrap());
        let expires_at_ms = u64::from_be_bytes(raw[24..32].try_into().unwrap());
        let tag: [u8; 32] = raw[32..64].try_into().unwrap();

        if issued_at_ms > expires_at_ms || now_ms >= expires_at_ms {
            return false;
        }
        let expected_tag =
            self.compute_stateless_challenge_mac(&nonce_id, issued_at_ms, expires_at_ms, aud.trim(), cb);
        let mut diff = 0u8;
        for (a, b) in expected_tag.iter().zip(tag.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return false;
        }
        if self.spent_challenges.contains_key(&nonce_id) {
            return false;
        }
        while self.spent_challenges.len() >= MAX_SPENT_CHALLENGES {
            let evict_key = self
                .spent_challenges
                .iter()
                .min_by_key(|(k, exp)| (**exp, **k))
                .map(|(k, _)| *k);
            if let Some(k) = evict_key {
                self.spent_challenges.remove(&k);
            } else {
                break;
            }
        }
        self.spent_challenges.insert(nonce_id, expires_at_ms);
        true
    }

    /// `POST /v1/auth/challenge`: issues a `K_trap`-authenticated stateless challenge token
    /// (`nonce_id || issued_at_ms || expires_at_ms || mac_tag`) allocating `0` bytes of heap
    /// per unauthenticated request (`GAP-018`).
    pub fn issue_challenge(&mut self, req: ChallengeRequest) -> Result<ChallengeResponse, AdapterError> {
        self.issue_challenge_at(req, current_unix_ms())
    }

    /// Deterministic timestamp variant of `issue_challenge` for HTTP handlers and time-travel tests.
    pub fn issue_challenge_at(
        &mut self,
        req: ChallengeRequest,
        now_ms: u64,
    ) -> Result<ChallengeResponse, AdapterError> {
        let aud = req.aud.trim();
        if aud.is_empty() {
            return Err(AdapterError::InvalidChallengeRequest("aud must not be empty".to_string()));
        }
        let cb = parse_channel_binding_32(&req.channel_binding)
            .map_err(AdapterError::InvalidChallengeRequest)?;

        self.challenge_counter = self.challenge_counter.wrapping_add(1);
        let issued_at_ms = now_ms;
        let expires_at_ms = now_ms.saturating_add(DEFAULT_EXPIRES_IN_SECS * 1000);

        let mut h = blake3::Hasher::new();
        h.update(b"TORN-ADAPTER/challenge-nonce/v1\0");
        h.update(&self.challenge_mac_key());
        h.update(&self.challenge_counter.to_be_bytes());
        h.update(&issued_at_ms.to_be_bytes());
        h.update(&(aud.len() as u32).to_be_bytes());
        h.update(aud.as_bytes());
        h.update(&cb);
        let nonce_raw = *h.finalize().as_bytes();
        let nonce_id: [u8; 16] = nonce_raw[0..16].try_into().unwrap();
        let mac_tag =
            self.compute_stateless_challenge_mac(&nonce_id, issued_at_ms, expires_at_ms, aud, &cb);

        let mut token_bytes = [0u8; 64];
        token_bytes[0..16].copy_from_slice(&nonce_id);
        token_bytes[16..24].copy_from_slice(&issued_at_ms.to_be_bytes());
        token_bytes[24..32].copy_from_slice(&expires_at_ms.to_be_bytes());
        token_bytes[32..64].copy_from_slice(&mac_tag);

        let nonce = format!("{CHALLENGE_TOKEN_PREFIX}{}", b64url_encode(&token_bytes));
        let base_action_digest = derive_oidc_login_action_digest(aud, &nonce, &cb);

        Ok(ChallengeResponse {
            nonce,
            epoch_t: self.config.epoch_window.active_epoch,
            delta: self.config.epoch_window.delta,
            base_action_digest_hex: hex::encode(base_action_digest),
            hash_profiles: vec!["BLAKE3".to_string(), "SHAKE256".to_string()],
            d_neck: self.klein.d_neck(),
            expires_in: DEFAULT_EXPIRES_IN_SECS,
        })
    }

    /// Cache an authenticated `sigma = +1` session claim entry under strict `MAX_CACHED_REAL_SESSIONS` bound.
    pub fn cache_real_session_bounded(&mut self, token_hash: [u8; 32], claims: RealSessionClaims, now_ms: u64) {
        self.real_sessions
            .retain(|_, existing| now_ms < existing.expires_at_ms);
        while self.real_sessions.len() >= MAX_CACHED_REAL_SESSIONS
            && !self.real_sessions.contains_key(&token_hash)
        {
            let evict_key = self
                .real_sessions
                .iter()
                .min_by_key(|(k, c)| (c.expires_at_ms, **k))
                .map(|(k, _)| *k);
            if let Some(k) = evict_key {
                self.real_sessions.remove(&k);
            } else {
                break;
            }
        }
        self.real_sessions.insert(token_hash, claims);
    }

    /// `POST /v1/oauth/token` (RFC 8693 Token Exchange routed through `KleinBottleStateMachine`).
    /// Never leaks a `401/403` oracle: invalid, replayed, or AiTM-mutated VPs twist cleanly onto `sigma = -1`.
    pub fn exchange_token(&mut self, req: TokenExchangeInput) -> Result<TokenExchangeResponse, AdapterError> {
        if req.grant_type != GRANT_TYPE_TOKEN_EXCHANGE {
            return Err(AdapterError::InvalidTokenRequest(format!(
                "unsupported grant_type '{}'",
                req.grant_type
            )));
        }
        if req.subject_token_type != SUBJECT_TOKEN_TYPE_COSE_VP {
            return Err(AdapterError::InvalidTokenRequest(format!(
                "unsupported subject_token_type '{}'",
                req.subject_token_type
            )));
        }

        let action_digest = req
            .base_action_digest
            .unwrap_or_else(|| derive_oidc_login_action_digest(&req.audience, &req.nonce, &req.channel_binding));
        let epoch_t = req.epoch_t.unwrap_or(self.config.epoch_window.active_epoch);
        let zero_nullifier = [0u8; 32];

        // Enforce single-use + 300s TTL stateless challenge redemption without leaking an HTTP oracle:
        // expired, replayed, tampered, or unknown challenge nonces force Klein transition onto -1.
        self.sweep_spent_challenges(req.now_ms);
        let nonce_is_fresh = self.verify_and_consume_stateless_challenge(
            &req.nonce,
            &req.audience,
            &req.channel_binding,
            req.now_ms,
        );
        // A missing or invalid proof takes the same shadow path as a stale nonce, before any spend.
        let pq_cert = self.pq_issuer.as_ref().and_then(|issuer| {
            verify_pq_login_proof(
                req.pq_proof.as_deref()?,
                issuer,
                &KleinBottleStateMachine::claimed_note_root(&req.subject_token_cose),
                PqLoginContext {
                    vp_cose: &req.subject_token_cose,
                    aud: &req.audience,
                    nonce: &req.nonce,
                    channel_binding: &req.channel_binding,
                    hw_epoch_token: req.hw_epoch_token.as_deref().unwrap_or_default(),
                    epoch_t,
                    base_action_digest: req.base_action_digest.as_ref(),
                    pqc_profile: &req.pqc_profile,
                    scope: &req.scope,
                },
                req.now_ms,
            )
        });
        let pq_ok = self.pq_issuer.is_none() || pq_cert.is_some();
        let device_gate = pq_cert
            .and_then(|cert| VerifyingKey::from_bytes(&cert.hw_gate_pk).ok())
            .map(|vk| HardwareCounterEpochGate::new(vk, self.config.epoch_window.active_epoch));

        // Leaf hints are optional and unsigned. Wrong ones may be someone else's doing, so they take the
        // same path as a stale nonce: refused, and never evidence against the device.
        let hints_ok = req.leaf_context.as_ref().is_none_or(|leaf| {
            KleinBottleStateMachine::claimed_note_number(&req.subject_token_cose).is_some_and(|note| {
                leaf.single_pass_ttl == SINGLE_PASS_TTL
                    && (leaf.epoch_t, leaf.leaf_idx) == (epoch_t, note)
                    && leaf.leaf_addr == LeafAddress::derive(&req.audience, &self.route_scope, epoch_t, note)
            })
        });

        let effective_expected_nonce = if nonce_is_fresh && pq_ok && hints_ok {
            req.nonce.as_str()
        } else {
            CONSUMED_OR_UNKNOWN_NONCE_SENTINEL
        };

        // GAP-016: Merge startup RevocationView + live RevocationDeltaFilter + live TrustLog revocations.
        let mut live_revocation_view = self.config.revocation_view.clone();
        live_revocation_view
            .revoked_commitments
            .extend(self.revocation_filter.crl_commitments.iter().copied());
        let live_receipts = self
            .trust_log
            .committed_revocation_receipts()
            .map_err(|e| AdapterError::Klein(KleinError::TelemetryLog(e.to_string())))?;
        for (statement_bytes, receipt_cbor) in live_receipts {
            if let Some(existing) = live_revocation_view
                .revocations
                .iter_mut()
                .find(|entry| entry.statement_bytes == statement_bytes)
            {
                existing.receipt_cbor = receipt_cbor;
            } else {
                live_revocation_view.revocations.push(RevocationReceiptEntry {
                    statement_bytes,
                    receipt_cbor,
                });
            }
        }

        let gate_arg: Option<(&dyn EpochGate, Option<&[u8]>)> = device_gate
            .as_ref()
            .or(self.hw_epoch_gate.as_ref())
            .map(|g| (g as &dyn EpochGate, req.hw_epoch_token.as_deref()));

        let ctx = KleinExpectedContext {
            expected_nonce: effective_expected_nonce,
            expected_aud: &req.audience,
            expected_channel_binding: &req.channel_binding,
            base_action_digest: &action_digest,
            base_nullifier: &zero_nullifier,
            epoch_check: Some((epoch_t, &self.config.epoch_window, gate_arg)),
            trusted_root_pk: &self.config.trusted_root_pk,
            trusted_log_pk: &self.config.trusted_log_pk,
            trusted_log_origin: &self.config.trusted_log_origin,
            witness_policy: &self.config.witness_policy,
            revocation_view: &live_revocation_view,
            now_ms: req.now_ms,
            surgical_decoy: Some(SurgicalDecoyCheck {
                decoy_table: &self.surgical_decoys,
                leaf_ctx: req.leaf_context.as_ref(),
                expected_route_scope: &self.route_scope,
                window: &self.config.epoch_window,
            }),
        };

        self.last_spent_receipt = None;
        let (out, spent_receipt) = self.klein.transition_with_session_metadata_and_receipt(
            &req.subject_token_cose,
            ctx,
            &mut self.registry,
            DEFAULT_SESSION_TTL_MS,
            &req.scope,
            &req.pqc_profile,
        )?;
        self.last_spent_receipt = spent_receipt.map(|r| (epoch_t, r));

        // Only authenticated +1 tokens get RP claim metadata cached under MAX_CACHED_REAL_SESSIONS;
        // -1 twists leave zero heap footprint.
        if let Ok(claims) = self.klein.inspect_session_claims_internal(&out.opaque_token_cbor) {
            if claims.orientation == Orientation::RealPlusOne {
                let token_hash = *blake3::hash(&out.opaque_token_cbor).as_bytes();
                self.cache_real_session_bounded(
                    token_hash,
                    RealSessionClaims {
                        sub: format!("urn:torn-note:c0:{}", hex::encode(claims.claimed_c0)),
                        aud: req.audience,
                        scope: req.scope,
                        pqc_profile: req.pqc_profile,
                        epoch_t,
                        issued_at_ms: claims.issued_at_ms,
                        expires_at_ms: claims.expires_at_ms,
                    },
                    req.now_ms,
                );
            }
        }

        Ok(TokenExchangeResponse {
            access_token: b64url_encode(&out.opaque_token_cbor),
            issued_token_type: ISSUED_TOKEN_TYPE_ACCESS.to_string(),
            token_type: "Bearer".to_string(),
            expires_in: DEFAULT_EXPIRES_IN_SECS,
            next_challenge: b64url_encode(&out.next_challenge_cbor),
        })
    }

    /// A `sigma = -1` response indistinguishable on the wire from a successful exchange.
    ///
    /// `seed` picks the decoy persona. It is hashed under a server secret, so every real token gets
    /// a stable persona of its own, as fakes do, and a caller cannot reproduce it to compare.
    pub fn shadow_token_exchange(
        &mut self,
        seed: &[u8],
        now_ms: u64,
    ) -> Result<TokenExchangeResponse, AdapterError> {
        let persona_key = blake3::derive_key("TORN-ADAPTER/shadow-persona/v1", &self.config.challenge_secret);
        let persona = *blake3::keyed_hash(&persona_key, seed).as_bytes();
        self.exchange_token(TokenExchangeInput {
            grant_type: GRANT_TYPE_TOKEN_EXCHANGE.to_string(),
            subject_token_type: SUBJECT_TOKEN_TYPE_COSE_VP.to_string(),
            subject_token_cose: persona.to_vec(),
            audience: String::new(),
            nonce: String::new(),
            channel_binding: [0; 32],
            base_action_digest: None,
            epoch_t: None,
            pqc_profile: "plonky3-blake3".to_string(),
            scope: "openid profile".to_string(),
            now_ms,
            leaf_context: None,
            hw_epoch_token: None,
            pq_proof: None,
        })
    }

    /// `POST /v1/oauth/introspect` (RFC 7662 Introspection + stateless `-1` shadow labyrinth).
    pub fn introspect_token(&mut self, req: IntrospectInput) -> Result<IntrospectResponse, AdapterError> {
        self.introspect_token_with_key_fallback(&[], req)
    }

    /// Zero-downtime introspection verifying the active `K_trap` first and falling back to
    /// non-retired previous `KleinBottleStateMachine` keys during active key rotation overlap.
    /// Enforces `300s` TTL and supports stateless cross-replica verification from `OpaqueSessionToken`.
    pub fn introspect_token_with_key_fallback(
        &mut self,
        previous_kleins: &[&KleinBottleStateMachine],
        req: IntrospectInput,
    ) -> Result<IntrospectResponse, AdapterError> {
        let is_authenticated_rp = self.verify_rp_secret(req.rp_secret.as_deref());
        let mut token_cbor = b64url_decode(req.token.trim()).unwrap_or_else(|_| req.token.as_bytes().to_vec());

        // Prune expired local session cache entries on every introspection check.
        self.real_sessions
            .retain(|_, claims| req.now_ms < claims.expires_at_ms);

        // Find matching active or overlapping previous Klein verifier.
        let mut matched_prev_idx: Option<usize> = None;
        let mut probing_real_token = false;
        let mut inspected = self.klein.inspect_session_claims_internal(&token_cbor);
        if inspected.is_err() {
            for (idx, prev) in previous_kleins.iter().enumerate() {
                let candidate = prev.inspect_session_claims_internal(&token_cbor);
                if candidate.is_ok() {
                    matched_prev_idx = Some(idx);
                    inspected = candidate;
                    break;
                }
            }
        }

        if let Ok(claims) = inspected {
            if claims.orientation == Orientation::RealPlusOne {
                if is_authenticated_rp {
                    let token_hash = *blake3::hash(&token_cbor).as_bytes();
                    if let Some(local) = self.real_sessions.get(&token_hash) {
                        if req.now_ms < local.expires_at_ms {
                            return Ok(IntrospectResponse {
                                active: true,
                                sub: Some(local.sub.clone()),
                                aud: Some(local.aud.clone()),
                                scope: Some(local.scope.clone()),
                                pqc_profile: Some(local.pqc_profile.clone()),
                                epoch_t: Some(local.epoch_t),
                                next_token: None,
                                next_challenge: None,
                                labyrinth_context: None,
                            });
                        }
                    } else if claims.has_sealed_claims && req.now_ms < claims.expires_at_ms {
                        return Ok(IntrospectResponse {
                            active: true,
                            sub: Some(format!("urn:torn-note:c0:{}", hex::encode(claims.claimed_c0))),
                            aud: Some(claims.aud),
                            scope: Some(claims.scope),
                            pqc_profile: Some(claims.pqc_profile),
                            epoch_t: Some(claims.epoch_t),
                            next_token: None,
                            next_challenge: None,
                            labyrinth_context: None,
                        });
                    }
                }
                if is_authenticated_rp {
                    return Ok(IntrospectResponse {
                        active: false,
                        sub: None,
                        aud: None,
                        scope: None,
                        pqc_profile: None,
                        epoch_t: None,
                        next_token: None,
                        next_challenge: None,
                        labyrinth_context: None,
                    });
                }
                // Answer an anonymous caller exactly as for a fake token. A bare `active: false`
                // here would reveal that the token is real.
                let decoy = self.shadow_token_exchange(&token_cbor, req.now_ms)?;
                token_cbor = b64url_decode(&decoy.access_token).unwrap_or_default();
                matched_prev_idx = None;
                probing_real_token = true;
            }
        }

        // Shadow manifold (-1) or malformed/forged token: stateless O(1) RAM labyrinth step + Neck trap.
        let active_klein = matched_prev_idx
            .map(|idx| previous_kleins[idx])
            .unwrap_or(&self.klein);
        // Each step of a shadow session is reported once, however often its token is replayed. Steps
        // cost their author nothing, so they are also limited in total, except the one that revokes a
        // real device.
        let shadow = active_klein.inspect_session_claims_internal(&token_cbor).ok();
        let report = shadow.filter(|_| !probing_real_token).is_some_and(|claims| {
            if claims.depth.saturating_add(1) < active_klein.d_neck() {
                return false;
            }
            let revokes = claims.c0_provenance_verified
                && !self.revocation_filter.is_commitment_revoked(&claims.claimed_c0);
            let depth = claims.depth.to_be_bytes();
            let id = *blake3::hash(&[&claims.claimed_c0[..], &claims.claimed_eta, &depth].concat()).as_bytes();
            (revokes || self.reported_shadows.len() < MAX_REPORTED_SHADOWS) && self.reported_shadows.insert(id)
        });
        let mut wrefs: Vec<&mut Witness> = self.witnesses.iter_mut().collect();
        let step = active_klein.advance_shadow_session(
            &token_cbor,
            &req.probe_payload,
            report.then_some(KleinNeckSink {
                trust_log: &mut self.trust_log,
                witnesses: &mut wrefs,
                revocation_filter: &mut self.revocation_filter,
            }),
            req.now_ms,
        )?;

        if is_authenticated_rp {
            // Honest Resource Server channel: NEVER grant privilege (`active: false`).
            return Ok(IntrospectResponse {
                active: false,
                sub: None,
                aud: None,
                scope: None,
                pqc_profile: None,
                epoch_t: None,
                next_token: None,
                next_challenge: None,
                labyrinth_context: None,
            });
        }

        // Unauthenticated / bot caller: feed expanding synthetic labyrinth context on the -1 manifold.
        let env: torn_note_vc_envelope::klein_manifold::NextChallengeEnvelope =
            ciborium::de::from_reader(step.output.next_challenge_cbor.as_slice())
                .map_err(|e| KleinError::Codec(e.to_string()))?;
        let labyrinth_preview = String::from_utf8_lossy(&env.delegation_scope_blob).into_owned();

        Ok(IntrospectResponse {
            active: false,
            sub: None,
            aud: None,
            scope: None,
            pqc_profile: None,
            epoch_t: None,
            next_token: Some(b64url_encode(&step.output.opaque_token_cbor)),
            next_challenge: Some(b64url_encode(&step.output.next_challenge_cbor)),
            labyrinth_context: Some(labyrinth_preview),
        })
    }
}
