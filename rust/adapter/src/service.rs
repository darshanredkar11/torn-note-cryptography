use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::gossip::RevocationDeltaFilter;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::surgical_decoy::{
    AddressBlindLeafContext, LeafAddress, SurgicalDecoyTable,
};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::RevocationView;
use torn_note_vc_envelope::klein_manifold::{
    KleinBottleStateMachine, KleinError, KleinExpectedContext, KleinNeckSink, Orientation,
    SurgicalDecoyCheck,
};

use crate::codec::{b64url_decode, b64url_encode, derive_oidc_login_action_digest, parse_channel_binding_32};
use crate::jwks::{build_isolated_jwks, LegacyJwksDocument, PqcJwksDocument};

pub const GRANT_TYPE_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const SUBJECT_TOKEN_TYPE_COSE_VP: &str = "urn:torn-note:params:oauth:token-type:cose-vp";
pub const ISSUED_TOKEN_TYPE_ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const DEFAULT_EXPIRES_IN_SECS: u64 = 300;
pub const MAX_OPAQUE_ACCESS_TOKEN_BYTES: usize = 300;
pub const MAX_PENDING_CHALLENGES: usize = 16_384;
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
    pub registry: NullifierRegistry,
    pub trust_log: TrustLog,
    pub witnesses: Vec<Witness>,
    pub revocation_filter: RevocationDeltaFilter,
    pub surgical_decoys: SurgicalDecoyTable,
    pub route_scope: String,
    challenge_counter: u64,
    /// Bounded FIFO of active, unredeemed `/v1/auth/challenge` nonces (capped at `MAX_PENDING_CHALLENGES`).
    /// Prevents OAuth/OIDC replay of already-redeemed `(eta, tx_digest)` assertions across `/v1/oauth/token`.
    pending_challenges: BTreeSet<String>,
    pending_challenge_fifo: VecDeque<String>,
    /// Stores authenticated claims ONLY when `orientation == Orientation::RealPlusOne`.
    /// Zero allocations happen on `Orientation::ShadowMinusOne`.
    real_sessions: BTreeMap<[u8; 32], RealSessionClaims>,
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
            registry,
            trust_log,
            witnesses,
            revocation_filter: RevocationDeltaFilter::new(2048, 4),
            surgical_decoys: SurgicalDecoyTable::new(surgical_delta),
            route_scope: "/v1/oauth/token".to_string(),
            challenge_counter: 0,
            pending_challenges: BTreeSet::new(),
            pending_challenge_fifo: VecDeque::new(),
            real_sessions: BTreeMap::new(),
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

    pub fn with_route_scope(mut self, scope: impl Into<String>) -> Self {
        self.route_scope = scope.into();
        self
    }

    pub fn decoy_leaf(&mut self, leaf_addr: LeafAddress, epoch_t: u64) {
        self.surgical_decoys.decoy_leaf(leaf_addr, epoch_t);
    }

    pub fn is_leaf_decoyed(&self, leaf_addr: LeafAddress, epoch_t: u64) -> bool {
        self.surgical_decoys.is_decoyed(leaf_addr, epoch_t)
    }

    pub fn advance_surgical_epoch(&mut self, active_epoch: u64) -> usize {
        self.config.epoch_window.active_epoch = active_epoch;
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

    fn verify_rp_secret(&self, candidate: Option<&str>) -> bool {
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

    /// `POST /v1/auth/challenge`: issues a fresh channel-bound cryptographic nonce and PQC profiles
    /// without allocating per-client server state.
    pub fn issue_challenge(&mut self, req: ChallengeRequest) -> Result<ChallengeResponse, AdapterError> {
        let aud = req.aud.trim();
        if aud.is_empty() {
            return Err(AdapterError::InvalidChallengeRequest("aud must not be empty".to_string()));
        }
        let cb = parse_channel_binding_32(&req.channel_binding)
            .map_err(AdapterError::InvalidChallengeRequest)?;

        self.challenge_counter = self.challenge_counter.wrapping_add(1);
        let mut h = blake3::Hasher::new();
        h.update(b"TORN-ADAPTER/challenge-nonce/v1\0");
        h.update(&self.config.challenge_secret);
        h.update(&self.challenge_counter.to_be_bytes());
        h.update(&(aud.len() as u32).to_be_bytes());
        h.update(aud.as_bytes());
        h.update(&cb);
        let nonce_raw = *h.finalize().as_bytes();
        let nonce = format!("tn4_{}", b64url_encode(&nonce_raw[..24]));
        let base_action_digest = derive_oidc_login_action_digest(aud, &nonce, &cb);

        if self.pending_challenges.insert(nonce.clone()) {
            self.pending_challenge_fifo.push_back(nonce.clone());
            while self.pending_challenge_fifo.len() > MAX_PENDING_CHALLENGES {
                if let Some(evicted) = self.pending_challenge_fifo.pop_front() {
                    self.pending_challenges.remove(&evicted);
                }
            }
        }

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

        // Enforce single-use challenge redemption without leaking an HTTP oracle:
        // replayed or unknown challenge nonces force Klein transition onto the -1 shadow manifold.
        let nonce_is_fresh = self.pending_challenges.remove(&req.nonce);
        let effective_expected_nonce = if nonce_is_fresh {
            req.nonce.as_str()
        } else {
            CONSUMED_OR_UNKNOWN_NONCE_SENTINEL
        };

        let ctx = KleinExpectedContext {
            expected_nonce: effective_expected_nonce,
            expected_aud: &req.audience,
            expected_channel_binding: &req.channel_binding,
            base_action_digest: &action_digest,
            base_nullifier: &zero_nullifier,
            epoch_check: Some((epoch_t, &self.config.epoch_window, None)),
            trusted_root_pk: &self.config.trusted_root_pk,
            trusted_log_pk: &self.config.trusted_log_pk,
            trusted_log_origin: &self.config.trusted_log_origin,
            witness_policy: &self.config.witness_policy,
            revocation_view: &self.config.revocation_view,
            now_ms: req.now_ms,
            surgical_decoy: req.leaf_context.as_ref().map(|leaf_ctx| SurgicalDecoyCheck {
                decoy_table: &self.surgical_decoys,
                leaf_ctx,
                expected_route_scope: &self.route_scope,
                window: &self.config.epoch_window,
            }),
        };

        let out = self
            .klein
            .transition(&req.subject_token_cose, ctx, &mut self.registry)?;

        // Only authenticated +1 tokens get RP claim metadata cached; -1 twists leave zero heap footprint.
        if let Ok((Orientation::RealPlusOne, _depth, c0)) =
            self.klein.inspect_orientation_internal(&out.opaque_token_cbor)
        {
            let token_hash = *blake3::hash(&out.opaque_token_cbor).as_bytes();
            self.real_sessions.insert(
                token_hash,
                RealSessionClaims {
                    sub: format!("urn:torn-note:c0:{}", hex::encode(c0)),
                    aud: req.audience,
                    scope: req.scope,
                    pqc_profile: req.pqc_profile,
                    epoch_t,
                },
            );
        }

        Ok(TokenExchangeResponse {
            access_token: b64url_encode(&out.opaque_token_cbor),
            issued_token_type: ISSUED_TOKEN_TYPE_ACCESS.to_string(),
            token_type: "Bearer".to_string(),
            expires_in: DEFAULT_EXPIRES_IN_SECS,
            next_challenge: b64url_encode(&out.next_challenge_cbor),
        })
    }

    /// `POST /v1/oauth/introspect` (RFC 7662 Introspection + stateless `-1` shadow labyrinth).
    pub fn introspect_token(&mut self, req: IntrospectInput) -> Result<IntrospectResponse, AdapterError> {
        self.introspect_token_with_key_fallback(&[], req)
    }

    /// Zero-downtime introspection verifying the active `K_trap` first and falling back to
    /// non-retired previous `KleinBottleStateMachine` keys during active key rotation overlap.
    pub fn introspect_token_with_key_fallback(
        &mut self,
        previous_kleins: &[&KleinBottleStateMachine],
        req: IntrospectInput,
    ) -> Result<IntrospectResponse, AdapterError> {
        let is_authenticated_rp = self.verify_rp_secret(req.rp_secret.as_deref());
        let token_cbor = b64url_decode(req.token.trim()).unwrap_or_else(|_| req.token.as_bytes().to_vec());

        // Find matching active or overlapping previous Klein verifier.
        let mut matched_prev_idx: Option<usize> = None;
        let mut inspected = self.klein.inspect_orientation_internal(&token_cbor);
        if inspected.is_err() {
            for (idx, prev) in previous_kleins.iter().enumerate() {
                let candidate = prev.inspect_orientation_internal(&token_cbor);
                if candidate.is_ok() {
                    matched_prev_idx = Some(idx);
                    inspected = candidate;
                    break;
                }
            }
        }

        if let Ok((Orientation::RealPlusOne, _depth, _c0)) = inspected {
            if is_authenticated_rp {
                let token_hash = *blake3::hash(&token_cbor).as_bytes();
                if let Some(claims) = self.real_sessions.get(&token_hash) {
                    return Ok(IntrospectResponse {
                        active: true,
                        sub: Some(claims.sub.clone()),
                        aud: Some(claims.aud.clone()),
                        scope: Some(claims.scope.clone()),
                        pqc_profile: Some(claims.pqc_profile.clone()),
                        epoch_t: Some(claims.epoch_t),
                        next_token: None,
                        next_challenge: None,
                        labyrinth_context: None,
                    });
                }
            }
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

        // Shadow manifold (-1) or malformed/forged token: stateless O(1) RAM labyrinth step + Neck trap.
        let active_klein = matched_prev_idx
            .map(|idx| previous_kleins[idx])
            .unwrap_or(&self.klein);
        let mut wrefs: Vec<&mut Witness> = self.witnesses.iter_mut().collect();
        let step = active_klein.advance_shadow_session(
            &token_cbor,
            &req.probe_payload,
            Some(KleinNeckSink {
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
