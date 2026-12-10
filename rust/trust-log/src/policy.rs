use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::merkle::Digest;
use crate::pqc::{HybridKeypair, HybridPublicKey, PqPublicKey, PqSignature, SignatureSuite};

const DELEGATE_DOMAIN: &[u8] = b"TORN-TRUSTLOG/delegate/v1\0";
const BATCH_DOMAIN: &[u8] = b"TORN-TRUSTLOG/batch/v1\0";
const REVOKE_DOMAIN: &[u8] = b"TORN-TRUSTLOG/revoke/v1\0";
const SPEND_ANCHOR_DOMAIN: &[u8] = b"TORN-TRUSTLOG/spend-batch-anchor/v1\0";
const KLEIN_TRAP_DOMAIN: &[u8] = b"TORN-TRUSTLOG/klein-trap/v1\0";
const POLICY_V2_DOMAIN: &[u8] = b"TORN-TRUSTLOG/v2-ext\0";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("invalid signature encoding or cryptographic verification failed")]
    InvalidSignature,
    #[error("delegation limits must be positive (max_note_count >= 1, max_batches >= 1)")]
    ZeroQuotaLimit,
    #[error("unknown delegate '{0}'")]
    UnknownDelegate(String),
    #[error("delegate '{delegate_id}' is revoked at epoch {revoked_epoch} (cert epoch {cert_epoch})")]
    DelegateRevoked {
        delegate_id: String,
        cert_epoch: u64,
        revoked_epoch: u64,
    },
    #[error("delegation expired: valid_until_ms={valid_until_ms}, now_ms={now_ms}")]
    DelegationExpired { valid_until_ms: u64, now_ms: u64 },
    #[error("batch note_count {note_count} invalid (allowed 1..={max_note_count})")]
    NoteQuotaExceeded { note_count: u64, max_note_count: u64 },
    #[error("delegate '{delegate_id}' exhausted max_batches={max_batches}")]
    BatchQuotaExceeded {
        delegate_id: String,
        max_batches: u64,
    },
    #[error("expected batch_seq={expected}, got {got}")]
    InvalidBatchSequence { expected: u64, got: u64 },
    #[error("duplicate batch_id '{0}'")]
    DuplicateBatchId(String),
    #[error("non-monotonic revocation epoch for '{delegate_id}': last={last_epoch}, got={new_epoch}")]
    NonMonotonicRevocation {
        delegate_id: String,
        last_epoch: u64,
        new_epoch: u64,
    },
    #[error("spend batch anchor must commit to at least one nullifier")]
    EmptySpendAnchor,
    #[error("unexpected spend anchor epoch for shard {shard_id}: expected {expected}, got {got}")]
    NonMonotonicAnchorEpoch {
        shard_id: u32,
        expected: u64,
        got: u64,
    },
    #[error("shard public key mismatch for registry '{registry_id}' shard {shard_id}")]
    ShardKeyMismatch { registry_id: String, shard_id: u32 },
    #[error("canonical serialization failed")]
    SerializationFailed,
    #[error("velocity circuit breaker tripped for '{delegate_id}': window_sum={current_window_notes} + {attempted_notes} > max_notes_per_window={max_notes_per_window}")]
    VelocityCircuitBreakerTripped {
        delegate_id: String,
        current_window_notes: u64,
        attempted_notes: u64,
        max_notes_per_window: u64,
    },
    #[error("witness quarantine cooldown active for '{delegate_id}' until epoch {quarantine_until_epoch} (got {got_epoch})")]
    QuarantineCooldownActive {
        delegate_id: String,
        quarantine_until_epoch: u64,
        got_epoch: u64,
    },
    #[error("non-monotonic issued_epoch for '{delegate_id}': last={last_epoch}, got={got_epoch}")]
    NonMonotonicIssuedEpoch {
        delegate_id: String,
        last_epoch: u64,
        got_epoch: u64,
    },
    #[error("hybrid post-quantum signature required but missing or invalid")]
    HybridPqRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VelocityPolicyConfig {
    pub max_notes_per_window: u64,
    pub window_epochs: u64,
    pub quarantine_threshold: u64,
    pub quarantine_epochs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationCert {
    pub delegate_id: String,
    pub delegate_pk: [u8; 32],
    pub max_note_count: u64,
    pub max_batches: u64,
    pub asset_scope: String,
    pub valid_until_ms: u64,
    pub revocation_epoch: u64,
    pub root_signature: Vec<u8>,
    #[serde(default)]
    pub signature_suite: SignatureSuite,
    #[serde(default)]
    pub delegate_pq_pk: Option<PqPublicKey>,
    #[serde(default)]
    pub root_pq_signature: Option<PqSignature>,
    #[serde(default)]
    pub velocity_policy: Option<VelocityPolicyConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchManifest {
    pub delegate_id: String,
    pub batch_id: String,
    pub batch_seq: u64,
    pub note_count: u64,
    pub merkle_root: Digest,
    pub delegate_signature: Vec<u8>,
    #[serde(default)]
    pub signature_suite: SignatureSuite,
    #[serde(default)]
    pub issued_epoch: u64,
    #[serde(default)]
    pub tripwire_commitments: Vec<Digest>,
    #[serde(default)]
    pub delegate_pq_signature: Option<PqSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationEvent {
    pub delegate_id: String,
    pub revocation_epoch: u64,
    pub reason: String,
    pub root_signature: Vec<u8>,
    #[serde(default)]
    pub signature_suite: SignatureSuite,
    #[serde(default)]
    pub root_pq_signature: Option<PqSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendBatchAnchor {
    pub registry_id: String,
    pub shard_id: u32,
    pub epoch: u64,
    pub nullifier_count: u64,
    pub nullifier_root: Digest,
    pub shard_pk: [u8; 32],
    pub signature: Vec<u8>,
    #[serde(default)]
    pub signature_suite: SignatureSuite,
    #[serde(default)]
    pub shard_pq_pk: Option<PqPublicKey>,
    #[serde(default)]
    pub pq_signature: Option<PqSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KleinTrapTelemetry {
    pub telemetry_id: String,
    pub claimed_c0: Digest,
    pub claimed_eta: [u8; 32],
    pub channel_fingerprint: [u8; 32],
    pub trap_depth: u32,
    pub emitted_at_ms: u64,
    pub reporter_pk: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrustLogEvent {
    Delegate(DelegationCert),
    Batch(BatchManifest),
    Revoke(RevocationEvent),
    SpendBatchAnchor(SpendBatchAnchor),
    KleinTrap(KleinTrapTelemetry),
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("field fits u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

impl DelegationCert {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::from(DELEGATE_DOMAIN);
        push_len_prefixed(&mut out, self.delegate_id.as_bytes());
        push_len_prefixed(&mut out, &self.delegate_pk);
        out.extend_from_slice(&self.max_note_count.to_be_bytes());
        out.extend_from_slice(&self.max_batches.to_be_bytes());
        push_len_prefixed(&mut out, self.asset_scope.as_bytes());
        out.extend_from_slice(&self.valid_until_ms.to_be_bytes());
        out.extend_from_slice(&self.revocation_epoch.to_be_bytes());
        if self.signature_suite == SignatureSuite::HybridPq
            || self.delegate_pq_pk.is_some()
            || self.velocity_policy.is_some()
        {
            out.extend_from_slice(POLICY_V2_DOMAIN);
            out.push(u8::from(self.signature_suite == SignatureSuite::HybridPq));
            if let Some(pq_pk) = &self.delegate_pq_pk {
                out.push(1);
                out.extend_from_slice(&pq_pk.pk_seed);
                out.extend_from_slice(&pq_pk.root);
            } else {
                out.push(0);
            }
            if let Some(vp) = &self.velocity_policy {
                out.push(1);
                out.extend_from_slice(&vp.max_notes_per_window.to_be_bytes());
                out.extend_from_slice(&vp.window_epochs.to_be_bytes());
                out.extend_from_slice(&vp.quarantine_threshold.to_be_bytes());
                out.extend_from_slice(&vp.quarantine_epochs.to_be_bytes());
            } else {
                out.push(0);
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        root_key: &SigningKey,
        delegate_id: impl Into<String>,
        delegate_pk: [u8; 32],
        max_note_count: u64,
        max_batches: u64,
        asset_scope: impl Into<String>,
        valid_until_ms: u64,
        revocation_epoch: u64,
    ) -> Self {
        let mut cert = Self {
            delegate_id: delegate_id.into(),
            delegate_pk,
            max_note_count,
            max_batches,
            asset_scope: asset_scope.into(),
            valid_until_ms,
            revocation_epoch,
            root_signature: Vec::new(),
            signature_suite: SignatureSuite::ClassicalEd25519,
            delegate_pq_pk: None,
            root_pq_signature: None,
            velocity_policy: None,
        };
        let sig = root_key.sign(&cert.canonical_signing_bytes());
        cert.root_signature = sig.to_bytes().to_vec();
        cert
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_hybrid(
        root_keypair: &HybridKeypair,
        delegate_id: impl Into<String>,
        delegate_hybrid_pk: &HybridPublicKey,
        max_note_count: u64,
        max_batches: u64,
        asset_scope: impl Into<String>,
        valid_until_ms: u64,
        revocation_epoch: u64,
        velocity_policy: Option<VelocityPolicyConfig>,
    ) -> Self {
        let mut cert = Self {
            delegate_id: delegate_id.into(),
            delegate_pk: delegate_hybrid_pk.ed25519_pk,
            max_note_count,
            max_batches,
            asset_scope: asset_scope.into(),
            valid_until_ms,
            revocation_epoch,
            root_signature: Vec::new(),
            signature_suite: SignatureSuite::HybridPq,
            delegate_pq_pk: Some(delegate_hybrid_pk.pq_pk.clone()),
            root_pq_signature: None,
            velocity_policy,
        };
        let hybrid_sig = root_keypair.sign_hybrid(&cert.canonical_signing_bytes());
        cert.root_signature = hybrid_sig.ed25519_sig;
        cert.root_pq_signature = hybrid_sig.pq_sig;
        cert
    }
}

impl BatchManifest {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::from(BATCH_DOMAIN);
        push_len_prefixed(&mut out, self.delegate_id.as_bytes());
        push_len_prefixed(&mut out, self.batch_id.as_bytes());
        out.extend_from_slice(&self.batch_seq.to_be_bytes());
        out.extend_from_slice(&self.note_count.to_be_bytes());
        push_len_prefixed(&mut out, &self.merkle_root);
        if self.signature_suite == SignatureSuite::HybridPq
            || self.issued_epoch > 0
            || !self.tripwire_commitments.is_empty()
        {
            out.extend_from_slice(POLICY_V2_DOMAIN);
            out.push(u8::from(self.signature_suite == SignatureSuite::HybridPq));
            out.extend_from_slice(&self.issued_epoch.to_be_bytes());
            out.extend_from_slice(&(self.tripwire_commitments.len() as u32).to_be_bytes());
            for c in &self.tripwire_commitments {
                out.extend_from_slice(c);
            }
        }
        out
    }

    pub fn sign(
        delegate_key: &SigningKey,
        delegate_id: impl Into<String>,
        batch_id: impl Into<String>,
        batch_seq: u64,
        note_count: u64,
        merkle_root: Digest,
    ) -> Self {
        let mut batch = Self {
            delegate_id: delegate_id.into(),
            batch_id: batch_id.into(),
            batch_seq,
            note_count,
            merkle_root,
            delegate_signature: Vec::new(),
            signature_suite: SignatureSuite::ClassicalEd25519,
            issued_epoch: 0,
            tripwire_commitments: Vec::new(),
            delegate_pq_signature: None,
        };
        let sig = delegate_key.sign(&batch.canonical_signing_bytes());
        batch.delegate_signature = sig.to_bytes().to_vec();
        batch
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_v2_hybrid(
        delegate_keypair: &HybridKeypair,
        delegate_id: impl Into<String>,
        batch_id: impl Into<String>,
        batch_seq: u64,
        note_count: u64,
        merkle_root: Digest,
        issued_epoch: u64,
        tripwire_commitments: Vec<Digest>,
    ) -> Self {
        let mut batch = Self {
            delegate_id: delegate_id.into(),
            batch_id: batch_id.into(),
            batch_seq,
            note_count,
            merkle_root,
            delegate_signature: Vec::new(),
            signature_suite: SignatureSuite::HybridPq,
            issued_epoch,
            tripwire_commitments,
            delegate_pq_signature: None,
        };
        let hybrid_sig = delegate_keypair.sign_hybrid(&batch.canonical_signing_bytes());
        batch.delegate_signature = hybrid_sig.ed25519_sig;
        batch.delegate_pq_signature = hybrid_sig.pq_sig;
        batch
    }
}

impl RevocationEvent {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::from(REVOKE_DOMAIN);
        push_len_prefixed(&mut out, self.delegate_id.as_bytes());
        out.extend_from_slice(&self.revocation_epoch.to_be_bytes());
        push_len_prefixed(&mut out, self.reason.as_bytes());
        if self.signature_suite == SignatureSuite::HybridPq {
            out.extend_from_slice(POLICY_V2_DOMAIN);
            out.push(1);
        }
        out
    }

    pub fn sign(
        root_key: &SigningKey,
        delegate_id: impl Into<String>,
        revocation_epoch: u64,
        reason: impl Into<String>,
    ) -> Self {
        let mut ev = Self {
            delegate_id: delegate_id.into(),
            revocation_epoch,
            reason: reason.into(),
            root_signature: Vec::new(),
            signature_suite: SignatureSuite::ClassicalEd25519,
            root_pq_signature: None,
        };
        let sig = root_key.sign(&ev.canonical_signing_bytes());
        ev.root_signature = sig.to_bytes().to_vec();
        ev
    }

    pub fn sign_hybrid(
        root_keypair: &HybridKeypair,
        delegate_id: impl Into<String>,
        revocation_epoch: u64,
        reason: impl Into<String>,
    ) -> Self {
        let mut ev = Self {
            delegate_id: delegate_id.into(),
            revocation_epoch,
            reason: reason.into(),
            root_signature: Vec::new(),
            signature_suite: SignatureSuite::HybridPq,
            root_pq_signature: None,
        };
        let hybrid_sig = root_keypair.sign_hybrid(&ev.canonical_signing_bytes());
        ev.root_signature = hybrid_sig.ed25519_sig;
        ev.root_pq_signature = hybrid_sig.pq_sig;
        ev
    }
}

impl SpendBatchAnchor {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::from(SPEND_ANCHOR_DOMAIN);
        push_len_prefixed(&mut out, self.registry_id.as_bytes());
        out.extend_from_slice(&self.shard_id.to_be_bytes());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.nullifier_count.to_be_bytes());
        push_len_prefixed(&mut out, &self.nullifier_root);
        push_len_prefixed(&mut out, &self.shard_pk);
        if self.signature_suite == SignatureSuite::HybridPq || self.shard_pq_pk.is_some() {
            out.extend_from_slice(POLICY_V2_DOMAIN);
            out.push(u8::from(self.signature_suite == SignatureSuite::HybridPq));
            if let Some(pq) = &self.shard_pq_pk {
                out.extend_from_slice(&pq.pk_seed);
                out.extend_from_slice(&pq.root);
            }
        }
        out
    }

    pub fn sign(
        shard_key: &SigningKey,
        registry_id: impl Into<String>,
        shard_id: u32,
        epoch: u64,
        nullifier_count: u64,
        nullifier_root: Digest,
    ) -> Self {
        let mut anchor = Self {
            registry_id: registry_id.into(),
            shard_id,
            epoch,
            nullifier_count,
            nullifier_root,
            shard_pk: shard_key.verifying_key().to_bytes(),
            signature: Vec::new(),
            signature_suite: SignatureSuite::ClassicalEd25519,
            shard_pq_pk: None,
            pq_signature: None,
        };
        let sig = shard_key.sign(&anchor.canonical_signing_bytes());
        anchor.signature = sig.to_bytes().to_vec();
        anchor
    }

    pub fn sign_hybrid(
        shard_keypair: &HybridKeypair,
        registry_id: impl Into<String>,
        shard_id: u32,
        epoch: u64,
        nullifier_count: u64,
        nullifier_root: Digest,
    ) -> Self {
        let mut anchor = Self {
            registry_id: registry_id.into(),
            shard_id,
            epoch,
            nullifier_count,
            nullifier_root,
            shard_pk: shard_keypair.ed25519.verifying_key().to_bytes(),
            signature: Vec::new(),
            signature_suite: SignatureSuite::HybridPq,
            shard_pq_pk: Some(shard_keypair.pq.public_key()),
            pq_signature: None,
        };
        let hybrid_sig = shard_keypair.sign_hybrid(&anchor.canonical_signing_bytes());
        anchor.signature = hybrid_sig.ed25519_sig;
        anchor.pq_signature = hybrid_sig.pq_sig;
        anchor
    }
}

impl KleinTrapTelemetry {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::from(KLEIN_TRAP_DOMAIN);
        push_len_prefixed(&mut out, self.telemetry_id.as_bytes());
        out.extend_from_slice(&self.claimed_c0);
        out.extend_from_slice(&self.claimed_eta);
        out.extend_from_slice(&self.channel_fingerprint);
        out.extend_from_slice(&self.trap_depth.to_be_bytes());
        out.extend_from_slice(&self.emitted_at_ms.to_be_bytes());
        out.extend_from_slice(&self.reporter_pk);
        out
    }

    pub fn sign(
        reporter_key: &SigningKey,
        telemetry_id: impl Into<String>,
        claimed_c0: Digest,
        claimed_eta: [u8; 32],
        channel_fingerprint: [u8; 32],
        trap_depth: u32,
        emitted_at_ms: u64,
    ) -> Self {
        let mut ev = Self {
            telemetry_id: telemetry_id.into(),
            claimed_c0,
            claimed_eta,
            channel_fingerprint,
            trap_depth,
            emitted_at_ms,
            reporter_pk: reporter_key.verifying_key().to_bytes(),
            signature: Vec::new(),
        };
        let sig = reporter_key.sign(&ev.canonical_signing_bytes());
        ev.signature = sig.to_bytes().to_vec();
        ev
    }
}

impl TrustLogEvent {
    /// Deterministic CBOR encoding hashed directly into `LogCRHF` (`0x00 || payload`).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, PolicyError> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(self, &mut out).map_err(|_| PolicyError::SerializationFailed)?;
        Ok(out)
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        ciborium::de::from_reader(bytes).map_err(|_| PolicyError::SerializationFailed)
    }
}

fn verify_ed25519(pk: &[u8; 32], message: &[u8], sig_bytes: &[u8]) -> Result<(), PolicyError> {
    let verifying = VerifyingKey::from_bytes(pk).map_err(|_| PolicyError::InvalidPublicKey)?;
    let sig = Signature::from_slice(sig_bytes).map_err(|_| PolicyError::InvalidSignature)?;
    verifying
        .verify(message, &sig)
        .map_err(|_| PolicyError::InvalidSignature)
}

/// Stateful RFC 9943 Registration Policy tracking active Tier-1 delegations,
/// monotonic revocations, issued batch/note counts, HybridPq enforcement, and velocity breakers.
#[derive(Debug, Clone)]
pub struct RegistrationPolicy {
    root_pk: [u8; 32],
    root_pq_pk: Option<PqPublicKey>,
    delegations: HashMap<String, DelegationCert>,
    revocations: HashMap<String, u64>,
    issued_batches: HashMap<String, u64>,
    issued_notes: HashMap<String, u64>,
    seen_batch_ids: HashSet<String>,
    next_anchor_epoch: HashMap<(String, u32), u64>,
    shard_keys: HashMap<(String, u32), [u8; 32]>,
    shard_pq_keys: HashMap<(String, u32), PqPublicKey>,
    /// Sliding-window velocity log per delegate: `(issued_epoch, note_count)`.
    velocity_history: HashMap<String, Vec<(u64, u64)>>,
    last_issued_epoch: HashMap<String, u64>,
    quarantine_until_epoch: HashMap<String, u64>,
}

impl RegistrationPolicy {
    pub fn new(root_pk: [u8; 32]) -> Self {
        Self {
            root_pk,
            root_pq_pk: None,
            delegations: HashMap::new(),
            revocations: HashMap::new(),
            issued_batches: HashMap::new(),
            issued_notes: HashMap::new(),
            seen_batch_ids: HashSet::new(),
            next_anchor_epoch: HashMap::new(),
            shard_keys: HashMap::new(),
            shard_pq_keys: HashMap::new(),
            velocity_history: HashMap::new(),
            last_issued_epoch: HashMap::new(),
            quarantine_until_epoch: HashMap::new(),
        }
    }

    pub fn new_hybrid(root_hybrid_pk: &HybridPublicKey) -> Self {
        let mut p = Self::new(root_hybrid_pk.ed25519_pk);
        p.root_pq_pk = Some(root_hybrid_pk.pq_pk.clone());
        p
    }

    pub fn window_note_sum(&self, delegate_id: &str, w_start: u64, w_end_inclusive: u64) -> u64 {
        self.velocity_history
            .get(delegate_id)
            .map(|hist| {
                hist.iter()
                    .filter(|&&(ep, _)| ep >= w_start && ep <= w_end_inclusive)
                    .map(|&(_, n)| n)
                    .sum()
            })
            .unwrap_or(0)
    }

    fn verify_suite_sig(
        ed_pk: &[u8; 32],
        pq_pk: Option<&PqPublicKey>,
        suite: SignatureSuite,
        msg: &[u8],
        ed_sig: &[u8],
        pq_sig: Option<&PqSignature>,
    ) -> Result<(), PolicyError> {
        verify_ed25519(ed_pk, msg, ed_sig)?;
        if suite == SignatureSuite::HybridPq {
            let pk = pq_pk.ok_or(PolicyError::HybridPqRequired)?;
            let sig = pq_sig.ok_or(PolicyError::HybridPqRequired)?;
            pk.verify(msg, sig)
                .map_err(|_| PolicyError::InvalidSignature)?;
        }
        Ok(())
    }

    pub fn root_pk(&self) -> &[u8; 32] {
        &self.root_pk
    }

    pub fn issued_batch_count(&self, delegate_id: &str) -> u64 {
        self.issued_batches.get(delegate_id).copied().unwrap_or(0)
    }

    pub fn issued_note_count(&self, delegate_id: &str) -> u64 {
        self.issued_notes.get(delegate_id).copied().unwrap_or(0)
    }

    pub fn is_revoked(&self, delegate_id: &str, cert_epoch: u64) -> Option<u64> {
        self.revocations
            .get(delegate_id)
            .copied()
            .filter(|&revoked_epoch| cert_epoch <= revoked_epoch)
    }

    pub fn active_delegation(&self, delegate_id: &str) -> Option<&DelegationCert> {
        let cert = self.delegations.get(delegate_id)?;
        if self.is_revoked(delegate_id, cert.revocation_epoch).is_some() {
            return None;
        }
        Some(cert)
    }

    pub fn validate_and_apply(&mut self, event: &TrustLogEvent, now_ms: u64) -> Result<(), PolicyError> {
        match event {
            TrustLogEvent::Delegate(cert) => {
                if self.root_pq_pk.is_some() && cert.signature_suite != SignatureSuite::HybridPq {
                    return Err(PolicyError::HybridPqRequired);
                }
                Self::verify_suite_sig(
                    &self.root_pk,
                    self.root_pq_pk.as_ref(),
                    cert.signature_suite,
                    &cert.canonical_signing_bytes(),
                    &cert.root_signature,
                    cert.root_pq_signature.as_ref(),
                )?;
                if cert.max_note_count == 0 || cert.max_batches == 0 {
                    return Err(PolicyError::ZeroQuotaLimit);
                }
                if let Some(revoked_epoch) = self.is_revoked(&cert.delegate_id, cert.revocation_epoch) {
                    return Err(PolicyError::DelegateRevoked {
                        delegate_id: cert.delegate_id.clone(),
                        cert_epoch: cert.revocation_epoch,
                        revoked_epoch,
                    });
                }
                if now_ms > cert.valid_until_ms {
                    return Err(PolicyError::DelegationExpired {
                        valid_until_ms: cert.valid_until_ms,
                        now_ms,
                    });
                }
                self.delegations.insert(cert.delegate_id.clone(), cert.clone());
                Ok(())
            }
            TrustLogEvent::Revoke(ev) => {
                Self::verify_suite_sig(
                    &self.root_pk,
                    self.root_pq_pk.as_ref(),
                    ev.signature_suite,
                    &ev.canonical_signing_bytes(),
                    &ev.root_signature,
                    ev.root_pq_signature.as_ref(),
                )?;
                if let Some(&last) = self.revocations.get(&ev.delegate_id) {
                    if ev.revocation_epoch <= last {
                        return Err(PolicyError::NonMonotonicRevocation {
                            delegate_id: ev.delegate_id.clone(),
                            last_epoch: last,
                            new_epoch: ev.revocation_epoch,
                        });
                    }
                }
                self.revocations.insert(ev.delegate_id.clone(), ev.revocation_epoch);
                Ok(())
            }
            TrustLogEvent::Batch(batch) => {
                let cert = self
                    .delegations
                    .get(&batch.delegate_id)
                    .ok_or_else(|| PolicyError::UnknownDelegate(batch.delegate_id.clone()))?
                    .clone();
                if let Some(revoked_epoch) = self.is_revoked(&batch.delegate_id, cert.revocation_epoch) {
                    return Err(PolicyError::DelegateRevoked {
                        delegate_id: batch.delegate_id.clone(),
                        cert_epoch: cert.revocation_epoch,
                        revoked_epoch,
                    });
                }
                if now_ms > cert.valid_until_ms {
                    return Err(PolicyError::DelegationExpired {
                        valid_until_ms: cert.valid_until_ms,
                        now_ms,
                    });
                }
                if cert.signature_suite == SignatureSuite::HybridPq
                    && batch.signature_suite != SignatureSuite::HybridPq
                {
                    return Err(PolicyError::HybridPqRequired);
                }
                Self::verify_suite_sig(
                    &cert.delegate_pk,
                    cert.delegate_pq_pk.as_ref(),
                    batch.signature_suite,
                    &batch.canonical_signing_bytes(),
                    &batch.delegate_signature,
                    batch.delegate_pq_signature.as_ref(),
                )?;
                if self.seen_batch_ids.contains(&batch.batch_id) {
                    return Err(PolicyError::DuplicateBatchId(batch.batch_id.clone()));
                }
                if batch.note_count == 0 || batch.note_count > cert.max_note_count {
                    return Err(PolicyError::NoteQuotaExceeded {
                        note_count: batch.note_count,
                        max_note_count: cert.max_note_count,
                    });
                }
                let issued_b = self.issued_batch_count(&batch.delegate_id);
                if issued_b >= cert.max_batches {
                    return Err(PolicyError::BatchQuotaExceeded {
                        delegate_id: batch.delegate_id.clone(),
                        max_batches: cert.max_batches,
                    });
                }
                if batch.batch_seq != issued_b {
                    return Err(PolicyError::InvalidBatchSequence {
                        expected: issued_b,
                        got: batch.batch_seq,
                    });
                }

                // RFC 9943 sliding-window Velocity Circuit Breaker & quarantine enforcement
                if let Some(vp) = &cert.velocity_policy {
                    if let Some(&prev_ep) = self.last_issued_epoch.get(&batch.delegate_id) {
                        if batch.issued_epoch < prev_ep {
                            return Err(PolicyError::NonMonotonicIssuedEpoch {
                                delegate_id: batch.delegate_id.clone(),
                                last_epoch: prev_ep,
                                got_epoch: batch.issued_epoch,
                            });
                        }
                    }
                    if let Some(&q_until) = self.quarantine_until_epoch.get(&batch.delegate_id) {
                        if batch.issued_epoch < q_until {
                            return Err(PolicyError::QuarantineCooldownActive {
                                delegate_id: batch.delegate_id.clone(),
                                quarantine_until_epoch: q_until,
                                got_epoch: batch.issued_epoch,
                            });
                        }
                    }
                    let w_len = vp.window_epochs.max(1);
                    let w_start = (batch.issued_epoch + 1).saturating_sub(w_len);
                    let cur_sum = self.window_note_sum(&batch.delegate_id, w_start, batch.issued_epoch);
                    if cur_sum.saturating_add(batch.note_count) > vp.max_notes_per_window {
                        return Err(PolicyError::VelocityCircuitBreakerTripped {
                            delegate_id: batch.delegate_id.clone(),
                            current_window_notes: cur_sum,
                            attempted_notes: batch.note_count,
                            max_notes_per_window: vp.max_notes_per_window,
                        });
                    }
                    self.last_issued_epoch
                        .insert(batch.delegate_id.clone(), batch.issued_epoch);
                    self.velocity_history
                        .entry(batch.delegate_id.clone())
                        .or_default()
                        .push((batch.issued_epoch, batch.note_count));
                    if vp.quarantine_epochs > 0 && batch.note_count >= vp.quarantine_threshold {
                        self.quarantine_until_epoch.insert(
                            batch.delegate_id.clone(),
                            batch.issued_epoch.saturating_add(vp.quarantine_epochs),
                        );
                    }
                }

                self.seen_batch_ids.insert(batch.batch_id.clone());
                *self.issued_batches.entry(batch.delegate_id.clone()).or_insert(0) += 1;
                *self.issued_notes.entry(batch.delegate_id.clone()).or_insert(0) += batch.note_count;
                Ok(())
            }
            TrustLogEvent::SpendBatchAnchor(anchor) => {
                if anchor.nullifier_count == 0 {
                    return Err(PolicyError::EmptySpendAnchor);
                }
                Self::verify_suite_sig(
                    &anchor.shard_pk,
                    anchor.shard_pq_pk.as_ref(),
                    anchor.signature_suite,
                    &anchor.canonical_signing_bytes(),
                    &anchor.signature,
                    anchor.pq_signature.as_ref(),
                )?;
                let key = (anchor.registry_id.clone(), anchor.shard_id);
                if let Some(&expected_pk) = self.shard_keys.get(&key) {
                    if expected_pk != anchor.shard_pk {
                        return Err(PolicyError::ShardKeyMismatch {
                            registry_id: anchor.registry_id.clone(),
                            shard_id: anchor.shard_id,
                        });
                    }
                }
                if let Some(expected_pq) = self.shard_pq_keys.get(&key) {
                    if anchor.shard_pq_pk.as_ref() != Some(expected_pq) {
                        return Err(PolicyError::ShardKeyMismatch {
                            registry_id: anchor.registry_id.clone(),
                            shard_id: anchor.shard_id,
                        });
                    }
                }
                let expected_epoch = self.next_anchor_epoch.get(&key).copied().unwrap_or(0);
                if anchor.epoch != expected_epoch {
                    return Err(PolicyError::NonMonotonicAnchorEpoch {
                        shard_id: anchor.shard_id,
                        expected: expected_epoch,
                        got: anchor.epoch,
                    });
                }
                self.shard_keys.entry(key.clone()).or_insert(anchor.shard_pk);
                if let Some(pq) = &anchor.shard_pq_pk {
                    self.shard_pq_keys.entry(key.clone()).or_insert_with(|| pq.clone());
                }
                self.next_anchor_epoch.insert(key, expected_epoch + 1);
                Ok(())
            }
            TrustLogEvent::KleinTrap(tel) => {
                if tel.trap_depth == 0 || tel.telemetry_id.is_empty() {
                    return Err(PolicyError::SerializationFailed);
                }
                verify_ed25519(&tel.reporter_pk, &tel.canonical_signing_bytes(), &tel.signature)
            }
        }
    }
}
