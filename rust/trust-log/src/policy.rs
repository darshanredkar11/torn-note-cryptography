use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::merkle::Digest;

const DELEGATE_DOMAIN: &[u8] = b"TORN-TRUSTLOG/delegate/v1\0";
const BATCH_DOMAIN: &[u8] = b"TORN-TRUSTLOG/batch/v1\0";
const REVOKE_DOMAIN: &[u8] = b"TORN-TRUSTLOG/revoke/v1\0";
const SPEND_ANCHOR_DOMAIN: &[u8] = b"TORN-TRUSTLOG/spend-batch-anchor/v1\0";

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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchManifest {
    pub delegate_id: String,
    pub batch_id: String,
    pub batch_seq: u64,
    pub note_count: u64,
    pub merkle_root: Digest,
    pub delegate_signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationEvent {
    pub delegate_id: String,
    pub revocation_epoch: u64,
    pub reason: String,
    pub root_signature: Vec<u8>,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrustLogEvent {
    Delegate(DelegationCert),
    Batch(BatchManifest),
    Revoke(RevocationEvent),
    SpendBatchAnchor(SpendBatchAnchor),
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
        out
    }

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
        };
        let sig = root_key.sign(&cert.canonical_signing_bytes());
        cert.root_signature = sig.to_bytes().to_vec();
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
        };
        let sig = delegate_key.sign(&batch.canonical_signing_bytes());
        batch.delegate_signature = sig.to_bytes().to_vec();
        batch
    }
}

impl RevocationEvent {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::from(REVOKE_DOMAIN);
        push_len_prefixed(&mut out, self.delegate_id.as_bytes());
        out.extend_from_slice(&self.revocation_epoch.to_be_bytes());
        push_len_prefixed(&mut out, self.reason.as_bytes());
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
        };
        let sig = root_key.sign(&ev.canonical_signing_bytes());
        ev.root_signature = sig.to_bytes().to_vec();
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
        };
        let sig = shard_key.sign(&anchor.canonical_signing_bytes());
        anchor.signature = sig.to_bytes().to_vec();
        anchor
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
/// monotonic revocations, and issued batch/note counts.
#[derive(Debug, Clone)]
pub struct RegistrationPolicy {
    root_pk: [u8; 32],
    delegations: HashMap<String, DelegationCert>,
    revocations: HashMap<String, u64>,
    issued_batches: HashMap<String, u64>,
    issued_notes: HashMap<String, u64>,
    seen_batch_ids: HashSet<String>,
    next_anchor_epoch: HashMap<(String, u32), u64>,
    shard_keys: HashMap<(String, u32), [u8; 32]>,
}

impl RegistrationPolicy {
    pub fn new(root_pk: [u8; 32]) -> Self {
        Self {
            root_pk,
            delegations: HashMap::new(),
            revocations: HashMap::new(),
            issued_batches: HashMap::new(),
            issued_notes: HashMap::new(),
            seen_batch_ids: HashSet::new(),
            next_anchor_epoch: HashMap::new(),
            shard_keys: HashMap::new(),
        }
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
                verify_ed25519(
                    &self.root_pk,
                    &cert.canonical_signing_bytes(),
                    &cert.root_signature,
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
                verify_ed25519(
                    &self.root_pk,
                    &ev.canonical_signing_bytes(),
                    &ev.root_signature,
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
                verify_ed25519(
                    &cert.delegate_pk,
                    &batch.canonical_signing_bytes(),
                    &batch.delegate_signature,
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

                self.seen_batch_ids.insert(batch.batch_id.clone());
                *self.issued_batches.entry(batch.delegate_id.clone()).or_insert(0) += 1;
                *self.issued_notes.entry(batch.delegate_id.clone()).or_insert(0) += batch.note_count;
                Ok(())
            }
            TrustLogEvent::SpendBatchAnchor(anchor) => {
                if anchor.nullifier_count == 0 {
                    return Err(PolicyError::EmptySpendAnchor);
                }
                verify_ed25519(
                    &anchor.shard_pk,
                    &anchor.canonical_signing_bytes(),
                    &anchor.signature,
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
                let expected_epoch = self.next_anchor_epoch.get(&key).copied().unwrap_or(0);
                if anchor.epoch != expected_epoch {
                    return Err(PolicyError::NonMonotonicAnchorEpoch {
                        shard_id: anchor.shard_id,
                        expected: expected_epoch,
                        got: anchor.epoch,
                    });
                }
                self.shard_keys.entry(key.clone()).or_insert(anchor.shard_pk);
                self.next_anchor_epoch.insert(key, expected_epoch + 1);
                Ok(())
            }
        }
    }
}
