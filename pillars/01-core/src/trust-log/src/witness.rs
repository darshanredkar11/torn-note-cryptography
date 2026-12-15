use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::merkle::{verify_consistency, Digest};
use crate::pqc::{HybridKeypair, PqcError, PqPublicKey, PqSignature, PqSigningKey};

const CHECKPOINT_DOMAIN: &[u8] = b"TORN-TRUSTLOG/checkpoint/v1\0";
const COSIGN_DOMAIN: &[u8] = b"TORN-TRUSTLOG/cosign/v1\0";
pub const MAX_FUTURE_SKEW_MS: u64 = 60_000;

fn pq_pk_canonical_bytes(pk: &PqPublicKey) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[0..32].copy_from_slice(&pk.pk_seed);
    out[32..64].copy_from_slice(&pk.root);
    out
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WitnessError {
    #[error("Byzantine quorum violated: require 2*k > n + f (got 2*{k} <= {n} + {f})")]
    InsufficientByzantineQuorum { k: usize, n: usize, f: usize },
    #[error("invalid witness policy configuration: {0}")]
    InvalidPolicy(String),
    #[error("409 Conflict: checkpoint equivocation or non-append-only extension ({0})")]
    Conflict409(String),
    #[error("unknown log origin '{0}'")]
    UnknownOrigin(String),
    #[error("invalid signature")]
    InvalidSignature,
    #[error("checkpoint stale: checkpoint_ts={checkpoint_ts_ms}, now={now_ms}, max_age={max_age_ms}")]
    StaleCheckpoint {
        checkpoint_ts_ms: u64,
        now_ms: u64,
        max_age_ms: u64,
    },
    #[error("timestamp in future beyond skew limit: ts={timestamp_ms}, now={now_ms}, max_skew={max_skew_ms}")]
    FutureTimestamp {
        timestamp_ms: u64,
        now_ms: u64,
        max_skew_ms: u64,
    },
    #[error("insufficient valid distinct witness cosignatures: required={required}, verified={verified}")]
    QuorumNotMet { required: usize, verified: usize },
    #[error("witness post-quantum signature error: {0}")]
    Pqc(#[from] PqcError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub origin: String,
    pub tree_size: usize,
    pub root_hash: Digest,
    pub timestamp_ms: u64,
}

impl Checkpoint {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::from(CHECKPOINT_DOMAIN);
        let origin_bytes = self.origin.as_bytes();
        let len = u32::try_from(origin_bytes.len()).expect("origin fits u32");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(origin_bytes);
        out.extend_from_slice(&(self.tree_size as u64).to_be_bytes());
        out.extend_from_slice(&self.root_hash);
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessInfo {
    pub witness_id: String,
    pub public_key: [u8; 32],
    #[serde(default)]
    pub pq_public_key: Option<PqPublicKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessCosignature {
    pub witness_id: String,
    pub timestamp_ms: u64,
    pub signature: Vec<u8>,
    #[serde(default)]
    pub pq_signature: Option<PqSignature>,
}

impl WitnessCosignature {
    pub fn canonical_signing_bytes(checkpoint: &Checkpoint, timestamp_ms: u64) -> Vec<u8> {
        let mut out = Vec::from(COSIGN_DOMAIN);
        out.extend_from_slice(&checkpoint.canonical_bytes());
        out.extend_from_slice(&timestamp_ms.to_be_bytes());
        out
    }
}

/// Quorum & freshness policy enforcing `2 * k > n + f` (`TrustLog.lean` §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessPolicy {
    pub witnesses: Vec<WitnessInfo>,
    pub quorum_k: usize,
    pub max_byzantine_f: usize,
    pub max_checkpoint_age_ms: u64,
}

impl WitnessPolicy {
    pub fn validate(&self) -> Result<(), WitnessError> {
        let n = self.witnesses.len();
        if n == 0 || self.quorum_k == 0 || self.quorum_k > n {
            return Err(WitnessError::InvalidPolicy(
                "must have 1 <= quorum_k <= n and n >= 1".to_string(),
            ));
        }
        let mut seen_ids = HashSet::new();
        let mut seen_pks = HashSet::new();
        let mut seen_pq_pks = HashSet::new();
        for w in &self.witnesses {
            if !seen_ids.insert(&w.witness_id) || !seen_pks.insert(w.public_key) {
                return Err(WitnessError::InvalidPolicy(
                    "duplicate witness id or key".to_string(),
                ));
            }
            if let Some(ref pq) = w.pq_public_key {
                if !seen_pq_pks.insert(pq_pk_canonical_bytes(pq)) {
                    return Err(WitnessError::InvalidPolicy(
                        "duplicate witness pq_public_key".to_string(),
                    ));
                }
            }
            if VerifyingKey::from_bytes(&w.public_key).is_err() {
                return Err(WitnessError::InvalidPolicy(format!(
                    "invalid Ed25519 key for witness {}",
                    w.witness_id
                )));
            }
        }
        if 2 * self.quorum_k <= n + self.max_byzantine_f {
            return Err(WitnessError::InsufficientByzantineQuorum {
                k: self.quorum_k,
                n,
                f: self.max_byzantine_f,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct LogTrackState {
    log_pk: [u8; 32],
    last_size: usize,
    last_root: Digest,
}

/// Independent C2SP `tlog-witness` verifying append-only transitions via consistency proofs.
#[derive(Debug, Clone)]
pub struct Witness {
    witness_id: String,
    signing_key: SigningKey,
    pq_signing_key: Option<PqSigningKey>,
    logs: HashMap<String, LogTrackState>,
}

impl Witness {
    pub fn new(witness_id: impl Into<String>, signing_key: SigningKey) -> Self {
        Self {
            witness_id: witness_id.into(),
            signing_key,
            pq_signing_key: None,
            logs: HashMap::new(),
        }
    }

    pub fn new_hybrid(witness_id: impl Into<String>, keypair: HybridKeypair) -> Self {
        Self {
            witness_id: witness_id.into(),
            signing_key: keypair.ed25519,
            pq_signing_key: Some(keypair.pq),
            logs: HashMap::new(),
        }
    }

    pub fn info(&self) -> WitnessInfo {
        WitnessInfo {
            witness_id: self.witness_id.clone(),
            public_key: self.signing_key.verifying_key().to_bytes(),
            pq_public_key: self.pq_signing_key.as_ref().map(PqSigningKey::public_key),
        }
    }

    pub fn register_log(&mut self, origin: impl Into<String>, log_pk: [u8; 32]) {
        self.logs.insert(
            origin.into(),
            LogTrackState {
                log_pk,
                last_size: 0,
                last_root: [0u8; 32],
            },
        );
    }

    pub fn last_seen(&self, origin: &str) -> Option<(usize, Digest)> {
        self.logs
            .get(origin)
            .map(|s| (s.last_size, s.last_root))
    }

    /// Implements C2SP `POST /add-checkpoint` semantics, returning `Conflict409`
    /// on stale `old_size`, size rollback, root equivocation, or invalid consistency proof.
    pub fn add_checkpoint(
        &mut self,
        checkpoint: &Checkpoint,
        log_signature: &[u8],
        old_size: usize,
        consistency_proof: &[Digest],
        now_ms: u64,
    ) -> Result<WitnessCosignature, WitnessError> {
        let state = self
            .logs
            .get_mut(&checkpoint.origin)
            .ok_or_else(|| WitnessError::UnknownOrigin(checkpoint.origin.clone()))?;

        let log_vk = VerifyingKey::from_bytes(&state.log_pk)
            .map_err(|_| WitnessError::InvalidSignature)?;
        let log_sig = Signature::from_slice(log_signature)
            .map_err(|_| WitnessError::InvalidSignature)?;
        log_vk
            .verify(&checkpoint.canonical_bytes(), &log_sig)
            .map_err(|_| WitnessError::InvalidSignature)?;

        if checkpoint.tree_size == 0 {
            return Err(WitnessError::Conflict409(
                "cannot cosign empty tree_size=0 checkpoint".to_string(),
            ));
        }
        if old_size != state.last_size {
            return Err(WitnessError::Conflict409(format!(
                "old_size mismatch: witness has {}, caller passed {}",
                state.last_size, old_size
            )));
        }

        if state.last_size == 0 {
            if !consistency_proof.is_empty() {
                return Err(WitnessError::Conflict409(
                    "initial checkpoint from size 0 must have empty consistency proof".to_string(),
                ));
            }
        } else if checkpoint.tree_size < state.last_size {
            return Err(WitnessError::Conflict409(format!(
                "rollback rejected: {} < {}",
                checkpoint.tree_size, state.last_size
            )));
        } else if checkpoint.tree_size == state.last_size {
            if checkpoint.root_hash != state.last_root || !consistency_proof.is_empty() {
                return Err(WitnessError::Conflict409(
                    "split-view root equivocation at identical tree_size".to_string(),
                ));
            }
        } else if let Err(err) = verify_consistency(
            state.last_size,
            &state.last_root,
            checkpoint.tree_size,
            &checkpoint.root_hash,
            consistency_proof,
        ) {
            return Err(WitnessError::Conflict409(format!(
                "consistency proof failed: {err}"
            )));
        }

        state.last_size = checkpoint.tree_size;
        state.last_root = checkpoint.root_hash;

        let msg = WitnessCosignature::canonical_signing_bytes(checkpoint, now_ms);
        let sig = self.signing_key.sign(&msg);
        let pq_signature = match self.pq_signing_key.as_ref() {
            Some(sk) => Some(sk.try_sign(&msg)?),
            None => None,
        };
        Ok(WitnessCosignature {
            witness_id: self.witness_id.clone(),
            timestamp_ms: now_ms,
            signature: sig.to_bytes().to_vec(),
            pq_signature,
        })
    }
}

pub fn verify_witness_quorum(
    checkpoint: &Checkpoint,
    cosignatures: &[WitnessCosignature],
    policy: &WitnessPolicy,
    now_ms: u64,
) -> Result<(), WitnessError> {
    policy.validate()?;

    if checkpoint.timestamp_ms > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
        return Err(WitnessError::FutureTimestamp {
            timestamp_ms: checkpoint.timestamp_ms,
            now_ms,
            max_skew_ms: MAX_FUTURE_SKEW_MS,
        });
    }
    if checkpoint.timestamp_ms.saturating_add(policy.max_checkpoint_age_ms) < now_ms {
        return Err(WitnessError::StaleCheckpoint {
            checkpoint_ts_ms: checkpoint.timestamp_ms,
            now_ms,
            max_age_ms: policy.max_checkpoint_age_ms,
        });
    }

    let witness_keys: HashMap<&str, ([u8; 32], Option<&PqPublicKey>)> = policy
        .witnesses
        .iter()
        .map(|w| (w.witness_id.as_str(), (w.public_key, w.pq_public_key.as_ref())))
        .collect();

    let mut verified_ids = HashSet::new();
    let mut verified_ed_pks = HashSet::new();
    let mut verified_pq_pks = HashSet::new();
    for cosig in cosignatures {
        if cosig.timestamp_ms > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            continue;
        }
        let Some(&(pk, pq_pk_opt)) = witness_keys.get(cosig.witness_id.as_str()) else {
            continue;
        };
        if verified_ids.contains(cosig.witness_id.as_str()) || verified_ed_pks.contains(&pk) {
            continue;
        }
        if let Some(pq_pk) = pq_pk_opt {
            if verified_pq_pks.contains(&pq_pk_canonical_bytes(pq_pk)) {
                continue;
            }
        }
        let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
            continue;
        };
        let Ok(sig) = Signature::from_slice(&cosig.signature) else {
            continue;
        };
        let msg = WitnessCosignature::canonical_signing_bytes(checkpoint, cosig.timestamp_ms);
        if vk.verify(&msg, &sig).is_err() {
            continue;
        }
        if let Some(pq_pk) = pq_pk_opt {
            let Some(pq_sig) = cosig.pq_signature.as_ref() else {
                continue;
            };
            if pq_pk.verify(&msg, pq_sig).is_err() {
                continue;
            }
            verified_pq_pks.insert(pq_pk_canonical_bytes(pq_pk));
        }
        verified_ed_pks.insert(pk);
        verified_ids.insert(cosig.witness_id.as_str());
    }

    if verified_ids.len() < policy.quorum_k {
        return Err(WitnessError::QuorumNotMet {
            required: policy.quorum_k,
            verified: verified_ids.len(),
        });
    }
    Ok(())
}
