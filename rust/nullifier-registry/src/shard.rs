use std::collections::HashMap;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use torn_note_trust_log::merkle::{hash_leaf, tlog_root, Digest};
use torn_note_trust_log::policy::{SpendBatchAnchor, TrustLogEvent};
use torn_note_trust_log::service::{ServiceError, TrustLog};
use torn_note_trust_log::witness::Witness;

const SPEND_RECEIPT_DOMAIN: &[u8] = b"TORN-NULLIFIER/spend-receipt/v1\0";

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("num_shards must be >= 1")]
    ZeroShards,
    #[error("shard {0} does not exist")]
    UnknownShard(u32),
    #[error("nullifier routed to shard {expected}, received on shard {got}")]
    WrongShard { expected: u32, got: u32 },
    #[error("409 DoubleSpendConflict: nullifier {eta_hex} already committed to tx {existing_tx_hex}, rejected {attempted_tx_hex}")]
    DoubleSpendConflict {
        eta_hex: String,
        existing_tx_hex: String,
        attempted_tx_hex: String,
    },
    #[error("batch_id must be non-empty")]
    InvalidBatchId,
    #[error("shard {0} has no unanchored spends in current epoch")]
    NothingToAnchor(u32),
    #[error("invalid spend receipt signature")]
    InvalidSignature,
    #[error("trust log anchoring failed: {0}")]
    TrustLog(#[from] ServiceError),
}

/// Deterministic shard routing: `shard_id = u32::from_be_bytes(eta[0..4]) % num_shards`.
pub fn route_shard(eta: &[u8; 32], num_shards: u32) -> Result<u32, RegistryError> {
    if num_shards == 0 {
        return Err(RegistryError::ZeroShards);
    }
    Ok(u32::from_be_bytes([eta[0], eta[1], eta[2], eta[3]]) % num_shards)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpendStatus {
    Consumed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendReceipt {
    pub registry_id: String,
    pub eta: [u8; 32],
    pub tx_digest: [u8; 32],
    pub batch_id: String,
    pub shard_id: u32,
    pub shard_epoch: u64,
    pub shard_pk: [u8; 32],
    pub signature: Vec<u8>,
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("field fits u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

impl SpendReceipt {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::from(SPEND_RECEIPT_DOMAIN);
        push_len_prefixed(&mut out, self.registry_id.as_bytes());
        out.extend_from_slice(&self.eta);
        out.extend_from_slice(&self.tx_digest);
        push_len_prefixed(&mut out, self.batch_id.as_bytes());
        out.extend_from_slice(&self.shard_id.to_be_bytes());
        out.extend_from_slice(&self.shard_epoch.to_be_bytes());
        out.extend_from_slice(&self.shard_pk);
        out
    }

    pub fn verify(&self) -> Result<(), RegistryError> {
        let vk = VerifyingKey::from_bytes(&self.shard_pk)
            .map_err(|_| RegistryError::InvalidSignature)?;
        let sig = Signature::from_slice(&self.signature)
            .map_err(|_| RegistryError::InvalidSignature)?;
        vk.verify(&self.canonical_signing_bytes(), &sig)
            .map_err(|_| RegistryError::InvalidSignature)
    }
}

#[derive(Debug, Clone)]
pub struct NullifierRecord {
    pub status: SpendStatus,
    pub commit_count: u8,
    pub receipt: SpendReceipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchoredSpendBatch {
    pub anchor: SpendBatchAnchor,
    pub leaf_index: usize,
    pub leaf_hashes: Vec<Digest>,
    pub receipt_cbor: Vec<u8>,
    pub statement_bytes: Vec<u8>,
}

/// Per-shard atomic nullifier state machine matching `SpendStateMachine.lean`:
/// `commit_count(eta) <= 1`, immutable `Consumed` state, idempotent identical retries,
/// and `DoubleSpendConflict` rejection for mismatched `tx_digest` or `batch_id`.
pub struct NullifierShard {
    registry_id: String,
    shard_id: u32,
    num_shards: u32,
    signing_key: SigningKey,
    shard_epoch: u64,
    records: HashMap<[u8; 32], NullifierRecord>,
    unanchored_etas: Vec<[u8; 32]>,
}

impl NullifierShard {
    pub fn new(
        registry_id: impl Into<String>,
        shard_id: u32,
        num_shards: u32,
        signing_key: SigningKey,
    ) -> Result<Self, RegistryError> {
        if num_shards == 0 {
            return Err(RegistryError::ZeroShards);
        }
        if shard_id >= num_shards {
            return Err(RegistryError::UnknownShard(shard_id));
        }
        Ok(Self {
            registry_id: registry_id.into(),
            shard_id,
            num_shards,
            signing_key,
            shard_epoch: 0,
            records: HashMap::new(),
            unanchored_etas: Vec::new(),
        })
    }

    pub fn shard_id(&self) -> u32 {
        self.shard_id
    }

    pub fn shard_epoch(&self) -> u64 {
        self.shard_epoch
    }

    pub fn shard_public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn commit_count(&self, eta: &[u8; 32]) -> u8 {
        self.records.get(eta).map(|r| r.commit_count).unwrap_or(0)
    }

    pub fn get_record(&self, eta: &[u8; 32]) -> Option<&NullifierRecord> {
        self.records.get(eta)
    }

    pub fn unanchored_count(&self) -> usize {
        self.unanchored_etas.len()
    }

    pub fn commit(
        &mut self,
        eta: [u8; 32],
        tx_digest: [u8; 32],
        batch_id: &str,
    ) -> Result<SpendReceipt, RegistryError> {
        if batch_id.is_empty() {
            return Err(RegistryError::InvalidBatchId);
        }
        let target = route_shard(&eta, self.num_shards)?;
        if target != self.shard_id {
            return Err(RegistryError::WrongShard {
                expected: target,
                got: self.shard_id,
            });
        }

        if let Some(existing) = self.records.get(&eta) {
            if existing.receipt.tx_digest == tx_digest && existing.receipt.batch_id == batch_id {
                return Ok(existing.receipt.clone());
            }
            return Err(RegistryError::DoubleSpendConflict {
                eta_hex: hex::encode(eta),
                existing_tx_hex: hex::encode(existing.receipt.tx_digest),
                attempted_tx_hex: hex::encode(tx_digest),
            });
        }

        let mut receipt = SpendReceipt {
            registry_id: self.registry_id.clone(),
            eta,
            tx_digest,
            batch_id: batch_id.to_string(),
            shard_id: self.shard_id,
            shard_epoch: self.shard_epoch,
            shard_pk: self.shard_public_key(),
            signature: Vec::new(),
        };
        let sig = self.signing_key.sign(&receipt.canonical_signing_bytes());
        receipt.signature = sig.to_bytes().to_vec();

        self.records.insert(
            eta,
            NullifierRecord {
                status: SpendStatus::Consumed,
                commit_count: 1,
                receipt: receipt.clone(),
            },
        );
        self.unanchored_etas.push(eta);
        Ok(receipt)
    }

    /// Compute the `LogCRHF` Merkle root over newly consumed nullifiers in the current
    /// epoch and anchor `SpendBatchAnchor(shard_id, epoch, nullifier_root)` into `TrustLog`.
    pub fn anchor_spend_batch(
        &mut self,
        log: &mut TrustLog,
        witnesses: &mut [&mut Witness],
        now_ms: u64,
    ) -> Result<AnchoredSpendBatch, RegistryError> {
        if self.unanchored_etas.is_empty() {
            return Err(RegistryError::NothingToAnchor(self.shard_id));
        }

        let leaf_hashes: Vec<Digest> = self.unanchored_etas.iter().map(|e| hash_leaf(e)).collect();
        let nullifier_root = tlog_root(&leaf_hashes).expect("non-empty unanchored_etas");

        let anchor = SpendBatchAnchor::sign(
            &self.signing_key,
            &self.registry_id,
            self.shard_id,
            self.shard_epoch,
            leaf_hashes.len() as u64,
            nullifier_root,
        );
        let appended = log.append_with_witnesses(
            TrustLogEvent::SpendBatchAnchor(anchor.clone()),
            witnesses,
            now_ms,
        )?;

        self.unanchored_etas.clear();
        self.shard_epoch += 1;

        Ok(AnchoredSpendBatch {
            anchor,
            leaf_index: appended.leaf_index,
            leaf_hashes,
            receipt_cbor: appended.receipt_cbor,
            statement_bytes: appended.statement_bytes,
        })
    }
}
