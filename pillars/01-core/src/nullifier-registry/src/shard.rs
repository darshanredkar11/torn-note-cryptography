use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use torn_note_trust_log::merkle::{hash_leaf, tlog_root, Digest};
use torn_note_trust_log::policy::{SpendBatchAnchor, TrustLogEvent};
use torn_note_trust_log::pqc::{HybridKeypair, PqPublicKey, PqSignature, PqSigningKey, SignatureSuite};
use torn_note_trust_log::service::{ServiceError, TrustLog};
use torn_note_trust_log::witness::Witness;

use crate::epoch::{EpochGate, EpochWindow};
use crate::wal::{ShardWal, WalEntry, WalError};

const SPEND_RECEIPT_DOMAIN: &[u8] = b"TORN-NULLIFIER/spend-receipt/v1\0";
const TRIPWIRE_COMMIT_DOMAIN: &[u8] = b"TORN-TRIPWIRE/commit/v2\0";

pub fn tripwire_commitment(eta: &[u8; 32]) -> Digest {
    let mut h = Sha256::new();
    h.update(TRIPWIRE_COMMIT_DOMAIN);
    h.update(eta);
    h.finalize().into()
}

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
    #[error("403 TripwireTriggeredBatchRevoked: decoy nullifier {eta_hex} triggered emergency revocation of batch '{batch_id}'")]
    TripwireTriggeredBatchRevoked { batch_id: String, eta_hex: String },
    #[error("403 BatchRevoked: batch '{batch_id}' is permanently revoked (tripwire or Root HSM)")]
    BatchRevoked { batch_id: String },
    #[error("shard WAL failure: {0}")]
    Wal(#[from] WalError),
    #[error("400 FutureEpochRejected: note epoch {note_epoch} exceeds active window max {max_accepted}")]
    FutureEpochRejected { note_epoch: u64, max_accepted: u64 },
    #[error("400 ExpiredEpochRejected: note epoch {note_epoch} is below retained window floor {min_accepted}")]
    ExpiredEpochRejected { note_epoch: u64, min_accepted: u64 },
    #[error("403 EpochGateRejected: {0}")]
    EpochGateRejected(String),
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

/// Suffix of spend keys for Hash-Native notes, which stay spendable until their batch's last epoch
/// rather than for one epoch. The four bytes before it hold that last epoch.
pub const BATCH_LIFETIME_KEY_TAG: [u8; 4] = *b"HN\0\x02";

/// The last epoch in which the note behind `eta` could still be presented, if its key says so.
fn last_spendable_epoch(eta: &[u8; 32]) -> Option<u64> {
    let (head, tag) = eta.split_at(28);
    (*tag == BATCH_LIFETIME_KEY_TAG)
        .then(|| u32::from_be_bytes([head[24], head[25], head[26], head[27]]) as u64)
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
    #[serde(default)]
    pub signature_suite: SignatureSuite,
    #[serde(default)]
    pub shard_pq_pk: Option<PqPublicKey>,
    #[serde(default)]
    pub pq_signature: Option<PqSignature>,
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
        let bytes = self.canonical_signing_bytes();
        vk.verify(&bytes, &sig)
            .map_err(|_| RegistryError::InvalidSignature)?;
        if self.signature_suite == SignatureSuite::HybridPq {
            let pq_pk = self
                .shard_pq_pk
                .as_ref()
                .ok_or(RegistryError::InvalidSignature)?;
            let pq_sig = self
                .pq_signature
                .as_ref()
                .ok_or(RegistryError::InvalidSignature)?;
            pq_pk
                .verify(&bytes, pq_sig)
                .map_err(|_| RegistryError::InvalidSignature)?;
        }
        Ok(())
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
    pq_signing_key: Option<PqSigningKey>,
    shard_epoch: u64,
    records: HashMap<[u8; 32], NullifierRecord>,
    epoch_buckets: BTreeMap<u64, Vec<[u8; 32]>>,
    min_retained_epoch: u64,
    unanchored_etas: Vec<[u8; 32]>,
    batch_tripwires: HashMap<String, HashSet<Digest>>,
    revoked_batches: HashSet<String>,
    wal: Option<ShardWal>,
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
            pq_signing_key: None,
            shard_epoch: 0,
            records: HashMap::new(),
            epoch_buckets: BTreeMap::new(),
            min_retained_epoch: 0,
            unanchored_etas: Vec::new(),
            batch_tripwires: HashMap::new(),
            revoked_batches: HashSet::new(),
            wal: None,
        })
    }

    pub fn new_hybrid(
        registry_id: impl Into<String>,
        shard_id: u32,
        num_shards: u32,
        keypair: HybridKeypair,
    ) -> Result<Self, RegistryError> {
        let mut s = Self::new(registry_id, shard_id, num_shards, keypair.ed25519)?;
        s.pq_signing_key = Some(keypair.pq);
        Ok(s)
    }

    /// Open or recover a crash-safe persistent shard backed by a SHA-256-checksummed WAL.
    pub fn open_with_wal(
        wal_path: impl AsRef<Path>,
        registry_id: impl Into<String>,
        shard_id: u32,
        num_shards: u32,
        signing_key: SigningKey,
        pq_signing_key: Option<PqSigningKey>,
    ) -> Result<Self, RegistryError> {
        let mut shard = Self::new(registry_id, shard_id, num_shards, signing_key)?;
        shard.pq_signing_key = pq_signing_key;
        let (wal, entries) = ShardWal::open(wal_path)?;
        for entry in entries {
            match entry {
                WalEntry::RegisterTripwires { batch_id, commitments } => {
                    shard
                        .batch_tripwires
                        .entry(batch_id)
                        .or_default()
                        .extend(commitments);
                }
                WalEntry::Commit { note_epoch, receipt } => {
                    let eta = receipt.eta;
                    shard.records.insert(
                        eta,
                        NullifierRecord {
                            status: SpendStatus::Consumed,
                            commit_count: 1,
                            receipt,
                        },
                    );
                    let bucket = shard.epoch_buckets.entry(note_epoch).or_default();
                    if !bucket.contains(&eta) {
                        bucket.push(eta);
                    }
                    if !shard.unanchored_etas.contains(&eta) {
                        shard.unanchored_etas.push(eta);
                    }
                }
                WalEntry::AdvanceEpoch {
                    new_active_epoch,
                    delta,
                } => {
                    let _ = shard.apply_advance_epoch_in_memory(new_active_epoch, delta);
                }
                WalEntry::TripwireRevoke { batch_id, .. } => {
                    shard.revoked_batches.insert(batch_id);
                }
                WalEntry::Unanchored { eta } => shard.unanchored_etas.push(eta),
                WalEntry::AnchorEpoch { new_epoch, .. } => {
                    shard.unanchored_etas.clear();
                    shard.shard_epoch = new_epoch;
                }
            }
        }
        shard.wal = Some(wal);
        Ok(shard)
    }

    pub fn is_batch_revoked(&self, batch_id: &str) -> bool {
        self.revoked_batches.contains(batch_id)
    }

    pub fn register_batch_tripwires(
        &mut self,
        batch_id: &str,
        commitments: Vec<Digest>,
    ) -> Result<(), RegistryError> {
        if batch_id.is_empty() {
            return Err(RegistryError::InvalidBatchId);
        }
        if commitments.is_empty() {
            return Ok(());
        }
        if let Some(wal) = &mut self.wal {
            wal.append(&WalEntry::RegisterTripwires {
                batch_id: batch_id.to_string(),
                commitments: commitments.clone(),
            })?;
        }
        self.batch_tripwires
            .entry(batch_id.to_string())
            .or_default()
            .extend(commitments);
        Ok(())
    }

    pub fn mark_batch_revoked(&mut self, batch_id: &str, eta: [u8; 32]) -> Result<(), RegistryError> {
        if let Some(wal) = &mut self.wal {
            wal.append(&WalEntry::TripwireRevoke {
                batch_id: batch_id.to_string(),
                eta,
            })?;
        }
        self.revoked_batches.insert(batch_id.to_string());
        Ok(())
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

    /// Export all consumed nullifier records in `epoch_t` for 1-RTT mesh reconciliation.
    pub fn export_epoch_records(&self, epoch_t: u64) -> Vec<SpendReceipt> {
        let Some(etas) = self.epoch_buckets.get(&epoch_t) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(etas.len());
        for eta in etas {
            if let Some(rec) = self.records.get(eta) {
                out.push(rec.receipt.clone());
            }
        }
        out
    }

    /// Idempotently import a peer-verified `SpendReceipt` for `note_epoch` during 1-RTT mesh sync.
    /// Verifies signature and shard routing before recording; returns `Ok(true)` if newly inserted.
    pub fn import_epoch_record(
        &mut self,
        note_epoch: u64,
        receipt: SpendReceipt,
    ) -> Result<bool, RegistryError> {
        if note_epoch < self.min_retained_epoch {
            return Ok(false);
        }
        let target = route_shard(&receipt.eta, self.num_shards)?;
        if target != self.shard_id {
            return Err(RegistryError::WrongShard {
                expected: target,
                got: self.shard_id,
            });
        }
        receipt.verify()?;
        if let Some(existing) = self.records.get(&receipt.eta) {
            if existing.receipt.tx_digest == receipt.tx_digest
                && existing.receipt.batch_id == receipt.batch_id
            {
                return Ok(false);
            }
            return Err(RegistryError::DoubleSpendConflict {
                eta_hex: hex::encode(receipt.eta),
                existing_tx_hex: hex::encode(existing.receipt.tx_digest),
                attempted_tx_hex: hex::encode(receipt.tx_digest),
            });
        }
        let eta = receipt.eta;
        if let Some(wal) = &mut self.wal {
            wal.append(&WalEntry::Commit {
                note_epoch,
                receipt: receipt.clone(),
            })?;
        }
        self.records.insert(
            eta,
            NullifierRecord {
                status: SpendStatus::Consumed,
                commit_count: 1,
                receipt,
            },
        );
        self.epoch_buckets.entry(note_epoch).or_default().push(eta);
        Ok(true)
    }

    /// Merge a peer receipt during set reconciliation, where only "is this key spent" must agree.
    ///
    /// Two partitioned nodes can each accept the same note, leaving different receipts under one
    /// spend key. The key is spent on both sides, so keep the local receipt and converge instead of
    /// failing hydration. Returns `Ok(true)` if the key was newly learned.
    pub fn merge_epoch_record(
        &mut self,
        note_epoch: u64,
        receipt: SpendReceipt,
    ) -> Result<bool, RegistryError> {
        let eta = receipt.eta;
        let Some(local) = self.records.get(&eta).map(|r| r.receipt.clone()) else {
            return self.import_epoch_record(note_epoch, receipt);
        };
        if note_epoch < self.min_retained_epoch {
            return Ok(false);
        }
        receipt.verify()?;
        // The peer may have spent it under another epoch bucket; membership must match for Psi_t.
        let known = self
            .epoch_buckets
            .get(&note_epoch)
            .is_some_and(|b| b.contains(&eta));
        if !known {
            if let Some(wal) = &mut self.wal {
                wal.append(&WalEntry::Commit {
                    note_epoch,
                    receipt: local,
                })?;
            }
            self.epoch_buckets.entry(note_epoch).or_default().push(eta);
        }
        Ok(false)
    }

    pub fn unanchored_count(&self) -> usize {
        self.unanchored_etas.len()
    }

    pub fn retained_nullifier_count(&self) -> usize {
        self.records.len()
    }

    pub fn active_epoch_buckets(&self) -> usize {
        self.epoch_buckets.len()
    }

    pub fn min_retained_epoch(&self) -> u64 {
        self.min_retained_epoch
    }

    fn apply_advance_epoch_in_memory(&mut self, new_active_epoch: u64, delta: u64) -> usize {
        let new_floor = new_active_epoch.saturating_sub(delta);
        if new_floor <= self.min_retained_epoch {
            return 0;
        }
        self.min_retained_epoch = new_floor;
        let expired_keys: Vec<u64> = self
            .epoch_buckets
            .range(..new_floor)
            .map(|(k, _)| *k)
            .collect();
        let expired: Vec<[u8; 32]> = expired_keys
            .iter()
            .filter_map(|k| self.epoch_buckets.remove(k))
            .flatten()
            .collect();
        let mut evicted = 0usize;
        if !expired.is_empty() {
            // A key merged into a later bucket stays spent until that bucket expires too.
            let retained: std::collections::HashSet<[u8; 32]> =
                self.epoch_buckets.values().flatten().copied().collect();
            for eta in expired {
                if retained.contains(&eta) {
                    continue;
                }
                if last_spendable_epoch(&eta).is_some_and(|last| last >= new_floor) {
                    // Its note can still be presented, so carry it into the oldest live bucket.
                    self.epoch_buckets.entry(new_floor).or_default().push(eta);
                } else {
                    if self.records.remove(&eta).is_some() {
                        evicted += 1;
                    }
                }
            }
        }
        self.records.shrink_to_fit();
        evicted
    }

    /// Atomically advance epoch rollover floor and evict expired nullifier buckets `< active_epoch - delta`
    /// while preserving all boundary buckets in `[active_epoch - delta, active_epoch + delta]`.
    pub fn advance_epoch(&mut self, new_active_epoch: u64, delta: u64) -> usize {
        let new_floor = new_active_epoch.saturating_sub(delta);
        if new_floor <= self.min_retained_epoch {
            return 0;
        }
        if let Some(wal) = &mut self.wal {
            let _ = wal.append(&WalEntry::AdvanceEpoch {
                new_active_epoch,
                delta,
            });
        }
        let evicted = self.apply_advance_epoch_in_memory(new_active_epoch, delta);
        let live = self.live_entries();
        if let Some(wal) = &mut self.wal {
            // If this fails the longer log is still complete, and the next epoch tries again.
            let _ = wal.replace(&live);
        }
        evicted
    }

    /// The shortest log that rebuilds this shard. Replay order matters: an anchor clears the spends
    /// before it, and the final epoch entry sets the floor.
    fn live_entries(&self) -> Vec<WalEntry> {
        let mut epochs: HashMap<[u8; 32], Vec<u64>> = HashMap::new();
        for (epoch, etas) in &self.epoch_buckets {
            etas.iter().for_each(|eta| epochs.entry(*eta).or_default().push(*epoch));
        }
        let commits = |eta: &[u8; 32]| -> Vec<WalEntry> {
            let Some(record) = self.records.get(eta) else { return Vec::new() };
            let commit = |e: &u64| WalEntry::Commit { note_epoch: *e, receipt: record.receipt.clone() };
            epochs.get(eta).into_iter().flatten().map(commit).collect()
        };
        let unanchored: HashSet<&[u8; 32]> = self.unanchored_etas.iter().collect();

        let mut out: Vec<WalEntry> = self
            .batch_tripwires
            .iter()
            .map(|(batch_id, set)| WalEntry::RegisterTripwires {
                batch_id: batch_id.clone(),
                commitments: set.iter().copied().collect(),
            })
            .collect();
        out.extend(self.revoked_batches.iter().map(|batch_id| WalEntry::TripwireRevoke {
            batch_id: batch_id.clone(),
            eta: [0; 32],
        }));
        for eta in epochs.keys().filter(|eta| !unanchored.contains(eta)) {
            out.extend(commits(eta));
        }
        out.push(WalEntry::AnchorEpoch {
            shard_id: self.shard_id,
            new_epoch: self.shard_epoch,
            nullifier_root: [0; 32],
        });
        for eta in &self.unanchored_etas {
            let kept = commits(eta);
            if kept.is_empty() {
                // Expired, but the transparency log has yet to be told about it.
                out.push(WalEntry::Unanchored { eta: *eta });
            }
            out.extend(kept);
        }
        out.push(WalEntry::AdvanceEpoch { new_active_epoch: self.min_retained_epoch, delta: 0 });
        out
    }

    pub fn max_bucket_epoch(&self) -> Option<u64> {
        self.epoch_buckets.keys().next_back().copied()
    }

    /// Window- and EpochGate-hardened commit preventing future-epoch pre-computation,
    /// expired-epoch post-eviction replay, and boundary rollover replay.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_in_window(
        &mut self,
        eta: [u8; 32],
        tx_digest: [u8; 32],
        batch_id: &str,
        note_epoch: u64,
        window: &EpochWindow,
        gate: Option<(&dyn EpochGate, Option<&[u8]>)>,
    ) -> Result<SpendReceipt, RegistryError> {
        window.validate(note_epoch, self.min_retained_epoch)?;
        if let Some((epoch_gate, token)) = gate {
            epoch_gate.authorize_epoch(note_epoch, window, token)?;
        }
        self.commit_inner(eta, tx_digest, batch_id, note_epoch)
    }

    pub fn commit(
        &mut self,
        eta: [u8; 32],
        tx_digest: [u8; 32],
        batch_id: &str,
    ) -> Result<SpendReceipt, RegistryError> {
        self.commit_inner(eta, tx_digest, batch_id, self.shard_epoch)
    }

    fn commit_inner(
        &mut self,
        eta: [u8; 32],
        tx_digest: [u8; 32],
        batch_id: &str,
        note_epoch: u64,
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

        if self.revoked_batches.contains(batch_id) {
            return Err(RegistryError::BatchRevoked {
                batch_id: batch_id.to_string(),
            });
        }

        // Tripwire trapdoor check BEFORE normal spend commit!
        let trap_commit = tripwire_commitment(&eta);
        let is_tripwire = self
            .batch_tripwires
            .get(batch_id)
            .is_some_and(|set| set.contains(&trap_commit));
        if is_tripwire {
            self.mark_batch_revoked(batch_id, eta)?;
            return Err(RegistryError::TripwireTriggeredBatchRevoked {
                batch_id: batch_id.to_string(),
                eta_hex: hex::encode(eta),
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

        let suite = if self.pq_signing_key.is_some() {
            SignatureSuite::HybridPq
        } else {
            SignatureSuite::ClassicalEd25519
        };
        let mut receipt = SpendReceipt {
            registry_id: self.registry_id.clone(),
            eta,
            tx_digest,
            batch_id: batch_id.to_string(),
            shard_id: self.shard_id,
            shard_epoch: self.shard_epoch,
            shard_pk: self.shard_public_key(),
            signature: Vec::new(),
            signature_suite: suite,
            shard_pq_pk: self.pq_signing_key.as_ref().map(PqSigningKey::public_key),
            pq_signature: None,
        };
        let tbs = receipt.canonical_signing_bytes();
        let sig = self.signing_key.sign(&tbs);
        receipt.signature = sig.to_bytes().to_vec();
        if let Some(pq_sk) = &self.pq_signing_key {
            receipt.pq_signature = Some(pq_sk.sign(&tbs));
        }

        if let Some(wal) = &mut self.wal {
            wal.append(&WalEntry::Commit {
                note_epoch,
                receipt: receipt.clone(),
            })?;
        }

        self.records.insert(
            eta,
            NullifierRecord {
                status: SpendStatus::Consumed,
                commit_count: 1,
                receipt: receipt.clone(),
            },
        );
        self.epoch_buckets.entry(note_epoch).or_default().push(eta);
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

        let anchor = if let Some(pq_sk) = &self.pq_signing_key {
            let kp = HybridKeypair {
                ed25519: self.signing_key.clone(),
                pq: pq_sk.clone(),
            };
            SpendBatchAnchor::sign_hybrid(
                &kp,
                &self.registry_id,
                self.shard_id,
                self.shard_epoch,
                leaf_hashes.len() as u64,
                nullifier_root,
            )
        } else {
            SpendBatchAnchor::sign(
                &self.signing_key,
                &self.registry_id,
                self.shard_id,
                self.shard_epoch,
                leaf_hashes.len() as u64,
                nullifier_root,
            )
        };
        let appended = log.append_with_witnesses(
            TrustLogEvent::SpendBatchAnchor(anchor.clone()),
            witnesses,
            now_ms,
        )?;

        if let Some(wal) = &mut self.wal {
            wal.append(&WalEntry::AnchorEpoch {
                shard_id: self.shard_id,
                new_epoch: self.shard_epoch + 1,
                nullifier_root,
            })?;
        }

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
