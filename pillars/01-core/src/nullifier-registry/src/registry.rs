use sha2::{Digest as _, Sha256};
use std::path::Path;
use std::sync::{Mutex, RwLock};

use ed25519_dalek::SigningKey;
use torn_note_trust_log::merkle::Digest;
use torn_note_trust_log::policy::{RevocationEvent, TrustLogEvent};
use torn_note_trust_log::pqc::HybridKeypair;
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::Witness;

use crate::epoch::{EpochGate, EpochWindow};
use crate::shard::{
    route_shard, AnchoredSpendBatch, BATCH_LIFETIME_KEY_TAG, NullifierRecord, NullifierShard, RegistryError, SpendReceipt,
};

pub struct NullifierRegistry {
    registry_id: String,
    num_shards: u32,
    shards: Vec<NullifierShard>,
}

impl NullifierRegistry {
    pub fn new(
        registry_id: impl Into<String>,
        shard_keys: Vec<SigningKey>,
    ) -> Result<Self, RegistryError> {
        if shard_keys.is_empty() {
            return Err(RegistryError::ZeroShards);
        }
        let registry_id = registry_id.into();
        let num_shards = u32::try_from(shard_keys.len()).expect("shard count fits u32");
        let mut shards = Vec::with_capacity(shard_keys.len());
        for (i, sk) in shard_keys.into_iter().enumerate() {
            shards.push(NullifierShard::new(
                &registry_id,
                i as u32,
                num_shards,
                sk,
            )?);
        }
        Ok(Self {
            registry_id,
            num_shards,
            shards,
        })
    }

    pub fn new_hybrid(
        registry_id: impl Into<String>,
        shard_keypairs: Vec<HybridKeypair>,
    ) -> Result<Self, RegistryError> {
        if shard_keypairs.is_empty() {
            return Err(RegistryError::ZeroShards);
        }
        let registry_id = registry_id.into();
        let num_shards = u32::try_from(shard_keypairs.len()).expect("shard count fits u32");
        let mut shards = Vec::with_capacity(shard_keypairs.len());
        for (i, kp) in shard_keypairs.into_iter().enumerate() {
            shards.push(NullifierShard::new_hybrid(
                &registry_id,
                i as u32,
                num_shards,
                kp,
            )?);
        }
        Ok(Self {
            registry_id,
            num_shards,
            shards,
        })
    }

    pub fn open_with_wal_dir(
        wal_dir: impl AsRef<Path>,
        registry_id: impl Into<String>,
        shard_keypairs: Vec<HybridKeypair>,
    ) -> Result<Self, RegistryError> {
        if shard_keypairs.is_empty() {
            return Err(RegistryError::ZeroShards);
        }
        let registry_id = registry_id.into();
        let dir = wal_dir.as_ref();
        let num_shards = u32::try_from(shard_keypairs.len()).expect("shard count fits u32");
        let mut shards = Vec::with_capacity(shard_keypairs.len());
        for (i, kp) in shard_keypairs.into_iter().enumerate() {
            let wal_path = dir.join(format!("shard_{i}.wal"));
            shards.push(NullifierShard::open_with_wal(
                wal_path,
                &registry_id,
                i as u32,
                num_shards,
                kp.ed25519,
                Some(kp.pq),
            )?);
        }
        Ok(Self {
            registry_id,
            num_shards,
            shards,
        })
    }

    pub fn register_batch_tripwires(
        &mut self,
        batch_id: &str,
        commitments: Vec<Digest>,
    ) -> Result<(), RegistryError> {
        for shard in &mut self.shards {
            shard.register_batch_tripwires(batch_id, commitments.clone())?;
        }
        Ok(())
    }

    pub fn is_batch_revoked(&self, batch_id: &str) -> bool {
        self.shards.iter().any(|s| s.is_batch_revoked(batch_id))
    }

    pub fn registry_id(&self) -> &str {
        &self.registry_id
    }

    pub fn num_shards(&self) -> u32 {
        self.num_shards
    }

    pub fn shard_id_for(&self, eta: &[u8; 32]) -> u32 {
        route_shard(eta, self.num_shards).expect("num_shards >= 1")
    }

    pub fn shard(&self, shard_id: u32) -> Result<&NullifierShard, RegistryError> {
        self.shards
            .get(shard_id as usize)
            .ok_or(RegistryError::UnknownShard(shard_id))
    }

    pub fn shard_mut(&mut self, shard_id: u32) -> Result<&mut NullifierShard, RegistryError> {
        self.shards
            .get_mut(shard_id as usize)
            .ok_or(RegistryError::UnknownShard(shard_id))
    }

    pub fn commit_in_window(
        &mut self,
        eta: [u8; 32],
        tx_digest: [u8; 32],
        batch_id: &str,
        note_epoch: u64,
        window: &EpochWindow,
        gate: Option<(&dyn EpochGate, Option<&[u8]>)>,
    ) -> Result<SpendReceipt, RegistryError> {
        let shard_id = self.shard_id_for(&eta);
        let res = self.shards[shard_id as usize].commit_in_window(
            eta, tx_digest, batch_id, note_epoch, window, gate,
        );
        if let Err(RegistryError::TripwireTriggeredBatchRevoked { .. }) = &res {
            for (idx, s) in self.shards.iter_mut().enumerate() {
                if idx != shard_id as usize {
                    s.mark_batch_revoked(batch_id, eta)?;
                }
            }
        }
        res
    }

    /// Spend one note at most once, keyed by `note_spend_key` / `batch_lifetime_note_spend_key`.
    ///
    /// Unlike `commit_in_window` / `commit`, an identical retry is NOT idempotent: any existing
    /// record for `spend_key` is a double spend, whatever nonce, audience or channel it carries.
    pub fn spend_note_once(
        &mut self,
        spend_key: [u8; 32],
        tx_digest: [u8; 32],
        batch_id: &str,
        epoch_check: Option<(u64, &EpochWindow, Option<(&dyn EpochGate, Option<&[u8]>)>)>,
    ) -> Result<SpendReceipt, RegistryError> {
        if let Some(existing) = self.get_record(&spend_key) {
            return Err(RegistryError::DoubleSpendConflict {
                eta_hex: hex::encode(spend_key),
                existing_tx_hex: hex::encode(existing.receipt.tx_digest),
                attempted_tx_hex: hex::encode(tx_digest),
            });
        }
        match epoch_check {
            Some((note_epoch, window, gate)) => {
                self.commit_in_window(spend_key, tx_digest, batch_id, note_epoch, window, gate)
            }
            None => self.commit(spend_key, tx_digest, batch_id),
        }
    }

    pub fn min_retained_epoch(&self) -> u64 {
        self.shards
            .iter()
            .map(NullifierShard::min_retained_epoch)
            .max()
            .unwrap_or(0)
    }

    pub fn max_recovered_epoch(&self) -> Option<u64> {
        self.shards
            .iter()
            .filter_map(NullifierShard::max_bucket_epoch)
            .max()
    }

    pub fn advance_epoch(&mut self, new_active_epoch: u64, delta: u64) -> usize {
        self.shards
            .iter_mut()
            .map(|s| s.advance_epoch(new_active_epoch, delta))
            .sum()
    }

    pub fn total_retained_nullifiers(&self) -> usize {
        self.shards.iter().map(NullifierShard::retained_nullifier_count).sum()
    }

    pub fn is_nullifier_spent(&self, eta: &[u8; 32]) -> bool {
        let shard_id = self.shard_id_for(eta);
        self.shards[shard_id as usize].get_record(eta).is_some()
    }

    /// Export all consumed nullifier records for `epoch_t` across all deterministic shards.
    pub fn export_epoch_records(&self, epoch_t: u64) -> Vec<SpendReceipt> {
        let mut out = Vec::new();
        for s in &self.shards {
            out.extend(s.export_epoch_records(epoch_t));
        }
        out
    }

    /// Idempotently import a peer-verified `SpendReceipt` for `note_epoch` into its routed shard.
    pub fn import_epoch_record(
        &mut self,
        note_epoch: u64,
        receipt: SpendReceipt,
    ) -> Result<bool, RegistryError> {
        let shard_id = self.shard_id_for(&receipt.eta);
        self.shards[shard_id as usize].import_epoch_record(note_epoch, receipt)
    }

    /// See `NullifierShard::merge_epoch_record`.
    pub fn merge_epoch_record(
        &mut self,
        note_epoch: u64,
        receipt: SpendReceipt,
    ) -> Result<bool, RegistryError> {
        let shard_id = self.shard_id_for(&receipt.eta);
        self.shards[shard_id as usize].merge_epoch_record(note_epoch, receipt)
    }

    pub fn commit(
        &mut self,
        eta: [u8; 32],
        tx_digest: [u8; 32],
        batch_id: &str,
    ) -> Result<SpendReceipt, RegistryError> {
        let shard_id = self.shard_id_for(&eta);
        let res = self.shards[shard_id as usize].commit(eta, tx_digest, batch_id);
        if let Err(RegistryError::TripwireTriggeredBatchRevoked { .. }) = &res {
            for (idx, s) in self.shards.iter_mut().enumerate() {
                if idx != shard_id as usize {
                    s.mark_batch_revoked(batch_id, eta)?;
                }
            }
        }
        res
    }

    /// Commit while propagating any tripwire emergency revocation directly into `TrustLog`.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_with_tripwire_log(
        &mut self,
        eta: [u8; 32],
        tx_digest: [u8; 32],
        batch_id: &str,
        log: &mut TrustLog,
        witnesses: &mut [&mut Witness],
        root_keypair: &HybridKeypair,
        revocation_epoch: u64,
        now_ms: u64,
    ) -> Result<SpendReceipt, RegistryError> {
        match self.commit(eta, tx_digest, batch_id) {
            Err(e @ RegistryError::TripwireTriggeredBatchRevoked { .. }) => {
                let rev = RevocationEvent::sign_hybrid(
                    root_keypair,
                    batch_id,
                    revocation_epoch,
                    format!("tripwire triggered on nullifier {}", hex::encode(eta)),
                );
                let _ = log.append_with_witnesses(TrustLogEvent::Revoke(rev), witnesses, now_ms);
                Err(e)
            }
            other => other,
        }
    }

    pub fn get_record(&self, eta: &[u8; 32]) -> Option<&NullifierRecord> {
        let shard_id = self.shard_id_for(eta);
        self.shards[shard_id as usize].get_record(eta)
    }

    pub fn commit_count(&self, eta: &[u8; 32]) -> u8 {
        let shard_id = self.shard_id_for(eta);
        self.shards[shard_id as usize].commit_count(eta)
    }

    pub fn anchor_spend_batch(
        &mut self,
        shard_id: u32,
        log: &mut TrustLog,
        witnesses: &mut [&mut Witness],
        now_ms: u64,
    ) -> Result<AnchoredSpendBatch, RegistryError> {
        let shard = self.shard_mut(shard_id)?;
        shard.anchor_spend_batch(log, witnesses, now_ms)
    }
}

const NOTE_SPEND_KEY_DOMAIN: &[u8] = b"TORN-NOTE/spend-key/v1\0";
const BATCH_LIFETIME_NOTE_SPEND_KEY_DOMAIN: &[u8] = b"TORN-NOTE/spend-key-batch/v1\0";

/// Registry key of ratcheted note `(C_0, epoch_t, note_j)`.
///
/// The proof's public nullifier also absorbs `(aud, nonce, channel_binding)`, so it changes with
/// every challenge and cannot enforce single use. This key depends only on the proven note
/// coordinates, so presenting the same note under a fresh challenge collides.
pub fn note_spend_key(c0: &[u8; 32], epoch_t: u64, note_j: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(NOTE_SPEND_KEY_DOMAIN);
    h.update(c0);
    h.update(epoch_t.to_be_bytes());
    h.update(note_j.to_be_bytes());
    h.finalize().into()
}

/// Registry key of Hash-Native note `(C_0, note_j)` in a batch that ends after epoch `t_max`.
///
/// Hash-Native Merkle leaves do not commit to an epoch: `epoch_t` is only claimed by the presenter,
/// so it must not be able to select a different key for the same leaf. They do commit to `t_max`, so
/// the key carries it: the record outlives epoch eviction until no one can present the note again,
/// and is then dropped like any other.
pub fn batch_lifetime_note_spend_key(c0: &[u8; 32], note_j: u64, t_max: u32) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(BATCH_LIFETIME_NOTE_SPEND_KEY_DOMAIN);
    h.update(c0);
    h.update(note_j.to_be_bytes());
    let mut key: [u8; 32] = h.finalize().into();
    key[24..28].copy_from_slice(&t_max.to_be_bytes());
    key[28..].copy_from_slice(&BATCH_LIFETIME_KEY_TAG);
    key
}

/// Lock-sharded concurrent registry isolating each deterministic shard under its own `Mutex`
/// and coordinating atomic epoch rollover via a lightweight `RwLock<EpochWindow>`.
pub struct ShardedConcurrentRegistry {
    num_shards: u32,
    window: RwLock<EpochWindow>,
    shards: Vec<Mutex<NullifierShard>>,
}

impl ShardedConcurrentRegistry {
    pub fn new(
        registry_id: impl Into<String>,
        shard_keys: Vec<SigningKey>,
        initial_window: EpochWindow,
    ) -> Result<Self, RegistryError> {
        if shard_keys.is_empty() {
            return Err(RegistryError::ZeroShards);
        }
        let registry_id = registry_id.into();
        let num_shards = u32::try_from(shard_keys.len()).expect("shard count fits u32");
        let mut shards = Vec::with_capacity(shard_keys.len());
        for (i, sk) in shard_keys.into_iter().enumerate() {
            shards.push(Mutex::new(NullifierShard::new(
                &registry_id,
                i as u32,
                num_shards,
                sk,
            )?));
        }
        Ok(Self {
            num_shards,
            window: RwLock::new(initial_window),
            shards,
        })
    }

    pub fn current_window(&self) -> EpochWindow {
        *self.window.read().expect("window rwlock")
    }

    pub fn commit_in_current_window(
        &self,
        eta: [u8; 32],
        tx_digest: [u8; 32],
        batch_id: &str,
        note_epoch: u64,
        gate: Option<(&dyn EpochGate, Option<&[u8]>)>,
    ) -> Result<SpendReceipt, RegistryError> {
        let win = *self.window.read().expect("window rwlock");
        let shard_id = route_shard(&eta, self.num_shards)? as usize;
        let mut guard = self.shards[shard_id].lock().expect("shard mutex");
        let res = guard.commit_in_window(eta, tx_digest, batch_id, note_epoch, &win, gate);
        if let Err(RegistryError::TripwireTriggeredBatchRevoked { .. }) = &res {
            drop(guard);
            for (idx, m) in self.shards.iter().enumerate() {
                if idx != shard_id {
                    m.lock()
                        .expect("shard mutex")
                        .mark_batch_revoked(batch_id, eta)?;
                }
            }
        }
        res
    }

    /// Atomically rolls over `EpochWindow` and evicts expired buckets `< new_active_epoch - delta`.
    /// Read-lock holders never observe an evicted bucket for an active boundary epoch.
    pub fn rollover_epoch(&self, new_active_epoch: u64, delta: u64) -> usize {
        let mut win_guard = self.window.write().expect("window write lock");
        win_guard.active_epoch = new_active_epoch;
        win_guard.delta = delta;
        let mut evicted = 0usize;
        for m in &self.shards {
            evicted += m
                .lock()
                .expect("shard mutex")
                .advance_epoch(new_active_epoch, delta);
        }
        evicted
    }

    pub fn total_retained_nullifiers(&self) -> usize {
        self.shards
            .iter()
            .map(|m| m.lock().expect("shard mutex").retained_nullifier_count())
            .sum()
    }
}
