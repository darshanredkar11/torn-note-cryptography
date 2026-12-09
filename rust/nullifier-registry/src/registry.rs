use std::path::Path;

use ed25519_dalek::SigningKey;
use torn_note_trust_log::merkle::Digest;
use torn_note_trust_log::policy::{RevocationEvent, TrustLogEvent};
use torn_note_trust_log::pqc::HybridKeypair;
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::Witness;

use crate::shard::{
    route_shard, AnchoredSpendBatch, NullifierRecord, NullifierShard, RegistryError, SpendReceipt,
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
