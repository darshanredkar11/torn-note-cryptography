use ed25519_dalek::SigningKey;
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
        self.shards[shard_id as usize].commit(eta, tx_digest, batch_id)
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
