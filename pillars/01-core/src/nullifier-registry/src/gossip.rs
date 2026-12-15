use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use torn_note_trust_log::merkle::Digest;

use crate::epoch::EpochWindow;
use crate::registry::NullifierRegistry;
use crate::shard::RegistryError;

const GOSSIP_BATCH_DOMAIN: &[u8] = b"TORN-GOSSIP/batch/v2\0";
const BLOOM_HASH_DOMAIN: &[u8] = b"TORN-CRL-BLOOM/v2\0";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GossipError {
    #[error("untrusted peer '{0}': public key not registered")]
    UntrustedPeer(String),
    #[error("invalid gossip batch signature from peer '{0}'")]
    InvalidGossipSignature(String),
    #[error("gossip batch signer mismatch: outer '{outer}', observation '{inner}'")]
    SignerObservationMismatch { outer: String, inner: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeSpendObservation {
    pub edge_id: String,
    pub root_commitment_c0: Digest,
    pub batch_id: String,
    pub epoch: u64,
    pub eta: [u8; 32],
    pub tx_digest: [u8; 32],
    pub observed_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEdgeGossipBatch {
    pub signer_edge_id: String,
    pub batch_seq: u64,
    pub observations: Vec<EdgeSpendObservation>,
    pub signature: Vec<u8>,
}

fn push_len_prefixed(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).expect("len fits u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
}

impl SignedEdgeGossipBatch {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::from(GOSSIP_BATCH_DOMAIN);
        push_len_prefixed(&mut out, self.signer_edge_id.as_bytes());
        out.extend_from_slice(&self.batch_seq.to_be_bytes());
        out.extend_from_slice(&(self.observations.len() as u32).to_be_bytes());
        for obs in &self.observations {
            push_len_prefixed(&mut out, obs.edge_id.as_bytes());
            out.extend_from_slice(&obs.root_commitment_c0);
            push_len_prefixed(&mut out, obs.batch_id.as_bytes());
            out.extend_from_slice(&obs.epoch.to_be_bytes());
            out.extend_from_slice(&obs.eta);
            out.extend_from_slice(&obs.tx_digest);
            out.extend_from_slice(&obs.observed_at_ms.to_be_bytes());
        }
        out
    }

    pub fn sign(
        signer_edge_id: impl Into<String>,
        batch_seq: u64,
        observations: Vec<EdgeSpendObservation>,
        sk: &SigningKey,
    ) -> Self {
        let mut batch = Self {
            signer_edge_id: signer_edge_id.into(),
            batch_seq,
            observations,
            signature: Vec::new(),
        };
        let msg = batch.canonical_signing_bytes();
        batch.signature = sk.sign(&msg).to_bytes().to_vec();
        batch
    }

    pub fn verify(&self, trusted_peers: &BTreeMap<String, VerifyingKey>) -> Result<(), GossipError> {
        let vk = trusted_peers
            .get(&self.signer_edge_id)
            .ok_or_else(|| GossipError::UntrustedPeer(self.signer_edge_id.clone()))?;
        let sig = Signature::from_slice(&self.signature)
            .map_err(|_| GossipError::InvalidGossipSignature(self.signer_edge_id.clone()))?;
        let msg = self.canonical_signing_bytes();
        vk.verify(&msg, &sig)
            .map_err(|_| GossipError::InvalidGossipSignature(self.signer_edge_id.clone()))?;
        for obs in &self.observations {
            if obs.edge_id != self.signer_edge_id {
                return Err(GossipError::SignerObservationMismatch {
                    outer: self.signer_edge_id.clone(),
                    inner: obs.edge_id.clone(),
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoubleSpendEvidence {
    pub eta: [u8; 32],
    pub root_commitment_c0: Digest,
    pub batch_id: String,
    pub first_edge_id: String,
    pub second_edge_id: String,
    pub tx_a: [u8; 32],
    pub tx_b: [u8; 32],
    pub detected_at_ms: u64,
}

/// Compact Delta CRL + Fixed-Size Bloom Filter for air-gapped edge revocation sync.
#[derive(Debug, Clone)]
pub struct RevocationDeltaFilter {
    pub crl_commitments: BTreeSet<Digest>,
    pub crl_batches: BTreeSet<String>,
    pub double_spend_evidence: Vec<DoubleSpendEvidence>,
    bloom_words: Vec<u64>,
    bloom_bits: usize,
    k_hashes: u8,
}

impl RevocationDeltaFilter {
    pub fn new(bloom_bits: usize, k_hashes: u8) -> Self {
        let bits = bloom_bits.max(64);
        let words = bits.div_ceil(64);
        Self {
            crl_commitments: BTreeSet::new(),
            crl_batches: BTreeSet::new(),
            double_spend_evidence: Vec::new(),
            bloom_words: vec![0u64; words],
            bloom_bits: words * 64,
            k_hashes: k_hashes.max(1),
        }
    }

    fn bit_positions(&self, commitment: &Digest) -> Vec<usize> {
        let mut out = Vec::with_capacity(self.k_hashes as usize);
        for k in 0..self.k_hashes {
            let mut h = Sha256::new();
            h.update(BLOOM_HASH_DOMAIN);
            h.update([k]);
            h.update(commitment);
            let dig: [u8; 32] = h.finalize().into();
            let idx = u64::from_be_bytes(dig[0..8].try_into().unwrap()) as usize % self.bloom_bits;
            out.push(idx);
        }
        out
    }

    pub fn flag_double_spend(&mut self, ev: DoubleSpendEvidence) {
        self.crl_commitments.insert(ev.root_commitment_c0);
        self.crl_batches.insert(ev.batch_id.clone());
        for bit in self.bit_positions(&ev.root_commitment_c0) {
            self.bloom_words[bit / 64] |= 1u64 << (bit % 64);
        }
        self.double_spend_evidence.push(ev);
    }

    /// Flag an adversarial commitment `claimed_c0` emitted from the Klein Bottle "Neck" (`depth >= D_neck`).
    pub fn flag_klein_trap(&mut self, claimed_c0: Digest, reason_tag: impl Into<String>) {
        self.crl_commitments.insert(claimed_c0);
        self.crl_batches.insert(reason_tag.into());
        for bit in self.bit_positions(&claimed_c0) {
            self.bloom_words[bit / 64] |= 1u64 << (bit % 64);
        }
    }

    pub fn bloom_might_contain_c0(&self, c0: &Digest) -> bool {
        self.bit_positions(c0)
            .into_iter()
            .all(|bit| (self.bloom_words[bit / 64] & (1u64 << (bit % 64))) != 0)
    }

    pub fn is_commitment_revoked(&self, c0: &Digest) -> bool {
        self.bloom_might_contain_c0(c0) && self.crl_commitments.contains(c0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipMergeReport {
    pub accepted_observations: usize,
    pub new_distinct_spends: usize,
    pub newly_detected_double_spends: usize,
}

/// Edge verifier node with local partition state + authenticated gossip reconciliation.
pub struct EdgeVerifierNode {
    pub edge_id: String,
    signing_key: SigningKey,
    pub clock_offset_ms: i64,
    pub registry: NullifierRegistry,
    trusted_peers: BTreeMap<String, VerifyingKey>,
    // Maps nullifier `eta` -> distinct `tx_digest` observations (associative CRDT set).
    observed_spends: BTreeMap<[u8; 32], BTreeMap<[u8; 32], EdgeSpendObservation>>,
    local_log: Vec<EdgeSpendObservation>,
    pub revocation_filter: RevocationDeltaFilter,
}

impl EdgeVerifierNode {
    pub fn new(
        edge_id: impl Into<String>,
        signing_key: SigningKey,
        clock_offset_ms: i64,
        shard_keys: Vec<SigningKey>,
        trusted_peers: BTreeMap<String, VerifyingKey>,
    ) -> Result<Self, RegistryError> {
        let edge_id = edge_id.into();
        let registry = NullifierRegistry::new(format!("edge-{edge_id}"), shard_keys)?;
        Ok(Self {
            edge_id,
            signing_key,
            clock_offset_ms,
            registry,
            trusted_peers,
            observed_spends: BTreeMap::new(),
            local_log: Vec::new(),
            revocation_filter: RevocationDeltaFilter::new(2048, 5),
        })
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn accept_local_offline_spend(
        &mut self,
        root_commitment_c0: Digest,
        batch_id: &str,
        note_epoch: u64,
        window: &EpochWindow,
        eta: [u8; 32],
        tx_digest: [u8; 32],
        base_time_ms: u64,
    ) -> Result<(), RegistryError> {
        if self.revocation_filter.is_commitment_revoked(&root_commitment_c0) {
            return Err(RegistryError::BatchRevoked {
                batch_id: batch_id.to_string(),
            });
        }
        self.registry
            .commit_in_window(eta, tx_digest, batch_id, note_epoch, window, None)?;
        let local_time_ms = base_time_ms.saturating_add_signed(self.clock_offset_ms);
        let obs = EdgeSpendObservation {
            edge_id: self.edge_id.clone(),
            root_commitment_c0,
            batch_id: batch_id.to_string(),
            epoch: note_epoch,
            eta,
            tx_digest,
            observed_at_ms: local_time_ms,
        };
        let tx_map = self.observed_spends.entry(eta).or_default();
        tx_map.entry(tx_digest).or_insert_with(|| obs.clone());
        self.local_log.push(obs);
        Ok(())
    }

    pub fn export_signed_gossip(&self, batch_seq: u64) -> SignedEdgeGossipBatch {
        SignedEdgeGossipBatch::sign(&self.edge_id, batch_seq, self.local_log.clone(), &self.signing_key)
    }

    pub fn ingest_signed_gossip(
        &mut self,
        batch: &SignedEdgeGossipBatch,
        detected_at_ms: u64,
    ) -> Result<GossipMergeReport, GossipError> {
        batch.verify(&self.trusted_peers)?;

        let mut new_distinct = 0usize;
        let mut double_spends = 0usize;

        for obs in &batch.observations {
            let tx_map = self.observed_spends.entry(obs.eta).or_default();
            if !tx_map.contains_key(&obs.tx_digest) {
                tx_map.insert(obs.tx_digest, obs.clone());
                new_distinct += 1;

                // Mirror unique seen nullifiers deterministically into local shard state (CRDT merge)
                if tx_map.len() == 1 {
                    let _ = self.registry.commit(obs.eta, obs.tx_digest, &obs.batch_id);
                } else if tx_map.len() >= 2 && !self.revocation_filter.is_commitment_revoked(&obs.root_commitment_c0) {
                    let mut iter = tx_map.values();
                    let first = iter.next().unwrap();
                    let second = tx_map.values().find(|o| o.tx_digest != first.tx_digest).unwrap();
                    self.revocation_filter.flag_double_spend(DoubleSpendEvidence {
                        eta: obs.eta,
                        root_commitment_c0: obs.root_commitment_c0,
                        batch_id: obs.batch_id.clone(),
                        first_edge_id: first.edge_id.clone(),
                        second_edge_id: second.edge_id.clone(),
                        tx_a: first.tx_digest,
                        tx_b: second.tx_digest,
                        detected_at_ms,
                    });
                    double_spends += 1;
                }
            }
        }

        Ok(GossipMergeReport {
            accepted_observations: batch.observations.len(),
            new_distinct_spends: new_distinct,
            newly_detected_double_spends: double_spends,
        })
    }

    /// Canonical CRDT state digest so tests can verify deterministic partition convergence
    /// regardless of gossip arrival permutation order.
    pub fn canonical_state_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"TORN-GOSSIP/crdt-state/v2\0");
        for (eta, tx_map) in &self.observed_spends {
            h.update(eta);
            for (tx, obs) in tx_map {
                h.update(tx);
                h.update(&obs.root_commitment_c0);
            }
        }
        for c0 in &self.revocation_filter.crl_commitments {
            h.update(c0);
        }
        h.finalize().into()
    }
}
