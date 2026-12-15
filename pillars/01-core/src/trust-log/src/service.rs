use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::cose::{issue_inclusion_receipt, verify_inclusion_receipt, CoseError, VdpInclusionProof};
use crate::merkle::{
    compute_tile, hash_leaf, prove_consistency, prove_inclusion, tlog_root, Digest, MerkleError,
};
use crate::policy::{PolicyError, RegistrationPolicy, TrustLogEvent};
use crate::witness::{Checkpoint, Witness, WitnessCosignature, WitnessError, WitnessPolicy};

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("policy rejected entry: {0}")]
    Policy(#[from] PolicyError),
    #[error("merkle error: {0}")]
    Merkle(#[from] MerkleError),
    #[error("witness error: {0}")]
    Witness(#[from] WitnessError),
    #[error("COSE receipt error: {0}")]
    Cose(#[from] CoseError),
    #[error("entry index {0} not found")]
    EntryNotFound(usize),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCheckpointBundle {
    pub checkpoint: Checkpoint,
    pub log_signature: Vec<u8>,
    pub witness_cosignatures: Vec<WitnessCosignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppendedEntry {
    pub leaf_index: usize,
    pub statement_bytes: Vec<u8>,
    pub receipt_cbor: Vec<u8>,
    pub checkpoint_bundle: SignedCheckpointBundle,
}

/// Witnessed append-only Transparency Log implementing RFC 9943 policy admission,
/// `LogCRHF` Merkle state, C2SP tiles, and RFC 9942 COSE Receipt issuance.
pub struct TrustLog {
    origin: String,
    log_signing_key: SigningKey,
    policy: RegistrationPolicy,
    witness_policy: WitnessPolicy,
    statements: Vec<Vec<u8>>,
    events: Vec<TrustLogEvent>,
    leaf_hashes: Vec<Digest>,
    latest_checkpoint: Option<SignedCheckpointBundle>,
}

impl TrustLog {
    pub fn new(
        origin: impl Into<String>,
        log_signing_key: SigningKey,
        root_pk: [u8; 32],
        witness_policy: WitnessPolicy,
    ) -> Result<Self, ServiceError> {
        witness_policy.validate()?;
        Ok(Self {
            origin: origin.into(),
            log_signing_key,
            policy: RegistrationPolicy::new(root_pk),
            witness_policy,
            statements: Vec::new(),
            events: Vec::new(),
            leaf_hashes: Vec::new(),
            latest_checkpoint: None,
        })
    }

    pub fn new_hybrid(
        origin: impl Into<String>,
        log_signing_key: SigningKey,
        root_hybrid_pk: &crate::pqc::HybridPublicKey,
        witness_policy: WitnessPolicy,
    ) -> Result<Self, ServiceError> {
        witness_policy.validate()?;
        Ok(Self {
            origin: origin.into(),
            log_signing_key,
            policy: RegistrationPolicy::new_hybrid(root_hybrid_pk),
            witness_policy,
            statements: Vec::new(),
            events: Vec::new(),
            leaf_hashes: Vec::new(),
            latest_checkpoint: None,
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn log_public_key(&self) -> [u8; 32] {
        self.log_signing_key.verifying_key().to_bytes()
    }

    pub fn witness_policy(&self) -> &WitnessPolicy {
        &self.witness_policy
    }

    pub fn policy(&self) -> &RegistrationPolicy {
        &self.policy
    }

    pub fn tree_size(&self) -> usize {
        self.leaf_hashes.len()
    }

    pub fn latest_checkpoint(&self) -> Option<&SignedCheckpointBundle> {
        self.latest_checkpoint.as_ref()
    }

    pub fn statement(&self, index: usize) -> Option<&[u8]> {
        self.statements.get(index).map(|v| v.as_slice())
    }

    /// Return `(statement_bytes, receipt_cbor)` pairs for every `RevocationEvent`
    /// committed in the log up to the current witnessed checkpoint.
    pub fn committed_revocation_receipts(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, ServiceError> {
        let mut out = Vec::new();
        for (idx, ev) in self.events.iter().enumerate() {
            if matches!(ev, TrustLogEvent::Revoke(_)) {
                let rcpt = self.receipt_for_index(idx)?;
                out.push((self.statements[idx].clone(), rcpt));
            }
        }
        Ok(out)
    }

    /// Admit an event via `RegistrationPolicy`, append to the `LogCRHF` tree, obtain
    /// witness co-signatures satisfying `2k > n + f`, and emit an RFC 9942 COSE receipt.
    pub fn append_with_witnesses(
        &mut self,
        event: TrustLogEvent,
        witnesses: &mut [&mut Witness],
        now_ms: u64,
    ) -> Result<AppendedEntry, ServiceError> {
        let mut candidate_policy = self.policy.clone();
        candidate_policy.validate_and_apply(&event, now_ms)?;

        let statement_bytes = event.to_canonical_bytes()?;
        let leaf_hash = hash_leaf(&statement_bytes);

        let old_size = self.leaf_hashes.len();
        self.leaf_hashes.push(leaf_hash);
        let new_size = self.leaf_hashes.len();

        let root_hash = tlog_root(&self.leaf_hashes).expect("non-empty leaf_hashes");
        let consistency = if old_size == 0 {
            Vec::new()
        } else {
            prove_consistency(&self.leaf_hashes, old_size)?
        };

        let checkpoint = Checkpoint {
            origin: self.origin.clone(),
            tree_size: new_size,
            root_hash,
            timestamp_ms: now_ms,
        };
        let log_sig: Signature = self.log_signing_key.sign(&checkpoint.canonical_bytes());
        let log_sig_bytes = log_sig.to_bytes().to_vec();

        let mut cosignatures = Vec::new();
        for witness in witnesses.iter_mut() {
            if let Ok(cosig) = witness.add_checkpoint(
                &checkpoint,
                &log_sig_bytes,
                old_size,
                &consistency,
                now_ms,
            ) {
                cosignatures.push(cosig);
            }
        }

        if let Err(err) = crate::witness::verify_witness_quorum(
            &checkpoint,
            &cosignatures,
            &self.witness_policy,
            now_ms,
        ) {
            // Roll back uncommitted leaf so log only advances with a witnessed quorum.
            self.leaf_hashes.pop();
            return Err(ServiceError::Witness(err));
        }

        self.policy = candidate_policy;
        let leaf_index = old_size;
        self.statements.push(statement_bytes.clone());
        self.events.push(event);

        let bundle = SignedCheckpointBundle {
            checkpoint,
            log_signature: log_sig_bytes,
            witness_cosignatures: cosignatures,
        };
        self.latest_checkpoint = Some(bundle.clone());

        let receipt_cbor = self.receipt_for_index(leaf_index)?;
        Ok(AppendedEntry {
            leaf_index,
            statement_bytes,
            receipt_cbor,
            checkpoint_bundle: bundle,
        })
    }

    pub fn receipt_for_index(&self, leaf_index: usize) -> Result<Vec<u8>, ServiceError> {
        let bundle = self
            .latest_checkpoint
            .as_ref()
            .ok_or(ServiceError::EntryNotFound(leaf_index))?;
        if leaf_index >= self.leaf_hashes.len() {
            return Err(ServiceError::EntryNotFound(leaf_index));
        }
        let path = prove_inclusion(&self.leaf_hashes, leaf_index)?;
        let vdp = VdpInclusionProof {
            tree_size: self.leaf_hashes.len(),
            leaf_index,
            inclusion_path: path,
            checkpoint: bundle.checkpoint.clone(),
            witness_cosignatures: bundle.witness_cosignatures.clone(),
        };
        Ok(issue_inclusion_receipt(
            &self.log_signing_key,
            &self.origin,
            &vdp,
        )?)
    }

    pub fn consistency_proof(&self, old_size: usize, new_size: usize) -> Result<Vec<Digest>, ServiceError> {
        if old_size == 0 || new_size == 0 || old_size > new_size || new_size > self.leaf_hashes.len() {
            return Err(ServiceError::Merkle(MerkleError::InvalidTreeSizes {
                old_size,
                new_size,
            }));
        }
        Ok(prove_consistency(&self.leaf_hashes[..new_size], old_size)?)
    }

    pub fn tile(
        &self,
        level: usize,
        index: usize,
        partial_width: Option<usize>,
    ) -> Result<Vec<Digest>, ServiceError> {
        Ok(compute_tile(&self.leaf_hashes, level, index, partial_width)?)
    }

    /// Standalone verifier helper validating receipt, inclusion proof, witness quorum,
    /// freshness, and optional `batch_seq < max_batches` check when `event` is a `BatchManifest`.
    pub fn verify_entry_receipt(
        receipt_cbor: &[u8],
        statement_bytes: &[u8],
        expected_origin: &str,
        log_public_key: &[u8; 32],
        witness_policy: &WitnessPolicy,
        now_ms: u64,
    ) -> Result<VdpInclusionProof, ServiceError> {
        Ok(verify_inclusion_receipt(
            receipt_cbor,
            statement_bytes,
            expected_origin,
            log_public_key,
            witness_policy,
            now_ms,
        )?)
    }
}
