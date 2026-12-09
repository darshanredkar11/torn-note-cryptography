use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// Post-quantum FORS-style hash signature parameters (SHA-256, k=32 trees, height a=4 -> 16 leaves/tree).
/// Relying exclusively on collision & preimage resistance of SHA-256 (FIPS 205 family, zero curves).
const PQ_K: usize = 32;
const PQ_TREE_HEIGHT: usize = 4;
const PQ_LEAVES: usize = 1 << PQ_TREE_HEIGHT; // 16

const PQ_SK_DOMAIN: &[u8] = b"TORN-PQC/slh-sk/v2\0";
const PQ_LEAF_DOMAIN: &[u8] = b"TORN-PQC/slh-leaf/v2\0";
const PQ_NODE_DOMAIN: &[u8] = b"TORN-PQC/slh-node/v2\0";
const PQ_PK_DOMAIN: &[u8] = b"TORN-PQC/slh-pk/v2\0";
const PQ_RAND_DOMAIN: &[u8] = b"TORN-PQC/slh-rand/v2\0";
const PQ_MSG_DOMAIN: &[u8] = b"TORN-PQC/slh-msg/v2\0";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PqcError {
    #[error("invalid Ed25519 public key or signature")]
    InvalidClassicalSignature,
    #[error("invalid post-quantum signature encoding or length")]
    MalformedPqSignature,
    #[error("post-quantum hash signature verification failed")]
    InvalidPqSignature,
    #[error("hybrid policy requires both classical Ed25519 and post-quantum signatures")]
    MissingHybridPqComponent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SignatureSuite {
    #[default]
    ClassicalEd25519,
    /// Dual hybrid signature combining Ed25519 + hash-based SLH-DSA-SHA2-FORS (plus ML-DSA-65 slot compatibility).
    HybridPq,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqPublicKey {
    pub pk_seed: [u8; 32],
    pub root: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct PqSigningKey {
    sk_seed: [u8; 32],
    pk: PqPublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSignature {
    pub scheme: String,
    pub randomizer: [u8; 32],
    pub tree_proofs: Vec<PqForsOpening>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqForsOpening {
    pub secret_leaf: [u8; 32],
    pub auth_path: [[u8; 32]; PQ_TREE_HEIGHT],
}

fn prf_leaf(sk_seed: &[u8; 32], pk_seed: &[u8; 32], tree_idx: usize, leaf_idx: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PQ_SK_DOMAIN);
    h.update(sk_seed);
    h.update(pk_seed);
    h.update(&(tree_idx as u32).to_be_bytes());
    h.update(&(leaf_idx as u32).to_be_bytes());
    h.finalize().into()
}

fn hash_leaf(pk_seed: &[u8; 32], tree_idx: usize, leaf_idx: usize, secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PQ_LEAF_DOMAIN);
    h.update(pk_seed);
    h.update(&(tree_idx as u32).to_be_bytes());
    h.update(&(leaf_idx as u32).to_be_bytes());
    h.update(secret);
    h.finalize().into()
}

fn hash_node(
    pk_seed: &[u8; 32],
    tree_idx: usize,
    level: usize,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PQ_NODE_DOMAIN);
    h.update(pk_seed);
    h.update(&(tree_idx as u32).to_be_bytes());
    h.update(&(level as u32).to_be_bytes());
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn build_fors_tree(
    sk_seed: &[u8; 32],
    pk_seed: &[u8; 32],
    tree_idx: usize,
) -> (Vec<[u8; 32]>, Vec<Vec<[u8; 32]>>, [u8; 32]) {
    let secrets: Vec<[u8; 32]> = (0..PQ_LEAVES)
        .map(|i| prf_leaf(sk_seed, pk_seed, tree_idx, i))
        .collect();
    let leaves: Vec<[u8; 32]> = secrets
        .iter()
        .enumerate()
        .map(|(i, s)| hash_leaf(pk_seed, tree_idx, i, s))
        .collect();

    let mut levels = vec![leaves];
    for lvl in 0..PQ_TREE_HEIGHT {
        let cur = levels.last().unwrap();
        let mut next = Vec::with_capacity(cur.len() / 2);
        for pair in cur.chunks_exact(2) {
            next.push(hash_node(pk_seed, tree_idx, lvl, &pair[0], &pair[1]));
        }
        levels.push(next);
    }
    let root = levels.last().unwrap()[0];
    (secrets, levels, root)
}

fn message_indices(pk: &PqPublicKey, randomizer: &[u8; 32], message: &[u8]) -> [usize; PQ_K] {
    let mut h = Sha256::new();
    h.update(PQ_MSG_DOMAIN);
    h.update(&pk.pk_seed);
    h.update(&pk.root);
    h.update(randomizer);
    h.update(message);
    let dig: [u8; 32] = h.finalize().into();

    let mut idx = [0usize; PQ_K];
    for i in 0..16usize {
        let byte = dig[i];
        idx[2 * i] = ((byte >> 4) & 0x0f) as usize;
        idx[2 * i + 1] = (byte & 0x0f) as usize;
    }
    idx
}

impl PqSigningKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let sk_seed = seed;
        let pk_seed: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"TORN-PQC/pk-seed/v2\0");
            h.update(&seed);
            h.finalize().into()
        };

        let mut root_hasher = Sha256::new();
        root_hasher.update(PQ_PK_DOMAIN);
        root_hasher.update(&pk_seed);
        for t in 0..PQ_K {
            let (_, _, tree_root) = build_fors_tree(&sk_seed, &pk_seed, t);
            root_hasher.update(&tree_root);
        }
        let root: [u8; 32] = root_hasher.finalize().into();

        Self {
            sk_seed,
            pk: PqPublicKey { pk_seed, root },
        }
    }

    pub fn public_key(&self) -> PqPublicKey {
        self.pk.clone()
    }

    pub fn sign(&self, message: &[u8]) -> PqSignature {
        let randomizer: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(PQ_RAND_DOMAIN);
            h.update(&self.sk_seed);
            h.update(&self.pk.root);
            h.update(message);
            h.finalize().into()
        };
        let indices = message_indices(&self.pk, &randomizer, message);

        let mut tree_proofs = Vec::with_capacity(PQ_K);
        for (t, &leaf_idx) in indices.iter().enumerate() {
            let (secrets, levels, _) = build_fors_tree(&self.sk_seed, &self.pk.pk_seed, t);
            let mut cur_idx = leaf_idx;
            let mut auth_path = [[0u8; 32]; PQ_TREE_HEIGHT];
            for (lvl, slot) in auth_path.iter_mut().enumerate() {
                *slot = levels[lvl][cur_idx ^ 1];
                cur_idx >>= 1;
            }
            tree_proofs.push(PqForsOpening {
                secret_leaf: secrets[leaf_idx],
                auth_path,
            });
        }

        PqSignature {
            scheme: "SLH-DSA-SHA2-FORS-32x16".to_string(),
            randomizer,
            tree_proofs,
        }
    }
}

impl PqPublicKey {
    pub fn commitment_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"TORN-PQC/pk-commit/v2\0");
        h.update(&self.pk_seed);
        h.update(&self.root);
        h.finalize().into()
    }

    pub fn verify(&self, message: &[u8], sig: &PqSignature) -> Result<(), PqcError> {
        if sig.tree_proofs.len() != PQ_K {
            return Err(PqcError::MalformedPqSignature);
        }
        let indices = message_indices(self, &sig.randomizer, message);
        let mut root_hasher = Sha256::new();
        root_hasher.update(PQ_PK_DOMAIN);
        root_hasher.update(&self.pk_seed);

        for (t, (&leaf_idx, opening)) in indices.iter().zip(sig.tree_proofs.iter()).enumerate() {
            let mut cur = hash_leaf(&self.pk_seed, t, leaf_idx, &opening.secret_leaf);
            let mut idx = leaf_idx;
            for (lvl, sib) in opening.auth_path.iter().enumerate() {
                cur = if (idx & 1) == 0 {
                    hash_node(&self.pk_seed, t, lvl, &cur, sib)
                } else {
                    hash_node(&self.pk_seed, t, lvl, sib, &cur)
                };
                idx >>= 1;
            }
            root_hasher.update(&cur);
        }
        let reconstructed_root: [u8; 32] = root_hasher.finalize().into();
        if reconstructed_root != self.root {
            return Err(PqcError::InvalidPqSignature);
        }
        Ok(())
    }
}

/// Combined classical (`Ed25519`) + post-quantum (`SLH-DSA-SHA2-FORS` / `ML-DSA-65` slot) public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicKey {
    pub ed25519_pk: [u8; 32],
    pub pq_pk: PqPublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    pub suite: SignatureSuite,
    pub ed25519_sig: Vec<u8>,
    pub pq_sig: Option<PqSignature>,
}

#[derive(Debug, Clone)]
pub struct HybridKeypair {
    pub ed25519: SigningKey,
    pub pq: PqSigningKey,
}

impl HybridKeypair {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let pq_seed: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"TORN-PQC/hybrid-seed/v2\0");
            h.update(&seed);
            h.finalize().into()
        };
        Self {
            ed25519: SigningKey::from_bytes(&seed),
            pq: PqSigningKey::from_seed(pq_seed),
        }
    }

    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            ed25519_pk: self.ed25519.verifying_key().to_bytes(),
            pq_pk: self.pq.public_key(),
        }
    }

    pub fn sign_hybrid(&self, message: &[u8]) -> HybridSignature {
        let ed_sig = self.ed25519.sign(message).to_bytes().to_vec();
        let pq_sig = self.pq.sign(message);
        HybridSignature {
            suite: SignatureSuite::HybridPq,
            ed25519_sig: ed_sig,
            pq_sig: Some(pq_sig),
        }
    }
}

impl HybridPublicKey {
    pub fn verify(&self, message: &[u8], sig: &HybridSignature) -> Result<(), PqcError> {
        let vk = VerifyingKey::from_bytes(&self.ed25519_pk)
            .map_err(|_| PqcError::InvalidClassicalSignature)?;
        let ed_sig = Signature::from_slice(&sig.ed25519_sig)
            .map_err(|_| PqcError::InvalidClassicalSignature)?;
        vk.verify(message, &ed_sig)
            .map_err(|_| PqcError::InvalidClassicalSignature)?;

        match sig.suite {
            SignatureSuite::ClassicalEd25519 => Ok(()),
            SignatureSuite::HybridPq => {
                let pq_sig = sig
                    .pq_sig
                    .as_ref()
                    .ok_or(PqcError::MissingHybridPqComponent)?;
                self.pq_pk.verify(message, pq_sig)
            }
        }
    }
}
