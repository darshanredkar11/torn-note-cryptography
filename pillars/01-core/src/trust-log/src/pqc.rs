use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// Multi-tree XMSS-FORS post-quantum signature parameters:
/// - Total hyper-tree height `H = 16` across `4` layers of height `4` (`16` OTS leaves per subtree -> `65,536` single-use leaf keys).
/// - Each OTS leaf is a `32 x 16` FORS instance used AT MOST ONCE (strictly monotonic `leaf_index`).
/// - Internal layers `(layer >= 1)` sign only the deterministic child subtree root `(layer - 1, child_tree_idx)`,
///   preventing any multi-message FORS key reuse across all `65,536` signatures.
pub const PQ_FORS_K: usize = 32;
pub const PQ_FORS_TREE_HEIGHT: usize = 4;
pub const PQ_FORS_LEAVES: usize = 1 << PQ_FORS_TREE_HEIGHT; // 16

pub const XMSS_LAYERS: usize = 4;
pub const XMSS_LAYER_HEIGHT: usize = 4;
pub const XMSS_SUBTREE_LEAVES: usize = 1 << XMSS_LAYER_HEIGHT; // 16
pub const XMSS_TOTAL_HEIGHT: usize = XMSS_LAYERS * XMSS_LAYER_HEIGHT; // 16
pub const XMSS_TOTAL_LEAVES: u32 = 1 << XMSS_TOTAL_HEIGHT; // 65,536
pub const PQ_SCHEME_XMSS_FORS: &str = "XMSS-MT-SHA2-FORS-H16";

const PQ_SK_DOMAIN: &[u8] = b"TORN-PQC/xmss-fors-sk/v3\0";
const PQ_LEAF_DOMAIN: &[u8] = b"TORN-PQC/xmss-fors-leaf/v3\0";
const PQ_NODE_DOMAIN: &[u8] = b"TORN-PQC/xmss-fors-node/v3\0";
const PQ_OTS_PK_DOMAIN: &[u8] = b"TORN-PQC/xmss-ots-pk/v3\0";
const PQ_RAND_DOMAIN: &[u8] = b"TORN-PQC/xmss-fors-rand/v3\0";
const PQ_MSG_DOMAIN: &[u8] = b"TORN-PQC/xmss-fors-msg/v3\0";
const XMSS_LEAF_DOMAIN: &[u8] = b"TORN-PQC/xmss-leaf/v3\0";
const XMSS_NODE_DOMAIN: &[u8] = b"TORN-PQC/xmss-node/v3\0";
const XMSS_SUBROOT_DOMAIN: &[u8] = b"TORN-PQC/xmss-subroot-msg/v3\0";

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
    #[error("stateful XMSS-MT-FORS key exhausted (all 65536 single-use leaves consumed)")]
    KeyExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SignatureSuite {
    #[default]
    ClassicalEd25519,
    /// Dual hybrid signature combining Ed25519 + stateful XMSS-MT-FORS (H=16, 65,536 single-use leaves).
    HybridPq,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqPublicKey {
    pub pk_seed: [u8; 32],
    pub root: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqForsOpening {
    pub secret_leaf: [u8; 32],
    pub auth_path: [[u8; 32]; PQ_FORS_TREE_HEIGHT],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmssLayerSignature {
    pub tree_idx: u32,
    pub sub_idx: u8,
    pub randomizer: [u8; 32],
    pub fors_proofs: Vec<PqForsOpening>,
    pub merkle_auth_path: [[u8; 32]; XMSS_LAYER_HEIGHT],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSignature {
    pub scheme: String,
    pub leaf_index: u32,
    pub layers: Vec<XmssLayerSignature>,
}

#[derive(Clone)]
struct CachedSubtree {
    levels: Vec<Vec<[u8; 32]>>,
    root: [u8; 32],
}

#[derive(Clone)]
pub struct PqSigningKey {
    sk_seed: [u8; 32],
    pk: PqPublicKey,
    next_leaf_index: Arc<AtomicU32>,
    subtree_cache: Arc<Mutex<BTreeMap<(u8, u32), CachedSubtree>>>,
}

impl std::fmt::Debug for PqSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqSigningKey")
            .field("pk", &self.pk)
            .field("next_leaf_index", &self.next_leaf_index.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
struct OtsAddress {
    layer: u8,
    tree_idx: u32,
    sub_idx: u8,
}

fn prf_fors_leaf(
    sk_seed: &[u8; 32],
    pk_seed: &[u8; 32],
    addr: OtsAddress,
    fors_tree_idx: usize,
    fors_leaf_idx: usize,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PQ_SK_DOMAIN);
    h.update(sk_seed);
    h.update(pk_seed);
    h.update([addr.layer, addr.sub_idx]);
    h.update(&addr.tree_idx.to_be_bytes());
    h.update(&(fors_tree_idx as u32).to_be_bytes());
    h.update(&(fors_leaf_idx as u32).to_be_bytes());
    h.finalize().into()
}

fn hash_fors_leaf(
    pk_seed: &[u8; 32],
    addr: OtsAddress,
    fors_tree_idx: usize,
    fors_leaf_idx: usize,
    secret: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PQ_LEAF_DOMAIN);
    h.update(pk_seed);
    h.update([addr.layer, addr.sub_idx]);
    h.update(&addr.tree_idx.to_be_bytes());
    h.update(&(fors_tree_idx as u32).to_be_bytes());
    h.update(&(fors_leaf_idx as u32).to_be_bytes());
    h.update(secret);
    h.finalize().into()
}

fn hash_fors_node(
    pk_seed: &[u8; 32],
    addr: OtsAddress,
    fors_tree_idx: usize,
    level: usize,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PQ_NODE_DOMAIN);
    h.update(pk_seed);
    h.update([addr.layer, addr.sub_idx]);
    h.update(&addr.tree_idx.to_be_bytes());
    h.update(&(fors_tree_idx as u32).to_be_bytes());
    h.update(&(level as u32).to_be_bytes());
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn build_fors_tree(
    sk_seed: &[u8; 32],
    pk_seed: &[u8; 32],
    addr: OtsAddress,
    fors_tree_idx: usize,
) -> (Vec<[u8; 32]>, Vec<Vec<[u8; 32]>>, [u8; 32]) {
    let secrets: Vec<[u8; 32]> = (0..PQ_FORS_LEAVES)
        .map(|i| prf_fors_leaf(sk_seed, pk_seed, addr, fors_tree_idx, i))
        .collect();
    let leaves: Vec<[u8; 32]> = secrets
        .iter()
        .enumerate()
        .map(|(i, s)| hash_fors_leaf(pk_seed, addr, fors_tree_idx, i, s))
        .collect();

    let mut levels = vec![leaves];
    for lvl in 0..PQ_FORS_TREE_HEIGHT {
        let cur = levels.last().unwrap();
        let mut next = Vec::with_capacity(cur.len() / 2);
        for pair in cur.chunks_exact(2) {
            next.push(hash_fors_node(
                pk_seed,
                addr,
                fors_tree_idx,
                lvl,
                &pair[0],
                &pair[1],
            ));
        }
        levels.push(next);
    }
    let root = levels.last().unwrap()[0];
    (secrets, levels, root)
}

fn ots_pk_from_fors_roots(
    pk_seed: &[u8; 32],
    addr: OtsAddress,
    fors_roots: &[[u8; 32]; PQ_FORS_K],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PQ_OTS_PK_DOMAIN);
    h.update(pk_seed);
    h.update([addr.layer, addr.sub_idx]);
    h.update(&addr.tree_idx.to_be_bytes());
    for r in fors_roots {
        h.update(r);
    }
    h.finalize().into()
}

fn hash_xmss_leaf(pk_seed: &[u8; 32], addr: OtsAddress, ots_pk: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(XMSS_LEAF_DOMAIN);
    h.update(pk_seed);
    h.update([addr.layer, addr.sub_idx]);
    h.update(&addr.tree_idx.to_be_bytes());
    h.update(ots_pk);
    h.finalize().into()
}

fn hash_xmss_node(
    pk_seed: &[u8; 32],
    layer: u8,
    tree_idx: u32,
    level: usize,
    node_idx: usize,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(XMSS_NODE_DOMAIN);
    h.update(pk_seed);
    h.update([layer, level as u8]);
    h.update(&tree_idx.to_be_bytes());
    h.update(&(node_idx as u32).to_be_bytes());
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn build_xmss_subtree(
    sk_seed: &[u8; 32],
    pk_seed: &[u8; 32],
    layer: u8,
    tree_idx: u32,
) -> CachedSubtree {
    let mut leaves = Vec::with_capacity(XMSS_SUBTREE_LEAVES);
    for sub in 0..XMSS_SUBTREE_LEAVES {
        let addr = OtsAddress {
            layer,
            tree_idx,
            sub_idx: sub as u8,
        };
        let mut fors_roots = [[0u8; 32]; PQ_FORS_K];
        for (t, slot) in fors_roots.iter_mut().enumerate() {
            let (_, _, r) = build_fors_tree(sk_seed, pk_seed, addr, t);
            *slot = r;
        }
        let ots_pk = ots_pk_from_fors_roots(pk_seed, addr, &fors_roots);
        leaves.push(hash_xmss_leaf(pk_seed, addr, &ots_pk));
    }

    let mut levels = vec![leaves];
    for lvl in 0..XMSS_LAYER_HEIGHT {
        let cur = levels.last().unwrap();
        let mut next = Vec::with_capacity(cur.len() / 2);
        for (node_idx, pair) in cur.chunks_exact(2).enumerate() {
            next.push(hash_xmss_node(
                pk_seed,
                layer,
                tree_idx,
                lvl,
                node_idx,
                &pair[0],
                &pair[1],
            ));
        }
        levels.push(next);
    }
    let root = levels.last().unwrap()[0];
    CachedSubtree { levels, root }
}

fn subroot_message(
    pk_seed: &[u8; 32],
    child_layer: u8,
    child_tree_idx: u32,
    child_root: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(XMSS_SUBROOT_DOMAIN);
    h.update(pk_seed);
    h.update([child_layer]);
    h.update(&child_tree_idx.to_be_bytes());
    h.update(child_root);
    h.finalize().into()
}

fn fors_message_indices(
    pk_seed: &[u8; 32],
    addr: OtsAddress,
    randomizer: &[u8; 32],
    message: &[u8],
) -> [usize; PQ_FORS_K] {
    let mut h = Sha256::new();
    h.update(PQ_MSG_DOMAIN);
    h.update(pk_seed);
    h.update([addr.layer, addr.sub_idx]);
    h.update(&addr.tree_idx.to_be_bytes());
    h.update(randomizer);
    h.update(message);
    let dig: [u8; 32] = h.finalize().into();

    let mut idx = [0usize; PQ_FORS_K];
    for i in 0..16usize {
        let byte = dig[i];
        idx[2 * i] = ((byte >> 4) & 0x0f) as usize;
        idx[2 * i + 1] = (byte & 0x0f) as usize;
    }
    idx
}

fn sign_fors_ots(
    sk_seed: &[u8; 32],
    pk_seed: &[u8; 32],
    addr: OtsAddress,
    message: &[u8],
) -> ([u8; 32], Vec<PqForsOpening>) {
    let randomizer: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(PQ_RAND_DOMAIN);
        h.update(sk_seed);
        h.update(pk_seed);
        h.update([addr.layer, addr.sub_idx]);
        h.update(&addr.tree_idx.to_be_bytes());
        h.update(message);
        h.finalize().into()
    };
    let indices = fors_message_indices(pk_seed, addr, &randomizer, message);

    let mut tree_proofs = Vec::with_capacity(PQ_FORS_K);
    for (t, &leaf_idx) in indices.iter().enumerate() {
        let (secrets, levels, _) = build_fors_tree(sk_seed, pk_seed, addr, t);
        let mut cur_idx = leaf_idx;
        let mut auth_path = [[0u8; 32]; PQ_FORS_TREE_HEIGHT];
        for (lvl, slot) in auth_path.iter_mut().enumerate() {
            *slot = levels[lvl][cur_idx ^ 1];
            cur_idx >>= 1;
        }
        tree_proofs.push(PqForsOpening {
            secret_leaf: secrets[leaf_idx],
            auth_path,
        });
    }
    (randomizer, tree_proofs)
}

fn verify_fors_ots(
    pk_seed: &[u8; 32],
    addr: OtsAddress,
    message: &[u8],
    randomizer: &[u8; 32],
    proofs: &[PqForsOpening],
) -> Result<[u8; 32], PqcError> {
    if proofs.len() != PQ_FORS_K {
        return Err(PqcError::MalformedPqSignature);
    }
    let indices = fors_message_indices(pk_seed, addr, randomizer, message);
    let mut fors_roots = [[0u8; 32]; PQ_FORS_K];

    for (t, (&leaf_idx, opening)) in indices.iter().zip(proofs.iter()).enumerate() {
        let mut cur = hash_fors_leaf(pk_seed, addr, t, leaf_idx, &opening.secret_leaf);
        let mut idx = leaf_idx;
        for (lvl, sib) in opening.auth_path.iter().enumerate() {
            cur = if (idx & 1) == 0 {
                hash_fors_node(pk_seed, addr, t, lvl, &cur, sib)
            } else {
                hash_fors_node(pk_seed, addr, t, lvl, sib, &cur)
            };
            idx >>= 1;
        }
        fors_roots[t] = cur;
    }
    Ok(ots_pk_from_fors_roots(pk_seed, addr, &fors_roots))
}

/// Which half of a split note a single-use key belongs to. The values sit above every XMSS layer, so
/// a half can never share an address with a witness key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NoteHalf {
    A = 0xA0,
    B = 0xB0,
}

/// One single-use `32 x 16` FORS signature on its own, outside the XMSS hyper-tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HalfSignature {
    pub randomizer: [u8; 32],
    pub openings: Vec<PqForsOpening>,
}

impl HalfSignature {
    pub const BYTES: usize = 32 + PQ_FORS_K * 32 * (1 + PQ_FORS_TREE_HEIGHT);

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.randomizer.to_vec();
        for o in &self.openings {
            out.extend_from_slice(&o.secret_leaf);
            o.auth_path.iter().for_each(|n| out.extend_from_slice(n));
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() != Self::BYTES {
            return Err(PqcError::MalformedPqSignature);
        }
        let mut parts = bytes.chunks_exact(32).map(|c| <[u8; 32]>::try_from(c).expect("32 bytes"));
        let mut next = || parts.next().expect("length checked");
        Ok(Self {
            randomizer: next(),
            openings: (0..PQ_FORS_K)
                .map(|_| PqForsOpening { secret_leaf: next(), auth_path: std::array::from_fn(|_| next()) })
                .collect(),
        })
    }
}

fn half_address(half: NoteHalf, position: u32) -> OtsAddress {
    OtsAddress { layer: half as u8, tree_idx: position, sub_idx: 0 }
}

/// Public key of the half at `position`. The seed must sign one message at most.
pub fn half_public_key(sk_seed: &[u8; 32], pk_seed: &[u8; 32], half: NoteHalf, position: u32) -> [u8; 32] {
    let addr = half_address(half, position);
    let roots = std::array::from_fn(|t| build_fors_tree(sk_seed, pk_seed, addr, t).2);
    ots_pk_from_fors_roots(pk_seed, addr, &roots)
}

pub fn half_sign(
    sk_seed: &[u8; 32],
    pk_seed: &[u8; 32],
    half: NoteHalf,
    position: u32,
    message: &[u8; 32],
) -> HalfSignature {
    let (randomizer, openings) = sign_fors_ots(sk_seed, pk_seed, half_address(half, position), message);
    HalfSignature { randomizer, openings }
}

/// The only public key `signature` can belong to for this message. Callers must compare it with the
/// committed one.
pub fn half_recover_public_key(
    pk_seed: &[u8; 32],
    half: NoteHalf,
    position: u32,
    message: &[u8; 32],
    signature: &HalfSignature,
) -> Result<[u8; 32], PqcError> {
    let addr = half_address(half, position);
    verify_fors_ots(pk_seed, addr, message, &signature.randomizer, &signature.openings)
}

impl PqSigningKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self::from_seed_at_index(seed, 0)
    }

    pub fn from_seed_at_index(seed: [u8; 32], start_leaf_index: u32) -> Self {
        let sk_seed = seed;
        let pk_seed: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"TORN-PQC/pk-seed/v3\0");
            h.update(&seed);
            h.finalize().into()
        };

        let top_layer = (XMSS_LAYERS - 1) as u8;
        let top_tree = build_xmss_subtree(&sk_seed, &pk_seed, top_layer, 0);
        let root = top_tree.root;
        let mut cache = BTreeMap::new();
        cache.insert((top_layer, 0), top_tree);

        Self {
            sk_seed,
            pk: PqPublicKey { pk_seed, root },
            next_leaf_index: Arc::new(AtomicU32::new(start_leaf_index.min(XMSS_TOTAL_LEAVES))),
            subtree_cache: Arc::new(Mutex::new(cache)),
        }
    }

    pub fn public_key(&self) -> PqPublicKey {
        self.pk.clone()
    }

    pub fn next_leaf_index(&self) -> u32 {
        self.next_leaf_index.load(Ordering::SeqCst)
    }

    pub fn remaining_signatures(&self) -> u32 {
        XMSS_TOTAL_LEAVES.saturating_sub(self.next_leaf_index())
    }

    fn get_or_build_subtree(&self, layer: u8, tree_idx: u32) -> CachedSubtree {
        {
            let guard = self.subtree_cache.lock().expect("xmss subtree cache mutex");
            if let Some(sub) = guard.get(&(layer, tree_idx)) {
                return sub.clone();
            }
        }
        let built = build_xmss_subtree(&self.sk_seed, &self.pk.pk_seed, layer, tree_idx);
        let mut guard = self.subtree_cache.lock().expect("xmss subtree cache mutex");
        if guard.len() >= 128 {
            // Keep memory bounded while always retaining the top layer tree
            let top_key = ((XMSS_LAYERS - 1) as u8, 0u32);
            let top_val = guard.get(&top_key).cloned();
            guard.clear();
            if let Some(tv) = top_val {
                guard.insert(top_key, tv);
            }
        }
        guard.insert((layer, tree_idx), built.clone());
        built
    }

    /// Sign `message` with the next single-use FORS leaf in the 4-level XMSS hyper-tree (`0..65536`).
    /// Fails closed with `Err(PqcError::KeyExhausted)` when all `65,536` leaf trees have been consumed.
    pub fn try_sign(&self, message: &[u8]) -> Result<PqSignature, PqcError> {
        let leaf_index = self
            .next_leaf_index
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                if cur < XMSS_TOTAL_LEAVES {
                    Some(cur + 1)
                } else {
                    None
                }
            })
            .map_err(|_| PqcError::KeyExhausted)?;

        let mut layers = Vec::with_capacity(XMSS_LAYERS);
        let mut current_msg = message.to_vec();
        let mut global_idx = leaf_index;

        for layer in 0..XMSS_LAYERS {
            let tree_idx = global_idx >> XMSS_LAYER_HEIGHT;
            let sub_idx = (global_idx & ((XMSS_SUBTREE_LEAVES - 1) as u32)) as u8;
            let addr = OtsAddress {
                layer: layer as u8,
                tree_idx,
                sub_idx,
            };

            let (randomizer, fors_proofs) =
                sign_fors_ots(&self.sk_seed, &self.pk.pk_seed, addr, &current_msg);
            let subtree = self.get_or_build_subtree(layer as u8, tree_idx);
            let mut cur_sub = sub_idx as usize;
            let mut merkle_auth_path = [[0u8; 32]; XMSS_LAYER_HEIGHT];
            for (lvl, slot) in merkle_auth_path.iter_mut().enumerate() {
                *slot = subtree.levels[lvl][cur_sub ^ 1];
                cur_sub >>= 1;
            }

            layers.push(XmssLayerSignature {
                tree_idx,
                sub_idx,
                randomizer,
                fors_proofs,
                merkle_auth_path,
            });

            if layer + 1 < XMSS_LAYERS {
                let msg_next = subroot_message(
                    &self.pk.pk_seed,
                    layer as u8,
                    tree_idx,
                    &subtree.root,
                );
                current_msg = msg_next.to_vec();
                global_idx = tree_idx;
            }
        }

        Ok(PqSignature {
            scheme: PQ_SCHEME_XMSS_FORS.to_string(),
            leaf_index,
            layers,
        })
    }

    pub fn sign(&self, message: &[u8]) -> PqSignature {
        self.try_sign(message)
            .expect("XMSS-MT-FORS signing key exhausted")
    }
}

impl PqPublicKey {
    pub fn to_bytes64(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..32].copy_from_slice(&self.pk_seed);
        out[32..64].copy_from_slice(&self.root);
        out
    }

    pub fn commitment_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"TORN-PQC/pk-commit/v3\0");
        h.update(&self.pk_seed);
        h.update(&self.root);
        h.finalize().into()
    }

    pub fn verify(&self, message: &[u8], sig: &PqSignature) -> Result<(), PqcError> {
        if sig.scheme != PQ_SCHEME_XMSS_FORS
            || sig.leaf_index >= XMSS_TOTAL_LEAVES
            || sig.layers.len() != XMSS_LAYERS
        {
            return Err(PqcError::MalformedPqSignature);
        }

        let mut current_msg = message.to_vec();
        let mut expected_global = sig.leaf_index;
        let mut final_root = [0u8; 32];

        for (layer, lsig) in sig.layers.iter().enumerate() {
            let expected_tree = expected_global >> XMSS_LAYER_HEIGHT;
            let expected_sub = (expected_global & ((XMSS_SUBTREE_LEAVES - 1) as u32)) as u8;
            if lsig.tree_idx != expected_tree || lsig.sub_idx != expected_sub {
                return Err(PqcError::MalformedPqSignature);
            }
            let addr = OtsAddress {
                layer: layer as u8,
                tree_idx: lsig.tree_idx,
                sub_idx: lsig.sub_idx,
            };
            let ots_pk = verify_fors_ots(
                &self.pk_seed,
                addr,
                &current_msg,
                &lsig.randomizer,
                &lsig.fors_proofs,
            )?;

            let mut cur = hash_xmss_leaf(&self.pk_seed, addr, &ots_pk);
            let mut idx = lsig.sub_idx as usize;
            for (lvl, sib) in lsig.merkle_auth_path.iter().enumerate() {
                let parent_idx = idx >> 1;
                cur = if (idx & 1) == 0 {
                    hash_xmss_node(
                        &self.pk_seed,
                        layer as u8,
                        lsig.tree_idx,
                        lvl,
                        parent_idx,
                        &cur,
                        sib,
                    )
                } else {
                    hash_xmss_node(
                        &self.pk_seed,
                        layer as u8,
                        lsig.tree_idx,
                        lvl,
                        parent_idx,
                        sib,
                        &cur,
                    )
                };
                idx = parent_idx;
            }

            if layer + 1 < XMSS_LAYERS {
                let sub_msg = subroot_message(
                    &self.pk_seed,
                    layer as u8,
                    lsig.tree_idx,
                    &cur,
                );
                current_msg = sub_msg.to_vec();
                expected_global = lsig.tree_idx;
            } else {
                final_root = cur;
            }
        }

        if final_root != self.root {
            return Err(PqcError::InvalidPqSignature);
        }
        Ok(())
    }
}

/// Combined classical (`Ed25519`) + stateful post-quantum (`XMSS-MT-SHA2-FORS-H16`) public key.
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
            h.update(b"TORN-PQC/hybrid-seed/v3\0");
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

    pub fn try_sign_hybrid(&self, message: &[u8]) -> Result<HybridSignature, PqcError> {
        let ed_sig = self.ed25519.sign(message).to_bytes().to_vec();
        let pq_sig = self.pq.try_sign(message)?;
        Ok(HybridSignature {
            suite: SignatureSuite::HybridPq,
            ed25519_sig: ed_sig,
            pq_sig: Some(pq_sig),
        })
    }

    pub fn sign_hybrid(&self, message: &[u8]) -> HybridSignature {
        self.try_sign_hybrid(message)
            .expect("hybrid PQ XMSS-MT-FORS key exhausted")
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
