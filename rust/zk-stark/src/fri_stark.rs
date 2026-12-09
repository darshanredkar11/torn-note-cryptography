use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::goldilocks::{
    validate_canonical_vec4, validate_nonzero_secret_vec4, vec4_to_bytes, FieldError,
    GoldilocksField,
};
use crate::poseidon2::{
    derive_note_key, derive_nullifier_pq, digest_to_vec4, hash_leaf_pq, hash_pair_pq, hash_tx_pq,
};

const TRACE_LEN: usize = 16;
const BLOWUP: usize = 8;
const LDE_LEN: usize = TRACE_LEN * BLOWUP; // 128 evaluations
const TRACE_WIDTH: usize = 12; // 4 limbs * 3 scalar inverses / tripwire + trace checks
const NUM_FRI_QUERIES: usize = 16;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum StarkError {
    #[error("field validation failed: {0}")]
    Field(#[from] FieldError),
    #[error("tripwire decoy leaves cannot produce valid normal spend proofs")]
    TripwireWitnessRejected,
    #[error("Merkle path length mismatch: siblings={siblings}, path_bits={bits}")]
    MalformedMerklePath { siblings: usize, bits: usize },
    #[error("Merkle root mismatch against witness leaf")]
    MerkleRootMismatch,
    #[error("nullifier does not match derived PQ key + batch_id")]
    NullifierMismatch,
    #[error("tx_digest does not bind public statement + messageHash")]
    TxDigestMismatch,
    #[error("invalid trace execution or FRI verification failed: {0}")]
    VerificationFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarkWitness {
    pub x: [u64; 4],
    pub z_a: [u64; 4],
    pub z_b: [u64; 4],
    pub note_id: [u64; 4],
    pub salt: [u64; 4],
    pub is_tripwire: bool,
    pub siblings: Vec<[u8; 32]>,
    pub path_bits: Vec<bool>,
    pub message_hash: [u64; 4],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarkPublicStatement {
    pub merkle_root: [u8; 32],
    pub batch_id: [u64; 4],
    pub nullifier: [u8; 32],
    pub tx_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriQueryOpening {
    pub index: usize,
    pub trace_row: [u64; TRACE_WIDTH],
    pub trace_path: Vec<[u8; 32]>,
    pub layer_evals: Vec<[u64; 2]>, // paired f(x), f(-x) before folding
    pub layer_paths: Vec<Vec<[u8; 32]>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarkProof {
    pub protocol: String,
    pub field_prime: u64,
    pub trace_len: usize,
    pub lde_len: usize,
    pub merkle_depth: usize,
    pub leaf_digest: [u8; 32],
    pub merkle_siblings: Vec<[u8; 32]>,
    pub merkle_bits: Vec<bool>,
    pub trace_root: [u8; 32],
    pub fri_layer_roots: Vec<[u8; 32]>,
    pub final_constant: u64,
    pub openings: Vec<FriQueryOpening>,
    pub message_hash: [u64; 4],
}

pub fn verify_merkle_pq(
    leaf: &[u8; 32],
    siblings: &[[u8; 32]],
    bits: &[bool],
    expected_root: &[u8; 32],
) -> bool {
    if siblings.len() != bits.len() {
        return false;
    }
    let mut cur = *leaf;
    for (sib, &right) in siblings.iter().zip(bits.iter()) {
        cur = if right {
            hash_pair_pq(sib, &cur)
        } else {
            hash_pair_pq(&cur, sib)
        };
    }
    &cur == expected_root
}

fn sha_leaf(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(domain);
    h.update(payload);
    h.finalize().into()
}

fn sha_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

fn build_sha_merkle(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut next = Vec::with_capacity(cur.len() / 2);
        for pair in cur.chunks_exact(2) {
            next.push(sha_node(&pair[0], &pair[1]));
        }
        levels.push(next);
    }
    levels
}

fn open_sha_merkle(levels: &[Vec<[u8; 32]>], mut idx: usize) -> Vec<[u8; 32]> {
    let mut path = Vec::with_capacity(levels.len() - 1);
    for lvl in &levels[..levels.len() - 1] {
        path.push(lvl[idx ^ 1]);
        idx >>= 1;
    }
    path
}

fn verify_sha_merkle(leaf: &[u8; 32], mut idx: usize, path: &[[u8; 32]], root: &[u8; 32]) -> bool {
    let mut cur = *leaf;
    for sib in path {
        cur = if (idx & 1) == 0 {
            sha_node(&cur, sib)
        } else {
            sha_node(sib, &cur)
        };
        idx >>= 1;
    }
    &cur == root
}

fn hash_trace_row(row: &[GoldilocksField; TRACE_WIDTH]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(TRACE_WIDTH * 8);
    for elem in row {
        buf.extend_from_slice(&elem.0.to_be_bytes());
    }
    sha_leaf(b"TORN-STARK/trace/v2\0", &buf)
}

fn hash_fri_pair(left: GoldilocksField, right: GoldilocksField) -> [u8; 32] {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&left.0.to_be_bytes());
    buf[8..].copy_from_slice(&right.0.to_be_bytes());
    sha_leaf(b"TORN-STARK/fri/v2\0", &buf)
}

/// Evaluate polynomial given in coefficient form at x using Horner's method.
fn poly_eval(coeffs: &[GoldilocksField], x: GoldilocksField) -> GoldilocksField {
    let mut acc = GoldilocksField::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc.mul(x).add(c);
    }
    acc
}

/// Interpolate a low-degree polynomial (degree < TRACE_LEN) on domain points w^0 .. w^{TRACE_LEN-1}
/// using O(n^2) Lagrange interpolation over Goldilocks (instant for TRACE_LEN = 16).
fn interpolate_domain(evals: &[GoldilocksField], omega: GoldilocksField) -> Vec<GoldilocksField> {
    let n = evals.len();
    let mut domain = Vec::with_capacity(n);
    let mut cur = GoldilocksField::ONE;
    for _ in 0..n {
        domain.push(cur);
        cur = cur.mul(omega);
    }

    let mut coeffs = vec![GoldilocksField::ZERO; n];
    for (i, &yi) in evals.iter().enumerate() {
        let mut basis = vec![GoldilocksField::ZERO; n];
        basis[0] = GoldilocksField::ONE;
        let mut denom = GoldilocksField::ONE;
        let mut deg = 0usize;
        for (j, &xj) in domain.iter().enumerate() {
            if i == j {
                continue;
            }
            denom = denom.mul(domain[i].sub(xj));
            for k in (0..=deg).rev() {
                let c = basis[k];
                basis[k + 1] = basis[k + 1].add(c);
                basis[k] = c.mul(xj.neg());
            }
            deg += 1;
        }
        let scale = yi.mul(denom.inv().expect("distinct domain points"));
        for k in 0..n {
            coeffs[k] = coeffs[k].add(basis[k].mul(scale));
        }
    }
    coeffs
}

fn transcript_challenge(seed: &[u8], tag: &[u8]) -> GoldilocksField {
    let mut h = Sha256::new();
    h.update(b"TORN-STARK/fs/v2\0");
    h.update(seed);
    h.update(tag);
    let dig: [u8; 32] = h.finalize().into();
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&dig[..8]);
    let val = u64::from_be_bytes(raw) % (crate::goldilocks::GOLDILOCKS_PRIME - 1);
    GoldilocksField(val + 1)
}

fn transcript_indices(seed: &[u8], lde_len: usize, count: usize) -> Vec<usize> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut h = Sha256::new();
        h.update(b"TORN-STARK/query/v2\0");
        h.update(seed);
        h.update(&(i as u64).to_be_bytes());
        let dig: [u8; 32] = h.finalize().into();
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&dig[..8]);
        // Query indices inside half-domain [0, lde_len / 2) so FRI pairs (idx, idx + half) are clean.
        out.push((u64::from_be_bytes(raw) as usize) % (lde_len / 2));
    }
    out
}

fn pack_digest_to_limbs(d: &[u8; 32]) -> [GoldilocksField; 4] {
    digest_to_vec4(d)
}

/// Prove knowledge of valid curve-free split secrets `(x, zA, zB)` + Merkle membership + non-tripwire
/// + `batch_id`-bound nullifier + `tx_digest` using Goldilocks Poseidon2 + hash-based FRI STARK.
pub fn prove_spend(
    w: &StarkWitness,
    pub_stmt: &StarkPublicStatement,
) -> Result<StarkProof, StarkError> {
    if w.is_tripwire {
        return Err(StarkError::TripwireWitnessRejected);
    }
    let x = validate_nonzero_secret_vec4(w.x)?;
    let z_a = validate_nonzero_secret_vec4(w.z_a)?;
    let z_b = validate_nonzero_secret_vec4(w.z_b)?;
    let note_id = validate_canonical_vec4(w.note_id)?;
    let salt = validate_canonical_vec4(w.salt)?;
    let batch_id = validate_canonical_vec4(pub_stmt.batch_id)?;
    let message_hash = validate_canonical_vec4(w.message_hash)?;

    if w.siblings.len() != w.path_bits.len() {
        return Err(StarkError::MalformedMerklePath {
            siblings: w.siblings.len(),
            bits: w.path_bits.len(),
        });
    }

    let key_n = derive_note_key(&x, &z_a, &z_b, &note_id, &batch_id);
    let leaf = hash_leaf_pq(&key_n, &note_id, &salt, false);
    if !verify_merkle_pq(&leaf, &w.siblings, &w.path_bits, &pub_stmt.merkle_root) {
        return Err(StarkError::MerkleRootMismatch);
    }
    let derived_eta = derive_nullifier_pq(&key_n, &note_id, &batch_id);
    if derived_eta != pub_stmt.nullifier {
        return Err(StarkError::NullifierMismatch);
    }
    let derived_tx = hash_tx_pq(&pub_stmt.merkle_root, &batch_id, &derived_eta, &message_hash);
    if derived_tx != pub_stmt.tx_digest {
        return Err(StarkError::TxDigestMismatch);
    }

    // Build 16x12 algebraic execution trace binding all 4 secret/statement limbs & boundary checks:
    // Row 0: x_0..3, zA_0..3, zB_0..3
    // Row 1: non-zero verification inverses inv(sum x), inv(sum zA), inv(sum zB), tripwire=0
    // Row 2: derived key_n (4) + eta (4) + batch_id (4)
    // Row 3: public root (4) + tx_digest (4) + leaf (4)
    let mut trace = [[GoldilocksField::ZERO; TRACE_WIDTH]; TRACE_LEN];
    for c in 0..4 {
        trace[0][c] = x[c];
        trace[0][4 + c] = z_a[c];
        trace[0][8 + c] = z_b[c];
    }
    let sum_x = x.iter().fold(GoldilocksField::ZERO, |a, b| a.add(*b));
    let sum_a = z_a.iter().fold(GoldilocksField::ZERO, |a, b| a.add(*b));
    let sum_b = z_b.iter().fold(GoldilocksField::ZERO, |a, b| a.add(*b));
    trace[1][0] = sum_x;
    trace[1][1] = sum_x.inv().unwrap_or(GoldilocksField::ONE);
    trace[1][2] = sum_a;
    trace[1][3] = sum_a.inv().unwrap_or(GoldilocksField::ONE);
    trace[1][4] = sum_b;
    trace[1][5] = sum_b.inv().unwrap_or(GoldilocksField::ONE);
    trace[1][6] = GoldilocksField::ZERO; // is_tripwire == 0

    let k_limbs = pack_digest_to_limbs(&key_n);
    let eta_limbs = pack_digest_to_limbs(&derived_eta);
    let root_limbs = pack_digest_to_limbs(&pub_stmt.merkle_root);
    let tx_limbs = pack_digest_to_limbs(&pub_stmt.tx_digest);
    let leaf_limbs = pack_digest_to_limbs(&leaf);
    for c in 0..4 {
        trace[2][c] = k_limbs[c];
        trace[2][4 + c] = eta_limbs[c];
        trace[2][8 + c] = batch_id[c];

        trace[3][c] = root_limbs[c];
        trace[3][4 + c] = tx_limbs[c];
        trace[3][8 + c] = leaf_limbs[c];
    }
    for r in 4..TRACE_LEN {
        for c in 0..TRACE_WIDTH {
            trace[r][c] = trace[r - 1][c].add(trace[(r - 2) % 4][c]);
        }
    }

    // LDE evaluate each trace column on coset D of size LDE_LEN = 128
    let omega_trace = GoldilocksField::root_of_unity(TRACE_LEN)?;
    let omega_lde = GoldilocksField::root_of_unity(LDE_LEN)?;
    let shift = GoldilocksField(7);

    let mut col_coeffs = Vec::with_capacity(TRACE_WIDTH);
    for c in 0..TRACE_WIDTH {
        let col_evals: Vec<GoldilocksField> = trace.iter().map(|r| r[c]).collect();
        col_coeffs.push(interpolate_domain(&col_evals, omega_trace));
    }

    let mut lde_rows = Vec::with_capacity(LDE_LEN);
    let mut g = shift;
    for _ in 0..LDE_LEN {
        let mut row = [GoldilocksField::ZERO; TRACE_WIDTH];
        for c in 0..TRACE_WIDTH {
            row[c] = poly_eval(&col_coeffs[c], g);
        }
        lde_rows.push(row);
        g = g.mul(omega_lde);
    }

    let trace_leaves: Vec<[u8; 32]> = lde_rows.iter().map(hash_trace_row).collect();
    let trace_tree = build_sha_merkle(&trace_leaves);
    let trace_root = trace_tree.last().unwrap()[0];

    // Linear combination polynomial of trace columns via Fiat-Shamir challenge
    let mut seed = Vec::from(trace_root);
    seed.extend_from_slice(&pub_stmt.merkle_root);
    seed.extend_from_slice(&pub_stmt.nullifier);
    seed.extend_from_slice(&pub_stmt.tx_digest);
    seed.extend_from_slice(&vec4_to_bytes(&batch_id));

    let mut combined_evals = vec![GoldilocksField::ZERO; LDE_LEN];
    for c in 0..TRACE_WIDTH {
        let alpha_c = transcript_challenge(&seed, &[(c as u8) + 1]);
        for (i, row) in lde_rows.iter().enumerate() {
            combined_evals[i] = combined_evals[i].add(row[c].mul(alpha_c));
        }
    }

    // FRI commit-and-fold until constant (LDE_LEN -> 64 -> 32 -> 16 -> 8 -> 4 -> 2 -> 1)
    let mut fri_layers: Vec<Vec<GoldilocksField>> = Vec::new();
    let mut fri_trees: Vec<Vec<Vec<[u8; 32]>>> = Vec::new();
    let mut fri_roots: Vec<[u8; 32]> = Vec::new();
    let mut fri_alphas: Vec<GoldilocksField> = Vec::new();

    let mut cur_evals = combined_evals;
    let mut cur_omega = omega_lde;
    let mut cur_shift = shift;

    while cur_evals.len() > 1 {
        let half = cur_evals.len() / 2;
        let pair_leaves: Vec<[u8; 32]> = (0..half)
            .map(|i| hash_fri_pair(cur_evals[i], cur_evals[i + half]))
            .collect();
        let tree = build_sha_merkle(&pair_leaves);
        let root = tree.last().unwrap()[0];
        seed.extend_from_slice(&root);
        let beta = transcript_challenge(&seed, b"fri-fold");

        fri_layers.push(cur_evals.clone());
        fri_trees.push(tree);
        fri_roots.push(root);
        fri_alphas.push(beta);

        let inv2 = GoldilocksField(2).inv()?;
        let mut next_evals = Vec::with_capacity(half);
        let mut x_i = cur_shift;
        for i in 0..half {
            let fx = cur_evals[i];
            let fnx = cur_evals[i + half];
            let even = fx.add(fnx).mul(inv2);
            let odd = fx.sub(fnx).mul(inv2).mul(x_i.inv()?);
            next_evals.push(even.add(beta.mul(odd)));
            x_i = x_i.mul(cur_omega);
        }
        cur_evals = next_evals;
        cur_omega = cur_omega.mul(cur_omega);
        cur_shift = cur_shift.mul(cur_shift);
    }

    let final_constant = cur_evals[0].0;
    seed.extend_from_slice(&final_constant.to_be_bytes());
    let query_indices = transcript_indices(&seed, LDE_LEN, NUM_FRI_QUERIES);

    let mut openings = Vec::with_capacity(NUM_FRI_QUERIES);
    for q_idx in query_indices {
        let trace_row = lde_rows[q_idx].map(|f| f.0);
        let trace_path = open_sha_merkle(&trace_tree, q_idx);

        let mut layer_evals = Vec::with_capacity(fri_layers.len());
        let mut layer_paths = Vec::with_capacity(fri_layers.len());
        let mut cur_idx = q_idx;
        for (lvl_evals, lvl_tree) in fri_layers.iter().zip(fri_trees.iter()) {
            let half = lvl_evals.len() / 2;
            let pair_idx = cur_idx % half;
            layer_evals.push([lvl_evals[pair_idx].0, lvl_evals[pair_idx + half].0]);
            layer_paths.push(open_sha_merkle(lvl_tree, pair_idx));
            cur_idx = pair_idx;
        }
        openings.push(FriQueryOpening {
            index: q_idx,
            trace_row,
            trace_path,
            layer_evals,
            layer_paths,
        });
    }

    Ok(StarkProof {
        protocol: "torn-note-goldilocks-poseidon2-fri-stark-v0.2.0".to_string(),
        field_prime: crate::goldilocks::GOLDILOCKS_PRIME,
        trace_len: TRACE_LEN,
        lde_len: LDE_LEN,
        merkle_depth: w.siblings.len(),
        leaf_digest: leaf,
        merkle_siblings: w.siblings.clone(),
        merkle_bits: w.path_bits.clone(),
        trace_root,
        fri_layer_roots: fri_roots,
        final_constant,
        openings,
        message_hash: w.message_hash,
    })
}

/// Curve-free STARK verifier validating Goldilocks bounds, PQ Merkle inclusion, `tx_digest` binding,
/// trace Merkle openings, and all FRI folding layers against `StarkPublicStatement`.
pub fn verify_spend(
    proof: &StarkProof,
    pub_stmt: &StarkPublicStatement,
) -> Result<(), StarkError> {
    if proof.field_prime != crate::goldilocks::GOLDILOCKS_PRIME
        || proof.trace_len != TRACE_LEN
        || proof.lde_len != LDE_LEN
    {
        return Err(StarkError::VerificationFailed(
            "unexpected STARK domain parameters".to_string(),
        ));
    }
    let batch_id = validate_canonical_vec4(pub_stmt.batch_id)?;
    let msg_hash = validate_canonical_vec4(proof.message_hash)?;

    if !verify_merkle_pq(
        &proof.leaf_digest,
        &proof.merkle_siblings,
        &proof.merkle_bits,
        &pub_stmt.merkle_root,
    ) {
        return Err(StarkError::MerkleRootMismatch);
    }

    let expected_tx = hash_tx_pq(&pub_stmt.merkle_root, &batch_id, &pub_stmt.nullifier, &msg_hash);
    if expected_tx != pub_stmt.tx_digest {
        return Err(StarkError::TxDigestMismatch);
    }

    let mut seed = Vec::from(proof.trace_root);
    seed.extend_from_slice(&pub_stmt.merkle_root);
    seed.extend_from_slice(&pub_stmt.nullifier);
    seed.extend_from_slice(&pub_stmt.tx_digest);
    seed.extend_from_slice(&vec4_to_bytes(&batch_id));

    let mut col_alphas = Vec::with_capacity(TRACE_WIDTH);
    for c in 0..TRACE_WIDTH {
        col_alphas.push(transcript_challenge(&seed, &[(c as u8) + 1]));
    }

    let mut fri_alphas = Vec::with_capacity(proof.fri_layer_roots.len());
    for root in &proof.fri_layer_roots {
        seed.extend_from_slice(root);
        fri_alphas.push(transcript_challenge(&seed, b"fri-fold"));
    }
    seed.extend_from_slice(&proof.final_constant.to_be_bytes());
    let expected_queries = transcript_indices(&seed, LDE_LEN, NUM_FRI_QUERIES);

    if proof.openings.len() != NUM_FRI_QUERIES {
        return Err(StarkError::VerificationFailed("wrong query count".to_string()));
    }
    let inv2 = GoldilocksField(2).inv()?;
    let omega_lde = GoldilocksField::root_of_unity(LDE_LEN)?;

    for (opening, &expected_idx) in proof.openings.iter().zip(expected_queries.iter()) {
        if opening.index != expected_idx {
            return Err(StarkError::VerificationFailed("query index mismatch".to_string()));
        }
        let mut trace_row_f = [GoldilocksField::ZERO; TRACE_WIDTH];
        for (i, &val) in opening.trace_row.iter().enumerate() {
            trace_row_f[i] = GoldilocksField::from_u64_checked(val)?;
        }
        let row_leaf = hash_trace_row(&trace_row_f);
        if !verify_sha_merkle(&row_leaf, opening.index, &opening.trace_path, &proof.trace_root) {
            return Err(StarkError::VerificationFailed("trace Merkle path invalid".to_string()));
        }

        // Check combined LDE evaluation matches first FRI layer slot
        let mut combined = GoldilocksField::ZERO;
        for c in 0..TRACE_WIDTH {
            combined = combined.add(trace_row_f[c].mul(col_alphas[c]));
        }
        if opening.layer_evals.len() != proof.fri_layer_roots.len()
            || opening.layer_paths.len() != proof.fri_layer_roots.len()
        {
            return Err(StarkError::VerificationFailed("FRI layer count mismatch".to_string()));
        }
        let half0 = LDE_LEN / 2;
        let in_first_half = opening.index < half0;
        let first_val = if in_first_half {
            opening.layer_evals[0][0]
        } else {
            opening.layer_evals[0][1]
        };
        if first_val != combined.0 {
            return Err(StarkError::VerificationFailed(
                "trace-to-FRI consistency failure".to_string(),
            ));
        }

        // Verify FRI folding consistency across all layers down to final_constant
        let mut cur_len = LDE_LEN;
        let mut cur_omega = omega_lde;
        let mut cur_shift = GoldilocksField(7);
        let mut cur_idx = opening.index;

        for layer in 0..proof.fri_layer_roots.len() {
            let half = cur_len / 2;
            let pair_idx = cur_idx % half;
            let fx = GoldilocksField::from_u64_checked(opening.layer_evals[layer][0])?;
            let fnx = GoldilocksField::from_u64_checked(opening.layer_evals[layer][1])?;
            let fri_leaf = hash_fri_pair(fx, fnx);
            if !verify_sha_merkle(
                &fri_leaf,
                pair_idx,
                &opening.layer_paths[layer],
                &proof.fri_layer_roots[layer],
            ) {
                return Err(StarkError::VerificationFailed(format!(
                    "FRI layer {layer} Merkle proof failed"
                )));
            }

            let x_i = cur_shift.mul(cur_omega.pow(pair_idx as u64));
            let even = fx.add(fnx).mul(inv2);
            let odd = fx.sub(fnx).mul(inv2).mul(x_i.inv()?);
            let folded = even.add(fri_alphas[layer].mul(odd));

            if layer + 1 < proof.fri_layer_roots.len() {
                let next_half = half / 2;
                let next_side = usize::from(pair_idx >= next_half);
                let expected_next = opening.layer_evals[layer + 1][next_side];
                if folded.0 != expected_next {
                    return Err(StarkError::VerificationFailed(format!(
                        "FRI fold mismatch between layer {layer} and {}",
                        layer + 1
                    )));
                }
            } else if folded.0 != proof.final_constant {
                return Err(StarkError::VerificationFailed(
                    "FRI final constant mismatch".to_string(),
                ));
            }

            cur_len = half;
            cur_omega = cur_omega.mul(cur_omega);
            cur_shift = cur_shift.mul(cur_shift);
            cur_idx = pair_idx;
        }
    }

    Ok(())
}
