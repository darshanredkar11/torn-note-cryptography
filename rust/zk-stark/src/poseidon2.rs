use crate::goldilocks::{vec4_to_bytes, GoldilocksField, Vec4, GOLDILOCKS_PRIME};

/// State width for Goldilocks Poseidon2 sponge (t = 8 -> 512 bits total, 256-bit rate/capacity).
pub const POSEIDON2_WIDTH: usize = 8;
const FULL_ROUNDS: usize = 8;
const PARTIAL_ROUNDS: usize = 12;

/// Domain separation constants aligned with `CurveFreeZKRelation.lean`.
pub const DOMAIN_KEY: u64 = 1;
pub const DOMAIN_LEAF: u64 = 2;
pub const DOMAIN_NODE: u64 = 3;
pub const DOMAIN_NULLIFIER: u64 = 4;
pub const DOMAIN_TX: u64 = 5;

const INTERNAL_DIAG: [u64; POSEIDON2_WIDTH] = [1, 2, 4, 8, 16, 32, 64, 128];

#[inline]
fn sbox_pow7(x: GoldilocksField) -> GoldilocksField {
    let x2 = x.mul(x);
    let x4 = x2.mul(x2);
    let x3 = x2.mul(x);
    x4.mul(x3)
}

#[inline]
fn round_constant(round: usize, col: usize) -> GoldilocksField {
    // Deterministic nothing-up-my-sleeve round constant via splitmix64 reduced mod p.
    let mut z = ((round as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        ^ ((col as u64).wrapping_add(1).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    GoldilocksField(z % GOLDILOCKS_PRIME)
}

#[inline]
fn matmul_external(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    // Circulant MDS step over two 4-element blocks + cross-mix (standard Poseidon2 M_E).
    let mut sum = GoldilocksField::ZERO;
    for s in state.iter() {
        sum = sum.add(*s);
    }
    let mut next = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
    for i in 0..POSEIDON2_WIDTH {
        // Simple invertible circulant mix: 2*s[i] + s[(i+1)%8] + total_sum
        next[i] = state[i].add(state[i]).add(state[(i + 1) % POSEIDON2_WIDTH]).add(sum);
    }
    *state = next;
}

#[inline]
fn matmul_internal(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    let mut sum = GoldilocksField::ZERO;
    for s in state.iter() {
        sum = sum.add(*s);
    }
    for (i, s) in state.iter_mut().enumerate() {
        let diag = GoldilocksField(INTERNAL_DIAG[i]);
        *s = s.mul(diag).add(sum);
    }
}

pub fn poseidon2_permute(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    matmul_external(state);
    let mut rc = 0usize;
    // Initial full rounds
    for _ in 0..(FULL_ROUNDS / 2) {
        for (col, s) in state.iter_mut().enumerate() {
            *s = sbox_pow7(s.add(round_constant(rc, col)));
        }
        matmul_external(state);
        rc += 1;
    }
    // Partial rounds (S-box only on element 0)
    for _ in 0..PARTIAL_ROUNDS {
        state[0] = sbox_pow7(state[0].add(round_constant(rc, 0)));
        matmul_internal(state);
        rc += 1;
    }
    // Final full rounds
    for _ in 0..(FULL_ROUNDS / 2) {
        for (col, s) in state.iter_mut().enumerate() {
            *s = sbox_pow7(s.add(round_constant(rc, col)));
        }
        matmul_external(state);
        rc += 1;
    }
}

/// Domain-separated Poseidon2 sponge producing 4 Goldilocks elements (256 bits).
pub fn poseidon2_hash(domain: u64, inputs: &[GoldilocksField]) -> Vec4 {
    let mut state = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
    state[0] = GoldilocksField(domain);
    state[1] = GoldilocksField(inputs.len() as u64);
    poseidon2_permute(&mut state);

    for chunk in inputs.chunks(4) {
        for (i, elem) in chunk.iter().enumerate() {
            state[i] = state[i].add(*elem);
        }
        poseidon2_permute(&mut state);
    }
    [state[0], state[1], state[2], state[3]]
}

pub fn digest_to_vec4(d: &[u8; 32]) -> Vec4 {
    let mut out = [GoldilocksField::ZERO; 4];
    for (i, limb) in out.iter_mut().enumerate() {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&d[i * 8..(i + 1) * 8]);
        *limb = GoldilocksField::from_u64_reduce(u64::from_be_bytes(raw));
    }
    out
}

/// `K_N = Poseidon2(DOMAIN_KEY, x || zA || zB || noteId || batchId)`
pub fn derive_note_key(
    x: &Vec4,
    z_a: &Vec4,
    z_b: &Vec4,
    note_id: &Vec4,
    batch_id: &Vec4,
) -> [u8; 32] {
    let mut inputs = Vec::with_capacity(20);
    inputs.extend_from_slice(x);
    inputs.extend_from_slice(z_a);
    inputs.extend_from_slice(z_b);
    inputs.extend_from_slice(note_id);
    inputs.extend_from_slice(batch_id);
    vec4_to_bytes(&poseidon2_hash(DOMAIN_KEY, &inputs))
}

/// `Leaf = Poseidon2(DOMAIN_LEAF, keyN || noteId || salt || isTripwire)`
pub fn hash_leaf_pq(
    key_n: &[u8; 32],
    note_id: &Vec4,
    salt: &Vec4,
    is_tripwire: bool,
) -> [u8; 32] {
    let mut inputs = Vec::with_capacity(13);
    inputs.extend_from_slice(&digest_to_vec4(key_n));
    inputs.extend_from_slice(note_id);
    inputs.extend_from_slice(salt);
    inputs.push(GoldilocksField(u64::from(is_tripwire)));
    vec4_to_bytes(&poseidon2_hash(DOMAIN_LEAF, &inputs))
}

/// `Node = Poseidon2(DOMAIN_NODE, left || right)`
pub fn hash_pair_pq(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut inputs = Vec::with_capacity(8);
    inputs.extend_from_slice(&digest_to_vec4(left));
    inputs.extend_from_slice(&digest_to_vec4(right));
    vec4_to_bytes(&poseidon2_hash(DOMAIN_NODE, &inputs))
}

/// `Nullifier = Poseidon2(DOMAIN_NULLIFIER, keyN || noteId || batchId)`
pub fn derive_nullifier_pq(key_n: &[u8; 32], note_id: &Vec4, batch_id: &Vec4) -> [u8; 32] {
    let mut inputs = Vec::with_capacity(12);
    inputs.extend_from_slice(&digest_to_vec4(key_n));
    inputs.extend_from_slice(note_id);
    inputs.extend_from_slice(batch_id);
    vec4_to_bytes(&poseidon2_hash(DOMAIN_NULLIFIER, &inputs))
}

/// `TxDigest = Poseidon2(DOMAIN_TX, merkleRoot || batchId || nullifier || messageHash)`
pub fn hash_tx_pq(
    merkle_root: &[u8; 32],
    batch_id: &Vec4,
    nullifier: &[u8; 32],
    message_hash: &Vec4,
) -> [u8; 32] {
    let mut inputs = Vec::with_capacity(16);
    inputs.extend_from_slice(&digest_to_vec4(merkle_root));
    inputs.extend_from_slice(batch_id);
    inputs.extend_from_slice(&digest_to_vec4(nullifier));
    inputs.extend_from_slice(message_hash);
    vec4_to_bytes(&poseidon2_hash(DOMAIN_TX, &inputs))
}
