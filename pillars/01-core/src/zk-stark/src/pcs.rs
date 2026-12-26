use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::PrimeField32;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, SerializingHasher};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

use crate::entropy::{fresh_seed, EntropyError};

pub type Val = KoalaBear;
/// Degree-5 extension, about 155 bits. Degree 4 is about 124 bits, which caps soundness below 128
/// whatever the query count.
pub type Challenge = QuinticTrinomialExtensionField<Val>;
/// Generator of every mask and salt. Seeded per proof, never reused.
pub type BlindingRng = ChaCha20Rng;
pub type Dft = Radix2DitParallel<Val>;

/// Configurable post-quantum outer Merkle/transcript hash primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OuterHash {
    /// BLAKE3 (SIMD-accelerated, default high-throughput path).
    Blake3,
    /// NIST FIPS 202 SHAKE256 XOF (256-bit digest, FIPS-aligned path).
    Shake256,
}

/// SHAKE256 wrapper implementing Plonky3's `CryptographicHasher<u8, [u8; 32]>`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Shake256Hash;

impl CryptographicHasher<u8, [u8; 32]> for Shake256Hash {
    fn hash_iter<I>(&self, input: I) -> [u8; 32]
    where
        I: IntoIterator<Item = u8>,
    {
        let mut xof = Shake256::default();
        let bytes: Vec<u8> = input.into_iter().collect();
        xof.update(&bytes);
        let mut out = [0u8; 32];
        xof.finalize_xof().read(&mut out);
        out
    }

    fn hash_iter_slices<'a, I>(&self, input: I) -> [u8; 32]
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let mut xof = Shake256::default();
        for slice in input {
            xof.update(slice);
        }
        let mut out = [0u8; 32];
        xof.finalize_xof().read(&mut out);
        out
    }
}

pub type Blake3FieldHash = SerializingHasher<Blake3>;
pub type Blake3Compress = CompressionFunctionFromHasher<Blake3, 2, 32>;
pub type Blake3ValMmcs = MerkleTreeHidingMmcs<Val, u8, Blake3FieldHash, Blake3Compress, BlindingRng, 2, 32, SALT_ELEMS>;
pub type Blake3ChallengeMmcs = ExtensionMmcs<Val, Challenge, Blake3ValMmcs>;
pub type Blake3Challenger = SerializingChallenger32<Val, HashChallenger<u8, Blake3, 32>>;
pub type Blake3Pcs = HidingFriPcs<Val, Dft, Blake3ValMmcs, Blake3ChallengeMmcs, BlindingRng>;
pub type Blake3Config = p3_uni_stark::StarkConfig<Blake3Pcs, Challenge, Blake3Challenger>;

pub type ShakeFieldHash = SerializingHasher<Shake256Hash>;
pub type ShakeCompress = CompressionFunctionFromHasher<Shake256Hash, 2, 32>;
pub type ShakeValMmcs = MerkleTreeHidingMmcs<Val, u8, ShakeFieldHash, ShakeCompress, BlindingRng, 2, 32, SALT_ELEMS>;
pub type ShakeChallengeMmcs = ExtensionMmcs<Val, Challenge, ShakeValMmcs>;
pub type ShakeChallenger = SerializingChallenger32<Val, HashChallenger<u8, Shake256Hash, 32>>;
pub type ShakePcs = HidingFriPcs<Val, Dft, ShakeValMmcs, ShakeChallengeMmcs, BlindingRng>;
pub type ShakeConfig = p3_uni_stark::StarkConfig<ShakePcs, Challenge, ShakeChallenger>;

pub const FRI_LOG_BLOWUP: usize = 3;
pub const FRI_NUM_QUERIES: usize = 44;
pub const FRI_QUERY_POW_BITS: usize = 4;
/// Conjectured soundness every proof must reach, over all error terms and not only the FRI
/// queries. [`crate::security`] computes it and the tests enforce it.
pub const FRI_CONJECTURED_SECURITY_BITS: usize = 128;

/// Salt per committed row: 5 elements, about 155 bits, so a committed row cannot be guessed.
pub const SALT_ELEMS: usize = 5;
/// Random codewords added to each committed matrix. Must be at least the degree of `Challenge`.
pub const NUM_RANDOM_CODEWORDS: usize = 5;
/// Fewest trace rows that can be masked. The blinding adds one random value per row, and a proof
/// discloses `num_queries + 5 * 2` evaluations, each counted twice:
/// `2 * (44 + 10) = 108`, rounded up to a power of two. The PCS rejects anything smaller, both
/// when proving and when verifying.
pub const MIN_HIDING_TRACE_ROWS: usize = 128;

pub(crate) fn build_fri_params<M>(challenge_mmcs: M) -> FriParameters<M> {
    FriParameters {
        log_blowup: FRI_LOG_BLOWUP,
        log_final_poly_len: 1,
        max_log_arity: 1,
        num_queries: FRI_NUM_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: FRI_QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    }
}

fn blake3_config(seed: [u8; 32]) -> Blake3Config {
    let mut root = BlindingRng::from_seed(seed);
    let byte_hash = Blake3;
    let field_hash = Blake3FieldHash::new(byte_hash);
    let compress = Blake3Compress::new(byte_hash);
    let val_mmcs = Blake3ValMmcs::new(field_hash, compress, 0, BlindingRng::from_rng(&mut root));
    // Cloning forks the generator, so the two trees never share salts.
    let challenge_mmcs = Blake3ChallengeMmcs::new(val_mmcs.clone());
    let pcs = Blake3Pcs::new(
        Dft::default(),
        val_mmcs,
        build_fri_params(challenge_mmcs),
        NUM_RANDOM_CODEWORDS,
        BlindingRng::from_rng(&mut root),
    );
    Blake3Config::new(pcs, Blake3Challenger::from_hasher(vec![], byte_hash))
}

fn shake256_config(seed: [u8; 32]) -> ShakeConfig {
    let mut root = BlindingRng::from_seed(seed);
    let byte_hash = Shake256Hash;
    let field_hash = ShakeFieldHash::new(byte_hash);
    let compress = ShakeCompress::new(byte_hash);
    let val_mmcs = ShakeValMmcs::new(field_hash, compress, 0, BlindingRng::from_rng(&mut root));
    let challenge_mmcs = ShakeChallengeMmcs::new(val_mmcs.clone());
    let pcs = ShakePcs::new(
        Dft::default(),
        val_mmcs,
        build_fri_params(challenge_mmcs),
        NUM_RANDOM_CODEWORDS,
        BlindingRng::from_rng(&mut root),
    );
    ShakeConfig::new(pcs, ShakeChallenger::from_hasher(vec![], byte_hash))
}

/// Configuration for making one proof. Draws a fresh seed, and fails if it cannot.
pub fn make_blake3_prover_config() -> Result<Blake3Config, EntropyError> {
    fresh_seed().map(blake3_config)
}

/// Configuration for making one proof. Draws a fresh seed, and fails if it cannot.
pub fn make_shake256_prover_config() -> Result<ShakeConfig, EntropyError> {
    fresh_seed().map(shake256_config)
}

/// Configuration for checking proofs. Checking uses no randomness, so the seed is a constant.
/// Never prove with it: anyone could remove the masks.
pub(crate) fn make_blake3_verifier_config() -> Blake3Config {
    blake3_config([0; 32])
}

/// Configuration for checking proofs. Never prove with it: anyone could remove the masks.
pub(crate) fn make_shake256_verifier_config() -> ShakeConfig {
    shake256_config([0; 32])
}

/// Lossless injective conversion from any 32-byte array to 11 canonical `KoalaBear` elements
/// (3 bytes per limb = 24 bits < `0x7f000001`). Preserves every single bit of input entropy.
pub fn bytes32_to_11_kb(bytes: &[u8; 32]) -> [Val; 11] {
    core::array::from_fn(|i| {
        let start = i * 3;
        let b0 = bytes.get(start).copied().unwrap_or(0);
        let b1 = bytes.get(start + 1).copied().unwrap_or(0);
        let b2 = bytes.get(start + 2).copied().unwrap_or(0);
        Val::new(u32::from_le_bytes([b0, b1, b2, 0]))
    })
}

/// Canonical 32-byte serialization of an 8-element `KoalaBear` Poseidon2 digest.
pub fn kb8_to_bytes32(elems: &[Val; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, elem) in elems.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&elem.as_canonical_u32().to_le_bytes());
    }
    out
}

/// Decode 8 canonical `KoalaBear` limbs (`< 0x7f000001`) from `[u8; 32]`.
pub fn bytes32_to_8_kb(bytes: &[u8; 32]) -> Option<[Val; 8]> {
    let mut out = [Val::new(0); 8];
    for (i, slot) in out.iter_mut().enumerate() {
        let word = u32::from_le_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
        if word >= 0x7f00_0001 {
            return None;
        }
        *slot = Val::new(word);
    }
    Some(out)
}
