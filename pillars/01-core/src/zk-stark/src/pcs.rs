use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::PrimeField32;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, SerializingHasher};
use serde::{Deserialize, Serialize};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

pub type Val = KoalaBear;
pub type Challenge = BinomialExtensionField<Val, 4>;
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
pub type Blake3ValMmcs = MerkleTreeMmcs<Val, u8, Blake3FieldHash, Blake3Compress, 2, 32>;
pub type Blake3ChallengeMmcs = ExtensionMmcs<Val, Challenge, Blake3ValMmcs>;
pub type Blake3Challenger = SerializingChallenger32<Val, HashChallenger<u8, Blake3, 32>>;
pub type Blake3Pcs = TwoAdicFriPcs<Val, Dft, Blake3ValMmcs, Blake3ChallengeMmcs>;
pub type Blake3Config = p3_uni_stark::StarkConfig<Blake3Pcs, Challenge, Blake3Challenger>;

pub type ShakeFieldHash = SerializingHasher<Shake256Hash>;
pub type ShakeCompress = CompressionFunctionFromHasher<Shake256Hash, 2, 32>;
pub type ShakeValMmcs = MerkleTreeMmcs<Val, u8, ShakeFieldHash, ShakeCompress, 2, 32>;
pub type ShakeChallengeMmcs = ExtensionMmcs<Val, Challenge, ShakeValMmcs>;
pub type ShakeChallenger = SerializingChallenger32<Val, HashChallenger<u8, Shake256Hash, 32>>;
pub type ShakePcs = TwoAdicFriPcs<Val, Dft, ShakeValMmcs, ShakeChallengeMmcs>;
pub type ShakeConfig = p3_uni_stark::StarkConfig<ShakePcs, Challenge, ShakeChallenger>;

pub const FRI_LOG_BLOWUP: usize = 3;
pub const FRI_NUM_QUERIES: usize = 42;
pub const FRI_QUERY_POW_BITS: usize = 4;
pub const FRI_CONJECTURED_SECURITY_BITS: usize =
    FRI_LOG_BLOWUP * FRI_NUM_QUERIES + FRI_QUERY_POW_BITS;

fn build_fri_params<M>(challenge_mmcs: M) -> FriParameters<M> {
    // blowup = 8x (log_blowup = 3), 42 queries, 4 PoW bits => 42 * 3 + 4 = 130 conjectured FRI soundness bits (>= 128-bit PQ)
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

pub fn make_blake3_config() -> Blake3Config {
    let byte_hash = Blake3;
    let field_hash = Blake3FieldHash::new(byte_hash);
    let compress = Blake3Compress::new(byte_hash);
    let val_mmcs = Blake3ValMmcs::new(field_hash, compress, 0);
    let challenge_mmcs = Blake3ChallengeMmcs::new(val_mmcs.clone());
    let pcs = Blake3Pcs::new(Dft::default(), val_mmcs, build_fri_params(challenge_mmcs));
    let challenger = Blake3Challenger::from_hasher(vec![], byte_hash);
    Blake3Config::new(pcs, challenger)
}

pub fn make_shake256_config() -> ShakeConfig {
    let byte_hash = Shake256Hash;
    let field_hash = ShakeFieldHash::new(byte_hash);
    let compress = ShakeCompress::new(byte_hash);
    let val_mmcs = ShakeValMmcs::new(field_hash, compress, 0);
    let challenge_mmcs = ShakeChallengeMmcs::new(val_mmcs.clone());
    let pcs = ShakePcs::new(Dft::default(), val_mmcs, build_fri_params(challenge_mmcs));
    let challenger = ShakeChallenger::from_hasher(vec![], byte_hash);
    ShakeConfig::new(pcs, challenger)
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
