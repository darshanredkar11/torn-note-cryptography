//! Proofs that a note is valid, over KoalaBear and Poseidon2, with no elliptic curves.
//!
//! **What a proof hides:** the enrollment secret, the epoch secrets and the note secret. Traces are
//! masked and commitments salted with fresh randomness for every proof.
//!
//! **What a proof shows:** its public statement, which includes the enrollment `C_0`, the epoch and
//! the note number. The server needs them to refuse a second use and to revoke one note. Two
//! proofs from one device are therefore linkable, and a verifier knows which note was used.

pub mod entropy;
pub mod goldilocks;
pub mod pcs;
pub mod poseidon2;
pub mod poseidon2_air;
pub mod security;
pub mod torn_note_air;

pub use entropy::EntropyError;
pub use goldilocks::{GoldilocksField, Vec4, GOLDILOCKS_PRIME};
pub use p3_koala_bear::KoalaBear;
pub use pcs::{
    bytes32_to_11_kb, bytes32_to_8_kb, kb8_to_bytes32, OuterHash, FRI_CONJECTURED_SECURITY_BITS,
    FRI_LOG_BLOWUP, FRI_NUM_QUERIES, FRI_QUERY_POW_BITS, MIN_HIDING_TRACE_ROWS,
    NUM_RANDOM_CODEWORDS, SALT_ELEMS,
};
pub use poseidon2::{
    derive_note_key, derive_nullifier_pq, hash_leaf_pq, hash_pair_pq, hash_tx_pq, poseidon2_hash,
    poseidon2_permute,
};
pub use poseidon2_air::{eval_poseidon2_perm, fill_poseidon2_cols, poseidon2_permute_16};
pub use torn_note_air::{
    advance_epoch_checkpoint, commit_epoch_state, derive_channel_nullifier_bytes,
    derive_channel_nullifier_kb, derive_note_secret, enroll_root_secret, init_epoch_checkpoint,
    prove_ratchet_spend, prove_spend_step, step_epoch_secret, verify_epoch_checkpoint,
    verify_ratchet_spend, verify_spend_step, zeroize_secret_state, EpochCheckpoint, EpochStepAir,
    RatchetPublicStatement, RatchetSpendProof, RatchetWitness, SpendStepAir, SpendStepStatement,
    StarkError, TornNoteRatchetAir, MAX_STARK_PROOF_CBOR_BYTES,
};
