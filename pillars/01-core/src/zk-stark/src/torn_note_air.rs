use core::borrow::{Borrow, BorrowMut};
use core::sync::atomic::{compiler_fence, Ordering};
use std::panic::{catch_unwind, AssertUnwindSafe};

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{prove, verify};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::entropy::EntropyError;
use crate::pcs::{
    bytes32_to_11_kb, bytes32_to_8_kb, kb8_to_bytes32, make_blake3_prover_config,
    make_blake3_verifier_config, make_shake256_prover_config, make_shake256_verifier_config,
    Blake3Config, OuterHash, ShakeConfig, MIN_HIDING_TRACE_ROWS,
};
use crate::poseidon2_air::{eval_poseidon2_perm, fill_poseidon2_cols, poseidon2_permute_16, Poseidon2Cols};

pub const DOMAIN_C0: u32 = 0x544E_0001;
pub const DOMAIN_EPOCH: u32 = 0x544E_0002;
pub const DOMAIN_COM: u32 = 0x544E_0003;
pub const DOMAIN_NOTE: u32 = 0x544E_0004;
pub const DOMAIN_ETA: u32 = 0x544E_0005;

pub const MAX_RANGE_U16: u32 = 65_535;
pub const MAX_STARK_PROOF_CBOR_BYTES: usize = 512 * 1024;
pub const NUM_RATCHET_PUBLIC_VALUES: usize = 53;
pub const NUM_SPEND_STEP_PUBLIC_VALUES: usize = 61;
pub const NUM_EPOCH_STEP_PUBLIC_VALUES: usize = 26;

#[derive(Debug, Error)]
pub enum StarkError {
    #[error("invalid witness or statement parameter: {0}")]
    InvalidParameter(String),
    #[error("constraint violation prevented proof generation: {0}")]
    ConstraintViolation(String),
    #[error("CBOR codec error: {0}")]
    Codec(String),
    #[error("outer hash mismatch between proof and verifier")]
    OuterHashMismatch,
    /// Without randomness a proof could reveal the secrets it is built from, so none is made.
    #[error(transparent)]
    Entropy(#[from] EntropyError),
    #[error("Plonky3 STARK verification failed: {0}")]
    VerificationFailed(String),
}

/// Securely wipe a secret epoch key in-place using volatile writes + compiler fence.
pub fn zeroize_secret_state(secret: &mut [KoalaBear; 8]) {
    for slot in secret.iter_mut() {
        unsafe {
            core::ptr::write_volatile(slot, KoalaBear::ZERO);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn enroll_root_secret(s0: &[KoalaBear; 8], t_max: u32, max_k: u32) -> [KoalaBear; 8] {
    let mut input = [KoalaBear::ZERO; 16];
    input[0..8].copy_from_slice(s0);
    input[8] = KoalaBear::new(DOMAIN_C0);
    input[9] = KoalaBear::new(t_max);
    input[10] = KoalaBear::new(max_k);
    let out = poseidon2_permute_16(input);
    core::array::from_fn(|i| out[i])
}

pub fn step_epoch_secret(
    s_prev: &[KoalaBear; 8],
    epoch_t: u32,
    c0: &[KoalaBear; 8],
) -> [KoalaBear; 8] {
    let mut input = [KoalaBear::ZERO; 16];
    input[0..8].copy_from_slice(s_prev);
    input[8] = KoalaBear::new(DOMAIN_EPOCH);
    input[9] = KoalaBear::new(epoch_t);
    input[10..16].copy_from_slice(&c0[0..6]);
    let out = poseidon2_permute_16(input);
    core::array::from_fn(|i| out[i])
}

pub fn commit_epoch_state(
    s_t: &[KoalaBear; 8],
    epoch_t: u32,
    c0: &[KoalaBear; 8],
) -> [KoalaBear; 8] {
    let mut input = [KoalaBear::ZERO; 16];
    input[0..8].copy_from_slice(s_t);
    input[8] = KoalaBear::new(DOMAIN_COM);
    input[9] = KoalaBear::new(epoch_t);
    input[10..16].copy_from_slice(&c0[0..6]);
    let out = poseidon2_permute_16(input);
    core::array::from_fn(|i| out[i])
}

pub fn derive_note_secret(
    s_t: &[KoalaBear; 8],
    note_j: u32,
    epoch_t: u32,
    c0: &[KoalaBear; 8],
) -> [KoalaBear; 8] {
    let mut input = [KoalaBear::ZERO; 16];
    input[0..8].copy_from_slice(s_t);
    input[8] = KoalaBear::new(DOMAIN_NOTE);
    input[9] = KoalaBear::new(note_j);
    input[10] = KoalaBear::new(epoch_t);
    input[11..16].copy_from_slice(&c0[0..5]);
    let out = poseidon2_permute_16(input);
    core::array::from_fn(|i| out[i])
}

pub fn eta_sponge_blocks(
    n_tj: &[KoalaBear; 8],
    aud_digest: &[u8; 32],
    nonce_digest: &[u8; 32],
    channel_binding: &[u8; 32],
) -> ([KoalaBear; 16], [[KoalaBear; 8]; 5]) {
    let aud = bytes32_to_11_kb(aud_digest);
    let nonce = bytes32_to_11_kb(nonce_digest);
    let cb = bytes32_to_11_kb(channel_binding);

    let mut b0 = [KoalaBear::ZERO; 16];
    b0[0..8].copy_from_slice(n_tj);
    b0[8] = KoalaBear::new(DOMAIN_ETA);
    b0[9] = KoalaBear::new(41);

    let b1 = [
        aud[0], aud[1], aud[2], aud[3], aud[4], aud[5], aud[6], aud[7],
    ];
    let b2 = [
        aud[8], aud[9], aud[10], nonce[0], nonce[1], nonce[2], nonce[3], nonce[4],
    ];
    let b3 = [
        nonce[5], nonce[6], nonce[7], nonce[8], nonce[9], nonce[10], cb[0], cb[1],
    ];
    let b4 = [cb[2], cb[3], cb[4], cb[5], cb[6], cb[7], cb[8], cb[9]];
    let b5 = [
        cb[10],
        KoalaBear::ONE,
        KoalaBear::ZERO,
        KoalaBear::ZERO,
        KoalaBear::ZERO,
        KoalaBear::ZERO,
        KoalaBear::ZERO,
        KoalaBear::ZERO,
    ];
    (b0, [b1, b2, b3, b4, b5])
}

pub fn derive_channel_nullifier_kb(
    n_tj: &[KoalaBear; 8],
    aud_digest: &[u8; 32],
    nonce_digest: &[u8; 32],
    channel_binding: &[u8; 32],
) -> [KoalaBear; 8] {
    let (b0, blocks) = eta_sponge_blocks(n_tj, aud_digest, nonce_digest, channel_binding);
    let mut state = poseidon2_permute_16(b0);
    for blk in blocks {
        state[0..8].copy_from_slice(&blk);
        state = poseidon2_permute_16(state);
    }
    core::array::from_fn(|i| state[i])
}

pub fn derive_channel_nullifier_bytes(
    s0: &[KoalaBear; 8],
    epoch_t: u32,
    note_j: u32,
    t_max: u32,
    max_k: u32,
    aud_digest: &[u8; 32],
    nonce_digest: &[u8; 32],
    channel_binding: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let c0 = enroll_root_secret(s0, t_max, max_k);
    let mut cur = *s0;
    for t in 1..=epoch_t {
        cur = step_epoch_secret(&cur, t, &c0);
    }
    let n_tj = derive_note_secret(&cur, note_j, epoch_t, &c0);
    let eta = derive_channel_nullifier_kb(&n_tj, aud_digest, nonce_digest, channel_binding);
    (kb8_to_bytes32(&c0), kb8_to_bytes32(&eta))
}

fn fill_u16_bits(val: u32) -> [KoalaBear; 16] {
    core::array::from_fn(|k| {
        if ((val >> k) & 1) == 1 {
            KoalaBear::ONE
        } else {
            KoalaBear::ZERO
        }
    })
}

fn sum_u16_bits<AB: AirBuilder>(bits: &[AB::Var; 16]) -> AB::Expr {
    let mut acc = AB::Expr::ZERO;
    let mut pow = AB::Expr::ONE;
    let two = AB::Expr::from_u32(2);
    for b in bits {
        acc += pow.clone() * b.clone().into();
        pow *= two.clone();
    }
    acc
}

/// Complete sound `Plonky3` AIR constraining:
/// 1. Enrolled root boundary $C_0 = \text{Poseidon2}(\text{DOMAIN\_C0}, S_0, T_{\max}, K)$,
/// 2. Full outer epoch ratchet $S_1 \dots S_t$ with $1 \le t \le T_{\max}$,
/// 3. Inner note derivation $N_{t,j} = \text{Poseidon2}(\text{DOMAIN\_NOTE}, S_t, j, t, C_0)$ with $1 \le j \le K$,
/// 4. Sponge absorption of `(aud_digest, nonce_digest, channel_binding)` into `pub.nullifier`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TornNoteRatchetAir;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RatchetRow<T> {
    pub p2: Poseidon2Cols<T>,
    pub is_c0: T,
    pub is_epoch: T,
    pub is_note: T,
    pub is_eta0: T,
    pub is_eta1: T,
    pub is_eta2: T,
    pub is_eta3: T,
    pub is_eta4: T,
    pub is_eta5: T,
    pub is_pad: T,
    pub step_epoch: T,
    pub note_j: T,
    pub range_lo_bits: [T; 16],
    pub range_hi_bits: [T; 16],
}

pub const NUM_RATCHET_COLS: usize = core::mem::size_of::<RatchetRow<u8>>();

impl<T: Default + Copy> Default for RatchetRow<T> {
    fn default() -> Self {
        Self {
            p2: Poseidon2Cols::default(),
            is_c0: T::default(),
            is_epoch: T::default(),
            is_note: T::default(),
            is_eta0: T::default(),
            is_eta1: T::default(),
            is_eta2: T::default(),
            is_eta3: T::default(),
            is_eta4: T::default(),
            is_eta5: T::default(),
            is_pad: T::default(),
            step_epoch: T::default(),
            note_j: T::default(),
            range_lo_bits: [T::default(); 16],
            range_hi_bits: [T::default(); 16],
        }
    }
}

impl<T> Borrow<RatchetRow<T>> for [T] {
    fn borrow(&self) -> &RatchetRow<T> {
        debug_assert_eq!(self.len(), NUM_RATCHET_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to::<RatchetRow<T>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

impl<T> BorrowMut<RatchetRow<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut RatchetRow<T> {
        debug_assert_eq!(self.len(), NUM_RATCHET_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to_mut::<RatchetRow<T>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &mut shorts[0]
    }
}

impl<F> BaseAir<F> for TornNoteRatchetAir {
    fn width(&self) -> usize {
        NUM_RATCHET_COLS
    }

    fn num_public_values(&self) -> usize {
        NUM_RATCHET_PUBLIC_VALUES
    }
}

impl<AB: AirBuilder> Air<AB> for TornNoteRatchetAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local_slice = main.current_slice();
        let next_slice = main.next_slice();
        let local: &RatchetRow<AB::Var> = local_slice.borrow();
        let next: &RatchetRow<AB::Var> = next_slice.borrow();
        let pvs = builder.public_values();
        assert_eq!(pvs.len(), NUM_RATCHET_PUBLIC_VALUES);

        let c0: [AB::Expr; 8] = core::array::from_fn(|i| pvs[i].into());
        let pub_epoch_t: AB::Expr = pvs[8].into();
        let pub_t_max: AB::Expr = pvs[9].into();
        let pub_max_k: AB::Expr = pvs[10].into();
        let aud: [AB::Expr; 11] = core::array::from_fn(|i| pvs[11 + i].into());
        let nonce: [AB::Expr; 11] = core::array::from_fn(|i| pvs[22 + i].into());
        let cb: [AB::Expr; 11] = core::array::from_fn(|i| pvs[33 + i].into());
        let pub_eta: [AB::Expr; 8] = core::array::from_fn(|i| pvs[44 + i].into());
        let pub_note_j: AB::Expr = pvs[52].into();

        // 1. Poseidon2 permutation enforced on every row (degree 3)
        eval_poseidon2_perm(builder, &local.p2);

        // 2. Mutual exclusion of phase selectors + bit booleans
        let flags = [
            local.is_c0,
            local.is_epoch,
            local.is_note,
            local.is_eta0,
            local.is_eta1,
            local.is_eta2,
            local.is_eta3,
            local.is_eta4,
            local.is_eta5,
            local.is_pad,
        ];
        let mut flag_sum = AB::Expr::ZERO;
        for f in flags {
            builder.assert_bool(f);
            flag_sum += f.into();
        }
        builder.assert_eq(flag_sum, AB::Expr::ONE);

        for b in &local.range_lo_bits {
            builder.assert_bool(b.clone());
        }
        for b in &local.range_hi_bits {
            builder.assert_bool(b.clone());
        }
        let range_lo = sum_u16_bits::<AB>(&local.range_lo_bits);
        let range_hi = sum_u16_bits::<AB>(&local.range_hi_bits);

        let p2_out = &local.p2.ext_final[3];

        // 3. Per-phase constraints
        {
            let mut b = builder.when(local.is_c0);
            b.assert_zero(local.step_epoch);
            b.assert_eq(local.p2.in_state[8], AB::Expr::from_u32(DOMAIN_C0));
            b.assert_eq(local.p2.in_state[9], pub_t_max.clone());
            b.assert_eq(local.p2.in_state[10], pub_max_k.clone());
            for i in 11..16 {
                b.assert_zero(local.p2.in_state[i]);
            }
            for i in 0..8 {
                b.assert_eq(p2_out[i], c0[i].clone());
            }
            b.assert_eq(range_lo.clone(), pub_epoch_t.clone() - AB::Expr::ONE);
            b.assert_eq(range_hi.clone(), pub_t_max - pub_epoch_t.clone());
        }

        {
            let mut b = builder.when(local.is_epoch);
            b.assert_eq(local.p2.in_state[8], AB::Expr::from_u32(DOMAIN_EPOCH));
            b.assert_eq(local.p2.in_state[9], local.step_epoch);
            for i in 0..6 {
                b.assert_eq(local.p2.in_state[10 + i], c0[i].clone());
            }
        }

        {
            let mut b = builder.when(local.is_note);
            b.assert_eq(local.p2.in_state[8], AB::Expr::from_u32(DOMAIN_NOTE));
            b.assert_eq(local.p2.in_state[9], local.note_j);
            b.assert_eq(local.note_j, pub_note_j);
            b.assert_eq(local.p2.in_state[10], pub_epoch_t.clone());
            for i in 0..5 {
                b.assert_eq(local.p2.in_state[11 + i], c0[i].clone());
            }
            b.assert_eq(range_lo, AB::Expr::from(local.note_j) - AB::Expr::ONE);
            b.assert_eq(range_hi, pub_max_k - AB::Expr::from(local.note_j));
        }

        {
            let mut b = builder.when(local.is_eta0);
            b.assert_eq(local.p2.in_state[8], AB::Expr::from_u32(DOMAIN_ETA));
            b.assert_eq(local.p2.in_state[9], AB::Expr::from_u32(41));
            for i in 10..16 {
                b.assert_zero(local.p2.in_state[i]);
            }
        }

        {
            let mut b = builder.when(local.is_eta1);
            for i in 0..8 {
                b.assert_eq(local.p2.in_state[i], aud[i].clone());
            }
        }

        {
            let mut b = builder.when(local.is_eta2);
            for i in 0..3 {
                b.assert_eq(local.p2.in_state[i], aud[8 + i].clone());
            }
            for i in 0..5 {
                b.assert_eq(local.p2.in_state[3 + i], nonce[i].clone());
            }
        }

        {
            let mut b = builder.when(local.is_eta3);
            for i in 0..6 {
                b.assert_eq(local.p2.in_state[i], nonce[5 + i].clone());
            }
            for i in 0..2 {
                b.assert_eq(local.p2.in_state[6 + i], cb[i].clone());
            }
        }

        {
            let mut b = builder.when(local.is_eta4);
            for i in 0..8 {
                b.assert_eq(local.p2.in_state[i], cb[2 + i].clone());
            }
        }

        {
            let mut b = builder.when(local.is_eta5);
            b.assert_eq(local.p2.in_state[0], cb[10].clone());
            b.assert_eq(local.p2.in_state[1], AB::Expr::ONE);
            for i in 2..8 {
                b.assert_zero(local.p2.in_state[i]);
            }
            for i in 0..8 {
                b.assert_eq(p2_out[i], pub_eta[i].clone());
            }
        }

        // 4. First & Last row boundaries
        builder.when_first_row().assert_one(local.is_c0);
        builder
            .when_last_row()
            .assert_one(AB::Expr::from(local.is_eta5) + AB::Expr::from(local.is_pad));

        // 5. Transitions
        {
            let mut tr = builder.when_transition();
            {
                let mut b = tr.when(local.is_c0);
                b.assert_one(next.is_epoch);
                b.assert_one(next.step_epoch);
                for i in 0..8 {
                    b.assert_eq(next.p2.in_state[i], local.p2.in_state[i]);
                }
            }

            {
                let mut b = tr.when(local.is_epoch);
                b.assert_one(AB::Expr::from(next.is_epoch) + AB::Expr::from(next.is_note));
                for i in 0..8 {
                    b.assert_eq(next.p2.in_state[i], p2_out[i]);
                }
                b.assert_zero(
                    AB::Expr::from(next.is_epoch)
                        * (AB::Expr::from(next.step_epoch)
                            - (AB::Expr::from(local.step_epoch) + AB::Expr::ONE)),
                );
                b.assert_zero(
                    AB::Expr::from(next.is_note)
                        * (AB::Expr::from(local.step_epoch) - pub_epoch_t),
                );
            }

            {
                let mut b = tr.when(local.is_note);
                b.assert_one(next.is_eta0);
                for i in 0..8 {
                    b.assert_eq(next.p2.in_state[i], p2_out[i]);
                }
            }

            let eta_pairs = [
                (local.is_eta0, next.is_eta1),
                (local.is_eta1, next.is_eta2),
                (local.is_eta2, next.is_eta3),
                (local.is_eta3, next.is_eta4),
                (local.is_eta4, next.is_eta5),
            ];
            for (cur_flag, nxt_flag) in eta_pairs {
                let mut b = tr.when(cur_flag);
                b.assert_one(nxt_flag);
                for i in 8..16 {
                    b.assert_eq(next.p2.in_state[i], p2_out[i]);
                }
            }

            tr.when(local.is_eta5).assert_one(next.is_pad);
            tr.when(local.is_pad).assert_one(next.is_pad);
        }
    }
}

/// Public statement bound to `TornNoteRatchetAir` and serialized outside/verified in-AIR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetPublicStatement {
    pub c0: [u8; 32],
    pub epoch_t: u32,
    pub note_j: u32,
    pub t_max: u32,
    pub max_k: u32,
    pub aud_digest: [u8; 32],
    pub nonce_digest: [u8; 32],
    pub channel_binding: [u8; 32],
    pub nullifier: [u8; 32],
}

impl RatchetPublicStatement {
    pub fn to_public_values(&self) -> Result<Vec<KoalaBear>, StarkError> {
        if self.t_max == 0 || self.t_max > MAX_RANGE_U16 {
            return Err(StarkError::InvalidParameter("t_max out of [1, 65535]".into()));
        }
        if self.max_k == 0 || self.max_k > MAX_RANGE_U16 {
            return Err(StarkError::InvalidParameter("max_k out of [1, 65535]".into()));
        }
        if self.epoch_t == 0 || self.epoch_t > self.t_max {
            return Err(StarkError::InvalidParameter(
                "epoch_t out of [1, t_max]".into(),
            ));
        }
        if self.note_j == 0 || self.note_j > self.max_k {
            return Err(StarkError::InvalidParameter(
                "note_j out of [1, max_k]".into(),
            ));
        }
        let c0 = bytes32_to_8_kb(&self.c0)
            .ok_or_else(|| StarkError::InvalidParameter("non-canonical c0 limb".into()))?;
        let eta = bytes32_to_8_kb(&self.nullifier)
            .ok_or_else(|| StarkError::InvalidParameter("non-canonical nullifier limb".into()))?;

        let mut pvs = Vec::with_capacity(NUM_RATCHET_PUBLIC_VALUES);
        pvs.extend_from_slice(&c0);
        pvs.push(KoalaBear::new(self.epoch_t));
        pvs.push(KoalaBear::new(self.t_max));
        pvs.push(KoalaBear::new(self.max_k));
        pvs.extend_from_slice(&bytes32_to_11_kb(&self.aud_digest));
        pvs.extend_from_slice(&bytes32_to_11_kb(&self.nonce_digest));
        pvs.extend_from_slice(&bytes32_to_11_kb(&self.channel_binding));
        pvs.extend_from_slice(&eta);
        pvs.push(KoalaBear::new(self.note_j));
        Ok(pvs)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetWitness {
    pub s0: [KoalaBear; 8],
    pub note_j: u32,
}

mod cbor_bytes_serde {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
        struct ByteVisitor;
        impl<'de> serde::de::Visitor<'de> for ByteVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a CBOR byte string")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }
        }
        de.deserialize_byte_buf(ByteVisitor)
    }
}

mod cbor_opt_bytes_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(opt: &Option<Vec<u8>>, ser: S) -> Result<S::Ok, S::Error> {
        match opt {
            Some(b) => ser.serialize_some(&BytesRef(b)),
            None => ser.serialize_none(),
        }
    }

    struct BytesRef<'a>(&'a [u8]);
    impl Serialize for BytesRef<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(self.0)
        }
    }

    struct OptByteBuf(#[allow(dead_code)] Vec<u8>);
    impl<'de> Deserialize<'de> for OptByteBuf {
        fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
            super::cbor_bytes_serde::deserialize(de).map(OptByteBuf)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<OptByteBuf>::deserialize(de).map(|o| o.map(|x| x.0))
    }
}

/// Compact binary form (postcard). CBOR wrote each field element and hash as a list of integers
/// with field names, which made a proof more than twice as large.
fn encode_proof<T: Serialize>(proof: &T) -> Result<Vec<u8>, StarkError> {
    postcard::to_allocvec(proof).map_err(|e| StarkError::Codec(e.to_string()))
}

/// Rows of a ratchet trace at `epoch_t`: enroll, one per epoch, note, six for the nullifier.
fn ratchet_rows(epoch_t: u32) -> usize {
    (1 + epoch_t as usize + 1 + 6).max(MIN_HIDING_TRACE_ROWS).next_power_of_two()
}

/// The prover states its own trace length, and a longer trace lowers soundness. Accept only the
/// length an honest prover uses. Masking doubles it.
fn check_trace_length(degree_bits: usize, rows: usize) -> Result<(), StarkError> {
    if degree_bits != rows.ilog2() as usize + 1 {
        return Err(StarkError::VerificationFailed("unexpected trace length".into()));
    }
    Ok(())
}

/// Reads one proof and refuses anything after it, so bytes cannot be appended to a valid proof.
fn decode_proof<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, StarkError> {
    let (proof, rest) =
        postcard::take_from_bytes(bytes).map_err(|e| StarkError::Codec(e.to_string()))?;
    if !rest.is_empty() {
        return Err(StarkError::Codec("bytes after the proof".into()));
    }
    Ok(proof)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetSpendProof {
    pub outer_hash: OuterHash,
    /// The proof in the compact form of `encode_proof`, carried as one byte string. The name dates
    /// from when these bytes were CBOR and stays because it is part of the wire format.
    #[serde(with = "cbor_bytes_serde")]
    pub proof_cbor: Vec<u8>,
}

fn build_ratchet_trace(
    witness: &RatchetWitness,
    stmt: &RatchetPublicStatement,
) -> Result<RowMajorMatrix<KoalaBear>, StarkError> {
    if stmt.t_max == 0 || stmt.t_max > MAX_RANGE_U16 {
        return Err(StarkError::ConstraintViolation("t_max out of [1, 65535]".into()));
    }
    if stmt.max_k == 0 || stmt.max_k > MAX_RANGE_U16 {
        return Err(StarkError::ConstraintViolation("max_k out of [1, 65535]".into()));
    }
    if stmt.epoch_t == 0 || stmt.epoch_t > stmt.t_max {
        return Err(StarkError::ConstraintViolation(
            "horizon breach: epoch_t not in [1, t_max]".into(),
        ));
    }
    if witness.note_j == 0 || witness.note_j > stmt.max_k {
        return Err(StarkError::ConstraintViolation(
            "velocity breach: note_j not in [1, max_k]".into(),
        ));
    }
    if witness.note_j != stmt.note_j {
        return Err(StarkError::ConstraintViolation(
            "witness note_j does not match public statement note_j".into(),
        ));
    }

    let c0_kb = bytes32_to_8_kb(&stmt.c0)
        .ok_or_else(|| StarkError::InvalidParameter("non-canonical c0".into()))?;
    let expected_c0 = enroll_root_secret(&witness.s0, stmt.t_max, stmt.max_k);
    if expected_c0 != c0_kb {
        return Err(StarkError::ConstraintViolation(
            "s0 does not match enrolled C0".into(),
        ));
    }

    let active_rows = 1 + stmt.epoch_t as usize + 1 + 6;
    let total_rows = ratchet_rows(stmt.epoch_t);
    let mut trace = RowMajorMatrix::new(
        KoalaBear::zero_vec(total_rows * NUM_RATCHET_COLS),
        NUM_RATCHET_COLS,
    );
    let (_, rows, _) = unsafe { trace.values.align_to_mut::<RatchetRow<KoalaBear>>() };

    // Row 0: enroll C_0
    let mut r0_in = [KoalaBear::ZERO; 16];
    r0_in[0..8].copy_from_slice(&witness.s0);
    r0_in[8] = KoalaBear::new(DOMAIN_C0);
    r0_in[9] = KoalaBear::new(stmt.t_max);
    r0_in[10] = KoalaBear::new(stmt.max_k);
    let (p2_0, _) = fill_poseidon2_cols(r0_in);
    rows[0].p2 = p2_0;
    rows[0].is_c0 = KoalaBear::ONE;
    rows[0].range_lo_bits = fill_u16_bits(stmt.epoch_t - 1);
    rows[0].range_hi_bits = fill_u16_bits(stmt.t_max - stmt.epoch_t);

    // Rows 1..=epoch_t: epoch ratchet
    let mut cur_s = witness.s0;
    for ep in 1..=stmt.epoch_t {
        let mut ep_in = [KoalaBear::ZERO; 16];
        ep_in[0..8].copy_from_slice(&cur_s);
        ep_in[8] = KoalaBear::new(DOMAIN_EPOCH);
        ep_in[9] = KoalaBear::new(ep);
        ep_in[10..16].copy_from_slice(&c0_kb[0..6]);
        let (p2_ep, p2_out) = fill_poseidon2_cols(ep_in);
        let row_idx = ep as usize;
        rows[row_idx].p2 = p2_ep;
        rows[row_idx].is_epoch = KoalaBear::ONE;
        rows[row_idx].step_epoch = KoalaBear::new(ep);
        cur_s = core::array::from_fn(|i| p2_out[i]);
    }

    // Row epoch_t + 1: derive N_{t,j}
    let note_row = stmt.epoch_t as usize + 1;
    let mut n_in = [KoalaBear::ZERO; 16];
    n_in[0..8].copy_from_slice(&cur_s);
    n_in[8] = KoalaBear::new(DOMAIN_NOTE);
    n_in[9] = KoalaBear::new(witness.note_j);
    n_in[10] = KoalaBear::new(stmt.epoch_t);
    n_in[11..16].copy_from_slice(&c0_kb[0..5]);
    let (p2_n, n_out) = fill_poseidon2_cols(n_in);
    rows[note_row].p2 = p2_n;
    rows[note_row].is_note = KoalaBear::ONE;
    rows[note_row].note_j = KoalaBear::new(witness.note_j);
    rows[note_row].range_lo_bits = fill_u16_bits(witness.note_j - 1);
    rows[note_row].range_hi_bits = fill_u16_bits(stmt.max_k - witness.note_j);
    let n_tj: [KoalaBear; 8] = core::array::from_fn(|i| n_out[i]);

    // Rows note_row + 1 .. note_row + 6: nullifier sponge
    let (b0, blocks) = eta_sponge_blocks(
        &n_tj,
        &stmt.aud_digest,
        &stmt.nonce_digest,
        &stmt.channel_binding,
    );
    let (p2_e0, mut st) = fill_poseidon2_cols(b0);
    rows[note_row + 1].p2 = p2_e0;
    rows[note_row + 1].is_eta0 = KoalaBear::ONE;

    for m in 0..5 {
        let mut blk_in = st;
        blk_in[0..8].copy_from_slice(&blocks[m]);
        let (p2_m, next_st) = fill_poseidon2_cols(blk_in);
        st = next_st;
        let idx = note_row + 2 + m;
        rows[idx].p2 = p2_m;
        match m {
            0 => rows[idx].is_eta1 = KoalaBear::ONE,
            1 => rows[idx].is_eta2 = KoalaBear::ONE,
            2 => rows[idx].is_eta3 = KoalaBear::ONE,
            3 => rows[idx].is_eta4 = KoalaBear::ONE,
            4 => rows[idx].is_eta5 = KoalaBear::ONE,
            _ => unreachable!(),
        }
    }

    let expected_eta = kb8_to_bytes32(&core::array::from_fn(|i| st[i]));
    if expected_eta != stmt.nullifier {
        return Err(StarkError::ConstraintViolation(
            "derived nullifier does not match public statement nullifier".into(),
        ));
    }

    // Pad remaining rows cleanly with valid all-zero Poseidon2 permutations
    let (pad_p2, _) = fill_poseidon2_cols([KoalaBear::ZERO; 16]);
    for r in rows.iter_mut().skip(active_rows) {
        r.p2 = pad_p2;
        r.is_pad = KoalaBear::ONE;
    }

    Ok(trace)
}

pub fn prove_ratchet_spend(
    witness: &RatchetWitness,
    stmt: &RatchetPublicStatement,
    outer_hash: OuterHash,
) -> Result<RatchetSpendProof, StarkError> {
    let pvs = stmt.to_public_values()?;
    let trace = build_ratchet_trace(witness, stmt)?;
    let air = TornNoteRatchetAir;
    let proof_cbor;
    match outer_hash {
        OuterHash::Blake3 => {
            let cfg = make_blake3_prover_config()?;
            let proof = prove(&cfg, &air, trace, &pvs)
                .map_err(|e| StarkError::ConstraintViolation(format!("{e:?}")))?;
            proof_cbor = encode_proof(&proof)?;
        }
        OuterHash::Shake256 => {
            let cfg = make_shake256_prover_config()?;
            let proof = prove(&cfg, &air, trace, &pvs)
                .map_err(|e| StarkError::ConstraintViolation(format!("{e:?}")))?;
            proof_cbor = encode_proof(&proof)?;
        }
    }
    Ok(RatchetSpendProof {
        outer_hash,
        proof_cbor,
    })
}

pub fn verify_ratchet_spend(
    proof: &RatchetSpendProof,
    stmt: &RatchetPublicStatement,
    expected_outer_hash: Option<OuterHash>,
) -> Result<(), StarkError> {
    if let Some(exp) = expected_outer_hash {
        if proof.outer_hash != exp {
            return Err(StarkError::OuterHashMismatch);
        }
    }
    if proof.proof_cbor.len() > MAX_STARK_PROOF_CBOR_BYTES {
        return Err(StarkError::Codec(format!(
            "STARK proof CBOR {} B exceeds MAX_STARK_PROOF_CBOR_BYTES ({MAX_STARK_PROOF_CBOR_BYTES} B)",
            proof.proof_cbor.len()
        )));
    }
    let pvs = stmt.to_public_values()?;
    let air = TornNoteRatchetAir;
    let outcome = catch_unwind(AssertUnwindSafe(|| match proof.outer_hash {
        OuterHash::Blake3 => {
            let decoded: p3_uni_stark::Proof<Blake3Config> =
                decode_proof(&proof.proof_cbor)?;
            check_trace_length(decoded.degree_bits, ratchet_rows(stmt.epoch_t))?;
            let cfg = make_blake3_verifier_config();
            verify(&cfg, &air, &decoded, &pvs)
                .map_err(|e| StarkError::VerificationFailed(format!("{e:?}")))
        }
        OuterHash::Shake256 => {
            let decoded: p3_uni_stark::Proof<ShakeConfig> =
                decode_proof(&proof.proof_cbor)?;
            check_trace_length(decoded.degree_bits, ratchet_rows(stmt.epoch_t))?;
            let cfg = make_shake256_verifier_config();
            verify(&cfg, &air, &decoded, &pvs)
                .map_err(|e| StarkError::VerificationFailed(format!("{e:?}")))
        }
    }));
    match outcome {
        Ok(res) => res,
        Err(_) => Err(StarkError::VerificationFailed(
            "malformed proof triggered verifier panic".to_string(),
        )),
    }
}

// ============================================================================
// O(1) Folded Forward-Secret Architecture (`EpochStepAir` + `SpendStepAir`)
// ============================================================================
// Note on Architectural Boundary (Plonky3 0.8.0):
// Each `advance_epoch_checkpoint` runs `EpochStepAir` (`128` rows, O(1)) proving
// `S_{t-1} -> S_t` and `com_{t-1} -> com_t`, verifies the previous proof natively,
// and immediately wipes `S_{t-1}` via volatile zeroization (`zeroize_secret_state`).
// Because Plonky3 0.8.0 ships `p3-uni-stark` without `p3-recursion`, an offline
// verifier accepting an O(1) `SpendStepProof` relies on either a hardware/TEE
// `EpochGate` signature on `EpochCheckpoint` OR verifying `TornNoteRatchetAir`. The signature
// must cover `state_commit`, `t_max` and `max_k` (`CheckpointBinding`): these proofs do not show
// that any of them belongs to `C_0`.

/// Constant-size `O(1)` spend AIR proving `$S_t -> com_t$`, `$1 <= j <= K$`, `$1 <= t <= T_max$`,
/// `$N_{t,j}$`, and channel-bound `$\eta$` in `128` fixed rows for ANY epoch $t$.
#[derive(Debug, Clone, Copy, Default)]
pub struct SpendStepAir;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SpendStepRow<T> {
    pub p2: Poseidon2Cols<T>,
    pub is_com: T,
    pub is_note: T,
    pub is_eta0: T,
    pub is_eta1: T,
    pub is_eta2: T,
    pub is_eta3: T,
    pub is_eta4: T,
    pub is_eta5: T,
    pub is_pad: T,
    pub note_j: T,
    pub range_lo_bits: [T; 16],
    pub range_hi_bits: [T; 16],
}

pub const NUM_SPEND_STEP_COLS: usize = core::mem::size_of::<SpendStepRow<u8>>();

impl<T: Default + Copy> Default for SpendStepRow<T> {
    fn default() -> Self {
        Self {
            p2: Poseidon2Cols::default(),
            is_com: T::default(),
            is_note: T::default(),
            is_eta0: T::default(),
            is_eta1: T::default(),
            is_eta2: T::default(),
            is_eta3: T::default(),
            is_eta4: T::default(),
            is_eta5: T::default(),
            is_pad: T::default(),
            note_j: T::default(),
            range_lo_bits: [T::default(); 16],
            range_hi_bits: [T::default(); 16],
        }
    }
}

impl<T> Borrow<SpendStepRow<T>> for [T] {
    fn borrow(&self) -> &SpendStepRow<T> {
        debug_assert_eq!(self.len(), NUM_SPEND_STEP_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to::<SpendStepRow<T>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

impl<T> BorrowMut<SpendStepRow<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut SpendStepRow<T> {
        debug_assert_eq!(self.len(), NUM_SPEND_STEP_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to_mut::<SpendStepRow<T>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &mut shorts[0]
    }
}

impl<F> BaseAir<F> for SpendStepAir {
    fn width(&self) -> usize {
        NUM_SPEND_STEP_COLS
    }

    fn num_public_values(&self) -> usize {
        NUM_SPEND_STEP_PUBLIC_VALUES
    }
}

impl<AB: AirBuilder> Air<AB> for SpendStepAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local_slice = main.current_slice();
        let next_slice = main.next_slice();
        let local: &SpendStepRow<AB::Var> = local_slice.borrow();
        let next: &SpendStepRow<AB::Var> = next_slice.borrow();
        let pvs = builder.public_values();
        assert_eq!(pvs.len(), NUM_SPEND_STEP_PUBLIC_VALUES);

        let c0: [AB::Expr; 8] = core::array::from_fn(|i| pvs[i].into());
        let state_com: [AB::Expr; 8] = core::array::from_fn(|i| pvs[8 + i].into());
        let pub_epoch_t: AB::Expr = pvs[16].into();
        let pub_t_max: AB::Expr = pvs[17].into();
        let pub_max_k: AB::Expr = pvs[18].into();
        let aud: [AB::Expr; 11] = core::array::from_fn(|i| pvs[19 + i].into());
        let nonce: [AB::Expr; 11] = core::array::from_fn(|i| pvs[30 + i].into());
        let cb: [AB::Expr; 11] = core::array::from_fn(|i| pvs[41 + i].into());
        let pub_eta: [AB::Expr; 8] = core::array::from_fn(|i| pvs[52 + i].into());
        let pub_note_j: AB::Expr = pvs[60].into();

        eval_poseidon2_perm(builder, &local.p2);

        let flags = [
            local.is_com,
            local.is_note,
            local.is_eta0,
            local.is_eta1,
            local.is_eta2,
            local.is_eta3,
            local.is_eta4,
            local.is_eta5,
            local.is_pad,
        ];
        let mut sum = AB::Expr::ZERO;
        for f in flags {
            builder.assert_bool(f);
            sum += f.into();
        }
        builder.assert_eq(sum, AB::Expr::ONE);
        for b in &local.range_lo_bits {
            builder.assert_bool(b.clone());
        }
        for b in &local.range_hi_bits {
            builder.assert_bool(b.clone());
        }
        let range_lo = sum_u16_bits::<AB>(&local.range_lo_bits);
        let range_hi = sum_u16_bits::<AB>(&local.range_hi_bits);
        let p2_out = &local.p2.ext_final[3];

        {
            let mut b = builder.when(local.is_com);
            b.assert_eq(local.p2.in_state[8], AB::Expr::from_u32(DOMAIN_COM));
            b.assert_eq(local.p2.in_state[9], pub_epoch_t.clone());
            for i in 0..6 {
                b.assert_eq(local.p2.in_state[10 + i], c0[i].clone());
            }
            for i in 0..8 {
                b.assert_eq(p2_out[i], state_com[i].clone());
            }
            b.assert_eq(range_lo.clone(), pub_epoch_t.clone() - AB::Expr::ONE);
            b.assert_eq(range_hi.clone(), pub_t_max - pub_epoch_t.clone());
        }

        {
            let mut b = builder.when(local.is_note);
            b.assert_eq(local.p2.in_state[8], AB::Expr::from_u32(DOMAIN_NOTE));
            b.assert_eq(local.p2.in_state[9], local.note_j);
            b.assert_eq(local.note_j, pub_note_j);
            b.assert_eq(local.p2.in_state[10], pub_epoch_t);
            for i in 0..5 {
                b.assert_eq(local.p2.in_state[11 + i], c0[i].clone());
            }
            b.assert_eq(range_lo, AB::Expr::from(local.note_j) - AB::Expr::ONE);
            b.assert_eq(range_hi, pub_max_k - AB::Expr::from(local.note_j));
        }

        {
            let mut b = builder.when(local.is_eta0);
            b.assert_eq(local.p2.in_state[8], AB::Expr::from_u32(DOMAIN_ETA));
            b.assert_eq(local.p2.in_state[9], AB::Expr::from_u32(41));
            for i in 10..16 {
                b.assert_zero(local.p2.in_state[i]);
            }
        }
        {
            let mut b = builder.when(local.is_eta1);
            for i in 0..8 {
                b.assert_eq(local.p2.in_state[i], aud[i].clone());
            }
        }
        {
            let mut b = builder.when(local.is_eta2);
            for i in 0..3 {
                b.assert_eq(local.p2.in_state[i], aud[8 + i].clone());
            }
            for i in 0..5 {
                b.assert_eq(local.p2.in_state[3 + i], nonce[i].clone());
            }
        }
        {
            let mut b = builder.when(local.is_eta3);
            for i in 0..6 {
                b.assert_eq(local.p2.in_state[i], nonce[5 + i].clone());
            }
            for i in 0..2 {
                b.assert_eq(local.p2.in_state[6 + i], cb[i].clone());
            }
        }
        {
            let mut b = builder.when(local.is_eta4);
            for i in 0..8 {
                b.assert_eq(local.p2.in_state[i], cb[2 + i].clone());
            }
        }
        {
            let mut b = builder.when(local.is_eta5);
            b.assert_eq(local.p2.in_state[0], cb[10].clone());
            b.assert_eq(local.p2.in_state[1], AB::Expr::ONE);
            for i in 2..8 {
                b.assert_zero(local.p2.in_state[i]);
            }
            for i in 0..8 {
                b.assert_eq(p2_out[i], pub_eta[i].clone());
            }
        }

        builder.when_first_row().assert_one(local.is_com);
        builder
            .when_last_row()
            .assert_one(AB::Expr::from(local.is_eta5) + AB::Expr::from(local.is_pad));

        {
            let mut tr = builder.when_transition();
            {
                let mut b = tr.when(local.is_com);
                b.assert_one(next.is_note);
                for i in 0..8 {
                    b.assert_eq(next.p2.in_state[i], local.p2.in_state[i]);
                }
            }
            {
                let mut b = tr.when(local.is_note);
                b.assert_one(next.is_eta0);
                for i in 0..8 {
                    b.assert_eq(next.p2.in_state[i], p2_out[i]);
                }
            }
            for (cur_flag, nxt_flag) in [
                (local.is_eta0, next.is_eta1),
                (local.is_eta1, next.is_eta2),
                (local.is_eta2, next.is_eta3),
                (local.is_eta3, next.is_eta4),
                (local.is_eta4, next.is_eta5),
            ] {
                let mut b = tr.when(cur_flag);
                b.assert_one(nxt_flag);
                for i in 8..16 {
                    b.assert_eq(next.p2.in_state[i], p2_out[i]);
                }
            }
            tr.when(local.is_eta5).assert_one(next.is_pad);
            tr.when(local.is_pad).assert_one(next.is_pad);
        }
    }
}

/// Constant-size `O(1)` epoch step AIR proving `prev_commit -> curr_commit` via `S_{t-1} -> S_t`
/// in 128 fixed rows (`3` active Poseidon2 rows; the rest pad the trace so it can be masked).
#[derive(Debug, Clone, Copy, Default)]
pub struct EpochStepAir;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct EpochStepRow<T> {
    pub p2: Poseidon2Cols<T>,
    pub is_prev_com: T,
    pub is_step: T,
    pub is_curr_com: T,
    pub is_pad: T,
    pub range_lo_bits: [T; 16],
    pub range_hi_bits: [T; 16],
}

pub const NUM_EPOCH_STEP_COLS: usize = core::mem::size_of::<EpochStepRow<u8>>();

impl<T: Default + Copy> Default for EpochStepRow<T> {
    fn default() -> Self {
        Self {
            p2: Poseidon2Cols::default(),
            is_prev_com: T::default(),
            is_step: T::default(),
            is_curr_com: T::default(),
            is_pad: T::default(),
            range_lo_bits: [T::default(); 16],
            range_hi_bits: [T::default(); 16],
        }
    }
}

impl<T> Borrow<EpochStepRow<T>> for [T] {
    fn borrow(&self) -> &EpochStepRow<T> {
        debug_assert_eq!(self.len(), NUM_EPOCH_STEP_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to::<EpochStepRow<T>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

impl<T> BorrowMut<EpochStepRow<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut EpochStepRow<T> {
        debug_assert_eq!(self.len(), NUM_EPOCH_STEP_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to_mut::<EpochStepRow<T>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &mut shorts[0]
    }
}

impl<F> BaseAir<F> for EpochStepAir {
    fn width(&self) -> usize {
        NUM_EPOCH_STEP_COLS
    }

    fn num_public_values(&self) -> usize {
        NUM_EPOCH_STEP_PUBLIC_VALUES
    }
}

impl<AB: AirBuilder> Air<AB> for EpochStepAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local_slice = main.current_slice();
        let next_slice = main.next_slice();
        let local: &EpochStepRow<AB::Var> = local_slice.borrow();
        let next: &EpochStepRow<AB::Var> = next_slice.borrow();
        let pvs = builder.public_values();
        assert_eq!(pvs.len(), NUM_EPOCH_STEP_PUBLIC_VALUES);

        let c0: [AB::Expr; 8] = core::array::from_fn(|i| pvs[i].into());
        let prev_com: [AB::Expr; 8] = core::array::from_fn(|i| pvs[8 + i].into());
        let curr_epoch: AB::Expr = pvs[16].into();
        let t_max: AB::Expr = pvs[17].into();
        let curr_com: [AB::Expr; 8] = core::array::from_fn(|i| pvs[18 + i].into());

        eval_poseidon2_perm(builder, &local.p2);

        let flags = [
            local.is_prev_com,
            local.is_step,
            local.is_curr_com,
            local.is_pad,
        ];
        let mut sum = AB::Expr::ZERO;
        for f in flags {
            builder.assert_bool(f);
            sum += f.into();
        }
        builder.assert_eq(sum, AB::Expr::ONE);
        for b in &local.range_lo_bits {
            builder.assert_bool(b.clone());
        }
        for b in &local.range_hi_bits {
            builder.assert_bool(b.clone());
        }
        let range_lo = sum_u16_bits::<AB>(&local.range_lo_bits);
        let range_hi = sum_u16_bits::<AB>(&local.range_hi_bits);
        let p2_out = &local.p2.ext_final[3];

        {
            let mut b = builder.when(local.is_prev_com);
            b.assert_eq(local.p2.in_state[8], AB::Expr::from_u32(DOMAIN_COM));
            b.assert_eq(
                local.p2.in_state[9],
                curr_epoch.clone() - AB::Expr::ONE,
            );
            for i in 0..6 {
                b.assert_eq(local.p2.in_state[10 + i], c0[i].clone());
            }
            for i in 0..8 {
                b.assert_eq(p2_out[i], prev_com[i].clone());
            }
            b.assert_eq(range_lo, curr_epoch.clone() - AB::Expr::ONE);
            b.assert_eq(range_hi, t_max - curr_epoch.clone());
        }

        {
            let mut b = builder.when(local.is_step);
            b.assert_eq(local.p2.in_state[8], AB::Expr::from_u32(DOMAIN_EPOCH));
            b.assert_eq(local.p2.in_state[9], curr_epoch.clone());
            for i in 0..6 {
                b.assert_eq(local.p2.in_state[10 + i], c0[i].clone());
            }
        }

        {
            let mut b = builder.when(local.is_curr_com);
            b.assert_eq(local.p2.in_state[8], AB::Expr::from_u32(DOMAIN_COM));
            b.assert_eq(local.p2.in_state[9], curr_epoch);
            for i in 0..6 {
                b.assert_eq(local.p2.in_state[10 + i], c0[i].clone());
            }
            for i in 0..8 {
                b.assert_eq(p2_out[i], curr_com[i].clone());
            }
        }

        builder.when_first_row().assert_one(local.is_prev_com);
        builder
            .when_last_row()
            .assert_one(AB::Expr::from(local.is_curr_com) + AB::Expr::from(local.is_pad));

        {
            let mut tr = builder.when_transition();
            {
                let mut b = tr.when(local.is_prev_com);
                b.assert_one(next.is_step);
                for i in 0..8 {
                    b.assert_eq(next.p2.in_state[i], local.p2.in_state[i]);
                }
            }
            {
                let mut b = tr.when(local.is_step);
                b.assert_one(next.is_curr_com);
                for i in 0..8 {
                    b.assert_eq(next.p2.in_state[i], p2_out[i]);
                }
            }
            tr.when(local.is_curr_com).assert_one(next.is_pad);
            tr.when(local.is_pad).assert_one(next.is_pad);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendStepStatement {
    pub c0: [u8; 32],
    pub epoch_state_commit: [u8; 32],
    pub epoch_t: u32,
    pub note_j: u32,
    pub t_max: u32,
    pub max_k: u32,
    pub aud_digest: [u8; 32],
    pub nonce_digest: [u8; 32],
    pub channel_binding: [u8; 32],
    pub nullifier: [u8; 32],
}

impl SpendStepStatement {
    pub fn to_public_values(&self) -> Result<Vec<KoalaBear>, StarkError> {
        if self.t_max == 0 || self.t_max > MAX_RANGE_U16 {
            return Err(StarkError::InvalidParameter("t_max out of [1, 65535]".into()));
        }
        if self.max_k == 0 || self.max_k > MAX_RANGE_U16 {
            return Err(StarkError::InvalidParameter("max_k out of [1, 65535]".into()));
        }
        if self.epoch_t == 0 || self.epoch_t > self.t_max {
            return Err(StarkError::InvalidParameter("epoch_t out of [1, t_max]".into()));
        }
        if self.note_j == 0 || self.note_j > self.max_k {
            return Err(StarkError::InvalidParameter("note_j out of [1, max_k]".into()));
        }
        let c0 = bytes32_to_8_kb(&self.c0)
            .ok_or_else(|| StarkError::InvalidParameter("non-canonical c0".into()))?;
        let com = bytes32_to_8_kb(&self.epoch_state_commit)
            .ok_or_else(|| StarkError::InvalidParameter("non-canonical epoch_state_commit".into()))?;
        let eta = bytes32_to_8_kb(&self.nullifier)
            .ok_or_else(|| StarkError::InvalidParameter("non-canonical nullifier".into()))?;

        let mut pvs = Vec::with_capacity(NUM_SPEND_STEP_PUBLIC_VALUES);
        pvs.extend_from_slice(&c0);
        pvs.extend_from_slice(&com);
        pvs.push(KoalaBear::new(self.epoch_t));
        pvs.push(KoalaBear::new(self.t_max));
        pvs.push(KoalaBear::new(self.max_k));
        pvs.extend_from_slice(&bytes32_to_11_kb(&self.aud_digest));
        pvs.extend_from_slice(&bytes32_to_11_kb(&self.nonce_digest));
        pvs.extend_from_slice(&bytes32_to_11_kb(&self.channel_binding));
        pvs.extend_from_slice(&eta);
        pvs.push(KoalaBear::new(self.note_j));
        Ok(pvs)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochCheckpoint {
    pub c0: [u8; 32],
    pub epoch_t: u32,
    pub t_max: u32,
    pub max_k: u32,
    pub prev_state_commit: [u8; 32],
    pub state_commit: [u8; 32],
    pub outer_hash: OuterHash,
    #[serde(with = "cbor_opt_bytes_serde")]
    pub step_proof_cbor: Option<Vec<u8>>,
}

/// Initialize epoch-0 checkpoint and return initial secret state `S_0`.
pub fn init_epoch_checkpoint(
    s0: [KoalaBear; 8],
    t_max: u32,
    max_k: u32,
    outer_hash: OuterHash,
) -> Result<([KoalaBear; 8], EpochCheckpoint), StarkError> {
    if t_max == 0 || t_max > MAX_RANGE_U16 || max_k == 0 || max_k > MAX_RANGE_U16 {
        return Err(StarkError::InvalidParameter("bounds must be in [1, 65535]".into()));
    }
    let c0_kb = enroll_root_secret(&s0, t_max, max_k);
    let com0 = commit_epoch_state(&s0, 0, &c0_kb);
    let cp = EpochCheckpoint {
        c0: kb8_to_bytes32(&c0_kb),
        epoch_t: 0,
        t_max,
        max_k,
        prev_state_commit: kb8_to_bytes32(&com0),
        state_commit: kb8_to_bytes32(&com0),
        outer_hash,
        step_proof_cbor: None,
    };
    Ok((s0, cp))
}

fn epoch_step_pvs(
    c0: &[u8; 32],
    prev_com: &[u8; 32],
    curr_epoch: u32,
    t_max: u32,
    curr_com: &[u8; 32],
) -> Result<Vec<KoalaBear>, StarkError> {
    if curr_epoch == 0 || curr_epoch > t_max || t_max > MAX_RANGE_U16 {
        return Err(StarkError::ConstraintViolation("epoch out of bounds".into()));
    }
    let c0_kb = bytes32_to_8_kb(c0).ok_or_else(|| StarkError::InvalidParameter("c0".into()))?;
    let p_kb =
        bytes32_to_8_kb(prev_com).ok_or_else(|| StarkError::InvalidParameter("prev_com".into()))?;
    let c_kb =
        bytes32_to_8_kb(curr_com).ok_or_else(|| StarkError::InvalidParameter("curr_com".into()))?;
    let mut pvs = Vec::with_capacity(NUM_EPOCH_STEP_PUBLIC_VALUES);
    pvs.extend_from_slice(&c0_kb);
    pvs.extend_from_slice(&p_kb);
    pvs.push(KoalaBear::new(curr_epoch));
    pvs.push(KoalaBear::new(t_max));
    pvs.extend_from_slice(&c_kb);
    Ok(pvs)
}

/// Verify an `EpochCheckpoint` step proof against its public commitments.
pub fn verify_epoch_checkpoint(cp: &EpochCheckpoint) -> Result<(), StarkError> {
    if cp.epoch_t == 0 {
        return Err(StarkError::InvalidParameter(
            "epoch 0 checkpoint has no step proof".into(),
        ));
    }
    let proof_bytes = cp
        .step_proof_cbor
        .as_deref()
        .ok_or_else(|| StarkError::InvalidParameter("missing step_proof_cbor".into()))?;
    if proof_bytes.len() > MAX_STARK_PROOF_CBOR_BYTES {
        return Err(StarkError::Codec(format!(
            "epoch step proof CBOR {} B exceeds MAX_STARK_PROOF_CBOR_BYTES ({MAX_STARK_PROOF_CBOR_BYTES} B)",
            proof_bytes.len()
        )));
    }
    let pvs = epoch_step_pvs(
        &cp.c0,
        &cp.prev_state_commit,
        cp.epoch_t,
        cp.t_max,
        &cp.state_commit,
    )?;
    let air = EpochStepAir;
    let outcome = catch_unwind(AssertUnwindSafe(|| match cp.outer_hash {
        OuterHash::Blake3 => {
            let decoded: p3_uni_stark::Proof<Blake3Config> = decode_proof(proof_bytes)?;
            check_trace_length(decoded.degree_bits, MIN_HIDING_TRACE_ROWS)?;
            let cfg = make_blake3_verifier_config();
            verify(&cfg, &air, &decoded, &pvs)
                .map_err(|e| StarkError::VerificationFailed(format!("{e:?}")))
        }
        OuterHash::Shake256 => {
            let decoded: p3_uni_stark::Proof<ShakeConfig> = decode_proof(proof_bytes)?;
            check_trace_length(decoded.degree_bits, MIN_HIDING_TRACE_ROWS)?;
            let cfg = make_shake256_verifier_config();
            verify(&cfg, &air, &decoded, &pvs)
                .map_err(|e| StarkError::VerificationFailed(format!("{e:?}")))
        }
    }));
    match outcome {
        Ok(res) => res,
        Err(_) => Err(StarkError::VerificationFailed(
            "malformed epoch checkpoint proof triggered verifier panic".to_string(),
        )),
    }
}

/// Advance offline epoch `t-1 -> t` in `O(1)` (`128`-row `EpochStepAir`), verifying the prior
/// checkpoint (if `t-1 > 0`), deriving `$S_t$`, proving `EpochStepAir`, and **immediately zeroizing `$S_{t-1}$`**.
pub fn advance_epoch_checkpoint(
    s_cur: &mut [KoalaBear; 8],
    prev_cp: &EpochCheckpoint,
) -> Result<EpochCheckpoint, StarkError> {
    if prev_cp.epoch_t > 0 {
        verify_epoch_checkpoint(prev_cp)?;
    }
    let next_epoch = prev_cp
        .epoch_t
        .checked_add(1)
        .ok_or_else(|| StarkError::InvalidParameter("epoch overflow".into()))?;
    if next_epoch > prev_cp.t_max {
        return Err(StarkError::ConstraintViolation(
            "horizon breach on epoch advance".into(),
        ));
    }

    let c0_kb = bytes32_to_8_kb(&prev_cp.c0)
        .ok_or_else(|| StarkError::InvalidParameter("c0".into()))?;
    let expected_prev_com = kb8_to_bytes32(&commit_epoch_state(s_cur, prev_cp.epoch_t, &c0_kb));
    if expected_prev_com != prev_cp.state_commit {
        return Err(StarkError::ConstraintViolation(
            "s_cur does not open prev_cp.state_commit".into(),
        ));
    }

    let total_rows = MIN_HIDING_TRACE_ROWS;
    let mut trace = RowMajorMatrix::new(
        KoalaBear::zero_vec(total_rows * NUM_EPOCH_STEP_COLS),
        NUM_EPOCH_STEP_COLS,
    );
    let (_, rows, _) = unsafe { trace.values.align_to_mut::<EpochStepRow<KoalaBear>>() };

    // Row 0: verify prev_com
    let mut r0_in = [KoalaBear::ZERO; 16];
    r0_in[0..8].copy_from_slice(s_cur);
    r0_in[8] = KoalaBear::new(DOMAIN_COM);
    r0_in[9] = KoalaBear::new(prev_cp.epoch_t);
    r0_in[10..16].copy_from_slice(&c0_kb[0..6]);
    let (p2_0, _) = fill_poseidon2_cols(r0_in);
    rows[0].p2 = p2_0;
    rows[0].is_prev_com = KoalaBear::ONE;
    rows[0].range_lo_bits = fill_u16_bits(next_epoch - 1);
    rows[0].range_hi_bits = fill_u16_bits(prev_cp.t_max - next_epoch);

    // Row 1: epoch transition S_{t-1} -> S_t
    let mut r1_in = [KoalaBear::ZERO; 16];
    r1_in[0..8].copy_from_slice(s_cur);
    r1_in[8] = KoalaBear::new(DOMAIN_EPOCH);
    r1_in[9] = KoalaBear::new(next_epoch);
    r1_in[10..16].copy_from_slice(&c0_kb[0..6]);
    let (p2_1, s_next_full) = fill_poseidon2_cols(r1_in);
    rows[1].p2 = p2_1;
    rows[1].is_step = KoalaBear::ONE;
    let s_next: [KoalaBear; 8] = core::array::from_fn(|i| s_next_full[i]);

    // Row 2: commit S_t -> curr_com
    let mut r2_in = [KoalaBear::ZERO; 16];
    r2_in[0..8].copy_from_slice(&s_next);
    r2_in[8] = KoalaBear::new(DOMAIN_COM);
    r2_in[9] = KoalaBear::new(next_epoch);
    r2_in[10..16].copy_from_slice(&c0_kb[0..6]);
    let (p2_2, com_next_full) = fill_poseidon2_cols(r2_in);
    rows[2].p2 = p2_2;
    rows[2].is_curr_com = KoalaBear::ONE;
    let curr_com = kb8_to_bytes32(&core::array::from_fn(|i| com_next_full[i]));

    let (pad_p2, _) = fill_poseidon2_cols([KoalaBear::ZERO; 16]);
    for r in rows.iter_mut().skip(3) {
        r.p2 = pad_p2;
        r.is_pad = KoalaBear::ONE;
    }

    let pvs = epoch_step_pvs(
        &prev_cp.c0,
        &prev_cp.state_commit,
        next_epoch,
        prev_cp.t_max,
        &curr_com,
    )?;
    let air = EpochStepAir;
    let proof_cbor;
    match prev_cp.outer_hash {
        OuterHash::Blake3 => {
            let cfg = make_blake3_prover_config()?;
            let proof = prove(&cfg, &air, trace, &pvs)
                .map_err(|e| StarkError::ConstraintViolation(format!("{e:?}")))?;
            proof_cbor = encode_proof(&proof)?;
        }
        OuterHash::Shake256 => {
            let cfg = make_shake256_prover_config()?;
            let proof = prove(&cfg, &air, trace, &pvs)
                .map_err(|e| StarkError::ConstraintViolation(format!("{e:?}")))?;
            proof_cbor = encode_proof(&proof)?;
        }
    }

    // Immediate forward-secret erasure of S_{t-1}
    zeroize_secret_state(s_cur);
    *s_cur = s_next;

    Ok(EpochCheckpoint {
        c0: prev_cp.c0,
        epoch_t: next_epoch,
        t_max: prev_cp.t_max,
        max_k: prev_cp.max_k,
        prev_state_commit: prev_cp.state_commit,
        state_commit: curr_com,
        outer_hash: prev_cp.outer_hash,
        step_proof_cbor: Some(proof_cbor),
    })
}

pub fn prove_spend_step(
    s_t: &[KoalaBear; 8],
    note_j: u32,
    stmt: &SpendStepStatement,
    outer_hash: OuterHash,
) -> Result<RatchetSpendProof, StarkError> {
    let pvs = stmt.to_public_values()?;
    if note_j == 0 || note_j > stmt.max_k {
        return Err(StarkError::ConstraintViolation("velocity breach".into()));
    }
    if note_j != stmt.note_j {
        return Err(StarkError::ConstraintViolation(
            "witness note_j does not match SpendStepStatement note_j".into(),
        ));
    }
    let c0_kb = bytes32_to_8_kb(&stmt.c0)
        .ok_or_else(|| StarkError::InvalidParameter("non-canonical c0".into()))?;
    if kb8_to_bytes32(&commit_epoch_state(s_t, stmt.epoch_t, &c0_kb)) != stmt.epoch_state_commit {
        return Err(StarkError::ConstraintViolation(
            "s_t does not match epoch_state_commit".into(),
        ));
    }

    let total_rows = MIN_HIDING_TRACE_ROWS;
    let mut trace = RowMajorMatrix::new(
        KoalaBear::zero_vec(total_rows * NUM_SPEND_STEP_COLS),
        NUM_SPEND_STEP_COLS,
    );
    let (_, rows, _) = unsafe { trace.values.align_to_mut::<SpendStepRow<KoalaBear>>() };

    // Row 0: state commit
    let mut r0_in = [KoalaBear::ZERO; 16];
    r0_in[0..8].copy_from_slice(s_t);
    r0_in[8] = KoalaBear::new(DOMAIN_COM);
    r0_in[9] = KoalaBear::new(stmt.epoch_t);
    r0_in[10..16].copy_from_slice(&c0_kb[0..6]);
    let (p2_0, _) = fill_poseidon2_cols(r0_in);
    rows[0].p2 = p2_0;
    rows[0].is_com = KoalaBear::ONE;
    rows[0].range_lo_bits = fill_u16_bits(stmt.epoch_t - 1);
    rows[0].range_hi_bits = fill_u16_bits(stmt.t_max - stmt.epoch_t);

    // Row 1: note derivation
    let mut r1_in = [KoalaBear::ZERO; 16];
    r1_in[0..8].copy_from_slice(s_t);
    r1_in[8] = KoalaBear::new(DOMAIN_NOTE);
    r1_in[9] = KoalaBear::new(note_j);
    r1_in[10] = KoalaBear::new(stmt.epoch_t);
    r1_in[11..16].copy_from_slice(&c0_kb[0..5]);
    let (p2_1, n_out) = fill_poseidon2_cols(r1_in);
    rows[1].p2 = p2_1;
    rows[1].is_note = KoalaBear::ONE;
    rows[1].note_j = KoalaBear::new(note_j);
    rows[1].range_lo_bits = fill_u16_bits(note_j - 1);
    rows[1].range_hi_bits = fill_u16_bits(stmt.max_k - note_j);
    let n_tj: [KoalaBear; 8] = core::array::from_fn(|i| n_out[i]);

    // Rows 2..7: nullifier sponge
    let (b0, blocks) = eta_sponge_blocks(
        &n_tj,
        &stmt.aud_digest,
        &stmt.nonce_digest,
        &stmt.channel_binding,
    );
    let (p2_e0, mut st) = fill_poseidon2_cols(b0);
    rows[2].p2 = p2_e0;
    rows[2].is_eta0 = KoalaBear::ONE;
    for m in 0..5 {
        let mut blk_in = st;
        blk_in[0..8].copy_from_slice(&blocks[m]);
        let (p2_m, next_st) = fill_poseidon2_cols(blk_in);
        st = next_st;
        let idx = 3 + m;
        rows[idx].p2 = p2_m;
        match m {
            0 => rows[idx].is_eta1 = KoalaBear::ONE,
            1 => rows[idx].is_eta2 = KoalaBear::ONE,
            2 => rows[idx].is_eta3 = KoalaBear::ONE,
            3 => rows[idx].is_eta4 = KoalaBear::ONE,
            4 => rows[idx].is_eta5 = KoalaBear::ONE,
            _ => unreachable!(),
        }
    }

    if kb8_to_bytes32(&core::array::from_fn(|i| st[i])) != stmt.nullifier {
        return Err(StarkError::ConstraintViolation("nullifier mismatch".into()));
    }

    let (pad_p2, _) = fill_poseidon2_cols([KoalaBear::ZERO; 16]);
    for r in rows.iter_mut().skip(8) {
        r.p2 = pad_p2;
        r.is_pad = KoalaBear::ONE;
    }

    let air = SpendStepAir;
    let proof_cbor;
    match outer_hash {
        OuterHash::Blake3 => {
            let cfg = make_blake3_prover_config()?;
            let proof = prove(&cfg, &air, trace, &pvs)
                .map_err(|e| StarkError::ConstraintViolation(format!("{e:?}")))?;
            proof_cbor = encode_proof(&proof)?;
        }
        OuterHash::Shake256 => {
            let cfg = make_shake256_prover_config()?;
            let proof = prove(&cfg, &air, trace, &pvs)
                .map_err(|e| StarkError::ConstraintViolation(format!("{e:?}")))?;
            proof_cbor = encode_proof(&proof)?;
        }
    }
    Ok(RatchetSpendProof {
        outer_hash,
        proof_cbor,
    })
}

pub fn verify_spend_step(
    proof: &RatchetSpendProof,
    stmt: &SpendStepStatement,
    expected_outer_hash: Option<OuterHash>,
) -> Result<(), StarkError> {
    if let Some(exp) = expected_outer_hash {
        if proof.outer_hash != exp {
            return Err(StarkError::OuterHashMismatch);
        }
    }
    if proof.proof_cbor.len() > MAX_STARK_PROOF_CBOR_BYTES {
        return Err(StarkError::Codec(format!(
            "spend step proof CBOR {} B exceeds MAX_STARK_PROOF_CBOR_BYTES ({MAX_STARK_PROOF_CBOR_BYTES} B)",
            proof.proof_cbor.len()
        )));
    }
    let pvs = stmt.to_public_values()?;
    let air = SpendStepAir;
    let outcome = catch_unwind(AssertUnwindSafe(|| match proof.outer_hash {
        OuterHash::Blake3 => {
            let decoded: p3_uni_stark::Proof<Blake3Config> =
                decode_proof(&proof.proof_cbor)?;
            check_trace_length(decoded.degree_bits, MIN_HIDING_TRACE_ROWS)?;
            let cfg = make_blake3_verifier_config();
            verify(&cfg, &air, &decoded, &pvs)
                .map_err(|e| StarkError::VerificationFailed(format!("{e:?}")))
        }
        OuterHash::Shake256 => {
            let decoded: p3_uni_stark::Proof<ShakeConfig> =
                decode_proof(&proof.proof_cbor)?;
            check_trace_length(decoded.degree_bits, MIN_HIDING_TRACE_ROWS)?;
            let cfg = make_shake256_verifier_config();
            verify(&cfg, &air, &decoded, &pvs)
                .map_err(|e| StarkError::VerificationFailed(format!("{e:?}")))
        }
    }));
    match outcome {
        Ok(res) => res,
        Err(_) => Err(StarkError::VerificationFailed(
            "malformed spend step proof triggered verifier panic".to_string(),
        )),
    }
}

#[cfg(test)]
mod hiding_tests {
    use super::*;
    use p3_commit::{ExtensionMmcs, UnivariateStarkPcs};
    use p3_field::{extension::BinomialExtensionField, Field};
    use p3_fri::TwoAdicFriPcs;
    use p3_merkle_tree::MerkleTreeMmcs;
    use p3_uni_stark::{Proof, StarkConfig};

    use crate::pcs::{
        build_fri_params, Blake3Challenger, Blake3Compress, Blake3FieldHash, Blake3Pcs, Challenge,
        Dft, ShakeChallenger, ShakePcs, Val,
    };

    // The compiler rejects a change back to a PCS that does not hide.
    const _: () = assert!(<Blake3Pcs as UnivariateStarkPcs<Challenge, Blake3Challenger>>::ZK);
    const _: () = assert!(<ShakePcs as UnivariateStarkPcs<Challenge, ShakeChallenger>>::ZK);

    /// The configuration this crate used before proofs were hidden.
    type OldChallenge = BinomialExtensionField<Val, 4>;
    type OldMmcs = MerkleTreeMmcs<Val, u8, Blake3FieldHash, Blake3Compress, 2, 32>;
    type OldPcs = TwoAdicFriPcs<Val, Dft, OldMmcs, ExtensionMmcs<Val, OldChallenge, OldMmcs>>;
    type OldConfig = StarkConfig<OldPcs, OldChallenge, Blake3Challenger>;

    fn old_config() -> OldConfig {
        let hash = p3_blake3::Blake3;
        let mmcs = OldMmcs::new(Blake3FieldHash::new(hash), Blake3Compress::new(hash), 0);
        let fri = build_fri_params(ExtensionMmcs::new(mmcs.clone()));
        let pcs = OldPcs::new(Dft::default(), mmcs, fri);
        OldConfig::new(pcs, Blake3Challenger::from_hasher(vec![], hash))
    }

    fn case() -> (RatchetWitness, RatchetPublicStatement) {
        let s0 = core::array::from_fn(|i| KoalaBear::new(77 + i as u32));
        let (aud, nonce, cb) = ([1; 32], [2; 32], [3; 32]);
        let (c0, nullifier) = derive_channel_nullifier_bytes(&s0, 2, 3, 365, 16, &aud, &nonce, &cb);
        let stmt = RatchetPublicStatement {
            c0,
            epoch_t: 2,
            note_j: 3,
            t_max: 365,
            max_k: 16,
            aud_digest: aud,
            nonce_digest: nonce,
            channel_binding: cb,
            nullifier,
        };
        (RatchetWitness { s0, note_j: 3 }, stmt)
    }

    /// Several trace columns hold zero in every row, such as the high bits of small counters. An
    /// unmasked proof shows them as zero, so what it opens depends directly on the trace. A masked
    /// proof must show an unrelated value for every column.
    #[test]
    fn openings_no_longer_show_the_trace() {
        let (w, stmt) = case();
        let pvs = stmt.to_public_values().unwrap();
        let trace = build_ratchet_trace(&w, &stmt).unwrap();

        let old = prove(&old_config(), &TornNoteRatchetAir, trace, &pvs).unwrap();
        let old_zeros = old.opened_values.trace_local.iter().filter(|v| v.is_zero()).count();
        assert!(old_zeros > 0, "the old mode was expected to leak");
        assert!(old.commitments.random.is_none());

        let new = prove_ratchet_spend(&w, &stmt, OuterHash::Blake3).unwrap();
        let new: Proof<Blake3Config> = decode_proof(&new.proof_cbor).unwrap();
        assert!(new.commitments.random.is_some());
        let next = new.opened_values.trace_next.as_ref().unwrap();
        assert!(new.opened_values.trace_local.iter().chain(next).all(|v| !v.is_zero()));
    }

    /// Without fresh masks, anyone could test a guess at the secret by proving it again and
    /// comparing. Two proofs of one statement must share no commitment and no opened value.
    #[test]
    fn proofs_of_one_statement_share_nothing() {
        let (w, stmt) = case();
        for hash in [OuterHash::Blake3, OuterHash::Shake256] {
            let a = prove_ratchet_spend(&w, &stmt, hash).unwrap();
            let b = prove_ratchet_spend(&w, &stmt, hash).unwrap();
            verify_ratchet_spend(&a, &stmt, Some(hash)).unwrap();
            verify_ratchet_spend(&b, &stmt, Some(hash)).unwrap();
            assert_ne!(a.proof_cbor, b.proof_cbor);
            if hash == OuterHash::Blake3 {
                let a: Proof<Blake3Config> = decode_proof(&a.proof_cbor).unwrap();
                let b: Proof<Blake3Config> = decode_proof(&b.proof_cbor).unwrap();
                assert_ne!(a.commitments.trace, b.commitments.trace);
                let (x, y) = (&a.opened_values.trace_local, &b.opened_values.trace_local);
                assert!(x.iter().zip(y).all(|(p, q)| p != q));
            }
        }
    }

    /// A valid but longer trace is weaker, so it must be refused.
    #[test]
    fn longer_traces_are_refused() {
        let (w, stmt) = case();
        let pvs = stmt.to_public_values().unwrap();
        let mut trace = build_ratchet_trace(&w, &stmt).unwrap();
        let last = trace.values[trace.values.len() - NUM_RATCHET_COLS..].to_vec();
        for _ in 0..MIN_HIDING_TRACE_ROWS {
            trace.values.extend_from_slice(&last);
        }
        let cfg = make_blake3_prover_config().unwrap();
        let long = prove(&cfg, &TornNoteRatchetAir, trace, &pvs).unwrap();
        // Plonky3 accepts it. Only our length check stops it.
        verify(&make_blake3_verifier_config(), &TornNoteRatchetAir, &long, &pvs).unwrap();
        let proof = RatchetSpendProof {
            outer_hash: OuterHash::Blake3,
            proof_cbor: encode_proof(&long).unwrap(),
        };
        let err = verify_ratchet_spend(&proof, &stmt, None).unwrap_err().to_string();
        assert!(err.contains("trace length"), "{err}");
    }

    /// A proof made without hiding must not pass, even for a true statement.
    #[test]
    fn unhidden_proofs_are_refused() {
        let (w, stmt) = case();
        let pvs = stmt.to_public_values().unwrap();
        let trace = build_ratchet_trace(&w, &stmt).unwrap();
        let old = prove(&old_config(), &TornNoteRatchetAir, trace, &pvs).unwrap();
        let proof_cbor = encode_proof(&old).unwrap();
        let proof = RatchetSpendProof { outer_hash: OuterHash::Blake3, proof_cbor };
        assert!(verify_ratchet_spend(&proof, &stmt, None).is_err());
    }
}
