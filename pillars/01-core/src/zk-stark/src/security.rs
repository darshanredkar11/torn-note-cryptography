//! Soundness of the proofs, from Plonky3's own calculator.
//!
//! It takes the weakest of every error source: constraint batching, the out-of-domain point,
//! opening batching, FRI folding, FRI queries and hash collisions. Multiplying queries by blowup,
//! as this crate did before, counts only one of them.

use p3_air::Air;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{ExtensionField, PrimeCharacteristicRing};
use p3_fri::FriParameters;
use p3_uni_stark::{
    AirLayout, ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams,
    SymbolicAirBuilder,
};

use crate::pcs::{build_fri_params, Challenge, Val, MIN_HIDING_TRACE_ROWS, NUM_RANDOM_CODEWORDS};
use crate::torn_note_air::{EpochStepAir, SpendStepAir, TornNoteRatchetAir};

/// The challenge field has 5 * 30.99 bits. Rounded down.
const CHALLENGE_FIELD_BITS: usize = 154;
/// BLAKE3 and SHAKE256 with 256-bit output.
const HASH_COLLISION_BITS: usize = 128;

/// Soundness of one proof, in bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityLevel {
    /// Under the random-words conjecture for FRI.
    pub conjectured: usize,
    /// With no conjecture about FRI.
    pub proven: usize,
}

fn level<EF, A>(
    air: &A,
    rows: usize,
    fri: &FriParameters<()>,
    field_bits: usize,
    openings: OpeningShape,
) -> SecurityLevel
where
    EF: ExtensionField<Val>,
    A: Air<SymbolicAirBuilder<Val, EF>>,
{
    let log_rows = rows.next_power_of_two().ilog2() as usize;
    let params = StarkSecurityParams::from_air::<Val, EF, _>(
        fri.security_regime(),
        air,
        AirLayout::from_air::<Val>(air),
        TwoAdicMultiplicativeCoset::new(Val::ONE, log_rows).expect("trace fits the field"),
        field_bits,
        HASH_COLLISION_BITS,
        2,
        openings,
        fri.grinding_sites(),
    );
    // Masking doubles the committed trace.
    let degree_bits = log_rows + usize::from(openings.is_zk());
    SecurityLevel {
        conjectured: ConjecturedSecurity::compute_from_params(&params, degree_bits).security_bits,
        proven: ProvenSecurity::compute_from_proof(degree_bits, &params).security_bits(),
    }
}

fn hiding_level<A: Air<SymbolicAirBuilder<Val, Challenge>>>(air: &A, rows: usize) -> SecurityLevel {
    level::<Challenge, A>(
        air,
        rows,
        &build_fri_params(()),
        CHALLENGE_FIELD_BITS,
        OpeningShape::hiding(NUM_RANDOM_CODEWORDS),
    )
}

/// Soundness of [`crate::prove_spend_step`].
pub fn spend_step_security() -> SecurityLevel {
    hiding_level(&SpendStepAir, MIN_HIDING_TRACE_ROWS)
}

/// Soundness of [`crate::advance_epoch_checkpoint`].
pub fn epoch_step_security() -> SecurityLevel {
    hiding_level(&EpochStepAir, MIN_HIDING_TRACE_ROWS)
}

/// Last epoch at which [`crate::prove_ratchet_spend`] keeps the full target. Its trace grows with
/// the epoch, and longer traces lose a little: about 123 bits at the highest epoch, 65,535. The
/// folded proofs have a fixed size and are not affected.
pub const MAX_FULL_STRENGTH_RATCHET_EPOCH: u32 = 4_088;

/// Soundness of [`crate::prove_ratchet_spend`] at epoch `epoch_t`.
pub fn ratchet_security(epoch_t: u32) -> SecurityLevel {
    let rows = (epoch_t as usize + 8).max(MIN_HIDING_TRACE_ROWS);
    hiding_level(&TornNoteRatchetAir, rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcs::FRI_CONJECTURED_SECURITY_BITS;
    use p3_field::extension::BinomialExtensionField;

    #[test]
    fn every_proof_reaches_the_target() {
        for (name, l) in [
            ("spend", spend_step_security()),
            ("epoch", epoch_step_security()),
            ("ratchet 1", ratchet_security(1)),
            ("ratchet 365", ratchet_security(365)),
            ("ratchet at the limit", ratchet_security(MAX_FULL_STRENGTH_RATCHET_EPOCH)),
        ] {
            println!("{name}: {l:?}");
            assert!(l.conjectured >= FRI_CONJECTURED_SECURITY_BITS, "{name}: {l:?}");
        }
        let past = ratchet_security(MAX_FULL_STRENGTH_RATCHET_EPOCH + 1);
        assert!(past.conjectured < FRI_CONJECTURED_SECURITY_BITS, "raise the documented limit");
        println!("longest ratchet: {:?}", ratchet_security(65_535));
    }

    /// The settings before hiding was turned on were described as 130 bits.
    #[test]
    fn the_former_settings_were_below_128_bits() {
        let fri = FriParameters {
            num_queries: 42,
            ..build_fri_params(())
        };
        let old = level::<BinomialExtensionField<Val, 4>, _>(
            &SpendStepAir,
            16,
            &fri,
            123,
            OpeningShape::new(),
        );
        println!("former: {old:?}");
        assert!(old.conjectured < 128, "{old:?}");
    }
}
