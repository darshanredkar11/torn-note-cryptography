use p3_air::AirBuilder;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{
    default_koalabear_poseidon2_16, GenericPoseidon2LinearLayersKoalaBear, KoalaBear,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
    KOALABEAR_POSEIDON2_RC_16_INTERNAL,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_symmetric::Permutation;

pub const POSEIDON2_WIDTH: usize = 16;

/// Witness trace columns for one complete width-16 KoalaBear Poseidon2 permutation
/// (`4` initial external rounds + `20` internal rounds + `4` final external rounds)
/// with degree bounded strictly at `3`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Poseidon2Cols<T> {
    pub in_state: [T; 16],
    pub ext_init: [[T; 16]; 4],
    pub int_sbox: [T; 20],
    pub ext_final: [[T; 16]; 4],
}

pub const NUM_POSEIDON2_COLS: usize = core::mem::size_of::<Poseidon2Cols<u8>>();

impl<T: Default + Copy> Default for Poseidon2Cols<T> {
    fn default() -> Self {
        Self {
            in_state: [T::default(); 16],
            ext_init: [[T::default(); 16]; 4],
            int_sbox: [T::default(); 20],
            ext_final: [[T::default(); 16]; 4],
        }
    }
}

/// Populate `Poseidon2Cols<KoalaBear>` from a 16-element input and return the output state.
pub fn fill_poseidon2_cols(input: [KoalaBear; 16]) -> (Poseidon2Cols<KoalaBear>, [KoalaBear; 16]) {
    let mut cols = Poseidon2Cols {
        in_state: input,
        ..Default::default()
    };

    let mut state = input;
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);

    for r in 0..4 {
        for i in 0..16 {
            let v = state[i] + KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL[r][i];
            state[i] = v * v * v;
        }
        GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
        cols.ext_init[r] = state;
    }

    for r in 0..20 {
        let v = state[0] + KOALABEAR_POSEIDON2_RC_16_INTERNAL[r];
        let sbox_out = v * v * v;
        cols.int_sbox[r] = sbox_out;
        state[0] = sbox_out;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut state);
    }

    for r in 0..4 {
        for i in 0..16 {
            let v = state[i] + KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL[r][i];
            state[i] = v * v * v;
        }
        GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
        cols.ext_final[r] = state;
    }

    (cols, state)
}

/// Enforce that `cols` represents a valid width-16 KoalaBear Poseidon2 permutation over any
/// `AirBuilder` (`KoalaBear`, `PackedKoalaBear`, `SymbolicExpression`, `ExtensionField`).
pub fn eval_poseidon2_perm<AB: AirBuilder>(builder: &mut AB, cols: &Poseidon2Cols<AB::Var>) {
    let mut state: [AB::Expr; 16] = core::array::from_fn(|i| cols.in_state[i].clone().into());
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);

    for r in 0..4 {
        for i in 0..16 {
            let rc = AB::Expr::from_u32(KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL[r][i].as_canonical_u32());
            let v = state[i].clone() + rc;
            state[i] = v.clone() * v.clone() * v;
        }
        GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
        for i in 0..16 {
            builder.assert_eq(state[i].clone(), cols.ext_init[r][i].clone());
        }
        state = core::array::from_fn(|i| cols.ext_init[r][i].clone().into());
    }

    for r in 0..20 {
        let rc = AB::Expr::from_u32(KOALABEAR_POSEIDON2_RC_16_INTERNAL[r].as_canonical_u32());
        let v = state[0].clone() + rc;
        let sbox = v.clone() * v.clone() * v;
        builder.assert_eq(sbox, cols.int_sbox[r].clone());
        state[0] = cols.int_sbox[r].clone().into();
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut state);
    }

    for r in 0..4 {
        for i in 0..16 {
            let rc = AB::Expr::from_u32(KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL[r][i].as_canonical_u32());
            let v = state[i].clone() + rc;
            state[i] = v.clone() * v.clone() * v;
        }
        GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
        for i in 0..16 {
            builder.assert_eq(state[i].clone(), cols.ext_final[r][i].clone());
        }
        state = core::array::from_fn(|i| cols.ext_final[r][i].clone().into());
    }
}

/// Native permutation wrapper guaranteed bit-identical to `eval_poseidon2_perm`.
pub fn poseidon2_permute_16(input: [KoalaBear; 16]) -> [KoalaBear; 16] {
    let mut state = input;
    default_koalabear_poseidon2_16().permute_mut(&mut state);
    state
}
