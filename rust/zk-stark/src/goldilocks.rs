use serde::{Deserialize, Serialize};
use thiserror::Error;

/// 64-bit Goldilocks prime: p = 2^64 - 2^32 + 1 = 18446744069414584321.
pub const GOLDILOCKS_PRIME: u64 = 0xFFFF_FFFF_0000_0001;

/// Primitive generator g = 7 of the multiplicative group F_p^*.
const GOLDILOCKS_GENERATOR: u64 = 7;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FieldError {
    #[error("limb {0} >= GOLDILOCKS_PRIME ({GOLDILOCKS_PRIME}) — non-canonical alias rejected")]
    NonCanonicalLimb(u64),
    #[error("secret scalar vector cannot be all-zero")]
    ZeroSecretVector,
    #[error("cannot invert zero element")]
    ZeroInverse,
    #[error("invalid power-of-two domain size {0}")]
    InvalidDomainSize(usize),
}

/// Canonical element of F_p where p = 2^64 - 2^32 + 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct GoldilocksField(pub u64);

pub type Vec4 = [GoldilocksField; 4];

impl GoldilocksField {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    pub fn from_u64_checked(v: u64) -> Result<Self, FieldError> {
        if v >= GOLDILOCKS_PRIME {
            return Err(FieldError::NonCanonicalLimb(v));
        }
        Ok(Self(v))
    }

    pub fn from_u64_reduce(v: u64) -> Self {
        Self(v % GOLDILOCKS_PRIME)
    }

    pub fn from_u128_reduce(v: u128) -> Self {
        Self((v % (GOLDILOCKS_PRIME as u128)) as u64)
    }

    #[inline]
    pub fn value(self) -> u64 {
        self.0
    }

    #[inline]
    pub fn add(self, rhs: Self) -> Self {
        let sum = (self.0 as u128) + (rhs.0 as u128);
        let p = GOLDILOCKS_PRIME as u128;
        Self(if sum >= p { (sum - p) as u64 } else { sum as u64 })
    }

    #[inline]
    pub fn sub(self, rhs: Self) -> Self {
        if self.0 >= rhs.0 {
            Self(self.0 - rhs.0)
        } else {
            Self(((self.0 as u128 + GOLDILOCKS_PRIME as u128) - rhs.0 as u128) as u64)
        }
    }

    #[inline]
    pub fn mul(self, rhs: Self) -> Self {
        Self::from_u128_reduce((self.0 as u128) * (rhs.0 as u128))
    }

    pub fn neg(self) -> Self {
        if self.0 == 0 {
            Self::ZERO
        } else {
            Self(GOLDILOCKS_PRIME - self.0)
        }
    }

    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if (exp & 1) == 1 {
                acc = acc.mul(base);
            }
            base = base.mul(base);
            exp >>= 1;
        }
        acc
    }

    pub fn inv(self) -> Result<Self, FieldError> {
        if self.0 == 0 {
            return Err(FieldError::ZeroInverse);
        }
        Ok(self.pow(GOLDILOCKS_PRIME - 2))
    }

    /// Exact primitive N-th root of unity in Goldilocks for any power of 2 N <= 2^32.
    pub fn root_of_unity(n: usize) -> Result<Self, FieldError> {
        if n == 0 || !n.is_power_of_two() || (n as u64) > (1u64 << 32) {
            return Err(FieldError::InvalidDomainSize(n));
        }
        let exp = (GOLDILOCKS_PRIME - 1) / (n as u64);
        Ok(Self(GOLDILOCKS_GENERATOR).pow(exp))
    }
}

pub fn validate_canonical_vec4(limbs: [u64; 4]) -> Result<Vec4, FieldError> {
    Ok([
        GoldilocksField::from_u64_checked(limbs[0])?,
        GoldilocksField::from_u64_checked(limbs[1])?,
        GoldilocksField::from_u64_checked(limbs[2])?,
        GoldilocksField::from_u64_checked(limbs[3])?,
    ])
}

pub fn validate_nonzero_secret_vec4(limbs: [u64; 4]) -> Result<Vec4, FieldError> {
    let v = validate_canonical_vec4(limbs)?;
    if v.iter().all(|l| l.0 == 0) {
        return Err(FieldError::ZeroSecretVector);
    }
    Ok(v)
}

pub fn vec4_to_bytes(v: &Vec4) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in v.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.0.to_be_bytes());
    }
    out
}

pub fn bytes_to_vec4_reduced(bytes: &[u8; 32]) -> Vec4 {
    let mut out = [GoldilocksField::ZERO; 4];
    for (i, limb) in out.iter_mut().enumerate() {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        // Reduce mod p using masked 63-bit chunk so limbs are strictly canonical.
        let v = u64::from_be_bytes(raw) & 0x7FFF_FFFF_FFFF_FFFF;
        *limb = GoldilocksField::from_u64_reduce(v);
    }
    out
}
