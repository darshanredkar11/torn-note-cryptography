use std::collections::VecDeque;

use ed25519_dalek::SigningKey;
use sha2::{Digest as _, Sha256};
use torn_note_adapter::codec::b64url_encode;
use torn_note_adapter::jwks::{AkpJwk, LegacyJwksDocument, LegacyOkpJwk, PqcJwksDocument};
use torn_note_vc_envelope::klein_manifold::{ConstantTimeTwistPadder, KleinBottleStateMachine};

pub const DEFAULT_MAX_PREVIOUS_KEYS: usize = 4;

pub struct TrapKeySlot {
    pub kid: String,
    pub k_trap: [u8; 32],
    pub klein: KleinBottleStateMachine,
}

#[derive(Debug, Clone)]
pub struct IssuerKeySlot {
    pub kid_prefix: String,
    pub legacy_jwk: LegacyOkpJwk,
    pub mldsa65_jwk: AkpJwk,
    pub mldsa44_jwk: AkpJwk,
}

/// Zero-downtime overlapping active + previous key ring for `K_trap` and JWKS issuer keys.
pub struct KeyRing {
    pub active_trap: TrapKeySlot,
    pub previous_traps: VecDeque<TrapKeySlot>,
    pub active_issuer: IssuerKeySlot,
    pub previous_issuers: VecDeque<IssuerKeySlot>,
    max_previous: usize,
    trap_reporter_sk: SigningKey,
    padder: ConstantTimeTwistPadder,
    rotation_epoch: u64,
}

fn build_issuer_slot(
    kid_prefix: impl Into<String>,
    classical_ed25519_pk: &[u8; 32],
    mldsa65_pk_bytes: &[u8],
    mldsa44_pk_bytes: &[u8],
) -> IssuerKeySlot {
    let prefix = kid_prefix.into();
    IssuerKeySlot {
        kid_prefix: prefix.clone(),
        legacy_jwk: LegacyOkpJwk {
            kty: "OKP".to_string(),
            crv: "Ed25519".to_string(),
            alg: "EdDSA".to_string(),
            key_use: "sig".to_string(),
            kid: format!(
                "{prefix}-ed25519-{}",
                hex::encode(&Sha256::digest(classical_ed25519_pk)[..6])
            ),
            x: b64url_encode(classical_ed25519_pk),
        },
        mldsa65_jwk: AkpJwk {
            kty: "AKP".to_string(),
            alg: "ML-DSA-65".to_string(),
            key_use: "sig".to_string(),
            kid: format!(
                "{prefix}-mldsa65-{}",
                hex::encode(&Sha256::digest(mldsa65_pk_bytes)[..6])
            ),
            pub_b64u: b64url_encode(mldsa65_pk_bytes),
        },
        mldsa44_jwk: AkpJwk {
            kty: "AKP".to_string(),
            alg: "ML-DSA-44".to_string(),
            key_use: "sig".to_string(),
            kid: format!(
                "{prefix}-mldsa44-{}",
                hex::encode(&Sha256::digest(mldsa44_pk_bytes)[..6])
            ),
            pub_b64u: b64url_encode(mldsa44_pk_bytes),
        },
    }
}

impl KeyRing {
    pub fn new(
        initial_kid: impl Into<String>,
        initial_k_trap: [u8; 32],
        trap_reporter_sk: SigningKey,
        padder: ConstantTimeTwistPadder,
        classical_ed25519_pk: &[u8; 32],
        mldsa65_pk_bytes: &[u8],
        mldsa44_pk_bytes: &[u8],
    ) -> Self {
        let kid = initial_kid.into();
        let klein = KleinBottleStateMachine::new(
            initial_k_trap,
            trap_reporter_sk.clone(),
            padder.clone(),
        );
        let active_trap = TrapKeySlot {
            kid: kid.clone(),
            k_trap: initial_k_trap,
            klein,
        };
        let active_issuer = build_issuer_slot(
            kid,
            classical_ed25519_pk,
            mldsa65_pk_bytes,
            mldsa44_pk_bytes,
        );
        Self {
            active_trap,
            previous_traps: VecDeque::new(),
            active_issuer,
            previous_issuers: VecDeque::new(),
            max_previous: DEFAULT_MAX_PREVIOUS_KEYS,
            trap_reporter_sk,
            padder,
            rotation_epoch: 1,
        }
    }

    pub fn rotation_epoch(&self) -> u64 {
        self.rotation_epoch
    }

    pub fn make_active_klein(&self) -> KleinBottleStateMachine {
        KleinBottleStateMachine::new(
            self.active_trap.k_trap,
            self.trap_reporter_sk.clone(),
            self.padder.clone(),
        )
    }

    /// Rotate active `K_trap` while retaining the previous slot(s) for zero-downtime in-flight
    /// token introspection/validation.
    pub fn rotate_k_trap(&mut self, new_kid: impl Into<String>, new_k_trap: [u8; 32]) -> KleinBottleStateMachine {
        let new_kid = new_kid.into();
        let new_slot = TrapKeySlot {
            kid: new_kid,
            k_trap: new_k_trap,
            klein: KleinBottleStateMachine::new(
                new_k_trap,
                self.trap_reporter_sk.clone(),
                self.padder.clone(),
            ),
        };
        let prev = core::mem::replace(&mut self.active_trap, new_slot);
        self.previous_traps.push_front(prev);
        while self.previous_traps.len() > self.max_previous {
            self.previous_traps.pop_back();
        }
        self.rotation_epoch += 1;
        self.make_active_klein()
    }

    /// Rotate issuer signing keys while retaining active + non-retired previous keys in JWKS output.
    pub fn rotate_issuer_keys(
        &mut self,
        new_kid_prefix: impl Into<String>,
        classical_ed25519_pk: &[u8; 32],
        mldsa65_pk_bytes: &[u8],
        mldsa44_pk_bytes: &[u8],
    ) {
        let next = build_issuer_slot(
            new_kid_prefix,
            classical_ed25519_pk,
            mldsa65_pk_bytes,
            mldsa44_pk_bytes,
        );
        let prev = core::mem::replace(&mut self.active_issuer, next);
        self.previous_issuers.push_front(prev);
        while self.previous_issuers.len() > self.max_previous {
            self.previous_issuers.pop_back();
        }
        self.rotation_epoch += 1;
    }

    pub fn previous_klein_refs(&self) -> Vec<&KleinBottleStateMachine> {
        self.previous_traps.iter().map(|s| &s.klein).collect()
    }

    pub fn legacy_jwks(&self) -> LegacyJwksDocument {
        let mut keys = Vec::with_capacity(1 + self.previous_issuers.len());
        keys.push(self.active_issuer.legacy_jwk.clone());
        for prev in &self.previous_issuers {
            keys.push(prev.legacy_jwk.clone());
        }
        LegacyJwksDocument { keys }
    }

    pub fn pqc_jwks(&self) -> PqcJwksDocument {
        let mut keys = Vec::with_capacity(2 * (1 + self.previous_issuers.len()));
        keys.push(self.active_issuer.mldsa65_jwk.clone());
        keys.push(self.active_issuer.mldsa44_jwk.clone());
        for prev in &self.previous_issuers {
            keys.push(prev.mldsa65_jwk.clone());
            keys.push(prev.mldsa44_jwk.clone());
        }
        PqcJwksDocument { keys }
    }
}
