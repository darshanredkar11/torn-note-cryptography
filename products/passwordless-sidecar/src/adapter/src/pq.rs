//! ML-DSA-65 (FIPS 204) authentication layered over the classical login chain.
//!
//! The credential chain, holder signature and hardware epoch token are Ed25519. This layer signs
//! the same facts again with ML-DSA-65, so forging a login needs both schemes broken:
//!
//! 1. The issuer signs a [`PqEnrollmentCert`] binding `C_0` to the device's ML-DSA key and its own
//!    hardware epoch key.
//! 2. The device signs each login: the exact presentation, audience, nonce, channel and epoch token.

use ed25519_dalek::VerifyingKey as Ed25519VerifyingKey;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey, B32};

use torn_note_nullifier_registry::surgical_decoy::AddressBlindLeafContext;

use crate::jwks::MLDSA65_PUBLIC_KEY_BYTES;

pub const MLDSA65_SIGNATURE_BYTES: usize = 3309;
const CERT_BODY_BYTES: usize = 32 + 32 + 8 + MLDSA65_PUBLIC_KEY_BYTES;
pub const PQ_CERT_BYTES: usize = CERT_BODY_BYTES + MLDSA65_SIGNATURE_BYTES;
pub const PQ_LOGIN_PROOF_BYTES: usize = PQ_CERT_BYTES + MLDSA65_SIGNATURE_BYTES;

// FIPS 204 context strings keep the two signature uses from being interchangeable.
const CERT_CONTEXT: &[u8] = b"TORN-PQ/enrollment-cert/v1";
const LOGIN_CONTEXT: &[u8] = b"TORN-PQ/login/v2";

pub struct PqSigningKey(SigningKey<MlDsa65>);

impl PqSigningKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_seed(&B32::from(seed)))
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.0.expanded_key().verifying_key().encode().to_vec()
    }

    fn sign(&self, message: &[u8], context: &[u8]) -> Vec<u8> {
        self.0
            .expanded_key()
            .sign_deterministic(message, context)
            .expect("context is shorter than 256 bytes")
            .encode()
            .to_vec()
    }
}

#[derive(Clone)]
pub struct PqVerifyingKey(VerifyingKey<MlDsa65>);

impl PqVerifyingKey {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(bytes).ok()?;
        Some(Self(VerifyingKey::decode(&encoded)))
    }

    fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> bool {
        EncodedSignature::<MlDsa65>::try_from(signature)
            .ok()
            .and_then(|enc| Signature::decode(&enc))
            .is_some_and(|sig| self.0.verify_with_context(message, context, &sig))
    }
}

/// Facts the issuer vouches for at enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqEnrollmentCert {
    pub c0: [u8; 32],
    /// Ed25519 key that attests this device's epoch counter.
    pub hw_gate_pk: [u8; 32],
    pub valid_until_ms: u64,
    pub holder_pq_pk: Vec<u8>,
}

impl PqEnrollmentCert {
    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CERT_BODY_BYTES);
        out.extend_from_slice(&self.c0);
        out.extend_from_slice(&self.hw_gate_pk);
        out.extend_from_slice(&self.valid_until_ms.to_be_bytes());
        out.extend_from_slice(&self.holder_pq_pk);
        out
    }

    /// Sign this certificate, rejecting keys that no login could ever verify against.
    pub fn issue(&self, issuer: &PqSigningKey) -> Result<Vec<u8>, &'static str> {
        if PqVerifyingKey::from_bytes(&self.holder_pq_pk).is_none() {
            return Err("holder_pq_pk must be a 1952-byte ML-DSA-65 public key");
        }
        if Ed25519VerifyingKey::from_bytes(&self.hw_gate_pk).is_err() {
            return Err("hw_gate_pk must be a valid Ed25519 public key");
        }
        let mut out = self.body();
        let signature = issuer.sign(&out, CERT_CONTEXT);
        out.extend_from_slice(&signature);
        Ok(out)
    }

    fn verify(cert: &[u8], issuer: &PqVerifyingKey, now_ms: u64) -> Option<Self> {
        if cert.len() != PQ_CERT_BYTES {
            return None;
        }
        let (body, signature) = cert.split_at(CERT_BODY_BYTES);
        if !issuer.verify(body, CERT_CONTEXT, signature) {
            return None;
        }
        let parsed = Self {
            c0: body[0..32].try_into().ok()?,
            hw_gate_pk: body[32..64].try_into().ok()?,
            valid_until_ms: u64::from_be_bytes(body[64..72].try_into().ok()?),
            holder_pq_pk: body[72..].to_vec(),
        };
        (now_ms <= parsed.valid_until_ms).then_some(parsed)
    }
}

/// Everything a login signature commits to: every field of the request that the server acts on.
///
/// A failed login signed by the device is evidence against the device. If any field were left out,
/// whoever changed it in transit could produce that evidence and have an honest device revoked.
#[derive(Clone, Copy)]
pub struct PqLoginContext<'a> {
    pub vp_cose: &'a [u8],
    pub aud: &'a str,
    pub nonce: &'a str,
    pub channel_binding: &'a [u8; 32],
    pub hw_epoch_token: &'a [u8],
    pub epoch_t: Option<u64>,
    pub leaf: Option<&'a AddressBlindLeafContext>,
    pub base_action_digest: Option<&'a [u8; 32]>,
    pub pqc_profile: &'a str,
    pub scope: &'a str,
}

impl PqLoginContext<'_> {
    fn message(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // An absent field is empty, which no present one can be.
        let number = |n: Option<u64>| n.map(|n| n.to_be_bytes().to_vec()).unwrap_or_default();
        let leaf = self
            .leaf
            .map(|l| {
                let (epoch, index) = (l.epoch_t.to_be_bytes(), l.leaf_idx.to_be_bytes());
                [&l.leaf_addr.0[..], &epoch, &index, &[l.single_pass_ttl]].concat()
            })
            .unwrap_or_default();
        for field in [
            blake3::hash(self.vp_cose).as_bytes().as_slice(),
            self.aud.as_bytes(),
            self.nonce.as_bytes(),
            self.channel_binding,
            self.hw_epoch_token,
            &number(self.epoch_t),
            &leaf,
            self.base_action_digest.map(|d| &d[..]).unwrap_or_default(),
            self.pqc_profile.as_bytes(),
            self.scope.as_bytes(),
        ] {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }
}

/// Build the proof a device sends with a login: `certificate || device signature`.
pub fn build_pq_login_proof(
    holder: &PqSigningKey,
    enrollment_cert: &[u8],
    login: PqLoginContext<'_>,
) -> Vec<u8> {
    let mut out = enrollment_cert.to_vec();
    out.extend_from_slice(&holder.sign(&login.message(), LOGIN_CONTEXT));
    out
}

/// Verify a login proof for the note root `expected_c0`, returning the issuer-certified facts.
pub fn verify_pq_login_proof(
    proof: &[u8],
    issuer: &PqVerifyingKey,
    expected_c0: &[u8; 32],
    login: PqLoginContext<'_>,
    now_ms: u64,
) -> Option<PqEnrollmentCert> {
    if proof.len() != PQ_LOGIN_PROOF_BYTES {
        return None;
    }
    let (cert, signature) = proof.split_at(PQ_CERT_BYTES);
    let cert = PqEnrollmentCert::verify(cert, issuer, now_ms)?;
    if cert.c0 != *expected_c0 {
        return None;
    }
    PqVerifyingKey::from_bytes(&cert.holder_pq_pk)?
        .verify(&login.message(), LOGIN_CONTEXT, signature)
        .then_some(cert)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000;

    fn setup() -> (PqSigningKey, PqSigningKey, Vec<u8>) {
        let issuer = PqSigningKey::from_seed([1; 32]);
        let holder = PqSigningKey::from_seed([2; 32]);
        let cert = PqEnrollmentCert {
            c0: [3; 32],
            hw_gate_pk: ed25519_dalek::SigningKey::from_bytes(&[4; 32]).verifying_key().to_bytes(),
            valid_until_ms: NOW,
            holder_pq_pk: holder.public_key_bytes(),
        }
        .issue(&issuer)
        .unwrap();
        (issuer, holder, cert)
    }

    const LOGIN: PqLoginContext<'static> = PqLoginContext {
        vp_cose: b"vp",
        aud: "aud",
        nonce: "nonce",
        channel_binding: &[5; 32],
        hw_epoch_token: b"token",
        epoch_t: None,
        leaf: None,
        base_action_digest: None,
        pqc_profile: "profile",
        scope: "scope",
    };

    fn check(proof: &[u8], issuer: &PqSigningKey, c0: u8, login: PqLoginContext<'_>, now: u64) -> bool {
        let vk = PqVerifyingKey::from_bytes(&issuer.public_key_bytes()).unwrap();
        verify_pq_login_proof(proof, &vk, &[c0; 32], login, now).is_some()
    }

    #[test]
    fn accepts_only_the_signed_login() {
        let (issuer, holder, cert) = setup();
        let proof = build_pq_login_proof(&holder, &cert, LOGIN);
        assert_eq!(proof.len(), PQ_LOGIN_PROOF_BYTES);
        assert!(check(&proof, &issuer, 3, LOGIN, NOW));

        assert!(!check(&proof, &issuer, 9, LOGIN, NOW), "another device's note root");
        assert!(!check(&proof, &issuer, 3, LOGIN, NOW + 1), "expired certificate");
        assert!(!check(&proof, &PqSigningKey::from_seed([7; 32]), 3, LOGIN, NOW), "other issuer");
        let leaf = AddressBlindLeafContext::new("aud", "/route", 1, 1, Vec::new());
        for altered in [
            PqLoginContext { vp_cose: b"other", ..LOGIN },
            PqLoginContext { aud: "other", ..LOGIN },
            PqLoginContext { nonce: "other", ..LOGIN },
            PqLoginContext { channel_binding: &[6; 32], ..LOGIN },
            PqLoginContext { hw_epoch_token: b"other", ..LOGIN },
            PqLoginContext { epoch_t: Some(1), ..LOGIN },
            PqLoginContext { leaf: Some(&leaf), ..LOGIN },
            PqLoginContext { base_action_digest: Some(&[0; 32]), ..LOGIN },
            PqLoginContext { pqc_profile: "other", ..LOGIN },
            PqLoginContext { scope: "other", ..LOGIN },
        ] {
            assert!(!check(&proof, &issuer, 3, altered, NOW));
        }
        for i in [0, 40, 70, 100, CERT_BODY_BYTES + 5, PQ_CERT_BYTES + 5] {
            let mut bad = proof.clone();
            bad[i] ^= 1;
            assert!(!check(&bad, &issuer, 3, LOGIN, NOW), "flipped byte {i}");
        }
        assert!(!check(&proof[1..], &issuer, 3, LOGIN, NOW));
        assert!(!check(&[], &issuer, 3, LOGIN, NOW));
    }

    #[test]
    fn a_stolen_certificate_is_useless_without_the_device_key() {
        let (issuer, _, cert) = setup();
        let thief = PqSigningKey::from_seed([8; 32]);
        assert!(!check(&build_pq_login_proof(&thief, &cert, LOGIN), &issuer, 3, LOGIN, NOW));
    }
}
