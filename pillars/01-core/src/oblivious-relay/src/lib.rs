use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use torn_note_trust_log::pqc::{HybridKeypair, HybridPublicKey, HybridSignature, SignatureSuite};

const ENVELOPE_STREAM_DOMAIN: &[u8] = b"TORN-RELAY/stream/v2\0";
const ENVELOPE_MAC_DOMAIN: &[u8] = b"TORN-RELAY/mac/v2\0";
const PREVIEW_DIGEST_DOMAIN: &[u8] = b"TORN-RELAY/preview/v2\0";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RelayError {
    #[error("envelope authentication tag failed (tampered relay ciphertext or wrong key)")]
    AuthenticationTagFailed,
    #[error("envelope factor role mismatch: expected {expected:?}, got {got:?}")]
    RoleMismatch { expected: FactorRole, got: FactorRole },
    #[error("malformed envelope payload: {0}")]
    MalformedPayload(String),
    #[error("no-blind-signing rejection on {role:?}: envelope differs from user-inspected preview ({field})")]
    BlindSigningMismatch { role: FactorRole, field: String },
    #[error("signature verification failed for factor {role:?}")]
    InvalidFactorSignature { role: FactorRole },
    #[error("hybrid post-quantum signature required for factor {role:?}")]
    HybridPqRequired { role: FactorRole },
    #[error("challenge envelope expired: expires_at_ms={expires_at_ms}, now_ms={now_ms}")]
    EnvelopeExpired { expires_at_ms: u64, now_ms: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactorRole {
    Master,
    HalfA,
    HalfB,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalTxPreview {
    pub batch_id: String,
    pub merkle_root: [u8; 32],
    pub recipient: String,
    pub amount_minor: u64,
    pub currency: String,
    pub nonce_hex: String,
    pub expires_at_ms: u64,
}

impl CanonicalTxPreview {
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(PREVIEW_DIGEST_DOMAIN);
        for part in [
            self.batch_id.as_bytes(),
            &self.merkle_root,
            self.recipient.as_bytes(),
            &self.amount_minor.to_be_bytes(),
            self.currency.as_bytes(),
            self.nonce_hex.as_bytes(),
            &self.expires_at_ms.to_be_bytes(),
        ] {
            h.update(&(part.len() as u32).to_be_bytes());
            h.update(part);
        }
        h.finalize().into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedChallengeEnvelope {
    pub role: FactorRole,
    pub nonce: [u8; 16],
    pub ciphertext: Vec<u8>,
    pub mac_tag: [u8; 32],
}

fn xor_keystream(key: &[u8; 32], nonce: &[u8; 16], role: FactorRole, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter = 0u32;
    let role_byte = match role {
        FactorRole::Master => 1u8,
        FactorRole::HalfA => 2u8,
        FactorRole::HalfB => 3u8,
    };
    while out.len() < data.len() {
        let mut h = Sha256::new();
        h.update(ENVELOPE_STREAM_DOMAIN);
        h.update(key);
        h.update(nonce);
        h.update([role_byte]);
        h.update(&counter.to_be_bytes());
        let block: [u8; 32] = h.finalize().into();
        for &b in &block {
            let idx = out.len();
            if idx >= data.len() {
                break;
            }
            out.push(data[idx] ^ b);
        }
        counter += 1;
    }
    out
}

fn compute_mac(key: &[u8; 32], role: FactorRole, nonce: &[u8; 16], ciphertext: &[u8]) -> [u8; 32] {
    let role_byte = match role {
        FactorRole::Master => 1u8,
        FactorRole::HalfA => 2u8,
        FactorRole::HalfB => 3u8,
    };
    let mut h = Sha256::new();
    h.update(ENVELOPE_MAC_DOMAIN);
    h.update(key);
    h.update([role_byte]);
    h.update(nonce);
    h.update(&(ciphertext.len() as u32).to_be_bytes());
    h.update(ciphertext);
    h.finalize().into()
}

pub fn seal_challenge_envelope(
    shared_key: &[u8; 32],
    role: FactorRole,
    nonce: [u8; 16],
    preview: &CanonicalTxPreview,
) -> EncryptedChallengeEnvelope {
    let pt = serde_json::to_vec(preview).expect("serializable preview");
    let ciphertext = xor_keystream(shared_key, &nonce, role, &pt);
    let mac_tag = compute_mac(shared_key, role, &nonce, &ciphertext);
    EncryptedChallengeEnvelope {
        role,
        nonce,
        ciphertext,
        mac_tag,
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn open_challenge_envelope(
    shared_key: &[u8; 32],
    expected_role: FactorRole,
    env: &EncryptedChallengeEnvelope,
) -> Result<CanonicalTxPreview, RelayError> {
    if env.role != expected_role {
        return Err(RelayError::RoleMismatch {
            expected: expected_role,
            got: env.role,
        });
    }
    let expected_mac = compute_mac(shared_key, env.role, &env.nonce, &env.ciphertext);
    if !ct_eq_32(&expected_mac, &env.mac_tag) {
        return Err(RelayError::AuthenticationTagFailed);
    }
    let pt = xor_keystream(shared_key, &env.nonce, env.role, &env.ciphertext);
    serde_json::from_slice(&pt).map_err(|e| RelayError::MalformedPayload(e.to_string()))
}

/// Zero-trust oblivious relay: forwards opaque `EncryptedChallengeEnvelope` packets
/// between coordinator and isolated devices without possessing decryption keys.
#[derive(Debug, Default)]
pub struct BlindRelay {
    queued: BTreeMap<FactorRole, EncryptedChallengeEnvelope>,
}

impl BlindRelay {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn submit_opaque(&mut self, env: EncryptedChallengeEnvelope) {
        self.queued.insert(env.role, env);
    }

    pub fn fetch_for_device(&self, role: FactorRole) -> Option<&EncryptedChallengeEnvelope> {
        self.queued.get(&role)
    }

    /// Expose serialized relay memory to prove zero plaintext fields leak through relay storage.
    pub fn opaque_snapshot_json(&self) -> String {
        serde_json::to_string(&self.queued).unwrap_or_default()
    }
}

/// Separated signing host holding its own transport key + device `HybridKeypair`.
pub struct FactorDevice {
    pub role: FactorRole,
    transport_key: [u8; 32],
    signing_keypair: HybridKeypair,
}

impl FactorDevice {
    pub fn new(role: FactorRole, transport_key: [u8; 32], signing_seed: [u8; 32]) -> Self {
        Self {
            role,
            transport_key,
            signing_keypair: HybridKeypair::from_seed(signing_seed),
        }
    }

    pub fn public_key(&self) -> HybridPublicKey {
        self.signing_keypair.public_key()
    }

    /// Decrypt challenge envelope, enforce "No Blind Signing" against the user's independently
    /// inspected transaction preview, and enforce live envelope expiry before producing a HybridPq signature.
    pub fn review_and_sign(
        &self,
        envelope: &EncryptedChallengeEnvelope,
        inspected_preview: &CanonicalTxPreview,
    ) -> Result<HybridSignature, RelayError> {
        self.review_and_sign_at(envelope, inspected_preview, current_unix_ms())
    }

    /// Deterministic wall-clock variant of `review_and_sign` checking `now_ms <= expires_at_ms`.
    pub fn review_and_sign_at(
        &self,
        envelope: &EncryptedChallengeEnvelope,
        inspected_preview: &CanonicalTxPreview,
        now_ms: u64,
    ) -> Result<HybridSignature, RelayError> {
        let decoded = open_challenge_envelope(&self.transport_key, self.role, envelope)?;
        if decoded.recipient != inspected_preview.recipient {
            return Err(RelayError::BlindSigningMismatch {
                role: self.role,
                field: "recipient".to_string(),
            });
        }
        if decoded.amount_minor != inspected_preview.amount_minor {
            return Err(RelayError::BlindSigningMismatch {
                role: self.role,
                field: "amount_minor".to_string(),
            });
        }
        if decoded.currency != inspected_preview.currency
            || decoded.batch_id != inspected_preview.batch_id
            || decoded.merkle_root != inspected_preview.merkle_root
            || decoded.nonce_hex != inspected_preview.nonce_hex
            || decoded.expires_at_ms != inspected_preview.expires_at_ms
        {
            return Err(RelayError::BlindSigningMismatch {
                role: self.role,
                field: "envelope_binding".to_string(),
            });
        }
        if now_ms > decoded.expires_at_ms {
            return Err(RelayError::EnvelopeExpired {
                expires_at_ms: decoded.expires_at_ms,
                now_ms,
            });
        }
        Ok(self.signing_keypair.sign_hybrid(&decoded.canonical_digest()))
    }
}

pub fn verify_three_factor_bundle(
    expected_preview: &CanonicalTxPreview,
    master_pk: &HybridPublicKey,
    half_a_pk: &HybridPublicKey,
    half_b_pk: &HybridPublicKey,
    master_sig: &HybridSignature,
    half_a_sig: &HybridSignature,
    half_b_sig: &HybridSignature,
) -> Result<(), RelayError> {
    let digest = expected_preview.canonical_digest();
    for (role, pk, sig) in [
        (FactorRole::Master, master_pk, master_sig),
        (FactorRole::HalfA, half_a_pk, half_a_sig),
        (FactorRole::HalfB, half_b_pk, half_b_sig),
    ] {
        if sig.suite != SignatureSuite::HybridPq {
            return Err(RelayError::HybridPqRequired { role });
        }
        pk.verify(&digest, sig)
            .map_err(|_| RelayError::InvalidFactorSignature { role })?;
    }
    Ok(())
}
