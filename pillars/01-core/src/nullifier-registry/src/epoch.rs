use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest as _, Sha256};

use crate::shard::RegistryError;

const EPOCH_RATCHET_DOMAIN: &[u8] = b"epoch";
const HW_EPOCH_TOKEN_DOMAIN: &[u8] = b"TORN-EPOCH-HW/v3\0";
const VDF_EPOCH_DOMAIN: &[u8] = b"TORN-EPOCH-VDF/v2\0";

/// Active epoch acceptance window `[active_epoch - delta, active_epoch + delta]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochWindow {
    pub active_epoch: u64,
    pub delta: u64,
}

impl EpochWindow {
    pub fn min_accepted(&self) -> u64 {
        self.active_epoch.saturating_sub(self.delta)
    }

    pub fn max_accepted(&self) -> u64 {
        self.active_epoch.saturating_add(self.delta)
    }

    /// Strict window enforcement: rejects future pre-computed epochs strictly above
    /// `active_epoch + delta` and expired/evicted epochs strictly below `active_epoch - delta`.
    pub fn validate(&self, note_epoch: u64, min_retained_epoch: u64) -> Result<(), RegistryError> {
        let floor = self.min_accepted().max(min_retained_epoch);
        if note_epoch < floor {
            return Err(RegistryError::ExpiredEpochRejected {
                note_epoch,
                min_accepted: floor,
            });
        }
        let max = self.max_accepted();
        if note_epoch > max {
            return Err(RegistryError::FutureEpochRejected {
                note_epoch,
                max_accepted: max,
            });
        }
        Ok(())
    }
}

/// Deterministic software hash ratchet matching the threat model:
/// `S_{t+1} = SHA-256("epoch" || S_t || BE64(t + 1))`.
pub fn derive_ratchet_epoch_secret(prev_secret: &[u8; 32], target_epoch: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(EPOCH_RATCHET_DOMAIN);
    h.update(prev_secret);
    h.update(&target_epoch.to_be_bytes());
    h.finalize().into()
}

/// Derive a deterministic note secret & nullifier inside epoch `t` from epoch secret `S_t`.
pub fn derive_epoch_note_nullifier(
    epoch_secret: &[u8; 32],
    batch_id: &str,
    note_index: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"TORN-NOTE/epoch-eta/v2\0");
    h.update(epoch_secret);
    h.update(&(batch_id.len() as u32).to_be_bytes());
    h.update(batch_id.as_bytes());
    h.update(&note_index.to_be_bytes());
    h.finalize().into()
}

/// Pluggable epoch progression gate separating unconstrained userspace hash ratchets
/// from hardware monotonic counters / TEE-sealed releases or sequential delay VDF binding.
pub trait EpochGate: Send + Sync {
    fn gate_name(&self) -> &'static str;
    fn is_hardware_enforced(&self) -> bool;
    fn authorize_epoch(
        &self,
        note_epoch: u64,
        window: &EpochWindow,
        proof_token: Option<&[u8]>,
    ) -> Result<(), RegistryError>;

    fn authorize_epoch_for_commitment(
        &self,
        _c0: &[u8; 32],
        note_epoch: u64,
        window: &EpochWindow,
        proof_token: Option<&[u8]>,
    ) -> Result<(), RegistryError> {
        self.authorize_epoch(note_epoch, window, proof_token)
    }
}

/// Software-only epoch gate enforcing `[t_now - delta, t_now + delta]` window bounds.
/// Flagged in audit: if userspace secrets leak, an attacker can still pre-compute future
/// secrets offline ahead of `t_now + delta`, though verifier rejects them until rollover.
#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareWindowEpochGate;

impl EpochGate for SoftwareWindowEpochGate {
    fn gate_name(&self) -> &'static str {
        "SoftwareWindowEpochGate (verifier window only; offline ratchet unsealed)"
    }

    fn is_hardware_enforced(&self) -> bool {
        false
    }

    fn authorize_epoch(
        &self,
        note_epoch: u64,
        window: &EpochWindow,
        _proof_token: Option<&[u8]>,
    ) -> Result<(), RegistryError> {
        window.validate(note_epoch, 0)
    }
}

/// Models TEE / TPM / HSM NV monotonic counter attestation preventing offline future-epoch release.
/// Token layout (104 bytes): `c0 (32B) || counter_epoch_be64 (8B) || ed25519_sig(HW_DOMAIN || c0 || BE64(epoch) || BE64(counter_epoch)) (64B)`.
#[derive(Debug, Clone)]
pub struct HardwareCounterEpochGate {
    hw_verifying_key: VerifyingKey,
    hw_monotonic_counter: u64,
}

impl HardwareCounterEpochGate {
    pub fn new(hw_verifying_key: VerifyingKey, hw_monotonic_counter: u64) -> Self {
        Self {
            hw_verifying_key,
            hw_monotonic_counter,
        }
    }

    pub fn advance_counter(&mut self, new_counter: u64) {
        if new_counter > self.hw_monotonic_counter {
            self.hw_monotonic_counter = new_counter;
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.hw_verifying_key
    }

    pub fn issue_hardware_token(
        hw_signing_key: &SigningKey,
        c0: &[u8; 32],
        note_epoch: u64,
        hw_monotonic_counter: u64,
    ) -> Vec<u8> {
        let mut tbs = Vec::with_capacity(HW_EPOCH_TOKEN_DOMAIN.len() + 32 + 16);
        tbs.extend_from_slice(HW_EPOCH_TOKEN_DOMAIN);
        tbs.extend_from_slice(c0);
        tbs.extend_from_slice(&note_epoch.to_be_bytes());
        tbs.extend_from_slice(&hw_monotonic_counter.to_be_bytes());
        let sig = hw_signing_key.sign(&tbs);
        let mut out = Vec::with_capacity(104);
        out.extend_from_slice(c0);
        out.extend_from_slice(&hw_monotonic_counter.to_be_bytes());
        out.extend_from_slice(&sig.to_bytes());
        out
    }

    pub fn verify_hardware_token(
        &self,
        expected_c0: &[u8; 32],
        note_epoch: u64,
        window: &EpochWindow,
        proof_token: Option<&[u8]>,
    ) -> Result<(), RegistryError> {
        window.validate(note_epoch, 0)?;
        let token = proof_token.ok_or_else(|| {
            RegistryError::EpochGateRejected(
                "missing hardware monotonic counter attestation token".to_string(),
            )
        })?;
        if token.len() != 104 {
            return Err(RegistryError::EpochGateRejected(
                "malformed hardware epoch token length (expected 104 bytes)".to_string(),
            ));
        }
        if &token[0..32] != expected_c0 {
            return Err(RegistryError::EpochGateRejected(
                "hardware epoch token c0 commitment mismatch (cross-device replay blocked)"
                    .to_string(),
            ));
        }
        let token_counter = u64::from_be_bytes(token[32..40].try_into().unwrap());
        if note_epoch > token_counter || token_counter > self.hw_monotonic_counter + window.delta {
            return Err(RegistryError::EpochGateRejected(format!(
                "hardware counter bound violated: note_epoch={note_epoch}, token_counter={token_counter}, hw_counter={}",
                self.hw_monotonic_counter
            )));
        }
        let sig = Signature::from_slice(&token[40..104])
            .map_err(|_| RegistryError::EpochGateRejected("malformed hardware sig".to_string()))?;
        let mut tbs = Vec::with_capacity(HW_EPOCH_TOKEN_DOMAIN.len() + 32 + 16);
        tbs.extend_from_slice(HW_EPOCH_TOKEN_DOMAIN);
        tbs.extend_from_slice(expected_c0);
        tbs.extend_from_slice(&note_epoch.to_be_bytes());
        tbs.extend_from_slice(&token_counter.to_be_bytes());
        self.hw_verifying_key.verify(&tbs, &sig).map_err(|_| {
            RegistryError::EpochGateRejected("invalid hardware epoch signature".to_string())
        })
    }
}

impl EpochGate for HardwareCounterEpochGate {
    fn gate_name(&self) -> &'static str {
        "HardwareCounterEpochGate (TPM/TEE monotonic counter attestation bound to c0)"
    }

    fn is_hardware_enforced(&self) -> bool {
        true
    }

    fn authorize_epoch(
        &self,
        note_epoch: u64,
        window: &EpochWindow,
        proof_token: Option<&[u8]>,
    ) -> Result<(), RegistryError> {
        let token = proof_token.ok_or_else(|| {
            RegistryError::EpochGateRejected(
                "missing hardware monotonic counter attestation token".to_string(),
            )
        })?;
        if token.len() != 104 {
            return Err(RegistryError::EpochGateRejected(
                "malformed hardware epoch token length (expected 104 bytes)".to_string(),
            ));
        }
        let token_c0: &[u8; 32] = token[0..32].try_into().unwrap();
        self.verify_hardware_token(token_c0, note_epoch, window, Some(token))
    }

    fn authorize_epoch_for_commitment(
        &self,
        c0: &[u8; 32],
        note_epoch: u64,
        window: &EpochWindow,
        proof_token: Option<&[u8]>,
    ) -> Result<(), RegistryError> {
        self.verify_hardware_token(c0, note_epoch, window, proof_token)
    }
}

/// Sequential delay VDF epoch gate: enforces sequential SHA-256 chain evaluation
/// (`steps_per_epoch` non-parallelizable hash links per epoch) to rate-limit offline forward computation
/// when hardware monotonic counters are unavailable.
#[derive(Debug, Clone)]
pub struct SequentialVdfEpochGate {
    pub root_seed: [u8; 32],
    pub steps_per_epoch: u32,
}

impl SequentialVdfEpochGate {
    pub fn compute_vdf_token(&self, note_epoch: u64) -> [u8; 32] {
        let mut cur = {
            let mut h = Sha256::new();
            h.update(VDF_EPOCH_DOMAIN);
            h.update(&self.root_seed);
            h.update(&note_epoch.to_be_bytes());
            h.finalize().into()
        };
        for _ in 0..self.steps_per_epoch {
            let mut h = Sha256::new();
            h.update(cur);
            cur = h.finalize().into();
        }
        cur
    }
}

impl EpochGate for SequentialVdfEpochGate {
    fn gate_name(&self) -> &'static str {
        "SequentialVdfEpochGate (sequential hash delay binding)"
    }

    fn is_hardware_enforced(&self) -> bool {
        false
    }

    fn authorize_epoch(
        &self,
        note_epoch: u64,
        window: &EpochWindow,
        proof_token: Option<&[u8]>,
    ) -> Result<(), RegistryError> {
        window.validate(note_epoch, 0)?;
        let token = proof_token.ok_or_else(|| {
            RegistryError::EpochGateRejected("missing sequential VDF epoch proof".to_string())
        })?;
        if token.len() != 32 {
            return Err(RegistryError::EpochGateRejected(
                "malformed 32-byte VDF proof".to_string(),
            ));
        }
        let expected = self.compute_vdf_token(note_epoch);
        if token != expected {
            return Err(RegistryError::EpochGateRejected(
                "VDF epoch delay proof mismatch".to_string(),
            ));
        }
        Ok(())
    }
}
