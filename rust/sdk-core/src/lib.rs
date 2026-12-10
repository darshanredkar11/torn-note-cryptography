pub mod ffi;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use torn_note_adapter::codec::{
    b64url_encode, derive_oidc_login_action_digest, encode_form_urlencoded,
};
use torn_note_nullifier_registry::surgical_decoy::{AddressBlindLeafContext, LeafAddress};
use torn_note_vc_envelope::cose_vcdm::{issue_channel_bound_vp, SpendProofV2, VcError};
use torn_note_vc_envelope::models::{
    aud_context_digest, derive_channel_bound_tx_digest, nonce_context_digest, InnerTornNoteProof,
};
use torn_note_zk_stark::{
    advance_epoch_checkpoint, bytes32_to_8_kb, derive_channel_nullifier_bytes, enroll_root_secret,
    init_epoch_checkpoint, kb8_to_bytes32, prove_ratchet_spend, step_epoch_secret,
    zeroize_secret_state, EpochCheckpoint, KoalaBear, OuterHash, RatchetPublicStatement,
    RatchetSpendProof, RatchetWitness, StarkError,
};
use zeroize::Zeroize;

pub const GA_GOLDEN_SEED_U64: u64 = 0x544F_524E_0000_1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HashProfile {
    Blake3,
    Shake256,
}

impl HashProfile {
    pub fn to_outer_hash(self) -> OuterHash {
        match self {
            HashProfile::Blake3 => OuterHash::Blake3,
            HashProfile::Shake256 => OuterHash::Shake256,
        }
    }

    pub fn as_pqc_profile_str(self) -> &'static str {
        match self {
            HashProfile::Blake3 => "plonky3-blake3",
            HashProfile::Shake256 => "plonky3-shake256",
        }
    }
}

#[derive(Debug, Error)]
pub enum SdkError {
    #[error("invalid SDK parameter: {0}")]
    InvalidParam(String),
    #[error("Plonky3 STARK error: {0}")]
    Stark(#[from] StarkError),
    #[error("COSE / VC error: {0}")]
    Vc(#[from] VcError),
    #[error("CBOR encoding error: {0}")]
    Cbor(String),
}

fn koalabear_array_from_seed(seed: &[u8; 32], label: &[u8]) -> [KoalaBear; 8] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(label);
    hasher.update(seed);
    let dig = hasher.finalize();
    let bytes = dig.as_bytes();
    core::array::from_fn(|i| {
        let mut word = [0u8; 4];
        word.copy_from_slice(&bytes[i * 4..(i + 1) * 4]);
        // Reduce safely below KoalaBear prime p = 2^31 - 2^24 + 1 = 0x7f00_0001
        let v = u32::from_be_bytes(word) & 0x3FFF_FFFF;
        KoalaBear::new(v.max(1))
    })
}

fn holder_sk_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"TORN-SDK/holder-ed25519/v1\0");
    h.update(seed);
    *h.finalize().as_bytes()
}

fn kb8_to_u32(arr: &[KoalaBear; 8]) -> [u32; 8] {
    let bytes = kb8_to_bytes32(arr);
    core::array::from_fn(|i| {
        let mut w = [0u8; 4];
        w.copy_from_slice(&bytes[i * 4..(i + 1) * 4]);
        u32::from_be_bytes(w)
    })
}

fn u32_to_kb8(raw: &[u32; 8]) -> [KoalaBear; 8] {
    let mut bytes = [0u8; 32];
    for (i, v) in raw.iter().enumerate() {
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&v.to_be_bytes());
    }
    bytes32_to_8_kb(&bytes).unwrap_or_else(|| core::array::from_fn(|i| KoalaBear::new(raw[i].max(1))))
}

mod checkpoint_serde {
    use serde::{Deserializer, Serializer};
    use torn_note_zk_stark::EpochCheckpoint;

    pub fn serialize<S: Serializer>(cp: &EpochCheckpoint, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = Vec::new();
        ciborium::ser::into_writer(cp, &mut buf).map_err(serde::ser::Error::custom)?;
        s.serialize_str(&hex::encode(buf))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<EpochCheckpoint, D::Error> {
        let hex_str = <String as serde::Deserialize>::deserialize(d)?;
        let raw = hex::decode(hex_str.trim()).map_err(serde::de::Error::custom)?;
        ciborium::de::from_reader(raw.as_slice()).map_err(serde::de::Error::custom)
    }
}

/// Device enrollment state held in client secure storage (`Zeroize` on drop).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceState {
    pub s0_raw: [u32; 8],
    pub epoch_secret_raw: [u32; 8],
    pub c0: [u8; 32],
    pub epoch_t: u32,
    pub t_max: u32,
    pub max_k: u32,
    pub note_cursor: u32,
    pub hash_profile: HashProfile,
    #[serde(with = "checkpoint_serde")]
    pub checkpoint: EpochCheckpoint,
    pub holder_sk_bytes: [u8; 32],
}

impl Zeroize for DeviceState {
    fn zeroize(&mut self) {
        self.s0_raw.zeroize();
        self.epoch_secret_raw.zeroize();
        self.c0.zeroize();
        self.holder_sk_bytes.zeroize();
    }
}

impl Drop for DeviceState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl DeviceState {
    pub fn epoch_secret_bytes(&self) -> [u8; 32] {
        let kb = u32_to_kb8(&self.epoch_secret_raw);
        kb8_to_bytes32(&kb)
    }

    pub fn holder_signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.holder_sk_bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedPresentation {
    pub authorization_vp_cose: Vec<u8>,
    pub spend_proof_cbor: Vec<u8>,
    pub tx_digest: [u8; 32],
    pub nullifier: [u8; 32],
    pub leaf_context: AddressBlindLeafContext,
    pub epoch_t: u32,
    pub note_j: u32,
    pub pqc_profile: String,
}

/// Enroll a client device from a 32-byte root seed into epoch `1`, initializing both its
/// forward-secret `EpochCheckpoint` and initial note cursor `note_cursor = 1`.
pub fn enroll_device(
    seed: [u8; 32],
    t_max: u32,
    max_k: u32,
    hash_profile: HashProfile,
) -> Result<DeviceState, SdkError> {
    if t_max == 0 || max_k == 0 {
        return Err(SdkError::InvalidParam("t_max and max_k must be >= 1".to_string()));
    }
    let s0 = koalabear_array_from_seed(&seed, b"TORN-SDK/root-s0/v1\0");
    let c0_kb = enroll_root_secret(&s0, t_max, max_k);
    let c0 = kb8_to_bytes32(&c0_kb);
    let (mut s_cp, cp0) = init_epoch_checkpoint(s0, t_max, max_k, hash_profile.to_outer_hash())?;
    let cp1 = advance_epoch_checkpoint(&mut s_cp, &cp0)?;
    let s1 = step_epoch_secret(&s0, 1, &c0_kb);
    zeroize_secret_state(&mut s_cp);

    Ok(DeviceState {
        s0_raw: kb8_to_u32(&s0),
        epoch_secret_raw: kb8_to_u32(&s1),
        c0,
        epoch_t: 1,
        t_max,
        max_k,
        note_cursor: 1,
        hash_profile,
        checkpoint: cp1,
        holder_sk_bytes: holder_sk_from_seed(&seed),
    })
}

/// Advance the device state by one epoch (`t -> t + 1`), computing the next `O(1)` folded
/// `EpochCheckpoint` and explicitly **volatile-wiping** the previous epoch secret from memory.
pub fn advance_epoch(state: &mut DeviceState) -> Result<(), SdkError> {
    let next_epoch = state
        .epoch_t
        .checked_add(1)
        .ok_or_else(|| SdkError::InvalidParam("epoch overflow".to_string()))?;
    if next_epoch > state.t_max {
        return Err(SdkError::InvalidParam(format!(
            "epoch {next_epoch} exceeds t_max {}",
            state.t_max
        )));
    }

    let c0_kb = bytes32_to_8_kb(&state.c0)
        .ok_or_else(|| SdkError::InvalidParam("invalid c0 state".to_string()))?;
    let mut prev_secret = u32_to_kb8(&state.epoch_secret_raw);
    let mut cp_secret = prev_secret;

    let next_cp = advance_epoch_checkpoint(&mut cp_secret, &state.checkpoint)?;
    let next_secret = step_epoch_secret(&prev_secret, next_epoch, &c0_kb);

    // Volatile wipe of previous epoch secrets across stack and struct buffers.
    zeroize_secret_state(&mut prev_secret);
    zeroize_secret_state(&mut cp_secret);
    state.epoch_secret_raw.zeroize();

    state.epoch_secret_raw = kb8_to_u32(&next_secret);
    state.epoch_t = next_epoch;
    state.note_cursor = 1;
    state.checkpoint = next_cp;
    Ok(())
}

/// Derive a single-use `Plonky3` STARK authorization proof + RFC 9052 tagged `AuthorizationVp`
/// bound to exact `(aud, route_scope, nonce, channel_binding)` and increment `note_cursor`.
#[allow(clippy::too_many_arguments)]
pub fn mint_single_pass_vp(
    state: &mut DeviceState,
    delegation_vc_cose: &[u8],
    batch_manifest_vc_cose: &[u8],
    batch_id: &str,
    aud: &str,
    route_scope: &str,
    nonce: &str,
    channel_binding: [u8; 32],
) -> Result<MintedPresentation, SdkError> {
    if state.note_cursor == 0 || state.note_cursor > state.max_k {
        return Err(SdkError::InvalidParam(format!(
            "velocity cap {} reached for epoch {}",
            state.max_k, state.epoch_t
        )));
    }
    let note_j = state.note_cursor;
    let s0 = u32_to_kb8(&state.s0_raw);
    let aud_dig = aud_context_digest(aud);
    let nonce_dig = nonce_context_digest(nonce);

    let (derived_c0, nullifier) = derive_channel_nullifier_bytes(
        &s0,
        state.epoch_t,
        note_j,
        state.t_max,
        state.max_k,
        &aud_dig,
        &nonce_dig,
        &channel_binding,
    );
    if derived_c0 != state.c0 {
        return Err(SdkError::InvalidParam("state c0 commitment mismatch".to_string()));
    }

    let proof: RatchetSpendProof = prove_ratchet_spend(
        &RatchetWitness { s0, note_j },
        &RatchetPublicStatement {
            c0: state.c0,
            epoch_t: state.epoch_t,
            t_max: state.t_max,
            max_k: state.max_k,
            aud_digest: aud_dig,
            nonce_digest: nonce_dig,
            channel_binding,
            nullifier,
        },
        state.hash_profile.to_outer_hash(),
    )?;

    let mut spend_proof_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof,
            epoch_t: state.epoch_t,
            t_max: state.t_max,
            max_k: state.max_k,
        },
        &mut spend_proof_cbor,
    )
    .map_err(|e| SdkError::Cbor(e.to_string()))?;

    let base_action = derive_oidc_login_action_digest(aud, nonce, &channel_binding);
    let tx_digest = derive_channel_bound_tx_digest(&base_action, aud, nonce, &channel_binding);
    let holder_sk = state.holder_signing_key();
    let vp_cose = issue_channel_bound_vp(
        &holder_sk,
        nonce,
        aud,
        channel_binding,
        delegation_vc_cose.to_vec(),
        batch_manifest_vc_cose.to_vec(),
        InnerTornNoteProof {
            tx_digest,
            batch_id: batch_id.to_string(),
            note_index: 0,
            merkle_proof: vec![],
            nullifier,
            spend_proof: spend_proof_cbor.clone(),
        },
    )?;

    let leaf_context = AddressBlindLeafContext::new(
        aud,
        route_scope,
        state.epoch_t as u64,
        note_j as u64,
        vec![],
    );
    let _ = LeafAddress::derive(aud, route_scope, state.epoch_t as u64, note_j as u64);

    state.note_cursor += 1;

    Ok(MintedPresentation {
        authorization_vp_cose: vp_cose,
        spend_proof_cbor,
        tx_digest,
        nullifier,
        leaf_context,
        epoch_t: state.epoch_t,
        note_j,
        pqc_profile: state.hash_profile.as_pqc_profile_str().to_string(),
    })
}

/// Format an RFC 8693 `application/x-www-form-urlencoded` POST body carrying `AuthorizationVp`
/// safely inside the HTTP request body (never query strings, cookies, or Authorization headers).
pub fn build_rfc8693_token_exchange_body(
    vp_cose: &[u8],
    aud: &str,
    nonce: &str,
    channel_binding: [u8; 32],
    pqc_profile: &str,
    leaf_ctx: Option<&AddressBlindLeafContext>,
) -> Vec<u8> {
    let vp_b64 = b64url_encode(vp_cose);
    let cb_hex = hex::encode(channel_binding);
    let mut pairs: Vec<(&str, String)> = vec![
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
        ),
        (
            "subject_token_type",
            "urn:torn-note:params:oauth:token-type:cose-vp".to_string(),
        ),
        ("subject_token", vp_b64),
        ("audience", aud.to_string()),
        ("nonce", nonce.to_string()),
        ("channel_binding", cb_hex),
        ("pqc_profile", pqc_profile.to_string()),
    ];
    if let Some(ctx) = leaf_ctx {
        pairs.push(("epoch_t", ctx.epoch_t.to_string()));
        pairs.push(("leaf_addr", hex::encode(ctx.leaf_addr.0)));
        pairs.push(("leaf_idx", ctx.leaf_idx.to_string()));
        pairs.push(("leaf_ttl", ctx.single_pass_ttl.to_string()));
    }
    let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    encode_form_urlencoded(&refs).into_bytes()
}
