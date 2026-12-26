pub mod ffi;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use torn_note_adapter::codec::{
    b64url_encode, derive_oidc_login_action_digest, encode_form_urlencoded,
};
use torn_note_adapter::pq::{build_pq_login_proof, PqLoginContext, PqSigningKey, PQ_CERT_BYTES};
use torn_note_nullifier_registry::epoch::{
    CheckpointBinding, HardwareCounterEpochGate, HW_EPOCH_TOKEN_BYTES,
};
use torn_note_nullifier_registry::surgical_decoy::{AddressBlindLeafContext, LeafAddress};
use torn_note_vc_envelope::cose_vcdm::{issue_channel_bound_vp, SpendProofV2, VcError};
use torn_note_vc_envelope::models::{
    aud_context_digest, derive_channel_bound_tx_digest, nonce_context_digest, InnerTornNoteProof,
};
use torn_note_zk_stark::{
    advance_epoch_checkpoint, bytes32_to_8_kb, commit_epoch_state, derive_channel_nullifier_kb,
    derive_note_secret, enroll_root_secret, init_epoch_checkpoint, kb8_to_bytes32,
    prove_spend_step, step_epoch_secret, zeroize_secret_state, EpochCheckpoint, KoalaBear,
    OuterHash, SpendStepStatement, StarkError,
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

/// Derive a deterministic device hardware-gate signing key from `seed` for local/offline
/// software attestation when no external Secure Enclave / StrongBox / TPM signer is attached.
pub fn hardware_epoch_signing_key_from_seed(seed: &[u8; 32]) -> SigningKey {
    let mut h = blake3::Hasher::new();
    h.update(b"TORN-SDK/hw-epoch-gate/v1\0");
    h.update(seed);
    let mut sk_bytes = *h.finalize().as_bytes();
    let sk = SigningKey::from_bytes(&sk_bytes);
    sk_bytes.zeroize();
    sk
}

/// What the gate signs about a checkpoint.
fn checkpoint_binding(cp: &EpochCheckpoint) -> CheckpointBinding {
    CheckpointBinding::new(&cp.state_commit, cp.t_max, cp.max_k)
}

/// The bytes a hardware gate signs for the device's current epoch. After [`advance_epoch`], sign
/// them, build the token with [`HardwareCounterEpochGate::assemble_token`] and store it with
/// [`attach_hw_epoch_token`].
pub fn hw_epoch_token_message(state: &DeviceState, counter: u64) -> Vec<u8> {
    HardwareCounterEpochGate::token_message(
        &state.c0,
        state.epoch_t as u64,
        counter,
        &checkpoint_binding(&state.current_checkpoint),
    )
}

/// Catch a token the server would refuse. The signature is left to the server.
fn validate_hw_token_shape(cp: &EpochCheckpoint, token: &[u8]) -> Result<(), SdkError> {
    if token.len() != HW_EPOCH_TOKEN_BYTES {
        return Err(SdkError::InvalidParam(format!(
            "hw_epoch_token must be {HW_EPOCH_TOKEN_BYTES} bytes (got {}); run advance_epoch_with_hw_gate or attach_hw_epoch_token",
            token.len()
        )));
    }
    if token[0..32] != cp.c0 {
        return Err(SdkError::InvalidParam(
            "hw_epoch_token c0 commitment mismatch".to_string(),
        ));
    }
    let counter = u64::from_be_bytes(token[32..40].try_into().unwrap());
    if (cp.epoch_t as u64) > counter {
        return Err(SdkError::InvalidParam(format!(
            "hw_epoch_token counter {counter} is behind epoch_t {}",
            cp.epoch_t
        )));
    }
    if token[40..72] != *checkpoint_binding(cp).as_bytes() {
        return Err(SdkError::InvalidParam(
            "hw_epoch_token was signed for a different checkpoint".to_string(),
        ));
    }
    Ok(())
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

mod hex_bytes_serde {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let hex_str = <String as serde::Deserialize>::deserialize(d)?;
        let trimmed = hex_str.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        hex::decode(trimmed).map_err(serde::de::Error::custom)
    }
}

/// Forward-secret device enrollment state held in client secure storage (`Zeroize` on drop).
/// Stores ONLY the current epoch secret `S_t`, `current_checkpoint`, and `c0`-bound hardware
/// epoch token; `S_0` is wiped during enrollment and never persisted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceState {
    pub epoch_secret_raw: [u32; 8],
    pub c0: [u8; 32],
    pub epoch_t: u32,
    pub t_max: u32,
    pub max_k: u32,
    pub note_cursor: u32,
    pub hash_profile: HashProfile,
    #[serde(with = "checkpoint_serde", alias = "checkpoint")]
    pub current_checkpoint: EpochCheckpoint,
    #[serde(with = "hex_bytes_serde")]
    pub hw_epoch_token: Vec<u8>,
    pub holder_sk_bytes: [u8; 32],
}

impl Zeroize for DeviceState {
    fn zeroize(&mut self) {
        self.epoch_secret_raw.zeroize();
        self.c0.zeroize();
        self.hw_epoch_token.zeroize();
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

    /// Device ML-DSA-65 key. Derived from the Ed25519 *seed*, which stays hidden behind a hash even
    /// from an attacker who can recover the Ed25519 scalar from its public key.
    pub fn holder_pq_signing_key(&self) -> PqSigningKey {
        let mut seed = blake3::derive_key("TORN-SDK/holder-mldsa65/v1", &self.holder_sk_bytes);
        let key = PqSigningKey::from_seed(seed);
        seed.zeroize();
        key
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
    pub hw_epoch_token: Vec<u8>,
}

/// Enroll a client device from a 32-byte root seed into epoch `1`, deriving `c0`, `S_1`,
/// initial `EpochCheckpoint`, and a `c0`-bound hardware epoch token, then immediately wiping `s0`.
pub fn enroll_device(
    seed: [u8; 32],
    t_max: u32,
    max_k: u32,
    hash_profile: HashProfile,
) -> Result<DeviceState, SdkError> {
    let hw_sk = hardware_epoch_signing_key_from_seed(&seed);
    enroll_device_with_hw_gate(seed, t_max, max_k, hash_profile, Some(&hw_sk), None)
}

/// Enroll a client device with an explicit hardware/TEE signing key or pre-issued epoch-1 token.
/// Immediately zeroizes `s0` and intermediate seeds before returning `DeviceState`.
pub fn enroll_device_with_hw_gate(
    mut seed: [u8; 32],
    t_max: u32,
    max_k: u32,
    hash_profile: HashProfile,
    hw_signing_key: Option<&SigningKey>,
    pre_issued_hw_token: Option<Vec<u8>>,
) -> Result<DeviceState, SdkError> {
    if t_max == 0 || max_k == 0 {
        seed.zeroize();
        return Err(SdkError::InvalidParam("t_max and max_k must be >= 1".to_string()));
    }
    let mut s0 = koalabear_array_from_seed(&seed, b"TORN-SDK/root-s0/v1\0");
    let c0_kb = enroll_root_secret(&s0, t_max, max_k);
    let c0 = kb8_to_bytes32(&c0_kb);
    let (mut s_cp, cp0) = init_epoch_checkpoint(s0, t_max, max_k, hash_profile.to_outer_hash())?;
    let cp1 = advance_epoch_checkpoint(&mut s_cp, &cp0)?;
    let epoch_secret_raw = kb8_to_u32(&s_cp);
    let holder_sk_bytes = holder_sk_from_seed(&seed);

    let hw_epoch_token = if let Some(tok) = pre_issued_hw_token {
        validate_hw_token_shape(&cp1, &tok)?;
        tok
    } else if let Some(sk) = hw_signing_key {
        HardwareCounterEpochGate::issue_hardware_token(sk, &c0, 1, 1, &checkpoint_binding(&cp1))
    } else {
        let dev_hw = hardware_epoch_signing_key_from_seed(&seed);
        HardwareCounterEpochGate::issue_hardware_token(&dev_hw, &c0, 1, 1, &checkpoint_binding(&cp1))
    };

    // Volatile wipe of S_0 and all temporary stack key material before returning.
    zeroize_secret_state(&mut s0);
    zeroize_secret_state(&mut s_cp);
    seed.zeroize();

    Ok(DeviceState {
        epoch_secret_raw,
        c0,
        epoch_t: 1,
        t_max,
        max_k,
        note_cursor: 1,
        hash_profile,
        current_checkpoint: cp1,
        hw_epoch_token,
        holder_sk_bytes,
    })
}

/// Attach a `c0`-bound `HardwareCounterEpochGate` token (e.g., from Secure Enclave / StrongBox / TPM)
/// to the current epoch state.
pub fn attach_hw_epoch_token(state: &mut DeviceState, token: Vec<u8>) -> Result<(), SdkError> {
    validate_hw_token_shape(&state.current_checkpoint, &token)?;
    state.hw_epoch_token.zeroize();
    state.hw_epoch_token = token;
    Ok(())
}

/// Advance the device state by one forward-secret epoch (`S_t -> S_{t+1}`) strictly from
/// `epoch_secret_raw` (without `S_0`), proving `EpochStepAir`, binding a fresh hardware gate token
/// when supplied, and explicitly volatile-wiping `S_t`.
pub fn advance_epoch_with_hw_gate(
    state: &mut DeviceState,
    hw_signing_key: Option<&SigningKey>,
    pre_issued_hw_token: Option<&[u8]>,
) -> Result<(), SdkError> {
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

    let next_cp = advance_epoch_checkpoint(&mut cp_secret, &state.current_checkpoint)?;
    let next_secret = step_epoch_secret(&prev_secret, next_epoch, &c0_kb);
    if kb8_to_bytes32(&commit_epoch_state(&next_secret, next_epoch, &c0_kb))
        != next_cp.state_commit
    {
        zeroize_secret_state(&mut prev_secret);
        zeroize_secret_state(&mut cp_secret);
        return Err(SdkError::InvalidParam(
            "checkpoint state_commit mismatch after epoch step".to_string(),
        ));
    }

    let next_hw_token = if let Some(tok) = pre_issued_hw_token {
        validate_hw_token_shape(&next_cp, tok)?;
        tok.to_vec()
    } else if let Some(sk) = hw_signing_key {
        HardwareCounterEpochGate::issue_hardware_token(
            sk,
            &state.c0,
            next_epoch as u64,
            next_epoch as u64,
            &checkpoint_binding(&next_cp),
        )
    } else {
        Vec::new()
    };

    // Volatile wipe of previous epoch secrets across stack and struct buffers.
    zeroize_secret_state(&mut prev_secret);
    zeroize_secret_state(&mut cp_secret);
    state.epoch_secret_raw.zeroize();
    state.hw_epoch_token.zeroize();

    state.epoch_secret_raw = kb8_to_u32(&next_secret);
    state.epoch_t = next_epoch;
    state.note_cursor = 1;
    state.current_checkpoint = next_cp;
    state.hw_epoch_token = next_hw_token;
    Ok(())
}

/// Advance the device state by one forward-secret epoch (`S_t -> S_{t+1}`), clearing the prior
/// hardware counter token until the caller provides/delegates an updated `hw_epoch_token`
/// via `advance_epoch_with_hw_gate` or `attach_hw_epoch_token`.
pub fn advance_epoch(state: &mut DeviceState) -> Result<(), SdkError> {
    advance_epoch_with_hw_gate(state, None, None)
}

/// Derive a single-use `O(1)` folded `Plonky3FoldedSpend` (`SpendStepAir` + `EpochCheckpoint`)
/// authorization proof + RFC 9052 tagged `AuthorizationVp` directly from `S_t` (no `S_0` retained),
/// bound to `(aud, route_scope, nonce, channel_binding)` and increment `note_cursor`.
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
    if state.current_checkpoint.c0 != state.c0 || state.current_checkpoint.epoch_t != state.epoch_t
    {
        return Err(SdkError::InvalidParam(
            "current_checkpoint does not match DeviceState c0 / epoch_t".to_string(),
        ));
    }
    validate_hw_token_shape(&state.current_checkpoint, &state.hw_epoch_token)?;

    let note_j = state.note_cursor;
    let c0_kb = bytes32_to_8_kb(&state.c0)
        .ok_or_else(|| SdkError::InvalidParam("invalid c0 bytes in DeviceState".to_string()))?;
    let mut s_t = u32_to_kb8(&state.epoch_secret_raw);
    let expected_commit = kb8_to_bytes32(&commit_epoch_state(&s_t, state.epoch_t, &c0_kb));
    if expected_commit != state.current_checkpoint.state_commit {
        zeroize_secret_state(&mut s_t);
        return Err(SdkError::InvalidParam(
            "epoch_secret_raw does not match current_checkpoint.state_commit".to_string(),
        ));
    }

    let aud_dig = aud_context_digest(aud);
    let nonce_dig = nonce_context_digest(nonce);
    let mut n_tj = derive_note_secret(&s_t, note_j, state.epoch_t, &c0_kb);
    let eta_kb = derive_channel_nullifier_kb(&n_tj, &aud_dig, &nonce_dig, &channel_binding);
    let nullifier = kb8_to_bytes32(&eta_kb);

    let stmt = SpendStepStatement {
        c0: state.c0,
        epoch_state_commit: state.current_checkpoint.state_commit,
        epoch_t: state.epoch_t,
        note_j,
        t_max: state.t_max,
        max_k: state.max_k,
        aud_digest: aud_dig,
        nonce_digest: nonce_dig,
        channel_binding,
        nullifier,
    };
    let spend_proof_res = prove_spend_step(&s_t, note_j, &stmt, state.hash_profile.to_outer_hash());
    zeroize_secret_state(&mut s_t);
    zeroize_secret_state(&mut n_tj);
    let spend_proof = spend_proof_res?;

    let mut spend_proof_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3FoldedSpend {
            checkpoint: state.current_checkpoint.clone(),
            spend_proof,
            note_j,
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
            note_index: note_j as usize,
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
        hw_epoch_token: state.hw_epoch_token.clone(),
    })
}

/// Sign a minted presentation with the device's ML-DSA-65 key. `pq_enrollment_cert` is the
/// certificate returned by the server at enrollment; send the result as the `pq_proof` form field.
pub fn sign_pq_login_proof(
    state: &DeviceState,
    minted: &MintedPresentation,
    pq_enrollment_cert: &[u8],
    aud: &str,
    nonce: &str,
    channel_binding: &[u8; 32],
) -> Result<Vec<u8>, SdkError> {
    if pq_enrollment_cert.len() != PQ_CERT_BYTES {
        return Err(SdkError::InvalidParam(format!(
            "pq_enrollment_cert must be {PQ_CERT_BYTES} bytes, got {}",
            pq_enrollment_cert.len()
        )));
    }
    Ok(build_pq_login_proof(
        &state.holder_pq_signing_key(),
        pq_enrollment_cert,
        PqLoginContext {
            vp_cose: &minted.authorization_vp_cose,
            aud,
            nonce,
            channel_binding,
            hw_epoch_token: &minted.hw_epoch_token,
            epoch_t: Some(minted.leaf_context.epoch_t),
            leaf: Some(&minted.leaf_context),
            base_action_digest: None,
            pqc_profile: &minted.pqc_profile,
            scope: "openid profile",
        },
    ))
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
    build_rfc8693_token_exchange_body_with_hw(
        vp_cose,
        aud,
        nonce,
        channel_binding,
        pqc_profile,
        leaf_ctx,
        None,
    )
}

/// Format an RFC 8693 `application/x-www-form-urlencoded` POST body carrying `AuthorizationVp`
/// and optional `c0`-bound `HardwareCounterEpochGate` attestation token (`hw_epoch_token`).
pub fn build_rfc8693_token_exchange_body_with_hw(
    vp_cose: &[u8],
    aud: &str,
    nonce: &str,
    channel_binding: [u8; 32],
    pqc_profile: &str,
    leaf_ctx: Option<&AddressBlindLeafContext>,
    hw_epoch_token: Option<&[u8]>,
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
    if let Some(tok) = hw_epoch_token {
        if !tok.is_empty() {
            pairs.push(("hw_epoch_token", hex::encode(tok)));
        }
    }
    let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    encode_form_urlencoded(&refs).into_bytes()
}

/// Bind a W3C WebAuthn / FIDO2 assertion (`authData || clientDataHash` scoped to `rp_id`)
/// into a deterministic 32-byte Torn Note channel binding anchor (`cb`) for RFC 8693 exchange.
pub fn derive_fido2_channel_binding(
    rp_id: &str,
    auth_data: &[u8],
    client_data_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"TORN-FIDO2/assertion-cb/v1\0");
    h.update(&(rp_id.len() as u32).to_be_bytes());
    h.update(rp_id.as_bytes());
    h.update(&(auth_data.len() as u32).to_be_bytes());
    h.update(auth_data);
    h.update(client_data_hash);
    *h.finalize().as_bytes()
}
