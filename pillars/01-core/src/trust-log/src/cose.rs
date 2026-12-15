use ciborium::value::Value;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::merkle::{hash_leaf, verify_inclusion, Digest};
use crate::witness::{verify_witness_quorum, Checkpoint, WitnessCosignature, WitnessError, WitnessPolicy};

/// RFC 9052 / 9942 COSE header labels and constants.
pub const COSE_ALG_LABEL: i64 = 1;
pub const COSE_KID_LABEL: i64 = 4;
pub const COSE_ALG_EDDSA: i64 = -8;
pub const COSE_HEADER_VDS: i64 = 395;
pub const COSE_HEADER_VDP: i64 = 396;
pub const VDS_RFC9162_SHA256: i64 = 1;
pub const COSE_SIGN1_TAG: u64 = 18;

#[derive(Debug, Error)]
pub enum CoseError {
    #[error("CBOR encoding or decoding failed: {0}")]
    Cbor(String),
    #[error("malformed COSE_Sign1 structure: {0}")]
    MalformedStructure(String),
    #[error("unsupported or missing COSE protected header ({0})")]
    UnsupportedHeader(String),
    #[error("invalid log signature")]
    InvalidLogSignature,
    #[error("inclusion verification failed: {0}")]
    InclusionFailed(#[from] crate::merkle::MerkleError),
    #[error("witness quorum verification failed: {0}")]
    WitnessFailed(#[from] WitnessError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VdpInclusionProof {
    pub tree_size: usize,
    pub leaf_index: usize,
    pub inclusion_path: Vec<Digest>,
    pub checkpoint: Checkpoint,
    pub witness_cosignatures: Vec<WitnessCosignature>,
}

fn cbor_encode<T: Serialize>(value: &T) -> Result<Vec<u8>, CoseError> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).map_err(|e| CoseError::Cbor(e.to_string()))?;
    Ok(out)
}

fn sig_structure_bytes(protected_bstr: &[u8], detached_payload: &[u8]) -> Result<Vec<u8>, CoseError> {
    let arr = Value::Array(vec![
        Value::Text("Signature1".to_string()),
        Value::Bytes(protected_bstr.to_vec()),
        Value::Bytes(Vec::new()),
        Value::Bytes(detached_payload.to_vec()),
    ]);
    cbor_encode(&arr)
}

/// Issue a tagged RFC 9942 `COSE_Sign1` inclusion receipt:
/// - Protected header: `{ alg (1): EdDSA (-8), kid (4): origin, vds (395): 1 (RFC 9162 SHA-256) }`
/// - Unprotected header: `{ vdp (396): VdpInclusionProof }`
/// - Payload: `null` (detached checkpoint bytes are signed in `Sig_structure`)
pub fn issue_inclusion_receipt(
    log_signing_key: &SigningKey,
    origin: &str,
    vdp: &VdpInclusionProof,
) -> Result<Vec<u8>, CoseError> {
    let protected_map = Value::Map(vec![
        (
            Value::Integer(COSE_ALG_LABEL.into()),
            Value::Integer(COSE_ALG_EDDSA.into()),
        ),
        (
            Value::Integer(COSE_KID_LABEL.into()),
            Value::Bytes(origin.as_bytes().to_vec()),
        ),
        (
            Value::Integer(COSE_HEADER_VDS.into()),
            Value::Integer(VDS_RFC9162_SHA256.into()),
        ),
    ]);
    let protected_bstr = cbor_encode(&protected_map)?;

    let to_be_signed = sig_structure_bytes(&protected_bstr, &vdp.checkpoint.canonical_bytes())?;
    let sig = log_signing_key.sign(&to_be_signed);

    let vdp_bytes = cbor_encode(vdp)?;
    let vdp_value: Value =
        ciborium::de::from_reader(vdp_bytes.as_slice()).map_err(|e| CoseError::Cbor(e.to_string()))?;

    let unprotected_map = Value::Map(vec![(
        Value::Integer(COSE_HEADER_VDP.into()),
        vdp_value,
    )]);

    let cose_sign1 = Value::Array(vec![
        Value::Bytes(protected_bstr),
        unprotected_map,
        Value::Null,
        Value::Bytes(sig.to_bytes().to_vec()),
    ]);

    cbor_encode(&Value::Tag(COSE_SIGN1_TAG, Box::new(cose_sign1)))
}

fn find_map_entry<'a>(entries: &'a [(Value, Value)], target: i64) -> Option<&'a Value> {
    for (k, v) in entries {
        if let Value::Integer(int) = k {
            if i128::from(*int) == i128::from(target) {
                return Some(v);
            }
        }
    }
    None
}

/// Decode and cryptographically verify an RFC 9942 `COSE_Sign1` Transparency Receipt:
/// 1. Validate COSE_Sign1 tag (18), protected `alg=-8` and `vds=395->1` headers.
/// 2. Extract `vdp` (label `396`), check `vdp.tree_size == vdp.checkpoint.tree_size`.
/// 3. Verify Ed25519 log signature over `Sig_structure` binding the protected header and checkpoint.
/// 4. Verify `LogCRHF` Merkle inclusion of `hash_leaf(statement_bytes)` in `checkpoint.root_hash`.
/// 5. Enforce `2k > n + f` witness quorum & freshness policy against `now_ms`.
pub fn verify_inclusion_receipt(
    receipt_cbor: &[u8],
    statement_bytes: &[u8],
    expected_origin: &str,
    log_public_key: &[u8; 32],
    witness_policy: &WitnessPolicy,
    now_ms: u64,
) -> Result<VdpInclusionProof, CoseError> {
    let top: Value = ciborium::de::from_reader(receipt_cbor)
        .map_err(|e| CoseError::Cbor(e.to_string()))?;

    let inner = match top {
        Value::Tag(COSE_SIGN1_TAG, boxed) => *boxed,
        other @ Value::Array(_) => other,
        _ => {
            return Err(CoseError::MalformedStructure(
                "expected COSE_Sign1 tag 18 or array".to_string(),
            ))
        }
    };

    let items = match inner {
        Value::Array(arr) if arr.len() == 4 => arr,
        _ => {
            return Err(CoseError::MalformedStructure(
                "COSE_Sign1 must have 4 elements".to_string(),
            ))
        }
    };

    let protected_bstr = match &items[0] {
        Value::Bytes(b) => b.as_slice(),
        _ => {
            return Err(CoseError::MalformedStructure(
                "protected header must be bstr".to_string(),
            ))
        }
    };
    let unprotected_map = match &items[1] {
        Value::Map(m) => m,
        _ => {
            return Err(CoseError::MalformedStructure(
                "unprotected header must be map".to_string(),
            ))
        }
    };
    if !matches!(items[2], Value::Null) {
        return Err(CoseError::MalformedStructure(
            "detached COSE receipt payload must be null".to_string(),
        ));
    }
    let sig_bytes = match &items[3] {
        Value::Bytes(b) => b.as_slice(),
        _ => {
            return Err(CoseError::MalformedStructure(
                "signature must be bstr".to_string(),
            ))
        }
    };

    let protected_val: Value = ciborium::de::from_reader(protected_bstr)
        .map_err(|e| CoseError::Cbor(e.to_string()))?;
    let protected_entries = match &protected_val {
        Value::Map(m) => m,
        _ => {
            return Err(CoseError::UnsupportedHeader(
                "protected header must decode to CBOR map".to_string(),
            ))
        }
    };

    match find_map_entry(protected_entries, COSE_ALG_LABEL) {
        Some(Value::Integer(a)) if i128::from(*a) == i128::from(COSE_ALG_EDDSA) => {}
        _ => {
            return Err(CoseError::UnsupportedHeader(
                "missing or invalid COSE alg (expected EdDSA -8)".to_string(),
            ))
        }
    }
    match find_map_entry(protected_entries, COSE_HEADER_VDS) {
        Some(Value::Integer(v)) if i128::from(*v) == i128::from(VDS_RFC9162_SHA256) => {}
        _ => {
            return Err(CoseError::UnsupportedHeader(
                "missing or invalid COSE vds header 395 (expected RFC 9162 SHA-256 = 1)".to_string(),
            ))
        }
    }
    match find_map_entry(protected_entries, COSE_KID_LABEL) {
        Some(Value::Bytes(kid)) if kid.as_slice() == expected_origin.as_bytes() => {}
        _ => {
            return Err(CoseError::UnsupportedHeader(
                "COSE kid does not match expected TrustLog origin".to_string(),
            ))
        }
    }

    let vdp_val = find_map_entry(unprotected_map, COSE_HEADER_VDP).ok_or_else(|| {
        CoseError::UnsupportedHeader("missing unprotected COSE vdp header 396".to_string())
    })?;
    let vdp_raw = cbor_encode(vdp_val)?;
    let vdp: VdpInclusionProof = ciborium::de::from_reader(vdp_raw.as_slice())
        .map_err(|e| CoseError::Cbor(e.to_string()))?;

    if vdp.checkpoint.origin != expected_origin || vdp.tree_size != vdp.checkpoint.tree_size {
        return Err(CoseError::MalformedStructure(
            "vdp tree_size or origin mismatch with checkpoint".to_string(),
        ));
    }

    let log_vk = VerifyingKey::from_bytes(log_public_key).map_err(|_| CoseError::InvalidLogSignature)?;
    let log_sig = Signature::from_slice(sig_bytes).map_err(|_| CoseError::InvalidLogSignature)?;
    let tbs = sig_structure_bytes(protected_bstr, &vdp.checkpoint.canonical_bytes())?;
    log_vk
        .verify(&tbs, &log_sig)
        .map_err(|_| CoseError::InvalidLogSignature)?;

    let leaf_hash = hash_leaf(statement_bytes);
    verify_inclusion(
        &leaf_hash,
        vdp.leaf_index,
        vdp.checkpoint.tree_size,
        &vdp.inclusion_path,
        &vdp.checkpoint.root_hash,
    )?;

    verify_witness_quorum(
        &vdp.checkpoint,
        &vdp.witness_cosignatures,
        witness_policy,
        now_ms,
    )?;

    Ok(vdp)
}
