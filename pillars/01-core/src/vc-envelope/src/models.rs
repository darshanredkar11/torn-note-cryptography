use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use torn_note_trust_log::merkle::Digest;

pub const VCDM2_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
pub const VC_TYPE_BASE: &str = "VerifiableCredential";
pub const VC_TYPE_DELEGATION: &str = "TornNoteDelegationCredential";
pub const VC_TYPE_BATCH_MANIFEST: &str = "TornNoteBatchManifestCredential";
pub const VP_TYPE_BASE: &str = "VerifiablePresentation";
pub const VP_TYPE_AUTHORIZATION: &str = "TornNoteAuthorizationPresentation";
pub const EVIDENCE_TYPE_TRANSPARENCY_RECEIPT: &str = "TransparencyLogReceipt";

pub const VC_COSE_CONTENT_TYPE: &str = "application/vc+cose";
pub const VP_COSE_CONTENT_TYPE: &str = "application/vp+cose";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransparencyLogEvidence {
    #[serde(rename = "type")]
    pub kind: String,
    pub origin: String,
    pub receipt_cbor: Vec<u8>,
    pub statement_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegationSubjectClaims {
    pub cert_id: String,
    pub delegate_id: String,
    pub delegate_pk: [u8; 32],
    pub max_note_count: u64,
    pub max_batches: u64,
    pub scope: String,
    pub revocation_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegationVcPayload {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub kinds: Vec<String>,
    pub issuer: String,
    pub valid_from: u64,
    pub valid_until: u64,
    pub credential_subject: DelegationSubjectClaims,
    pub evidence: Vec<TransparencyLogEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchManifestSubjectClaims {
    pub batch_id: String,
    pub batch_seq: u64,
    pub merkle_root: Digest,
    pub note_count: u64,
    pub delegation_cert_id: String,
    pub delegate_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_pk: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchManifestVcPayload {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub kinds: Vec<String>,
    pub issuer: String,
    pub valid_from: u64,
    pub valid_until: u64,
    pub credential_subject: BatchManifestSubjectClaims,
    pub evidence: Vec<TransparencyLogEvidence>,
}

/// Serialized Torn Note leaf preimage + spend proof payload inside `InnerTornNoteProof.spend_proof`.
/// Supports strict Track 1 `CoreV1` leaf hashing (`0x00 || encodeTuple(["TORN-NOTE/leaf/v1", id, pubA, pubB])`)
/// with optional Ed25519 spend signatures over `tx_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreSpendProof {
    pub note_id: Vec<u8>,
    pub pub_a_spki: Vec<u8>,
    pub pub_b_spki: Vec<u8>,
    pub master_sig: Option<Vec<u8>>,
    pub a_sig: Option<Vec<u8>>,
    pub b_sig: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InnerTornNoteProof {
    pub tx_digest: [u8; 32],
    pub batch_id: String,
    pub note_index: usize,
    pub merkle_proof: Vec<Digest>,
    pub nullifier: [u8; 32],
    pub spend_proof: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationVpPayload {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub kinds: Vec<String>,
    pub holder: String,
    pub nonce: String,
    pub aud: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_binding: Option<[u8; 32]>,
    pub verifiable_credential: Vec<Vec<u8>>,
    pub torn_note_authorization: InnerTornNoteProof,
}

const AITM_TX_BIND_DOMAIN: &[u8] = b"TORN-NOTE/aitm-tx-bind/v2\0";
const AITM_ETA_BIND_DOMAIN: &[u8] = b"TORN-NOTE/aitm-eta-bind/v2\0";
const V3_AUD_DIGEST_DOMAIN: &[u8] = b"TORN-NOTE/v3/aud-digest\0";
const V3_NONCE_DIGEST_DOMAIN: &[u8] = b"TORN-NOTE/v3/nonce-digest\0";

/// Domain-separated 32-byte digest of relying-party audience `aud` for v0.3 Plonky3 AIR absorption.
pub fn aud_context_digest(aud: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(V3_AUD_DIGEST_DOMAIN);
    h.update(&(aud.len() as u32).to_be_bytes());
    h.update(aud.as_bytes());
    h.finalize().into()
}

/// Domain-separated 32-byte digest of challenge `nonce` for v0.3 Plonky3 AIR absorption.
pub fn nonce_context_digest(nonce: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(V3_NONCE_DIGEST_DOMAIN);
    h.update(&(nonce.len() as u32).to_be_bytes());
    h.update(nonce.as_bytes());
    h.finalize().into()
}

/// Derive a channel- and RP-bound transaction digest committing canonically to
/// `(aud, nonce, channel_binding, base_action_digest)`.
/// Any 1-bit mutation in `aud`, `nonce`, or TLS/hybrid channel binding invalidates signatures & STARK proofs.
pub fn derive_channel_bound_tx_digest(
    base_action_digest: &[u8; 32],
    aud: &str,
    nonce: &str,
    channel_binding: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(AITM_TX_BIND_DOMAIN);
    let mut tuple = Vec::new();
    push_len_prefixed(&mut tuple, aud.as_bytes());
    push_len_prefixed(&mut tuple, nonce.as_bytes());
    push_len_prefixed(&mut tuple, channel_binding);
    push_len_prefixed(&mut tuple, base_action_digest);
    h.update(&tuple);
    h.finalize().into()
}

/// Derive a channel- and RP-scoped nullifier binding `(aud, nonce, channel_binding, base_nullifier)`.
/// Prevents AiTM proxy replay and guarantees 1-bit context avalanche on the nullifier itself.
pub fn derive_channel_bound_nullifier(
    base_nullifier: &[u8; 32],
    aud: &str,
    nonce: &str,
    channel_binding: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(AITM_ETA_BIND_DOMAIN);
    let mut tuple = Vec::new();
    push_len_prefixed(&mut tuple, aud.as_bytes());
    push_len_prefixed(&mut tuple, nonce.as_bytes());
    push_len_prefixed(&mut tuple, channel_binding);
    push_len_prefixed(&mut tuple, base_nullifier);
    h.update(&tuple);
    h.finalize().into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedPresentationSummary {
    pub holder: String,
    pub root_issuer: String,
    pub delegate_issuer: String,
    pub delegation_cert_id: String,
    pub batch_id: String,
    pub batch_seq: u64,
    pub note_count: u64,
    pub note_index: usize,
    pub nullifier: [u8; 32],
    pub tx_digest: [u8; 32],
    pub shard_id: u32,
}

/// Track 1 `CoreV1` `expectedDepth(noteCount) = ceil(log2(noteCount))` (`0` for `1`).
pub fn expected_depth(note_count: u64) -> Option<usize> {
    if note_count < 1 {
        return None;
    }
    let mut depth = 0usize;
    let mut capacity = 1u64;
    while capacity < note_count {
        capacity = capacity.saturating_mul(2);
        depth += 1;
    }
    Some(depth)
}

fn push_len_prefixed(out: &mut Vec<u8>, part: &[u8]) {
    let len = u32::try_from(part.len()).expect("tuple item fits u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(part);
}

/// Track 1 `CoreV1` domain-separated leaf hash:
/// `SHA-256(0x00 || encodeTuple(["TORN-NOTE/leaf/v1", note_id, pub_a, pub_b]))`.
pub fn hash_core_leaf(note_id: &[u8], pub_a: &[u8], pub_b: &[u8]) -> Digest {
    let mut tuple = Vec::new();
    push_len_prefixed(&mut tuple, b"TORN-NOTE/leaf/v1");
    push_len_prefixed(&mut tuple, note_id);
    push_len_prefixed(&mut tuple, pub_a);
    push_len_prefixed(&mut tuple, pub_b);

    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(&tuple);
    hasher.finalize().into()
}

/// Track 1 `CoreV1` internal node hash: `SHA-256(0x01 || left || right)`.
pub fn hash_core_node(left: &Digest, right: &Digest) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Track 1 strict Merkle verifier enforcing `note_count >= 1`, `note_index < note_count`,
/// `proof.len() == expected_depth(note_count)`, and `(note_index >> proof.len()) == 0`.
pub fn verify_core_merkle_strict(
    leaf_hash: &Digest,
    proof: &[Digest],
    expected_root: &Digest,
    note_count: u64,
    note_index: usize,
) -> bool {
    let Some(depth) = expected_depth(note_count) else {
        return false;
    };
    if (note_index as u64) >= note_count || proof.len() != depth {
        return false;
    }
    if depth < usize::BITS as usize && (note_index >> depth) != 0 {
        return false;
    }

    let mut cur = *leaf_hash;
    let mut idx = note_index;
    for sibling in proof {
        cur = if (idx & 1) == 0 {
            hash_core_node(&cur, sibling)
        } else {
            hash_core_node(sibling, &cur)
        };
        idx >>= 1;
    }
    &cur == expected_root
}
