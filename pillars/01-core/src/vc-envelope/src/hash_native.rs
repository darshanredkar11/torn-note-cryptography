use coset::{iana, CoseSign1, CoseSign1Builder, HeaderBuilder, TaggedCborSerializable};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::shard::SpendReceipt;
use torn_note_trust_log::witness::WitnessPolicy;

use crate::cose_vcdm::{
    check_revocation_view_for_anchor, enforce_decoy_and_commit, AuthoritativeDecoyPolicy,
    EpochCheck, RevocationView, VcError, VerifiedNoteCoords, VerifiedVcAnchor,
};
use crate::did::ed25519_pk_to_did_key;
use crate::models::{
    aud_context_digest, derive_channel_bound_tx_digest, nonce_context_digest,
    VerifiedPresentationSummary,
};

const HN_SALT_DOMAIN: &[u8] = b"TORN-HN/salt/v1\0";
const HN_SECRET_DOMAIN: &[u8] = b"TORN-HN/secret/v1\0";
const HN_LEAF_DOMAIN: &[u8] = b"TORN-HN/leaf/v1\0";
const HN_PAIR_DOMAIN: &[u8] = b"TORN-HN/pair/v1\0";
const HN_EMPTY_LEAF_DOMAIN: &[u8] = b"TORN-HN/empty-leaf/v1\0";
const HN_ETA_DOMAIN: &[u8] = b"TORN-HN/eta/v1\0";
const HN_ACTION_DOMAIN: &[u8] = b"TORN-HN/action/v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashNativeBatch {
    pub c0: [u8; 32],
    pub salt: [u8; 16],
    pub t_max: u32,
    pub max_k: u32,
    leaf_secrets: Vec<[u8; 32]>,
    tree_levels: Vec<Vec<[u8; 32]>>,
}

/// Compact Hash-Native Default Profile capability proof (`~200–350 B` CBOR, zero elliptic curves,
/// microsecond prove/verify) pairing a leaf secret preimage with its strict binary Merkle path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashNativeSpendProof {
    pub epoch_t: u32,
    pub note_j: u32,
    pub t_max: u32,
    pub max_k: u32,
    pub salt: [u8; 16],
    pub leaf_secret: [u8; 32],
    pub merkle_path: Vec<[u8; 32]>,
}

fn hash_empty_leaf() -> [u8; 32] {
    *blake3::hash(HN_EMPTY_LEAF_DOMAIN).as_bytes()
}

fn hash_leaf(salt: &[u8; 16], t_max: u32, max_k: u32, note_j: u32, leaf_secret: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(HN_LEAF_DOMAIN);
    h.update(salt);
    h.update(&t_max.to_be_bytes());
    h.update(&max_k.to_be_bytes());
    h.update(&note_j.to_be_bytes());
    h.update(leaf_secret);
    *h.finalize().as_bytes()
}

fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(HN_PAIR_DOMAIN);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn derive_hash_native_action_digest(
    aud: &str,
    nonce: &str,
    tool_or_scope: &str,
    payload: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let mut h_aud = blake3::Hasher::new();
    h_aud.update(HN_ACTION_DOMAIN);
    h_aud.update(&(aud.len() as u32).to_be_bytes());
    h_aud.update(aud.as_bytes());
    h_aud.update(&(tool_or_scope.len() as u32).to_be_bytes());
    h_aud.update(tool_or_scope.as_bytes());
    let aud_dig = *h_aud.finalize().as_bytes();

    let mut h_non = blake3::Hasher::new();
    h_non.update(HN_ACTION_DOMAIN);
    h_non.update(&(nonce.len() as u32).to_be_bytes());
    h_non.update(nonce.as_bytes());
    h_non.update(&(payload.len() as u32).to_be_bytes());
    h_non.update(payload);
    let nonce_dig = *h_non.finalize().as_bytes();

    (aud_dig, nonce_dig)
}

pub fn derive_hash_native_nullifier(
    leaf_secret: &[u8; 32],
    aud_digest: &[u8; 32],
    nonce_digest: &[u8; 32],
    channel_binding: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(HN_ETA_DOMAIN);
    h.update(leaf_secret);
    h.update(aud_digest);
    h.update(nonce_digest);
    h.update(channel_binding);
    *h.finalize().as_bytes()
}

/// Derive canonical context digests matching `verify_and_spend_vp_oauth_hardened`.
pub fn derive_oauth_hash_native_nullifier(
    leaf_secret: &[u8; 32],
    aud: &str,
    nonce: &str,
    channel_binding: &[u8; 32],
) -> [u8; 32] {
    let aud_dig = aud_context_digest(aud);
    let nonce_dig = nonce_context_digest(nonce);
    derive_hash_native_nullifier(leaf_secret, &aud_dig, &nonce_dig, channel_binding)
}

/// Enroll a compact Hash-Native batch (`max_k` single-use leaf secrets committed into `c0`).
pub fn enroll_hash_native_batch(
    root_seed: [u8; 32],
    t_max: u32,
    max_k: u32,
) -> Result<HashNativeBatch, VcError> {
    if t_max == 0 || max_k == 0 || max_k > 4096 {
        return Err(VcError::InvalidInnerProof(
            "t_max must be >= 1 and 1 <= max_k <= 4096".to_string(),
        ));
    }
    let mut salt_h = blake3::Hasher::new();
    salt_h.update(HN_SALT_DOMAIN);
    salt_h.update(&root_seed);
    salt_h.update(&t_max.to_be_bytes());
    salt_h.update(&max_k.to_be_bytes());
    let salt: [u8; 16] = salt_h.finalize().as_bytes()[..16].try_into().unwrap();

    let pow2_size = (max_k as usize).next_power_of_two();
    let empty = hash_empty_leaf();
    let mut leaf_secrets = Vec::with_capacity(max_k as usize);
    let mut leaves = Vec::with_capacity(pow2_size);
    for idx in 0..(max_k as usize) {
        let note_j = (idx + 1) as u32;
        let mut sh = blake3::Hasher::new();
        sh.update(HN_SECRET_DOMAIN);
        sh.update(&root_seed);
        sh.update(&salt);
        sh.update(&note_j.to_be_bytes());
        let sec = *sh.finalize().as_bytes();
        leaves.push(hash_leaf(&salt, t_max, max_k, note_j, &sec));
        leaf_secrets.push(sec);
    }
    while leaves.len() < pow2_size {
        leaves.push(empty);
    }

    let mut tree_levels = Vec::new();
    tree_levels.push(leaves);
    while tree_levels.last().unwrap().len() > 1 {
        let prev = tree_levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for chunk in prev.chunks_exact(2) {
            next.push(hash_pair(&chunk[0], &chunk[1]));
        }
        tree_levels.push(next);
    }
    let c0 = tree_levels.last().unwrap()[0];

    Ok(HashNativeBatch {
        c0,
        salt,
        t_max,
        max_k,
        leaf_secrets,
        tree_levels,
    })
}

/// Produce a Hash-Native spend proof (`~200–350 B` CBOR) in microseconds.
pub fn prove_hash_native_spend(
    batch: &HashNativeBatch,
    epoch_t: u32,
    note_j: u32,
    aud_digest: &[u8; 32],
    nonce_digest: &[u8; 32],
    channel_binding: &[u8; 32],
) -> Result<(HashNativeSpendProof, [u8; 32]), VcError> {
    if epoch_t == 0 || epoch_t > batch.t_max {
        return Err(VcError::InvalidInnerProof(format!(
            "epoch_t {epoch_t} out of [1, {}]",
            batch.t_max
        )));
    }
    if note_j == 0 || note_j > batch.max_k {
        return Err(VcError::InvalidInnerProof(format!(
            "note_j {note_j} out of [1, {}]",
            batch.max_k
        )));
    }
    let idx0 = (note_j - 1) as usize;
    let leaf_secret = batch.leaf_secrets[idx0];
    let mut path = Vec::with_capacity(batch.tree_levels.len().saturating_sub(1));
    let mut cursor = idx0;
    for level in &batch.tree_levels[..batch.tree_levels.len().saturating_sub(1)] {
        let sibling_idx = cursor ^ 1;
        path.push(level[sibling_idx]);
        cursor >>= 1;
    }
    let eta = derive_hash_native_nullifier(&leaf_secret, aud_digest, nonce_digest, channel_binding);
    Ok((
        HashNativeSpendProof {
            epoch_t,
            note_j,
            t_max: batch.t_max,
            max_k: batch.max_k,
            salt: batch.salt,
            leaf_secret,
            merkle_path: path,
        },
        eta,
    ))
}

/// Verify a Hash-Native spend proof in microseconds against root `c0` and AiTM context digests.
pub fn verify_hash_native_spend(
    proof: &HashNativeSpendProof,
    expected_c0: &[u8; 32],
    aud_digest: &[u8; 32],
    nonce_digest: &[u8; 32],
    channel_binding: &[u8; 32],
    expected_nullifier: &[u8; 32],
) -> Result<(), VcError> {
    if proof.t_max == 0 || proof.max_k == 0 || proof.max_k > 4096 {
        return Err(VcError::InvalidInnerProof(
            "invalid HashNative batch quota".to_string(),
        ));
    }
    if proof.epoch_t == 0 || proof.epoch_t > proof.t_max {
        return Err(VcError::InvalidInnerProof(format!(
            "HashNative epoch_t {} out of [1, {}]",
            proof.epoch_t, proof.t_max
        )));
    }
    if proof.note_j == 0 || proof.note_j > proof.max_k {
        return Err(VcError::InvalidInnerProof(format!(
            "HashNative note_j {} out of [1, {}]",
            proof.note_j, proof.max_k
        )));
    }
    let expected_depth = (proof.max_k as usize).next_power_of_two().trailing_zeros() as usize;
    if proof.merkle_path.len() != expected_depth {
        return Err(VcError::InvalidInnerProof(format!(
            "HashNative merkle_path depth {} mismatch (expected {expected_depth})",
            proof.merkle_path.len()
        )));
    }

    let mut acc = hash_leaf(
        &proof.salt,
        proof.t_max,
        proof.max_k,
        proof.note_j,
        &proof.leaf_secret,
    );
    let mut cursor = (proof.note_j - 1) as usize;
    for sib in &proof.merkle_path {
        if cursor & 1 == 0 {
            acc = hash_pair(&acc, sib);
        } else {
            acc = hash_pair(sib, &acc);
        }
        cursor >>= 1;
    }
    if !ct_eq_32(&acc, expected_c0) {
        return Err(VcError::InvalidInnerProof(
            "HashNative Merkle root commitment mismatch".to_string(),
        ));
    }

    let computed_eta =
        derive_hash_native_nullifier(&proof.leaf_secret, aud_digest, nonce_digest, channel_binding);
    if !ct_eq_32(&computed_eta, expected_nullifier) {
        return Err(VcError::InvalidInnerProof(
            "HashNative nullifier does not match channel context".to_string(),
        ));
    }
    Ok(())
}

pub const HASH_NATIVE_CAPABILITY_CONTENT_TYPE: &str = "application/torn-hn+cose";
const HN_CAP_MAGIC: &[u8; 6] = b"TNHN1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
struct HashNativeCapabilityFrame {
    epoch_t: u32,
    note_j: u32,
    t_max: u32,
    max_k: u32,
    salt: [u8; 16],
    leaf_secret: [u8; 32],
    c0: [u8; 32],
    channel_binding: [u8; 32],
    tx_digest: [u8; 32],
    nullifier: [u8; 32],
    merkle_path: Vec<[u8; 32]>,
    batch_id: String,
    aud: String,
    nonce: String,
}

fn push_len_str(buf: &mut Vec<u8>, s: &str) -> Result<(), VcError> {
    let len = u16::try_from(s.len())
        .map_err(|_| VcError::InvalidInnerProof("string field exceeds u16 wire bound".into()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn take_bytes<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], VcError> {
    if cursor.len() < len {
        return Err(VcError::InvalidInnerProof(
            "truncated HashNative capability frame".to_string(),
        ));
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn take_32(cursor: &mut &[u8]) -> Result<[u8; 32], VcError> {
    let s = take_bytes(cursor, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(s);
    Ok(out)
}

fn take_u32(cursor: &mut &[u8]) -> Result<u32, VcError> {
    let s = take_bytes(cursor, 4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn take_len_str(cursor: &mut &[u8]) -> Result<String, VcError> {
    let len_bytes = take_bytes(cursor, 2)?;
    let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    let raw = take_bytes(cursor, len)?;
    std::str::from_utf8(raw)
        .map(|s| s.to_string())
        .map_err(|_| VcError::InvalidInnerProof("invalid UTF-8 in HashNative capability".into()))
}

impl HashNativeCapabilityFrame {
    fn encode(&self) -> Result<Vec<u8>, VcError> {
        let depth = u8::try_from(self.merkle_path.len())
            .map_err(|_| VcError::InvalidInnerProof("merkle_path too deep".to_string()))?;
        let mut out = Vec::with_capacity(
            177 + self.merkle_path.len() * 32 + self.batch_id.len() + self.aud.len() + self.nonce.len() + 6,
        );
        out.extend_from_slice(HN_CAP_MAGIC);
        out.extend_from_slice(&self.epoch_t.to_be_bytes());
        out.extend_from_slice(&self.note_j.to_be_bytes());
        out.extend_from_slice(&self.t_max.to_be_bytes());
        out.extend_from_slice(&self.max_k.to_be_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.leaf_secret);
        out.extend_from_slice(&self.c0);
        out.extend_from_slice(&self.channel_binding);
        out.extend_from_slice(&self.tx_digest);
        out.extend_from_slice(&self.nullifier);
        out.push(depth);
        for node in &self.merkle_path {
            out.extend_from_slice(node);
        }
        push_len_str(&mut out, &self.batch_id)?;
        push_len_str(&mut out, &self.aud)?;
        push_len_str(&mut out, &self.nonce)?;
        Ok(out)
    }

    fn decode(raw: &[u8]) -> Result<Self, VcError> {
        let mut cur = raw;
        let magic = take_bytes(&mut cur, 6)?;
        if magic != HN_CAP_MAGIC {
            return Err(VcError::InvalidInnerProof(
                "invalid HashNative capability magic".to_string(),
            ));
        }
        let epoch_t = take_u32(&mut cur)?;
        let note_j = take_u32(&mut cur)?;
        let t_max = take_u32(&mut cur)?;
        let max_k = take_u32(&mut cur)?;
        let salt_slice = take_bytes(&mut cur, 16)?;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(salt_slice);
        let leaf_secret = take_32(&mut cur)?;
        let c0 = take_32(&mut cur)?;
        let channel_binding = take_32(&mut cur)?;
        let tx_digest = take_32(&mut cur)?;
        let nullifier = take_32(&mut cur)?;
        let depth = take_bytes(&mut cur, 1)?[0] as usize;
        if depth > 16 {
            return Err(VcError::InvalidInnerProof(
                "HashNative merkle_path exceeds max depth".to_string(),
            ));
        }
        let mut merkle_path = Vec::with_capacity(depth);
        for _ in 0..depth {
            merkle_path.push(take_32(&mut cur)?);
        }
        let batch_id = take_len_str(&mut cur)?;
        let aud = take_len_str(&mut cur)?;
        let nonce = take_len_str(&mut cur)?;
        if !cur.is_empty() {
            return Err(VcError::InvalidInnerProof(
                "trailing bytes in HashNative capability frame".to_string(),
            ));
        }
        Ok(Self {
            epoch_t,
            note_j,
            t_max,
            max_k,
            salt,
            leaf_secret,
            c0,
            channel_binding,
            tx_digest,
            nullifier,
            merkle_path,
            batch_id,
            aud,
            nonce,
        })
    }
}

/// Issue a compact (`~0.5–1.2 KB`) COSE_Sign1 Hash-Native capability token bound to `(aud, nonce, channel_binding, tx_digest)`.
#[allow(clippy::too_many_arguments)]
pub fn issue_hash_native_capability_token(
    holder_signing_key: &SigningKey,
    nonce: impl Into<String>,
    aud: impl Into<String>,
    channel_binding: [u8; 32],
    tx_digest: [u8; 32],
    batch_id: impl Into<String>,
    c0: [u8; 32],
    nullifier: [u8; 32],
    spend: &HashNativeSpendProof,
) -> Result<Vec<u8>, VcError> {
    let holder_pk = holder_signing_key.verifying_key().to_bytes();
    let holder_did = ed25519_pk_to_did_key(&holder_pk);
    let frame = HashNativeCapabilityFrame {
        epoch_t: spend.epoch_t,
        note_j: spend.note_j,
        t_max: spend.t_max,
        max_k: spend.max_k,
        salt: spend.salt,
        leaf_secret: spend.leaf_secret,
        c0,
        channel_binding,
        tx_digest,
        nullifier,
        merkle_path: spend.merkle_path.clone(),
        batch_id: batch_id.into(),
        aud: aud.into(),
        nonce: nonce.into(),
    };
    let payload_bytes = frame.encode()?;
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::EdDSA)
        .key_id(holder_did.into_bytes())
        .content_type(HASH_NATIVE_CAPABILITY_CONTENT_TYPE.to_string())
        .build();
    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(payload_bytes)
        .create_signature(b"", |tbs| holder_signing_key.sign(tbs).to_bytes().to_vec())
        .build();
    sign1
        .to_tagged_vec()
        .map_err(|e| VcError::Cose(e.to_string()))
}

/// Verify and single-spend a compact Hash-Native capability token against a previously verified `VerifiedVcAnchor`.
/// Enforces Ed25519 holder PoP, `RevocationView`, AiTM context `(aud, nonce, channel_binding)`,
/// `SurgicalDecoyTable` in `[t - Δ, t + Δ]` without client hints, and `NullifierRegistry` replay blocking.
#[allow(clippy::too_many_arguments)]
pub fn verify_and_spend_hash_native_capability(
    cap_cose: &[u8],
    anchor: &VerifiedVcAnchor,
    expected_nonce: &str,
    expected_aud: &str,
    expected_channel_binding: &[u8; 32],
    base_action_digest: &[u8; 32],
    epoch_check: Option<EpochCheck<'_>>,
    trusted_root_pk: &[u8; 32],
    trusted_log_pk: &[u8; 32],
    trusted_log_origin: &str,
    witness_policy: &WitnessPolicy,
    revocation_view: &RevocationView,
    registry: &mut NullifierRegistry,
    now_ms: u64,
    decoy_policy: Option<AuthoritativeDecoyPolicy<'_>>,
) -> Result<(SpendReceipt, VerifiedPresentationSummary), VcError> {
    if let Some((note_epoch, win, gate)) = &epoch_check {
        win.validate(*note_epoch, 0)?;
        if let Some((g, tok)) = gate {
            g.authorize_epoch(*note_epoch, win, *tok)?;
        }
    }

    let sign1 = CoseSign1::from_tagged_slice(cap_cose).map_err(|e| VcError::Cose(e.to_string()))?;
    let alg = sign1
        .protected
        .header
        .alg
        .as_ref()
        .ok_or_else(|| VcError::InvalidSignature("missing COSE alg".to_string()))?;
    if *alg != coset::RegisteredLabelWithPrivate::Assigned(iana::Algorithm::EdDSA) {
        return Err(VcError::InvalidSignature(
            "expected COSE algorithm EdDSA (-8)".to_string(),
        ));
    }
    let cty = sign1
        .protected
        .header
        .content_type
        .as_ref()
        .ok_or_else(|| VcError::InvalidSchema("missing COSE content_type".to_string()))?;
    if *cty != coset::ContentType::Text(HASH_NATIVE_CAPABILITY_CONTENT_TYPE.to_string()) {
        return Err(VcError::InvalidSchema(format!(
            "unexpected content_type: expected {HASH_NATIVE_CAPABILITY_CONTENT_TYPE}"
        )));
    }
    let kid_str = std::str::from_utf8(&sign1.protected.header.key_id)
        .map_err(|_| VcError::InvalidSignature("COSE kid must be UTF-8".to_string()))?;
    if kid_str != anchor.holder_did {
        return Err(VcError::BrokenKeyChain(
            "HashNative capability kid does not match anchored holder".to_string(),
        ));
    }
    let vk = VerifyingKey::from_bytes(&anchor.holder_pk)
        .map_err(|_| VcError::InvalidSignature("invalid anchored holder key".to_string()))?;
    sign1.verify_signature(b"", |sig_bytes, tbs| {
        let sig = Signature::from_slice(sig_bytes)
            .map_err(|_| VcError::InvalidSignature("malformed Ed25519 signature".to_string()))?;
        vk.verify(tbs, &sig)
            .map_err(|_| VcError::InvalidSignature("Ed25519 verification failed".to_string()))
    })?;

    let payload_bytes = sign1
        .payload
        .as_deref()
        .ok_or_else(|| VcError::InvalidSchema("missing COSE payload".to_string()))?;
    let frame = HashNativeCapabilityFrame::decode(payload_bytes)?;
    if frame.nonce != expected_nonce {
        return Err(VcError::ChallengeMismatch(format!(
            "nonce mismatch: expected '{expected_nonce}', got '{}'",
            frame.nonce
        )));
    }
    if frame.aud != expected_aud {
        return Err(VcError::ChallengeMismatch(format!(
            "aud mismatch: expected '{expected_aud}', got '{}'",
            frame.aud
        )));
    }
    if !ct_eq_32(&frame.channel_binding, expected_channel_binding) {
        return Err(VcError::ChallengeMismatch(
            "channel_binding token mismatch (possible AiTM relay)".to_string(),
        ));
    }
    let expected_tx = derive_channel_bound_tx_digest(
        base_action_digest,
        expected_aud,
        expected_nonce,
        expected_channel_binding,
    );
    if !ct_eq_32(&frame.tx_digest, &expected_tx) {
        return Err(VcError::InvalidInnerProof(
            "HashNative tx_digest does not bind (aud, nonce, channel_binding)".to_string(),
        ));
    }
    if frame.batch_id != anchor.batch_id || !ct_eq_32(&frame.c0, &anchor.merkle_root) {
        return Err(VcError::BrokenKeyChain(
            "HashNative capability batch_id or C_0 diverges from anchored BatchManifestVc".to_string(),
        ));
    }
    if frame.max_k as u64 > anchor.note_count || frame.max_k as u64 > anchor.max_note_count {
        return Err(VcError::InvalidInnerProof(
            "HashNative max_k exceeds anchored DelegationVc/BatchManifestVc quota".to_string(),
        ));
    }

    check_revocation_view_for_anchor(
        &anchor.merkle_root,
        anchor.revocation_epoch,
        &anchor.delegation_cert_id,
        &anchor.delegate_id,
        &anchor.batch_id,
        trusted_root_pk,
        trusted_log_pk,
        trusted_log_origin,
        witness_policy,
        revocation_view,
        now_ms,
    )?;

    if let Some((note_epoch, _, _)) = &epoch_check {
        if *note_epoch != frame.epoch_t as u64 {
            return Err(VcError::InvalidInnerProof(format!(
                "HashNative epoch_t {} mismatch against EpochWindow {note_epoch}",
                frame.epoch_t
            )));
        }
    }

    let spend = HashNativeSpendProof {
        epoch_t: frame.epoch_t,
        note_j: frame.note_j,
        t_max: frame.t_max,
        max_k: frame.max_k,
        salt: frame.salt,
        leaf_secret: frame.leaf_secret,
        merkle_path: frame.merkle_path,
    };
    let aud_dig = aud_context_digest(expected_aud);
    let nonce_dig = nonce_context_digest(expected_nonce);
    verify_hash_native_spend(
        &spend,
        &anchor.merkle_root,
        &aud_dig,
        &nonce_dig,
        expected_channel_binding,
        &frame.nullifier,
    )?;

    let receipt = enforce_decoy_and_commit(
        &anchor.merkle_root,
        frame.nullifier,
        frame.tx_digest,
        &anchor.batch_id,
        frame.note_j as usize,
        Some(VerifiedNoteCoords {
            epoch_t: frame.epoch_t as u64,
            note_j: frame.note_j as u64,
            batch_ends: Some(frame.t_max),
        }),
        expected_aud,
        epoch_check,
        decoy_policy,
        registry,
    )?;

    let summary = VerifiedPresentationSummary {
        holder: anchor.holder_did.clone(),
        root_issuer: anchor.root_issuer.clone(),
        delegate_issuer: anchor.delegate_issuer.clone(),
        delegation_cert_id: anchor.delegation_cert_id.clone(),
        batch_id: anchor.batch_id.clone(),
        batch_seq: anchor.batch_seq,
        note_count: anchor.note_count,
        note_index: frame.note_j as usize,
        nullifier: frame.nullifier,
        tx_digest: frame.tx_digest,
        shard_id: receipt.shard_id,
    };
    Ok((receipt, summary))
}
