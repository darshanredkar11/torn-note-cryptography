use std::collections::BTreeSet;

use coset::iana;
use coset::{CoseSign1, CoseSign1Builder, HeaderBuilder, TaggedCborSerializable};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use thiserror::Error;
use torn_note_nullifier_registry::epoch::{CheckpointBinding, EpochGate, EpochWindow};
use torn_note_nullifier_registry::registry::{
    batch_lifetime_note_spend_key, note_spend_key, NullifierRegistry,
};
use torn_note_nullifier_registry::shard::{RegistryError, SpendReceipt};
use torn_note_nullifier_registry::surgical_decoy::{
    AddressBlindLeafContext, LeafAddress, SurgicalDecoyTable,
};
use torn_note_trust_log::cose::{verify_inclusion_receipt, CoseError};
use torn_note_trust_log::policy::{PolicyError, TrustLogEvent};
use torn_note_trust_log::service::{ServiceError, TrustLog};
use torn_note_trust_log::witness::WitnessPolicy;

use crate::did::{did_key_to_ed25519_pk, ed25519_pk_to_did_key, DidKeyError};
use crate::hash_native::{verify_hash_native_spend, HashNativeSpendProof};
use crate::models::{
    aud_context_digest, derive_channel_bound_nullifier, derive_channel_bound_tx_digest,
    hash_core_leaf, nonce_context_digest, verify_core_merkle_strict, AuthorizationVpPayload,
    BatchManifestSubjectClaims, BatchManifestVcPayload, CoreSpendProof, DelegationSubjectClaims,
    DelegationVcPayload, InnerTornNoteProof, TransparencyLogEvidence, VerifiedPresentationSummary,
    EVIDENCE_TYPE_TRANSPARENCY_RECEIPT, VCDM2_CONTEXT, VC_COSE_CONTENT_TYPE, VC_TYPE_BASE,
    VC_TYPE_BATCH_MANIFEST, VC_TYPE_DELEGATION, VP_COSE_CONTENT_TYPE, VP_TYPE_AUTHORIZATION,
    VP_TYPE_BASE,
};
use serde::{Deserialize, Serialize};
use torn_note_zk_stark::{
    verify_epoch_checkpoint, verify_ratchet_spend, verify_spend_step, EpochCheckpoint,
    RatchetPublicStatement, RatchetSpendProof, SpendStepStatement,
};

/// Envelope selector for `InnerTornNoteProof.spend_proof` carrying Plonky3 PQ STARK proofs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpendProofV2 {
    /// Complete sound Plonky3 `TornNoteRatchetAir` proof constraining C_0 -> S_t -> N_{t,j} -> eta.
    Plonky3Ratchet {
        proof: RatchetSpendProof,
        epoch_t: u32,
        note_j: u32,
        t_max: u32,
        max_k: u32,
    },
    /// O(1) constant-size `SpendStepAir` proof paired with an `EpochGate`-attested `EpochCheckpoint`.
    Plonky3FoldedSpend {
        checkpoint: EpochCheckpoint,
        spend_proof: RatchetSpendProof,
        note_j: u32,
    },
    /// Default compact Hash-Native capability profile (~1-2 KB total wire COSE VP,
    /// microsecond prove/verify) with zero elliptic curves beyond outer COSE signing.
    HashNative(HashNativeSpendProof),
}

/// Server-authoritative decoy check evaluated against STARK-verified `(epoch_t, note_j)`
/// BEFORE mutating `NullifierRegistry` (`GAP-002`).
pub struct AuthoritativeDecoyPolicy<'a> {
    pub decoy_table: &'a SurgicalDecoyTable,
    pub expected_route_scope: &'a str,
    pub window: &'a EpochWindow,
    pub client_leaf_context: Option<&'a AddressBlindLeafContext>,
}

#[derive(Debug, Error)]
pub enum VcError {
    #[error("COSE error: {0}")]
    Cose(String),
    #[error("CBOR payload error: {0}")]
    Cbor(String),
    #[error("DID key error: {0}")]
    DidKey(#[from] DidKeyError),
    #[error("invalid COSE signature or header: {0}")]
    InvalidSignature(String),
    #[error("unexpected VCDM type or context: {0}")]
    InvalidSchema(String),
    #[error("OpenID4VP challenge mismatch: {0}")]
    ChallengeMismatch(String),
    #[error("credential validity window violated: valid_from={valid_from}, valid_until={valid_until}, now={now_ms}")]
    ValidityWindow {
        valid_from: u64,
        valid_until: u64,
        now_ms: u64,
    },
    #[error("key chaining failed: {0}")]
    BrokenKeyChain(String),
    #[error("transparency evidence invalid: {0}")]
    InvalidEvidence(String),
    #[error("credential or batch revoked: {0}")]
    Revoked(String),
    #[error("TrustLog receipt verification failed: {0}")]
    TrustLogReceipt(#[from] CoseError),
    #[error("TrustLog service error: {0}")]
    TrustLogService(#[from] ServiceError),
    #[error("TrustLog event decoding failed: {0}")]
    TrustLogPolicy(#[from] PolicyError),
    #[error("inner Torn Note verification failed: {0}")]
    InvalidInnerProof(String),
    #[error("nullifier commit failed: {0}")]
    Registry(#[from] RegistryError),
}

fn cbor_serialize<T: serde::Serialize>(val: &T) -> Result<Vec<u8>, VcError> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(val, &mut out).map_err(|e| VcError::Cbor(e.to_string()))?;
    Ok(out)
}

fn cbor_deserialize<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, VcError> {
    ciborium::de::from_reader(bytes).map_err(|e| VcError::Cbor(e.to_string()))
}

fn sign_vcdm_cose<T: serde::Serialize>(
    signing_key: &SigningKey,
    content_type: &str,
    issuer_did: &str,
    payload: &T,
) -> Result<Vec<u8>, VcError> {
    let payload_bytes = cbor_serialize(payload)?;
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::EdDSA)
        .key_id(issuer_did.as_bytes().to_vec())
        .content_type(content_type.to_string())
        .build();

    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(payload_bytes)
        .create_signature(b"", |tbs| signing_key.sign(tbs).to_bytes().to_vec())
        .build();

    sign1
        .to_tagged_vec()
        .map_err(|e| VcError::Cose(e.to_string()))
}

fn verify_vcdm_cose<T: serde::de::DeserializeOwned>(
    cose_bytes: &[u8],
    expected_content_type: &str,
    expected_pk: &[u8; 32],
) -> Result<(T, String), VcError> {
    let sign1 = CoseSign1::from_tagged_slice(cose_bytes).map_err(|e| VcError::Cose(e.to_string()))?;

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
    if *cty != coset::ContentType::Text(expected_content_type.to_string()) {
        return Err(VcError::InvalidSchema(format!(
            "unexpected content_type: expected {expected_content_type}"
        )));
    }
    let kid_str = std::str::from_utf8(&sign1.protected.header.key_id)
        .map_err(|_| VcError::InvalidSignature("COSE kid must be UTF-8".to_string()))?
        .to_string();

    let vk = VerifyingKey::from_bytes(expected_pk)
        .map_err(|_| VcError::InvalidSignature("invalid Ed25519 verifying key".to_string()))?;
    sign1
        .verify_signature(b"", |sig_bytes, tbs| {
            let sig = Signature::from_slice(sig_bytes)
                .map_err(|_| VcError::InvalidSignature("malformed Ed25519 signature".to_string()))?;
            vk.verify(tbs, &sig)
                .map_err(|_| VcError::InvalidSignature("Ed25519 verification failed".to_string()))
        })?;

    let payload_bytes = sign1
        .payload
        .as_deref()
        .ok_or_else(|| VcError::InvalidSchema("missing COSE payload".to_string()))?;
    let payload: T = cbor_deserialize(payload_bytes)?;
    Ok((payload, kid_str))
}

fn check_validity_window(valid_from: u64, valid_until: u64, now_ms: u64) -> Result<(), VcError> {
    if now_ms < valid_from || now_ms > valid_until || valid_from > valid_until {
        return Err(VcError::ValidityWindow {
            valid_from,
            valid_until,
            now_ms,
        });
    }
    Ok(())
}

/// Issue a W3C VCDM 2.0 `TornNoteDelegationCredential` (`application/vc+cose`).
pub fn issue_delegation_vc(
    root_signing_key: &SigningKey,
    valid_from: u64,
    valid_until: u64,
    subject: DelegationSubjectClaims,
    evidence: Vec<TransparencyLogEvidence>,
) -> Result<Vec<u8>, VcError> {
    let issuer = ed25519_pk_to_did_key(&root_signing_key.verifying_key().to_bytes());
    let payload = DelegationVcPayload {
        context: vec![VCDM2_CONTEXT.to_string()],
        kinds: vec![VC_TYPE_BASE.to_string(), VC_TYPE_DELEGATION.to_string()],
        issuer: issuer.clone(),
        valid_from,
        valid_until,
        credential_subject: subject,
        evidence,
    };
    sign_vcdm_cose(root_signing_key, VC_COSE_CONTENT_TYPE, &issuer, &payload)
}

/// Issue a W3C VCDM 2.0 `TornNoteBatchManifestCredential` (`application/vc+cose`).
pub fn issue_batch_manifest_vc(
    delegate_signing_key: &SigningKey,
    valid_from: u64,
    valid_until: u64,
    subject: BatchManifestSubjectClaims,
    evidence: Vec<TransparencyLogEvidence>,
) -> Result<Vec<u8>, VcError> {
    let issuer = ed25519_pk_to_did_key(&delegate_signing_key.verifying_key().to_bytes());
    let payload = BatchManifestVcPayload {
        context: vec![VCDM2_CONTEXT.to_string()],
        kinds: vec![VC_TYPE_BASE.to_string(), VC_TYPE_BATCH_MANIFEST.to_string()],
        issuer: issuer.clone(),
        valid_from,
        valid_until,
        credential_subject: subject,
        evidence,
    };
    sign_vcdm_cose(delegate_signing_key, VC_COSE_CONTENT_TYPE, &issuer, &payload)
}

/// Issue an OpenID4VP-compatible W3C VCDM 2.0 `TornNoteAuthorizationPresentation` (`application/vp+cose`).
#[deprecated(
    since = "0.3.0",
    note = "Unbound VPs are rejected by v0.3 verifiers; use `issue_channel_bound_vp`."
)]
pub fn issue_authorization_vp(
    holder_signing_key: &SigningKey,
    nonce: impl Into<String>,
    aud: impl Into<String>,
    delegation_vc_cose: Vec<u8>,
    batch_manifest_vc_cose: Vec<u8>,
    torn_note_authorization: InnerTornNoteProof,
) -> Result<Vec<u8>, VcError> {
    let holder = ed25519_pk_to_did_key(&holder_signing_key.verifying_key().to_bytes());
    let payload = AuthorizationVpPayload {
        context: vec![VCDM2_CONTEXT.to_string()],
        kinds: vec![VP_TYPE_BASE.to_string(), VP_TYPE_AUTHORIZATION.to_string()],
        holder: holder.clone(),
        nonce: nonce.into(),
        aud: aud.into(),
        channel_binding: None,
        verifiable_credential: vec![delegation_vc_cose, batch_manifest_vc_cose],
        torn_note_authorization,
    };
    sign_vcdm_cose(holder_signing_key, VP_COSE_CONTENT_TYPE, &holder, &payload)
}

/// Issue an AiTM-resistant channel-bound `TornNoteAuthorizationPresentation` (`application/vp+cose`)
/// carrying mandatory TLS `tls-exporter` / hybrid `X25519MLKEM768` transport session binding.
#[allow(clippy::too_many_arguments)]
pub fn issue_channel_bound_vp(
    holder_signing_key: &SigningKey,
    nonce: impl Into<String>,
    aud: impl Into<String>,
    channel_binding: [u8; 32],
    delegation_vc_cose: Vec<u8>,
    batch_manifest_vc_cose: Vec<u8>,
    torn_note_authorization: InnerTornNoteProof,
) -> Result<Vec<u8>, VcError> {
    let holder = ed25519_pk_to_did_key(&holder_signing_key.verifying_key().to_bytes());
    let payload = AuthorizationVpPayload {
        context: vec![VCDM2_CONTEXT.to_string()],
        kinds: vec![VP_TYPE_BASE.to_string(), VP_TYPE_AUTHORIZATION.to_string()],
        holder: holder.clone(),
        nonce: nonce.into(),
        aud: aud.into(),
        channel_binding: Some(channel_binding),
        verifiable_credential: vec![delegation_vc_cose, batch_manifest_vc_cose],
        torn_note_authorization,
    };
    sign_vcdm_cose(holder_signing_key, VP_COSE_CONTENT_TYPE, &holder, &payload)
}

fn find_receipt_evidence<'a>(
    evidence: &'a [TransparencyLogEvidence],
    expected_origin: &str,
) -> Result<&'a TransparencyLogEvidence, VcError> {
    evidence
        .iter()
        .find(|e| e.kind == EVIDENCE_TYPE_TRANSPARENCY_RECEIPT && e.origin == expected_origin)
        .ok_or_else(|| {
            VcError::InvalidEvidence(format!(
                "missing {EVIDENCE_TYPE_TRANSPARENCY_RECEIPT} evidence for origin {expected_origin}"
            ))
        })
}

fn decode_unverified_vp_holder(vp_cose: &[u8]) -> Result<(AuthorizationVpPayload, [u8; 32]), VcError> {
    let sign1 = CoseSign1::from_tagged_slice(vp_cose).map_err(|e| VcError::Cose(e.to_string()))?;
    let payload_bytes = sign1
        .payload
        .as_deref()
        .ok_or_else(|| VcError::InvalidSchema("missing VP payload".to_string()))?;
    let vp: AuthorizationVpPayload = cbor_deserialize(payload_bytes)?;
    let holder_pk = did_key_to_ed25519_pk(&vp.holder)?;
    Ok((vp, holder_pk))
}

fn verify_ed25519_spki_or_raw_sig(
    spki_or_raw: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), VcError> {
    // Standard Ed25519 X.509 SPKI DER is 44 bytes (12-byte prefix + 32-byte key), or raw 32 bytes.
    let key_bytes: &[u8; 32] = if spki_or_raw.len() == 44 {
        spki_or_raw[12..44]
            .try_into()
            .map_err(|_| VcError::InvalidInnerProof("bad SPKI length".to_string()))?
    } else if spki_or_raw.len() == 32 {
        spki_or_raw
            .try_into()
            .map_err(|_| VcError::InvalidInnerProof("bad raw key length".to_string()))?
    } else {
        return Err(VcError::InvalidInnerProof(format!(
            "unsupported Ed25519 key byte length {}",
            spki_or_raw.len()
        )));
    };
    let vk = VerifyingKey::from_bytes(key_bytes)
        .map_err(|_| VcError::InvalidInnerProof("invalid Ed25519 key in spend_proof".to_string()))?;
    let sig = Signature::from_slice(sig_bytes)
        .map_err(|_| VcError::InvalidInnerProof("invalid Ed25519 signature in spend_proof".to_string()))?;
    vk.verify(message, &sig)
        .map_err(|_| VcError::InvalidInnerProof("spend_proof signature verification failed".to_string()))
}

/// Verifier-side revocation state combining a minimum revocation epoch floor and
/// RFC 9942 COSE-receipted `RevocationEvent` entries committed in `TrustLog`.
#[derive(Debug, Clone, Default)]
pub struct RevocationView {
    pub min_revocation_epoch: u64,
    pub revocations: Vec<RevocationReceiptEntry>,
    pub revoked_commitments: BTreeSet<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationReceiptEntry {
    pub statement_bytes: Vec<u8>,
    pub receipt_cbor: Vec<u8>,
}

impl RevocationView {
    pub fn from_trust_log(log: &TrustLog, min_revocation_epoch: u64) -> Result<Self, VcError> {
        let revocations = log
            .committed_revocation_receipts()?
            .into_iter()
            .map(|(statement_bytes, receipt_cbor)| RevocationReceiptEntry {
                statement_bytes,
                receipt_cbor,
            })
            .collect();
        Ok(Self {
            min_revocation_epoch,
            revocations,
            revoked_commitments: BTreeSet::new(),
        })
    }
}

/// GAP-007 provenance guard: verify `AuthorizationVp` outer holder signature, `DelegationVc`,
/// `BatchManifestVc`, key chaining (`delegate_pk`, `holder_pk`), and both RFC 9942 COSE inclusion
/// receipts WITHOUT touching `NullifierRegistry`. Returns `Some(merkle_root)` ONLY when the full
/// issuer + holder provenance chain is cryptographically authenticated.
///
/// The holder must also have signed this very challenge, audience and channel. A login that was
/// already used, or was meant for elsewhere, is not evidence against its device: anyone who saw it
/// could send it again to get the device revoked.
pub fn verify_vp_issuer_and_holder_provenance(
    vp_cose: &[u8],
    expected_nonce: &str,
    expected_aud: &str,
    expected_channel_binding: &[u8; 32],
    trusted_root_pk: &[u8; 32],
    trusted_log_pk: &[u8; 32],
    trusted_log_origin: &str,
    witness_policy: &WitnessPolicy,
    now_ms: u64,
) -> Option<[u8; 32]> {
    let (_, holder_pk) = decode_unverified_vp_holder(vp_cose).ok()?;
    let (vp, vp_kid): (AuthorizationVpPayload, String) =
        verify_vcdm_cose(vp_cose, VP_COSE_CONTENT_TYPE, &holder_pk).ok()?;
    if vp_kid != vp.holder || vp.verifiable_credential.len() != 2 {
        return None;
    }
    if vp.nonce != expected_nonce
        || vp.aud != expected_aud
        || vp.channel_binding.as_ref() != Some(expected_channel_binding)
    {
        return None;
    }

    let root_did = ed25519_pk_to_did_key(trusted_root_pk);
    let (del_vc, del_kid): (DelegationVcPayload, String) =
        verify_vcdm_cose(&vp.verifiable_credential[0], VC_COSE_CONTENT_TYPE, trusted_root_pk).ok()?;
    if del_vc.issuer != root_did || del_kid != del_vc.issuer {
        return None;
    }
    check_validity_window(del_vc.valid_from, del_vc.valid_until, now_ms).ok()?;

    let delegate_pk = del_vc.credential_subject.delegate_pk;
    let (batch_vc, batch_kid): (BatchManifestVcPayload, String) =
        verify_vcdm_cose(&vp.verifiable_credential[1], VC_COSE_CONTENT_TYPE, &delegate_pk).ok()?;
    let batch_issuer_pk = did_key_to_ed25519_pk(&batch_vc.issuer).ok()?;
    if batch_issuer_pk != delegate_pk
        || batch_kid != batch_vc.issuer
        || batch_vc.credential_subject.delegation_cert_id != del_vc.credential_subject.cert_id
        || batch_vc.credential_subject.delegate_id != del_vc.credential_subject.delegate_id
    {
        return None;
    }
    let authorized_holder_pk = batch_vc.credential_subject.holder_pk.unwrap_or(delegate_pk);
    if holder_pk != authorized_holder_pk {
        return None;
    }
    check_validity_window(batch_vc.valid_from, batch_vc.valid_until, now_ms).ok()?;

    let del_ev = find_receipt_evidence(&del_vc.evidence, trusted_log_origin).ok()?;
    verify_inclusion_receipt(
        &del_ev.receipt_cbor,
        &del_ev.statement_bytes,
        trusted_log_origin,
        trusted_log_pk,
        witness_policy,
        now_ms,
    )
    .ok()?;
    match TrustLogEvent::from_canonical_bytes(&del_ev.statement_bytes).ok()? {
        TrustLogEvent::Delegate(cert) => {
            let subj = &del_vc.credential_subject;
            if cert.delegate_id != subj.delegate_id || cert.delegate_pk != subj.delegate_pk {
                return None;
            }
        }
        _ => return None,
    }

    let batch_ev = find_receipt_evidence(&batch_vc.evidence, trusted_log_origin).ok()?;
    verify_inclusion_receipt(
        &batch_ev.receipt_cbor,
        &batch_ev.statement_bytes,
        trusted_log_origin,
        trusted_log_pk,
        witness_policy,
        now_ms,
    )
    .ok()?;
    match TrustLogEvent::from_canonical_bytes(&batch_ev.statement_bytes).ok()? {
        TrustLogEvent::Batch(manifest) => {
            let subj = &batch_vc.credential_subject;
            if manifest.delegate_id != subj.delegate_id
                || manifest.batch_id != subj.batch_id
                || manifest.batch_seq != subj.batch_seq
                || manifest.note_count != subj.note_count
                || manifest.merkle_root != subj.merkle_root
            {
                return None;
            }
        }
        _ => return None,
    }

    Some(batch_vc.credential_subject.merkle_root)
}

/// Complete OpenID4VP + W3C VCDM 2.0 + RFC 9942 + Torn Note + NullifierRegistry pipeline:
/// 1. Verify `AuthorizationVp` COSE_Sign1 signature, `nonce`, and `aud`.
/// 2. Verify `DelegationVc` (against `trusted_root_pk`) & `BatchManifestVc` (against chained `delegate_pk`).
/// 3. Verify both RFC 9942 COSE Receipts against `trusted_log_pk` + `witness_policy` ($2k > n + f$) + freshness,
///    confirm `TrustLogEvent` payloads match VC `credentialSubject` claims, and reject any delegation or batch
///    matching a committed `RevocationEvent` (for `cert_id`, `delegate_id`, or `batch_id`) or below `min_revocation_epoch`.
/// 4. Verify inner Torn Note Merkle inclusion path and `batch_id` against `BatchManifestVc.credentialSubject.merkle_root`.
/// 5. Atomically commit `nullifier` in `NullifierRegistry` and return `(SpendReceipt, VerifiedPresentationSummary)`.
pub type EpochCheck<'a> = (u64, &'a EpochWindow, Option<(&'a dyn EpochGate, Option<&'a [u8]>)>);

/// Verified root-to-holder capability anchor produced by verifying `DelegationVc`, `BatchManifestVc`,
/// and both RFC 9942 TrustLog inclusion receipts once during device/session enrollment.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VerifiedVcAnchor {
    pub holder_did: String,
    pub holder_pk: [u8; 32],
    pub root_issuer: String,
    pub delegate_issuer: String,
    pub delegation_cert_id: String,
    pub delegate_id: String,
    pub batch_id: String,
    pub batch_seq: u64,
    pub note_count: u64,
    pub max_note_count: u64,
    pub merkle_root: [u8; 32],
    pub revocation_epoch: u64,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_vc_chain_only(
    del_vc_cose: &[u8],
    batch_vc_cose: &[u8],
    holder_pk: &[u8; 32],
    trusted_root_pk: &[u8; 32],
    trusted_log_pk: &[u8; 32],
    trusted_log_origin: &str,
    witness_policy: &WitnessPolicy,
    now_ms: u64,
) -> Result<(DelegationVcPayload, BatchManifestVcPayload), VcError> {
    // 2. Verify DelegationVc signed by trusted Root Anchor.
    let root_did = ed25519_pk_to_did_key(trusted_root_pk);
    let (del_vc, del_kid): (DelegationVcPayload, String) =
        verify_vcdm_cose(del_vc_cose, VC_COSE_CONTENT_TYPE, trusted_root_pk)?;
    if del_vc.issuer != root_did || del_kid != del_vc.issuer {
        return Err(VcError::BrokenKeyChain(
            "DelegationVc issuer does not match trusted Root Anchor".to_string(),
        ));
    }
    if !del_vc.context.iter().any(|c| c == VCDM2_CONTEXT)
        || !del_vc.kinds.iter().any(|k| k == VC_TYPE_BASE)
        || !del_vc.kinds.iter().any(|k| k == VC_TYPE_DELEGATION)
    {
        return Err(VcError::InvalidSchema(
            "DelegationVc missing required TornNoteDelegationCredential types".to_string(),
        ));
    }
    check_validity_window(del_vc.valid_from, del_vc.valid_until, now_ms)?;

    // 3. Verify BatchManifestVc signed by chained delegate_pk from DelegationVc.
    let delegate_pk = del_vc.credential_subject.delegate_pk;
    let (batch_vc, batch_kid): (BatchManifestVcPayload, String) =
        verify_vcdm_cose(batch_vc_cose, VC_COSE_CONTENT_TYPE, &delegate_pk)?;
    let batch_issuer_pk = did_key_to_ed25519_pk(&batch_vc.issuer).map_err(|e| {
        VcError::BrokenKeyChain(format!("BatchManifestVc issuer invalid did:key: {e}"))
    })?;
    if batch_issuer_pk != delegate_pk || batch_kid != batch_vc.issuer {
        return Err(VcError::BrokenKeyChain(
            "DelegationVc.credentialSubject.delegate_pk != BatchManifestVc.issuer".to_string(),
        ));
    }
    if batch_vc.credential_subject.delegation_cert_id != del_vc.credential_subject.cert_id
        || batch_vc.credential_subject.delegate_id != del_vc.credential_subject.delegate_id
    {
        return Err(VcError::BrokenKeyChain(
            "BatchManifestVc delegation reference mismatch".to_string(),
        ));
    }
    // GAP-001 fix: never trust self-asserted vp.holder without credential-chain provenance binding.
    let authorized_holder_pk = batch_vc.credential_subject.holder_pk.unwrap_or(delegate_pk);
    if *holder_pk != authorized_holder_pk {
        return Err(VcError::BrokenKeyChain(
            "VP holder key is not authorized by DelegationVc / BatchManifestVc chain".to_string(),
        ));
    }
    if !batch_vc.context.iter().any(|c| c == VCDM2_CONTEXT)
        || !batch_vc.kinds.iter().any(|k| k == VC_TYPE_BASE)
        || !batch_vc.kinds.iter().any(|k| k == VC_TYPE_BATCH_MANIFEST)
    {
        return Err(VcError::InvalidSchema(
            "BatchManifestVc missing required TornNoteBatchManifestCredential types".to_string(),
        ));
    }
    check_validity_window(batch_vc.valid_from, batch_vc.valid_until, now_ms)?;
    if batch_vc.credential_subject.note_count == 0
        || batch_vc.credential_subject.note_count > del_vc.credential_subject.max_note_count
        || batch_vc.credential_subject.batch_seq >= del_vc.credential_subject.max_batches
    {
        return Err(VcError::InvalidSchema(
            "BatchManifestVc exceeds DelegationVc bounds".to_string(),
        ));
    }

    // 4. Verify RFC 9942 COSE receipts in both VCs & bind statement payloads to credentialSubjects.
    let del_ev = find_receipt_evidence(&del_vc.evidence, trusted_log_origin)?;
    verify_inclusion_receipt(
        &del_ev.receipt_cbor,
        &del_ev.statement_bytes,
        trusted_log_origin,
        trusted_log_pk,
        witness_policy,
        now_ms,
    )?;
    match TrustLogEvent::from_canonical_bytes(&del_ev.statement_bytes)? {
        TrustLogEvent::Delegate(cert) => {
            let subj = &del_vc.credential_subject;
            if cert.delegate_id != subj.delegate_id
                || cert.delegate_pk != subj.delegate_pk
                || cert.max_note_count != subj.max_note_count
                || cert.max_batches != subj.max_batches
                || cert.asset_scope != subj.scope
                || cert.revocation_epoch != subj.revocation_epoch
            {
                return Err(VcError::InvalidEvidence(
                    "DelegationVc claims diverge from TransparencyLog statement".to_string(),
                ));
            }
        }
        _ => {
            return Err(VcError::InvalidEvidence(
                "DelegationVc evidence statement is not a Delegate event".to_string(),
            ))
        }
    }

    let batch_ev = find_receipt_evidence(&batch_vc.evidence, trusted_log_origin)?;
    verify_inclusion_receipt(
        &batch_ev.receipt_cbor,
        &batch_ev.statement_bytes,
        trusted_log_origin,
        trusted_log_pk,
        witness_policy,
        now_ms,
    )?;
    match TrustLogEvent::from_canonical_bytes(&batch_ev.statement_bytes)? {
        TrustLogEvent::Batch(manifest) => {
            let subj = &batch_vc.credential_subject;
            if manifest.delegate_id != subj.delegate_id
                || manifest.batch_id != subj.batch_id
                || manifest.batch_seq != subj.batch_seq
                || manifest.note_count != subj.note_count
                || manifest.merkle_root != subj.merkle_root
            {
                return Err(VcError::InvalidEvidence(
                    "BatchManifestVc claims diverge from TransparencyLog statement".to_string(),
                ));
            }
        }
        _ => {
            return Err(VcError::InvalidEvidence(
                "BatchManifestVc evidence statement is not a Batch event".to_string(),
            ))
        }
    }

    Ok((del_vc, batch_vc))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_revocation_view_for_anchor(
    c0: &[u8; 32],
    revocation_epoch: u64,
    cert_id: &str,
    delegate_id: &str,
    batch_id: &str,
    trusted_root_pk: &[u8; 32],
    trusted_log_pk: &[u8; 32],
    trusted_log_origin: &str,
    witness_policy: &WitnessPolicy,
    revocation_view: &RevocationView,
    now_ms: u64,
) -> Result<(), VcError> {
    if revocation_view.revoked_commitments.contains(c0) {
        return Err(VcError::Revoked(format!(
            "commitment C_0 {} revoked in RevocationDeltaFilter",
            hex::encode(c0)
        )));
    }
    if revocation_epoch < revocation_view.min_revocation_epoch {
        return Err(VcError::Revoked(format!(
            "DelegationVc revocation_epoch {} is below verifier minimum {}",
            revocation_epoch, revocation_view.min_revocation_epoch
        )));
    }
    let root_vk = VerifyingKey::from_bytes(trusted_root_pk)
        .map_err(|_| VcError::InvalidSignature("invalid trusted Root Anchor key".to_string()))?;
    for entry in &revocation_view.revocations {
        let rev_vdp = verify_inclusion_receipt(
            &entry.receipt_cbor,
            &entry.statement_bytes,
            trusted_log_origin,
            trusted_log_pk,
            witness_policy,
            now_ms,
        )?;
        match TrustLogEvent::from_canonical_bytes(&entry.statement_bytes)? {
            TrustLogEvent::Revoke(ev) => {
                let sig = Signature::from_slice(&ev.root_signature).map_err(|_| {
                    VcError::InvalidEvidence("malformed RevocationEvent signature".to_string())
                })?;
                root_vk
                    .verify(&ev.canonical_signing_bytes(), &sig)
                    .map_err(|_| {
                        VcError::InvalidEvidence("invalid RevocationEvent root signature".to_string())
                    })?;

                if ev.delegate_id == delegate_id && revocation_epoch <= ev.revocation_epoch {
                    return Err(VcError::Revoked(format!(
                        "delegate '{}' revoked at epoch {} (checkpoint tree_size={}, reason='{}')",
                        ev.delegate_id, ev.revocation_epoch, rev_vdp.checkpoint.tree_size, ev.reason
                    )));
                }
                if ev.delegate_id == cert_id && revocation_epoch <= ev.revocation_epoch {
                    return Err(VcError::Revoked(format!(
                        "delegation cert '{}' revoked at epoch {} (checkpoint tree_size={}, reason='{}')",
                        ev.delegate_id, ev.revocation_epoch, rev_vdp.checkpoint.tree_size, ev.reason
                    )));
                }
                if ev.delegate_id == batch_id {
                    return Err(VcError::Revoked(format!(
                        "batch '{}' revoked at epoch {} (checkpoint tree_size={}, reason='{}')",
                        ev.delegate_id, ev.revocation_epoch, rev_vdp.checkpoint.tree_size, ev.reason
                    )));
                }
            }
            _ => {
                return Err(VcError::InvalidEvidence(
                    "revocation view entry statement is not a Revoke event".to_string(),
                ))
            }
        }
    }
    Ok(())
}

/// Enroll/verify a `DelegationVc` + `BatchManifestVc` chain once into a reusable `VerifiedVcAnchor`
/// so subsequent Hash-Native capability requests fit within `~0.5–1.5 KB` while preserving TrustLog provenance.
#[allow(clippy::too_many_arguments)]
pub fn verify_vc_chain_anchor(
    del_vc_cose: &[u8],
    batch_vc_cose: &[u8],
    holder_pk: &[u8; 32],
    trusted_root_pk: &[u8; 32],
    trusted_log_pk: &[u8; 32],
    trusted_log_origin: &str,
    witness_policy: &WitnessPolicy,
    revocation_view: &RevocationView,
    now_ms: u64,
) -> Result<VerifiedVcAnchor, VcError> {
    let (del_vc, batch_vc) = verify_vc_chain_only(
        del_vc_cose,
        batch_vc_cose,
        holder_pk,
        trusted_root_pk,
        trusted_log_pk,
        trusted_log_origin,
        witness_policy,
        now_ms,
    )?;
    check_revocation_view_for_anchor(
        &batch_vc.credential_subject.merkle_root,
        del_vc.credential_subject.revocation_epoch,
        &del_vc.credential_subject.cert_id,
        &del_vc.credential_subject.delegate_id,
        &batch_vc.credential_subject.batch_id,
        trusted_root_pk,
        trusted_log_pk,
        trusted_log_origin,
        witness_policy,
        revocation_view,
        now_ms,
    )?;
    Ok(VerifiedVcAnchor {
        holder_did: ed25519_pk_to_did_key(holder_pk),
        holder_pk: *holder_pk,
        root_issuer: del_vc.issuer,
        delegate_issuer: batch_vc.issuer,
        delegation_cert_id: del_vc.credential_subject.cert_id,
        delegate_id: del_vc.credential_subject.delegate_id,
        batch_id: batch_vc.credential_subject.batch_id,
        batch_seq: batch_vc.credential_subject.batch_seq,
        note_count: batch_vc.credential_subject.note_count,
        max_note_count: del_vc.credential_subject.max_note_count,
        merkle_root: batch_vc.credential_subject.merkle_root,
        revocation_epoch: del_vc.credential_subject.revocation_epoch,
    })
}

/// Note coordinates established by a verified proof. `batch_ends` is set when the proof binds only
/// the batch's last epoch (Hash-Native leaves), so the epoch cannot distinguish two spends.
#[derive(Debug, Clone, Copy)]
pub(crate) struct VerifiedNoteCoords {
    pub epoch_t: u64,
    pub note_j: u64,
    pub batch_ends: Option<u32>,
}

impl VerifiedNoteCoords {
    fn spend_key(&self, c0: &[u8; 32]) -> [u8; 32] {
        match self.batch_ends {
            None => note_spend_key(c0, self.epoch_t, self.note_j),
            Some(t_max) => batch_lifetime_note_spend_key(c0, self.note_j, t_max),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn enforce_decoy_and_commit(
    c0: &[u8; 32],
    nullifier: [u8; 32],
    tx_digest: [u8; 32],
    batch_id: &str,
    note_index: usize,
    verified_coords: Option<VerifiedNoteCoords>,
    expected_aud: &str,
    epoch_check: Option<EpochCheck<'_>>,
    decoy_policy: Option<AuthoritativeDecoyPolicy<'_>>,
    registry: &mut NullifierRegistry,
) -> Result<SpendReceipt, VcError> {
    if let Some((ep, win, Some((gate, tok)))) = &epoch_check {
        gate.authorize_epoch_for_commitment(c0, *ep, win, *tok)?;
    }

    if let Some(dp) = decoy_policy {
        let (auth_epoch, auth_note_idx) = if let Some(coords) = verified_coords {
            (coords.epoch_t, coords.note_j)
        } else {
            let ep = epoch_check
                .as_ref()
                .map(|(e, _, _)| *e)
                .unwrap_or_else(|| dp.window.active_epoch);
            (ep, note_index as u64)
        };
        dp.window
            .validate(auth_epoch, dp.decoy_table.min_retained_epoch())?;
        let authoritative_addr =
            LeafAddress::derive(expected_aud, dp.expected_route_scope, auth_epoch, auth_note_idx);
        if dp.decoy_table.is_decoyed(authoritative_addr, auth_epoch) {
            return Err(VcError::Revoked(format!(
                "leaf address {} surgically decoyed at epoch {}",
                hex::encode(authoritative_addr.0),
                auth_epoch
            )));
        }
        if let Some(lc) = dp.client_leaf_context {
            if lc.leaf_addr != authoritative_addr
                || lc.leaf_idx != auth_note_idx
                || lc.epoch_t != auth_epoch
                || !lc.verify_scope_and_ttl(
                    expected_aud,
                    dp.expected_route_scope,
                    dp.window,
                    dp.decoy_table.min_retained_epoch(),
                )
            {
                return Err(VcError::InvalidInnerProof(
                    "client leaf_context mismatches STARK-proven (aud, route_scope, epoch_t, note_j)"
                        .to_string(),
                ));
            }
        }
    }

    // Proven notes are single use across every challenge, not just per nullifier.
    if let Some(coords) = verified_coords {
        return Ok(registry.spend_note_once(coords.spend_key(c0), tx_digest, batch_id, epoch_check)?);
    }

    let receipt = if let Some((note_epoch, win, gate)) = epoch_check {
        registry.commit_in_window(nullifier, tx_digest, batch_id, note_epoch, win, gate)?
    } else {
        registry.commit(nullifier, tx_digest, batch_id)?
    };
    Ok(receipt)
}

#[allow(clippy::too_many_arguments)]
fn verify_and_spend_vp_inner(
    vp_cose: &[u8],
    expected_nonce: &str,
    expected_aud: &str,
    channel_check: Option<(&[u8; 32], &[u8; 32], &[u8; 32])>,
    epoch_check: Option<EpochCheck<'_>>,
    trusted_root_pk: &[u8; 32],
    trusted_log_pk: &[u8; 32],
    trusted_log_origin: &str,
    witness_policy: &WitnessPolicy,
    revocation_view: &RevocationView,
    registry: &mut NullifierRegistry,
    now_ms: u64,
    require_stark_v2: bool,
    decoy_policy: Option<AuthoritativeDecoyPolicy<'_>>,
) -> Result<(SpendReceipt, VerifiedPresentationSummary), VcError> {
    if let Some((note_epoch, win, gate)) = &epoch_check {
        win.validate(*note_epoch, 0)?;
        if let Some((g, tok)) = gate {
            g.authorize_epoch(*note_epoch, win, *tok)?;
        }
    }
    // 1. Decode holder key from VP, verify outer COSE_Sign1 signature, schema, nonce, and aud.
    let (_, holder_pk) = decode_unverified_vp_holder(vp_cose)?;
    let (vp, vp_kid): (AuthorizationVpPayload, String) =
        verify_vcdm_cose(vp_cose, VP_COSE_CONTENT_TYPE, &holder_pk)?;
    if vp_kid != vp.holder {
        return Err(VcError::InvalidSignature(
            "VP protected kid does not match holder".to_string(),
        ));
    }
    if !vp.context.iter().any(|c| c == VCDM2_CONTEXT)
        || !vp.kinds.iter().any(|k| k == VP_TYPE_BASE)
        || !vp.kinds.iter().any(|k| k == VP_TYPE_AUTHORIZATION)
    {
        return Err(VcError::InvalidSchema(
            "VP missing required VCDM 2.0 TornNoteAuthorizationPresentation types".to_string(),
        ));
    }
    if vp.nonce != expected_nonce {
        return Err(VcError::ChallengeMismatch(format!(
            "nonce mismatch: expected '{expected_nonce}', got '{}'",
            vp.nonce
        )));
    }
    if vp.aud != expected_aud {
        return Err(VcError::ChallengeMismatch(format!(
            "aud mismatch: expected '{expected_aud}', got '{}'",
            vp.aud
        )));
    }
    if vp.verifiable_credential.len() != 2 {
        return Err(VcError::InvalidSchema(
            "VP must carry exactly [DelegationVc, BatchManifestVc]".to_string(),
        ));
    }

    // 2-4. Verify DelegationVc, BatchManifestVc, RFC 9942 receipts, and revocation view.
    let (del_vc, batch_vc) = verify_vc_chain_only(
        &vp.verifiable_credential[0],
        &vp.verifiable_credential[1],
        &holder_pk,
        trusted_root_pk,
        trusted_log_pk,
        trusted_log_origin,
        witness_policy,
        now_ms,
    )?;
    let authorized_holder_pk = batch_vc
        .credential_subject
        .holder_pk
        .unwrap_or(del_vc.credential_subject.delegate_pk);
    check_revocation_view_for_anchor(
        &batch_vc.credential_subject.merkle_root,
        del_vc.credential_subject.revocation_epoch,
        &del_vc.credential_subject.cert_id,
        &del_vc.credential_subject.delegate_id,
        &batch_vc.credential_subject.batch_id,
        trusted_root_pk,
        trusted_log_pk,
        trusted_log_origin,
        witness_policy,
        revocation_view,
        now_ms,
    )?;

    // 5. Verify inner Torn Note proof (either v0.3 Plonky3 STARK OR CoreV1 SHA-256 Merkle/Ed25519).
    let inner = &vp.torn_note_authorization;
    if inner.batch_id != batch_vc.credential_subject.batch_id {
        return Err(VcError::InvalidInnerProof(format!(
            "batch_id mismatch: inner '{}', manifest '{}'",
            inner.batch_id, batch_vc.credential_subject.batch_id
        )));
    }
    let mut stark_context_verified = false;
    let mut verified_stark_coords: Option<VerifiedNoteCoords> = None;
    if let Ok(v2_proof) = ciborium::de::from_reader::<SpendProofV2, _>(inner.spend_proof.as_slice()) {
        let cb_for_air = match (channel_check, vp.channel_binding) {
            (Some((expected_cb, _, _)), Some(vp_cb)) if vp_cb == *expected_cb => *expected_cb,
            (Some(_), Some(_)) => {
                return Err(VcError::ChallengeMismatch(
                    "channel_binding token mismatch (possible AiTM relay)".to_string(),
                ))
            }
            (_, None) | (None, _) => {
                return Err(VcError::ChallengeMismatch(
                    "missing mandatory channel_binding token".to_string(),
                ))
            }
        };
        let aud_dig = aud_context_digest(expected_aud);
        let nonce_dig = nonce_context_digest(expected_nonce);
        match v2_proof {
            SpendProofV2::Plonky3Ratchet {
                proof,
                epoch_t,
                note_j,
                t_max,
                max_k,
            } => {
                if (max_k as u64) > batch_vc.credential_subject.note_count
                    || batch_vc.credential_subject.note_count > del_vc.credential_subject.max_note_count
                {
                    return Err(VcError::InvalidInnerProof(format!(
                        "velocity cap {max_k} exceeds BatchManifest ({}) / DelegationCert ({}) quota",
                        batch_vc.credential_subject.note_count,
                        del_vc.credential_subject.max_note_count
                    )));
                }
                if let Some((note_epoch, _, _)) = &epoch_check {
                    if *note_epoch != epoch_t as u64 {
                        return Err(VcError::InvalidInnerProof(format!(
                            "epoch_t mismatch: STARK {epoch_t}, EpochWindow {note_epoch}"
                        )));
                    }
                }
                let stmt = RatchetPublicStatement {
                    c0: batch_vc.credential_subject.merkle_root,
                    epoch_t,
                    note_j,
                    t_max,
                    max_k,
                    aud_digest: aud_dig,
                    nonce_digest: nonce_dig,
                    channel_binding: cb_for_air,
                    nullifier: inner.nullifier,
                };
                verify_ratchet_spend(&proof, &stmt, None).map_err(|e| {
                    VcError::InvalidInnerProof(format!(
                        "v0.3 Plonky3 ratchet STARK verification failed: {e}"
                    ))
                })?;
                stark_context_verified = true;
                verified_stark_coords = Some(VerifiedNoteCoords {
                    epoch_t: epoch_t as u64,
                    note_j: note_j as u64,
                    batch_ends: None,
                });
            }
            SpendProofV2::Plonky3FoldedSpend {
                checkpoint,
                spend_proof,
                note_j,
            } => {
                // Architectural boundary: without in-circuit p3-recursion, O(1) folded SpendStepAir
                // requires an EpochGate signature (GAP-005). It must cover the checkpoint itself:
                // nothing in the proof shows that the epoch secret, t_max or max_k belong to c0.
                let (ep, win, gate, tok) = match &epoch_check {
                    Some((ep, win, Some((gate, Some(tok)))))
                        if *ep == checkpoint.epoch_t as u64 && gate.is_hardware_enforced() =>
                    {
                        (*ep, *win, *gate, *tok)
                    }
                    _ => {
                        return Err(VcError::InvalidInnerProof(
                            "Plonky3FoldedSpend requires matching EpochGate hardware/TEE attestation"
                                .to_string(),
                        ));
                    }
                };
                gate.authorize_checkpoint(
                    &batch_vc.credential_subject.merkle_root,
                    ep,
                    win,
                    Some(tok),
                    &CheckpointBinding::new(
                        &checkpoint.state_commit,
                        checkpoint.t_max,
                        checkpoint.max_k,
                    ),
                )?;
                if checkpoint.c0 != batch_vc.credential_subject.merkle_root {
                    return Err(VcError::InvalidInnerProof(
                        "EpochCheckpoint c0 does not match BatchManifestVc.merkle_root".to_string(),
                    ));
                }
                if (checkpoint.max_k as u64) > batch_vc.credential_subject.note_count
                    || batch_vc.credential_subject.note_count > del_vc.credential_subject.max_note_count
                {
                    return Err(VcError::InvalidInnerProof(
                        "EpochCheckpoint max_k exceeds BatchManifest / DelegationCert quota"
                            .to_string(),
                    ));
                }
                verify_epoch_checkpoint(&checkpoint).map_err(|e| {
                    VcError::InvalidInnerProof(format!(
                        "EpochCheckpoint STARK verification failed: {e}"
                    ))
                })?;
                let stmt = SpendStepStatement {
                    c0: checkpoint.c0,
                    epoch_state_commit: checkpoint.state_commit,
                    epoch_t: checkpoint.epoch_t,
                    note_j,
                    t_max: checkpoint.t_max,
                    max_k: checkpoint.max_k,
                    aud_digest: aud_dig,
                    nonce_digest: nonce_dig,
                    channel_binding: cb_for_air,
                    nullifier: inner.nullifier,
                };
                verify_spend_step(&spend_proof, &stmt, None).map_err(|e| {
                    VcError::InvalidInnerProof(format!(
                        "O(1) SpendStepAir verification failed: {e}"
                    ))
                })?;
                stark_context_verified = true;
                verified_stark_coords = Some(VerifiedNoteCoords {
                    epoch_t: checkpoint.epoch_t as u64,
                    note_j: note_j as u64,
                    batch_ends: None,
                });
            }
            SpendProofV2::HashNative(hn) => {
                if (hn.max_k as u64) > batch_vc.credential_subject.note_count
                    || batch_vc.credential_subject.note_count > del_vc.credential_subject.max_note_count
                {
                    return Err(VcError::InvalidInnerProof(format!(
                        "HashNative max_k {} exceeds BatchManifest ({}) / DelegationCert ({}) quota",
                        hn.max_k,
                        batch_vc.credential_subject.note_count,
                        del_vc.credential_subject.max_note_count
                    )));
                }
                if let Some((note_epoch, _, _)) = &epoch_check {
                    if *note_epoch != hn.epoch_t as u64 {
                        return Err(VcError::InvalidInnerProof(format!(
                            "HashNative epoch_t {} mismatch against EpochWindow {note_epoch}",
                            hn.epoch_t
                        )));
                    }
                }
                verify_hash_native_spend(
                    &hn,
                    &batch_vc.credential_subject.merkle_root,
                    &aud_dig,
                    &nonce_dig,
                    &cb_for_air,
                    &inner.nullifier,
                )?;
                stark_context_verified = true;
                verified_stark_coords = Some(VerifiedNoteCoords {
                    epoch_t: hn.epoch_t as u64,
                    note_j: hn.note_j as u64,
                    batch_ends: Some(hn.t_max),
                });
            }
        }
    } else {
        if require_stark_v2 {
            return Err(VcError::InvalidInnerProof(
                "legacy CoreSpendProof rejected: SpendProofV2 Plonky3 STARK required".to_string(),
            ));
        }
        let spend_proof: CoreSpendProof = ciborium::de::from_reader(inner.spend_proof.as_slice())
            .map_err(|e| VcError::InvalidInnerProof(format!("malformed spend_proof CBOR: {e}")))?;
        let leaf_hash = hash_core_leaf(
            &spend_proof.note_id,
            &spend_proof.pub_a_spki,
            &spend_proof.pub_b_spki,
        );
        if !verify_core_merkle_strict(
            &leaf_hash,
            &inner.merkle_proof,
            &batch_vc.credential_subject.merkle_root,
            batch_vc.credential_subject.note_count,
            inner.note_index,
        ) {
            return Err(VcError::InvalidInnerProof(
                "inner Torn Note Merkle inclusion path failed against BatchManifestVc.merkle_root"
                    .to_string(),
            ));
        }

        // GAP-001 fix: CoreSpendProof MUST carry mandatory 3-of-3 factor signatures verified against
        // authorized holder (master) key and committed leaf (A, B) public keys.
        let master_sig = spend_proof.master_sig.as_ref().ok_or_else(|| {
            VcError::InvalidInnerProof("CoreSpendProof requires mandatory master_sig".to_string())
        })?;
        let a_sig = spend_proof.a_sig.as_ref().ok_or_else(|| {
            VcError::InvalidInnerProof("CoreSpendProof requires mandatory a_sig".to_string())
        })?;
        let b_sig = spend_proof.b_sig.as_ref().ok_or_else(|| {
            VcError::InvalidInnerProof("CoreSpendProof requires mandatory b_sig".to_string())
        })?;
        verify_ed25519_spki_or_raw_sig(&authorized_holder_pk, &inner.tx_digest, master_sig)?;
        verify_ed25519_spki_or_raw_sig(&spend_proof.pub_a_spki, &inner.tx_digest, a_sig)?;
        verify_ed25519_spki_or_raw_sig(&spend_proof.pub_b_spki, &inner.tx_digest, b_sig)?;
    }

    if let Some((expected_cb, base_action_digest, base_nullifier)) = channel_check {
        match vp.channel_binding {
            Some(cb) if cb == *expected_cb => {}
            Some(_) => {
                return Err(VcError::ChallengeMismatch(
                    "channel_binding token mismatch (possible AiTM relay)".to_string(),
                ))
            }
            None => {
                return Err(VcError::ChallengeMismatch(
                    "missing mandatory channel_binding token".to_string(),
                ))
            }
        }
        let expected_bound_tx = derive_channel_bound_tx_digest(
            base_action_digest,
            expected_aud,
            expected_nonce,
            expected_cb,
        );
        if vp.torn_note_authorization.tx_digest != expected_bound_tx {
            return Err(VcError::InvalidInnerProof(
                "inner tx_digest does not bind (aud, nonce, channel_binding)".to_string(),
            ));
        }
        if !stark_context_verified {
            let expected_bound_eta = derive_channel_bound_nullifier(
                base_nullifier,
                expected_aud,
                expected_nonce,
                expected_cb,
            );
            if vp.torn_note_authorization.nullifier != expected_bound_eta {
                return Err(VcError::InvalidInnerProof(
                    "inner nullifier does not bind (aud, nonce, channel_binding)".to_string(),
                ));
            }
        }
    }

    // GAP-005 + GAP-002 + atomic NullifierRegistry commit via shared helper.
    let receipt = enforce_decoy_and_commit(
        &batch_vc.credential_subject.merkle_root,
        inner.nullifier,
        inner.tx_digest,
        &inner.batch_id,
        inner.note_index,
        verified_stark_coords,
        expected_aud,
        epoch_check,
        decoy_policy,
        registry,
    )?;
    let summary = VerifiedPresentationSummary {
        holder: vp.holder,
        root_issuer: del_vc.issuer,
        delegate_issuer: batch_vc.issuer,
        delegation_cert_id: del_vc.credential_subject.cert_id,
        batch_id: inner.batch_id.clone(),
        batch_seq: batch_vc.credential_subject.batch_seq,
        note_count: batch_vc.credential_subject.note_count,
        note_index: inner.note_index,
        nullifier: inner.nullifier,
        tx_digest: inner.tx_digest,
        shard_id: receipt.shard_id,
    };
    Ok((receipt, summary))
}

/// Hardened OpenID4VP verifier enforcing mandatory AiTM channel binding (`expected_channel_binding`),
/// cryptographic commitment of `(aud, nonce, channel_binding)` inside BOTH `tx_digest` AND `nullifier`,
/// and pre-commit `[t_now - delta, t_now + delta]` epoch window + `EpochGate` validation.
#[allow(clippy::too_many_arguments)]
pub fn verify_and_spend_vp_channel_bound(
    vp_cose: &[u8],
    expected_nonce: &str,
    expected_aud: &str,
    expected_channel_binding: &[u8; 32],
    base_action_digest: &[u8; 32],
    base_nullifier: &[u8; 32],
    epoch_check: Option<EpochCheck<'_>>,
    trusted_root_pk: &[u8; 32],
    trusted_log_pk: &[u8; 32],
    trusted_log_origin: &str,
    witness_policy: &WitnessPolicy,
    revocation_view: &RevocationView,
    registry: &mut NullifierRegistry,
    now_ms: u64,
) -> Result<(SpendReceipt, VerifiedPresentationSummary), VcError> {
    if expected_aud.is_empty() || expected_nonce.is_empty() {
        return Err(VcError::ChallengeMismatch(
            "expected_aud and expected_nonce must be non-empty".to_string(),
        ));
    }

    verify_and_spend_vp_inner(
        vp_cose,
        expected_nonce,
        expected_aud,
        Some((expected_channel_binding, base_action_digest, base_nullifier)),
        epoch_check,
        trusted_root_pk,
        trusted_log_pk,
        trusted_log_origin,
        witness_policy,
        revocation_view,
        registry,
        now_ms,
        false,
        None,
    )
}

/// Strict OAuth/Klein Bottle verification pipeline requiring `SpendProofV2` Plonky3 STARKs
/// (`CoreSpendProof` rejected) and unconditional server-authoritative `AuthoritativeDecoyPolicy`.
#[allow(clippy::too_many_arguments)]
pub fn verify_and_spend_vp_oauth_hardened(
    vp_cose: &[u8],
    expected_nonce: &str,
    expected_aud: &str,
    expected_channel_binding: &[u8; 32],
    base_action_digest: &[u8; 32],
    base_nullifier: &[u8; 32],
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
    if expected_aud.is_empty() || expected_nonce.is_empty() {
        return Err(VcError::ChallengeMismatch(
            "expected_aud and expected_nonce must be non-empty".to_string(),
        ));
    }
    verify_and_spend_vp_inner(
        vp_cose,
        expected_nonce,
        expected_aud,
        Some((expected_channel_binding, base_action_digest, base_nullifier)),
        epoch_check,
        trusted_root_pk,
        trusted_log_pk,
        trusted_log_origin,
        witness_policy,
        revocation_view,
        registry,
        now_ms,
        true,
        decoy_policy,
    )
}
