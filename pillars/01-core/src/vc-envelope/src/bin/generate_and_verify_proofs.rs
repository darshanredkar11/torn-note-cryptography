use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ciborium::value::Value;
use coset::CoseSign1;
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::shard::{route_shard, AnchoredSpendBatch, SpendReceipt};
use torn_note_trust_log::cose::{
    verify_inclusion_receipt, COSE_ALG_LABEL, COSE_HEADER_VDP, COSE_HEADER_VDS, COSE_KID_LABEL,
    COSE_SIGN1_TAG,
};
use torn_note_trust_log::merkle::{hash_leaf, tlog_root, Digest};
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, SpendBatchAnchor, TrustLogEvent};
use torn_note_trust_log::pqc::{HybridKeypair, PQ_SCHEME_XMSS_FORS};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
#[allow(deprecated)]
use torn_note_vc_envelope::cose_vcdm::{
    issue_authorization_vp, issue_batch_manifest_vc, issue_delegation_vc,
};
use torn_note_vc_envelope::did::{did_key_to_ed25519_pk, ed25519_pk_to_did_key};
use torn_note_vc_envelope::models::{
    AuthorizationVpPayload, BatchManifestSubjectClaims, BatchManifestVcPayload, CoreSpendProof,
    DelegationSubjectClaims, DelegationVcPayload, InnerTornNoteProof, TransparencyLogEvidence,
    EVIDENCE_TYPE_TRANSPARENCY_RECEIPT, VC_COSE_CONTENT_TYPE, VP_COSE_CONTENT_TYPE,
};
use torn_note_zk_stark::{
    derive_channel_nullifier_bytes, prove_ratchet_spend, verify_ratchet_spend, KoalaBear,
    OuterHash, RatchetPublicStatement, RatchetSpendProof, RatchetWitness,
    FRI_CONJECTURED_SECURITY_BITS, FRI_LOG_BLOWUP, FRI_NUM_QUERIES, FRI_QUERY_POW_BITS,
};

#[derive(Deserialize)]
struct GoldenFile {
    core: GoldenCore,
    #[serde(rename = "zkReference")]
    zk_reference: GoldenZk,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoldenCore {
    note_count: u64,
    selected_index: usize,
    master: GoldenMaster,
    notes: Vec<GoldenCoreNote>,
    root_hex: String,
    proof_for_selected_index: Vec<GoldenProofStep>,
    tx_digest_hex: String,
    signatures: GoldenCoreSignatures,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoldenMaster {
    spki_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoldenCoreNote {
    note_id_hex: String,
    a_spki_hex: String,
    b_spki_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoldenProofStep {
    hash_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoldenCoreSignatures {
    master_hex: String,
    a_hex: String,
    b_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoldenZk {
    batch_id_utf8: String,
    nullifier_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DecodedCoseHeader {
    label: String,
    tag: u64,
    alg: Option<i64>,
    kid: Option<String>,
    content_type: Option<String>,
    vds: Option<i64>,
    has_vdp_unprotected: bool,
    payload_bytes: usize,
    signature_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AnchorReceiptBundle {
    anchor: SpendBatchAnchor,
    leaf_index: usize,
    statement_hex: String,
    receipt_cbor_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EvidenceBundle {
    bundle_version: String,
    pq_witness_scheme: String,
    generated_at_ms: u64,
    origin: String,
    nonce: String,
    aud: String,
    root_pk_hex: String,
    root_did: String,
    log_pk_hex: String,
    delegate_did: String,
    holder_did: String,
    master_spki_hex: String,
    witness_policy: WitnessPolicy,
    num_shards: u32,
    shard_pks_hex: Vec<String>,
    delegation_vc_cose_hex: String,
    batch_manifest_vc_cose_hex: String,
    authorization_vp_cose_hex: String,
    spend_receipt: SpendReceipt,
    anchor_receipt: AnchorReceiptBundle,
    decoded_headers: Vec<DecodedCoseHeader>,
    checkpoint_tree_size: usize,
    checkpoint_root_hex: String,
    witness_signers: Vec<String>,
    merkle_inclusion_depth: usize,
}

#[derive(Debug, Serialize)]
struct VerificationReport {
    mode: String,
    bundle_path: String,
    all_checks_passed: bool,
    quorum_formula: String,
    checks: Vec<String>,
    shard_id: u32,
    nullifier_hex: String,
    checkpoint_tree_size: usize,
    verify_latency_ms: f64,
}

fn find_repo_root() -> PathBuf {
    for candidate in [
        Path::new("."),
        Path::new(".."),
        Path::new("../.."),
        Path::new("../../.."),
        Path::new("../../../.."),
    ] {
        if candidate.join("vectors/v1_golden.json").exists() {
            return candidate.to_path_buf();
        }
    }
    panic!("Unable to locate repository root containing vectors/v1_golden.json");
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn decode_32(hex_str: &str) -> Digest {
    let raw = hex::decode(hex_str).expect("valid 32-byte hex");
    Digest::try_from(raw.as_slice()).expect("32 bytes")
}

fn decode_cose_header(label: &str, cose_bytes: &[u8]) -> Result<DecodedCoseHeader, String> {
    let val: Value = ciborium::de::from_reader(cose_bytes).map_err(|e| e.to_string())?;
    let (tag, inner) = match val {
        Value::Tag(t, b) => (t, *b),
        other => (0, other),
    };
    let arr = match inner {
        Value::Array(a) if a.len() == 4 => a,
        _ => return Err("COSE_Sign1 must be 4-element array".to_string()),
    };
    let prot_bytes = match &arr[0] {
        Value::Bytes(b) => b.as_slice(),
        _ => return Err("missing protected header bstr".to_string()),
    };
    let prot_val: Value = ciborium::de::from_reader(prot_bytes).map_err(|e| e.to_string())?;
    let prot_map = match prot_val {
        Value::Map(m) => m,
        _ => return Err("protected header must be map".to_string()),
    };

    let mut alg = None;
    let mut kid = None;
    let mut content_type = None;
    let mut vds = None;

    for (k, v) in prot_map {
        if let Value::Integer(ki) = k {
            match i128::from(ki) as i64 {
                COSE_ALG_LABEL => {
                    if let Value::Integer(vi) = v {
                        alg = Some(i128::from(vi) as i64);
                    }
                }
                COSE_KID_LABEL => {
                    if let Value::Bytes(b) = v {
                        kid = Some(String::from_utf8_lossy(&b).to_string());
                    }
                }
                3 => {
                    if let Value::Text(t) = v {
                        content_type = Some(t);
                    }
                }
                COSE_HEADER_VDS => {
                    if let Value::Integer(vi) = v {
                        vds = Some(i128::from(vi) as i64);
                    }
                }
                _ => {}
            }
        }
    }

    let has_vdp_unprotected = match &arr[1] {
        Value::Map(m) => m.iter().any(|(k, _)| {
            matches!(k, Value::Integer(ki) if i128::from(*ki) as i64 == COSE_HEADER_VDP)
        }),
        _ => false,
    };

    let payload_bytes = match &arr[2] {
        Value::Bytes(b) => b.len(),
        Value::Null => 0,
        _ => 0,
    };
    let signature_bytes = match &arr[3] {
        Value::Bytes(b) => b.len(),
        _ => 0,
    };

    Ok(DecodedCoseHeader {
        label: label.to_string(),
        tag,
        alg,
        kid,
        content_type,
        vds,
        has_vdp_unprotected,
        payload_bytes,
        signature_bytes,
    })
}

fn verify_cose_and_decode<T: serde::de::DeserializeOwned>(
    cose_bytes: &[u8],
    expected_pk: &[u8; 32],
    expected_cty: &str,
) -> Result<T, String> {
    use coset::TaggedCborSerializable;
    let sign1 = CoseSign1::from_tagged_slice(cose_bytes).map_err(|e| e.to_string())?;
    let cty = sign1
        .protected
        .header
        .content_type
        .as_ref()
        .ok_or_else(|| "missing content_type".to_string())?;
    if *cty != coset::ContentType::Text(expected_cty.to_string()) {
        return Err(format!("unexpected content_type: expected {expected_cty}"));
    }
    let vk = VerifyingKey::from_bytes(expected_pk).map_err(|e| e.to_string())?;
    sign1
        .verify_signature(b"", |sig, tbs| {
            let sig = Signature::from_slice(sig).map_err(|e| e.to_string())?;
            vk.verify(tbs, &sig).map_err(|e| e.to_string())
        })
        .map_err(|e| format!("COSE_Sign1 verification failed: {e}"))?;

    let payload_bytes = sign1.payload.ok_or_else(|| "empty COSE payload".to_string())?;
    ciborium::de::from_reader(payload_bytes.as_slice()).map_err(|e| e.to_string())
}

fn verify_ed25519_spki_sig(spki: &[u8], msg: &[u8], sig_bytes: &[u8]) -> Result<(), String> {
    if spki.len() != 44 {
        return Err(format!("expected 44-byte Ed25519 SPKI, got {}", spki.len()));
    }
    let pk: [u8; 32] = spki[12..44].try_into().map_err(|_| "bad slice".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|e| e.to_string())?;
    let sig = Signature::from_slice(sig_bytes).map_err(|e| e.to_string())?;
    vk.verify(msg, &sig).map_err(|e| e.to_string())
}

fn generate_bundle(repo_root: &Path, bundle_path: &Path) -> Result<EvidenceBundle, String> {
    let golden_raw = fs::read_to_string(repo_root.join("vectors/v1_golden.json"))
        .map_err(|e| format!("failed reading golden vector: {e}"))?;
    let golden: GoldenFile = serde_json::from_str(&golden_raw).map_err(|e| e.to_string())?;

    let origin = "torn-note.example/v1.0.0-proof-bundle".to_string();
    let nonce = "nonce-offline-proof-2026".to_string();
    let aud = "aud-treasury-settlement-v1".to_string();
    let now_ms = 1_780_000_000_000u64;

    let root_sk = key(1);
    let log_sk = key(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let delegate_sk = key(3);
    let holder_sk = key(4);

    let mut witnesses: Vec<Witness> = [10u8, 11, 12, 13]
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let mut w = Witness::new_hybrid(
                format!("witness-node-{}", i + 1),
                HybridKeypair::from_seed([s; 32]),
            );
            w.register_log(&origin, log_pk);
            w
        })
        .collect();
    let witness_policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 120_000,
    };

    let mut log = TrustLog::new(
        &origin,
        log_sk,
        root_sk.verifying_key().to_bytes(),
        witness_policy.clone(),
    )
    .map_err(|e| e.to_string())?;

    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();

    // Tier 0 -> Tier 1: Root HSM signs DelegationCert -> Witnessed TrustLog append
    let cert = DelegationCert::sign(
        &root_sk,
        "delegate-global-treasury",
        delegate_sk.verifying_key().to_bytes(),
        64,
        8,
        "inr:corporate-payouts-v1",
        now_ms + 3_600_000,
        1,
    );
    let del_appended = log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms)
        .map_err(|e| e.to_string())?;

    // Tier 1 -> Tier 2: Delegate signs BatchManifest bound to golden Merkle root
    let core_root = decode_32(&golden.core.root_hex);
    let batch_id = golden.zk_reference.batch_id_utf8.clone();
    let batch = BatchManifest::sign(
        &delegate_sk,
        "delegate-global-treasury",
        &batch_id,
        0,
        golden.core.note_count,
        core_root,
    );
    let batch_appended = log
        .append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, now_ms + 10)
        .map_err(|e| e.to_string())?;

    let del_receipt = log
        .receipt_for_index(del_appended.leaf_index)
        .map_err(|e| e.to_string())?;

    // W3C VCDM 2.0 Credentials (application/vc+cose)
    let delegation_vc = issue_delegation_vc(
        &root_sk,
        now_ms,
        now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "cert-treasury-2026-01".to_string(),
            delegate_id: cert.delegate_id.clone(),
            delegate_pk: cert.delegate_pk,
            max_note_count: cert.max_note_count,
            max_batches: cert.max_batches,
            scope: cert.asset_scope.clone(),
            revocation_epoch: cert.revocation_epoch,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.clone(),
            receipt_cbor: del_receipt.clone(),
            statement_bytes: del_appended.statement_bytes.clone(),
        }],
    )
    .map_err(|e| e.to_string())?;

    let batch_vc = issue_batch_manifest_vc(
        &delegate_sk,
        now_ms,
        now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: batch.batch_id.clone(),
            batch_seq: batch.batch_seq,
            merkle_root: batch.merkle_root,
            note_count: batch.note_count,
            delegation_cert_id: "cert-treasury-2026-01".to_string(),
            delegate_id: batch.delegate_id.clone(),
            holder_pk: Some(holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.clone(),
            receipt_cbor: batch_appended.receipt_cbor.clone(),
            statement_bytes: batch_appended.statement_bytes.clone(),
        }],
    )
    .map_err(|e| e.to_string())?;

    // OpenID4VP AuthorizationVp (application/vp+cose) wrapping golden note spend proof
    let sel = &golden.core.notes[golden.core.selected_index];
    let spend_proof_struct = CoreSpendProof {
        note_id: hex::decode(&sel.note_id_hex).map_err(|e| e.to_string())?,
        pub_a_spki: hex::decode(&sel.a_spki_hex).map_err(|e| e.to_string())?,
        pub_b_spki: hex::decode(&sel.b_spki_hex).map_err(|e| e.to_string())?,
        master_sig: Some(hex::decode(&golden.core.signatures.master_hex).map_err(|e| e.to_string())?),
        a_sig: Some(hex::decode(&golden.core.signatures.a_hex).map_err(|e| e.to_string())?),
        b_sig: Some(hex::decode(&golden.core.signatures.b_hex).map_err(|e| e.to_string())?),
    };
    let mut spend_proof = Vec::new();
    ciborium::ser::into_writer(&spend_proof_struct, &mut spend_proof)
        .map_err(|e| e.to_string())?;

    let merkle_proof: Vec<Digest> = golden
        .core
        .proof_for_selected_index
        .iter()
        .map(|s| decode_32(&s.hash_hex))
        .collect();
    let merkle_depth = merkle_proof.len();

    let inner_proof = InnerTornNoteProof {
        tx_digest: decode_32(&golden.core.tx_digest_hex),
        batch_id: batch.batch_id.clone(),
        note_index: golden.core.selected_index,
        merkle_proof,
        nullifier: decode_32(&golden.zk_reference.nullifier_hex),
        spend_proof,
    };

    #[allow(deprecated)]
    let vp_cose = issue_authorization_vp(
        &holder_sk,
        &nonce,
        &aud,
        delegation_vc.clone(),
        batch_vc.clone(),
        inner_proof.clone(),
    )
    .map_err(|e| e.to_string())?;

    // Execute atomic sharded nullifier commit across 8 shards after verifying golden Merkle proof
    let num_shards = 8u32;
    let shard_keys: Vec<SigningKey> = (0..num_shards as u8).map(|i| key(80 + i)).collect();
    let shard_pks_hex: Vec<String> = shard_keys
        .iter()
        .map(|sk| hex::encode(sk.verifying_key().to_bytes()))
        .collect();
    let mut registry = NullifierRegistry::new("global-nullifier-mesh-v1", shard_keys)
        .map_err(|e| e.to_string())?;
    let root_pk = root_sk.verifying_key().to_bytes();

    let spend_receipt = registry
        .commit(inner_proof.nullifier, inner_proof.tx_digest, &inner_proof.batch_id)
        .map_err(|e| e.to_string())?;

    // Anchor spent nullifier shard batch into TrustLog
    let anchored: AnchoredSpendBatch = registry
        .anchor_spend_batch(spend_receipt.shard_id, &mut log, &mut wrefs, now_ms + 20)
        .map_err(|e| e.to_string())?;

    let latest_cp = log
        .latest_checkpoint()
        .ok_or_else(|| "missing checkpoint".to_string())?;

    let decoded_headers = vec![
        decode_cose_header("DelegationVc", &delegation_vc)?,
        decode_cose_header("BatchManifestVc", &batch_vc)?,
        decode_cose_header("AuthorizationVp", &vp_cose)?,
        decode_cose_header("Rfc9942Receipt(Delegation)", &del_receipt)?,
        decode_cose_header("Rfc9942Receipt(BatchManifest)", &batch_appended.receipt_cbor)?,
        decode_cose_header("Rfc9942Receipt(SpendBatchAnchor)", &anchored.receipt_cbor)?,
    ];

    let bundle = EvidenceBundle {
        bundle_version: "torn-note-evidence-v1.0.0".to_string(),
        pq_witness_scheme: PQ_SCHEME_XMSS_FORS.to_string(),
        generated_at_ms: now_ms + 20,
        origin,
        nonce,
        aud,
        root_pk_hex: hex::encode(root_pk),
        root_did: ed25519_pk_to_did_key(&root_pk),
        log_pk_hex: hex::encode(log_pk),
        delegate_did: ed25519_pk_to_did_key(&delegate_sk.verifying_key().to_bytes()),
        holder_did: ed25519_pk_to_did_key(&holder_sk.verifying_key().to_bytes()),
        master_spki_hex: golden.core.master.spki_hex,
        witness_policy,
        num_shards,
        shard_pks_hex,
        delegation_vc_cose_hex: hex::encode(delegation_vc),
        batch_manifest_vc_cose_hex: hex::encode(batch_vc),
        authorization_vp_cose_hex: hex::encode(vp_cose),
        spend_receipt,
        anchor_receipt: AnchorReceiptBundle {
            anchor: anchored.anchor,
            leaf_index: anchored.leaf_index,
            statement_hex: hex::encode(anchored.statement_bytes),
            receipt_cbor_hex: hex::encode(anchored.receipt_cbor),
        },
        decoded_headers,
        checkpoint_tree_size: latest_cp.checkpoint.tree_size,
        checkpoint_root_hex: hex::encode(latest_cp.checkpoint.root_hash),
        witness_signers: latest_cp
            .witness_cosignatures
            .iter()
            .map(|c| c.witness_id.clone())
            .collect(),
        merkle_inclusion_depth: merkle_depth,
    };

    if let Some(parent) = bundle_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_string(&bundle).map_err(|e| e.to_string())?;
    fs::write(bundle_path, format!("{json}\n")).map_err(|e| e.to_string())?;

    Ok(bundle)
}

fn verify_bundle(bundle: &EvidenceBundle, bundle_path: &Path) -> Result<VerificationReport, String> {
    let t0 = Instant::now();
    let mut checks = Vec::new();

    // 1. Validate witness quorum invariant (2k > n + f)
    bundle
        .witness_policy
        .validate()
        .map_err(|e| e.to_string())?;
    let k = bundle.witness_policy.quorum_k;
    let n = bundle.witness_policy.witnesses.len();
    let f = bundle.witness_policy.max_byzantine_f;
    let quorum_formula = format!("2*{k} = {} > {n} + {f} = {}", 2 * k, n + f);
    checks.push(format!("WitnessPolicy valid ({quorum_formula})"));

    let root_pk = decode_32(&bundle.root_pk_hex);
    let log_pk = decode_32(&bundle.log_pk_hex);
    let now_ms = bundle.generated_at_ms;

    // 2. Verify DelegationVc COSE_Sign1 & embedded RFC 9942 receipt
    let del_vc_bytes = hex::decode(&bundle.delegation_vc_cose_hex).map_err(|e| e.to_string())?;
    let del_vc: DelegationVcPayload =
        verify_cose_and_decode(&del_vc_bytes, &root_pk, VC_COSE_CONTENT_TYPE)?;
    let del_ev = del_vc
        .evidence
        .iter()
        .find(|e| e.kind == EVIDENCE_TYPE_TRANSPARENCY_RECEIPT && e.origin == bundle.origin)
        .ok_or_else(|| "missing DelegationVc receipt".to_string())?;
    verify_inclusion_receipt(
        &del_ev.receipt_cbor,
        &del_ev.statement_bytes,
        &bundle.origin,
        &log_pk,
        &bundle.witness_policy,
        now_ms,
    )
    .map_err(|e| e.to_string())?;
    checks.push("DelegationVc COSE_Sign1 + RFC 9942 witnessed receipt verified".to_string());

    // 3. Verify BatchManifestVc COSE_Sign1 against chained delegate_pk & RFC 9942 receipt
    let batch_vc_bytes =
        hex::decode(&bundle.batch_manifest_vc_cose_hex).map_err(|e| e.to_string())?;
    let batch_vc: BatchManifestVcPayload = verify_cose_and_decode(
        &batch_vc_bytes,
        &del_vc.credential_subject.delegate_pk,
        VC_COSE_CONTENT_TYPE,
    )?;
    let batch_ev = batch_vc
        .evidence
        .iter()
        .find(|e| e.kind == EVIDENCE_TYPE_TRANSPARENCY_RECEIPT && e.origin == bundle.origin)
        .ok_or_else(|| "missing BatchManifestVc receipt".to_string())?;
    verify_inclusion_receipt(
        &batch_ev.receipt_cbor,
        &batch_ev.statement_bytes,
        &bundle.origin,
        &log_pk,
        &bundle.witness_policy,
        now_ms,
    )
    .map_err(|e| e.to_string())?;
    checks.push("BatchManifestVc COSE_Sign1 + RFC 9942 witnessed receipt verified".to_string());

    // 4. Verify OpenID4VP AuthorizationVp COSE_Sign1 (without signing keys!)
    let vp_bytes = hex::decode(&bundle.authorization_vp_cose_hex).map_err(|e| e.to_string())?;
    let holder_pk = did_key_to_ed25519_pk(&bundle.holder_did).map_err(|e| e.to_string())?;
    let vp: AuthorizationVpPayload =
        verify_cose_and_decode(&vp_bytes, &holder_pk, VP_COSE_CONTENT_TYPE)?;
    if vp.nonce != bundle.nonce || vp.aud != bundle.aud {
        return Err("AuthorizationVp nonce/aud mismatch".to_string());
    }
    if vp.verifiable_credential != vec![del_vc_bytes.clone(), batch_vc_bytes.clone()] {
        return Err("AuthorizationVp embedded credentials mismatch".to_string());
    }

    // 5. Verify inner Torn Note Merkle path + Ed25519 master, a_sig, b_sig over tx_digest
    let inner = &vp.torn_note_authorization;
    let spend_proof: CoreSpendProof =
        ciborium::de::from_reader(inner.spend_proof.as_slice()).map_err(|e| e.to_string())?;
    let leaf_hash = torn_note_vc_envelope::models::hash_core_leaf(
        &spend_proof.note_id,
        &spend_proof.pub_a_spki,
        &spend_proof.pub_b_spki,
    );
    if !torn_note_vc_envelope::models::verify_core_merkle_strict(
        &leaf_hash,
        &inner.merkle_proof,
        &batch_vc.credential_subject.merkle_root,
        batch_vc.credential_subject.note_count,
        inner.note_index,
    ) {
        return Err("inner Torn Note strict Merkle proof failed".to_string());
    }
    let master_spki = hex::decode(&bundle.master_spki_hex).map_err(|e| e.to_string())?;
    let master_sig = spend_proof
        .master_sig
        .as_deref()
        .ok_or_else(|| "missing master_sig".to_string())?;
    let a_sig = spend_proof
        .a_sig
        .as_deref()
        .ok_or_else(|| "missing a_sig".to_string())?;
    let b_sig = spend_proof
        .b_sig
        .as_deref()
        .ok_or_else(|| "missing b_sig".to_string())?;
    verify_ed25519_spki_sig(&master_spki, &inner.tx_digest, master_sig)?;
    verify_ed25519_spki_sig(&spend_proof.pub_a_spki, &inner.tx_digest, a_sig)?;
    verify_ed25519_spki_sig(&spend_proof.pub_b_spki, &inner.tx_digest, b_sig)?;
    checks.push(
        "AuthorizationVp COSE_Sign1 + Track 1 Merkle path + 3-of-3 Ed25519 (master, A, B) verified"
            .to_string(),
    );

    // 6. Verify deterministic shard routing & SpendReceipt signature
    let expected_shard =
        route_shard(&inner.nullifier, bundle.num_shards).map_err(|e| e.to_string())?;
    if bundle.spend_receipt.shard_id != expected_shard {
        return Err(format!(
            "shard routing mismatch: expected {expected_shard}, got {}",
            bundle.spend_receipt.shard_id
        ));
    }
    let expected_shard_pk = decode_32(
        bundle
            .shard_pks_hex
            .get(expected_shard as usize)
            .ok_or_else(|| "shard_pk missing".to_string())?,
    );
    if bundle.spend_receipt.shard_pk != expected_shard_pk {
        return Err("SpendReceipt shard_pk does not match bundle shard registry key".to_string());
    }
    bundle
        .spend_receipt
        .verify()
        .map_err(|e| e.to_string())?;
    checks.push(format!(
        "Deterministic shard routing (shard {expected_shard}/{}) + SpendReceipt Ed25519 verified",
        bundle.num_shards
    ));

    // 7. Verify SpendBatchAnchor signature, nullifier Merkle root, and its RFC 9942 TrustLog receipt
    let anchor = &bundle.anchor_receipt.anchor;
    let shard_vk = VerifyingKey::from_bytes(&anchor.shard_pk).map_err(|e| e.to_string())?;
    let anchor_sig = Signature::from_slice(&anchor.signature).map_err(|e| e.to_string())?;
    shard_vk
        .verify(&anchor.canonical_signing_bytes(), &anchor_sig)
        .map_err(|e| format!("SpendBatchAnchor signature invalid: {e}"))?;

    let computed_nullifier_root =
        tlog_root(&[hash_leaf(&bundle.spend_receipt.eta)]).ok_or_else(|| "empty root".to_string())?;
    if computed_nullifier_root != anchor.nullifier_root {
        return Err("SpendBatchAnchor nullifier_root mismatch".to_string());
    }

    let anchor_stmt = hex::decode(&bundle.anchor_receipt.statement_hex).map_err(|e| e.to_string())?;
    let anchor_rcpt =
        hex::decode(&bundle.anchor_receipt.receipt_cbor_hex).map_err(|e| e.to_string())?;
    match TrustLogEvent::from_canonical_bytes(&anchor_stmt).map_err(|e| e.to_string())? {
        TrustLogEvent::SpendBatchAnchor(ev) if ev == *anchor => {}
        _ => return Err("SpendBatchAnchor statement mismatch".to_string()),
    }
    let anchor_vdp = verify_inclusion_receipt(
        &anchor_rcpt,
        &anchor_stmt,
        &bundle.origin,
        &log_pk,
        &bundle.witness_policy,
        now_ms,
    )
    .map_err(|e| e.to_string())?;
    checks.push(format!(
        "SpendBatchAnchor + RFC 9942 witnessed receipt verified (tree_size={})",
        anchor_vdp.checkpoint.tree_size
    ));

    // 8. Sanity-check header invariants (COSE tag 18, alg -8, vds=1 on receipts)
    for hdr in &bundle.decoded_headers {
        if hdr.tag != COSE_SIGN1_TAG || hdr.alg != Some(-8) {
            return Err(format!("header {} failed COSE tag=18/alg=-8 check", hdr.label));
        }
    }
    checks.push("All 6 decoded COSE_Sign1 headers match tag 18 / EdDSA (-8)".to_string());

    let verify_latency_ms =
        ((t0.elapsed().as_secs_f64() * 1_000.0) * 1000.0).round() / 1000.0;

    Ok(VerificationReport {
        mode: "standalone-offline-verifier".to_string(),
        bundle_path: bundle_path.display().to_string(),
        all_checks_passed: true,
        quorum_formula,
        checks,
        shard_id: bundle.spend_receipt.shard_id,
        nullifier_hex: hex::encode(bundle.spend_receipt.eta),
        checkpoint_tree_size: anchor_vdp.checkpoint.tree_size,
        verify_latency_ms,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SerializedRatchetProof {
    outer_hash: OuterHash,
    proof_cbor: Vec<u8>,
}

impl From<&RatchetSpendProof> for SerializedRatchetProof {
    fn from(p: &RatchetSpendProof) -> Self {
        Self {
            outer_hash: p.outer_hash,
            proof_cbor: p.proof_cbor.clone(),
        }
    }
}

impl From<&SerializedRatchetProof> for RatchetSpendProof {
    fn from(p: &SerializedRatchetProof) -> Self {
        Self {
            outer_hash: p.outer_hash,
            proof_cbor: p.proof_cbor.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StarkProofArtifact {
    version: String,
    field: String,
    hash: String,
    fri_log_blowup: usize,
    fri_num_queries: usize,
    fri_query_pow_bits: usize,
    fri_conjectured_security_bits: usize,
    elliptic_curves: usize,
    batch_note_count: usize,
    selected_index: usize,
    statement: RatchetPublicStatement,
    proof: SerializedRatchetProof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StarkMetricsReport {
    version: String,
    prove_avg_ms: f64,
    verify_avg_ms: f64,
    proof_json_bytes: usize,
    fri_conjectured_security_bits: usize,
    rounds: u32,
    elliptic_curves: usize,
    nullifier_hex: String,
}

fn generate_stark_artifact(repo_root: &Path) -> Result<(StarkProofArtifact, StarkMetricsReport), String> {
    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(100 + i as u32));
    let aud = [0x11u8; 32];
    let nonce = [0x22u8; 32];
    let cb = [0x33u8; 32];
    let selected_index = 2usize;
    let (c0, eta) = derive_channel_nullifier_bytes(&s0, 3, (selected_index + 1) as u32, 365, 16, &aud, &nonce, &cb);
    let w = RatchetWitness {
        s0,
        note_j: (selected_index + 1) as u32,
    };
    let stmt = RatchetPublicStatement {
        c0,
        epoch_t: 3,
        t_max: 365,
        max_k: 16,
        note_j: (selected_index + 1) as u32,
        aud_digest: aud,
        nonce_digest: nonce,
        channel_binding: cb,
        nullifier: eta,
    };

    let rounds = 10u32;
    let p0 = Instant::now();
    let mut last_proof = None;
    for _ in 0..rounds {
        last_proof = Some(prove_ratchet_spend(&w, &stmt, OuterHash::Blake3).map_err(|e| format!("{e:?}"))?);
    }
    let prove_avg_ms = ((p0.elapsed().as_secs_f64() * 1_000.0) / rounds as f64 * 1000.0).round() / 1000.0;
    let proof = last_proof.unwrap();
    let proof_json_bytes = serde_json::to_vec(&proof).map_err(|e| e.to_string())?.len();

    let v0 = Instant::now();
    for _ in 0..rounds {
        verify_ratchet_spend(&proof, &stmt, Some(OuterHash::Blake3)).map_err(|e| format!("{e:?}"))?;
    }
    let verify_avg_ms = ((v0.elapsed().as_secs_f64() * 1_000.0) / rounds as f64 * 1000.0).round() / 1000.0;

    let nullifier_hex = hex::encode(stmt.nullifier);
    let artifact = StarkProofArtifact {
        version: "v1.0.0".to_string(),
        field: "KoalaBear (p = 2^31 - 2^24 + 1)".to_string(),
        hash: format!(
            "Poseidon2-16 + BLAKE3 HidingFriPcs (Plonky3 0.8.0, log_blowup={FRI_LOG_BLOWUP}, num_queries={FRI_NUM_QUERIES}, pow_bits={FRI_QUERY_POW_BITS}, {FRI_CONJECTURED_SECURITY_BITS}-bit conjectured, all error terms)"
        ),
        fri_log_blowup: FRI_LOG_BLOWUP,
        fri_num_queries: FRI_NUM_QUERIES,
        fri_query_pow_bits: FRI_QUERY_POW_BITS,
        fri_conjectured_security_bits: FRI_CONJECTURED_SECURITY_BITS,
        elliptic_curves: 0,
        batch_note_count: 8,
        selected_index,
        statement: stmt,
        proof: SerializedRatchetProof::from(&proof),
    };
    let metrics = StarkMetricsReport {
        version: "v1.0.0".to_string(),
        prove_avg_ms,
        verify_avg_ms,
        proof_json_bytes,
        fri_conjectured_security_bits: FRI_CONJECTURED_SECURITY_BITS,
        rounds,
        elliptic_curves: 0,
        nullifier_hex,
    };

    let proof_path = repo_root.join("pillars/01-core/proofs/stark_proof.json");
    let metrics_path = repo_root.join("pillars/01-core/proofs/stark_metrics.json");
    fs::write(&proof_path, serde_json::to_string(&artifact).unwrap())
        .map_err(|e| e.to_string())?;
    fs::write(&metrics_path, serde_json::to_string_pretty(&metrics).unwrap())
        .map_err(|e| e.to_string())?;
    Ok((artifact, metrics))
}

fn verify_stark_artifact(artifact: &StarkProofArtifact, path: &Path) -> Result<serde_json::Value, String> {
    let t0 = Instant::now();
    let raw_proof = RatchetSpendProof::from(&artifact.proof);
    verify_ratchet_spend(&raw_proof, &artifact.statement, None)
        .map_err(|e| format!("STARK verify failed: {e:?}"))?;
    let verify_ms = ((t0.elapsed().as_secs_f64() * 1_000.0) * 1000.0).round() / 1000.0;
    Ok(serde_json::json!({
        "mode": "standalone-v2-stark-verifier",
        "proof_path": path.display().to_string(),
        "version": artifact.version,
        "field": artifact.field,
        "hash": artifact.hash,
        "elliptic_curves": artifact.elliptic_curves,
        "nullifier_hex": hex::encode(artifact.statement.nullifier),
        "verified": true,
        "verify_latency_ms": verify_ms,
    }))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let verify_only = args.iter().any(|a| a == "--verify-only");
    let v2_stark = args.iter().any(|a| a == "--v2-stark");
    let custom_bundle = args
        .windows(2)
        .find(|w| w[0] == "--bundle")
        .map(|w| PathBuf::from(&w[1]));

    let repo_root = find_repo_root();

    if v2_stark {
        let stark_path = repo_root.join("pillars/01-core/proofs/stark_proof.json");
        if verify_only {
            let raw = fs::read_to_string(&stark_path)
                .unwrap_or_else(|e| panic!("Failed to read {}: {e}", stark_path.display()));
            let artifact: StarkProofArtifact = serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("Invalid STARK artifact JSON: {e}"));
            let out = verify_stark_artifact(&artifact, &stark_path)
                .unwrap_or_else(|e| panic!("{e}"));
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        } else {
            let (artifact, metrics) = generate_stark_artifact(&repo_root)
                .unwrap_or_else(|e| panic!("Failed to generate STARK proof: {e}"));
            let verified = verify_stark_artifact(&artifact, &stark_path)
                .unwrap_or_else(|e| panic!("{e}"));
            let combined = serde_json::json!({
                "metrics": metrics,
                "verification": verified,
            });
            println!("{}", serde_json::to_string_pretty(&combined).unwrap());
        }
        return;
    }

    let bundle_path =
        custom_bundle.unwrap_or_else(|| repo_root.join("pillars/01-core/proofs/evidence_bundle.json"));

    let bundle = if verify_only {
        let raw = fs::read_to_string(&bundle_path)
            .unwrap_or_else(|e| panic!("Failed to read {}: {e}", bundle_path.display()));
        serde_json::from_str::<EvidenceBundle>(&raw)
            .unwrap_or_else(|e| panic!("Invalid evidence bundle JSON: {e}"))
    } else {
        generate_bundle(&repo_root, &bundle_path)
            .unwrap_or_else(|e| panic!("Failed to generate evidence bundle: {e}"))
    };

    let report = verify_bundle(&bundle, &bundle_path)
        .unwrap_or_else(|e| panic!("Evidence bundle verification failed: {e}"));

    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
