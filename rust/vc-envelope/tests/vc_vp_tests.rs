use std::fs;
use std::path::Path;

use ciborium::value::Value;
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::shard::RegistryError;
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, RevocationEvent, TrustLogEvent};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::{
    issue_authorization_vp, issue_batch_manifest_vc, issue_delegation_vc, verify_and_spend_vp,
    RevocationView, VcError,
};
use torn_note_vc_envelope::did::{did_key_to_ed25519_pk, ed25519_pk_to_did_key};
use torn_note_vc_envelope::models::{
    BatchManifestSubjectClaims, BatchManifestVcPayload, CoreSpendProof, DelegationSubjectClaims,
    InnerTornNoteProof, TransparencyLogEvidence, EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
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
    notes: Vec<GoldenCoreNote>,
    root_hex: String,
    proof_for_selected_index: Vec<GoldenProofStep>,
    tx_digest_hex: String,
    signatures: GoldenCoreSignatures,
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

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn decode_32(hex_str: &str) -> [u8; 32] {
    let raw = hex::decode(hex_str).expect("valid hex");
    <[u8; 32]>::try_from(raw.as_slice()).expect("32 bytes")
}

fn load_golden() -> GoldenFile {
    let path = [
        Path::new("../vectors/v1_golden.json"),
        Path::new("../../vectors/v1_golden.json"),
        Path::new("vectors/v1_golden.json"),
    ]
    .into_iter()
    .find(|p| p.exists())
    .expect("vectors/v1_golden.json not found");
    let raw = fs::read_to_string(path).expect("read golden file");
    serde_json::from_str(&raw).expect("parse golden file")
}

struct TestEnv {
    origin: String,
    root_sk: SigningKey,
    log_pk: [u8; 32],
    delegate_sk: SigningKey,
    holder_sk: SigningKey,
    witness_policy: WitnessPolicy,
    witnesses: Vec<Witness>,
    log: TrustLog,
    registry: NullifierRegistry,
    delegation_vc: Vec<u8>,
    batch_vc: Vec<u8>,
    inner_proof: InnerTornNoteProof,
    now_ms: u64,
}

fn setup_env() -> TestEnv {
    let golden = load_golden();
    let origin = "torn-note.example/vc-e2e".to_string();
    let root_sk = key(1);
    let log_sk = key(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let delegate_sk = key(3);
    let holder_sk = key(4);
    let now_ms = 1_780_000_000_000u64;

    let mut witnesses: Vec<Witness> = [10u8, 11, 12, 13]
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let mut w = Witness::new(format!("w{i}"), key(s));
            w.register_log(&origin, log_pk);
            w
        })
        .collect();
    let witness_policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 60_000,
    };
    let mut log = TrustLog::new(
        &origin,
        log_sk,
        root_sk.verifying_key().to_bytes(),
        witness_policy.clone(),
    )
    .unwrap();
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();

    let cert = DelegationCert::sign(
        &root_sk,
        "delegate-acme",
        delegate_sk.verifying_key().to_bytes(),
        10,
        4,
        "inr:payouts-v1",
        now_ms + 3_600_000,
        1,
    );
    let del_appended = log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms)
        .unwrap();

    let core_root = decode_32(&golden.core.root_hex);
    let batch_id = golden.zk_reference.batch_id_utf8.clone();
    let batch = BatchManifest::sign(
        &delegate_sk,
        "delegate-acme",
        &batch_id,
        0,
        golden.core.note_count,
        core_root,
    );
    let batch_appended = log
        .append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, now_ms + 10)
        .unwrap();

    // Refresh DelegationVc's receipt against latest checkpoint so witnesses & checkpoint stay aligned.
    let del_receipt = log.receipt_for_index(del_appended.leaf_index).unwrap();
    drop(wrefs);

    let delegation_vc = issue_delegation_vc(
        &root_sk,
        now_ms,
        now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "cert-acme-001".to_string(),
            delegate_id: cert.delegate_id,
            delegate_pk: cert.delegate_pk,
            max_note_count: cert.max_note_count,
            max_batches: cert.max_batches,
            scope: cert.asset_scope,
            revocation_epoch: cert.revocation_epoch,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.clone(),
            receipt_cbor: del_receipt,
            statement_bytes: del_appended.statement_bytes,
        }],
    )
    .unwrap();

    let batch_vc = issue_batch_manifest_vc(
        &delegate_sk,
        now_ms,
        now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: batch.batch_id.clone(),
            batch_seq: batch.batch_seq,
            merkle_root: batch.merkle_root,
            note_count: batch.note_count,
            delegation_cert_id: "cert-acme-001".to_string(),
            delegate_id: batch.delegate_id,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.clone(),
            receipt_cbor: batch_appended.receipt_cbor,
            statement_bytes: batch_appended.statement_bytes,
        }],
    )
    .unwrap();

    let sel = &golden.core.notes[golden.core.selected_index];
    let spend_proof_struct = CoreSpendProof {
        note_id: hex::decode(&sel.note_id_hex).unwrap(),
        pub_a_spki: hex::decode(&sel.a_spki_hex).unwrap(),
        pub_b_spki: hex::decode(&sel.b_spki_hex).unwrap(),
        master_sig: Some(hex::decode(&golden.core.signatures.master_hex).unwrap()),
        a_sig: Some(hex::decode(&golden.core.signatures.a_hex).unwrap()),
        b_sig: Some(hex::decode(&golden.core.signatures.b_hex).unwrap()),
    };
    let mut spend_proof = Vec::new();
    ciborium::ser::into_writer(&spend_proof_struct, &mut spend_proof).unwrap();

    let merkle_proof = golden
        .core
        .proof_for_selected_index
        .iter()
        .map(|s| decode_32(&s.hash_hex))
        .collect();
    let inner_proof = InnerTornNoteProof {
        tx_digest: decode_32(&golden.core.tx_digest_hex),
        batch_id,
        note_index: golden.core.selected_index,
        merkle_proof,
        nullifier: decode_32(&golden.zk_reference.nullifier_hex),
        spend_proof,
    };

    let registry = NullifierRegistry::new(
        "vc-e2e-registry",
        (0..4u8).map(|i| key(80 + i)).collect(),
    )
    .unwrap();

    TestEnv {
        origin,
        root_sk,
        log_pk,
        delegate_sk,
        holder_sk,
        witness_policy,
        witnesses,
        log,
        registry,
        delegation_vc,
        batch_vc,
        inner_proof,
        now_ms: now_ms + 20,
    }
}

#[test]
fn did_key_round_trips_ed25519() {
    let pk = key(9).verifying_key().to_bytes();
    let did = ed25519_pk_to_did_key(&pk);
    assert!(did.starts_with("did:key:z6Mk"));
    assert_eq!(did_key_to_ed25519_pk(&did).unwrap(), pk);
}

#[test]
fn valid_openid4vp_presentation_verifies_and_spends_nullifier() {
    let mut env = setup_env();
    let vp = issue_authorization_vp(
        &env.holder_sk,
        "nonce-oid4vp-9981",
        "https://verifier.merchant.example",
        env.delegation_vc.clone(),
        env.batch_vc.clone(),
        env.inner_proof.clone(),
    )
    .unwrap();

    let (spend_receipt, summary) = verify_and_spend_vp(
        &vp,
        "nonce-oid4vp-9981",
        "https://verifier.merchant.example",
        &env.root_sk.verifying_key().to_bytes(),
        &env.log_pk,
        &env.origin,
        &env.witness_policy,
        &RevocationView::default(),
        &mut env.registry,
        env.now_ms,
    )
    .unwrap();

    spend_receipt.verify().unwrap();
    assert_eq!(summary.batch_id, env.inner_proof.batch_id);
    assert_eq!(summary.note_index, 2);
    assert_eq!(summary.nullifier, env.inner_proof.nullifier);
    assert_eq!(env.registry.commit_count(&env.inner_proof.nullifier), 1);
}

#[test]
fn wrong_nonce_or_aud_replay_is_rejected() {
    let mut env = setup_env();
    let vp = issue_authorization_vp(
        &env.holder_sk,
        "nonce-good",
        "https://verifier-a.example",
        env.delegation_vc.clone(),
        env.batch_vc.clone(),
        env.inner_proof.clone(),
    )
    .unwrap();

    assert!(matches!(
        verify_and_spend_vp(
            &vp,
            "nonce-wrong",
            "https://verifier-a.example",
            &env.root_sk.verifying_key().to_bytes(),
            &env.log_pk,
            &env.origin,
            &env.witness_policy,
            &RevocationView::default(),
            &mut env.registry,
            env.now_ms,
        ),
        Err(VcError::ChallengeMismatch(_))
    ));
    assert!(matches!(
        verify_and_spend_vp(
            &vp,
            "nonce-good",
            "https://verifier-b.example",
            &env.root_sk.verifying_key().to_bytes(),
            &env.log_pk,
            &env.origin,
            &env.witness_policy,
            &RevocationView::default(),
            &mut env.registry,
            env.now_ms,
        ),
        Err(VcError::ChallengeMismatch(_))
    ));
    assert_eq!(env.registry.commit_count(&env.inner_proof.nullifier), 0);
}

#[test]
fn broken_issuer_to_delegate_key_chain_is_rejected() {
    let mut env = setup_env();
    let rogue_delegate_sk = key(99);

    // Extract original BatchManifestVc payload/claims & re-sign with rogue delegate key.
    let orig_cose: Value = ciborium::de::from_reader(env.batch_vc.as_slice()).unwrap();
    let payload_bytes = match orig_cose {
        Value::Tag(18, inner) => match *inner {
            Value::Array(arr) => match &arr[2] {
                Value::Bytes(b) => b.clone(),
                _ => panic!("expected payload bytes"),
            },
            _ => panic!("expected array"),
        },
        _ => panic!("expected COSE_Sign1"),
    };
    let batch_payload: BatchManifestVcPayload =
        ciborium::de::from_reader(payload_bytes.as_slice()).unwrap();

    let forged_batch_vc = issue_batch_manifest_vc(
        &rogue_delegate_sk,
        batch_payload.valid_from,
        batch_payload.valid_until,
        batch_payload.credential_subject,
        batch_payload.evidence,
    )
    .unwrap();

    let vp = issue_authorization_vp(
        &env.holder_sk,
        "nonce-chain",
        "https://verifier.example",
        env.delegation_vc.clone(),
        forged_batch_vc,
        env.inner_proof.clone(),
    )
    .unwrap();

    assert!(matches!(
        verify_and_spend_vp(
            &vp,
            "nonce-chain",
            "https://verifier.example",
            &env.root_sk.verifying_key().to_bytes(),
            &env.log_pk,
            &env.origin,
            &env.witness_policy,
            &RevocationView::default(),
            &mut env.registry,
            env.now_ms,
        ),
        Err(VcError::InvalidSignature(_)) | Err(VcError::BrokenKeyChain(_))
    ));
    assert_eq!(env.registry.commit_count(&env.inner_proof.nullifier), 0);
}

#[test]
fn tampered_evidence_receipt_is_rejected() {
    let mut env = setup_env();

    let orig_cose: Value = ciborium::de::from_reader(env.batch_vc.as_slice()).unwrap();
    let payload_bytes = match orig_cose {
        Value::Tag(18, inner) => match *inner {
            Value::Array(arr) => match &arr[2] {
                Value::Bytes(b) => b.clone(),
                _ => panic!("expected payload bytes"),
            },
            _ => panic!("expected array"),
        },
        _ => panic!("expected COSE_Sign1"),
    };
    let mut batch_payload: BatchManifestVcPayload =
        ciborium::de::from_reader(payload_bytes.as_slice()).unwrap();
    let last_idx = batch_payload.evidence[0].receipt_cbor.len() - 1;
    batch_payload.evidence[0].receipt_cbor[last_idx] ^= 0xff;

    let tampered_batch_vc = issue_batch_manifest_vc(
        &env.delegate_sk,
        batch_payload.valid_from,
        batch_payload.valid_until,
        batch_payload.credential_subject,
        batch_payload.evidence,
    )
    .unwrap();

    let vp = issue_authorization_vp(
        &env.holder_sk,
        "nonce-ev",
        "https://verifier.example",
        env.delegation_vc.clone(),
        tampered_batch_vc,
        env.inner_proof.clone(),
    )
    .unwrap();

    assert!(matches!(
        verify_and_spend_vp(
            &vp,
            "nonce-ev",
            "https://verifier.example",
            &env.root_sk.verifying_key().to_bytes(),
            &env.log_pk,
            &env.origin,
            &env.witness_policy,
            &RevocationView::default(),
            &mut env.registry,
            env.now_ms,
        ),
        Err(VcError::TrustLogReceipt(_))
    ));
    assert_eq!(env.registry.commit_count(&env.inner_proof.nullifier), 0);
}

#[test]
fn double_spend_through_vp_returns_double_spend_conflict() {
    let mut env = setup_env();

    let vp1 = issue_authorization_vp(
        &env.holder_sk,
        "nonce-1",
        "https://verifier.example",
        env.delegation_vc.clone(),
        env.batch_vc.clone(),
        env.inner_proof.clone(),
    )
    .unwrap();

    verify_and_spend_vp(
        &vp1,
        "nonce-1",
        "https://verifier.example",
        &env.root_sk.verifying_key().to_bytes(),
        &env.log_pk,
        &env.origin,
        &env.witness_policy,
        &RevocationView::default(),
        &mut env.registry,
        env.now_ms,
    )
    .unwrap();

    // Second VP presents a different tx_digest for the same nullifier (same preimage without signatures).
    let sel_proof: CoreSpendProof =
        ciborium::de::from_reader(env.inner_proof.spend_proof.as_slice()).unwrap();
    let unsigned_spend = CoreSpendProof {
        note_id: sel_proof.note_id,
        pub_a_spki: sel_proof.pub_a_spki,
        pub_b_spki: sel_proof.pub_b_spki,
        master_sig: None,
        a_sig: None,
        b_sig: None,
    };
    let mut unsigned_bytes = Vec::new();
    ciborium::ser::into_writer(&unsigned_spend, &mut unsigned_bytes).unwrap();

    let mut second_inner = env.inner_proof.clone();
    second_inner.tx_digest[0] ^= 0x01;
    second_inner.spend_proof = unsigned_bytes;

    let vp2 = issue_authorization_vp(
        &env.holder_sk,
        "nonce-2",
        "https://verifier.example",
        env.delegation_vc.clone(),
        env.batch_vc.clone(),
        second_inner,
    )
    .unwrap();

    assert!(matches!(
        verify_and_spend_vp(
            &vp2,
            "nonce-2",
            "https://verifier.example",
            &env.root_sk.verifying_key().to_bytes(),
            &env.log_pk,
            &env.origin,
            &env.witness_policy,
            &RevocationView::default(),
            &mut env.registry,
            env.now_ms,
        ),
        Err(VcError::Registry(RegistryError::DoubleSpendConflict { .. }))
    ));
}

#[test]
fn revoked_delegate_or_batch_is_rejected() {
    // 1. Verifier minimum revocation_epoch floor rejects older DelegationVc.
    let mut env_epoch = setup_env();
    let vp_epoch = issue_authorization_vp(
        &env_epoch.holder_sk,
        "nonce-epoch",
        "https://verifier.example",
        env_epoch.delegation_vc.clone(),
        env_epoch.batch_vc.clone(),
        env_epoch.inner_proof.clone(),
    )
    .unwrap();
    let min_floor = RevocationView {
        min_revocation_epoch: 2,
        revocations: Vec::new(),
    };
    assert!(matches!(
        verify_and_spend_vp(
            &vp_epoch,
            "nonce-epoch",
            "https://verifier.example",
            &env_epoch.root_sk.verifying_key().to_bytes(),
            &env_epoch.log_pk,
            &env_epoch.origin,
            &env_epoch.witness_policy,
            &min_floor,
            &mut env_epoch.registry,
            env_epoch.now_ms,
        ),
        Err(VcError::Revoked(_))
    ));
    assert_eq!(env_epoch.registry.commit_count(&env_epoch.inner_proof.nullifier), 0);

    // 2. Committed RevocationEvent targeting delegate_id rejects DelegationVc.
    let mut env_del = setup_env();
    let rev_del = RevocationEvent::sign(&env_del.root_sk, "delegate-acme", 1, "key rotation");
    {
        let mut wrefs: Vec<&mut Witness> = env_del.witnesses.iter_mut().collect();
        env_del
            .log
            .append_with_witnesses(TrustLogEvent::Revoke(rev_del), &mut wrefs, env_del.now_ms)
            .unwrap();
    }
    let del_view = RevocationView::from_trust_log(&env_del.log, 0).unwrap();
    let vp_del = issue_authorization_vp(
        &env_del.holder_sk,
        "nonce-rev-del",
        "https://verifier.example",
        env_del.delegation_vc.clone(),
        env_del.batch_vc.clone(),
        env_del.inner_proof.clone(),
    )
    .unwrap();
    assert!(matches!(
        verify_and_spend_vp(
            &vp_del,
            "nonce-rev-del",
            "https://verifier.example",
            &env_del.root_sk.verifying_key().to_bytes(),
            &env_del.log_pk,
            &env_del.origin,
            &env_del.witness_policy,
            &del_view,
            &mut env_del.registry,
            env_del.now_ms + 1,
        ),
        Err(VcError::Revoked(_))
    ));
    assert_eq!(env_del.registry.commit_count(&env_del.inner_proof.nullifier), 0);

    // 3. Committed RevocationEvent targeting cert_id rejects DelegationVc.
    let mut env_cert = setup_env();
    let rev_cert = RevocationEvent::sign(&env_cert.root_sk, "cert-acme-001", 1, "cert compromised");
    {
        let mut wrefs: Vec<&mut Witness> = env_cert.witnesses.iter_mut().collect();
        env_cert
            .log
            .append_with_witnesses(TrustLogEvent::Revoke(rev_cert), &mut wrefs, env_cert.now_ms)
            .unwrap();
    }
    let cert_view = RevocationView::from_trust_log(&env_cert.log, 0).unwrap();
    let vp_cert = issue_authorization_vp(
        &env_cert.holder_sk,
        "nonce-rev-cert",
        "https://verifier.example",
        env_cert.delegation_vc.clone(),
        env_cert.batch_vc.clone(),
        env_cert.inner_proof.clone(),
    )
    .unwrap();
    assert!(matches!(
        verify_and_spend_vp(
            &vp_cert,
            "nonce-rev-cert",
            "https://verifier.example",
            &env_cert.root_sk.verifying_key().to_bytes(),
            &env_cert.log_pk,
            &env_cert.origin,
            &env_cert.witness_policy,
            &cert_view,
            &mut env_cert.registry,
            env_cert.now_ms + 1,
        ),
        Err(VcError::Revoked(_))
    ));
    assert_eq!(env_cert.registry.commit_count(&env_cert.inner_proof.nullifier), 0);

    // 4. Committed RevocationEvent targeting batch_id rejects BatchManifestVc.
    let mut env_batch = setup_env();
    let batch_id = env_batch.inner_proof.batch_id.clone();
    let rev_batch = RevocationEvent::sign(&env_batch.root_sk, batch_id, 1, "batch recalled");
    {
        let mut wrefs: Vec<&mut Witness> = env_batch.witnesses.iter_mut().collect();
        env_batch
            .log
            .append_with_witnesses(TrustLogEvent::Revoke(rev_batch), &mut wrefs, env_batch.now_ms)
            .unwrap();
    }
    let batch_view = RevocationView::from_trust_log(&env_batch.log, 0).unwrap();
    let vp_batch = issue_authorization_vp(
        &env_batch.holder_sk,
        "nonce-rev-batch",
        "https://verifier.example",
        env_batch.delegation_vc.clone(),
        env_batch.batch_vc.clone(),
        env_batch.inner_proof.clone(),
    )
    .unwrap();
    assert!(matches!(
        verify_and_spend_vp(
            &vp_batch,
            "nonce-rev-batch",
            "https://verifier.example",
            &env_batch.root_sk.verifying_key().to_bytes(),
            &env_batch.log_pk,
            &env_batch.origin,
            &env_batch.witness_policy,
            &batch_view,
            &mut env_batch.registry,
            env_batch.now_ms + 1,
        ),
        Err(VcError::Revoked(_))
    ));
    assert_eq!(env_batch.registry.commit_count(&env_batch.inner_proof.nullifier), 0);
}
