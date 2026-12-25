use std::time::Instant;

use ed25519_dalek::SigningKey;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::{batch_lifetime_note_spend_key, NullifierRegistry};
use torn_note_nullifier_registry::surgical_decoy::{LeafAddress, SurgicalDecoyTable};
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, TrustLogEvent};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::{
    issue_batch_manifest_vc, issue_channel_bound_vp, issue_delegation_vc,
    verify_and_spend_vp_oauth_hardened, verify_vc_chain_anchor, AuthoritativeDecoyPolicy,
    RevocationView, SpendProofV2,
};
use torn_note_vc_envelope::hash_native::{
    derive_oauth_hash_native_nullifier, enroll_hash_native_batch,
    issue_hash_native_capability_token, prove_hash_native_spend,
    verify_and_spend_hash_native_capability,
};
use torn_note_vc_envelope::models::{
    aud_context_digest, derive_channel_bound_tx_digest, nonce_context_digest,
    BatchManifestSubjectClaims, DelegationSubjectClaims, InnerTornNoteProof,
    TransparencyLogEvidence, EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
};

fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// The limits below describe optimised builds; unoptimised ones are many times slower.
const SPEED_ALLOWANCE: u128 = if cfg!(debug_assertions) { 40 } else { 1 };

#[test]
fn hash_native_default_profile_is_compact_under_2kb_fast_and_enforces_decoy_and_aitm() {
    let now_ms = 1_800_000_000_000u64;
    let origin = "https://tlog.hashnative.local/v1";
    let root_sk = sk(1);
    let root_pk = root_sk.verifying_key().to_bytes();
    let log_sk = sk(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let del_sk = sk(3);
    let holder_sk = sk(4);

    let mut witnesses: Vec<Witness> = [11u8, 12, 13, 14]
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let mut w = Witness::new(format!("hn-w{i}"), sk(s));
            w.register_log(origin, log_pk);
            w
        })
        .collect();
    let policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 120_000,
    };
    let mut log = TrustLog::new(origin, log_sk, root_pk, policy.clone()).unwrap();

    let batch = enroll_hash_native_batch(*blake3::hash(b"hn-device-seed").as_bytes(), 365, 16).unwrap();

    let cert = DelegationCert::sign(
        &root_sk,
        "hn-del-1",
        del_sk.verifying_key().to_bytes(),
        16,
        8,
        "oidc:hash-native",
        now_ms + 3_600_000,
        1,
    );
    let manifest = BatchManifest::sign(&del_sk, "hn-del-1", "hn-batch-1", 0, 16, batch.c0);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let de = log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms)
        .unwrap();
    let be = log
        .append_with_witnesses(TrustLogEvent::Batch(manifest), &mut wrefs, now_ms + 1)
        .unwrap();
    let dr = log.receipt_for_index(de.leaf_index).unwrap();
    drop(wrefs);

    let del_vc = issue_delegation_vc(
        &root_sk,
        now_ms,
        now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "hn-cert-1".to_string(),
            delegate_id: cert.delegate_id.clone(),
            delegate_pk: cert.delegate_pk,
            max_note_count: 16,
            max_batches: 8,
            scope: cert.asset_scope.clone(),
            revocation_epoch: 1,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.to_string(),
            receipt_cbor: dr,
            statement_bytes: de.statement_bytes,
        }],
    )
    .unwrap();
    let batch_vc = issue_batch_manifest_vc(
        &del_sk,
        now_ms,
        now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: "hn-batch-1".to_string(),
            batch_seq: 0,
            merkle_root: batch.c0,
            note_count: 16,
            delegation_cert_id: "hn-cert-1".to_string(),
            delegate_id: "hn-del-1".to_string(),
            holder_pk: Some(holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.to_string(),
            receipt_cbor: be.receipt_cbor,
            statement_bytes: be.statement_bytes,
        }],
    )
    .unwrap();

    let aud = "https://api.hashnative.example";
    let nonce = "tn4_hn_nonce_1";
    let cb = [0x99u8; 32];
    let aud_dig = aud_context_digest(aud);
    let non_dig = nonce_context_digest(nonce);

    let t_prove0 = Instant::now();
    let (hn_proof, eta1) =
        prove_hash_native_spend(&batch, 1, 1, &aud_dig, &non_dig, &cb).unwrap();
    let prove_elapsed = t_prove0.elapsed();
    assert!(
        prove_elapsed.as_millis() < 20 * SPEED_ALLOWANCE,
        "HashNative prove took too long: {prove_elapsed:?}"
    );
    assert_eq!(
        eta1,
        derive_oauth_hash_native_nullifier(&hn_proof.leaf_secret, aud, nonce, &cb)
    );

    let mut spend_cbor = Vec::new();
    ciborium::ser::into_writer(&SpendProofV2::HashNative(hn_proof.clone()), &mut spend_cbor).unwrap();
    assert!(
        spend_cbor.len() <= 512,
        "HashNative SpendProofV2 should be compact (~250 B), got {} B",
        spend_cbor.len()
    );

    let action = *blake3::hash(b"hn-login-action").as_bytes();

    let rev_view = RevocationView::from_trust_log(&log, 1).unwrap();
    let anchor = verify_vc_chain_anchor(
        &del_vc,
        &batch_vc,
        &holder_sk.verifying_key().to_bytes(),
        &root_pk,
        &log_pk,
        origin,
        &policy,
        &rev_view,
        now_ms + 5,
    )
    .unwrap();

    // 1. Per-spend compact HashNativeCapabilityToken (default wire profile) fits cleanly under 1-2 KB!
    let cap_token_1 = issue_hash_native_capability_token(
        &holder_sk,
        nonce,
        aud,
        cb,
        derive_channel_bound_tx_digest(&action, aud, nonce, &cb),
        "hn-batch-1",
        batch.c0,
        eta1,
        &hn_proof,
    )
    .unwrap();
    assert!(
        cap_token_1.len() <= 2048,
        "HashNative capability COSE token must fit within ~1-2 KB budget (got {} B)",
        cap_token_1.len()
    );
    assert!(
        cap_token_1.len() <= 1024,
        "16-note HashNative capability COSE token expected < 1 KB (got {} B)",
        cap_token_1.len()
    );

    let win = EpochWindow {
        active_epoch: 1,
        delta: 2,
    };
    let mut decoy_table = SurgicalDecoyTable::new(2);
    let mut reg = NullifierRegistry::new("hn-reg", vec![sk(20), sk(21)]).unwrap();

    let t_ver_cap = Instant::now();
    let (cap_receipt, cap_summary) = verify_and_spend_hash_native_capability(
        &cap_token_1,
        &anchor,
        nonce,
        aud,
        &cb,
        &action,
        Some((1, &win, None)),
        &root_pk,
        &log_pk,
        origin,
        &policy,
        &rev_view,
        &mut reg,
        now_ms + 6,
        Some(AuthoritativeDecoyPolicy {
            decoy_table: &decoy_table,
            expected_route_scope: "/v1/oauth/token",
            window: &win,
            client_leaf_context: None,
        }),
    )
    .unwrap();
    let cap_verify_elapsed = t_ver_cap.elapsed();
    assert_eq!(cap_receipt.eta, batch_lifetime_note_spend_key(&batch.c0, 1, batch.t_max));
    assert_eq!(cap_summary.nullifier, eta1);
    assert_eq!(cap_summary.note_index, 1);
    assert!(
        cap_verify_elapsed.as_millis() < 25 * SPEED_ALLOWANCE,
        "HashNative capability verify took too long: {cap_verify_elapsed:?}"
    );

    // Conflicting double-spend on spent note #1 (same nullifier eta1, distinct action/tx_digest) is blocked cleanly.
    let action_double = *blake3::hash(b"hn-double-spend-action").as_bytes();
    let cap_double = issue_hash_native_capability_token(
        &holder_sk,
        nonce,
        aud,
        cb,
        derive_channel_bound_tx_digest(&action_double, aud, nonce, &cb),
        "hn-batch-1",
        batch.c0,
        eta1,
        &hn_proof,
    )
    .unwrap();
    let replay_err = verify_and_spend_hash_native_capability(
        &cap_double,
        &anchor,
        nonce,
        aud,
        &cb,
        &action_double,
        Some((1, &win, None)),
        &root_pk,
        &log_pk,
        origin,
        &policy,
        &rev_view,
        &mut reg,
        now_ms + 7,
        None,
    )
    .unwrap_err();
    assert!(
        replay_err.to_string().contains("DoubleSpendConflict"),
        "expected DoubleSpendConflict rejection, got: {replay_err}"
    );

    // Spent note #1 stays spent under a fresh nonce, and under another claimed in-window epoch.
    for claimed_epoch in [1u32, 2] {
        let fresh_nonce = format!("tn4_hn_fresh_{claimed_epoch}");
        let fresh_dig = nonce_context_digest(&fresh_nonce);
        let (reused, eta_reused) =
            prove_hash_native_spend(&batch, claimed_epoch, 1, &aud_dig, &fresh_dig, &cb).unwrap();
        assert_ne!(eta_reused, eta1);
        let cap_reused = issue_hash_native_capability_token(
            &holder_sk,
            fresh_nonce.as_str(),
            aud,
            cb,
            derive_channel_bound_tx_digest(&action, aud, &fresh_nonce, &cb),
            "hn-batch-1",
            batch.c0,
            eta_reused,
            &reused,
        )
        .unwrap();
        let err = verify_and_spend_hash_native_capability(
            &cap_reused,
            &anchor,
            &fresh_nonce,
            aud,
            &cb,
            &action,
            Some((claimed_epoch as u64, &win, None)),
            &root_pk,
            &log_pk,
            origin,
            &policy,
            &rev_view,
            &mut reg,
            now_ms + 7,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("DoubleSpendConflict"), "got: {err}");
    }

    // AiTM wrong audience rejects cleanly on capability token.
    let (hn_aitm, eta_aitm) =
        prove_hash_native_spend(&batch, 1, 4, &aud_dig, &non_dig, &cb).unwrap();
    let cap_aitm = issue_hash_native_capability_token(
        &holder_sk,
        nonce,
        aud,
        cb,
        derive_channel_bound_tx_digest(&action, aud, nonce, &cb),
        "hn-batch-1",
        batch.c0,
        eta_aitm,
        &hn_aitm,
    )
    .unwrap();
    let aitm_err = verify_and_spend_hash_native_capability(
        &cap_aitm,
        &anchor,
        nonce,
        "https://evil-aitm.example",
        &cb,
        &action,
        Some((1, &win, None)),
        &root_pk,
        &log_pk,
        origin,
        &policy,
        &rev_view,
        &mut reg,
        now_ms + 8,
        None,
    )
    .unwrap_err();
    assert!(aitm_err.to_string().contains("aud mismatch"));

    // 2. Also verify 1,024-note HashNative capability token remains strictly <= 2 KB!
    let large_batch = enroll_hash_native_batch(*blake3::hash(b"hn-large").as_bytes(), 365, 1024).unwrap();
    let (large_proof, large_eta) =
        prove_hash_native_spend(&large_batch, 1, 777, &aud_dig, &non_dig, &cb).unwrap();
    let large_cap = issue_hash_native_capability_token(
        &holder_sk,
        nonce,
        aud,
        cb,
        derive_channel_bound_tx_digest(&action, aud, nonce, &cb),
        "hn-large",
        large_batch.c0,
        large_eta,
        &large_proof,
    )
    .unwrap();
    assert!(
        large_cap.len() <= 2048,
        "1024-note HashNative capability token must stay <= 2 KB (got {} B)",
        large_cap.len()
    );

    // 3. Verify SpendProofV2::HashNative inside full VCDM AuthorizationVp using fresh note #3.
    let non3_dig = nonce_context_digest("tn4_hn_nonce_3");
    let (hn3, eta3) = prove_hash_native_spend(&batch, 1, 3, &aud_dig, &non3_dig, &cb).unwrap();
    let mut spend_cbor3 = Vec::new();
    ciborium::ser::into_writer(&SpendProofV2::HashNative(hn3), &mut spend_cbor3).unwrap();
    assert!(spend_cbor3.len() <= 512);
    let action3 = *blake3::hash(b"hn-login-action-3").as_bytes();
    let vp3 = issue_channel_bound_vp(
        &holder_sk,
        "tn4_hn_nonce_3",
        aud,
        cb,
        del_vc.clone(),
        batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&action3, aud, "tn4_hn_nonce_3", &cb),
            batch_id: "hn-batch-1".to_string(),
            note_index: 3,
            merkle_proof: vec![],
            nullifier: eta3,
            spend_proof: spend_cbor3,
        },
    )
    .unwrap();
    let t_ver0 = Instant::now();
    let (receipt1, _) = verify_and_spend_vp_oauth_hardened(
        &vp3,
        "tn4_hn_nonce_3",
        aud,
        &cb,
        &action3,
        &eta3,
        Some((1, &win, None)),
        &root_pk,
        &log_pk,
        origin,
        &policy,
        &rev_view,
        &mut reg,
        now_ms + 10,
        Some(AuthoritativeDecoyPolicy {
            decoy_table: &decoy_table,
            expected_route_scope: "/v1/oauth/token",
            window: &win,
            client_leaf_context: None,
        }),
    )
    .unwrap();
    let verify_elapsed = t_ver0.elapsed();
    assert_eq!(receipt1.eta, batch_lifetime_note_spend_key(&batch.c0, 3, batch.t_max));
    assert!(
        verify_elapsed.as_millis() < 25 * SPEED_ALLOWANCE,
        "HashNative verify took too long: {verify_elapsed:?}"
    );

    // Surgical decoy on note #2 rejects cleanly via HashNativeCapabilityToken without mutating registry!
    decoy_table.decoy_leaf(LeafAddress::derive(aud, "/v1/oauth/token", 1, 2), 1);
    let non2_dig = nonce_context_digest("tn4_hn_nonce_2");
    let (hn2, eta2) = prove_hash_native_spend(&batch, 1, 2, &aud_dig, &non2_dig, &cb).unwrap();
    let action2 = *blake3::hash(b"hn-login-action-2").as_bytes();
    let cap2 = issue_hash_native_capability_token(
        &holder_sk,
        "tn4_hn_nonce_2",
        aud,
        cb,
        derive_channel_bound_tx_digest(&action2, aud, "tn4_hn_nonce_2", &cb),
        "hn-batch-1",
        batch.c0,
        eta2,
        &hn2,
    )
    .unwrap();
    let err = verify_and_spend_hash_native_capability(
        &cap2,
        &anchor,
        "tn4_hn_nonce_2",
        aud,
        &cb,
        &action2,
        Some((1, &win, None)),
        &root_pk,
        &log_pk,
        origin,
        &policy,
        &rev_view,
        &mut reg,
        now_ms + 20,
        Some(AuthoritativeDecoyPolicy {
            decoy_table: &decoy_table,
            expected_route_scope: "/v1/oauth/token",
            window: &win,
            client_leaf_context: None,
        }),
    )
    .unwrap_err();
    assert!(err.to_string().contains("decoyed"));
    assert_eq!(reg.total_retained_nullifiers(), 2);
}
