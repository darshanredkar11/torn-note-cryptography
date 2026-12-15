use std::time::Instant;

use ed25519_dalek::SigningKey;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::surgical_decoy::SurgicalDecoyTable;
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, TrustLogEvent};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::{
    issue_batch_manifest_vc, issue_delegation_vc, verify_vc_chain_anchor,
    AuthoritativeDecoyPolicy, RevocationView, SpendProofV2,
};
use torn_note_vc_envelope::hash_native::{
    enroll_hash_native_batch, issue_hash_native_capability_token, prove_hash_native_spend,
    verify_and_spend_hash_native_capability,
};
use torn_note_vc_envelope::models::{
    aud_context_digest, derive_channel_bound_tx_digest, nonce_context_digest,
    BatchManifestSubjectClaims, DelegationSubjectClaims, TransparencyLogEvidence,
    EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
};

fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn bench_profile(max_k: u32, iterations: u32) {
    let now_ms = 1_800_000_000_000u64;
    let origin = "https://tlog.hn.bench/v1";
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
    let t_enr0 = Instant::now();
    let batch = enroll_hash_native_batch(*blake3::hash(b"hn-bench").as_bytes(), 365, max_k).unwrap();
    let enroll_us = t_enr0.elapsed().as_secs_f64() * 1e6;

    let cert = DelegationCert::sign(
        &root_sk,
        "hn-del",
        del_sk.verifying_key().to_bytes(),
        max_k as u64,
        8,
        "mcp:bench",
        now_ms + 3_600_000,
        1,
    );
    let manifest = BatchManifest::sign(&del_sk, "hn-del", "hn-b1", 0, max_k as u64, batch.c0);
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
            cert_id: "hn-cert".into(),
            delegate_id: cert.delegate_id,
            delegate_pk: cert.delegate_pk,
            max_note_count: max_k as u64,
            max_batches: 8,
            scope: cert.asset_scope,
            revocation_epoch: 1,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(),
            origin: origin.into(),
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
            batch_id: "hn-b1".into(),
            batch_seq: 0,
            merkle_root: batch.c0,
            note_count: max_k as u64,
            delegation_cert_id: "hn-cert".into(),
            delegate_id: "hn-del".into(),
            holder_pk: Some(holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(),
            origin: origin.into(),
            receipt_cbor: be.receipt_cbor,
            statement_bytes: be.statement_bytes,
        }],
    )
    .unwrap();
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
        now_ms + 2,
    )
    .unwrap();

    let aud = "mcp://payments.internal";
    let cb = [0x42u8; 32];
    let action = *blake3::hash(b"bench-action").as_bytes();
    let win = EpochWindow {
        active_epoch: 1,
        delta: 2,
    };
    let decoys = SurgicalDecoyTable::new(2);
    let mut reg = NullifierRegistry::new("hn-bench", vec![sk(20), sk(21)]).unwrap();

    let mut prove_total_ns = 0u128;
    let mut verify_total_ns = 0u128;
    let mut spend_cbor_bytes = 0usize;
    let mut cap_cose_bytes = 0usize;

    for i in 1..=iterations.min(max_k) {
        let nonce = format!("tn4_bench_{i}");
        let aud_d = aud_context_digest(aud);
        let non_d = nonce_context_digest(&nonce);

        let tp0 = Instant::now();
        let (proof, eta) = prove_hash_native_spend(&batch, 1, i, &aud_d, &non_d, &cb).unwrap();
        let cap = issue_hash_native_capability_token(
            &holder_sk,
            &nonce,
            aud,
            cb,
            derive_channel_bound_tx_digest(&action, aud, &nonce, &cb),
            "hn-b1",
            batch.c0,
            eta,
            &proof,
        )
        .unwrap();
        prove_total_ns += tp0.elapsed().as_nanos();

        if i == 1 {
            let mut spend_cbor = Vec::new();
            ciborium::ser::into_writer(&SpendProofV2::HashNative(proof), &mut spend_cbor).unwrap();
            spend_cbor_bytes = spend_cbor.len();
            cap_cose_bytes = cap.len();
        }

        let tv0 = Instant::now();
        verify_and_spend_hash_native_capability(
            &cap,
            &anchor,
            &nonce,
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
            now_ms + 5 + i as u64,
            Some(AuthoritativeDecoyPolicy {
                decoy_table: &decoys,
                expected_route_scope: "/mcp/tools/call",
                window: &win,
                client_leaf_context: None,
            }),
        )
        .unwrap();
        verify_total_ns += tv0.elapsed().as_nanos();
    }

    let n = iterations.min(max_k) as f64;
    println!(
        "HASH_NATIVE max_k={max_k} enroll_us={enroll_us:.1} spend_cbor={spend_cbor_bytes}B cap_cose={cap_cose_bytes}B prove_issue_us={:.2} verify_spend_us={:.2}",
        (prove_total_ns as f64) / (1000.0 * n),
        (verify_total_ns as f64) / (1000.0 * n),
    );
}

fn main() {
    bench_profile(16, 16);
    bench_profile(1024, 100);
}
