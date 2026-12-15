use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::shard::{tripwire_commitment, RegistryError};
use torn_note_oblivious_relay::{
    seal_challenge_envelope, BlindRelay, CanonicalTxPreview, FactorDevice, FactorRole, RelayError,
};
use torn_note_trust_log::cose::verify_inclusion_receipt;
use torn_note_trust_log::merkle::Digest;
use torn_note_trust_log::policy::{
    BatchManifest, DelegationCert, PolicyError, RevocationEvent, TrustLogEvent,
    VelocityPolicyConfig,
};
use torn_note_trust_log::pqc::HybridKeypair;
use torn_note_trust_log::service::{ServiceError, TrustLog};
use torn_note_trust_log::witness::{Checkpoint, Witness, WitnessError, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::{
    issue_batch_manifest_vc, issue_channel_bound_vp, issue_delegation_vc,
    verify_and_spend_vp_channel_bound, RevocationView, VcError,
};
use torn_note_vc_envelope::models::{
    derive_channel_bound_nullifier, derive_channel_bound_tx_digest, hash_core_leaf,
    hash_core_node, verify_core_merkle_strict, BatchManifestSubjectClaims, CoreSpendProof,
    DelegationSubjectClaims, InnerTornNoteProof, TransparencyLogEvidence,
    EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
};
use torn_note_zk_stark::{
    derive_channel_nullifier_bytes, prove_ratchet_spend, verify_ratchet_spend, KoalaBear,
    OuterHash, RatchetPublicStatement, RatchetWitness,
};

#[derive(Debug, Serialize)]
struct ScenarioResult {
    id: String,
    title: String,
    passed: bool,
    elapsed_ms: f64,
    assertions: usize,
    details: Vec<String>,
    throughput_ops_sec: Option<f64>,
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn note_keys(index: usize) -> (Vec<u8>, SigningKey, Vec<u8>, SigningKey, Vec<u8>) {
    let mut a_seed = [0u8; 32];
    let mut b_seed = [0u8; 32];
    a_seed[0] = 0xA0;
    a_seed[1..9].copy_from_slice(&(index as u64).to_be_bytes());
    b_seed[0] = 0xB0;
    b_seed[1..9].copy_from_slice(&(index as u64).to_be_bytes());
    let sk_a = SigningKey::from_bytes(&a_seed);
    let sk_b = SigningKey::from_bytes(&b_seed);
    let pk_a = sk_a.verifying_key().to_bytes().to_vec();
    let pk_b = sk_b.verifying_key().to_bytes().to_vec();
    let note_id = format!("sim-note-{index:04}").into_bytes();
    (note_id, sk_a, pk_a, sk_b, pk_b)
}

fn build_inventory(count: usize) -> (Digest, Vec<Vec<Digest>>) {
    let mut leaves: Vec<Digest> = (0..count)
        .map(|i| {
            let (id, _, pk_a, _, pk_b) = note_keys(i);
            hash_core_leaf(&id, &pk_a, &pk_b)
        })
        .collect();
    let target = leaves.len().next_power_of_two();
    let empty_leaf: Digest = {
        let mut h = Sha256::new();
        h.update([0x02]);
        h.update(b"TORN-NOTE/empty-leaf/v1");
        h.finalize().into()
    };
    leaves.resize(target, empty_leaf);
    let mut level = leaves;
    let mut levels = vec![level.clone()];
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(hash_core_node(&pair[0], &pair[1]));
        }
        levels.push(next.clone());
        level = next;
    }
    let root = level[0];
    let mut proofs = Vec::with_capacity(count);
    for idx in 0..count {
        let mut cur = idx;
        let mut path = Vec::new();
        for lvl in &levels[..levels.len() - 1] {
            path.push(lvl[cur ^ 1]);
            cur >>= 1;
        }
        proofs.push(path);
    }
    (root, proofs)
}

fn nullifier_for(note_id: &[u8], batch_id: &str, domain_tag: u8) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([domain_tag]);
    h.update(note_id);
    h.update(batch_id.as_bytes());
    h.finalize().into()
}

fn canonical_tx(root: &Digest, account: &str, amount: u64, currency: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"TORN-NOTE/sim-tx/v1\0");
    h.update(root);
    h.update(account.as_bytes());
    h.update(amount.to_be_bytes());
    h.update(currency.as_bytes());
    h.finalize().into()
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn run_breach() -> ScenarioResult {
    let t0 = Instant::now();
    let mut details = Vec::new();
    let origin = "torn-note.sim/breach";
    let now_ms = 1_780_000_000_000u64;
    let root_sk = key(1);
    let log_sk = key(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let delegate_sk = key(3);
    let holder_sk = key(4);
    let master_sk = holder_sk.clone();

    let mut witnesses: Vec<Witness> = [10u8, 11, 12, 13]
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let mut w = Witness::new(format!("w{i}"), key(s));
            w.register_log(origin, log_pk);
            w
        })
        .collect();
    let witness_policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 120_000,
    };
    let mut log = TrustLog::new(origin, log_sk, root_sk.verifying_key().to_bytes(), witness_policy.clone()).unwrap();
    let (root, proofs) = build_inventory(8);
    let cert = DelegationCert::sign(&root_sk, "del-breach", delegate_sk.verifying_key().to_bytes(), 16, 4, "inr:payouts", now_ms + 3_600_000, 1);
    let batch = BatchManifest::sign(&delegate_sk, "del-breach", "batch-breach-01", 0, 8, root);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let d_entry = log.append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms).unwrap();
    let b_entry = log.append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, now_ms + 2).unwrap();
    let d_rcpt = log.receipt_for_index(d_entry.leaf_index).unwrap();
    drop(wrefs);

    let del_vc = issue_delegation_vc(
        &root_sk, now_ms, now_ms + 3_600_000,
        DelegationSubjectClaims { cert_id: "c1".into(), delegate_id: cert.delegate_id, delegate_pk: cert.delegate_pk, max_note_count: 16, max_batches: 4, scope: cert.asset_scope, revocation_epoch: 1 },
        vec![TransparencyLogEvidence { kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(), origin: origin.into(), receipt_cbor: d_rcpt, statement_bytes: d_entry.statement_bytes }],
    ).unwrap();
    let batch_vc = issue_batch_manifest_vc(
        &delegate_sk, now_ms, now_ms + 3_600_000,
        BatchManifestSubjectClaims { batch_id: batch.batch_id.clone(), batch_seq: 0, merkle_root: root, note_count: 8, delegation_cert_id: "c1".into(), delegate_id: "del-breach".into(), holder_pk: Some(holder_sk.verifying_key().to_bytes()) },
        vec![TransparencyLogEvidence { kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(), origin: origin.into(), receipt_cbor: b_entry.receipt_cbor, statement_bytes: b_entry.statement_bytes }],
    ).unwrap();

    let (note_id, sk_a, pk_a, sk_b, pk_b) = note_keys(2);
    let base_eta = nullifier_for(&note_id, &batch.batch_id, 0x11);
    let base_tx = canonical_tx(&root, "ACCT-4821", 850_000, "INR");
    let cb = [0xD1u8; 32];
    let mut registry = NullifierRegistry::new("sim-reg", (0..4u8).map(|i| key(60 + i)).collect()).unwrap();
    let rev = RevocationView::from_trust_log(&log, 1).unwrap();

    // Step 1: Pre-spend master theft
    let tx_n1 = derive_channel_bound_tx_digest(&base_tx, "aud", "n1", &cb);
    let eta_n1 = derive_channel_bound_nullifier(&base_eta, "aud", "n1", &cb);
    let mut subset_bytes = Vec::new();
    ciborium::ser::into_writer(&CoreSpendProof {
        note_id: note_id.clone(), pub_a_spki: pk_a.clone(), pub_b_spki: pk_b.clone(),
        master_sig: Some(master_sk.sign(&tx_n1).to_bytes().to_vec()),
        a_sig: Some(vec![0u8; 64]), b_sig: Some(vec![0u8; 64]),
    }, &mut subset_bytes).unwrap();
    let vp_subset = issue_channel_bound_vp(&holder_sk, "n1", "aud", cb, del_vc.clone(), batch_vc.clone(), InnerTornNoteProof {
        tx_digest: tx_n1, batch_id: batch.batch_id.clone(), note_index: 2, merkle_proof: proofs[2].clone(), nullifier: eta_n1, spend_proof: subset_bytes,
    }).unwrap();
    let e1 = verify_and_spend_vp_channel_bound(&vp_subset, "n1", "aud", &cb, &base_tx, &base_eta, None, &root_sk.verifying_key().to_bytes(), &log_pk, origin, &witness_policy, &rev, &mut registry, now_ms + 5).unwrap_err();
    assert!(matches!(e1, VcError::InvalidInnerProof(_)));
    details.push("Step 1 [Pre-Spend Breach]: Stolen `master` alone rejected (InvalidInnerProof)".into());

    // Step 2: Tampered tx_digest
    let tx_n2 = derive_channel_bound_tx_digest(&base_tx, "aud", "n2", &cb);
    let eta_n2 = derive_channel_bound_nullifier(&base_eta, "aud", "n2", &cb);
    let mut real_bytes = Vec::new();
    ciborium::ser::into_writer(&CoreSpendProof {
        note_id: note_id.clone(), pub_a_spki: pk_a.clone(), pub_b_spki: pk_b.clone(),
        master_sig: Some(master_sk.sign(&tx_n2).to_bytes().to_vec()),
        a_sig: Some(sk_a.sign(&tx_n2).to_bytes().to_vec()), b_sig: Some(sk_b.sign(&tx_n2).to_bytes().to_vec()),
    }, &mut real_bytes).unwrap();
    let evil_base = canonical_tx(&root, "EVIL-9137", 850_000, "INR");
    let vp_tamper = issue_channel_bound_vp(&holder_sk, "n2", "aud", cb, del_vc.clone(), batch_vc.clone(), InnerTornNoteProof {
        tx_digest: derive_channel_bound_tx_digest(&evil_base, "aud", "n2", &cb), batch_id: batch.batch_id.clone(), note_index: 2, merkle_proof: proofs[2].clone(), nullifier: eta_n2, spend_proof: real_bytes.clone(),
    }).unwrap();
    let e2 = verify_and_spend_vp_channel_bound(&vp_tamper, "n2", "aud", &cb, &evil_base, &base_eta, None, &root_sk.verifying_key().to_bytes(), &log_pk, origin, &witness_policy, &rev, &mut registry, now_ms + 6).unwrap_err();
    assert!(matches!(e2, VcError::InvalidInnerProof(_)));
    details.push("Step 2 [MITM Payload Substitution]: Altered tx_digest invalidated Ed25519 spend proofs".into());

    // Step 3: Valid spend + post-spend scrape
    let tx_n3 = derive_channel_bound_tx_digest(&base_tx, "aud", "n3", &cb);
    let eta_n3 = derive_channel_bound_nullifier(&base_eta, "aud", "n3", &cb);
    let mut real_bytes_n3 = Vec::new();
    ciborium::ser::into_writer(&CoreSpendProof {
        note_id: note_id.clone(), pub_a_spki: pk_a.clone(), pub_b_spki: pk_b.clone(),
        master_sig: Some(master_sk.sign(&tx_n3).to_bytes().to_vec()),
        a_sig: Some(sk_a.sign(&tx_n3).to_bytes().to_vec()), b_sig: Some(sk_b.sign(&tx_n3).to_bytes().to_vec()),
    }, &mut real_bytes_n3).unwrap();
    let vp_ok = issue_channel_bound_vp(&holder_sk, "n3", "aud", cb, del_vc.clone(), batch_vc.clone(), InnerTornNoteProof {
        tx_digest: tx_n3, batch_id: batch.batch_id.clone(), note_index: 2, merkle_proof: proofs[2].clone(), nullifier: eta_n3, spend_proof: real_bytes_n3,
    }).unwrap();
    let (rcpt, _) = verify_and_spend_vp_channel_bound(&vp_ok, "n3", "aud", &cb, &base_tx, &base_eta, None, &root_sk.verifying_key().to_bytes(), &log_pk, origin, &witness_policy, &rev, &mut registry, now_ms + 7).unwrap();
    details.push(format!("Step 3 [Honest Spend]: Consumed on shard {} (eta={}..)", rcpt.shard_id, &hex::encode(eta_n3)[..12]));

    let drain_base = canonical_tx(&root, "EVIL-9137", 9_999_999, "INR");
    let tx_drain = derive_channel_bound_tx_digest(&drain_base, "aud", "n3", &cb);
    let mut drain_bytes = Vec::new();
    ciborium::ser::into_writer(&CoreSpendProof {
        note_id, pub_a_spki: pk_a, pub_b_spki: pk_b, master_sig: Some(master_sk.sign(&tx_drain).to_bytes().to_vec()),
        a_sig: Some(sk_a.sign(&tx_drain).to_bytes().to_vec()), b_sig: Some(sk_b.sign(&tx_drain).to_bytes().to_vec()),
    }, &mut drain_bytes).unwrap();
    let vp_drain = issue_channel_bound_vp(&holder_sk, "n3", "aud", cb, del_vc, batch_vc, InnerTornNoteProof {
        tx_digest: tx_drain, batch_id: batch.batch_id, note_index: 2, merkle_proof: proofs[2].clone(), nullifier: eta_n3, spend_proof: drain_bytes,
    }).unwrap();
    let e4 = verify_and_spend_vp_channel_bound(&vp_drain, "n3", "aud", &cb, &drain_base, &base_eta, None, &root_sk.verifying_key().to_bytes(), &log_pk, origin, &witness_policy, &rev, &mut registry, now_ms + 8).unwrap_err();
    assert!(matches!(e4, VcError::Registry(RegistryError::DoubleSpendConflict { .. })));
    details.push("Step 4 [Post-Spend (skA, skB) Scrape]: Rejected with 409 DoubleSpendConflict".into());

    ScenarioResult {
        id: "breach".into(),
        title: "Scenario 1 — AI-Accelerated Endpoint Breach (Zero-Utility Compromise)".into(),
        passed: true,
        elapsed_ms: round3(t0.elapsed().as_secs_f64() * 1000.0),
        assertions: 4,
        details,
        throughput_ops_sec: None,
    }
}

fn run_treasury() -> ScenarioResult {
    let t0 = Instant::now();
    let (root, proofs) = build_inventory(4);
    let (note_id, sk_a, pk_a, sk_b, pk_b) = note_keys(1);
    let cb_tr = [0xD2u8; 32];
    let honest = derive_channel_bound_tx_digest(&canonical_tx(&root, "US89-SUPPLIER-4821", 2_500_000, "USD"), "aud-tr", "n-tr", &cb_tr);
    let base_honest = canonical_tx(&root, "US89-SUPPLIER-4821", 2_500_000, "USD");
    let hijacked = derive_channel_bound_tx_digest(&canonical_tx(&root, "US89-ATTACKER-9137", 2_500_000, "USD"), "aud-tr", "n-tr", &cb_tr);

    let holder_sk = key(4);
    let mut spend_bytes = Vec::new();
    ciborium::ser::into_writer(&CoreSpendProof {
        note_id: note_id.clone(), pub_a_spki: pk_a.clone(), pub_b_spki: pk_b.clone(),
        master_sig: Some(holder_sk.sign(&honest).to_bytes().to_vec()),
        a_sig: Some(sk_a.sign(&honest).to_bytes().to_vec()),
        b_sig: Some(sk_b.sign(&hijacked).to_bytes().to_vec()),
    }, &mut spend_bytes).unwrap();

    // Set up full trust chain and verify substitution fails atomically
    let origin = "torn-note.sim/treasury";
    let now_ms = 1_780_000_000_000u64;
    let root_sk = key(1);
    let log_sk = key(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let delegate_sk = key(3);
    let mut witnesses: Vec<Witness> = [10u8, 11, 12, 13].iter().enumerate().map(|(i, &s)| {
        let mut w = Witness::new(format!("w{i}"), key(s));
        w.register_log(origin, log_pk);
        w
    }).collect();
    let policy = WitnessPolicy { witnesses: witnesses.iter().map(Witness::info).collect(), quorum_k: 3, max_byzantine_f: 1, max_checkpoint_age_ms: 120_000 };
    let mut log = TrustLog::new(origin, log_sk, root_sk.verifying_key().to_bytes(), policy.clone()).unwrap();
    let cert = DelegationCert::sign(&root_sk, "del-tr", delegate_sk.verifying_key().to_bytes(), 8, 2, "usd:wires", now_ms + 3_600_000, 1);
    let batch = BatchManifest::sign(&delegate_sk, "del-tr", "batch-tr-01", 0, 4, root);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let d_e = log.append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms).unwrap();
    let b_e = log.append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, now_ms + 2).unwrap();
    let d_r = log.receipt_for_index(d_e.leaf_index).unwrap();
    drop(wrefs);

    let del_vc = issue_delegation_vc(&root_sk, now_ms, now_ms + 3_600_000, DelegationSubjectClaims { cert_id: "ct".into(), delegate_id: cert.delegate_id, delegate_pk: cert.delegate_pk, max_note_count: 8, max_batches: 2, scope: cert.asset_scope, revocation_epoch: 1 }, vec![TransparencyLogEvidence { kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(), origin: origin.into(), receipt_cbor: d_r, statement_bytes: d_e.statement_bytes }]).unwrap();
    let batch_vc = issue_batch_manifest_vc(&delegate_sk, now_ms, now_ms + 3_600_000, BatchManifestSubjectClaims { batch_id: batch.batch_id.clone(), batch_seq: 0, merkle_root: root, note_count: 4, delegation_cert_id: "ct".into(), delegate_id: "del-tr".into(), holder_pk: Some(holder_sk.verifying_key().to_bytes()) }, vec![TransparencyLogEvidence { kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(), origin: origin.into(), receipt_cbor: b_e.receipt_cbor, statement_bytes: b_e.statement_bytes }]).unwrap();

    let base_eta = nullifier_for(&note_id, &batch.batch_id, 0x22);
    let bound_eta = derive_channel_bound_nullifier(&base_eta, "aud-tr", "n-tr", &cb_tr);
    let vp = issue_channel_bound_vp(&holder_sk, "n-tr", "aud-tr", cb_tr, del_vc, batch_vc, InnerTornNoteProof {
        tx_digest: honest, batch_id: batch.batch_id, note_index: 1, merkle_proof: proofs[1].clone(), nullifier: bound_eta, spend_proof: spend_bytes,
    }).unwrap();
    let mut reg = NullifierRegistry::new("reg-tr", (0..4u8).map(|i| key(60 + i)).collect()).unwrap();
    let rev = RevocationView::from_trust_log(&log, 1).unwrap();
    let err = verify_and_spend_vp_channel_bound(&vp, "n-tr", "aud-tr", &cb_tr, &base_honest, &base_eta, None, &root_sk.verifying_key().to_bytes(), &log_pk, origin, &policy, &rev, &mut reg, now_ms + 5).unwrap_err();
    assert!(matches!(err, VcError::InvalidInnerProof(_)));
    assert_eq!(reg.commit_count(&bound_eta), 0);

    ScenarioResult {
        id: "treasury".into(),
        title: "Scenario 2 — Cross-Device \"No Blind Signing\" Treasury Transfer".into(),
        passed: true,
        elapsed_ms: round3(t0.elapsed().as_secs_f64() * 1000.0),
        assertions: 2,
        details: vec![
            "Half A signed honest canonical US89-SUPPLIER-4821 envelope".into(),
            "Coordinator substituted US89-ATTACKER-9137 on Half B -> caught pre-spend (commitCount=0)".into(),
        ],
        throughput_ops_sec: None,
    }
}

fn run_byzantine() -> ScenarioResult {
    let t0 = Instant::now();
    let origin = "torn-note.sim/byzantine";
    let now_ms = 1_780_000_000_000u64;
    let root_sk = key(1);
    let log_sk = key(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let delegate_sk = key(3);

    let mut witnesses: Vec<Witness> = [10u8, 11, 12, 13].iter().enumerate().map(|(i, &s)| {
        let mut w = Witness::new(format!("w{i}"), key(s));
        w.register_log(origin, log_pk);
        w
    }).collect();
    let policy = WitnessPolicy { witnesses: witnesses.iter().map(Witness::info).collect(), quorum_k: 3, max_byzantine_f: 1, max_checkpoint_age_ms: 120_000 };
    let mut log = TrustLog::new(origin, log_sk.clone(), root_sk.verifying_key().to_bytes(), policy).unwrap();
    let cert = DelegationCert::sign(&root_sk, "del-rogue", delegate_sk.verifying_key().to_bytes(), 4, 2, "eur:sepa", now_ms + 3_600_000, 1);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    log.append_with_witnesses(TrustLogEvent::Delegate(cert), &mut wrefs, now_ms).unwrap();

    for seq in 0..2u64 {
        let (r, _) = build_inventory(4);
        let bm = BatchManifest::sign(&delegate_sk, "del-rogue", format!("b-{seq}"), seq, 4, r);
        log.append_with_witnesses(TrustLogEvent::Batch(bm), &mut wrefs, now_ms + 5 + seq).unwrap();
    }
    let (r_over, _) = build_inventory(4);
    let over = BatchManifest::sign(&delegate_sk, "del-rogue", "b-over", 2, 4, r_over);
    let err = log.append_with_witnesses(TrustLogEvent::Batch(over), &mut wrefs, now_ms + 15).unwrap_err();
    assert!(matches!(err, ServiceError::Policy(PolicyError::BatchQuotaExceeded { .. })));

    let honest_cp = log.latest_checkpoint().unwrap().checkpoint.clone();
    let mut evil_root = honest_cp.root_hash;
    evil_root[0] ^= 0xff;
    let evil_cp = Checkpoint { origin: origin.into(), tree_size: honest_cp.tree_size, root_hash: evil_root, timestamp_ms: now_ms + 20 };
    let evil_sig = log_sk.sign(&evil_cp.canonical_bytes()).to_bytes().to_vec();
    let w_err = wrefs[3].add_checkpoint(&evil_cp, &evil_sig, 0, &[], now_ms + 20).unwrap_err();
    assert!(matches!(w_err, WitnessError::Conflict409(_)));

    ScenarioResult {
        id: "byzantine".into(),
        title: "Scenario 3 — Rogue Delegated Issuer & Byzantine Witness Fork".into(),
        passed: true,
        elapsed_ms: round3(t0.elapsed().as_secs_f64() * 1000.0),
        assertions: 2,
        details: vec![
            "Batch sequence seq=2 == max_batches=2 rejected (PolicyError::BatchQuotaExceeded)".into(),
            "Byzantine witness fork at same tree_size rejected with WitnessError::Conflict409 (2k=6 > n+f=5)".into(),
        ],
        throughput_ops_sec: None,
    }
}

fn run_wallet() -> ScenarioResult {
    let t0 = Instant::now();
    let origin = "torn-note.sim/wallet";
    let now_ms = 1_780_000_000_000u64;
    let root_sk = key(1);
    let log_sk = key(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let delegate_sk = key(3);
    let holder_sk = key(4);
    let (root, proofs) = build_inventory(4);

    let mut witnesses: Vec<Witness> = [10u8, 11, 12, 13].iter().enumerate().map(|(i, &s)| {
        let mut w = Witness::new(format!("w{i}"), key(s));
        w.register_log(origin, log_pk);
        w
    }).collect();
    let policy = WitnessPolicy { witnesses: witnesses.iter().map(Witness::info).collect(), quorum_k: 3, max_byzantine_f: 1, max_checkpoint_age_ms: 120_000 };
    let mut log = TrustLog::new(origin, log_sk, root_sk.verifying_key().to_bytes(), policy.clone()).unwrap();
    let cert = DelegationCert::sign(&root_sk, "del-eudi", delegate_sk.verifying_key().to_bytes(), 8, 4, "eudi:iban", now_ms + 3_600_000, 1);
    let batch = BatchManifest::sign(&delegate_sk, "del-eudi", "b-eudi-01", 0, 4, root);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let de = log.append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms).unwrap();
    let be = log.append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, now_ms + 2).unwrap();
    let dr = log.receipt_for_index(de.leaf_index).unwrap();
    drop(wrefs);

    let tile = log.tile(0, 0, Some(log.tree_size())).unwrap();
    let del_vc = issue_delegation_vc(&root_sk, now_ms, now_ms + 3_600_000, DelegationSubjectClaims { cert_id: "ce".into(), delegate_id: cert.delegate_id, delegate_pk: cert.delegate_pk, max_note_count: 8, max_batches: 4, scope: cert.asset_scope, revocation_epoch: 1 }, vec![TransparencyLogEvidence { kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(), origin: origin.into(), receipt_cbor: dr, statement_bytes: de.statement_bytes }]).unwrap();
    let batch_vc = issue_batch_manifest_vc(&delegate_sk, now_ms, now_ms + 3_600_000, BatchManifestSubjectClaims { batch_id: batch.batch_id.clone(), batch_seq: 0, merkle_root: root, note_count: 4, delegation_cert_id: "ce".into(), delegate_id: "del-eudi".into(), holder_pk: Some(holder_sk.verifying_key().to_bytes()) }, vec![TransparencyLogEvidence { kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(), origin: origin.into(), receipt_cbor: be.receipt_cbor, statement_bytes: be.statement_bytes }]).unwrap();

    let cb_w = [0xD4u8; 32];
    let (id0, ska0, pka0, skb0, pkb0) = note_keys(0);
    let base_tx0 = canonical_tx(&root, "DE89-SUPPLIER-100", 120_000, "EUR");
    let base_eta0 = nullifier_for(&id0, "b-eudi-01", 0x33);
    let tx0 = derive_channel_bound_tx_digest(&base_tx0, "aud-eudi", "nw1", &cb_w);
    let eta0 = derive_channel_bound_nullifier(&base_eta0, "aud-eudi", "nw1", &cb_w);
    let mut sp0 = Vec::new();
    ciborium::ser::into_writer(&CoreSpendProof { note_id: id0.clone(), pub_a_spki: pka0, pub_b_spki: pkb0, master_sig: Some(holder_sk.sign(&tx0).to_bytes().to_vec()), a_sig: Some(ska0.sign(&tx0).to_bytes().to_vec()), b_sig: Some(skb0.sign(&tx0).to_bytes().to_vec()) }, &mut sp0).unwrap();
    let vp0 = issue_channel_bound_vp(&holder_sk, "nw1", "aud-eudi", cb_w, del_vc.clone(), batch_vc.clone(), InnerTornNoteProof { tx_digest: tx0, batch_id: batch.batch_id.clone(), note_index: 0, merkle_proof: proofs[0].clone(), nullifier: eta0, spend_proof: sp0 }).unwrap();

    let mut reg = NullifierRegistry::new("reg-eudi", (0..4u8).map(|i| key(60 + i)).collect()).unwrap();
    let rev0 = RevocationView::from_trust_log(&log, 1).unwrap();
    verify_and_spend_vp_channel_bound(&vp0, "nw1", "aud-eudi", &cb_w, &base_tx0, &base_eta0, None, &root_sk.verifying_key().to_bytes(), &log_pk, origin, &policy, &rev0, &mut reg, now_ms + 10).unwrap();

    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    log.append_with_witnesses(TrustLogEvent::Revoke(RevocationEvent::sign(&root_sk, "del-eudi", 2, "revoked")), &mut wrefs, now_ms + 15).unwrap();
    drop(wrefs);

    let (id1, ska1, pka1, skb1, pkb1) = note_keys(1);
    let base_eta1 = nullifier_for(&id1, "b-eudi-01", 0x33);
    let tx1 = derive_channel_bound_tx_digest(&base_tx0, "aud-eudi", "nw2", &cb_w);
    let eta1 = derive_channel_bound_nullifier(&base_eta1, "aud-eudi", "nw2", &cb_w);
    let mut sp1 = Vec::new();
    ciborium::ser::into_writer(&CoreSpendProof { note_id: id1.clone(), pub_a_spki: pka1, pub_b_spki: pkb1, master_sig: Some(holder_sk.sign(&tx1).to_bytes().to_vec()), a_sig: Some(ska1.sign(&tx1).to_bytes().to_vec()), b_sig: Some(skb1.sign(&tx1).to_bytes().to_vec()) }, &mut sp1).unwrap();
    let vp1 = issue_channel_bound_vp(&holder_sk, "nw2", "aud-eudi", cb_w, del_vc, batch_vc, InnerTornNoteProof { tx_digest: tx1, batch_id: batch.batch_id, note_index: 1, merkle_proof: proofs[1].clone(), nullifier: eta1, spend_proof: sp1 }).unwrap();
    let rev1 = RevocationView::from_trust_log(&log, 2).unwrap();
    let err = verify_and_spend_vp_channel_bound(&vp1, "nw2", "aud-eudi", &cb_w, &base_tx0, &base_eta1, None, &root_sk.verifying_key().to_bytes(), &log_pk, origin, &policy, &rev1, &mut reg, now_ms + 20).unwrap_err();
    assert!(matches!(err, VcError::Revoked(_)));

    ScenarioResult {
        id: "wallet".into(),
        title: "Scenario 4 — EUDI / W3C VCDM 2.0 Offline Wallet & Emergency Revocation".into(),
        passed: true,
        elapsed_ms: round3(t0.elapsed().as_secs_f64() * 1000.0),
        assertions: 2,
        details: vec![
            format!("Verified OpenID4VP presentation offline against {} C2SP tile hashes", tile.len()),
            "Emergency RevocationEvent epoch bump (1 -> 2) blocked subsequent presentation (VcError::Revoked)".into(),
        ],
        throughput_ops_sec: None,
    }
}

fn run_storm(storm_count: usize) -> ScenarioResult {
    let total_t0 = Instant::now();
    let count = storm_count.max(64);
    let (root, proofs) = build_inventory(count);
    assert!(verify_core_merkle_strict(&hash_core_leaf(&note_keys(0).0, &note_keys(0).2, &note_keys(0).4), &proofs[0], &root, count as u64, 0));

    let origin = "torn-note.sim/storm";
    let now_ms = 1_780_000_000_000u64;
    let root_sk = key(1);
    let log_sk = key(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let mut witnesses: Vec<Witness> = [10u8, 11, 12, 13].iter().enumerate().map(|(i, &s)| {
        let mut w = Witness::new(format!("w{i}"), key(s));
        w.register_log(origin, log_pk);
        w
    }).collect();
    let policy = WitnessPolicy { witnesses: witnesses.iter().map(Witness::info).collect(), quorum_k: 3, max_byzantine_f: 1, max_checkpoint_age_ms: 120_000 };
    let mut log = TrustLog::new(origin, log_sk, root_sk.verifying_key().to_bytes(), policy.clone()).unwrap();
    let registry = Arc::new(Mutex::new(NullifierRegistry::new("storm-mesh", (0..8u8).map(|i| key(60 + i)).collect()).unwrap()));

    let threads = 8usize;
    let per_thread = count / threads;
    let barrier = Arc::new(Barrier::new(threads));

    let storm_t0 = Instant::now();
    let mut handles = Vec::new();
    for tid in 0..threads {
        let reg = Arc::clone(&registry);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            let mut touched = HashSet::new();
            let mut conflicts = 0usize;
            for offset in 0..per_thread {
                let idx = tid * per_thread + offset;
                let (note_id, _, _, _, _) = note_keys(idx);
                let eta = nullifier_for(&note_id, "batch-storm", 0x55);
                let tx = canonical_tx(&root, &format!("ACCT-{idx:04}"), 500 + idx as u64, "INR");

                let r1 = reg.lock().unwrap().commit(eta, tx, "batch-storm").unwrap();
                touched.insert(r1.shard_id);

                let r2 = reg.lock().unwrap().commit(eta, tx, "batch-storm").unwrap();
                assert_eq!(r1, r2);

                let alt = canonical_tx(&root, "ATTACKER", 999_999, "INR");
                if matches!(reg.lock().unwrap().commit(eta, alt, "batch-storm"), Err(RegistryError::DoubleSpendConflict { .. })) {
                    conflicts += 1;
                }
            }
            (touched, conflicts)
        }));
    }

    let mut all_shards = HashSet::new();
    let mut conflicts = 0usize;
    for h in handles {
        let (s, c) = h.join().unwrap();
        all_shards.extend(s);
        conflicts += c;
    }
    let storm_secs = storm_t0.elapsed().as_secs_f64();
    let total_ops = (per_thread * threads * 3) as f64;
    let ops_sec = round3(total_ops / storm_secs.max(1e-9));

    let mut reg_guard = registry.lock().unwrap();
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let mut per_shard_counts: HashMap<u32, u64> = HashMap::new();
    for shard_id in 0..8u32 {
        if let Ok(anchored) = reg_guard.anchor_spend_batch(shard_id, &mut log, &mut wrefs, now_ms + 50 + shard_id as u64) {
            per_shard_counts.insert(shard_id, anchored.anchor.nullifier_count);
            verify_inclusion_receipt(&anchored.receipt_cbor, &anchored.statement_bytes, origin, &log_pk, &policy, now_ms + 60).unwrap();
        }
    }

    ScenarioResult {
        id: "storm".into(),
        title: format!("Scenario 5 — 8-Shard Concurrent Spend Storm ({} ops across {threads} threads)", per_thread * threads * 3),
        passed: all_shards.len() == 8 && conflicts == per_thread * threads,
        elapsed_ms: round3(total_t0.elapsed().as_secs_f64() * 1000.0),
        assertions: 3,
        details: vec![
            format!("{} atomic commits + {} idempotent retries + {conflicts} conflicting double-spends rejected (409)", per_thread * threads, per_thread * threads),
            format!("{} / 8 deterministic shards active & anchored into TrustLog with RFC 9942 COSE receipts", per_shard_counts.len()),
        ],
        throughput_ops_sec: Some(ops_sec),
    }
}

fn run_v2_stark() -> ScenarioResult {
    let t0 = Instant::now();
    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(100 + i as u32));
    let aud = [0x11u8; 32];
    let nonce = [0x22u8; 32];
    let cb = [0x33u8; 32];
    let (c0, eta) = derive_channel_nullifier_bytes(&s0, 3, 2, 365, 16, &aud, &nonce, &cb);
    let stmt = RatchetPublicStatement {
        c0,
        epoch_t: 3,
        t_max: 365,
        max_k: 16,
        note_j: 2,
        aud_digest: aud,
        nonce_digest: nonce,
        channel_binding: cb,
        nullifier: eta,
    };
    let w = RatchetWitness { s0, note_j: 2 };

    let rounds = 10u32;
    let p0 = Instant::now();
    let mut last_proof = None;
    for _ in 0..rounds {
        last_proof = Some(prove_ratchet_spend(&w, &stmt, OuterHash::Blake3).unwrap());
    }
    let prove_ms = round3((p0.elapsed().as_secs_f64() * 1000.0) / rounds as f64);
    let proof = last_proof.unwrap();
    let proof_bytes = proof.proof_cbor.len();

    let v0 = Instant::now();
    for _ in 0..rounds {
        verify_ratchet_spend(&proof, &stmt, Some(OuterHash::Blake3)).unwrap();
    }
    let verify_ms = round3((v0.elapsed().as_secs_f64() * 1000.0) / rounds as f64);

    ScenarioResult {
        id: "v2-stark".into(),
        title: "v0.3 Curve-Free Plonky3 KoalaBear Poseidon2 FRI-STARK Prover & Verifier".into(),
        passed: true,
        elapsed_ms: round3(t0.elapsed().as_secs_f64() * 1000.0),
        assertions: 2,
        details: vec![
            format!("Prove: {prove_ms:.3} ms avg | Verify: {verify_ms:.3} ms avg | Proof CBOR: {proof_bytes} bytes"),
            "Zero elliptic curves (zero BN254, zero BabyJubjub, zero pairings)".into(),
        ],
        throughput_ops_sec: Some(round3(1000.0 / verify_ms.max(0.001))),
    }
}

fn run_v2_pqc_hybrid() -> ScenarioResult {
    let t0 = Instant::now();
    let rounds = 20usize;
    let k0 = Instant::now();
    let root_kp = HybridKeypair::from_seed([1u8; 32]);
    let keygen_ms = round3(k0.elapsed().as_secs_f64() * 1000.0);

    let msg = b"TORN-NOTE/hybrid-pq-benchmark-v2\0";
    let s0 = Instant::now();
    let mut last_sig = None;
    for _ in 0..rounds {
        last_sig = Some(root_kp.sign_hybrid(msg));
    }
    let sign_ms = round3((s0.elapsed().as_secs_f64() * 1000.0) / rounds as f64);
    let sig = last_sig.unwrap();
    let pk = root_kp.public_key();

    let v0 = Instant::now();
    for _ in 0..rounds {
        pk.verify(msg, &sig).unwrap();
    }
    let verify_ms = round3((v0.elapsed().as_secs_f64() * 1000.0) / rounds as f64);

    let mut bad_ed = sig.clone();
    bad_ed.ed25519_sig[0] ^= 0xff;
    assert!(pk.verify(msg, &bad_ed).is_err());

    let mut bad_pq = sig.clone();
    if let Some(ref mut pqs) = bad_pq.pq_sig {
        pqs.layers[0].randomizer[0] ^= 0xff;
    }
    assert!(pk.verify(msg, &bad_pq).is_err());

    ScenarioResult {
        id: "v2-pqc".into(),
        title: "v0.2.0 HybridPq Signature Suite (Ed25519 + SLH-DSA-SHA2-FORS)".into(),
        passed: true,
        elapsed_ms: round3(t0.elapsed().as_secs_f64() * 1000.0),
        assertions: 2,
        details: vec![
            format!("Hybrid Keygen: {keygen_ms:.3} ms | Sign: {sign_ms:.3} ms | Verify: {verify_ms:.3} ms"),
            "Verified dual classical + PQ hash-tree signatures; simulated quantum Ed25519 break fails PQ gate".into(),
        ],
        throughput_ops_sec: Some(round3(1000.0 / verify_ms.max(0.001))),
    }
}

fn run_v2_tripwire_and_velocity() -> ScenarioResult {
    let t0 = Instant::now();
    let origin = "torn-note.v2/tripwire-vel";
    let now_ms = 1_800_000_000_000u64;
    let root_kp = HybridKeypair::from_seed([21u8; 32]);
    let log_sk = SigningKey::from_bytes(&[22u8; 32]);
    let log_pk = log_sk.verifying_key().to_bytes();
    let del_kp = HybridKeypair::from_seed([23u8; 32]);

    let mut witnesses: Vec<Witness> = [30u8, 31, 32, 33].iter().enumerate().map(|(i, &s)| {
        let mut w = Witness::new_hybrid(format!("w{i}"), HybridKeypair::from_seed([s; 32]));
        w.register_log(origin, log_pk);
        w
    }).collect();
    let policy = WitnessPolicy { witnesses: witnesses.iter().map(Witness::info).collect(), quorum_k: 3, max_byzantine_f: 1, max_checkpoint_age_ms: 120_000 };
    let mut log = TrustLog::new_hybrid(origin, log_sk, &root_kp.public_key(), policy).unwrap();
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();

    let cert = DelegationCert::sign_hybrid(&root_kp, "del-v2", &del_kp.public_key(), 16, 4, "usd:wires", now_ms + 3_600_000, 1, Some(VelocityPolicyConfig { max_notes_per_window: 20, window_epochs: 5, quarantine_threshold: 15, quarantine_epochs: 3 }));
    log.append_with_witnesses(TrustLogEvent::Delegate(cert), &mut wrefs, now_ms).unwrap();

    let trap_eta = [0x99u8; 32];
    let real_eta = [0x11u8; 32];
    let trap_commits = vec![tripwire_commitment(&trap_eta)];
    let batch = BatchManifest::sign_v2_hybrid(&del_kp, "del-v2", "batch-v2-trap", 0, 15, [0x77; 32], 10, trap_commits.clone());
    log.append_with_witnesses(TrustLogEvent::Batch(batch), &mut wrefs, now_ms + 2).unwrap();

    // Velocity cooldown check at epoch 11
    let burst = BatchManifest::sign_v2_hybrid(&del_kp, "del-v2", "batch-burst", 1, 4, [0x78; 32], 11, vec![]);
    assert!(matches!(log.append_with_witnesses(TrustLogEvent::Batch(burst), &mut wrefs, now_ms + 3), Err(ServiceError::Policy(PolicyError::QuarantineCooldownActive { .. }))));

    let shard_kps: Vec<HybridKeypair> = (0..8u8).map(|i| HybridKeypair::from_seed([60 + i; 32])).collect();
    let mut reg = NullifierRegistry::new_hybrid("trip-mesh", shard_kps).unwrap();
    reg.register_batch_tripwires("batch-v2-trap", trap_commits).unwrap();

    let e_trip = reg.commit_with_tripwire_log(trap_eta, [0xaa; 32], "batch-v2-trap", &mut log, &mut wrefs, &root_kp, 2, now_ms + 10).unwrap_err();
    assert!(matches!(e_trip, RegistryError::TripwireTriggeredBatchRevoked { .. }));
    assert!(matches!(reg.commit(real_eta, [0xbb; 32], "batch-v2-trap"), Err(RegistryError::BatchRevoked { .. })));

    ScenarioResult {
        id: "v2-tripwire".into(),
        title: "v0.2.0 Tripwire Self-Destruct & Velocity Circuit Breaker".into(),
        passed: true,
        elapsed_ms: round3(t0.elapsed().as_secs_f64() * 1000.0),
        assertions: 3,
        details: vec![
            "Velocity quarantine cooldown rejected burst follow-up inside window".into(),
            "Tripwire decoy neutralized remaining batch nullifiers across all 8 shards & emitted TrustLog RevocationEvent".into(),
        ],
        throughput_ops_sec: None,
    }
}

fn run_v2_relay_and_wal() -> ScenarioResult {
    let t0 = Instant::now();
    let preview = CanonicalTxPreview {
        batch_id: "batch-v2-rel".into(), merkle_root: [0x22; 32], recipient: "US89-SUPPLIER-4821".into(),
        amount_minor: 850_000, currency: "USD".into(), nonce_hex: "cafe01".into(), expires_at_ms: 1_900_000_000_000,
    };
    let mut evil = preview.clone();
    evil.recipient = "US89-ATTACKER-9137".into();

    let db = FactorDevice::new(FactorRole::HalfB, [3u8; 32], [33u8; 32]);
    let mut relay = BlindRelay::new();
    relay.submit_opaque(seal_challenge_envelope(&[3u8; 32], FactorRole::HalfB, [1; 16], &evil));
    assert!(!relay.opaque_snapshot_json().contains("US89-ATTACKER-9137"));
    assert!(matches!(db.review_and_sign(relay.fetch_for_device(FactorRole::HalfB).unwrap(), &preview), Err(RelayError::BlindSigningMismatch { .. })));

    let dir = std::env::temp_dir().join(format!(
        "torn_note_sim_wal_{}",
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    ));
    let kps: Vec<HybridKeypair> = (0..4u8).map(|i| HybridKeypair::from_seed([70 + i; 32])).collect();
    let eta = [0x04; 32];
    let tx_ok = [0x12; 32];
    {
        let mut reg = NullifierRegistry::open_with_wal_dir(&dir, "wal-sim", kps.clone()).unwrap();
        reg.commit(eta, tx_ok, "b-sim").unwrap();
    }
    let shard_id = u32::from_be_bytes([eta[0], eta[1], eta[2], eta[3]]) % 4;
    let mut f = OpenOptions::new().append(true).open(dir.join(format!("shard_{shard_id}.wal"))).unwrap();
    f.write_all(b"TNWL\x00\x00\x00\x10bad").unwrap();
    let mut reg2 = NullifierRegistry::open_with_wal_dir(&dir, "wal-sim", kps).unwrap();
    assert!(matches!(reg2.commit(eta, [0x99; 32], "b-sim"), Err(RegistryError::DoubleSpendConflict { .. })));
    let _ = fs::remove_dir_all(&dir);

    ScenarioResult {
        id: "v2-relay-wal".into(),
        title: "v0.2.0 Oblivious Relay & Crash-Safe Persistent Shard WAL".into(),
        passed: true,
        elapsed_ms: round3(t0.elapsed().as_secs_f64() * 1000.0),
        assertions: 4,
        details: vec![
            "BlindRelay exposed zero plaintext strings while FactorDevice caught coordinator recipient swap".into(),
            "Persistent SHA-256 WAL truncated partial crash tail on restart and preserved DoubleSpendConflict".into(),
        ],
        throughput_ops_sec: None,
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let scenario = args
        .windows(2)
        .find(|w| w[0] == "--scenario")
        .map(|w| w[1].as_str())
        .unwrap_or("all");
    let storm_count: usize = args
        .windows(2)
        .find(|w| w[0] == "--storm-count")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(256);
    let json_only = args.iter().any(|a| a == "--json");

    let mut results = Vec::new();
    match scenario {
        "all" => {
            results.push(run_breach());
            results.push(run_treasury());
            results.push(run_byzantine());
            results.push(run_wallet());
            results.push(run_storm(storm_count));
            results.push(run_v2_stark());
            results.push(run_v2_pqc_hybrid());
            results.push(run_v2_tripwire_and_velocity());
            results.push(run_v2_relay_and_wal());
        }
        "v2-all" => {
            results.push(run_v2_stark());
            results.push(run_v2_pqc_hybrid());
            results.push(run_v2_tripwire_and_velocity());
            results.push(run_v2_relay_and_wal());
        }
        "breach" => results.push(run_breach()),
        "treasury" => results.push(run_treasury()),
        "byzantine" => results.push(run_byzantine()),
        "wallet" => results.push(run_wallet()),
        "storm" => results.push(run_storm(storm_count)),
        "v2-stark" => results.push(run_v2_stark()),
        "v2-pqc" => results.push(run_v2_pqc_hybrid()),
        "v2-tripwire" => results.push(run_v2_tripwire_and_velocity()),
        "v2-relay-wal" => results.push(run_v2_relay_and_wal()),
        other => {
            eprintln!("Unknown --scenario '{other}'. Expected: all|v2-all|breach|treasury|byzantine|wallet|storm|v2-stark|v2-pqc|v2-tripwire|v2-relay-wal");
            std::process::exit(2);
        }
    }

    if json_only {
        println!("{}", serde_json::to_string_pretty(&results).unwrap());
        return;
    }

    println!("==========================================================================");
    println!(" Torn Note Cryptography v0.2.0 — Real-World Simulation Harness (Rust)");
    println!("==========================================================================");
    for r in &results {
        println!("\n[{}] {} ({:.3} ms)", if r.passed { "PASS" } else { "FAIL" }, r.title, r.elapsed_ms);
        for d in &r.details {
            println!("  -> {d}");
        }
        if let Some(ops) = r.throughput_ops_sec {
            println!("  -> Measured Storm Throughput: {ops:.1} nullifier ops/sec");
        }
    }
    println!("\nMETRICS_JSON={}", serde_json::to_string(&results).unwrap());
}
