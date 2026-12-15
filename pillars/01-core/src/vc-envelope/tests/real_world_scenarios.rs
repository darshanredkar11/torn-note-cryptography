use std::collections::HashSet;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest as _, Sha256};
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::shard::{route_shard, RegistryError};
use torn_note_trust_log::cose::verify_inclusion_receipt;
use torn_note_trust_log::merkle::{hash_leaf, tlog_root, Digest};
use torn_note_trust_log::policy::{
    BatchManifest, DelegationCert, PolicyError, RevocationEvent, TrustLogEvent,
};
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
    let note_id = format!("scenario-note-{index:04}").into_bytes();
    (note_id, sk_a, pk_a, sk_b, pk_b)
}

fn build_inventory(count: usize) -> (Digest, Vec<Vec<Digest>>) {
    let raw_leaves: Vec<Digest> = (0..count)
        .map(|i| {
            let (id, _, pk_a, _, pk_b) = note_keys(i);
            hash_core_leaf(&id, &pk_a, &pk_b)
        })
        .collect();
    let target = raw_leaves.len().next_power_of_two();
    let empty_leaf: Digest = {
        let mut h = Sha256::new();
        h.update([0x02]);
        h.update(b"TORN-NOTE/empty-leaf/v1");
        h.finalize().into()
    };
    let mut level = raw_leaves;
    level.resize(target, empty_leaf);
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

fn canonical_tx_digest(root: &Digest, account: &str, amount: u64, currency: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"TORN-NOTE/scenario-tx/v1\0");
    h.update(root);
    h.update(account.as_bytes());
    h.update(amount.to_be_bytes());
    h.update(currency.as_bytes());
    h.finalize().into()
}

struct ScenarioCluster {
    origin: String,
    root_sk: SigningKey,
    log_pk: [u8; 32],
    delegate_sk: SigningKey,
    holder_sk: SigningKey,
    witnesses: Vec<Witness>,
    witness_policy: WitnessPolicy,
    log: TrustLog,
    registry: NullifierRegistry,
    now_ms: u64,
}

impl ScenarioCluster {
    fn new(origin: &str, num_shards: u32, max_notes: u64, max_batches: u64) -> Self {
        let root_sk = key(1);
        let log_sk = key(2);
        let log_pk = log_sk.verifying_key().to_bytes();
        let delegate_sk = key(3);
        let holder_sk = key(4);
        let now_ms = 1_780_000_000_000u64;

        let witnesses: Vec<Witness> = [10u8, 11, 12, 13]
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
        let log = TrustLog::new(
            origin,
            log_sk,
            root_sk.verifying_key().to_bytes(),
            witness_policy.clone(),
        )
        .unwrap();
        let shard_keys = (0..num_shards).map(|i| key(60 + i as u8)).collect();
        let registry = NullifierRegistry::new("scenario-registry", shard_keys).unwrap();
        let _ = (max_notes, max_batches);
        Self {
            origin: origin.to_string(),
            root_sk,
            log_pk,
            delegate_sk,
            holder_sk,
            witnesses,
            witness_policy,
            log,
            registry,
            now_ms,
        }
    }
}

#[test]
fn scenario_1_endpoint_breach_zero_utility_compromise() {
    let mut sc = ScenarioCluster::new("torn-note.example/scenario-1", 4, 16, 4);
    let (root, proofs) = build_inventory(8);
    let cert = DelegationCert::sign(
        &sc.root_sk,
        "delegate-breach-lab",
        sc.delegate_sk.verifying_key().to_bytes(),
        16,
        4,
        "inr:payouts",
        sc.now_ms + 3_600_000,
        1,
    );
    let batch = BatchManifest::sign(
        &sc.delegate_sk,
        "delegate-breach-lab",
        "batch-breach-01",
        0,
        8,
        root,
    );
    let mut wrefs: Vec<&mut Witness> = sc.witnesses.iter_mut().collect();
    let del_entry = sc
        .log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, sc.now_ms)
        .unwrap();
    let batch_entry = sc
        .log
        .append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, sc.now_ms + 5)
        .unwrap();
    let del_receipt = sc.log.receipt_for_index(del_entry.leaf_index).unwrap();
    drop(wrefs);

    let del_vc = issue_delegation_vc(
        &sc.root_sk,
        sc.now_ms,
        sc.now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "cert-breach-01".to_string(),
            delegate_id: cert.delegate_id.clone(),
            delegate_pk: cert.delegate_pk,
            max_note_count: cert.max_note_count,
            max_batches: cert.max_batches,
            scope: cert.asset_scope.clone(),
            revocation_epoch: cert.revocation_epoch,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: sc.origin.clone(),
            receipt_cbor: del_receipt,
            statement_bytes: del_entry.statement_bytes,
        }],
    )
    .unwrap();
    let batch_vc = issue_batch_manifest_vc(
        &sc.delegate_sk,
        sc.now_ms,
        sc.now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: batch.batch_id.clone(),
            batch_seq: batch.batch_seq,
            merkle_root: batch.merkle_root,
            note_count: batch.note_count,
            delegation_cert_id: "cert-breach-01".to_string(),
            delegate_id: batch.delegate_id.clone(),
            holder_pk: Some(sc.holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: sc.origin.clone(),
            receipt_cbor: batch_entry.receipt_cbor,
            statement_bytes: batch_entry.statement_bytes,
        }],
    )
    .unwrap();

    let master_sk = sc.holder_sk.clone();
    let (note_id, sk_a, pk_a, sk_b, pk_b) = note_keys(2);
    let base_eta = nullifier_for(&note_id, &batch.batch_id, 0x11);
    let base_tx = canonical_tx_digest(&root, "ACCT-4821", 850_000, "INR");
    let cb = [0xC1u8; 32];
    let aud = "aud-payouts";

    // 1A. Malware scrapes master_sk before spend and attempts fabrication / subset attack
    let tx_1a = derive_channel_bound_tx_digest(&base_tx, aud, "nonce-1a", &cb);
    let eta_1a = derive_channel_bound_nullifier(&base_eta, aud, "nonce-1a", &cb);
    let mut bad_proof_bytes = Vec::new();
    ciborium::ser::into_writer(
        &CoreSpendProof {
            note_id: note_id.clone(),
            pub_a_spki: pk_a.clone(),
            pub_b_spki: pk_b.clone(),
            master_sig: Some(master_sk.sign(&tx_1a).to_bytes().to_vec()),
            a_sig: Some(vec![0u8; 64]), // missing sk_a
            b_sig: Some(vec![0u8; 64]), // missing sk_b
        },
        &mut bad_proof_bytes,
    )
    .unwrap();
    let forged_vp = issue_channel_bound_vp(
        &sc.holder_sk,
        "nonce-1a",
        aud,
        cb,
        del_vc.clone(),
        batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: tx_1a,
            batch_id: batch.batch_id.clone(),
            note_index: 2,
            merkle_proof: proofs[2].clone(),
            nullifier: eta_1a,
            spend_proof: bad_proof_bytes,
        },
    )
    .unwrap();
    let rev_view = RevocationView::from_trust_log(&sc.log, 1).unwrap();
    let err = verify_and_spend_vp_channel_bound(
        &forged_vp,
        "nonce-1a",
        aud,
        &cb,
        &base_tx,
        &base_eta,
        None,
        &sc.root_sk.verifying_key().to_bytes(),
        &sc.log_pk,
        &sc.origin,
        &sc.witness_policy,
        &rev_view,
        &mut sc.registry,
        sc.now_ms + 10,
    )
    .unwrap_err();
    assert!(matches!(err, VcError::InvalidInnerProof(_)));

    // 1B. Intercepted network payload tampering tx_digest fails signature verification
    let tx_1b = derive_channel_bound_tx_digest(&base_tx, aud, "nonce-1b", &cb);
    let eta_1b = derive_channel_bound_nullifier(&base_eta, aud, "nonce-1b", &cb);
    let mut real_spend_bytes_1b = Vec::new();
    ciborium::ser::into_writer(
        &CoreSpendProof {
            note_id: note_id.clone(),
            pub_a_spki: pk_a.clone(),
            pub_b_spki: pk_b.clone(),
            master_sig: Some(master_sk.sign(&tx_1b).to_bytes().to_vec()),
            a_sig: Some(sk_a.sign(&tx_1b).to_bytes().to_vec()),
            b_sig: Some(sk_b.sign(&tx_1b).to_bytes().to_vec()),
        },
        &mut real_spend_bytes_1b,
    )
    .unwrap();
    let evil_base_tx = canonical_tx_digest(&root, "ACCT-9137-EVIL", 850_000, "INR");
    let tampered_tx = derive_channel_bound_tx_digest(&evil_base_tx, aud, "nonce-1b", &cb);
    let tampered_vp = issue_channel_bound_vp(
        &sc.holder_sk,
        "nonce-1b",
        aud,
        cb,
        del_vc.clone(),
        batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: tampered_tx,
            batch_id: batch.batch_id.clone(),
            note_index: 2,
            merkle_proof: proofs[2].clone(),
            nullifier: eta_1b,
            spend_proof: real_spend_bytes_1b,
        },
    )
    .unwrap();
    let err = verify_and_spend_vp_channel_bound(
        &tampered_vp,
        "nonce-1b",
        aud,
        &cb,
        &evil_base_tx,
        &base_eta,
        None,
        &sc.root_sk.verifying_key().to_bytes(),
        &sc.log_pk,
        &sc.origin,
        &sc.witness_policy,
        &rev_view,
        &mut sc.registry,
        sc.now_ms + 11,
    )
    .unwrap_err();
    assert!(matches!(err, VcError::InvalidInnerProof(_)));

    // 1C. Honest spend succeeds
    let nonce_ok = "nonce-1c";
    let tx_ok = derive_channel_bound_tx_digest(&base_tx, aud, nonce_ok, &cb);
    let eta_ok = derive_channel_bound_nullifier(&base_eta, aud, nonce_ok, &cb);
    let mut real_spend_bytes = Vec::new();
    ciborium::ser::into_writer(
        &CoreSpendProof {
            note_id: note_id.clone(),
            pub_a_spki: pk_a.clone(),
            pub_b_spki: pk_b.clone(),
            master_sig: Some(master_sk.sign(&tx_ok).to_bytes().to_vec()),
            a_sig: Some(sk_a.sign(&tx_ok).to_bytes().to_vec()),
            b_sig: Some(sk_b.sign(&tx_ok).to_bytes().to_vec()),
        },
        &mut real_spend_bytes,
    )
    .unwrap();
    let valid_vp = issue_channel_bound_vp(
        &sc.holder_sk,
        nonce_ok,
        aud,
        cb,
        del_vc.clone(),
        batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: tx_ok,
            batch_id: batch.batch_id.clone(),
            note_index: 2,
            merkle_proof: proofs[2].clone(),
            nullifier: eta_ok,
            spend_proof: real_spend_bytes,
        },
    )
    .unwrap();
    verify_and_spend_vp_channel_bound(
        &valid_vp,
        nonce_ok,
        aud,
        &cb,
        &base_tx,
        &base_eta,
        None,
        &sc.root_sk.verifying_key().to_bytes(),
        &sc.log_pk,
        &sc.origin,
        &sc.witness_policy,
        &rev_view,
        &mut sc.registry,
        sc.now_ms + 12,
    )
    .unwrap();

    // 1D. Post-spend scrape of (skA, skB) re-signing a different tx in the same channel fails with DoubleSpendConflict
    let drain_base_tx = canonical_tx_digest(&root, "ACCT-9137-EVIL", 9_999_999, "INR");
    let drain_tx = derive_channel_bound_tx_digest(&drain_base_tx, aud, nonce_ok, &cb);
    let mut stolen_spend_bytes = Vec::new();
    ciborium::ser::into_writer(
        &CoreSpendProof {
            note_id,
            pub_a_spki: pk_a,
            pub_b_spki: pk_b,
            master_sig: Some(master_sk.sign(&drain_tx).to_bytes().to_vec()),
            a_sig: Some(sk_a.sign(&drain_tx).to_bytes().to_vec()),
            b_sig: Some(sk_b.sign(&drain_tx).to_bytes().to_vec()),
        },
        &mut stolen_spend_bytes,
    )
    .unwrap();
    let replay_vp = issue_channel_bound_vp(
        &sc.holder_sk,
        nonce_ok,
        aud,
        cb,
        del_vc,
        batch_vc,
        InnerTornNoteProof {
            tx_digest: drain_tx,
            batch_id: batch.batch_id,
            note_index: 2,
            merkle_proof: proofs[2].clone(),
            nullifier: eta_ok,
            spend_proof: stolen_spend_bytes,
        },
    )
    .unwrap();
    let err = verify_and_spend_vp_channel_bound(
        &replay_vp,
        nonce_ok,
        aud,
        &cb,
        &drain_base_tx,
        &base_eta,
        None,
        &sc.root_sk.verifying_key().to_bytes(),
        &sc.log_pk,
        &sc.origin,
        &sc.witness_policy,
        &rev_view,
        &mut sc.registry,
        sc.now_ms + 13,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        VcError::Registry(RegistryError::DoubleSpendConflict { .. })
    ));
}

#[test]
fn scenario_2_treasury_no_blind_signing_catches_coordinator_substitution() {
    let mut sc = ScenarioCluster::new("torn-note.example/scenario-2", 4, 8, 2);
    let (root, proofs) = build_inventory(4);
    let cert = DelegationCert::sign(
        &sc.root_sk,
        "delegate-treasury",
        sc.delegate_sk.verifying_key().to_bytes(),
        8,
        2,
        "usd:treasury-wires",
        sc.now_ms + 3_600_000,
        1,
    );
    let batch = BatchManifest::sign(
        &sc.delegate_sk,
        "delegate-treasury",
        "batch-treasury-2026",
        0,
        4,
        root,
    );
    let mut wrefs: Vec<&mut Witness> = sc.witnesses.iter_mut().collect();
    let del_entry = sc
        .log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, sc.now_ms)
        .unwrap();
    let batch_entry = sc
        .log
        .append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, sc.now_ms + 5)
        .unwrap();
    let del_receipt = sc.log.receipt_for_index(del_entry.leaf_index).unwrap();
    drop(wrefs);

    let del_vc = issue_delegation_vc(
        &sc.root_sk,
        sc.now_ms,
        sc.now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "cert-treasury-01".to_string(),
            delegate_id: cert.delegate_id,
            delegate_pk: cert.delegate_pk,
            max_note_count: cert.max_note_count,
            max_batches: cert.max_batches,
            scope: cert.asset_scope,
            revocation_epoch: cert.revocation_epoch,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: sc.origin.clone(),
            receipt_cbor: del_receipt,
            statement_bytes: del_entry.statement_bytes,
        }],
    )
    .unwrap();
    let batch_vc = issue_batch_manifest_vc(
        &sc.delegate_sk,
        sc.now_ms,
        sc.now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: batch.batch_id.clone(),
            batch_seq: batch.batch_seq,
            merkle_root: batch.merkle_root,
            note_count: batch.note_count,
            delegation_cert_id: "cert-treasury-01".to_string(),
            delegate_id: batch.delegate_id,
            holder_pk: Some(sc.holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: sc.origin.clone(),
            receipt_cbor: batch_entry.receipt_cbor,
            statement_bytes: batch_entry.statement_bytes,
        }],
    )
    .unwrap();

    let (note_id, sk_a, pk_a, sk_b, pk_b) = note_keys(1);
    let eta = nullifier_for(&note_id, &batch.batch_id, 0x22);

    // Half A signs honest_tx; compromised coordinator feeds hijacked_tx to Half B
    let cb_tr = [0xC2u8; 32];
    let aud_tr = "aud-treasury";
    let nonce_tr = "nonce-treasury-swap";
    let base_honest_tr = canonical_tx_digest(&root, "US89-SUPPLIER-4821", 2_500_000, "USD");
    let base_hijacked_tr = canonical_tx_digest(&root, "US89-ATTACKER-9137", 2_500_000, "USD");
    let bound_honest_tr = derive_channel_bound_tx_digest(&base_honest_tr, aud_tr, nonce_tr, &cb_tr);
    let bound_hijacked_tr = derive_channel_bound_tx_digest(&base_hijacked_tr, aud_tr, nonce_tr, &cb_tr);
    let bound_eta_tr = derive_channel_bound_nullifier(&eta, aud_tr, nonce_tr, &cb_tr);
    let mut mixed_spend_bytes = Vec::new();
    ciborium::ser::into_writer(
        &CoreSpendProof {
            note_id,
            pub_a_spki: pk_a,
            pub_b_spki: pk_b,
            master_sig: Some(sc.holder_sk.sign(&bound_honest_tr).to_bytes().to_vec()),
            a_sig: Some(sk_a.sign(&bound_honest_tr).to_bytes().to_vec()),
            b_sig: Some(sk_b.sign(&bound_hijacked_tr).to_bytes().to_vec()),
        },
        &mut mixed_spend_bytes,
    )
    .unwrap();

    let vp = issue_channel_bound_vp(
        &sc.holder_sk,
        nonce_tr,
        aud_tr,
        cb_tr,
        del_vc,
        batch_vc,
        InnerTornNoteProof {
            tx_digest: bound_honest_tr,
            batch_id: batch.batch_id,
            note_index: 1,
            merkle_proof: proofs[1].clone(),
            nullifier: bound_eta_tr,
            spend_proof: mixed_spend_bytes,
        },
    )
    .unwrap();

    let rev_view = RevocationView::from_trust_log(&sc.log, 1).unwrap();
    let err = verify_and_spend_vp_channel_bound(
        &vp,
        nonce_tr,
        aud_tr,
        &cb_tr,
        &base_honest_tr,
        &eta,
        None,
        &sc.root_sk.verifying_key().to_bytes(),
        &sc.log_pk,
        &sc.origin,
        &sc.witness_policy,
        &rev_view,
        &mut sc.registry,
        sc.now_ms + 10,
    )
    .unwrap_err();
    assert!(matches!(err, VcError::InvalidInnerProof(_)));
    assert_eq!(sc.registry.commit_count(&bound_eta_tr), 0);
}

#[test]
fn scenario_3_rogue_delegated_issuer_and_byzantine_witness_fork() {
    let mut sc = ScenarioCluster::new("torn-note.example/scenario-3", 4, 4, 2);
    let cert = DelegationCert::sign(
        &sc.root_sk,
        "delegate-rogue",
        sc.delegate_sk.verifying_key().to_bytes(),
        4,
        2, // max_batches = 2 -> valid seq 0, 1; reject seq 2
        "eur:sepa",
        sc.now_ms + 3_600_000,
        1,
    );
    let mut wrefs: Vec<&mut Witness> = sc.witnesses.iter_mut().collect();
    sc.log
        .append_with_witnesses(TrustLogEvent::Delegate(cert), &mut wrefs, sc.now_ms)
        .unwrap();

    // Valid batch 0 and batch 1
    for seq in 0..2u64 {
        let (r, _) = build_inventory(4);
        let bm = BatchManifest::sign(
            &sc.delegate_sk,
            "delegate-rogue",
            format!("batch-ok-{seq}"),
            seq,
            4,
            r,
        );
        sc.log
            .append_with_witnesses(TrustLogEvent::Batch(bm), &mut wrefs, sc.now_ms + 5 + seq)
            .unwrap();
    }

    // Rogue attempt 3A: seq = 2 == max_batches -> rejected by RFC 9943 policy
    let (r2, _) = build_inventory(4);
    let over_batch = BatchManifest::sign(&sc.delegate_sk, "delegate-rogue", "batch-over", 2, 4, r2);
    let err = sc
        .log
        .append_with_witnesses(
            TrustLogEvent::Batch(over_batch),
            &mut wrefs,
            sc.now_ms + 20,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ServiceError::Policy(PolicyError::BatchQuotaExceeded { .. })
    ));

    // Byzantine witness fork (3B): f=1 witness attempts to co-sign a conflicting fork at same tree_size
    let log_sk = key(2);
    let honest_cp = sc.log.latest_checkpoint().unwrap().checkpoint.clone();
    let mut forked_root = honest_cp.root_hash;
    forked_root[0] ^= 0xff;
    let forked_cp = Checkpoint {
        origin: sc.origin.clone(),
        tree_size: honest_cp.tree_size,
        root_hash: forked_root,
        timestamp_ms: sc.now_ms + 30,
    };
    let forked_sig = log_sk.sign(&forked_cp.canonical_bytes()).to_bytes().to_vec();
    let fork_err = wrefs[3]
        .add_checkpoint(&forked_cp, &forked_sig, 0, &[], sc.now_ms + 30)
        .unwrap_err();
    assert!(matches!(fork_err, WitnessError::Conflict409(_)));
}

#[test]
fn scenario_4_eudi_vcdm_offline_wallet_and_emergency_revocation() {
    let mut sc = ScenarioCluster::new("torn-note.example/scenario-4", 4, 8, 4);
    let (root, proofs) = build_inventory(4);
    let cert = DelegationCert::sign(
        &sc.root_sk,
        "delegate-eudi-eu",
        sc.delegate_sk.verifying_key().to_bytes(),
        8,
        4,
        "eudi:iban-update",
        sc.now_ms + 3_600_000,
        1,
    );
    let batch = BatchManifest::sign(
        &sc.delegate_sk,
        "delegate-eudi-eu",
        "batch-eudi-01",
        0,
        4,
        root,
    );
    let mut wrefs: Vec<&mut Witness> = sc.witnesses.iter_mut().collect();
    let del_entry = sc
        .log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, sc.now_ms)
        .unwrap();
    let batch_entry = sc
        .log
        .append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, sc.now_ms + 5)
        .unwrap();
    let del_receipt = sc.log.receipt_for_index(del_entry.leaf_index).unwrap();
    drop(wrefs);

    // Offline C2SP Merkle tile snapshot cached by the verifier
    let tile_0 = sc.log.tile(0, 0, Some(sc.log.tree_size())).unwrap();
    assert_eq!(tile_0.len(), 2);

    let del_vc = issue_delegation_vc(
        &sc.root_sk,
        sc.now_ms,
        sc.now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "cert-eudi-01".to_string(),
            delegate_id: cert.delegate_id.clone(),
            delegate_pk: cert.delegate_pk,
            max_note_count: cert.max_note_count,
            max_batches: cert.max_batches,
            scope: cert.asset_scope,
            revocation_epoch: cert.revocation_epoch,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: sc.origin.clone(),
            receipt_cbor: del_receipt,
            statement_bytes: del_entry.statement_bytes,
        }],
    )
    .unwrap();
    let batch_vc = issue_batch_manifest_vc(
        &sc.delegate_sk,
        sc.now_ms,
        sc.now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: batch.batch_id.clone(),
            batch_seq: batch.batch_seq,
            merkle_root: batch.merkle_root,
            note_count: batch.note_count,
            delegation_cert_id: "cert-eudi-01".to_string(),
            delegate_id: batch.delegate_id.clone(),
            holder_pk: Some(sc.holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: sc.origin.clone(),
            receipt_cbor: batch_entry.receipt_cbor,
            statement_bytes: batch_entry.statement_bytes,
        }],
    )
    .unwrap();

    // First note presentation passes offline
    let (id0, sk_a0, pk_a0, sk_b0, pk_b0) = note_keys(0);
    let base_tx0 = canonical_tx_digest(&root, "DE89-SUPPLIER-100", 120_000, "EUR");
    let cb_eudi = [0xC4u8; 32];
    let aud_eudi = "aud-eudi-verifier";
    let base_eta0 = nullifier_for(&id0, &batch.batch_id, 0x33);
    let tx0 = derive_channel_bound_tx_digest(&base_tx0, aud_eudi, "nonce-eudi-1", &cb_eudi);
    let eta0 = derive_channel_bound_nullifier(&base_eta0, aud_eudi, "nonce-eudi-1", &cb_eudi);
    let mut sp0 = Vec::new();
    ciborium::ser::into_writer(
        &CoreSpendProof {
            note_id: id0.clone(),
            pub_a_spki: pk_a0,
            pub_b_spki: pk_b0,
            master_sig: Some(sc.holder_sk.sign(&tx0).to_bytes().to_vec()),
            a_sig: Some(sk_a0.sign(&tx0).to_bytes().to_vec()),
            b_sig: Some(sk_b0.sign(&tx0).to_bytes().to_vec()),
        },
        &mut sp0,
    )
    .unwrap();
    let vp0 = issue_channel_bound_vp(
        &sc.holder_sk,
        "nonce-eudi-1",
        aud_eudi,
        cb_eudi,
        del_vc.clone(),
        batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: tx0,
            batch_id: batch.batch_id.clone(),
            note_index: 0,
            merkle_proof: proofs[0].clone(),
            nullifier: eta0,
            spend_proof: sp0,
        },
    )
    .unwrap();
    let rev_before = RevocationView::from_trust_log(&sc.log, 1).unwrap();
    verify_and_spend_vp_channel_bound(
        &vp0,
        "nonce-eudi-1",
        aud_eudi,
        &cb_eudi,
        &base_tx0,
        &base_eta0,
        None,
        &sc.root_sk.verifying_key().to_bytes(),
        &sc.log_pk,
        &sc.origin,
        &sc.witness_policy,
        &rev_before,
        &mut sc.registry,
        sc.now_ms + 10,
    )
    .unwrap();

    // Root Anchor issues emergency revocation bumping epoch to 2
    let mut wrefs: Vec<&mut Witness> = sc.witnesses.iter_mut().collect();
    let revoke = RevocationEvent::sign(&sc.root_sk, "delegate-eudi-eu", 2, "compromised HSM");
    sc.log
        .append_with_witnesses(TrustLogEvent::Revoke(revoke), &mut wrefs, sc.now_ms + 15)
        .unwrap();
    drop(wrefs);

    let (id1, sk_a1, pk_a1, sk_b1, pk_b1) = note_keys(1);
    let base_eta1 = nullifier_for(&id1, "batch-eudi-01", 0x33);
    let tx1 = derive_channel_bound_tx_digest(&base_tx0, aud_eudi, "nonce-eudi-2", &cb_eudi);
    let eta1 = derive_channel_bound_nullifier(&base_eta1, aud_eudi, "nonce-eudi-2", &cb_eudi);
    let mut sp1 = Vec::new();
    ciborium::ser::into_writer(
        &CoreSpendProof {
            note_id: id1.clone(),
            pub_a_spki: pk_a1,
            pub_b_spki: pk_b1,
            master_sig: Some(sc.holder_sk.sign(&tx1).to_bytes().to_vec()),
            a_sig: Some(sk_a1.sign(&tx1).to_bytes().to_vec()),
            b_sig: Some(sk_b1.sign(&tx1).to_bytes().to_vec()),
        },
        &mut sp1,
    )
    .unwrap();
    let vp1 = issue_channel_bound_vp(
        &sc.holder_sk,
        "nonce-eudi-2",
        aud_eudi,
        cb_eudi,
        del_vc,
        batch_vc,
        InnerTornNoteProof {
            tx_digest: tx1,
            batch_id: batch.batch_id,
            note_index: 1,
            merkle_proof: proofs[1].clone(),
            nullifier: eta1,
            spend_proof: sp1,
        },
    )
    .unwrap();

    let rev_after = RevocationView::from_trust_log(&sc.log, 2).unwrap();
    let err = verify_and_spend_vp_channel_bound(
        &vp1,
        "nonce-eudi-2",
        aud_eudi,
        &cb_eudi,
        &base_tx0,
        &base_eta1,
        None,
        &sc.root_sk.verifying_key().to_bytes(),
        &sc.log_pk,
        &sc.origin,
        &sc.witness_policy,
        &rev_after,
        &mut sc.registry,
        sc.now_ms + 20,
    )
    .unwrap_err();
    assert!(matches!(err, VcError::Revoked(_)));
}

#[test]
fn scenario_5_multi_shard_concurrent_spend_storm_and_anchoring() {
    let mut sc = ScenarioCluster::new("torn-note.example/scenario-5", 8, 256, 4);
    let total_notes = 128usize;
    let (root, proofs) = build_inventory(total_notes);
    assert!(verify_core_merkle_strict(
        &hash_core_leaf(
            &note_keys(0).0,
            &note_keys(0).2,
            &note_keys(0).4
        ),
        &proofs[0],
        &root,
        total_notes as u64,
        0
    ));

    let registry = Arc::new(Mutex::new(sc.registry));
    let start_barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for worker in 0..8usize {
        let reg = Arc::clone(&registry);
        let bar = Arc::clone(&start_barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            let mut shards_touched = HashSet::new();
            let mut conflicts = 0usize;
            for offset in 0..16usize {
                let idx = worker * 16 + offset;
                let (note_id, _, _, _, _) = note_keys(idx);
                let eta = nullifier_for(&note_id, "batch-storm-01", 0x55);
                let tx = canonical_tx_digest(&root, &format!("ACCT-{idx:04}"), 1000 + idx as u64, "INR");

                // Initial spend
                let rcpt1 = {
                    let mut guard = reg.lock().unwrap();
                    guard.commit(eta, tx, "batch-storm-01").unwrap()
                };
                shards_touched.insert(rcpt1.shard_id);

                // Idempotent network retry
                let rcpt2 = {
                    let mut guard = reg.lock().unwrap();
                    guard.commit(eta, tx, "batch-storm-01").unwrap()
                };
                assert_eq!(rcpt1, rcpt2);

                // Concurrent conflicting double-spend attempt
                let alt_tx = canonical_tx_digest(&root, "ATTACKER", 999_999, "INR");
                let err = {
                    let mut guard = reg.lock().unwrap();
                    guard.commit(eta, alt_tx, "batch-storm-01").unwrap_err()
                };
                if matches!(err, RegistryError::DoubleSpendConflict { .. }) {
                    conflicts += 1;
                }
            }
            (shards_touched, conflicts)
        }));
    }

    let mut all_shards = HashSet::new();
    let mut total_conflicts = 0usize;
    for h in handles {
        let (shards, conflicts) = h.join().unwrap();
        all_shards.extend(shards);
        total_conflicts += conflicts;
    }
    assert_eq!(total_conflicts, total_notes);
    assert_eq!(all_shards.len(), 8);

    // Anchor every shard epoch root into TrustLog and verify its RFC 9942 COSE receipt
    let mut reg_guard = registry.lock().unwrap();
    let mut wrefs: Vec<&mut Witness> = sc.witnesses.iter_mut().collect();
    for shard_id in 0..8u32 {
        let anchored = reg_guard
            .anchor_spend_batch(shard_id, &mut sc.log, &mut wrefs, sc.now_ms + 50 + shard_id as u64)
            .unwrap();
        assert_eq!(anchored.anchor.shard_id, shard_id);
        let expected_empty = tlog_root(&[hash_leaf(&[0u8; 32])]);
        assert!(expected_empty.is_some());
        verify_inclusion_receipt(
            &anchored.receipt_cbor,
            &anchored.statement_bytes,
            &sc.origin,
            &sc.log_pk,
            &sc.witness_policy,
            sc.now_ms + 60,
        )
        .unwrap();
    }
    assert_eq!(sc.log.tree_size(), 8);
    let _ = route_shard(&[0u8; 32], 8).unwrap();
}
