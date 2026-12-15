use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::shard::{tripwire_commitment, RegistryError};
use torn_note_nullifier_registry::wal::WalError;
use torn_note_oblivious_relay::{
    seal_challenge_envelope, verify_three_factor_bundle, BlindRelay, CanonicalTxPreview,
    FactorDevice, FactorRole, RelayError,
};
use torn_note_trust_log::policy::{
    BatchManifest, DelegationCert, PolicyError, TrustLogEvent, VelocityPolicyConfig,
};
use torn_note_trust_log::pqc::HybridKeypair;
use torn_note_trust_log::service::{ServiceError, TrustLog};
use torn_note_trust_log::witness::{verify_witness_quorum, Witness, WitnessError, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::{
    issue_batch_manifest_vc, issue_channel_bound_vp, issue_delegation_vc,
    verify_and_spend_vp_channel_bound, RevocationView, SpendProofV2,
};
use torn_note_vc_envelope::models::{
    aud_context_digest, derive_channel_bound_tx_digest, nonce_context_digest,
    BatchManifestSubjectClaims, DelegationSubjectClaims, InnerTornNoteProof,
    TransparencyLogEvidence, EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
};
use torn_note_zk_stark::{
    derive_channel_nullifier_bytes, derive_note_key, derive_nullifier_pq, hash_leaf_pq,
    hash_pair_pq, prove_ratchet_spend, GoldilocksField, KoalaBear, OuterHash,
    RatchetPublicStatement, RatchetWitness,
};

fn build_pq_tree(leaves: &[[u8; 32]]) -> (Vec<Vec<[u8; 32]>>, [u8; 32]) {
    let mut levels = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut next = Vec::with_capacity(cur.len() / 2);
        for pair in cur.chunks_exact(2) {
            next.push(hash_pair_pq(&pair[0], &pair[1]));
        }
        levels.push(next);
    }
    let root = levels.last().unwrap()[0];
    (levels, root)
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("torn_note_{label}_{nanos}"));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn hybrid_pq_witnessed_chain_and_curve_free_stark_e2e() {
    let origin = "torn-note.v2/pqc-stark-e2e";
    let now_ms = 1_800_000_000_000u64;
    let root_kp = HybridKeypair::from_seed([1u8; 32]);
    let log_sk = SigningKey::from_bytes(&[2u8; 32]);
    let log_pk = log_sk.verifying_key().to_bytes();
    let delegate_kp = HybridKeypair::from_seed([3u8; 32]);
    let holder_sk = SigningKey::from_bytes(&[4u8; 32]);

    let mut witnesses: Vec<Witness> = [10u8, 11, 12, 13]
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let mut w = Witness::new_hybrid(format!("pq-w{i}"), HybridKeypair::from_seed([s; 32]));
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

    let mut log = TrustLog::new_hybrid(origin, log_sk, &root_kp.public_key(), witness_policy.clone()).unwrap();

    // Build 8-leaf Goldilocks Poseidon2 tree: indices 0..6 real, indices 6..8 tripwire decoys
    let batch_id_str = "batch-v2-pqc-001";
    let batch_limbs = [2026_02, 1, 0, 0];
    let batch_f = batch_limbs.map(GoldilocksField);

    let mut leaves = Vec::with_capacity(8);
    let mut note_data = Vec::with_capacity(8);
    let mut tripwire_etas = Vec::new();
    for idx in 0..8usize {
        let is_trip = idx >= 6;
        let x = [100 + idx as u64, 7, 8, 9];
        let z_a = [200 + idx as u64, 1, 2, 3];
        let z_b = [300 + idx as u64, 4, 5, 6];
        let note_id = [900 + idx as u64, 0, 0, 0];
        let salt = [400 + idx as u64, 2, 0, 0];
        let key_n = derive_note_key(
            &x.map(GoldilocksField),
            &z_a.map(GoldilocksField),
            &z_b.map(GoldilocksField),
            &note_id.map(GoldilocksField),
            &batch_f,
        );
        let eta = derive_nullifier_pq(&key_n, &note_id.map(GoldilocksField), &batch_f);
        if is_trip {
            tripwire_etas.push(eta);
        }
        leaves.push(hash_leaf_pq(
            &key_n,
            &note_id.map(GoldilocksField),
            &salt.map(GoldilocksField),
            is_trip,
        ));
        note_data.push((x, z_a, z_b, note_id, salt, eta));
    }

    let (levels, pq_root) = build_pq_tree(&leaves);
    let tripwire_commits: Vec<[u8; 32]> = tripwire_etas.iter().map(tripwire_commitment).collect();

    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let vel = VelocityPolicyConfig {
        max_notes_per_window: 16,
        window_epochs: 5,
        quarantine_threshold: 12,
        quarantine_epochs: 2,
    };
    let cert = DelegationCert::sign_hybrid(
        &root_kp,
        "delegate-pq-treasury",
        &delegate_kp.public_key(),
        8,
        4,
        "usd:pqc-treasury",
        now_ms + 3_600_000,
        1,
        Some(vel),
    );
    let del_appended = log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms)
        .unwrap();

    // Generate v0.3 Plonky3 enrolled root C_0 for `batch_manifest.merkle_root` + derive PQ channel-bound eta
    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(7700 + i as u32));
    let cb = [0x99u8; 32];
    let aud = "aud-pq";
    let nonce = "nonce-pq-01";
    let aud_dig = aud_context_digest(aud);
    let nonce_dig = nonce_context_digest(nonce);
    let epoch_t = 3u32;
    let t_max = 365u32;
    let max_k = 8u32;
    let (c0_root, bound_eta) =
        derive_channel_nullifier_bytes(&s0, epoch_t, 2, t_max, max_k, &aud_dig, &nonce_dig, &cb);

    let batch = BatchManifest::sign_v2_hybrid(
        &delegate_kp,
        "delegate-pq-treasury",
        batch_id_str,
        0,
        8,
        c0_root,
        10,
        tripwire_commits.clone(),
    );
    let batch_appended = log
        .append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, now_ms + 5)
        .unwrap();
    let del_receipt = log.receipt_for_index(del_appended.leaf_index).unwrap();
    drop(wrefs);

    // Verify HybridPq witness rejection if PQ signature is stripped even with valid Ed25519
    let mut bad_cosigs = batch_appended.checkpoint_bundle.witness_cosignatures.clone();
    bad_cosigs[0].pq_signature = None;
    bad_cosigs[1].pq_signature = None;
    assert!(matches!(
        verify_witness_quorum(
            &batch_appended.checkpoint_bundle.checkpoint,
            &bad_cosigs,
            &witness_policy,
            now_ms + 10
        ),
        Err(WitnessError::QuorumNotMet { .. })
    ));

    // Issue VCDM 2.0 credentials + Goldilocks Curve-Free STARK spend for index 2
    let del_vc = issue_delegation_vc(
        &root_kp.ed25519,
        now_ms,
        now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "cert-pq-01".into(),
            delegate_id: cert.delegate_id,
            delegate_pk: cert.delegate_pk,
            max_note_count: cert.max_note_count,
            max_batches: cert.max_batches,
            scope: cert.asset_scope,
            revocation_epoch: cert.revocation_epoch,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(),
            origin: origin.into(),
            receipt_cbor: del_receipt,
            statement_bytes: del_appended.statement_bytes,
        }],
    )
    .unwrap();

    let batch_vc = issue_batch_manifest_vc(
        &delegate_kp.ed25519,
        now_ms,
        now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: batch.batch_id.clone(),
            batch_seq: 0,
            merkle_root: c0_root,
            note_count: 8,
            delegation_cert_id: "cert-pq-01".into(),
            delegate_id: "delegate-pq-treasury".into(),
            holder_pk: Some(holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(),
            origin: origin.into(),
            receipt_cbor: batch_appended.receipt_cbor,
            statement_bytes: batch_appended.statement_bytes,
        }],
    )
    .unwrap();

    let _ = (levels, pq_root);
    let base_action = [0x55u8; 32];
    let bound_tx = derive_channel_bound_tx_digest(&base_action, aud, nonce, &cb);
    let ratchet_stmt = RatchetPublicStatement {
        c0: c0_root,
        epoch_t,
        t_max,
        max_k,
        note_j: 2,
        aud_digest: aud_dig,
        nonce_digest: nonce_dig,
        channel_binding: cb,
        nullifier: bound_eta,
    };
    let stark_proof = prove_ratchet_spend(
        &RatchetWitness { s0, note_j: 2 },
        &ratchet_stmt,
        OuterHash::Blake3,
    )
    .unwrap();

    let mut spend_proof_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof: stark_proof,
            epoch_t,
            t_max,
            max_k,
            note_j: 2,
        },
        &mut spend_proof_cbor,
    )
    .unwrap();

    let vp = issue_channel_bound_vp(
        &holder_sk,
        nonce,
        aud,
        cb,
        del_vc,
        batch_vc,
        InnerTornNoteProof {
            tx_digest: bound_tx,
            batch_id: batch_id_str.into(),
            note_index: 2,
            merkle_proof: vec![],
            nullifier: bound_eta,
            spend_proof: spend_proof_cbor,
        },
    )
    .unwrap();

    let shard_kps: Vec<HybridKeypair> = (0..8u8).map(|i| HybridKeypair::from_seed([80 + i; 32])).collect();
    let mut registry = NullifierRegistry::new_hybrid("pq-mesh", shard_kps).unwrap();
    registry.register_batch_tripwires(batch_id_str, tripwire_commits).unwrap();

    let rev = RevocationView::from_trust_log(&log, 1).unwrap();
    let (receipt, summary) = verify_and_spend_vp_channel_bound(
        &vp,
        nonce,
        aud,
        &cb,
        &base_action,
        &bound_eta,
        None,
        &root_kp.ed25519.verifying_key().to_bytes(),
        &log_pk,
        origin,
        &witness_policy,
        &rev,
        &mut registry,
        now_ms + 10,
    )
    .unwrap();
    receipt.verify().unwrap();
    assert_eq!(summary.nullifier, bound_eta);

    // Now simulate attacker stealing RAM and hitting a decoy tripwire nullifier (idx 6)
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let trip_err = registry
        .commit_with_tripwire_log(
            tripwire_etas[0],
            [0xaa; 32],
            batch_id_str,
            &mut log,
            &mut wrefs,
            &root_kp,
            2,
            now_ms + 20,
        )
        .unwrap_err();
    assert!(matches!(
        trip_err,
        RegistryError::TripwireTriggeredBatchRevoked { .. }
    ));

    // ALL remaining unspent real notes (e.g. idx 4) stolen in the same RAM dump are now worthless!
    let unspent_real_eta = note_data[4].5;
    assert!(matches!(
        registry.commit(unspent_real_eta, [0xbb; 32], batch_id_str),
        Err(RegistryError::BatchRevoked { .. })
    ));

    // And TrustLog now has the RevocationEvent committed via witness quorum!
    assert_eq!(log.committed_revocation_receipts().unwrap().len(), 1);
}

#[test]
fn velocity_circuit_breaker_and_quarantine_block_compromised_delegate_burst() {
    let origin = "torn-note.v2/velocity";
    let now_ms = 1_800_000_000_000u64;
    let root_kp = HybridKeypair::from_seed([11u8; 32]);
    let log_sk = SigningKey::from_bytes(&[12u8; 32]);
    let log_pk = log_sk.verifying_key().to_bytes();
    let del_kp = HybridKeypair::from_seed([13u8; 32]);

    let mut witnesses: Vec<Witness> = [20u8, 21, 22, 23]
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let mut w = Witness::new_hybrid(format!("vw{i}"), HybridKeypair::from_seed([s; 32]));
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
    let mut log = TrustLog::new_hybrid(origin, log_sk, &root_kp.public_key(), policy).unwrap();
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();

    let cert = DelegationCert::sign_hybrid(
        &root_kp,
        "del-vel",
        &del_kp.public_key(),
        20,
        10,
        "inr:payouts",
        now_ms + 3_600_000,
        1,
        Some(VelocityPolicyConfig {
            max_notes_per_window: 20,
            window_epochs: 5,
            quarantine_threshold: 15,
            quarantine_epochs: 3,
        }),
    );
    log.append_with_witnesses(TrustLogEvent::Delegate(cert), &mut wrefs, now_ms)
        .unwrap();

    // Epoch 10: mint 15 notes (admitted, triggers 3-epoch quarantine until epoch 13)
    let b0 = BatchManifest::sign_v2_hybrid(&del_kp, "del-vel", "vb-0", 0, 15, [1; 32], 10, vec![]);
    log.append_with_witnesses(TrustLogEvent::Batch(b0), &mut wrefs, now_ms + 1)
        .unwrap();

    // Epoch 11: compromised KMS tries immediate follow-up -> blocked by QuarantineCooldownActive
    let b_cool = BatchManifest::sign_v2_hybrid(&del_kp, "del-vel", "vb-c", 1, 2, [2; 32], 11, vec![]);
    let err = log
        .append_with_witnesses(TrustLogEvent::Batch(b_cool), &mut wrefs, now_ms + 2)
        .unwrap_err();
    assert!(matches!(
        err,
        ServiceError::Policy(PolicyError::QuarantineCooldownActive { .. })
    ));

    // Epoch 13: cooldown passed, but window [9..=13] still holds 15 notes -> minting 10 exceeds cap 20!
    let b_burst = BatchManifest::sign_v2_hybrid(&del_kp, "del-vel", "vb-b", 1, 10, [3; 32], 13, vec![]);
    let err2 = log
        .append_with_witnesses(TrustLogEvent::Batch(b_burst), &mut wrefs, now_ms + 3)
        .unwrap_err();
    assert!(matches!(
        err2,
        ServiceError::Policy(PolicyError::VelocityCircuitBreakerTripped { .. })
    ));

    // Epoch 15: window [11..=15] has 0 -> minting 10 succeeds cleanly
    let b_ok = BatchManifest::sign_v2_hybrid(&del_kp, "del-vel", "vb-ok", 1, 10, [4; 32], 15, vec![]);
    log.append_with_witnesses(TrustLogEvent::Batch(b_ok), &mut wrefs, now_ms + 4)
        .unwrap();
}

#[test]
fn crash_safe_shard_wal_survives_restart_and_truncates_partial_tail() {
    let dir = unique_temp_dir("wal_recovery");
    let shard_kps: Vec<HybridKeypair> = (0..4u8).map(|i| HybridKeypair::from_seed([90 + i; 32])).collect();
    let eta = [0x01; 32];
    let tx_ok = [0xAA; 32];
    let tx_evil = [0xBB; 32];
    let trap_eta = [0x22; 32];

    {
        let mut reg = NullifierRegistry::open_with_wal_dir(&dir, "wal-mesh", shard_kps.clone()).unwrap();
        reg.register_batch_tripwires("b-wal", vec![tripwire_commitment(&trap_eta)])
            .unwrap();
        let rcpt = reg.commit(eta, tx_ok, "b-wal").unwrap();
        rcpt.verify().unwrap();
    }

    // Simulate sudden power-loss leaving 11 garbage partial bytes at the tail of shard 1's WAL
    let target_shard = u32::from_be_bytes([eta[0], eta[1], eta[2], eta[3]]) % 4;
    let wal_path = dir.join(format!("shard_{target_shard}.wal"));
    let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
    f.write_all(b"TNWL\x00\x00\x00\x20abc").unwrap();
    f.sync_all().unwrap();
    drop(f);

    // Reopen registry cleanly -> recovers prior commit + tripwire state & drops torn tail!
    let mut reg2 = NullifierRegistry::open_with_wal_dir(&dir, "wal-mesh", shard_kps.clone()).unwrap();
    let retry = reg2.commit(eta, tx_ok, "b-wal").unwrap();
    retry.verify().unwrap();
    assert!(matches!(
        reg2.commit(eta, tx_evil, "b-wal"),
        Err(RegistryError::DoubleSpendConflict { .. })
    ));

    // Mid-frame corruption in checksum must fail closed cleanly!
    let mut bytes = fs::read(&wal_path).unwrap();
    bytes[12] ^= 0xff;
    fs::write(&wal_path, bytes).unwrap();
    let corrupted = NullifierRegistry::open_with_wal_dir(&dir, "wal-mesh", shard_kps);
    assert!(matches!(
        corrupted,
        Err(RegistryError::Wal(WalError::CorruptedFrame { .. }))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oblivious_relay_e2e_catches_blind_signing_and_hides_plaintext() {
    let preview = CanonicalTxPreview {
        batch_id: "batch-v2-relay".into(),
        merkle_root: [0x44; 32],
        recipient: "DE89-TREASURY-4821".into(),
        amount_minor: 4_200_000,
        currency: "EUR".into(),
        nonce_hex: "00112233".into(),
        expires_at_ms: 1_900_000_000_000,
    };
    let mut evil = preview.clone();
    evil.amount_minor = 99_999_999;

    let km = [1u8; 32];
    let ka = [2u8; 32];
    let kb = [3u8; 32];
    let dm = FactorDevice::new(FactorRole::Master, km, [10; 32]);
    let da = FactorDevice::new(FactorRole::HalfA, ka, [11; 32]);
    let db = FactorDevice::new(FactorRole::HalfB, kb, [12; 32]);

    let mut relay = BlindRelay::new();
    relay.submit_opaque(seal_challenge_envelope(&km, FactorRole::Master, [1; 16], &preview));
    relay.submit_opaque(seal_challenge_envelope(&ka, FactorRole::HalfA, [2; 16], &preview));
    relay.submit_opaque(seal_challenge_envelope(&kb, FactorRole::HalfB, [3; 16], &evil));

    assert!(!relay.opaque_snapshot_json().contains("DE89-TREASURY-4821"));
    assert!(!relay.opaque_snapshot_json().contains("99999999"));

    let sm = dm.review_and_sign(relay.fetch_for_device(FactorRole::Master).unwrap(), &preview).unwrap();
    let sa = da.review_and_sign(relay.fetch_for_device(FactorRole::HalfA).unwrap(), &preview).unwrap();
    let sb_err = db.review_and_sign(relay.fetch_for_device(FactorRole::HalfB).unwrap(), &preview).unwrap_err();
    assert!(matches!(sb_err, RelayError::BlindSigningMismatch { .. }));

    // Re-send honest Half B envelope -> 3-of-3 HybridPq verifies
    relay.submit_opaque(seal_challenge_envelope(&kb, FactorRole::HalfB, [4; 16], &preview));
    let sb = db.review_and_sign(relay.fetch_for_device(FactorRole::HalfB).unwrap(), &preview).unwrap();
    verify_three_factor_bundle(&preview, &dm.public_key(), &da.public_key(), &db.public_key(), &sm, &sa, &sb).unwrap();
}
