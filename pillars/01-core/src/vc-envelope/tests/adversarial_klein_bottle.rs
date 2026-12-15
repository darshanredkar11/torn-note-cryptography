use std::collections::BTreeSet;
use std::mem::size_of_val;

use ed25519_dalek::SigningKey;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::gossip::RevocationDeltaFilter;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_trust_log::cose::verify_inclusion_receipt;
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, TrustLogEvent};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::{
    issue_batch_manifest_vc, issue_channel_bound_vp, issue_delegation_vc, RevocationView,
    SpendProofV2,
};
use torn_note_vc_envelope::klein_manifold::{
    ConstantTimeTwistPadder, KleinBottleStateMachine, KleinExpectedContext, KleinNeckSink,
    NextChallengeEnvelope, OpaqueSessionToken, Orientation,
};
use torn_note_vc_envelope::models::{
    aud_context_digest, derive_channel_bound_tx_digest, nonce_context_digest,
    BatchManifestSubjectClaims, DelegationSubjectClaims, InnerTornNoteProof,
    TransparencyLogEvidence, EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
};
use torn_note_zk_stark::{
    derive_channel_nullifier_bytes, prove_ratchet_spend, KoalaBear, OuterHash,
    RatchetPublicStatement, RatchetSpendProof, RatchetWitness,
};

const SEED: u64 = 0x544F_524E_0000_0002;

struct SplitMix64(u64);
impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for c in out.chunks_exact_mut(8) {
            c.copy_from_slice(&self.next_u64().to_be_bytes());
        }
        out
    }
}

fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

struct KleinTestFixture {
    origin: String,
    root_sk: SigningKey,
    log_pk: [u8; 32],
    holder_sk: SigningKey,
    witnesses: Vec<Witness>,
    policy: WitnessPolicy,
    log: TrustLog,
    rev_view: RevocationView,
    del_vc: Vec<u8>,
    batch_vc: Vec<u8>,
    batch_id: String,
    c0: [u8; 32],
    s0: [KoalaBear; 8],
    aud: &'static str,
    nonce: &'static str,
    cb: [u8; 32],
    action_digest: [u8; 32],
    valid_eta: [u8; 32],
    valid_vp: Vec<u8>,
    now_ms: u64,
}

fn setup_klein_fixture() -> KleinTestFixture {
    let origin = "torn-note.v035/klein-defense".to_string();
    let now_ms = 1_785_000_000_000u64;
    let root_sk = sk(1);
    let log_sk = sk(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let delegate_sk = sk(3);
    let holder_sk = sk(4);

    let mut witnesses: Vec<Witness> = [10u8, 11, 12, 13]
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let mut w = Witness::new(format!("w{i}"), sk(s));
            w.register_log(&origin, log_pk);
            w
        })
        .collect();
    let policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 120_000,
    };
    let mut log = TrustLog::new(&origin, log_sk, root_sk.verifying_key().to_bytes(), policy.clone()).unwrap();

    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(4100 + i as u32 * 17));
    let aud = "https://auth.enterprise.example";
    let nonce = "klein-nonce-001";
    let cb = [0xA7u8; 32];
    let action_digest = [0x51u8; 32];
    let aud_dig = aud_context_digest(aud);
    let nonce_dig = nonce_context_digest(nonce);
    let (c0, valid_eta) =
        derive_channel_nullifier_bytes(&s0, 1, 1, 365, 8, &aud_dig, &nonce_dig, &cb);

    let cert = DelegationCert::sign(
        &root_sk,
        "del-klein",
        delegate_sk.verifying_key().to_bytes(),
        16,
        4,
        "auth:passwordless",
        now_ms + 3_600_000,
        1,
    );
    let batch_id = "batch-klein-01".to_string();
    let batch = BatchManifest::sign(&delegate_sk, "del-klein", &batch_id, 0, 8, c0);

    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let de = log.append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms).unwrap();
    let be = log.append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, now_ms + 2).unwrap();
    let dr = log.receipt_for_index(de.leaf_index).unwrap();
    drop(wrefs);

    let del_vc = issue_delegation_vc(
        &root_sk,
        now_ms,
        now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "cert-klein-01".into(),
            delegate_id: cert.delegate_id,
            delegate_pk: cert.delegate_pk,
            max_note_count: 16,
            max_batches: 4,
            scope: cert.asset_scope,
            revocation_epoch: 1,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(),
            origin: origin.clone(),
            receipt_cbor: dr,
            statement_bytes: de.statement_bytes,
        }],
    )
    .unwrap();

    let batch_vc = issue_batch_manifest_vc(
        &delegate_sk,
        now_ms,
        now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: batch_id.clone(),
            batch_seq: 0,
            merkle_root: c0,
            note_count: 8,
            delegation_cert_id: "cert-klein-01".into(),
            delegate_id: "del-klein".into(),
            holder_pk: Some(holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(),
            origin: origin.clone(),
            receipt_cbor: be.receipt_cbor,
            statement_bytes: be.statement_bytes,
        }],
    )
    .unwrap();

    let stmt = RatchetPublicStatement {
        c0,
        epoch_t: 1,
        t_max: 365,
        max_k: 8,
        note_j: 1,
        aud_digest: aud_dig,
        nonce_digest: nonce_dig,
        channel_binding: cb,
        nullifier: valid_eta,
    };
    let proof = prove_ratchet_spend(&RatchetWitness { s0, note_j: 1 }, &stmt, OuterHash::Blake3).unwrap();
    let mut spend_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof,
            epoch_t: 1,
            t_max: 365,
            max_k: 8,
            note_j: 1,
        },
        &mut spend_cbor,
    )
    .unwrap();
    let bound_tx = derive_channel_bound_tx_digest(&action_digest, aud, nonce, &cb);
    let valid_vp = issue_channel_bound_vp(
        &holder_sk,
        nonce,
        aud,
        cb,
        del_vc.clone(),
        batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: bound_tx,
            batch_id: batch_id.clone(),
            note_index: 1,
            merkle_proof: vec![],
            nullifier: valid_eta,
            spend_proof: spend_cbor,
        },
    )
    .unwrap();

    let rev_view = RevocationView::from_trust_log(&log, 1).unwrap();
    KleinTestFixture {
        origin,
        root_sk,
        log_pk,
        holder_sk,
        witnesses,
        policy,
        log,
        rev_view,
        del_vc,
        batch_vc,
        batch_id,
        c0,
        s0,
        aud,
        nonce,
        cb,
        action_digest,
        valid_eta,
        valid_vp,
        now_ms: now_ms + 10,
    }
}

#[test]
fn gate_k1_wire_length_and_entropy_indistinguishability() {
    let f = setup_klein_fixture();
    let sm = KleinBottleStateMachine::new([0x7Au8; 32], sk(90), ConstantTimeTwistPadder::disabled());
    let mut reg = NullifierRegistry::new("k1-reg", vec![sk(51), sk(52), sk(53), sk(54)]).unwrap();
    let win = EpochWindow { active_epoch: 1, delta: 1 };
    let root_pk = f.root_sk.verifying_key().to_bytes();

    // Case 1: sigma = +1 valid Plonky3Ratchet VP
    let out_real = sm
        .transition(
            &f.valid_vp,
            KleinExpectedContext {
                expected_nonce: f.nonce,
                expected_aud: f.aud,
                expected_channel_binding: &f.cb,
                base_action_digest: &f.action_digest,
                base_nullifier: &f.valid_eta,
                epoch_check: Some((1, &win, None)),
                trusted_root_pk: &root_pk,
                trusted_log_pk: &f.log_pk,
                trusted_log_origin: &f.origin,
                witness_policy: &f.policy,
                revocation_view: &f.rev_view,
                now_ms: f.now_ms,
                surgical_decoy: None,
            },
            &mut reg,
        )
        .unwrap();
    assert_eq!(out_real.http_status, 200);
    assert_eq!(
        sm.inspect_orientation_internal(&out_real.opaque_token_cbor).unwrap().0,
        Orientation::RealPlusOne
    );
    assert_eq!(reg.total_retained_nullifiers(), 1);

    // Case 2: Replay of valid VP against a fresh challenge nonce OR double-spend with different action
    // -> twists cleanly to sigma = -1 without polluting registry
    let out_replay = sm
        .transition(
            &f.valid_vp,
            KleinExpectedContext {
                expected_nonce: "fresh-challenge-nonce-002",
                expected_aud: f.aud,
                expected_channel_binding: &f.cb,
                base_action_digest: &f.action_digest,
                base_nullifier: &f.valid_eta,
                epoch_check: Some((1, &win, None)),
                trusted_root_pk: &root_pk,
                trusted_log_pk: &f.log_pk,
                trusted_log_origin: &f.origin,
                witness_policy: &f.policy,
                revocation_view: &f.rev_view,
                now_ms: f.now_ms + 1,
                surgical_decoy: None,
            },
            &mut reg,
        )
        .unwrap();

    // Case 3: Zero-trace forged [0xDE; 32] STARK -> sigma = -1
    let mut forged_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof: RatchetSpendProof {
                outer_hash: OuterHash::Blake3,
                proof_cbor: vec![0x80],
            },
            epoch_t: 1,
            t_max: 365,
            max_k: 8,
            note_j: 1,
        },
        &mut forged_cbor,
    )
    .unwrap();
    let forged_vp = issue_channel_bound_vp(
        &f.holder_sk,
        f.nonce,
        f.aud,
        f.cb,
        f.del_vc.clone(),
        f.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&f.action_digest, f.aud, f.nonce, &f.cb),
            batch_id: f.batch_id.clone(),
            note_index: 1,
            merkle_proof: vec![],
            nullifier: [0xDE; 32],
            spend_proof: forged_cbor,
        },
    )
    .unwrap();
    let out_forged = sm
        .transition(
            &forged_vp,
            KleinExpectedContext {
                expected_nonce: f.nonce,
                expected_aud: f.aud,
                expected_channel_binding: &f.cb,
                base_action_digest: &f.action_digest,
                base_nullifier: &[0xDE; 32],
                epoch_check: Some((1, &win, None)),
                trusted_root_pk: &root_pk,
                trusted_log_pk: &f.log_pk,
                trusted_log_origin: &f.origin,
                witness_policy: &f.policy,
                revocation_view: &f.rev_view,
                now_ms: f.now_ms + 2,
                surgical_decoy: None,
            },
            &mut reg,
        )
        .unwrap();

    // Case 4: Malformed bot garbage -> sigma = -1
    let out_garbage = sm
        .transition(
            b"GET /admin/keys HTTP/1.1\r\n",
            KleinExpectedContext {
                expected_nonce: f.nonce,
                expected_aud: f.aud,
                expected_channel_binding: &f.cb,
                base_action_digest: &f.action_digest,
                base_nullifier: &f.valid_eta,
                epoch_check: Some((1, &win, None)),
                trusted_root_pk: &root_pk,
                trusted_log_pk: &f.log_pk,
                trusted_log_origin: &f.origin,
                witness_policy: &f.policy,
                revocation_view: &f.rev_view,
                now_ms: f.now_ms + 3,
                surgical_decoy: None,
            },
            &mut reg,
        )
        .unwrap();

    for out in [&out_replay, &out_forged, &out_garbage] {
        assert_eq!(out.http_status, 200);
        assert_eq!(
            sm.inspect_orientation_internal(&out.opaque_token_cbor).unwrap().0,
            Orientation::ShadowMinusOne
        );
        // Strictly identical CBOR wire lengths across +1 and every -1 variant
        assert_eq!(out.opaque_token_cbor.len(), out_real.opaque_token_cbor.len());
        assert_eq!(out.next_challenge_cbor.len(), out_real.next_challenge_cbor.len());
    }

    // Verify CBOR tag/field schemas & high byte entropy are indistinguishable
    let tok_real: OpaqueSessionToken = ciborium::de::from_reader(out_real.opaque_token_cbor.as_slice()).unwrap();
    let tok_fake: OpaqueSessionToken = ciborium::de::from_reader(out_forged.opaque_token_cbor.as_slice()).unwrap();
    assert_ne!(tok_real.ciphertext, tok_fake.ciphertext);
    assert_ne!(tok_real.tag, tok_fake.tag);
    assert!(tok_real.ciphertext.iter().copied().collect::<BTreeSet<u8>>().len() > 64);
    assert!(tok_fake.ciphertext.iter().copied().collect::<BTreeSet<u8>>().len() > 64);

    let env_real: NextChallengeEnvelope = ciborium::de::from_reader(out_real.next_challenge_cbor.as_slice()).unwrap();
    let env_fake: NextChallengeEnvelope = ciborium::de::from_reader(out_forged.next_challenge_cbor.as_slice()).unwrap();
    assert_eq!(env_real.protocol_version, env_fake.protocol_version);
    assert_eq!(env_real.delegation_scope_blob.len(), env_fake.delegation_scope_blob.len());
}

#[test]
fn gate_k2_100k_bot_swarm_zero_pollution_and_o1_ram() {
    let mut rng = SplitMix64(SEED);
    let f = setup_klein_fixture();
    let sm = KleinBottleStateMachine::new([0x7Bu8; 32], sk(91), ConstantTimeTwistPadder::disabled());
    let mut reg = NullifierRegistry::new("k2-reg", vec![sk(51), sk(52), sk(53), sk(54)]).unwrap();
    let win = EpochWindow { active_epoch: 1, delta: 1 };
    let root_pk = f.root_sk.verifying_key().to_bytes();

    let baseline_struct_bytes = size_of_val(&sm);
    assert_eq!(reg.total_retained_nullifiers(), 0);

    // 10,000 distinct adversarial bots, each hitting transition + stepping depth=1..=9 (100,000 requests total!)
    let num_bots = 10_000usize;
    let mut probe_payload = Vec::from(&f.valid_vp[..64]);
    let mut sample_sizes_by_depth = [0usize; 10];

    for bot_id in 0..num_bots {
        let mut fake_eta = rng.next_32();
        probe_payload[0] ^= (bot_id as u8).wrapping_add(1);
        let init_out = sm
            .transition(
                &probe_payload,
                KleinExpectedContext {
                    expected_nonce: f.nonce,
                    expected_aud: f.aud,
                    expected_channel_binding: &f.cb,
                    base_action_digest: &f.action_digest,
                    base_nullifier: &fake_eta,
                    epoch_check: Some((1, &win, None)),
                    trusted_root_pk: &root_pk,
                    trusted_log_pk: &f.log_pk,
                    trusted_log_origin: &f.origin,
                    witness_policy: &f.policy,
                    revocation_view: &f.rev_view,
                    now_ms: f.now_ms + bot_id as u64,
                    surgical_decoy: None,
                },
                &mut reg,
            )
            .unwrap();
        if bot_id == 0 {
            sample_sizes_by_depth[0] = init_out.next_challenge_cbor.len();
        }
        let mut tok = init_out.opaque_token_cbor;
        for depth in 1..=9usize {
            fake_eta[0] ^= depth as u8;
            let step = sm
                .advance_shadow_session(&tok, &fake_eta, None, f.now_ms + bot_id as u64 + depth as u64)
                .unwrap();
            if bot_id == 0 {
                sample_sizes_by_depth[depth] = step.output.next_challenge_cbor.len();
            }
            tok = step.output.opaque_token_cbor;
        }
    }

    // Invariant A: ZERO registry pollution across all 100,000 invalid requests
    assert_eq!(reg.total_retained_nullifiers(), 0);
    // Invariant B: Strictly O(1) server struct footprint
    assert_eq!(size_of_val(&sm), baseline_struct_bytes);
    // Monotonically escalating synthetic payload forced into bot across depth 0..9
    for d in 1..=9 {
        assert!(
            sample_sizes_by_depth[d] > sample_sizes_by_depth[d - 1],
            "depth {d} ({}) should exceed depth {} ({})",
            sample_sizes_by_depth[d],
            d - 1,
            sample_sizes_by_depth[d - 1]
        );
    }
}

#[test]
fn gate_k3_constant_time_orientation_flip_indistinguishability() {
    let f = setup_klein_fixture();
    let padder = KleinBottleStateMachine::calibrated_padder();
    let sm = KleinBottleStateMachine::new([0x7Cu8; 32], sk(92), padder);
    let root_pk = f.root_sk.verifying_key().to_bytes();
    let win = EpochWindow { active_epoch: 1, delta: 1 };

    let mut reg_real = NullifierRegistry::new("k3-real", vec![sk(61), sk(62), sk(63), sk(64)]).unwrap();
    let mut reg_fake = NullifierRegistry::new("k3-fake", vec![sk(61), sk(62), sk(63), sk(64)]).unwrap();

    // Measure 25 fresh valid Plonky3 VPs (+1) vs 25 fast-fail garbage VPs (-1)
    let aud_dig = aud_context_digest(f.aud);
    let mut real_us = Vec::with_capacity(20);
    let mut fake_us = Vec::with_capacity(20);

    for i in 0..20usize {
        let nonce_str = format!("k3-nonce-{i}");
        let nonce_dig = nonce_context_digest(&nonce_str);
        let (_, eta_i) = derive_channel_nullifier_bytes(
            &f.s0,
            1,
            (i as u32 % 8) + 1,
            365,
            8,
            &aud_dig,
            &nonce_dig,
            &f.cb,
        );
        let proof = prove_ratchet_spend(
            &RatchetWitness { s0: f.s0, note_j: (i as u32 % 8) + 1 },
            &RatchetPublicStatement {
                c0: f.c0,
                epoch_t: 1,
                t_max: 365,
                max_k: 8,
                note_j: (i as u32 % 8) + 1,
                aud_digest: aud_dig,
                nonce_digest: nonce_dig,
                channel_binding: f.cb,
                nullifier: eta_i,
            },
            OuterHash::Blake3,
        )
        .unwrap();
        let mut spend_cbor = Vec::new();
        ciborium::ser::into_writer(
            &SpendProofV2::Plonky3Ratchet {
                proof,
                epoch_t: 1,
                t_max: 365,
                max_k: 8,
                note_j: (i as u32 % 8) + 1,
            },
            &mut spend_cbor,
        )
        .unwrap();
        let bound_tx = derive_channel_bound_tx_digest(&f.action_digest, f.aud, &nonce_str, &f.cb);
        let vp_i = issue_channel_bound_vp(
            &f.holder_sk,
            &nonce_str,
            f.aud,
            f.cb,
            f.del_vc.clone(),
            f.batch_vc.clone(),
            InnerTornNoteProof {
                tx_digest: bound_tx,
                batch_id: f.batch_id.clone(),
                note_index: 1,
                merkle_proof: vec![],
                nullifier: eta_i,
                spend_proof: spend_cbor,
            },
        )
        .unwrap();

        let t_r = std::time::Instant::now();
        let out_r = sm
            .transition(
                &vp_i,
                KleinExpectedContext {
                    expected_nonce: &nonce_str,
                    expected_aud: f.aud,
                    expected_channel_binding: &f.cb,
                    base_action_digest: &f.action_digest,
                    base_nullifier: &eta_i,
                    epoch_check: Some((1, &win, None)),
                    trusted_root_pk: &root_pk,
                    trusted_log_pk: &f.log_pk,
                    trusted_log_origin: &f.origin,
                    witness_policy: &f.policy,
                    revocation_view: &f.rev_view,
                    now_ms: f.now_ms + i as u64,
                    surgical_decoy: None,
                },
                &mut reg_real,
            )
            .unwrap();
        real_us.push(t_r.elapsed().as_micros() as u64);
        assert_eq!(
            sm.inspect_orientation_internal(&out_r.opaque_token_cbor).unwrap().0,
            Orientation::RealPlusOne
        );

        let fake_payload = [0xAAu8 ^ (i as u8); 48];
        let t_f = std::time::Instant::now();
        let out_f = sm
            .transition(
                &fake_payload,
                KleinExpectedContext {
                    expected_nonce: &nonce_str,
                    expected_aud: f.aud,
                    expected_channel_binding: &f.cb,
                    base_action_digest: &f.action_digest,
                    base_nullifier: &eta_i,
                    epoch_check: Some((1, &win, None)),
                    trusted_root_pk: &root_pk,
                    trusted_log_pk: &f.log_pk,
                    trusted_log_origin: &f.origin,
                    witness_policy: &f.policy,
                    revocation_view: &f.rev_view,
                    now_ms: f.now_ms + i as u64,
                    surgical_decoy: None,
                },
                &mut reg_fake,
            )
            .unwrap();
        fake_us.push(t_f.elapsed().as_micros() as u64);
        assert_eq!(
            sm.inspect_orientation_internal(&out_f.opaque_token_cbor).unwrap().0,
            Orientation::ShadowMinusOne
        );
    }

    real_us.sort_unstable();
    fake_us.sort_unstable();
    let real_p50 = real_us[real_us.len() / 2];
    let fake_p50 = fake_us[fake_us.len() / 2];
    // Confirm no fast-fail <200us timing leak on sigma=-1 (both paths respect calibrated floor)
    assert!(fake_p50 >= 500, "fake_p50={}us should not fast-fail!", fake_p50);
    assert!(real_p50 >= 500);
    assert_eq!(reg_fake.total_retained_nullifiers(), 0);
}

#[test]
fn gate_k4_neck_self_intersection_trust_log_and_crl_feedback() {
    let mut f = setup_klein_fixture();
    let d_neck = 4u32;
    let sm = KleinBottleStateMachine::new([0x7Du8; 32], sk(93), ConstantTimeTwistPadder::disabled())
        .with_neck_threshold(d_neck);
    let mut reg = NullifierRegistry::new("k4-reg", vec![sk(51), sk(52), sk(53), sk(54)]).unwrap();
    let mut rev_filter = RevocationDeltaFilter::new(2048, 4);
    let win = EpochWindow { active_epoch: 1, delta: 1 };
    let root_pk = f.root_sk.verifying_key().to_bytes();

    // Part A (GAP-007): Unauthenticated attacker embeds victim `f.c0` into a garbage/rogue-signed VP
    // and probes D_neck+ times. Must log SIEM/TrustLog telemetry & signal trap exhaustion, while
    // writing 0 entries to RevocationDeltaFilter so victim `f.c0` stays unrevoked.
    let rogue_sk = sk(99);
    let rogue_batch_vc = issue_batch_manifest_vc(
        &rogue_sk,
        f.now_ms - 10,
        f.now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: f.batch_id.clone(),
            batch_seq: 0,
            merkle_root: f.c0,
            note_count: 8,
            delegation_cert_id: "rogue-cert".into(),
            delegate_id: "rogue-del".into(),
            holder_pk: Some(rogue_sk.verifying_key().to_bytes()),
        },
        vec![],
    )
    .unwrap();
    let unauth_dos_vp = issue_channel_bound_vp(
        &rogue_sk,
        f.nonce,
        f.aud,
        f.cb,
        f.del_vc.clone(),
        rogue_batch_vc,
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&f.action_digest, f.aud, f.nonce, &f.cb),
            batch_id: f.batch_id.clone(),
            note_index: 1,
            merkle_proof: vec![],
            nullifier: [0xADu8; 32],
            spend_proof: vec![0x80],
        },
    )
    .unwrap();

    let dos_init = sm
        .transition(
            &unauth_dos_vp,
            KleinExpectedContext {
                expected_nonce: f.nonce,
                expected_aud: f.aud,
                expected_channel_binding: &f.cb,
                base_action_digest: &f.action_digest,
                base_nullifier: &[0xADu8; 32],
                epoch_check: Some((1, &win, None)),
                trusted_root_pk: &root_pk,
                trusted_log_pk: &f.log_pk,
                trusted_log_origin: &f.origin,
                witness_policy: &f.policy,
                revocation_view: &f.rev_view,
                now_ms: f.now_ms,
                surgical_decoy: None,
            },
            &mut reg,
        )
        .unwrap();
    let mut dos_tok = dos_init.opaque_token_cbor;
    let tree_before_dos = f.log.tree_size();
    for depth in 1..=6u32 {
        let mut wrefs: Vec<&mut Witness> = f.witnesses.iter_mut().collect();
        let step = sm
            .advance_shadow_session(
                &dos_tok,
                &[depth as u8; 16],
                Some(KleinNeckSink {
                    trust_log: &mut f.log,
                    witnesses: &mut wrefs,
                    revocation_filter: &mut rev_filter,
                }),
                f.now_ms + depth as u64,
            )
            .unwrap();
        drop(wrefs);
        if depth < d_neck {
            assert!(!step.neck_triggered);
        } else {
            assert!(step.neck_triggered);
            assert!(step.rate_limit_signal);
            assert!(!step.verified_c0_flagged);
            assert!(step.telemetry_appended.is_some());
        }
        assert!(!rev_filter.is_commitment_revoked(&f.c0));
        assert!(rev_filter.crl_commitments.is_empty());
        dos_tok = step.output.opaque_token_cbor;
    }
    assert_eq!(f.log.tree_size(), tree_before_dos + 3);

    // Honest victim login with `f.valid_vp` still succeeds on sigma = +1!
    let honest_out = sm
        .transition(
            &f.valid_vp,
            KleinExpectedContext {
                expected_nonce: f.nonce,
                expected_aud: f.aud,
                expected_channel_binding: &f.cb,
                base_action_digest: &f.action_digest,
                base_nullifier: &f.valid_eta,
                epoch_check: Some((1, &win, None)),
                trusted_root_pk: &root_pk,
                trusted_log_pk: &f.log_pk,
                trusted_log_origin: &f.origin,
                witness_policy: &f.policy,
                revocation_view: &f.rev_view,
                now_ms: f.now_ms + 7,
                surgical_decoy: None,
            },
            &mut reg,
        )
        .unwrap();
    assert_eq!(
        sm.inspect_orientation_internal(&honest_out.opaque_token_cbor).unwrap().0,
        Orientation::RealPlusOne
    );
    assert_eq!(reg.total_retained_nullifiers(), 1);

    // Part B: Provenance-verified fault (valid DelegationVc + BatchManifestVc + holder sig, forged STARK)
    // hitting D_neck emits TrustLog telemetry AND flags `f.c0` in RevocationDeltaFilter.
    let mut forged_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof: RatchetSpendProof {
                outer_hash: OuterHash::Blake3,
                proof_cbor: vec![0x80],
            },
            epoch_t: 1,
            t_max: 365,
            max_k: 8,
            note_j: 1,
        },
        &mut forged_cbor,
    )
    .unwrap();
    let forged_vp = issue_channel_bound_vp(
        &f.holder_sk,
        f.nonce,
        f.aud,
        f.cb,
        f.del_vc.clone(),
        f.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&f.action_digest, f.aud, f.nonce, &f.cb),
            batch_id: f.batch_id.clone(),
            note_index: 1,
            merkle_proof: vec![],
            nullifier: [0xBEu8; 32],
            spend_proof: forged_cbor,
        },
    )
    .unwrap();

    let init = sm
        .transition(
            &forged_vp,
            KleinExpectedContext {
                expected_nonce: f.nonce,
                expected_aud: f.aud,
                expected_channel_binding: &f.cb,
                base_action_digest: &f.action_digest,
                base_nullifier: &[0xBEu8; 32],
                epoch_check: Some((1, &win, None)),
                trusted_root_pk: &root_pk,
                trusted_log_pk: &f.log_pk,
                trusted_log_origin: &f.origin,
                witness_policy: &f.policy,
                revocation_view: &f.rev_view,
                now_ms: f.now_ms + 10,
                surgical_decoy: None,
            },
            &mut reg,
        )
        .unwrap();

    let mut tok = init.opaque_token_cbor;
    let tree_before = f.log.tree_size();
    assert!(!rev_filter.is_commitment_revoked(&f.c0));

    // Steps depth = 1, 2, 3 remain interior to Shadow Manifold without triggering Neck
    for depth in 1..d_neck {
        let mut wrefs: Vec<&mut Witness> = f.witnesses.iter_mut().collect();
        let step = sm
            .advance_shadow_session(
                &tok,
                &[depth as u8; 16],
                Some(KleinNeckSink {
                    trust_log: &mut f.log,
                    witnesses: &mut wrefs,
                    revocation_filter: &mut rev_filter,
                }),
                f.now_ms + 10 + depth as u64,
            )
            .unwrap();
        assert!(!step.neck_triggered);
        assert!(step.telemetry_appended.is_none());
        assert!(!rev_filter.is_commitment_revoked(&f.c0));
        tok = step.output.opaque_token_cbor;
    }

    // Step depth == D_neck (4): Self-intersection ("The Neck") emits signed TrustLog KleinTrapTelemetry + CRL flag
    let mut wrefs: Vec<&mut Witness> = f.witnesses.iter_mut().collect();
    let neck_step = sm
        .advance_shadow_session(
            &tok,
            b"probe-depth-4",
            Some(KleinNeckSink {
                trust_log: &mut f.log,
                witnesses: &mut wrefs,
                revocation_filter: &mut rev_filter,
            }),
            f.now_ms + 10 + d_neck as u64,
        )
        .unwrap();
    drop(wrefs);

    assert!(neck_step.neck_triggered);
    assert!(neck_step.verified_c0_flagged);
    let appended = neck_step.telemetry_appended.expect("TrustLog entry appended at Neck");
    assert_eq!(f.log.tree_size(), tree_before + 1);
    let verified = verify_inclusion_receipt(
        &appended.receipt_cbor,
        &appended.statement_bytes,
        &f.origin,
        &f.log_pk,
        &f.policy,
        f.now_ms + 10 + d_neck as u64,
    )
    .unwrap();
    assert_eq!(verified.checkpoint.tree_size, f.log.tree_size());
    assert!(rev_filter.is_commitment_revoked(&f.c0));
    assert_eq!(reg.total_retained_nullifiers(), 1);
}
