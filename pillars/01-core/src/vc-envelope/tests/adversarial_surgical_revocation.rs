use ed25519_dalek::SigningKey;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::surgical_decoy::{
    AddressBlindLeafContext, LeafAddress, SurgicalDecoyTable,
};
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, TrustLogEvent};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::{
    issue_batch_manifest_vc, issue_channel_bound_vp, issue_delegation_vc, RevocationView,
    SpendProofV2,
};
use torn_note_vc_envelope::klein_manifold::{
    ConstantTimeTwistPadder, KleinBottleStateMachine, KleinExpectedContext, Orientation,
    SurgicalDecoyCheck,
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

const SEED: u64 = 0x544F_524E_0000_0005;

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

struct SurgicalFixture {
    origin: String,
    root_pk: [u8; 32],
    log_pk: [u8; 32],
    holder_sk: SigningKey,
    policy: WitnessPolicy,
    rev_view: RevocationView,
    del_vc: Vec<u8>,
    batch_vc: Vec<u8>,
    batch_id: String,
    c0: [u8; 32],
    s0: [KoalaBear; 8],
    cb: [u8; 32],
    action_digest: [u8; 32],
    now_ms: u64,
}

fn setup_fixture() -> SurgicalFixture {
    let origin = "torn-note.v050/surgical".to_string();
    let now_ms = 1_795_000_000_000u64;
    let root_sk = sk(1);
    let root_pk = root_sk.verifying_key().to_bytes();
    let log_sk = sk(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let del_sk = sk(3);
    let holder_sk = sk(4);

    let mut witnesses: Vec<Witness> = [10u8, 11, 12, 13]
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let mut w = Witness::new(format!("r5-w{i}"), sk(s));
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
    let mut log = TrustLog::new(&origin, log_sk, root_pk, policy.clone()).expect("trust log");

    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(800 + i as u32));
    let cb = [0x55u8; 32];
    let aud_dig = aud_context_digest("https://service-a.example");
    let (c0, _) = derive_channel_nullifier_bytes(
        &s0,
        10,
        1,
        365,
        16,
        &aud_dig,
        &nonce_context_digest("init"),
        &cb,
    );

    let cert = DelegationCert::sign(
        &root_sk,
        "r5-del",
        del_sk.verifying_key().to_bytes(),
        32,
        8,
        "auth:surgical",
        now_ms + 3_600_000,
        1,
    );
    let batch = BatchManifest::sign(&del_sk, "r5-del", "r5-batch", 0, 16, c0);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let de = log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms)
        .unwrap();
    let be = log
        .append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, now_ms + 1)
        .unwrap();
    let dr = log.receipt_for_index(de.leaf_index).unwrap();
    drop(wrefs);

    let del_vc = issue_delegation_vc(
        &root_sk,
        now_ms,
        now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "r5-cert".to_string(),
            delegate_id: cert.delegate_id,
            delegate_pk: cert.delegate_pk,
            max_note_count: 32,
            max_batches: 8,
            scope: cert.asset_scope,
            revocation_epoch: 1,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.clone(),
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
            batch_id: "r5-batch".to_string(),
            batch_seq: 0,
            merkle_root: c0,
            note_count: 16,
            delegation_cert_id: "r5-cert".to_string(),
            delegate_id: "r5-del".to_string(),
            holder_pk: Some(holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.clone(),
            receipt_cbor: be.receipt_cbor,
            statement_bytes: be.statement_bytes,
        }],
    )
    .unwrap();
    let rev_view = RevocationView::from_trust_log(&log, 1).unwrap();

    SurgicalFixture {
        origin,
        root_pk,
        log_pk,
        holder_sk,
        policy,
        rev_view,
        del_vc,
        batch_vc,
        batch_id: "r5-batch".to_string(),
        c0,
        s0,
        cb,
        action_digest: [0x61u8; 32],
        now_ms: now_ms + 100,
    }
}

fn mint_vp_for_epoch_and_aud(
    f: &SurgicalFixture,
    aud: &str,
    nonce: &str,
    epoch_t: u32,
    note_j: u32,
) -> (Vec<u8>, [u8; 32]) {
    let aud_dig = aud_context_digest(aud);
    let nonce_dig = nonce_context_digest(nonce);
    let (_, eta) = derive_channel_nullifier_bytes(
        &f.s0,
        epoch_t,
        note_j,
        365,
        16,
        &aud_dig,
        &nonce_dig,
        &f.cb,
    );
    let proof: RatchetSpendProof = prove_ratchet_spend(
        &RatchetWitness { s0: f.s0, note_j },
        &RatchetPublicStatement {
            c0: f.c0,
            epoch_t,
            t_max: 365,
            max_k: 16,
            note_j,
            aud_digest: aud_dig,
            nonce_digest: nonce_dig,
            channel_binding: f.cb,
            nullifier: eta,
        },
        OuterHash::Blake3,
    )
    .expect("prove ratchet spend");

    let mut spend_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof,
            epoch_t,
            t_max: 365,
            max_k: 16,
            note_j,
        },
        &mut spend_cbor,
    )
    .unwrap();

    let vp = issue_channel_bound_vp(
        &f.holder_sk,
        nonce,
        aud,
        f.cb,
        f.del_vc.clone(),
        f.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&f.action_digest, aud, nonce, &f.cb),
            batch_id: f.batch_id.clone(),
            note_index: note_j as usize,
            merkle_proof: vec![],
            nullifier: eta,
            spend_proof: spend_cbor,
        },
    )
    .unwrap();
    (vp, eta)
}

#[test]
fn gate_r1_pre_expired_single_pass_and_out_of_window_zero_crl() {
    let f = setup_fixture();
    let aud = "https://service-a.example";
    let route = "/route-a";
    let sm = KleinBottleStateMachine::new([0xC1u8; 32], sk(30), ConstantTimeTwistPadder::disabled());
    let mut reg = NullifierRegistry::new("r1-reg", vec![sk(20), sk(21), sk(22), sk(23)]).unwrap();
    let decoys = SurgicalDecoyTable::new(1);
    let win = EpochWindow {
        active_epoch: 10,
        delta: 1,
    };

    let (vp_ok, eta_ok) = mint_vp_for_epoch_and_aud(&f, aud, "r1-n1", 10, 1);
    let leaf_ctx = AddressBlindLeafContext::new(aud, route, 10, 1, vec![0x01, 0x02]);

    // Pass #1: succeeds on Real (+1)
    let pass1 = sm
        .transition(
            &vp_ok,
            KleinExpectedContext {
                expected_nonce: "r1-n1",
                expected_aud: aud,
                expected_channel_binding: &f.cb,
                base_action_digest: &f.action_digest,
                base_nullifier: &eta_ok,
                epoch_check: Some((10, &win, None)),
                trusted_root_pk: &f.root_pk,
                trusted_log_pk: &f.log_pk,
                trusted_log_origin: &f.origin,
                witness_policy: &f.policy,
                revocation_view: &f.rev_view,
                now_ms: f.now_ms,
                surgical_decoy: Some(SurgicalDecoyCheck {
                    decoy_table: &decoys,
                    leaf_ctx: Some(&leaf_ctx),
                    expected_route_scope: route,
                    window: &win,
                }),
            },
            &mut reg,
        )
        .unwrap();
    assert_eq!(pass1.http_status, 200);
    assert_eq!(
        sm.inspect_orientation_internal(&pass1.opaque_token_cbor).unwrap().0,
        Orientation::RealPlusOne
    );
    assert_eq!(reg.total_retained_nullifiers(), 1);
    assert_eq!(decoys.total_decoyed_leaves(), 0);

    // Pass #2 (single-pass pre-expired replay): twists silently onto Shadow (-1) with 0 new writes
    let pass2 = sm
        .transition(
            &vp_ok,
            KleinExpectedContext {
                expected_nonce: "r1-n1",
                expected_aud: aud,
                expected_channel_binding: &f.cb,
                base_action_digest: &f.action_digest,
                base_nullifier: &eta_ok,
                epoch_check: Some((10, &win, None)),
                trusted_root_pk: &f.root_pk,
                trusted_log_pk: &f.log_pk,
                trusted_log_origin: &f.origin,
                witness_policy: &f.policy,
                revocation_view: &f.rev_view,
                now_ms: f.now_ms + 1,
                surgical_decoy: Some(SurgicalDecoyCheck {
                    decoy_table: &decoys,
                    leaf_ctx: Some(&leaf_ctx),
                    expected_route_scope: route,
                    window: &win,
                }),
            },
            &mut reg,
        )
        .unwrap();
    assert_eq!(pass2.http_status, 200);
    assert_eq!(
        sm.inspect_orientation_internal(&pass2.opaque_token_cbor).unwrap().0,
        Orientation::ShadowMinusOne
    );
    assert_eq!(reg.total_retained_nullifiers(), 1);

    // Out-of-window future/expired leaves (epoch 12 & 8) fail silently with 0 CRL entries & 0 registry writes
    for bad_epoch in [8u64, 12u64] {
        let (vp_bad, eta_bad) = mint_vp_for_epoch_and_aud(&f, aud, "r1-bad", bad_epoch as u32, 2);
        let bad_ctx = AddressBlindLeafContext::new(aud, route, bad_epoch, 2, vec![]);
        let out_bad = sm
            .transition(
                &vp_bad,
                KleinExpectedContext {
                    expected_nonce: "r1-bad",
                    expected_aud: aud,
                    expected_channel_binding: &f.cb,
                    base_action_digest: &f.action_digest,
                    base_nullifier: &eta_bad,
                    epoch_check: Some((bad_epoch, &win, None)),
                    trusted_root_pk: &f.root_pk,
                    trusted_log_pk: &f.log_pk,
                    trusted_log_origin: &f.origin,
                    witness_policy: &f.policy,
                    revocation_view: &f.rev_view,
                    now_ms: f.now_ms + bad_epoch,
                    surgical_decoy: Some(SurgicalDecoyCheck {
                        decoy_table: &decoys,
                        leaf_ctx: Some(&bad_ctx),
                        expected_route_scope: route,
                        window: &win,
                    }),
                },
                &mut reg,
            )
            .unwrap();
        assert_eq!(
            sm.inspect_orientation_internal(&out_bad.opaque_token_cbor).unwrap().0,
            Orientation::ShadowMinusOne
        );
    }
    assert_eq!(reg.total_retained_nullifiers(), 1);
    assert_eq!(decoys.total_decoyed_leaves(), 0);
}

#[test]
fn gate_r2_address_blind_lateral_isolation() {
    let f = setup_fixture();
    let sm = KleinBottleStateMachine::new([0xC2u8; 32], sk(30), ConstantTimeTwistPadder::disabled());
    let mut reg = NullifierRegistry::new("r2-reg", vec![sk(20), sk(21), sk(22), sk(23)]).unwrap();
    let decoys = SurgicalDecoyTable::new(1);
    let win = EpochWindow {
        active_epoch: 10,
        delta: 1,
    };

    // Leaf explicitly scoped ONLY to Service A /route-a
    let leaf_a = AddressBlindLeafContext::new("https://service-a.example", "/route-a", 10, 4, vec![]);
    let (vp_b, eta_b) = mint_vp_for_epoch_and_aud(&f, "https://service-b.example", "r2-n", 10, 4);

    // Presented to Service B /route-b -> must silently twist to Shadow (-1) with ZERO registry writes
    let out_b = sm
        .transition(
            &vp_b,
            KleinExpectedContext {
                expected_nonce: "r2-n",
                expected_aud: "https://service-b.example",
                expected_channel_binding: &f.cb,
                base_action_digest: &f.action_digest,
                base_nullifier: &eta_b,
                epoch_check: Some((10, &win, None)),
                trusted_root_pk: &f.root_pk,
                trusted_log_pk: &f.log_pk,
                trusted_log_origin: &f.origin,
                witness_policy: &f.policy,
                revocation_view: &f.rev_view,
                now_ms: f.now_ms,
                surgical_decoy: Some(SurgicalDecoyCheck {
                    decoy_table: &decoys,
                    leaf_ctx: Some(&leaf_a),
                    expected_route_scope: "/route-b",
                    window: &win,
                }),
            },
            &mut reg,
        )
        .unwrap();
    assert_eq!(out_b.http_status, 200);
    assert_eq!(
        sm.inspect_orientation_internal(&out_b.opaque_token_cbor).unwrap().0,
        Orientation::ShadowMinusOne
    );
    assert_eq!(reg.total_retained_nullifiers(), 0);
}

#[test]
fn gate_r3_surgical_sibling_isolation() {
    let f = setup_fixture();
    let aud = "https://service-a.example";
    let route = "/v1/oauth/token";
    let sm = KleinBottleStateMachine::new([0xC3u8; 32], sk(30), ConstantTimeTwistPadder::disabled());
    let mut reg = NullifierRegistry::new("r3-reg", vec![sk(20), sk(21), sk(22), sk(23)]).unwrap();
    let mut decoys = SurgicalDecoyTable::new(1);
    let win = EpochWindow {
        active_epoch: 10,
        delta: 1,
    };

    // Mint 10 sibling leaves under ONE C_0 and surgically decoy ONLY leaf L_3
    let leaves: Vec<(Vec<u8>, [u8; 32], String, AddressBlindLeafContext)> = (1..=10u32)
        .map(|j| {
            let nonce = format!("r3-leaf-{j}");
            let (vp, eta) = mint_vp_for_epoch_and_aud(&f, aud, &nonce, 10, j);
            let ctx = AddressBlindLeafContext::new(aud, route, 10, j as u64, vec![]);
            (vp, eta, nonce, ctx)
        })
        .collect();

    decoys.decoy_leaf(leaves[2].3.leaf_addr, 10); // Decoy L_3 cleanly!
    assert_eq!(decoys.total_decoyed_leaves(), 1);

    // Spend L_3 first: flips cleanly to Shadow (-1) with 0 registry writes
    let out_l3 = sm
        .transition(
            &leaves[2].0,
            KleinExpectedContext {
                expected_nonce: &leaves[2].2,
                expected_aud: aud,
                expected_channel_binding: &f.cb,
                base_action_digest: &f.action_digest,
                base_nullifier: &leaves[2].1,
                epoch_check: Some((10, &win, None)),
                trusted_root_pk: &f.root_pk,
                trusted_log_pk: &f.log_pk,
                trusted_log_origin: &f.origin,
                witness_policy: &f.policy,
                revocation_view: &f.rev_view,
                now_ms: f.now_ms,
                surgical_decoy: Some(SurgicalDecoyCheck {
                    decoy_table: &decoys,
                    leaf_ctx: Some(&leaves[2].3),
                    expected_route_scope: route,
                    window: &win,
                }),
            },
            &mut reg,
        )
        .unwrap();
    assert_eq!(out_l3.http_status, 200);
    assert_eq!(
        sm.inspect_orientation_internal(&out_l3.opaque_token_cbor).unwrap().0,
        Orientation::ShadowMinusOne
    );
    assert_eq!(reg.total_retained_nullifiers(), 0);

    // Every single healthy sibling (L_1, L_2, L_4..L_10) MUST authenticate cleanly on Real (+1)
    for (idx, (vp, eta, nonce, lctx)) in leaves.iter().enumerate() {
        if idx == 2 {
            continue;
        }
        let out = sm
            .transition(
                vp,
                KleinExpectedContext {
                    expected_nonce: nonce,
                    expected_aud: aud,
                    expected_channel_binding: &f.cb,
                    base_action_digest: &f.action_digest,
                    base_nullifier: eta,
                    epoch_check: Some((10, &win, None)),
                    trusted_root_pk: &f.root_pk,
                    trusted_log_pk: &f.log_pk,
                    trusted_log_origin: &f.origin,
                    witness_policy: &f.policy,
                    revocation_view: &f.rev_view,
                    now_ms: f.now_ms + 1 + idx as u64,
                    surgical_decoy: Some(SurgicalDecoyCheck {
                        decoy_table: &decoys,
                        leaf_ctx: Some(lctx),
                        expected_route_scope: route,
                        window: &win,
                    }),
                },
                &mut reg,
            )
            .unwrap();
        assert_eq!(
            sm.inspect_orientation_internal(&out.opaque_token_cbor).unwrap().0,
            Orientation::RealPlusOne,
            "healthy sibling leaf L_{} was wrongly collateral-revoked!",
            idx + 1
        );
    }
    assert_eq!(reg.total_retained_nullifiers(), 9);
}

#[test]
fn gate_r4_bounded_epoch_eviction_1000_rotations() {
    let mut rng = SplitMix64(SEED);
    let delta = 1u64;
    let mut table = SurgicalDecoyTable::new(delta);

    for epoch in 1..=1000u64 {
        table.advance_epoch(epoch);
        for leaf in 0..1000u64 {
            let mut raw = rng.next_32();
            raw[0..8].copy_from_slice(&epoch.to_be_bytes());
            raw[8..16].copy_from_slice(&leaf.to_be_bytes());
            table.decoy_leaf(LeafAddress(raw), epoch);
        }
        assert!(
            table.retained_epoch_buckets() <= (2 * delta as usize) + 1,
            "unbounded epoch bucket leak at epoch {epoch}"
        );
        assert!(
            table.total_decoyed_leaves() <= 2000,
            "unbounded decoy leaf growth at epoch {epoch}: {}",
            table.total_decoyed_leaves()
        );
    }
    assert_eq!(table.retained_epoch_buckets(), 2);
    assert_eq!(table.total_decoyed_leaves(), 2000);
}
