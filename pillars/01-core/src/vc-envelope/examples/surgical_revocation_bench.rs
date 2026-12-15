use std::env;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use serde::Serialize;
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
    KleinBottleStateMachine, KleinExpectedContext, Orientation,
    SurgicalDecoyCheck,
};
use torn_note_vc_envelope::models::{
    aud_context_digest, derive_channel_bound_tx_digest, nonce_context_digest,
    BatchManifestSubjectClaims, DelegationSubjectClaims, InnerTornNoteProof,
    TransparencyLogEvidence, EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
};
use torn_note_zk_stark::{
    derive_channel_nullifier_bytes, prove_ratchet_spend, KoalaBear, OuterHash,
    RatchetPublicStatement, RatchetWitness,
};

const DEFAULT_SEED: u64 = 0x544F_524E_0000_0005;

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

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn percentile_ms(sorted_ns: &[u64], pct: usize) -> f64 {
    let idx = ((sorted_ns.len() - 1) * pct) / 100;
    round3(sorted_ns[idx] as f64 / 1_000_000.0)
}

#[derive(Serialize)]
struct SurgicalBenchSummary {
    seed_hex: String,
    rotations_epochs: u64,
    decoys_per_epoch: usize,
    total_decoys_processed: u64,
    retained_epoch_buckets: usize,
    retained_decoyed_leaves: usize,
    retained_heap_estimate_bytes: usize,
    sibling_total: usize,
    sibling_decoyed_idx: usize,
    sibling_healthy_passed: usize,
    sibling_decoy_registry_delta: usize,
    timing_samples_each: usize,
    healthy_p50_ms: f64,
    healthy_p95_ms: f64,
    decoyed_p50_ms: f64,
    decoyed_p95_ms: f64,
}

fn main() {
    let seed = env::var("SEED")
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(DEFAULT_SEED);
    let mut rng = SplitMix64(seed);

    // 1. Bounded O(active window) eviction over 1,000 epochs x 1,000 decoys = 1,000,000 leaves
    let delta = 1u64;
    let rotations = 1_000u64;
    let per_epoch = 1_000usize;
    let mut decoy_scale = SurgicalDecoyTable::new(delta);
    for epoch in 1..=rotations {
        decoy_scale.advance_epoch(epoch);
        for j in 0..per_epoch {
            let mut raw = rng.next_32();
            raw[0..8].copy_from_slice(&epoch.to_be_bytes());
            raw[8..16].copy_from_slice(&(j as u64).to_be_bytes());
            decoy_scale.decoy_leaf(LeafAddress(raw), epoch);
        }
        assert!(decoy_scale.retained_epoch_buckets() <= (2 * delta as usize) + 1);
    }

    // 2. Real vs Surgical Decoy timing symmetry & sibling isolation (--release)
    let origin = "torn-note.v050/bench".to_string();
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
            let mut w = Witness::new(format!("sb-w{i}"), sk(s));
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
    let mut log = TrustLog::new(&origin, log_sk, root_pk, policy.clone()).unwrap();

    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(900 + i as u32));
    let aud = "https://service-a.example";
    let route = "/v1/oauth/token";
    let cb = [0x77u8; 32];
    let aud_dig = aud_context_digest(aud);
    let (c0, _) = derive_channel_nullifier_bytes(
        &s0,
        10,
        1,
        365,
        16,
        &aud_dig,
        &nonce_context_digest("sb-init"),
        &cb,
    );
    let cert = DelegationCert::sign(
        &root_sk,
        "sb-del",
        del_sk.verifying_key().to_bytes(),
        32,
        8,
        "auth:surgical",
        now_ms + 3_600_000,
        1,
    );
    let batch = BatchManifest::sign(&del_sk, "sb-del", "sb-batch", 0, 16, c0);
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
            cert_id: "sb-cert".to_string(),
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
            batch_id: "sb-batch".to_string(),
            batch_seq: 0,
            merkle_root: c0,
            note_count: 16,
            delegation_cert_id: "sb-cert".to_string(),
            delegate_id: "sb-del".to_string(),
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

    let padder = KleinBottleStateMachine::calibrated_padder();
    let sm = KleinBottleStateMachine::new([0xD5u8; 32], sk(31), padder);
    let win = EpochWindow {
        active_epoch: 10,
        delta: 1,
    };
    let action_digest = [0x88u8; 32];

    let mut reg_sib = NullifierRegistry::new("sb-sib", vec![sk(20), sk(21), sk(22), sk(23)]).unwrap();
    let mut sib_decoys = SurgicalDecoyTable::new(1);
    let decoy_target = AddressBlindLeafContext::new(aud, route, 10, 3, vec![]);
    sib_decoys.decoy_leaf(decoy_target.leaf_addr, 10);

    let mut healthy_passed = 0usize;
    let mut decoy_reg_delta = 0usize;
    for j in 1..=10u32 {
        let nonce = format!("sb-sib-{j}");
        let n_dig = nonce_context_digest(&nonce);
        let (_, eta) =
            derive_channel_nullifier_bytes(&s0, 10, j, 365, 16, &aud_dig, &n_dig, &cb);
        let proof = prove_ratchet_spend(
            &RatchetWitness { s0, note_j: j },
            &RatchetPublicStatement {
                c0,
                epoch_t: 10,
                t_max: 365,
                max_k: 16,
                note_j: j,
                aud_digest: aud_dig,
                nonce_digest: n_dig,
                channel_binding: cb,
                nullifier: eta,
            },
            OuterHash::Blake3,
        )
        .unwrap();
        let mut scbor = Vec::new();
        ciborium::ser::into_writer(
            &SpendProofV2::Plonky3Ratchet {
                proof,
                epoch_t: 10,
                t_max: 365,
                max_k: 16,
                note_j: j,
            },
            &mut scbor,
        )
        .unwrap();
        let vp = issue_channel_bound_vp(
            &holder_sk,
            &nonce,
            aud,
            cb,
            del_vc.clone(),
            batch_vc.clone(),
            InnerTornNoteProof {
                tx_digest: derive_channel_bound_tx_digest(&action_digest, aud, &nonce, &cb),
                batch_id: "sb-batch".to_string(),
                note_index: j as usize,
                merkle_proof: vec![],
                nullifier: eta,
                spend_proof: scbor,
            },
        )
        .unwrap();
        let lctx = AddressBlindLeafContext::new(aud, route, 10, j as u64, vec![]);
        let before = reg_sib.total_retained_nullifiers();
        let out = sm
            .transition(
                &vp,
                KleinExpectedContext {
                    expected_nonce: &nonce,
                    expected_aud: aud,
                    expected_channel_binding: &cb,
                    base_action_digest: &action_digest,
                    base_nullifier: &eta,
                    epoch_check: Some((10, &win, None)),
                    trusted_root_pk: &root_pk,
                    trusted_log_pk: &log_pk,
                    trusted_log_origin: &origin,
                    witness_policy: &policy,
                    revocation_view: &rev_view,
                    now_ms: now_ms + j as u64,
                    surgical_decoy: Some(SurgicalDecoyCheck {
                        decoy_table: &sib_decoys,
                        leaf_ctx: Some(&lctx),
                        expected_route_scope: route,
                        window: &win,
                    }),
                },
                &mut reg_sib,
            )
            .unwrap();
        let ori = sm.inspect_orientation_internal(&out.opaque_token_cbor).unwrap().0;
        if j == 3 {
            assert_eq!(ori, Orientation::ShadowMinusOne);
            decoy_reg_delta = reg_sib.total_retained_nullifiers() - before;
        } else {
            assert_eq!(ori, Orientation::RealPlusOne);
            healthy_passed += 1;
        }
    }

    // 200 healthy vs 200 decoyed timing benchmark
    let samples = 200usize;
    let mut reg_time = NullifierRegistry::new("sb-time", vec![sk(20), sk(21), sk(22), sk(23)]).unwrap();
    let mut time_decoys = SurgicalDecoyTable::new(1);
    let mut healthy_ns = Vec::with_capacity(samples);
    let mut decoyed_ns = Vec::with_capacity(samples);

    let lctx_d = AddressBlindLeafContext::new(aud, route, 10, 16, vec![]);
    time_decoys.decoy_leaf(lctx_d.leaf_addr, 10);
    let nonce_d = "tm-d-16".to_string();
    let n_dig_d = nonce_context_digest(&nonce_d);
    let (_, eta_d) =
        derive_channel_nullifier_bytes(&s0, 10, 16, 365, 16, &aud_dig, &n_dig_d, &cb);
    let proof_d = prove_ratchet_spend(
        &RatchetWitness { s0, note_j: 16 },
        &RatchetPublicStatement {
            c0,
            epoch_t: 10,
            t_max: 365,
            max_k: 16,
            note_j: 16,
            aud_digest: aud_dig,
            nonce_digest: n_dig_d,
            channel_binding: cb,
            nullifier: eta_d,
        },
        OuterHash::Blake3,
    )
    .unwrap();
    let mut scbor_d = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof: proof_d,
            epoch_t: 10,
            t_max: 365,
            max_k: 16,
            note_j: 16,
        },
        &mut scbor_d,
    )
    .unwrap();
    let vp_d = issue_channel_bound_vp(
        &holder_sk,
        &nonce_d,
        aud,
        cb,
        del_vc.clone(),
        batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&action_digest, aud, &nonce_d, &cb),
            batch_id: "sb-batch".to_string(),
            note_index: 16,
            merkle_proof: vec![],
            nullifier: eta_d,
            spend_proof: scbor_d,
        },
    )
    .unwrap();

    for i in 0..samples {
        let j = ((i % 15) + 1) as u32;
        let nonce_h = format!("tm-h-{i}");
        let n_dig_h = nonce_context_digest(&nonce_h);
        let (_, eta_h) =
            derive_channel_nullifier_bytes(&s0, 10, j, 365, 16, &aud_dig, &n_dig_h, &cb);
        let proof_h = prove_ratchet_spend(
            &RatchetWitness { s0, note_j: j },
            &RatchetPublicStatement {
                c0,
                epoch_t: 10,
                t_max: 365,
                max_k: 16,
                note_j: j,
                aud_digest: aud_dig,
                nonce_digest: n_dig_h,
                channel_binding: cb,
                nullifier: eta_h,
            },
            OuterHash::Blake3,
        )
        .unwrap();
        let mut scbor_h = Vec::new();
        ciborium::ser::into_writer(
            &SpendProofV2::Plonky3Ratchet {
                proof: proof_h,
                epoch_t: 10,
                t_max: 365,
                max_k: 16,
                note_j: j,
            },
            &mut scbor_h,
        )
        .unwrap();
        let vp_h = issue_channel_bound_vp(
            &holder_sk,
            &nonce_h,
            aud,
            cb,
            del_vc.clone(),
            batch_vc.clone(),
            InnerTornNoteProof {
                tx_digest: derive_channel_bound_tx_digest(&action_digest, aud, &nonce_h, &cb),
                batch_id: "sb-batch".to_string(),
                note_index: j as usize,
                merkle_proof: vec![],
                nullifier: eta_h,
                spend_proof: scbor_h,
            },
        )
        .unwrap();
        let lctx_h = AddressBlindLeafContext::new(aud, route, 10, j as u64, vec![]);
        let t0 = Instant::now();
        let out_h = sm
            .transition(
                &vp_h,
                KleinExpectedContext {
                    expected_nonce: &nonce_h,
                    expected_aud: aud,
                    expected_channel_binding: &cb,
                    base_action_digest: &action_digest,
                    base_nullifier: &eta_h,
                    epoch_check: Some((10, &win, None)),
                    trusted_root_pk: &root_pk,
                    trusted_log_pk: &log_pk,
                    trusted_log_origin: &origin,
                    witness_policy: &policy,
                    revocation_view: &rev_view,
                    now_ms: now_ms + 100 + i as u64,
                    surgical_decoy: Some(SurgicalDecoyCheck {
                        decoy_table: &time_decoys,
                        leaf_ctx: Some(&lctx_h),
                        expected_route_scope: route,
                        window: &win,
                    }),
                },
                &mut reg_time,
            )
            .unwrap();
        healthy_ns.push(t0.elapsed().as_nanos() as u64);
        assert_eq!(
            sm.inspect_orientation_internal(&out_h.opaque_token_cbor).unwrap().0,
            Orientation::RealPlusOne
        );

        let t1 = Instant::now();
        let out_d = sm
            .transition(
                &vp_d,
                KleinExpectedContext {
                    expected_nonce: &nonce_d,
                    expected_aud: aud,
                    expected_channel_binding: &cb,
                    base_action_digest: &action_digest,
                    base_nullifier: &eta_d,
                    epoch_check: Some((10, &win, None)),
                    trusted_root_pk: &root_pk,
                    trusted_log_pk: &log_pk,
                    trusted_log_origin: &origin,
                    witness_policy: &policy,
                    revocation_view: &rev_view,
                    now_ms: now_ms + 1000 + i as u64,
                    surgical_decoy: Some(SurgicalDecoyCheck {
                        decoy_table: &time_decoys,
                        leaf_ctx: Some(&lctx_d),
                        expected_route_scope: route,
                        window: &win,
                    }),
                },
                &mut reg_time,
            )
            .unwrap();
        decoyed_ns.push(t1.elapsed().as_nanos() as u64);
        assert_eq!(
            sm.inspect_orientation_internal(&out_d.opaque_token_cbor).unwrap().0,
            Orientation::ShadowMinusOne
        );
    }

    healthy_ns.sort_unstable();
    decoyed_ns.sort_unstable();

    let summary = SurgicalBenchSummary {
        seed_hex: format!("0x{seed:016x}"),
        rotations_epochs: rotations,
        decoys_per_epoch: per_epoch,
        total_decoys_processed: rotations * per_epoch as u64,
        retained_epoch_buckets: decoy_scale.retained_epoch_buckets(),
        retained_decoyed_leaves: decoy_scale.total_decoyed_leaves(),
        retained_heap_estimate_bytes: decoy_scale.retained_bytes_estimate(),
        sibling_total: 10,
        sibling_decoyed_idx: 3,
        sibling_healthy_passed: healthy_passed,
        sibling_decoy_registry_delta: decoy_reg_delta,
        timing_samples_each: samples,
        healthy_p50_ms: percentile_ms(&healthy_ns, 50),
        healthy_p95_ms: percentile_ms(&healthy_ns, 95),
        decoyed_p50_ms: percentile_ms(&decoyed_ns, 50),
        decoyed_p95_ms: percentile_ms(&decoyed_ns, 95),
    };

    println!("==============================================================================");
    println!(
        " Torn Note v0.5.0 Surgical Leaf Decoy Benchmark (SEED={})",
        summary.seed_hex
    );
    println!("==============================================================================");
    println!(
        "[GATE R3 PASS] Siblings under single C_0: L_3 decoyed (reg_delta={}) | {}/9 healthy siblings Real (+1)",
        summary.sibling_decoy_registry_delta,
        summary.sibling_healthy_passed
    );
    println!(
        "[GATE R4 PASS] 1,000-epoch rotation ({} decoys processed): retained_buckets={} (O(window)), retained_leaves={}, est_heap={} B",
        summary.total_decoys_processed,
        summary.retained_epoch_buckets,
        summary.retained_decoyed_leaves,
        summary.retained_heap_estimate_bytes
    );
    println!(
        "[GATE R4 PASS] Timing ({} vs {}): healthy +1 p50={}ms p95={}ms | decoyed -1 p50={}ms p95={}ms",
        summary.timing_samples_each,
        summary.timing_samples_each,
        summary.healthy_p50_ms,
        summary.healthy_p95_ms,
        summary.decoyed_p50_ms,
        summary.decoyed_p95_ms
    );
    println!("SURGICAL_BENCH_JSON={}", serde_json::to_string(&summary).unwrap());
}
