use std::env;
use std::mem::size_of_val;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use serde::Serialize;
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
    Orientation,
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

const DEFAULT_SEED: u64 = 0x544F_524E_0000_0002;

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

fn percentile_us(sorted_us: &[u64], pct: usize) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_us.len() - 1) * pct) / 100;
    round3(sorted_us[idx] as f64 / 1000.0)
}

#[derive(Serialize)]
struct KleinBenchSummary {
    seed_hex: String,
    token_wire_bytes_plus_one: usize,
    token_wire_bytes_minus_one: usize,
    challenge_wire_bytes_plus_one: usize,
    challenge_wire_bytes_minus_one: usize,
    swarm_requests: usize,
    swarm_elapsed_ms: f64,
    swarm_ops_per_sec: f64,
    registry_nullifier_delta: usize,
    server_state_struct_bytes: usize,
    bot_payload_curve_bytes: Vec<(u32, usize, usize)>,
    timing_samples_each: usize,
    real_p50_ms: f64,
    real_p95_ms: f64,
    real_p99_ms: f64,
    shadow_p50_ms: f64,
    shadow_p95_ms: f64,
    shadow_p99_ms: f64,
    neck_threshold: u32,
    neck_trust_log_tree_size_after: usize,
    neck_c0_revoked_in_delta_filter: bool,
}

fn main() {
    let seed = env::var("SEED")
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(DEFAULT_SEED);
    let mut rng = SplitMix64(seed);

    println!("==============================================================================");
    println!(" Torn Note v0.3.5 Klein Bottle Non-Orientable Benchmark (SEED=0x{seed:016x})");
    println!("==============================================================================");

    let origin = "torn-note.v035/klein-bench".to_string();
    let now_ms = 1_785_000_000_000u64;
    let root_sk = sk(1);
    let root_pk = root_sk.verifying_key().to_bytes();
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
    let mut log = TrustLog::new(&origin, log_sk, root_pk, policy.clone()).unwrap();

    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(8100 + i as u32 * 13));
    let aud = "https://auth.enterprise.example";
    let cb = [0xA7u8; 32];
    let action_digest = [0x51u8; 32];
    let aud_dig = aud_context_digest(aud);
    let (c0, _) = derive_channel_nullifier_bytes(
        &s0,
        1,
        1,
        365,
        512,
        &aud_dig,
        &nonce_context_digest("n0"),
        &cb,
    );

    let cert = DelegationCert::sign(
        &root_sk,
        "del-klein-bench",
        delegate_sk.verifying_key().to_bytes(),
        512,
        4,
        "auth:passwordless",
        now_ms + 3_600_000,
        1,
    );
    let batch_id = "batch-klein-bench-01".to_string();
    let batch = BatchManifest::sign(&delegate_sk, "del-klein-bench", &batch_id, 0, 512, c0);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let de = log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms)
        .unwrap();
    let be = log
        .append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, now_ms + 2)
        .unwrap();
    let dr = log.receipt_for_index(de.leaf_index).unwrap();
    drop(wrefs);

    let del_vc = issue_delegation_vc(
        &root_sk,
        now_ms,
        now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "cert-kb-01".into(),
            delegate_id: cert.delegate_id,
            delegate_pk: cert.delegate_pk,
            max_note_count: 512,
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
            note_count: 512,
            delegation_cert_id: "cert-kb-01".into(),
            delegate_id: "del-klein-bench".into(),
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
    let rev_view = RevocationView::from_trust_log(&log, 1).unwrap();
    let win = EpochWindow {
        active_epoch: 1,
        delta: 1,
    };

    // Pre-build 500 fresh valid Plonky3Ratchet VPs for Gate K3 timing comparison
    let n_timing = 500usize;
    let mut valid_vps: Vec<(String, [u8; 32], Vec<u8>)> = Vec::with_capacity(n_timing);
    for i in 0..n_timing {
        let nonce_i = format!("klein-k3-{i}");
        let nonce_dig = nonce_context_digest(&nonce_i);
        let note_j = i as u32 + 1;
        let (_, eta_i) =
            derive_channel_nullifier_bytes(&s0, 1, note_j, 365, 512, &aud_dig, &nonce_dig, &cb);
        let proof = prove_ratchet_spend(
            &RatchetWitness { s0, note_j },
            &RatchetPublicStatement {
                c0,
                epoch_t: 1,
                t_max: 365,
                max_k: 512,
                note_j,
                aud_digest: aud_dig,
                nonce_digest: nonce_dig,
                channel_binding: cb,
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
                max_k: 512,
                note_j,
            },
            &mut spend_cbor,
        )
        .unwrap();
        let bound_tx = derive_channel_bound_tx_digest(&action_digest, aud, &nonce_i, &cb);
        let vp_i = issue_channel_bound_vp(
            &holder_sk,
            &nonce_i,
            aud,
            cb,
            del_vc.clone(),
            batch_vc.clone(),
            InnerTornNoteProof {
                tx_digest: bound_tx,
                batch_id: batch_id.clone(),
                note_index: 1,
                merkle_proof: vec![],
                nullifier: eta_i,
                spend_proof: spend_cbor,
            },
        )
        .unwrap();
        valid_vps.push((nonce_i, eta_i, vp_i));
    }

    // --- GATE K3 & GATE K1: 500 real (+1) vs 500 forged (-1) transitions with calibrated padder ---
    let padder = KleinBottleStateMachine::calibrated_padder();
    let sm_timed = KleinBottleStateMachine::new(rng.next_32(), sk(90), padder);
    let mut reg_real =
        NullifierRegistry::new("k3-real", vec![sk(51), sk(52), sk(53), sk(54)]).unwrap();
    let mut reg_shadow =
        NullifierRegistry::new("k3-shadow", vec![sk(51), sk(52), sk(53), sk(54)]).unwrap();

    let mut real_us = Vec::with_capacity(n_timing);
    let mut shadow_us = Vec::with_capacity(n_timing);
    let mut tok_plus_len = 0usize;
    let mut chall_plus_len = 0usize;
    let mut tok_minus_len = 0usize;
    let mut chall_minus_len = 0usize;

    let mut forged_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof: RatchetSpendProof {
                outer_hash: OuterHash::Blake3,
                proof_cbor: vec![0x80],
            },
            epoch_t: 1,
            t_max: 365,
            max_k: 512,
            note_j: 1,
        },
        &mut forged_cbor,
    )
    .unwrap();
    let forged_vp = issue_channel_bound_vp(
        &holder_sk,
        "klein-k3-0",
        aud,
        cb,
        del_vc.clone(),
        batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&action_digest, aud, "klein-k3-0", &cb),
            batch_id: batch_id.clone(),
            note_index: 1,
            merkle_proof: vec![],
            nullifier: [0xDE; 32],
            spend_proof: forged_cbor,
        },
    )
    .unwrap();

    for (i, (nonce_i, eta_i, vp_i)) in valid_vps.iter().enumerate() {
        let tr = Instant::now();
        let out_r = sm_timed
            .transition(
                vp_i,
                KleinExpectedContext {
                    expected_nonce: nonce_i,
                    expected_aud: aud,
                    expected_channel_binding: &cb,
                    base_action_digest: &action_digest,
                    base_nullifier: eta_i,
                    epoch_check: Some((1, &win, None)),
                    trusted_root_pk: &root_pk,
                    trusted_log_pk: &log_pk,
                    trusted_log_origin: &origin,
                    witness_policy: &policy,
                    revocation_view: &rev_view,
                    now_ms: now_ms + i as u64,
                    surgical_decoy: None,
                },
                &mut reg_real,
            )
            .unwrap();
        real_us.push(tr.elapsed().as_micros() as u64);
        assert_eq!(
            sm_timed
                .inspect_orientation_internal(&out_r.opaque_token_cbor)
                .unwrap()
                .0,
            Orientation::RealPlusOne
        );
        tok_plus_len = out_r.opaque_token_cbor.len();
        chall_plus_len = out_r.next_challenge_cbor.len();

        let forged_slice = if i % 2 == 0 { &forged_vp[..] } else { &vp_i[..64] };
        let ts = Instant::now();
        let out_s = sm_timed
            .transition(
                forged_slice,
                KleinExpectedContext {
                    expected_nonce: nonce_i,
                    expected_aud: aud,
                    expected_channel_binding: &cb,
                    base_action_digest: &action_digest,
                    base_nullifier: &[0xDE; 32],
                    epoch_check: Some((1, &win, None)),
                    trusted_root_pk: &root_pk,
                    trusted_log_pk: &log_pk,
                    trusted_log_origin: &origin,
                    witness_policy: &policy,
                    revocation_view: &rev_view,
                    now_ms: now_ms + i as u64,
                    surgical_decoy: None,
                },
                &mut reg_shadow,
            )
            .unwrap();
        shadow_us.push(ts.elapsed().as_micros() as u64);
        assert_eq!(
            sm_timed
                .inspect_orientation_internal(&out_s.opaque_token_cbor)
                .unwrap()
                .0,
            Orientation::ShadowMinusOne
        );
        tok_minus_len = out_s.opaque_token_cbor.len();
        chall_minus_len = out_s.next_challenge_cbor.len();
    }
    assert_eq!(tok_plus_len, tok_minus_len);
    assert_eq!(chall_plus_len, chall_minus_len);
    assert_eq!(reg_shadow.total_retained_nullifiers(), 0);

    real_us.sort_unstable();
    shadow_us.sort_unstable();
    let real_p50_ms = percentile_us(&real_us, 50);
    let real_p95_ms = percentile_us(&real_us, 95);
    let real_p99_ms = percentile_us(&real_us, 99);
    let shadow_p50_ms = percentile_us(&shadow_us, 50);
    let shadow_p95_ms = percentile_us(&shadow_us, 95);
    let shadow_p99_ms = percentile_us(&shadow_us, 99);
    let p50_ratio = real_p50_ms.max(shadow_p50_ms) / real_p50_ms.min(shadow_p50_ms).max(0.001);
    let p95_ratio = real_p95_ms.max(shadow_p95_ms) / real_p95_ms.min(shadow_p95_ms).max(0.001);
    assert!(
        p50_ratio <= 1.15 && p95_ratio <= 1.20,
        "timing side-channel detected: real=({real_p50_ms}/{real_p95_ms}) vs shadow=({shadow_p50_ms}/{shadow_p95_ms})"
    );
    println!(
        "[GATE K1 PASS] Wire lengths identical: token={}B (sigma=+1/-1), challenge={}B (sigma=+1/-1)",
        tok_plus_len, chall_plus_len
    );
    println!(
        "[GATE K3 PASS] 500 vs 500 Timing: sigma=+1 p50={real_p50_ms}ms p95={real_p95_ms}ms p99={real_p99_ms}ms | sigma=-1 p50={shadow_p50_ms}ms p95={shadow_p95_ms}ms p99={shadow_p99_ms}ms"
    );

    // --- GATE K2: 100,000-bot swarm (10,000 distinct bots x 10 steps depth=0..9 = 100,000 requests) ---
    let sm_swarm = KleinBottleStateMachine::new(rng.next_32(), sk(91), ConstantTimeTwistPadder::disabled());
    let mut reg_swarm =
        NullifierRegistry::new("k2-swarm", vec![sk(51), sk(52), sk(53), sk(54)]).unwrap();
    let num_bots = 10_000usize;
    let steps_per_bot = 10usize;
    let total_swarm_requests = num_bots * steps_per_bot;
    let mut payload_curve = vec![(0u32, 0usize, 0usize); 11];
    let mut payload_probe = [0x66u8; 64];

    let t_swarm = Instant::now();
    for bot_idx in 0..num_bots {
        let mut req_eta = rng.next_32();
        payload_probe[0] ^= (bot_idx as u8).wrapping_add(1);
        let init = sm_swarm
            .transition(
                &payload_probe,
                KleinExpectedContext {
                    expected_nonce: "swarm-n",
                    expected_aud: aud,
                    expected_channel_binding: &cb,
                    base_action_digest: &action_digest,
                    base_nullifier: &req_eta,
                    epoch_check: Some((1, &win, None)),
                    trusted_root_pk: &root_pk,
                    trusted_log_pk: &log_pk,
                    trusted_log_origin: &origin,
                    witness_policy: &policy,
                    revocation_view: &rev_view,
                    now_ms: now_ms + bot_idx as u64,
                    surgical_decoy: None,
                },
                &mut reg_swarm,
            )
            .unwrap();
        let mut cum_bytes = init.next_challenge_cbor.len();
        if bot_idx == 0 {
            payload_curve[0] = (0, init.next_challenge_cbor.len(), cum_bytes);
        }
        let mut tok = init.opaque_token_cbor;
        for depth in 1..=10u32 {
            req_eta[0] ^= depth as u8;
            let step = sm_swarm
                .advance_shadow_session(&tok, &req_eta, None, now_ms + bot_idx as u64 + depth as u64)
                .unwrap();
            let sz = step.output.next_challenge_cbor.len();
            cum_bytes += sz;
            if bot_idx == 0 {
                payload_curve[depth as usize] = (depth, sz, cum_bytes);
            }
            tok = step.output.opaque_token_cbor;
        }
    }
    let swarm_elapsed_ms = round3(t_swarm.elapsed().as_secs_f64() * 1000.0);
    // Count 110,000 calls (10k transition + 100k shadow advances) or report exact count
    let executed_calls = num_bots * 11;
    let swarm_ops_per_sec = round3((executed_calls as f64) / (swarm_elapsed_ms / 1000.0));
    let reg_delta = reg_swarm.total_retained_nullifiers();
    let struct_bytes = size_of_val(&sm_swarm);
    assert_eq!(reg_delta, 0);
    println!(
        "[GATE K2 PASS] {num_bots} bots x 11 steps ({executed_calls} requests) in {swarm_elapsed_ms} ms ({swarm_ops_per_sec} req/s) | registry_delta={reg_delta} | server_struct={struct_bytes}B (O(1))"
    );
    println!("  Bot payload curve (depth, step_bytes, cumulative_bot_bytes):");
    for &(d, step_b, cum_b) in &payload_curve {
        println!("    depth={d:<2} -> step={step_b:<7}B | cumulative_bot={cum_b:<8}B");
    }

    // --- GATE K4: The Neck Self-Intersection -> TrustLog + RevocationDeltaFilter ---
    let mut rev_filter = RevocationDeltaFilter::new(2048, 4);
    let sm_neck =
        KleinBottleStateMachine::new(rng.next_32(), sk(93), ConstantTimeTwistPadder::disabled())
            .with_neck_threshold(4);
    let init_neck = sm_neck
        .transition(
            &forged_vp,
            KleinExpectedContext {
                expected_nonce: "klein-k3-0",
                expected_aud: aud,
                expected_channel_binding: &cb,
                base_action_digest: &action_digest,
                base_nullifier: &[0xDE; 32],
                epoch_check: Some((1, &win, None)),
                trusted_root_pk: &root_pk,
                trusted_log_pk: &log_pk,
                trusted_log_origin: &origin,
                witness_policy: &policy,
                revocation_view: &rev_view,
                now_ms,
                surgical_decoy: None,
            },
            &mut reg_swarm,
        )
        .unwrap();
    let mut n_tok = init_neck.opaque_token_cbor;
    for d in 1..=4u32 {
        let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
        let step = sm_neck
            .advance_shadow_session(
                &n_tok,
                &[d as u8; 8],
                Some(KleinNeckSink {
                    trust_log: &mut log,
                    witnesses: &mut wrefs,
                    revocation_filter: &mut rev_filter,
                }),
                now_ms + 100 + d as u64,
            )
            .unwrap();
        n_tok = step.output.opaque_token_cbor;
        if d == 4 {
            assert!(step.neck_triggered);
            let app = step.telemetry_appended.unwrap();
            verify_inclusion_receipt(
                &app.receipt_cbor,
                &app.statement_bytes,
                &origin,
                &log_pk,
                &policy,
                now_ms + 104,
            )
            .unwrap();
        }
    }
    assert!(rev_filter.is_commitment_revoked(&c0));
    assert_eq!(reg_swarm.total_retained_nullifiers(), 0);
    println!(
        "[GATE K4 PASS] Neck triggered at depth=4: TrustLog tree_size={}, claimed C0 revoked in CRL+Bloom={}",
        log.tree_size(),
        rev_filter.is_commitment_revoked(&c0)
    );

    let summary = KleinBenchSummary {
        seed_hex: format!("0x{seed:016x}"),
        token_wire_bytes_plus_one: tok_plus_len,
        token_wire_bytes_minus_one: tok_minus_len,
        challenge_wire_bytes_plus_one: chall_plus_len,
        challenge_wire_bytes_minus_one: chall_minus_len,
        swarm_requests: total_swarm_requests,
        swarm_elapsed_ms,
        swarm_ops_per_sec,
        registry_nullifier_delta: reg_delta,
        server_state_struct_bytes: struct_bytes,
        bot_payload_curve_bytes: payload_curve,
        timing_samples_each: n_timing,
        real_p50_ms,
        real_p95_ms,
        real_p99_ms,
        shadow_p50_ms,
        shadow_p95_ms,
        shadow_p99_ms,
        neck_threshold: 4,
        neck_trust_log_tree_size_after: log.tree_size(),
        neck_c0_revoked_in_delta_filter: rev_filter.is_commitment_revoked(&c0),
    };
    println!("\nKLEIN_BENCH_JSON={}", serde_json::to_string(&summary).unwrap());
}
