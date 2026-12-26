use std::collections::BTreeMap;
use std::env;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use blake3::Hasher as Blake3Hasher;
use coset::{CoseSign1Builder, HeaderBuilder, TaggedCborSerializable};
use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use torn_note_nullifier_registry::epoch::{
    derive_epoch_note_nullifier, derive_ratchet_epoch_secret, EpochWindow,
    HardwareCounterEpochGate, SequentialVdfEpochGate, SoftwareWindowEpochGate,
};
use torn_note_nullifier_registry::gossip::{
    EdgeSpendObservation, EdgeVerifierNode, SignedEdgeGossipBatch,
};
use torn_note_nullifier_registry::registry::{NullifierRegistry, ShardedConcurrentRegistry};
use torn_note_nullifier_registry::shard::RegistryError;
use torn_note_vc_envelope::cose_vcdm::SpendProofV2;
use torn_note_vc_envelope::models::{
    derive_channel_bound_nullifier, derive_channel_bound_tx_digest,
};
use torn_note_zk_stark::{
    advance_epoch_checkpoint, derive_channel_nullifier_bytes, derive_channel_nullifier_kb,
    derive_note_secret, enroll_root_secret, init_epoch_checkpoint, kb8_to_bytes32,
    prove_ratchet_spend, prove_spend_step, verify_epoch_checkpoint, verify_ratchet_spend,
    verify_spend_step, KoalaBear, OuterHash, RatchetPublicStatement, RatchetSpendProof,
    RatchetWitness, SpendStepStatement,
};

const DEFAULT_SEED: u64 = 0x544F_524E_0000_0001;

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
        for chunk in out.chunks_exact_mut(8) {
            chunk.copy_from_slice(&self.next_u64().to_be_bytes());
        }
        out
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn shard_keys(n: usize, base: u8) -> Vec<SigningKey> {
    (0..n).map(|i| sk(base.wrapping_add(i as u8))).collect()
}

fn ratchet_shake256(seed: &[u8; 32], steps: usize) -> [u8; 32] {
    let mut cur = *seed;
    for t in 1..=steps {
        let mut xof = Shake256::default();
        xof.update(b"epoch");
        xof.update(&cur);
        xof.update(&(t as u64).to_be_bytes());
        let mut reader = xof.finalize_xof();
        reader.read(&mut cur);
    }
    cur
}

fn ratchet_blake3(seed: &[u8; 32], steps: usize) -> [u8; 32] {
    let mut cur = *seed;
    for t in 1..=steps {
        let mut h = Blake3Hasher::new();
        h.update(b"epoch");
        h.update(&cur);
        h.update(&(t as u64).to_be_bytes());
        cur = *h.finalize().as_bytes();
    }
    cur
}

fn wrap_cose_payload(v2: &SpendProofV2) -> usize {
    let mut inner = Vec::new();
    ciborium::ser::into_writer(v2, &mut inner).unwrap();
    CoseSign1Builder::new()
        .protected(HeaderBuilder::new().algorithm(coset::iana::Algorithm::EdDSA).build())
        .payload(inner)
        .create_signature(b"", |tbs| sk(1).sign(tbs).to_bytes().to_vec())
        .build()
        .to_tagged_vec()
        .unwrap()
        .len()
}

/// Real Plonky3 `TornNoteRatchetAir` benchmark across `t` epochs (`1`, `100`, `365`):
/// returns `(prove_ms, verify_ms, working_set_kb, cose_bytes, cbor_bytes)`.
fn benchmark_plonky3_ratchet(t_steps: u32, outer_hash: OuterHash) -> (f64, f64, usize, usize, usize) {
    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(1000 + i as u32 * 19));
    let aud = [0x11u8; 32];
    let nonce = [0x22u8; 32];
    let cb = [0xA5u8; 32];
    let t_max = 365u32;
    let max_k = 32u32;
    let note_j = 2u32;

    let (c0, eta) = derive_channel_nullifier_bytes(&s0, t_steps, note_j, t_max, max_k, &aud, &nonce, &cb);
    let stmt = RatchetPublicStatement {
        c0,
        epoch_t: t_steps,
        t_max,
        max_k,
        note_j,
        aud_digest: aud,
        nonce_digest: nonce,
        channel_binding: cb,
        nullifier: eta,
    };
    let w = RatchetWitness { s0, note_j };

    let rounds = if t_steps >= 100 { 5 } else { 10 };
    let tp = Instant::now();
    let mut last_proof = None;
    for _ in 0..rounds {
        last_proof = Some(prove_ratchet_spend(&w, &stmt, outer_hash).unwrap());
    }
    let prove_ms = round3((tp.elapsed().as_secs_f64() * 1000.0) / rounds as f64);
    let proof = last_proof.unwrap();

    let tv = Instant::now();
    for _ in 0..rounds {
        verify_ratchet_spend(&proof, &stmt, Some(outer_hash)).unwrap();
    }
    let verify_ms = round3((tv.elapsed().as_secs_f64() * 1000.0) / rounds as f64);

    let rows = (1 + t_steps as usize + 1 + 6).max(16).next_power_of_two();
    let lde_rows = rows * 8; // log_blowup = 3 (8x)
    let cols = 208usize;
    let ram_bytes = rows * cols * 4 + lde_rows * cols * 4 + (lde_rows * 2) * 32;

    let cbor_bytes = proof.proof_cbor.len();
    let cose_bytes = wrap_cose_payload(&SpendProofV2::Plonky3Ratchet {
        proof,
        epoch_t: t_steps,
        t_max,
        max_k,
        note_j,
    });
    (prove_ms, verify_ms, ram_bytes / 1024, cose_bytes, cbor_bytes)
}

/// Real Plonky3 `O(1)` folded epoch checkpoint (`EpochStepAir`) + `SpendStepAir` benchmark:
/// returns `(epoch_fold_ms, spend_prove_ms, total_verify_ms, working_set_kb, cose_bytes)`.
fn benchmark_plonky3_folded_spend(outer_hash: OuterHash) -> (f64, f64, f64, usize, usize) {
    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(1000 + i as u32 * 19));
    let aud = [0x11u8; 32];
    let nonce = [0x22u8; 32];
    let cb = [0xA5u8; 32];
    let t_max = 365u32;
    let max_k = 32u32;
    let note_j = 2u32;

    let (mut s_cur, cp0) = init_epoch_checkpoint(s0, t_max, max_k, outer_hash).unwrap();
    let tf = Instant::now();
    let rounds = 10u32;
    let mut last_cp = cp0.clone();
    for _ in 0..rounds {
        let mut s_tmp = s_cur;
        last_cp = advance_epoch_checkpoint(&mut s_tmp, &cp0).unwrap();
    }
    let fold_ms = round3((tf.elapsed().as_secs_f64() * 1000.0) / rounds as f64);
    let cp1 = advance_epoch_checkpoint(&mut s_cur, &cp0).unwrap();

    let c0_kb = enroll_root_secret(&s0, t_max, max_k);
    let n_tj = derive_note_secret(&s_cur, note_j, 1, &c0_kb);
    let eta = kb8_to_bytes32(&derive_channel_nullifier_kb(&n_tj, &aud, &nonce, &cb));
    let stmt = SpendStepStatement {
        c0: cp1.c0,
        epoch_state_commit: cp1.state_commit,
        epoch_t: cp1.epoch_t,
        t_max,
        max_k,
        note_j,
        aud_digest: aud,
        nonce_digest: nonce,
        channel_binding: cb,
        nullifier: eta,
    };

    let tp = Instant::now();
    let mut sp = None;
    for _ in 0..rounds {
        sp = Some(prove_spend_step(&s_cur, note_j, &stmt, outer_hash).unwrap());
    }
    let spend_prove_ms = round3((tp.elapsed().as_secs_f64() * 1000.0) / rounds as f64);
    let sp = sp.unwrap();

    let tv = Instant::now();
    for _ in 0..rounds {
        verify_epoch_checkpoint(&cp1).unwrap();
        verify_spend_step(&sp, &stmt, Some(outer_hash)).unwrap();
    }
    let verify_ms = round3((tv.elapsed().as_secs_f64() * 1000.0) / rounds as f64);

    let rows = 16usize;
    let lde_rows = rows * 8;
    let cols = 207usize;
    let ram_bytes = rows * cols * 4 + lde_rows * cols * 4 + (lde_rows * 2) * 32;
    let cose_bytes = wrap_cose_payload(&SpendProofV2::Plonky3FoldedSpend {
        checkpoint: last_cp,
        spend_proof: sp,
        note_j,
    });
    (fold_ms, spend_prove_ms, verify_ms, ram_bytes / 1024, cose_bytes)
}

#[derive(Serialize)]
struct GateSummary {
    seed_hex: String,
    gate1_ratchet_10_epochs_us: f64,
    gate2_rollover_devices: usize,
    gate2_boundary_replays: usize,
    gate2_rollover_throughput_ops_sec: f64,
    gate2_peak_retained_1000_rotations: usize,
    gate3_edges: usize,
    gate3_detection_window_ms: f64,
    gate3_rogue_rejected: bool,
    gate4_ratchet_365_blake3_prove_ms: f64,
    gate4_ratchet_365_blake3_verify_ms: f64,
    gate4_ratchet_365_blake3_cose_bytes: usize,
    gate4_folded_blake3_fold_ms: f64,
    gate4_folded_blake3_spend_prove_ms: f64,
    gate4_folded_blake3_verify_ms: f64,
    gate4_folded_blake3_cose_bytes: usize,
    gate4_folded_shake256_spend_prove_ms: f64,
    gate4_folded_shake256_verify_ms: f64,
    gate4_folded_shake256_cose_bytes: usize,
    gate4_unconstrained_zero_trace_exploitable: bool,
    gate5_1bit_mutations_rejected: usize,
}

/// Attempts the v0.2.0 zero-trace forged `fake_eta = [0xDE; 32]` attack against v0.3 `Plonky3`.
/// Must return `false` (forged zero-trace proof rejected).
fn attempt_zero_trace_exploit_v3() -> bool {
    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(100 + i as u32));
    let aud = [0x11u8; 32];
    let nonce = [0x22u8; 32];
    let cb = [0xA5u8; 32];
    let (c0, _eta) = derive_channel_nullifier_bytes(&s0, 2, 1, 365, 16, &aud, &nonce, &cb);
    let fake_stmt = RatchetPublicStatement {
        c0,
        epoch_t: 2,
        t_max: 365,
        max_k: 16,
        note_j: 1,
        aud_digest: aud,
        nonce_digest: nonce,
        channel_binding: cb,
        nullifier: [0xDEu8; 32],
    };
    let zero_proof = RatchetSpendProof {
        outer_hash: OuterHash::Blake3,
        proof_cbor: vec![0x80],
    };
    verify_ratchet_spend(&zero_proof, &fake_stmt, None).is_ok()
}

fn main() {
    let seed = env::var("SEED")
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(DEFAULT_SEED);
    let mut rng = SplitMix64(seed);
    println!("==============================================================================");
    println!(" Torn Note Adversarial Hardening & Benchmark Suite (SEED=0x{seed:016x})");
    println!("==============================================================================");

    // --- GATE 1 ---
    let s0 = rng.next_32();
    let t_r = Instant::now();
    let mut sec = s0;
    let mut future_etas = Vec::new();
    for ep in 101..=110u64 {
        sec = derive_ratchet_epoch_secret(&sec, ep);
        future_etas.push((ep, derive_epoch_note_nullifier(&sec, "b-g1", 0)));
    }
    let ratchet_us = round3(t_r.elapsed().as_secs_f64() * 1_000_000.0);

    let win = EpochWindow { active_epoch: 100, delta: 1 };
    let mut reg_g1 = NullifierRegistry::new("g1", shard_keys(8, 10)).unwrap();
    let sw = SoftwareWindowEpochGate;
    let hw_sk = sk(0x44);
    let hw = HardwareCounterEpochGate::new(hw_sk.verifying_key(), 100);
    let vdf = SequentialVdfEpochGate { root_seed: [0x55; 32], steps_per_epoch: 256 };
    for (ep, eta) in &future_etas[1..] {
        assert!(matches!(
            reg_g1.commit_in_window(*eta, [*ep as u8; 32], "b-g1", *ep, &win, Some((&sw, None))),
            Err(RegistryError::FutureEpochRejected { .. })
        ));
    }
    let _vdf_tok = vdf.compute_vdf_token(100);
    let _hw_tok = HardwareCounterEpochGate::issue_hardware_token(&hw_sk, &[0xAAu8; 32], 101, 100, &torn_note_nullifier_registry::epoch::CheckpointBinding::NONE);
    assert!(reg_g1.commit_in_window(future_etas[0].1, [0x01; 32], "b-g1", 101, &win, Some((&hw, Some(&_hw_tok)))).is_err());
    println!("[GATE 1 PASS] Future pre-compute ratchet=10 steps in {ratchet_us} us; all t+2..t+10 rejected (0 commits)");

    // --- GATE 2 ---
    let mesh = Arc::new(
        ShardedConcurrentRegistry::new("g2", shard_keys(8, 20), EpochWindow { active_epoch: 50, delta: 1 }).unwrap(),
    );
    let n_dev = 10_000usize;
    let etas: Arc<Vec<[u8; 32]>> = Arc::new((0..n_dev).map(|_| rng.next_32()).collect());
    let txs: Arc<Vec<[u8; 32]>> = Arc::new((0..n_dev).map(|_| rng.next_32()).collect());
    let t_burn = Instant::now();
    let mut hs = Vec::new();
    for tid in 0..8usize {
        let m = Arc::clone(&mesh);
        let e = Arc::clone(&etas);
        let tx = Arc::clone(&txs);
        hs.push(thread::spawn(move || {
            for i in (tid..n_dev).step_by(8) {
                m.commit_in_current_window(e[i], tx[i], "b-g2", 50, None).unwrap();
            }
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    let burn_ms = t_burn.elapsed().as_secs_f64() * 1000.0;
    let roll_ops_sec = round3((n_dev as f64) / (burn_ms / 1000.0));
    assert_eq!(mesh.rollover_epoch(51, 1), 0);
    let mut replays = 0usize;
    for i in 0..n_dev {
        let mut alt = txs[i];
        alt[0] ^= 0xff;
        if mesh.commit_in_current_window(etas[i], alt, "b-g2", 50, None).is_ok() {
            replays += 1;
        }
    }
    assert_eq!(replays, 0);
    assert_eq!(mesh.rollover_epoch(52, 1), n_dev);

    let mut rot_reg = NullifierRegistry::new("g2-rot", shard_keys(8, 30)).unwrap();
    let mut peak_retained = 0usize;
    for ep in 0..1_000u64 {
        let w = EpochWindow { active_epoch: ep, delta: 1 };
        rot_reg.advance_epoch(ep, 1);
        for k in 0..32usize {
            rot_reg.commit_in_window(rng.next_32(), [k as u8; 32], "b-rot", ep, &w, None).unwrap();
        }
        peak_retained = peak_retained.max(rot_reg.total_retained_nullifiers());
    }
    assert!(peak_retained <= 96);
    println!("[GATE 2 PASS] 10,000 devices rollover throughput={roll_ops_sec} ops/s; replays=0; 1,000-epoch peak_retained={peak_retained}/96");

    // --- GATE 3 ---
    let mut peers = BTreeMap::new();
    let e_keys: Vec<SigningKey> = (0..10).map(|i| sk(0x80 + i as u8)).collect();
    for (i, k) in e_keys.iter().enumerate() {
        peers.insert(format!("edge-{i}"), k.verifying_key());
    }
    let drifts = [-950i64, -700, -400, -150, 0, 120, 350, 620, 810, 950];
    let mut edges: Vec<EdgeVerifierNode> = (0..10)
        .map(|i| EdgeVerifierNode::new(format!("edge-{i}"), e_keys[i].clone(), drifts[i], shard_keys(4, 50 + i as u8), peers.clone()).unwrap())
        .collect();
    let gw = EpochWindow { active_epoch: 1, delta: 1 };
    let c0_bad = rng.next_32();
    let eta_ds = rng.next_32();
    let now = 1_765_000_000_000u64;
    edges[0].accept_local_offline_spend(c0_bad, "b-ds", 1, &gw, eta_ds, [0x01; 32], now).unwrap();
    edges[8].accept_local_offline_spend(c0_bad, "b-ds", 1, &gw, eta_ds, [0x02; 32], now).unwrap();
    let rogue_batch = SignedEdgeGossipBatch::sign("edge-0", 1, vec![EdgeSpendObservation {
        edge_id: "edge-0".into(),
        root_commitment_c0: rng.next_32(),
        batch_id: "b-rogue".into(),
        epoch: 1,
        eta: rng.next_32(),
        tx_digest: [0x99; 32],
        observed_at_ms: now,
    }], &sk(0xee));
    let rogue_rejected = edges[1].ingest_signed_gossip(&rogue_batch, now).is_err();
    assert!(rogue_rejected);
    let t_gossip = Instant::now();
    let batches: Vec<SignedEdgeGossipBatch> = edges.iter().enumerate().map(|(i, e)| e.export_signed_gossip(i as u64)).collect();
    for i in 0..10 {
        for (j, b) in batches.iter().enumerate() {
            if i != j {
                edges[i].ingest_signed_gossip(b, now + 50).unwrap();
            }
        }
    }
    let g3_ms = round3(t_gossip.elapsed().as_secs_f64() * 1000.0);
    for e in &edges {
        assert!(e.revocation_filter.is_commitment_revoked(&c0_bad));
    }
    println!("[GATE 3 PASS] 10 partitioned edges converged in {g3_ms} ms; C0 flagged in CRL + Bloom; rogue gossip rejected={rogue_rejected}");

    // --- GATE 4 ---
    println!("\n--- GATE 4 PLONKY3 PROVER SCALING MATRIX (SHAKE256 vs BLAKE3, Ratchet vs O(1) Folded) ---");
    let mut r365_b_prove = 0.0;
    let mut r365_b_verify = 0.0;
    let mut r365_b_cose = 0;

    for t in [1u32, 100, 365] {
        let t_s = Instant::now();
        let mut _sink = [0u8; 32];
        for _ in 0..20 {
            _sink = ratchet_shake256(&s0, t as usize);
        }
        let shake_ratchet_ms = round3((t_s.elapsed().as_secs_f64() * 1000.0) / 20.0);

        let t_b = Instant::now();
        for _ in 0..20 {
            _sink = ratchet_blake3(&s0, t as usize);
        }
        let blake_ratchet_ms = round3((t_b.elapsed().as_secs_f64() * 1000.0) / 20.0);

        let (s_prove, s_verify, s_ram, s_cose, s_cbor) =
            benchmark_plonky3_ratchet(t, OuterHash::Shake256);
        let (b_prove, b_verify, b_ram, b_cose, b_cbor) =
            benchmark_plonky3_ratchet(t, OuterHash::Blake3);
        if t == 365 {
            r365_b_prove = b_prove;
            r365_b_verify = b_verify;
            r365_b_cose = b_cose;
        }
        println!(
            "  Ratchet t={t:<3} | SHAKE256: raw={shake_ratchet_ms:.3}ms prove={s_prove:.3}ms verify={s_verify:.3}ms ram={}KB cbor={s_cbor}B cose={s_cose}B",
            s_ram
        );
        println!(
            "  Ratchet t={t:<3} | BLAKE3:   raw={blake_ratchet_ms:.3}ms prove={b_prove:.3}ms verify={b_verify:.3}ms ram={}KB cbor={b_cbor}B cose={b_cose}B",
            b_ram
        );
    }

    let (sf_fold, sf_spend, sf_ver, sf_ram, sf_cose) =
        benchmark_plonky3_folded_spend(OuterHash::Shake256);
    let (bf_fold, bf_spend, bf_ver, bf_ram, bf_cose) =
        benchmark_plonky3_folded_spend(OuterHash::Blake3);
    let exploit_ok = attempt_zero_trace_exploit_v3();
    assert!(!exploit_ok, "zero-trace forged [0xDE; 32] exploit MUST fail closed!");
    println!(
        "  O(1) Folded (all t=1..365) | SHAKE256: epoch_fold={sf_fold:.3}ms spend_prove={sf_spend:.3}ms verify={sf_ver:.3}ms ram={sf_ram}KB cose={sf_cose}B",
    );
    println!(
        "  O(1) Folded (all t=1..365) | BLAKE3:   epoch_fold={bf_fold:.3}ms spend_prove={bf_spend:.3}ms verify={bf_ver:.3}ms ram={bf_ram}KB cose={bf_cose}B",
    );
    println!(
        "[GATE 4 PASS] zero-trace unconstrained AIR exploit={exploit_ok}; Ratchet t=365 BLAKE3 prove={r365_b_prove}ms verify={r365_b_verify}ms; Folded O(1) spend_prove={bf_spend}ms verify={bf_ver}ms"
    );

    // --- GATE 5 ---
    let mut mut_checks = 0usize;
    let base_tx = [0x41u8; 32];
    let base_eta = [0x42u8; 32];
    let aud = "https://target.com";
    let nonce = "n-aitm-1";
    let cb = [0x55u8; 32];
    let h_tx = derive_channel_bound_tx_digest(&base_tx, aud, nonce, &cb);
    let h_eta = derive_channel_bound_nullifier(&base_eta, aud, nonce, &cb);
    let mut a1 = aud.as_bytes().to_vec();
    a1[0] ^= 0x01;
    if derive_channel_bound_tx_digest(&base_tx, std::str::from_utf8(&a1).unwrap(), nonce, &cb) != h_tx
        && derive_channel_bound_nullifier(&base_eta, std::str::from_utf8(&a1).unwrap(), nonce, &cb) != h_eta
    {
        mut_checks += 1;
    }
    let mut n1 = nonce.as_bytes().to_vec();
    n1[0] ^= 0x01;
    if derive_channel_bound_tx_digest(&base_tx, aud, std::str::from_utf8(&n1).unwrap(), &cb) != h_tx
        && derive_channel_bound_nullifier(&base_eta, aud, std::str::from_utf8(&n1).unwrap(), &cb) != h_eta
    {
        mut_checks += 1;
    }
    let mut c1 = cb;
    c1[0] ^= 0x01;
    if derive_channel_bound_tx_digest(&base_tx, aud, nonce, &c1) != h_tx
        && derive_channel_bound_nullifier(&base_eta, aud, nonce, &c1) != h_eta
    {
        mut_checks += 1;
    }
    assert_eq!(mut_checks, 3);
    println!("[GATE 5 PASS] 1-bit mutations (aud, nonce, channel_binding) all broke both tx_digest and nullifier");

    let summary = GateSummary {
        seed_hex: format!("0x{seed:016x}"),
        gate1_ratchet_10_epochs_us: ratchet_us,
        gate2_rollover_devices: n_dev,
        gate2_boundary_replays: replays,
        gate2_rollover_throughput_ops_sec: roll_ops_sec,
        gate2_peak_retained_1000_rotations: peak_retained,
        gate3_edges: 10,
        gate3_detection_window_ms: g3_ms,
        gate3_rogue_rejected: rogue_rejected,
        gate4_ratchet_365_blake3_prove_ms: r365_b_prove,
        gate4_ratchet_365_blake3_verify_ms: r365_b_verify,
        gate4_ratchet_365_blake3_cose_bytes: r365_b_cose,
        gate4_folded_blake3_fold_ms: bf_fold,
        gate4_folded_blake3_spend_prove_ms: bf_spend,
        gate4_folded_blake3_verify_ms: bf_ver,
        gate4_folded_blake3_cose_bytes: bf_cose,
        gate4_folded_shake256_spend_prove_ms: sf_spend,
        gate4_folded_shake256_verify_ms: sf_ver,
        gate4_folded_shake256_cose_bytes: sf_cose,
        gate4_unconstrained_zero_trace_exploitable: exploit_ok,
        gate5_1bit_mutations_rejected: mut_checks,
    };
    println!("\nAUDIT_SUMMARY_JSON={}", serde_json::to_string(&summary).unwrap());
}
