use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use torn_note_nullifier_registry::epoch::{
    derive_epoch_note_nullifier, derive_ratchet_epoch_secret, EpochGate, EpochWindow,
    HardwareCounterEpochGate, SequentialVdfEpochGate, SoftwareWindowEpochGate,
};
use torn_note_nullifier_registry::gossip::{
    EdgeSpendObservation, EdgeVerifierNode, SignedEdgeGossipBatch,
};
use torn_note_nullifier_registry::registry::{NullifierRegistry, ShardedConcurrentRegistry};
use torn_note_nullifier_registry::shard::RegistryError;

const SEED: u64 = 0x544F_524E_0000_0001;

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

fn shard_keys(n: usize, seed_base: u8) -> Vec<SigningKey> {
    (0..n)
        .map(|i| SigningKey::from_bytes(&[seed_base.wrapping_add(i as u8); 32]))
        .collect()
}

#[test]
fn gate1_offline_future_epoch_precomputation_attack_and_epoch_gate_mitigation() {
    let mut rng = SplitMix64(SEED);
    let active_epoch = 100u64;
    let delta = 1u64;
    let window = EpochWindow { active_epoch, delta };

    // Client dumps epoch secret S_100 from compromised endpoint RAM
    let s_100 = rng.next_32();
    let batch_id = "batch-gate1-epoch";

    // Fast-forward S_{t+1} = H("epoch" || S_t || t+1) up to t+10 in userspace
    let mut ratchet_secrets = vec![(active_epoch, s_100)];
    let mut cur = s_100;
    for offset in 1..=10u64 {
        let target = active_epoch + offset;
        cur = derive_ratchet_epoch_secret(&cur, target);
        ratchet_secrets.push((target, cur));
    }

    // 1. Reproduce vulnerability on legacy unwindowed commit(): accepts pre-computed t+2..t+10!
    let mut legacy_reg = NullifierRegistry::new("legacy-unwindowed", shard_keys(8, 10)).unwrap();
    for (ep, sec) in &ratchet_secrets[2..] {
        let eta = derive_epoch_note_nullifier(sec, batch_id, 0);
        let tx = [(*ep as u8); 32];
        assert!(legacy_reg.commit(eta, tx, batch_id).is_ok());
    }
    assert_eq!(legacy_reg.total_retained_nullifiers(), 9);

    // 2. Hardened commit_in_window() rejects ALL future epochs > active_epoch + delta (t+2..t+10)
    //    BEFORE touching nullifier-registry state!
    let mut hardened_reg = NullifierRegistry::new("hardened-gate1", shard_keys(8, 20)).unwrap();
    let sw_gate = SoftwareWindowEpochGate;
    assert!(!sw_gate.is_hardware_enforced());

    for (ep, sec) in &ratchet_secrets[2..] {
        let eta = derive_epoch_note_nullifier(sec, batch_id, 0);
        let tx = [(*ep as u8); 32];
        let err = hardened_reg
            .commit_in_window(eta, tx, batch_id, *ep, &window, Some((&sw_gate, None)))
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::FutureEpochRejected { note_epoch, max_accepted } if note_epoch == *ep && max_accepted == 101),
            "expected FutureEpochRejected for epoch {ep}, got {err:?}"
        );
    }
    assert_eq!(hardened_reg.total_retained_nullifiers(), 0);

    // 3. Pluggable HardwareCounterEpochGate blocks forged/stale hardware monotonic counters even inside +delta
    let hw_sk = SigningKey::from_bytes(&[0x44; 32]);
    let hw_gate = HardwareCounterEpochGate::new(hw_sk.verifying_key(), 100);
    assert!(hw_gate.is_hardware_enforced());

    let hw_c0 = [0xAA; 32];
    let other_c0 = [0xBB; 32];
    let eta_101 = derive_epoch_note_nullifier(&ratchet_secrets[1].1, batch_id, 1);
    let forged_token = HardwareCounterEpochGate::issue_hardware_token(&SigningKey::from_bytes(&[0x99; 32]), &hw_c0, 101, 100, &torn_note_nullifier_registry::epoch::CheckpointBinding::NONE);
    assert!(matches!(
        hardened_reg.commit_in_window(eta_101, [0x11; 32], batch_id, 101, &window, Some((&hw_gate, Some(&forged_token)))),
        Err(RegistryError::EpochGateRejected(_))
    ));
    let stale_hw_token = HardwareCounterEpochGate::issue_hardware_token(&hw_sk, &hw_c0, 101, 100, &torn_note_nullifier_registry::epoch::CheckpointBinding::NONE); // counter 100 < note_epoch 101
    assert!(matches!(
        hardened_reg.commit_in_window(eta_101, [0x11; 32], batch_id, 101, &window, Some((&hw_gate, Some(&stale_hw_token)))),
        Err(RegistryError::EpochGateRejected(_))
    ));
    assert_eq!(hardened_reg.total_retained_nullifiers(), 0);

    // Legitimate hardware monotonic advance to 101 succeeds ONLY for matching c0
    let hw_gate_101 = HardwareCounterEpochGate::new(hw_sk.verifying_key(), 101);
    let ok_hw_token = HardwareCounterEpochGate::issue_hardware_token(&hw_sk, &hw_c0, 101, 101, &torn_note_nullifier_registry::epoch::CheckpointBinding::NONE);
    assert!(matches!(
        hw_gate_101.authorize_epoch_for_commitment(&other_c0, 101, &window, Some(&ok_hw_token)),
        Err(RegistryError::EpochGateRejected(_))
    ));
    assert!(hardened_reg
        .commit_in_window(eta_101, [0x11; 32], batch_id, 101, &window, Some((&hw_gate_101, Some(&ok_hw_token))))
        .is_ok());

    // 4. SequentialVdfEpochGate binds sequential SHA-256 chain (software rate-limiting fallback)
    let vdf_gate = SequentialVdfEpochGate {
        root_seed: [0x55; 32],
        steps_per_epoch: 128,
    };
    let mut bad_vdf = vdf_gate.compute_vdf_token(100);
    bad_vdf[0] ^= 0x01;
    let eta_100 = derive_epoch_note_nullifier(&ratchet_secrets[0].1, batch_id, 2);
    assert!(matches!(
        hardened_reg.commit_in_window(eta_100, [0x22; 32], batch_id, 100, &window, Some((&vdf_gate, Some(&bad_vdf)))),
        Err(RegistryError::EpochGateRejected(_))
    ));
    let ok_vdf = vdf_gate.compute_vdf_token(100);
    assert!(hardened_reg
        .commit_in_window(eta_100, [0x22; 32], batch_id, 100, &window, Some((&vdf_gate, Some(&ok_vdf))))
        .is_ok());
}

#[test]
fn gate2_epoch_boundary_race_10000_devices_and_1000_rotations_bounded_memory() {
    let mut rng = SplitMix64(SEED ^ 0x02);
    let delta = 1u64;
    let initial_epoch = 50u64;
    let mesh = Arc::new(
        ShardedConcurrentRegistry::new(
            "gate2-concurrent",
            shard_keys(8, 30),
            EpochWindow {
                active_epoch: initial_epoch,
                delta,
            },
        )
        .unwrap(),
    );

    // 10,000 simulated devices hitting exact rollover tick t=50 -> t=51 across 8 worker threads
    let num_devices = 10_000usize;
    let device_etas: Arc<Vec<[u8; 32]>> = Arc::new((0..num_devices).map(|_| rng.next_32()).collect());
    let device_txs: Arc<Vec<[u8; 32]>> = Arc::new((0..num_devices).map(|_| rng.next_32()).collect());

    let workers = 8usize;
    let mut handles = Vec::new();
    for tid in 0..workers {
        let m = Arc::clone(&mesh);
        let etas = Arc::clone(&device_etas);
        let txs = Arc::clone(&device_txs);
        handles.push(thread::spawn(move || {
            let mut commits = 0usize;
            for i in (tid..num_devices).step_by(workers) {
                // Burn at t_end - 1ms (epoch 50)
                if m.commit_in_current_window(etas[i], txs[i], "b-rollover", 50, None).is_ok() {
                    commits += 1;
                }
            }
            commits
        }));
    }
    let pre_commits: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(pre_commits, num_devices);
    assert_eq!(mesh.total_retained_nullifiers(), num_devices);

    // Exact rollover tick: t = 50 -> t = 51 (min_retained = 50, so boundary epoch 50 stays live!)
    let evicted_at_51 = mesh.rollover_epoch(51, delta);
    assert_eq!(evicted_at_51, 0);

    // Replay all 10,000 burned epoch-50 notes post-rollover across threads -> MUST achieve ZERO boundary replays!
    let mut replay_handles = Vec::new();
    for tid in 0..workers {
        let m = Arc::clone(&mesh);
        let etas = Arc::clone(&device_etas);
        let txs = Arc::clone(&device_txs);
        replay_handles.push(thread::spawn(move || {
            let mut conflicts = 0usize;
            let mut replays = 0usize;
            for i in (tid..num_devices).step_by(workers) {
                let mut evil_tx = txs[i];
                evil_tx[0] ^= 0xFF;
                match m.commit_in_current_window(etas[i], evil_tx, "b-rollover", 50, None) {
                    Err(RegistryError::DoubleSpendConflict { .. }) => conflicts += 1,
                    _ => replays += 1,
                }
            }
            (conflicts, replays)
        }));
    }
    let (total_conflicts, total_replays) = replay_handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .fold((0usize, 0usize), |acc, x| (acc.0 + x.0, acc.1 + x.1));
    assert_eq!(total_conflicts, num_devices);
    assert_eq!(total_replays, 0);

    // Next rollover: t = 52 (min_retained = 51) -> evicts all 10,000 expired epoch-50 buckets atomically,
    // AND attempting to replay any evicted epoch-50 note returns ExpiredEpochRejected!
    let evicted_at_52 = mesh.rollover_epoch(52, delta);
    assert_eq!(evicted_at_52, num_devices);
    assert_eq!(mesh.total_retained_nullifiers(), 0);
    assert!(matches!(
        mesh.commit_in_current_window(device_etas[0], [0xAA; 32], "b-rollover", 50, None),
        Err(RegistryError::ExpiredEpochRejected { .. })
    ));

    // Verify strictly bounded O(active window) memory over 1,000 epoch rotations (K = 32 notes/epoch)
    let mut leak_reg = NullifierRegistry::new("gate2-1000-rotations", shard_keys(8, 40)).unwrap();
    let notes_per_epoch = 32usize;
    let active_window_max = ((delta as usize) * 2 + 1) * notes_per_epoch; // 3 * 32 = 96
    let mut peak_retained = 0usize;
    for ep in 0..1_000u64 {
        let win = EpochWindow { active_epoch: ep, delta };
        leak_reg.advance_epoch(ep, delta);
        for k in 0..notes_per_epoch {
            let eta = rng.next_32();
            leak_reg
                .commit_in_window(eta, [k as u8; 32], "b-rot", ep, &win, None)
                .unwrap();
        }
        peak_retained = peak_retained.max(leak_reg.total_retained_nullifiers());
    }
    assert!(
        peak_retained <= active_window_max,
        "retained nullifiers ({peak_retained}) exceeded O(active window) bound ({active_window_max})"
    );
}

#[test]
fn gate3_split_brain_10_edges_gossip_crl_bloom_and_rogue_poisoning() {
    let mut rng = SplitMix64(SEED ^ 0x03);
    let num_edges = 10usize;
    let edge_keys: Vec<SigningKey> = (0..num_edges)
        .map(|i| SigningKey::from_bytes(&[0x60 + i as u8; 32]))
        .collect();
    let mut trusted_peers = BTreeMap::new();
    for (i, sk) in edge_keys.iter().enumerate() {
        trusted_peers.insert(format!("edge-{i}"), sk.verifying_key());
    }

    // Asymmetric clock drift across +/- 950 ms inside Delta = 1 epoch
    let drifts_ms: [i64; 10] = [-950, -600, -250, -50, 0, 120, 340, 620, 810, 950];
    let mut nodes: Vec<EdgeVerifierNode> = (0..num_edges)
        .map(|i| {
            EdgeVerifierNode::new(
                format!("edge-{i}"),
                edge_keys[i].clone(),
                drifts_ms[i],
                shard_keys(4, 70 + i as u8),
                trusted_peers.clone(),
            )
            .unwrap()
        })
        .collect();

    let win = EpochWindow { active_epoch: 10, delta: 1 };
    let c0_compromised = rng.next_32();
    let eta_double = rng.next_32();
    let base_ms = 1_765_000_000_000u64;

    // Air-gapped Partition A (edge-0) and Partition B (edge-7) both accept conflicting spends of eta_double under c0_compromised
    nodes[0]
        .accept_local_offline_spend(c0_compromised, "b-c0", 10, &win, eta_double, [0xA1; 32], base_ms)
        .unwrap();
    nodes[7]
        .accept_local_offline_spend(c0_compromised, "b-c0", 10, &win, eta_double, [0xB2; 32], base_ms)
        .unwrap();

    // Honest distinct offline spends across the remaining 8 edge nodes
    let c0_clean = rng.next_32();
    for (idx, node) in nodes.iter_mut().enumerate() {
        if idx != 0 && idx != 7 {
            let eta_ok = rng.next_32();
            node.accept_local_offline_spend(c0_clean, "b-clean", 10, &win, eta_ok, [0xC0 + idx as u8; 32], base_ms)
                .unwrap();
        }
    }

    // Rogue edge attacker attempts gossip poisoning with (1) unsigned/forged sig and (2) unknown peer
    let honest_note_to_dos = rng.next_32();
    let rogue_sk = SigningKey::from_bytes(&[0xEE; 32]);
    let forged_obs = EdgeSpendObservation {
        edge_id: "edge-0".to_string(),
        root_commitment_c0: c0_clean,
        batch_id: "b-clean".to_string(),
        epoch: 10,
        eta: honest_note_to_dos,
        tx_digest: [0xDE; 32],
        observed_at_ms: base_ms,
    };
    let forged_sig_batch = SignedEdgeGossipBatch::sign("edge-0", 1, vec![forged_obs.clone()], &rogue_sk);
    let unknown_peer_batch = SignedEdgeGossipBatch::sign("edge-rogue", 1, vec![forged_obs], &rogue_sk);
    assert!(nodes[1].ingest_signed_gossip(&forged_sig_batch, base_ms).is_err());
    assert!(nodes[1].ingest_signed_gossip(&unknown_peer_batch, base_ms).is_err());
    // Honest node was zero-polluted:
    assert_eq!(nodes[1].registry.commit_count(&honest_note_to_dos), 0);
    assert!(!nodes[1].revocation_filter.is_commitment_revoked(&c0_clean));

    // Reconnect all 10 partitioned edges & measure double-spend detection window
    let reconnect_start = Instant::now();
    let exports: Vec<SignedEdgeGossipBatch> = nodes.iter().enumerate().map(|(i, n)| n.export_signed_gossip(i as u64)).collect();

    let mut forward_detected = 0usize;
    for (i, node) in nodes.iter_mut().enumerate() {
        for (j, batch) in exports.iter().enumerate() {
            if i != j {
                let rep = node.ingest_signed_gossip(batch, base_ms + 500).unwrap();
                forward_detected += rep.newly_detected_double_spends;
            }
        }
    }
    let detection_elapsed_ms = reconnect_start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(forward_detected, num_edges); // Every single one of the 10 edges detects the conflict

    // Reverse gossip arrival order on a fresh edge node also converges to the exact CRDT digest!
    let mut reverse_node = EdgeVerifierNode::new(
        "edge-reverse-observer",
        SigningKey::from_bytes(&[0x7F; 32]),
        0,
        shard_keys(4, 90),
        trusted_peers,
    )
    .unwrap();
    for batch in exports.iter().rev() {
        reverse_node.ingest_signed_gossip(batch, base_ms + 500).unwrap();
    }
    let canonical0 = nodes[0].canonical_state_digest();
    for (i, n) in nodes.iter().enumerate() {
        assert_eq!(n.canonical_state_digest(), canonical0, "edge-{i} failed CRDT convergence");
        assert!(n.revocation_filter.is_commitment_revoked(&c0_compromised));
        assert!(n.revocation_filter.bloom_might_contain_c0(&c0_compromised));
        assert!(!n.revocation_filter.is_commitment_revoked(&c0_clean));
    }
    assert_eq!(reverse_node.canonical_state_digest(), canonical0);
    let max_detection_ms = if cfg!(debug_assertions) { 5000.0 } else { 500.0 };
    assert!(
        detection_elapsed_ms < max_detection_ms,
        "double-spend gossip convergence exceeded {max_detection_ms}ms: {detection_elapsed_ms:.2}ms"
    );

    // Any subsequent spend against flagged c0_compromised is immediately blocked!
    let err = nodes[3]
        .accept_local_offline_spend(c0_compromised, "b-c0", 10, &win, rng.next_32(), [0xEF; 32], base_ms + 600)
        .unwrap_err();
    assert!(matches!(err, RegistryError::BatchRevoked { .. }));
}
