use std::time::Instant;

use ed25519_dalek::SigningKey;
use torn_note_adapter::codec::{b64url_encode, encode_form_urlencoded};
use torn_note_adapter::http::HttpRequest;
use torn_note_adapter::service::{
    ChallengeResponse, TornNoteAdapter, TornNoteAdapterConfig, GRANT_TYPE_TOKEN_EXCHANGE,
    SUBJECT_TOKEN_TYPE_COSE_VP,
};
use torn_note_mesh::discovery::PeerDescriptor;
use torn_note_mesh::node::MeshNode;
use torn_note_mesh::psi::reconcile_epoch;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_server::{TenantContext, TornNoteServer};
use torn_note_vc_envelope::klein_manifold::{ConstantTimeTwistPadder, KleinBottleStateMachine};
use torn_note_vc_envelope::cose_vcdm::RevocationView;
use torn_note_trust_log::witness::WitnessPolicy;
use torn_note_trust_log::service::TrustLog;

const SEED: u64 = 0x544F_524E_0000_0006;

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

fn sk_seed(b: &[u8]) -> SigningKey {
    SigningKey::from_bytes(blake3::hash(b).as_bytes())
}

fn make_registry(id: &str) -> NullifierRegistry {
    let shard_keys: Vec<SigningKey> = (0..8u8).map(|i| sk_seed(&[b'B', i])).collect();
    NullifierRegistry::new(id, shard_keys).expect("shards")
}

fn build_server_node(id: &str, ready: bool) -> TornNoteServer {
    let origin = "torn-note.bench/v060".to_string();
    let root_sk = sk_seed(b"bench-root");
    let root_pk = root_sk.verifying_key().to_bytes();
    let log_sk = sk_seed(b"bench-log");
    let log_pk = log_sk.verifying_key().to_bytes();
    let witnesses: Vec<torn_note_trust_log::witness::Witness> = (0..4u8)
        .map(|i| {
            let mut w = torn_note_trust_log::witness::Witness::new(
                format!("bw-{i}"),
                sk_seed(&[b'W', i]),
            );
            w.register_log(&origin, log_pk);
            w
        })
        .collect();
    let policy = WitnessPolicy {
        witnesses: witnesses.iter().map(|w| w.info()).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 600_000,
    };
    let log = TrustLog::new(&origin, log_sk, root_pk, policy.clone()).expect("log");
    let k_trap = [0xAAu8; 32];
    let rep_sk = sk_seed(b"bench-rep");
    let adapter = TornNoteAdapter::new(
        KleinBottleStateMachine::new(k_trap, rep_sk.clone(), ConstantTimeTwistPadder::disabled()),
        TornNoteAdapterConfig {
            trusted_root_pk: root_pk,
            trusted_log_pk: log_pk,
            trusted_log_origin: origin,
            witness_policy: policy,
            revocation_view: RevocationView::default(),
            epoch_window: EpochWindow {
                active_epoch: 1,
                delta: 1,
            },
            rp_introspect_secret: "bench-rp".to_string(),
            challenge_secret: [0x11u8; 32],
            legacy_ed25519_pk: [0x22u8; 32],
            mldsa65_pk_bytes: vec![0x65u8; 1952],
            mldsa44_pk_bytes: vec![0x44u8; 1312],
        },
        make_registry(id),
        log,
        witnesses,
    );
    let tenant = TenantContext::new(
        "bench",
        adapter,
        "kid-v1",
        k_trap,
        rep_sk,
        ConstantTimeTwistPadder::disabled(),
        ready,
    );
    let srv = TornNoteServer::new(
        PeerDescriptor::new(sk_seed(id.as_bytes()).verifying_key().to_bytes(), "http://127.0.0.1"),
        "bench-admin",
        "bench",
    );
    srv.insert_tenant(tenant);
    srv
}

fn main() {
    println!("=== Torn Note v0.6.0 Entangled Mesh & Server Benchmark (SEED=0x{:016X}) ===", SEED);
    let mut rng = SplitMix64(SEED);
    let win = EpochWindow {
        active_epoch: 10,
        delta: 1,
    };

    // 1. 1,000-entry 1-RTT Mesh Reconciliation & Zero-Byte Identical Psi Check
    let mut node_a = MeshNode::new_bootstrap(
        PeerDescriptor::new([0x01u8; 32], "http://node-a:8080"),
        win,
        make_registry("adm-a"),
        make_registry("state-a"),
    );
    let mut node_b = MeshNode::new_bootstrap(
        PeerDescriptor::new([0x02u8; 32], "http://node-b:8080"),
        win,
        make_registry("adm-b"),
        make_registry("state-b"),
    );

    for i in 0..1000 {
        let eta = rng.next_32();
        let tx = rng.next_32();
        if i % 2 == 0 {
            node_a.record_spend_if_ready(eta, tx, "bench-batch", 10, None).unwrap();
        } else {
            node_b.record_spend_if_ready(eta, tx, "bench-batch", 10, None).unwrap();
        }
    }

    let t_reconcile = Instant::now();
    let sync_diff = reconcile_epoch(&mut node_a, &mut node_b, 10).unwrap();
    let reconcile_us = t_reconcile.elapsed().as_secs_f64() * 1_000_000.0;
    assert_eq!(node_a.psi(10), node_b.psi(10));

    let t_same = Instant::now();
    let iters_same = 500usize;
    let mut same_bytes = 0usize;
    for _ in 0..iters_same {
        let s = reconcile_epoch(&mut node_a, &mut node_b, 10).unwrap();
        same_bytes += s.bytes_transferred;
    }
    let same_us = (t_same.elapsed().as_secs_f64() * 1_000_000.0) / iters_same as f64;
    assert_eq!(same_bytes, 0);

    println!(
        "mesh_sync_identical_psi | transfers={} B | avg_latency={:.2} us",
        same_bytes, same_us
    );
    println!(
        "mesh_sync_1000_delta_1rtt | converged=true | wire_bytes={} B | latency={:.3} ms",
        sync_diff.bytes_transferred,
        reconcile_us / 1000.0
    );

    // 2. Cold Replica 1-RTT /readyz Hydration over active window [9..=11] with 1,500 active entries
    let mut cold = MeshNode::new_unhydrated(
        PeerDescriptor::new([0x03u8; 32], "http://node-c:8080"),
        win,
        make_registry("adm-c"),
        make_registry("state-c"),
    );
    for _ in 0..500 {
        node_a.record_spend_if_ready(rng.next_32(), rng.next_32(), "b-9", 9, None).unwrap();
    }
    let t_hydrate = Instant::now();
    let report = cold.hydrate_from_peer(&mut node_a).unwrap();
    let hydrate_ms = t_hydrate.elapsed().as_secs_f64() * 1000.0;
    assert!(cold.is_ready());
    println!(
        "cold_replica_1rtt_hydration | epochs={} | wire_bytes={} B | latency={:.3} ms",
        report.active_epochs_synced.len(),
        report.total_bytes_transferred,
        hydrate_ms
    );

    // 3. TornNoteServer multi-tenant HTTP /v1/oauth/token shadow throughput & /readyz + /metrics
    let srv = build_server_node("perf-srv", true);
    let mut hdrs = std::collections::BTreeMap::new();
    hdrs.insert("x-tenant-id".to_string(), "bench".to_string());
    hdrs.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    let ch_raw = srv.handle_http_request(
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/auth/challenge".to_string(),
            query: String::new(),
            headers: {
                let mut m = hdrs.clone();
                m.insert("content-type".to_string(), "application/json".to_string());
                m
            },
            body: br#"{"aud":"https://bench.example","channel_binding":"1111111111111111111111111111111111111111111111111111111111111111"}"#.to_vec(),
        },
        1_795_000_000_000,
    );
    let ch: ChallengeResponse = serde_json::from_slice(&ch_raw.body).unwrap();
    let fake_body = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &b64url_encode(&[0xDEu8; 512])),
        ("audience", "https://bench.example"),
        ("nonce", &ch.nonce),
        (
            "channel_binding",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
    ])
    .into_bytes();

    let n_reqs = 5_000usize;
    let t_http = Instant::now();
    for i in 0..n_reqs {
        let resp = srv.handle_http_request(
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/token".to_string(),
                query: String::new(),
                headers: hdrs.clone(),
                body: fake_body.clone(),
            },
            1_795_000_000_100 + i as u64,
        );
        assert_eq!(resp.status, 200);
    }
    let http_secs = t_http.elapsed().as_secs_f64();
    let req_per_sec = n_reqs as f64 / http_secs;

    let mut metrics_hdrs = std::collections::BTreeMap::new();
    metrics_hdrs.insert("authorization".to_string(), "Bearer bench-admin".to_string());
    let metrics_len = srv
        .handle_http_request(
            &HttpRequest {
                method: "GET".to_string(),
                path: "/metrics".to_string(),
                query: String::new(),
                headers: metrics_hdrs,
                body: Vec::new(),
            },
            1_795_000_010_000,
        )
        .body
        .len();

    println!(
        "server_klein_shadow_absorb | requests={} | throughput={:.0} req/s | total_time={:.3} ms | metrics_bytes={}",
        n_reqs,
        req_per_sec,
        http_secs * 1000.0,
        metrics_len
    );
}
