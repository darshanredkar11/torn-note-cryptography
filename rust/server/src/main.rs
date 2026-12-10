use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use torn_note_adapter::service::{TornNoteAdapter, TornNoteAdapterConfig};
use torn_note_mesh::discovery::PeerDescriptor;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_trust_log::pqc::{HybridKeypair, SignatureSuite};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::RevocationView;
use torn_note_vc_envelope::klein_manifold::{ConstantTimeTwistPadder, KleinBottleStateMachine};
use torn_note_server::{serve_proxy, TenantContext, TornNoteServer};

fn seeded_32(tag: &[u8]) -> [u8; 32] {
    *blake3::hash(tag).as_bytes()
}

fn main() {
    let bind_addr = std::env::var("TORN_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let admin_token = std::env::var("TORN_ADMIN_TOKEN")
        .unwrap_or_else(|_| "torn-admin-dev-token-change-in-prod".to_string());
    let rp_secret = std::env::var("TORN_RP_SECRET")
        .unwrap_or_else(|_| "torn-rp-dev-secret-change-in-prod".to_string());
    let window_delta: u64 = std::env::var("TORN_WINDOW_DELTA")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);

    let root_kp = HybridKeypair::from_seed(seeded_32(b"TORN-SERVER/root"));
    let log_kp = HybridKeypair::from_seed(seeded_32(b"TORN-SERVER/log"));
    let root_ed_pk = root_kp.ed25519.verifying_key().to_bytes();
    let log_ed_pk = log_kp.ed25519.verifying_key().to_bytes();
    let node_pk = SigningKey::from_bytes(&seeded_32(b"TORN-SERVER/node"))
        .verifying_key()
        .to_bytes();
    let local_peer = PeerDescriptor::new(node_pk, format!("http://{bind_addr}"));

    let witnesses: Vec<Witness> = (0..4u8)
        .map(|i| {
            Witness::new(
                format!("witness-{i}"),
                SigningKey::from_bytes(&seeded_32(&[b'W', i])),
            )
        })
        .collect();
    let witness_infos = witnesses.iter().map(Witness::info).collect();
    let witness_policy = WitnessPolicy {
        witnesses: witness_infos,
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 86_400_000,
    };

    let shard_keys: Vec<SigningKey> = (0..8u8)
        .map(|i| SigningKey::from_bytes(&seeded_32(&[b'S', i])))
        .collect();
    let registry = NullifierRegistry::new("server-default", shard_keys).expect("shards");
    let log_origin = "https://tlog.tornnote.local/v1";
    let trust_log = TrustLog::new(
        log_origin,
        log_kp.ed25519.clone(),
        root_ed_pk,
        witness_policy.clone(),
    )
    .expect("trust log");
    let k_trap = seeded_32(b"TORN-SERVER/ktrap-v1");
    let reporter_sk = SigningKey::from_bytes(&seeded_32(b"TORN-SERVER/reporter"));

    let pq_pk = root_kp.pq.public_key();
    let mut pq_pk_bytes = Vec::with_capacity(64);
    pq_pk_bytes.extend_from_slice(&pq_pk.pk_seed);
    pq_pk_bytes.extend_from_slice(&pq_pk.root);

    let config = TornNoteAdapterConfig {
        trusted_root_pk: root_ed_pk,
        trusted_log_pk: log_ed_pk,
        trusted_log_origin: log_origin.to_string(),
        witness_policy,
        revocation_view: RevocationView::default(),
        epoch_window: EpochWindow {
            active_epoch: 1,
            delta: window_delta,
        },
        rp_introspect_secret: rp_secret,
        challenge_secret: seeded_32(b"TORN-SERVER/challenge"),
        legacy_ed25519_pk: root_ed_pk,
        mldsa65_pk_bytes: pq_pk_bytes.clone(),
        mldsa44_pk_bytes: pq_pk_bytes,
    };
    assert_eq!(SignatureSuite::HybridPq as u8, SignatureSuite::HybridPq as u8);

    let klein = KleinBottleStateMachine::new(
        k_trap,
        reporter_sk.clone(),
        ConstantTimeTwistPadder::disabled(),
    );
    let adapter = TornNoteAdapter::new(klein, config, registry, trust_log, witnesses);
    let tenant = TenantContext::new(
        "default",
        adapter,
        "kid-v1",
        k_trap,
        reporter_sk,
        ConstantTimeTwistPadder::disabled(),
        true,
    );

    let mut server = TornNoteServer::new(local_peer, admin_token, "default");
    server.insert_tenant(tenant);

    let listener = TcpListener::bind(&bind_addr).expect("bind torn-note-server");
    eprintln!("torn-note-server v{} listening on http://{}", env!("CARGO_PKG_VERSION"), bind_addr);
    serve_proxy(listener, Arc::new(Mutex::new(server)), 1_765_000_000_000)
        .expect("serve torn-note-server");
}
