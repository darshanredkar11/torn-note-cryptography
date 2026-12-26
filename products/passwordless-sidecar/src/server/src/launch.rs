//! Assembles a ready-to-serve single-tenant server from its configuration.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{SigningKey, VerifyingKey};
use torn_note_adapter::pq::PqSigningKey;
use torn_note_adapter::service::{TornNoteAdapter, TornNoteAdapterConfig};
use torn_note_mesh::discovery::PeerDescriptor;
use torn_note_nullifier_registry::epoch::{EpochWindow, HardwareCounterEpochGate};
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_trust_log::pqc::HybridKeypair;
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::RevocationView;
use torn_note_vc_envelope::klein_manifold::{ConstantTimeTwistPadder, KleinBottleStateMachine};
use crate::bootstrap::{derive_subkey, load_node_key, ServerBootstrapSecrets};
use crate::http_server::{hydrate_server_from_mesh, TornNoteServer};
use crate::mesh_transport::{discover_mesh_peers, MeshIdentity};
use crate::tenant::TenantContext;

/// Allowance inside the response floor for asking peers to claim a note.
const CLAIM_ROUND_TRIP: Duration = Duration::from_millis(10);
/// How often a ready node refreshes its peer list and catches up on anything it missed.
const MESH_REFRESH: Duration = Duration::from_secs(10);

/// Build the server for `bind_addr` and start its background peer sync, if it has peers.
/// Embedders can call [`TornNoteServer::handle_http_request`] directly instead of serving it.
pub fn launch_server(secrets: &ServerBootstrapSecrets, bind_addr: &str) -> Arc<TornNoteServer> {
    let window_delta: u64 = std::env::var("TORN_WINDOW_DELTA")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);

    let root_kp = HybridKeypair::from_seed(derive_subkey(&secrets.master_seed, b"TORN-SERVER/root/v1"));
    let log_kp = HybridKeypair::from_seed(derive_subkey(&secrets.master_seed, b"TORN-SERVER/log/v1"));
    let root_ed_pk = root_kp.ed25519.verifying_key().to_bytes();
    let log_ed_pk = log_kp.ed25519.verifying_key().to_bytes();
    let node_key = load_node_key(secrets).expect("this node's own key");
    let node_pk = node_key.verifying_key().to_bytes();
    let members: BTreeSet<[u8; 32]> = secrets.mesh_node_keys.iter().copied().collect();
    if !members.is_empty() && !members.contains(&node_pk) {
        eprintln!("WARNING: this node's key is not in TORN_MESH_NODE_KEYS, so its peers will refuse it");
    }
    let local_peer = PeerDescriptor::new(node_pk, format!("http://{bind_addr}"));

    let log_origin = "https://tlog.tornnote.local/v1";
    let witnesses: Vec<Witness> = (0..4u8)
        .map(|i| {
            let mut w = Witness::new(
                format!("witness-{i}"),
                SigningKey::from_bytes(&derive_subkey(&secrets.master_seed, &[b'W', i])),
            );
            w.register_log(log_origin, log_ed_pk);
            w
        })
        .collect();
    let witness_infos = witnesses.iter().map(Witness::info).collect();
    let witness_policy = WitnessPolicy {
        witnesses: witness_infos,
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: secrets.enrollment_ttl.as_millis() as u64,
    };

    let registry = if let Some(ref wal_dir) = secrets.wal_dir {
        let shard_kps: Vec<HybridKeypair> = (0..8u8)
            .map(|i| HybridKeypair::from_seed(derive_subkey(&secrets.master_seed, &[b'S', i])))
            .collect();
        NullifierRegistry::open_with_wal_dir(wal_dir.join("default"), "server-default", shard_kps)
            .expect("wal shards")
    } else {
        let shard_keys: Vec<SigningKey> = (0..8u8)
            .map(|i| SigningKey::from_bytes(&derive_subkey(&secrets.master_seed, &[b'S', i])))
            .collect();
        NullifierRegistry::new("server-default", shard_keys).expect("shards")
    };
    let active_epoch = registry.max_recovered_epoch().unwrap_or(1).max(1);

    let trust_log = TrustLog::new(
        log_origin,
        log_kp.ed25519.clone(),
        root_ed_pk,
        witness_policy.clone(),
    )
    .expect("trust log");
    let k_trap = secrets.k_trap;
    let reporter_sk = SigningKey::from_bytes(&derive_subkey(
        &secrets.master_seed,
        b"TORN-SERVER/reporter/v1",
    ));

    // Timing is equalised per response by the server (see `with_response_floor`), after the tenant
    // lock is released, so it also covers the majority claim and never blocks other logins.
    let padder = ConstantTimeTwistPadder::disabled();
    let pq_root = PqSigningKey::from_seed(derive_subkey(&secrets.master_seed, b"TORN-SERVER/pq-root/v1"));
    let config = TornNoteAdapterConfig {
        trusted_root_pk: root_ed_pk,
        trusted_log_pk: log_ed_pk,
        trusted_log_origin: log_origin.to_string(),
        witness_policy,
        revocation_view: RevocationView::default(),
        epoch_window: EpochWindow {
            active_epoch,
            delta: window_delta,
        },
        rp_introspect_secret: secrets.rp_secret.clone(),
        challenge_secret: secrets.challenge_secret,
        legacy_ed25519_pk: root_ed_pk,
        mldsa65_pk_bytes: pq_root.public_key_bytes(),
        mldsa44_pk_bytes: Vec::new(),
    };

    let hw_gate_vk =
        VerifyingKey::from_bytes(&secrets.hw_gate_pk).expect("valid TORN_HW_GATE_PK_HEX");
    let klein = KleinBottleStateMachine::new(
        k_trap,
        reporter_sk.clone(),
        padder.clone(),
    );
    let adapter = TornNoteAdapter::new(klein, config, registry, trust_log, witnesses)
        .with_hw_epoch_gate(HardwareCounterEpochGate::new(hw_gate_vk, active_epoch));

    let has_mesh_discovery =
        !secrets.mesh_peers.is_empty() || secrets.mesh_headless_srv.is_some();
    let discovered_peers = discover_mesh_peers(
        &secrets.mesh_peers,
        secrets.mesh_headless_srv.as_deref(),
        None,
    );
    let bootstrap_ready = !has_mesh_discovery;

    let tenant = TenantContext::new(
        "default",
        adapter,
        "kid-v1",
        k_trap,
        reporter_sk,
        padder,
        bootstrap_ready,
    )
    .with_root_signing_key(root_kp.ed25519)
    .with_pq_root_signing_key(pq_root);
    let tenant = match &secrets.wal_dir {
        Some(dir) => tenant
            .with_revocation_file(&dir.join("default").join("revocations.log"))
            .expect("open the list of revoked devices"),
        None => tenant,
    };

    let response_floor = if secrets.disable_padder {
        Duration::ZERO
    } else {
        // Twice the slowest calibration run leaves room for the ML-DSA checks and scheduling noise.
        let verify = Duration::from_nanos(
            KleinBottleStateMachine::calibrated_padder().target_floor_ns.saturating_mul(2),
        );
        let claim_round_trip = if has_mesh_discovery { CLAIM_ROUND_TRIP } else { Duration::ZERO };
        verify.max(Duration::from_micros(secrets.padder_floor_us)) + claim_round_trip
    };
    let mut server = TornNoteServer::new(local_peer, secrets.admin_token.clone(), "default")
        .with_mesh_identity(MeshIdentity::new(secrets.mesh_auth_key, node_key, members))
        .with_mesh_peers(discovered_peers)
        .with_max_concurrent_requests(secrets.max_concurrent_requests)
        .with_response_floor(response_floor)
        .with_enrollment_ttl(secrets.enrollment_ttl);
    if let Some(nodes) = secrets.cluster_size {
        server = server.with_cluster_size(nodes);
    }
    server.insert_tenant(tenant);

    let shared = Arc::new(server);

    if has_mesh_discovery {
        let hydrate_srv = Arc::clone(&shared);
        let static_peers = secrets.mesh_peers.clone();
        let headless_srv = secrets.mesh_headless_srv.clone();
        std::thread::spawn(move || loop {
            let refreshed = discover_mesh_peers(&static_peers, headless_srv.as_deref(), None);
            if !refreshed.is_empty() {
                hydrate_srv.set_mesh_peers(refreshed);
            }
            let _ = hydrate_server_from_mesh(&hydrate_srv, "default");
            std::thread::sleep(if hydrate_srv.is_cluster_ready() {
                MESH_REFRESH
            } else {
                Duration::from_millis(250)
            });
        });
    }
    shared
}
