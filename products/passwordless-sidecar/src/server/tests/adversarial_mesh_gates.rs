use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use ed25519_dalek::SigningKey;
use torn_note_adapter::codec::{
    b64url_encode, derive_oidc_login_action_digest, encode_form_urlencoded,
};
use torn_note_adapter::http::HttpRequest;
use torn_note_adapter::jwks::{MLDSA44_PUBLIC_KEY_BYTES, MLDSA65_PUBLIC_KEY_BYTES};
use torn_note_adapter::service::{
    ChallengeResponse, IntrospectResponse, TokenExchangeResponse, TornNoteAdapter,
    TornNoteAdapterConfig, GRANT_TYPE_TOKEN_EXCHANGE, SUBJECT_TOKEN_TYPE_COSE_VP,
};
use torn_note_mesh::discovery::{xor_distance, PeerDescriptor};
use torn_note_mesh::node::{MeshError, MeshNode};
use torn_note_mesh::psi::reconcile_epoch;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::surgical_decoy::{LeafAddress, SINGLE_PASS_TTL};
use torn_note_server::{
    load_bootstrap_secrets_from, parse_bootstrap_mode, serve_proxy, serve_proxy_with_clock,
    BootstrapError, BootstrapMode, TenantContext, TornNoteServer,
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

const SEED: u64 = 0x544F_524E_0000_0006;
const ADMIN_TOKEN: &str = "sre-admin-secret-v060";
const RP_SECRET: &str = "rp-secret-v060";
const NOW_MS: u64 = 1_795_000_000_000;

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

fn sk_seed(s: &[u8]) -> SigningKey {
    SigningKey::from_bytes(blake3::hash(s).as_bytes())
}

struct TenantFixture {
    holder_sk: SigningKey,
    del_vc: Vec<u8>,
    batch_vc: Vec<u8>,
    batch_id: String,
    c0: [u8; 32],
    s0: [KoalaBear; 8],
    aud: String,
    cb: [u8; 32],
    ctx: TenantContext,
}

fn build_tenant_fixture(
    tenant_id: &str,
    aud: &str,
    bootstrap_ready: bool,
    k_trap: [u8; 32],
    seed_salt: u8,
) -> TenantFixture {
    let origin = format!("torn-note.v060/{tenant_id}");
    let root_sk = sk_seed(&[b'R', seed_salt]);
    let root_pk = root_sk.verifying_key().to_bytes();
    let log_sk = sk_seed(&[b'L', seed_salt]);
    let log_pk = log_sk.verifying_key().to_bytes();
    let del_sk = sk_seed(&[b'D', seed_salt]);
    let holder_sk = sk_seed(&[b'H', seed_salt]);

    let mut witnesses: Vec<Witness> = (0..4u8)
        .map(|i| {
            let mut w = Witness::new(
                format!("{tenant_id}-w{i}"),
                sk_seed(&[b'W', seed_salt, i]),
            );
            w.register_log(&origin, log_pk);
            w
        })
        .collect();
    let policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 600_000,
    };
    let mut log = TrustLog::new(&origin, log_sk, root_pk, policy.clone()).expect("trust log");

    let s0: [KoalaBear; 8] =
        core::array::from_fn(|i| KoalaBear::new(500 + seed_salt as u32 * 16 + i as u32));
    let cb = [0x33u8 ^ seed_salt; 32];
    let aud_dig = aud_context_digest(aud);
    let (c0, _) = derive_channel_nullifier_bytes(
        &s0,
        1,
        1,
        365,
        64,
        &aud_dig,
        &nonce_context_digest("init"),
        &cb,
    );

    let batch_id = format!("{tenant_id}-batch-1");
    let cert_id = format!("{tenant_id}-cert-1");
    let del_id = format!("{tenant_id}-del-1");
    let cert = DelegationCert::sign(
        &root_sk,
        &del_id,
        del_sk.verifying_key().to_bytes(),
        64,
        16,
        "oidc:passwordless",
        NOW_MS + 3_600_000,
        1,
    );
    let batch = BatchManifest::sign(&del_sk, &del_id, &batch_id, 0, 64, c0);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let del_entry = log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, NOW_MS)
        .expect("append del");
    let batch_entry = log
        .append_with_witnesses(TrustLogEvent::Batch(batch), &mut wrefs, NOW_MS + 1)
        .expect("append batch");
    let del_receipt = log
        .receipt_for_index(del_entry.leaf_index)
        .expect("del receipt");
    drop(wrefs);

    let del_vc = issue_delegation_vc(
        &root_sk,
        NOW_MS,
        NOW_MS + 3_600_000,
        DelegationSubjectClaims {
            cert_id: cert_id.clone(),
            delegate_id: del_id.clone(),
            delegate_pk: cert.delegate_pk,
            max_note_count: 64,
            max_batches: 16,
            scope: cert.asset_scope,
            revocation_epoch: 1,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.clone(),
            receipt_cbor: del_receipt,
            statement_bytes: del_entry.statement_bytes,
        }],
    )
    .expect("del vc");

    let batch_vc = issue_batch_manifest_vc(
        &del_sk,
        NOW_MS,
        NOW_MS + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: batch_id.clone(),
            batch_seq: 0,
            merkle_root: c0,
            note_count: 64,
            delegation_cert_id: cert_id,
            delegate_id: del_id,
            holder_pk: Some(holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.clone(),
            receipt_cbor: batch_entry.receipt_cbor,
            statement_bytes: batch_entry.statement_bytes,
        }],
    )
    .expect("batch vc");

    let rev_view = RevocationView::from_trust_log(&log, 1).expect("rev view");
    // Deterministic shard signing keys shared conceptually across mesh nodes in the same cluster:
    let shard_keys: Vec<SigningKey> = (0..4u8).map(|i| sk_seed(&[b'S', i])).collect();
    let reg = NullifierRegistry::new(format!("{tenant_id}-reg"), shard_keys).expect("reg");
    let reporter_sk = sk_seed(&[b'P', seed_salt]);
    let klein = KleinBottleStateMachine::new(
        k_trap,
        reporter_sk.clone(),
        ConstantTimeTwistPadder::disabled(),
    )
    .with_neck_threshold(4);

    let adapter = TornNoteAdapter::new(
        klein,
        TornNoteAdapterConfig {
            trusted_root_pk: root_pk,
            trusted_log_pk: log_pk,
            trusted_log_origin: origin,
            witness_policy: policy,
            revocation_view: rev_view,
            epoch_window: EpochWindow {
                active_epoch: 1,
                delta: 1,
            },
            rp_introspect_secret: RP_SECRET.to_string(),
            challenge_secret: *blake3::hash(&[b'C', seed_salt]).as_bytes(),
            legacy_ed25519_pk: sk_seed(&[b'J', seed_salt]).verifying_key().to_bytes(),
            mldsa65_pk_bytes: vec![0x65u8; MLDSA65_PUBLIC_KEY_BYTES],
            mldsa44_pk_bytes: vec![0x44u8; MLDSA44_PUBLIC_KEY_BYTES],
        },
        reg,
        log,
        witnesses,
    );

    let ctx = TenantContext::new(
        tenant_id,
        adapter,
        "kid-v1",
        k_trap,
        reporter_sk,
        ConstantTimeTwistPadder::disabled(),
        bootstrap_ready,
    );

    TenantFixture {
        holder_sk,
        del_vc,
        batch_vc,
        batch_id,
        c0,
        s0,
        aud: aud.to_string(),
        cb,
        ctx,
    }
}

fn mint_vp(fix: &TenantFixture, nonce: &str, note_j: u32) -> Vec<u8> {
    let aud_dig = aud_context_digest(&fix.aud);
    let nonce_dig = nonce_context_digest(nonce);
    let (_, eta) = derive_channel_nullifier_bytes(
        &fix.s0,
        1,
        note_j,
        365,
        64,
        &aud_dig,
        &nonce_dig,
        &fix.cb,
    );
    let proof: RatchetSpendProof = prove_ratchet_spend(
        &RatchetWitness {
            s0: fix.s0,
            note_j,
        },
        &RatchetPublicStatement {
            c0: fix.c0,
            epoch_t: 1,
            t_max: 365,
            max_k: 64,
            note_j,
            aud_digest: aud_dig,
            nonce_digest: nonce_dig,
            channel_binding: fix.cb,
            nullifier: eta,
        },
        OuterHash::Blake3,
    )
    .expect("prove ratchet");

    let mut spend_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof,
            epoch_t: 1,
            t_max: 365,
            max_k: 64,
            note_j,
        },
        &mut spend_cbor,
    )
    .expect("cbor");

    let base_action = derive_oidc_login_action_digest(&fix.aud, nonce, &fix.cb);
    issue_channel_bound_vp(
        &fix.holder_sk,
        nonce,
        &fix.aud,
        fix.cb,
        fix.del_vc.clone(),
        fix.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&base_action, &fix.aud, nonce, &fix.cb),
            batch_id: fix.batch_id.clone(),
            note_index: 0,
            merkle_proof: vec![],
            nullifier: eta,
            spend_proof: spend_cbor,
        },
    )
    .expect("issue vp")
}

fn make_cluster_registry(id: &str) -> NullifierRegistry {
    let shard_keys: Vec<SigningKey> = (0..4u8).map(|i| sk_seed(&[b'S', i])).collect();
    NullifierRegistry::new(id, shard_keys).expect("registry")
}

fn make_req(
    method: &str,
    path: &str,
    tenant: Option<&str>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
) -> HttpRequest {
    let mut headers = BTreeMap::new();
    if let Some(t) = tenant {
        headers.insert("x-tenant-id".to_string(), t.to_string());
    }
    if let Some(ct) = content_type {
        headers.insert("content-type".to_string(), ct.to_string());
    }
    for (k, v) in extra_headers {
        headers.insert(k.to_ascii_lowercase(), (*v).to_string());
    }
    HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        query: String::new(),
        headers,
        body,
    }
}

fn raw_tcp_http(addr: std::net::SocketAddr, raw: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect proxy");
    stream.write_all(raw.as_bytes()).expect("write");
    stream.flush().expect("flush");
    let mut buf = String::new();
    stream.read_to_string(&mut buf).expect("read");
    let (head, body) = buf.split_once("\r\n\r\n").unwrap_or((&buf, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

#[test]
fn gate_m1_mesh_psi_convergence_and_rogue_join_trap() {
    let mut rng = SplitMix64(SEED);
    let win = EpochWindow {
        active_epoch: 10,
        delta: 2,
    };

    // Build 5 mesh nodes with deterministic NodeIds.
    let mut nodes: Vec<MeshNode> = (0..5u8)
        .map(|i| {
            let pk = sk_seed(&[b'M', i]).verifying_key().to_bytes();
            let peer = PeerDescriptor::new(pk, format!("https://mesh-{i}.internal:8080"));
            MeshNode::new_bootstrap(
                peer,
                win,
                make_cluster_registry(&format!("adm-{i}")),
                make_cluster_registry(&format!("state-{i}")),
            )
        })
        .collect();

    // Verify XOR metric determinism and symmetry without a central master.
    let d01 = xor_distance(&nodes[0].local_peer.node_id, &nodes[1].local_peer.node_id);
    let d10 = xor_distance(&nodes[1].local_peer.node_id, &nodes[0].local_peer.node_id);
    assert_eq!(d01, d10);
    assert_eq!(
        xor_distance(&nodes[0].local_peer.node_id, &nodes[0].local_peer.node_id),
        [0u8; 32]
    );

    // Deterministic pool of 100 spends + 10 decoys generated from SEED.
    let events: Vec<([u8; 32], [u8; 32])> = (0..100)
        .map(|_| (rng.next_32(), rng.next_32()))
        .collect();
    let decoys: Vec<LeafAddress> = (0..10u64)
        .map(|idx| LeafAddress::derive("https://mesh.example", "/sync", 10, idx))
        .collect();

    // Inject spends & decoys in staggered disjoint partitions & opposite orders across Nodes 0..4!
    for (idx, (eta, tx)) in events.iter().enumerate() {
        let owner = idx % 5;
        nodes[owner]
            .record_spend_if_ready(*eta, *tx, "mesh-batch-1", 10, None)
            .expect("commit spend");
    }
    for (idx, addr) in decoys.iter().enumerate() {
        let owner = (4 - (idx % 5)) as usize;
        nodes[owner].decoy_table.decoy_leaf(*addr, 10);
    }

    // Also add reversed-order commitments directly to Node 4 vs Node 0 check via full ring sync:
    for _round in 0..2 {
        for i in 0..4 {
            let (left, right) = nodes.split_at_mut(i + 1);
            let a = &mut left[i];
            for b in right.iter_mut() {
                reconcile_epoch(a, b, 10).expect("reconcile");
            }
        }
    }

    let expected_psi = nodes[0].psi(10);
    for (idx, n) in nodes.iter().enumerate() {
        assert_eq!(
            n.psi(10),
            expected_psi,
            "node {idx} Psi_10 failed to converge cleanly"
        );
    }

    // When Psi_a == Psi_b, sync MUST transfer 0 bytes!
    let (left, right) = nodes.split_at_mut(1);
    let zero_sync = left[0].sync_epoch_with(&mut right[0], 10).expect("sync");
    assert!(zero_sync.fast_path_identical);
    assert_eq!(zero_sync.bytes_transferred, 0);

    // Single-pass Klein Bottle Node Admission test: valid admission succeeds; rogue admission traps to sigma = -1!
    let mut join_fix = build_tenant_fixture("mesh-adm", "torn-note-mesh/join", true, [0x7Au8; 32], 9);
    let vp_valid = mint_vp(&join_fix, "mesh-join-nonce-1", 1);
    let action_dig = derive_oidc_login_action_digest("torn-note-mesh/join", "mesh-join-nonce-1", &join_fix.cb);
    let zero = [0u8; 32];
    let join_peer = PeerDescriptor::new([0xAAu8; 32], "https://new-peer.internal:8080");
    let rogue_peer = PeerDescriptor::new([0xBBu8; 32], "https://rogue-peer.internal:8080");

    let klein = KleinBottleStateMachine::new(
        [0x7Au8; 32],
        sk_seed(b"adm-rep"),
        ConstantTimeTwistPadder::disabled(),
    );

    // 1. Rogue peer mutates 1 bit in VP bytes -> MUST trap to ShadowMinusOne & leak 0 real peers!
    let mut forged_vp = vp_valid.clone();
    let mid = forged_vp.len() / 2;
    forged_vp[mid] ^= 0x01;

    let rogue_res = nodes[0]
        .admit_peer_single_pass(
            &klein,
            rogue_peer.clone(),
            &forged_vp,
            KleinExpectedContext {
                expected_nonce: "mesh-join-nonce-1",
                expected_aud: "torn-note-mesh/join",
                expected_channel_binding: &join_fix.cb,
                base_action_digest: &action_dig,
                base_nullifier: &zero,
                epoch_check: None,
                trusted_root_pk: &join_fix.ctx.adapter.config.trusted_root_pk,
                trusted_log_pk: &join_fix.ctx.adapter.config.trusted_log_pk,
                trusted_log_origin: &join_fix.ctx.adapter.config.trusted_log_origin,
                witness_policy: &join_fix.ctx.adapter.config.witness_policy,
                revocation_view: &join_fix.ctx.adapter.config.revocation_view,
                now_ms: NOW_MS + 100,
                surgical_decoy: None,
            },
        )
        .expect("klein rogue join");
    assert!(!rogue_res.admitted);
    assert_eq!(rogue_res.orientation, Orientation::ShadowMinusOne);
    assert!(rogue_res.discovered_peers.is_empty(), "rogue join leaked topology!");
    assert!(!nodes[0].routing_table.contains(&rogue_peer.node_id));
    assert_eq!(nodes[0].admission_registry.total_retained_nullifiers(), 0);

    // 2. Valid peer joins with legitimate single-pass Torn Note.
    let valid_res = nodes[0]
        .admit_peer_single_pass(
            &klein,
            join_peer.clone(),
            &vp_valid,
            KleinExpectedContext {
                expected_nonce: "mesh-join-nonce-1",
                expected_aud: "torn-note-mesh/join",
                expected_channel_binding: &join_fix.cb,
                base_action_digest: &action_dig,
                base_nullifier: &zero,
                epoch_check: None,
                trusted_root_pk: &join_fix.ctx.adapter.config.trusted_root_pk,
                trusted_log_pk: &join_fix.ctx.adapter.config.trusted_log_pk,
                trusted_log_origin: &join_fix.ctx.adapter.config.trusted_log_origin,
                witness_policy: &join_fix.ctx.adapter.config.witness_policy,
                revocation_view: &join_fix.ctx.adapter.config.revocation_view,
                now_ms: NOW_MS + 100,
                surgical_decoy: None,
            },
        )
        .expect("klein valid join");
    assert!(valid_res.admitted);
    assert_eq!(valid_res.orientation, Orientation::RealPlusOne);
    assert!(nodes[0].routing_table.contains(&join_peer.node_id));
    assert!(!valid_res.discovered_peers.is_empty());
    // Ensure identical wire framing between valid & rogue join outputs.
    assert_eq!(
        rogue_res.transition_output.opaque_token_cbor.len(),
        valid_res.transition_output.opaque_token_cbor.len()
    );
    let _ = &mut join_fix;
}

#[test]
fn gate_m2_readiness_hydration_gate_and_stale_spend_prevention() {
    let mut fix_seed = build_tenant_fixture("acme", "https://idp.acme.example", true, [0xB1u8; 32], 1);
    let fix_replica = build_tenant_fixture("acme", "https://idp.acme.example", false, [0xB1u8; 32], 1);

    // Peer Seed spends a real Torn Note first.
    let ch_resp = fix_seed
        .ctx
        .adapter
        .issue_challenge_at(
            torn_note_adapter::service::ChallengeRequest {
                aud: fix_seed.aud.clone(),
                channel_binding: hex::encode(fix_seed.cb),
            },
            NOW_MS + 90,
        )
        .expect("challenge");
    let vp1 = mint_vp(&fix_seed, &ch_resp.nonce, 1);

    let srv_seed = TornNoteServer::new(
        PeerDescriptor::new([0x01u8; 32], "http://seed:8080"),
        ADMIN_TOKEN,
        "acme",
    );
    srv_seed.insert_tenant(fix_seed.ctx);

    let tok_body = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &b64url_encode(&vp1)),
        ("audience", &fix_seed.aud),
        ("nonce", &ch_resp.nonce),
        ("channel_binding", &hex::encode(fix_seed.cb)),
    ]);
    let r1 = srv_seed.handle_http_request(
        &make_req(
            "POST",
            "/v1/oauth/token",
            Some("acme"),
            Some("application/x-www-form-urlencoded"),
            &[],
            tok_body.into_bytes(),
        ),
        NOW_MS + 100,
    );
    assert_eq!(r1.status, 200);
    assert_eq!(srv_seed.with_tenant("acme", |t| t.transitions_real), 1);

    // Boot unhydrated Replica -> /readyz MUST return 503 BEFORE hydration, and MeshNode spend must fail!
    let srv_replica = TornNoteServer::new(
        PeerDescriptor::new([0x02u8; 32], "http://replica:8080"),
        ADMIN_TOKEN,
        "acme",
    );
    srv_replica.insert_tenant(fix_replica.ctx);

    let ready_before = srv_replica.handle_http_request(
        &make_req("GET", "/readyz", None, None, &[], vec![]),
        NOW_MS + 110,
    );
    assert_eq!(ready_before.status, 503, "/readyz must return 503 before hydration");

    let blocked_spend = srv_replica.handle_http_request(
        &make_req(
            "POST",
            "/v1/oauth/token",
            Some("acme"),
            Some("application/x-www-form-urlencoded"),
            &[],
            b"grant_type=urn:ietf:params:oauth:grant-type:token-exchange".to_vec(),
        ),
        NOW_MS + 110,
    );
    assert_eq!(blocked_spend.status, 503);

    // Check raw MeshNode readiness guard too.
    let unhydrated_mesh = MeshNode::new_unhydrated(
        PeerDescriptor::new([0x99u8; 32], "http://cold:8080"),
        EpochWindow {
            active_epoch: 1,
            delta: 1,
        },
        make_cluster_registry("cold-adm"),
        make_cluster_registry("cold-state"),
    );
    assert!(!unhydrated_mesh.is_ready());
    let mut cold = unhydrated_mesh;
    assert!(matches!(
        cold.record_spend_if_ready([0x11u8; 32], [0x22u8; 32], "b1", 1, None),
        Err(MeshError::NodeNotReady)
    ));

    // Perform 1-RTT hydration onto srv_replica -> /readyz flips cleanly to 200 OK!
    let bytes = srv_replica
        .hydrate_tenant_from_peer("acme", &srv_seed)
        .expect("hydrate");
    assert!(bytes > 0);
    let ready_after = srv_replica.handle_http_request(
        &make_req("GET", "/readyz", None, None, &[], vec![]),
        NOW_MS + 120,
    );
    assert_eq!(ready_after.status, 200);
    assert_eq!(
        srv_replica.with_tenant("acme", |t| t.current_psi()),
        srv_seed.with_tenant("acme", |t| t.current_psi())
    );

    // Confirm hydrated replica blocks a conflicting double-spend on the peer's spent nullifier
    // and flips replayed VP submissions onto ShadowMinusOne cleanly.
    let same_eta = srv_seed.with_tenant("acme", |t| t.adapter.registry.export_epoch_records(1)[0].eta);
    assert!(srv_replica.with_tenant("acme", |t| t.adapter.registry.is_nullifier_spent(&same_eta)));
    let double_spend_attempt = srv_replica.with_tenant_mut("acme", |t| {
        t.adapter.registry.commit_in_window(
            same_eta,
            [0xEEu8; 32],
            &fix_seed.batch_id,
            1,
            &EpochWindow {
                active_epoch: 1,
                delta: 1,
            },
            None,
        )
    });
    assert!(matches!(
        double_spend_attempt,
        Err(torn_note_nullifier_registry::shard::RegistryError::DoubleSpendConflict { .. })
    ));

    // Advance replica challenge counter so ch2.nonce is strictly distinct from ch_resp.nonce.
    let _ = srv_replica.handle_http_request(
        &make_req(
            "POST",
            "/v1/auth/challenge",
            Some("acme"),
            Some("application/json"),
            &[],
            format!(
                "{{\"aud\":\"{}\",\"channel_binding\":\"{}\"}}",
                fix_seed.aud,
                hex::encode(fix_seed.cb)
            )
            .into_bytes(),
        ),
        NOW_MS + 129,
    );
    let ch2 = serde_json::from_slice::<ChallengeResponse>(
        &srv_replica
            .handle_http_request(
                &make_req(
                    "POST",
                    "/v1/auth/challenge",
                    Some("acme"),
                    Some("application/json"),
                    &[],
                    format!(
                        "{{\"aud\":\"{}\",\"channel_binding\":\"{}\"}}",
                        fix_seed.aud,
                        hex::encode(fix_seed.cb)
                    )
                    .into_bytes(),
                ),
                NOW_MS + 130,
            )
            .body,
    )
    .expect("ch2");
    assert_ne!(ch2.nonce, ch_resp.nonce);

    // Attempting to replay vp1 under ch2.nonce flips silently to ShadowMinusOne!
    let replay_body = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &b64url_encode(&vp1)),
        ("audience", &fix_seed.aud),
        ("nonce", &ch2.nonce),
        ("channel_binding", &hex::encode(fix_seed.cb)),
    ]);
    let replay_http = srv_replica.handle_http_request(
        &make_req(
            "POST",
            "/v1/oauth/token",
            Some("acme"),
            Some("application/x-www-form-urlencoded"),
            &[],
            replay_body.into_bytes(),
        ),
        NOW_MS + 135,
    );
    assert_eq!(replay_http.status, 200);
    assert_eq!(srv_replica.with_tenant("acme", |t| t.transitions_real), 0);
    assert_eq!(srv_replica.with_tenant("acme", |t| t.transitions_shadow), 1);
}

#[test]
fn gate_m3_zero_downtime_rotation_multi_tenancy_and_prometheus_siem() {
    let fix_acme = build_tenant_fixture("acme", "https://idp.acme.example", true, [0xC1u8; 32], 2);
    let fix_globex =
        build_tenant_fixture("globex", "https://idp.globex.example", true, [0xC2u8; 32], 3);

    let srv = TornNoteServer::new(
        PeerDescriptor::new([0x10u8; 32], "http://prod-1:8080"),
        ADMIN_TOKEN,
        "acme",
    );
    let holder_sk_acme = fix_acme.holder_sk.clone();
    let del_vc_acme = fix_acme.del_vc.clone();
    let batch_vc_acme = fix_acme.batch_vc.clone();
    let batch_id_acme = fix_acme.batch_id.clone();
    let c0_acme = fix_acme.c0;
    let s0_acme = fix_acme.s0;
    let aud_acme = fix_acme.aud.clone();
    let cb_acme = fix_acme.cb;

    srv.insert_tenant(fix_acme.ctx);
    srv.insert_tenant(fix_globex.ctx);

    // Issue challenge & valid token under kid-v1 on acme BEFORE rotation.
    let ch1: ChallengeResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/auth/challenge",
                Some("acme"),
                Some("application/json"),
                &[],
                format!(
                    "{{\"aud\":\"{}\",\"channel_binding\":\"{}\"}}",
                    aud_acme,
                    hex::encode(cb_acme)
                )
                .into_bytes(),
            ),
            NOW_MS + 200,
        )
        .body,
    )
    .expect("ch1");

    // Reconstruct mint helper inline via temp TenantFixture reference fields.
    let aud_dig = aud_context_digest(&aud_acme);
    let nonce_dig = nonce_context_digest(&ch1.nonce);
    let (_, eta1) = derive_channel_nullifier_bytes(
        &s0_acme,
        1,
        1,
        365,
        64,
        &aud_dig,
        &nonce_dig,
        &cb_acme,
    );
    let proof1 = prove_ratchet_spend(
        &RatchetWitness {
            s0: s0_acme,
            note_j: 1,
        },
        &RatchetPublicStatement {
            c0: c0_acme,
            epoch_t: 1,
            t_max: 365,
            max_k: 64,
            note_j: 1,
            aud_digest: aud_dig,
            nonce_digest: nonce_dig,
            channel_binding: cb_acme,
            nullifier: eta1,
        },
        OuterHash::Blake3,
    )
    .expect("prove");
    let mut spend1 = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof: proof1,
            epoch_t: 1,
            t_max: 365,
            max_k: 64,
            note_j: 1,
        },
        &mut spend1,
    )
    .expect("cbor");
    let base_action = derive_oidc_login_action_digest(&aud_acme, &ch1.nonce, &cb_acme);
    let vp1 = issue_channel_bound_vp(
        &holder_sk_acme,
        &ch1.nonce,
        &aud_acme,
        cb_acme,
        del_vc_acme.clone(),
        batch_vc_acme.clone(),
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&base_action, &aud_acme, &ch1.nonce, &cb_acme),
            batch_id: batch_id_acme.clone(),
            note_index: 0,
            merkle_proof: vec![],
            nullifier: eta1,
            spend_proof: spend1,
        },
    )
    .expect("vp1");

    let tok_res: TokenExchangeResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/token",
                Some("acme"),
                Some("application/x-www-form-urlencoded"),
                &[],
                encode_form_urlencoded(&[
                    ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                    ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
                    ("subject_token", &b64url_encode(&vp1)),
                    ("audience", &aud_acme),
                    ("nonce", &ch1.nonce),
                    ("channel_binding", &hex::encode(cb_acme)),
                ])
                .into_bytes(),
            ),
            NOW_MS + 210,
        )
        .body,
    )
    .expect("tok_v1");

    // Zero-downtime K_trap + issuer key rotation!
    srv.with_tenant_mut("acme", |t| {
        t.rotate_k_trap("kid-v2", [0xD9u8; 32]);
        t.keyring.rotate_issuer_keys(
            "kid-v2",
            &[0x51u8; 32],
            &vec![0x66u8; MLDSA65_PUBLIC_KEY_BYTES],
            &vec![0x45u8; MLDSA44_PUBLIC_KEY_BYTES],
        );
    });

    // Old in-flight kid-v1 token MUST STILL introspect active=true without downtime!
    let intro_after_rot: IntrospectResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/introspect",
                Some("acme"),
                Some("application/x-www-form-urlencoded"),
                &[("x-tornnote-rp-auth", RP_SECRET)],
                encode_form_urlencoded(&[("token", &tok_res.access_token)]).into_bytes(),
            ),
            NOW_MS + 220,
        )
        .body,
    )
    .expect("introspect");
    assert!(intro_after_rot.active, "in-flight token failed after K_trap rotation");

    // Overlapping JWKS keys visible cleanly.
    let jwks_legacy = srv.handle_http_request(
        &make_req("GET", "/.well-known/jwks.json", Some("acme"), None, &[], vec![]),
        NOW_MS + 225,
    );
    let jwks_pqc = srv.handle_http_request(
        &make_req("GET", "/.well-known/jwks-pqc.json", Some("acme"), None, &[], vec![]),
        NOW_MS + 225,
    );
    let leg_body = String::from_utf8_lossy(&jwks_legacy.body);
    let pqc_body = String::from_utf8_lossy(&jwks_pqc.body);
    assert!(leg_body.contains("kid-v2") && leg_body.contains("kid-v1"));
    assert!(pqc_body.contains("kid-v2") && pqc_body.contains("kid-v1"));

    // Unauthorized admin surgical decoy attempt -> 401!
    let unauth = srv.handle_http_request(
        &make_req(
            "POST",
            "/admin/v1/decoy-leaf",
            Some("acme"),
            Some("application/json"),
            &[],
            b"{\"tenant_id\":\"acme\",\"aud\":\"https://idp.acme.example\",\"route_scope\":\"/v1/oauth/token\",\"leaf_idx\":2,\"epoch_t\":1}".to_vec(),
        ),
        NOW_MS + 230,
    );
    assert_eq!(unauth.status, 401);

    // Authenticated SRE surgical decoy on acme ONLY -> 200 + SIEM + zero impact on globex!
    let auth_decoy = srv.handle_http_request(
        &make_req(
            "POST",
            "/admin/v1/decoy-leaf",
            Some("acme"),
            Some("application/json"),
            &[("authorization", &format!("Bearer {ADMIN_TOKEN}"))],
            b"{\"tenant_id\":\"acme\",\"aud\":\"https://idp.acme.example\",\"route_scope\":\"/v1/oauth/token\",\"leaf_idx\":2,\"epoch_t\":1}".to_vec(),
        ),
        NOW_MS + 235,
    );
    assert_eq!(auth_decoy.status, 200);
    assert_eq!(
        srv.with_tenant("acme", |t| t.adapter.surgical_decoys.total_decoyed_leaves()),
        1
    );
    assert_eq!(
        srv.with_tenant("globex", |t| t.adapter.surgical_decoys.total_decoyed_leaves()),
        0,
        "Tenant A decoy leaked into Tenant B!"
    );

    // Decoyed leaf presentation on acme flips silently to shadow while SIEM + Prometheus report accurately.
    let decoy_addr = LeafAddress::derive("https://idp.acme.example", "/v1/oauth/token", 1, 2);
    assert!(srv.with_tenant("acme", |t| t.adapter.is_leaf_decoyed(decoy_addr, 1)));
    let _ = SINGLE_PASS_TTL;

    // Prometheus /metrics format verification (authenticated).
    let metrics_resp = srv.handle_http_request(
        &make_req(
            "GET",
            "/metrics",
            None,
            None,
            &[("authorization", &format!("Bearer {ADMIN_TOKEN}"))],
            vec![],
        ),
        NOW_MS + 240,
    );
    assert_eq!(metrics_resp.status, 200);
    let metrics_txt = String::from_utf8_lossy(&metrics_resp.body);
    assert!(metrics_txt.contains("klein_transitions_total{orientation=\"real\",tenant=\"acme\"} 1"));
    assert!(metrics_txt.contains("surgical_decoys_active{tenant=\"acme\"} 1"));
    assert!(metrics_txt.contains("surgical_decoys_active{tenant=\"globex\"} 0"));
    assert!(metrics_txt.contains("mesh_psi_synced{tenant=\"acme\"} 1"));
    assert!(metrics_txt.contains("mesh_hydration_ms{tenant=\"acme\"}"));
    assert!(metrics_txt.contains("epoch_evictions_total{tenant=\"acme\"}"));

    // Structured SIEM JSON events check.
    let siem_resp = srv.handle_http_request(
        &make_req(
            "GET",
            "/admin/v1/siem",
            None,
            None,
            &[("authorization", &format!("Bearer {ADMIN_TOKEN}"))],
            vec![],
        ),
        NOW_MS + 245,
    );
    assert_eq!(siem_resp.status, 200);
    let siem_txt = String::from_utf8_lossy(&siem_resp.body);
    assert!(siem_txt.contains("\"event_type\":\"surgical_decoy\""));
    assert!(siem_txt.contains("\"tenant_id\":\"acme\""));
}

#[test]
fn gate_m4_live_tcp_proxy_health_ready_metrics_and_admin_decoy() {
    let fix = build_tenant_fixture("edge", "https://api.edge.example", true, [0xE4u8; 32], 4);
    let srv = TornNoteServer::new(
        PeerDescriptor::new([0x44u8; 32], "http://127.0.0.1"),
        ADMIN_TOKEN,
        "edge",
    );
    srv.insert_tenant(fix.ctx);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 0");
    let addr = listener.local_addr().expect("local addr");
    let shared = Arc::new(srv);
    let srv_bg = Arc::clone(&shared);
    thread::spawn(move || {
        let _ = serve_proxy(listener, srv_bg);
    });

    let (st_health, body_health) = raw_tcp_http(
        addr,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_health, 200);
    assert!(body_health.contains("\"service\":\"torn-note-server\""));

    let (st_ready, body_ready) = raw_tcp_http(
        addr,
        "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_ready, 200);
    assert!(body_ready.contains("\"status\":\"ready\""));

    let (st_metrics, body_metrics) = raw_tcp_http(
        addr,
        &format!(
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(st_metrics, 200);
    assert!(body_metrics.contains("mesh_psi_synced{tenant=\"edge\"} 1"));
}

#[test]
fn gap_004_server_fails_closed_without_secrets_and_uses_csprng_in_dev() {
    let bin = env!("CARGO_BIN_EXE_torn-note-server");
    let missing_dir = std::env::temp_dir().join("torn-note-gap004-missing-secrets");
    let _ = std::fs::remove_dir_all(&missing_dir);

    // 1. Real binary MUST fail closed with zero secrets configured in env or secrets dir.
    let out_missing = std::process::Command::new(bin)
        .env_clear()
        .env("TORN_SECRETS_DIR", &missing_dir)
        .output()
        .expect("spawn torn-note-server");
    assert!(
        !out_missing.status.success(),
        "production binary must fail closed without secrets"
    );
    let stderr_missing = String::from_utf8_lossy(&out_missing.stderr);
    assert!(stderr_missing.contains("fatal startup configuration error"));

    // 2. Real binary MUST reject hardcoded legacy dev literals in production mode.
    let out_dev_lit = std::process::Command::new(bin)
        .env_clear()
        .env("TORN_SECRETS_DIR", &missing_dir)
        .env("TORN_ADMIN_TOKEN", "torn-admin-dev-token-change-in-prod")
        .env("TORN_RP_SECRET", "torn-rp-dev-secret-change-in-prod")
        .env("TORN_K_TRAP_HEX", &"ab".repeat(32))
        .env("TORN_MASTER_SEED_HEX", &"cd".repeat(32))
        .output()
        .expect("spawn torn-note-server with dev literal");
    assert!(
        !out_dev_lit.status.success(),
        "production binary must reject hardcoded dev secret strings"
    );

    // 3. Production loader rejects missing/weak/uniform secrets and succeeds cleanly with files in TORN_SECRETS_DIR.
    let err = load_bootstrap_secrets_from(BootstrapMode::Production, &missing_dir, |_| None)
        .unwrap_err();
    assert!(matches!(err, BootstrapError::MissingSecret("TORN_ADMIN_TOKEN")));

    let file_dir = std::env::temp_dir().join("torn-note-gap004-file-secrets");
    let _ = std::fs::remove_dir_all(&file_dir);
    std::fs::create_dir_all(&file_dir).unwrap();
    std::fs::write(file_dir.join("TORN_ADMIN_TOKEN"), "prod-admin-secret-0123456789abcdef\n").unwrap();
    std::fs::write(file_dir.join("TORN_RP_SECRET"), "prod-rp-secret-fedcba9876543210abcd\n").unwrap();
    std::fs::write(
        file_dir.join("TORN_K_TRAP_HEX"),
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    std::fs::write(
        file_dir.join("TORN_MASTER_SEED_HEX"),
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    )
    .unwrap();
    let prod_loaded = load_bootstrap_secrets_from(BootstrapMode::Production, &file_dir, |_| None).unwrap();
    assert!(!prod_loaded.is_dev_ephemeral);
    assert_eq!(prod_loaded.admin_token, "prod-admin-secret-0123456789abcdef");
    let _ = std::fs::remove_dir_all(&file_dir);

    // 4. --dev-ephemeral uses fresh OS CSPRNG secrets every invocation (non-deterministic).
    assert_eq!(
        parse_bootstrap_mode(&["torn-note-server".into(), "--dev-ephemeral".into()]),
        BootstrapMode::DevEphemeral
    );
    let dev_a = load_bootstrap_secrets_from(BootstrapMode::DevEphemeral, &missing_dir, |_| None).unwrap();
    let dev_b = load_bootstrap_secrets_from(BootstrapMode::DevEphemeral, &missing_dir, |_| None).unwrap();
    assert!(dev_a.is_dev_ephemeral && dev_b.is_dev_ephemeral);
    assert_ne!(dev_a.k_trap, dev_b.k_trap);
    assert_ne!(dev_a.master_seed, dev_b.master_seed);
    assert_ne!(dev_a.admin_token, dev_b.admin_token);
    assert_ne!(dev_a.rp_secret, dev_b.rp_secret);
    assert_ne!(dev_a.challenge_secret, dev_b.challenge_secret);
}

#[test]
fn gap_006_envoy_ext_authz_fails_closed_on_shadow_and_supports_get() {
    let fix = build_tenant_fixture("envoy", "https://api.envoy.example", true, [0xE6u8; 32], 6);
    let shadow_vp = mint_vp(&fix, "nonce-envoy-forged", 1); // unknown nonce -> Shadow (-1)

    let srv = TornNoteServer::new(
        PeerDescriptor::new([0x66u8; 32], "http://127.0.0.1"),
        ADMIN_TOKEN,
        "envoy",
    );
    let aud = fix.aud.clone();
    let cb = fix.cb;
    let holder_sk = fix.holder_sk.clone();
    let del_vc = fix.del_vc.clone();
    let batch_vc = fix.batch_vc.clone();
    let batch_id = fix.batch_id.clone();
    let c0 = fix.c0;
    let s0 = fix.s0;
    srv.insert_tenant(fix.ctx);

    let ch_real: ChallengeResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/auth/challenge",
                Some("envoy"),
                Some("application/json"),
                &[],
                format!("{{\"aud\":\"{}\",\"channel_binding\":\"{}\"}}", aud, hex::encode(cb))
                    .into_bytes(),
            ),
            NOW_MS + 5,
        )
        .body,
    )
    .unwrap();
    let aud_dig = aud_context_digest(&aud);
    let nonce_dig = nonce_context_digest(&ch_real.nonce);
    let (_, eta_real) = derive_channel_nullifier_bytes(&s0, 1, 1, 365, 64, &aud_dig, &nonce_dig, &cb);
    let proof_real = prove_ratchet_spend(
        &RatchetWitness { s0, note_j: 1 },
        &RatchetPublicStatement {
            c0,
            epoch_t: 1,
            t_max: 365,
            max_k: 64,
            note_j: 1,
            aud_digest: aud_dig,
            nonce_digest: nonce_dig,
            channel_binding: cb,
            nullifier: eta_real,
        },
        OuterHash::Blake3,
    )
    .unwrap();
    let mut scbor_real = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof: proof_real,
            epoch_t: 1,
            t_max: 365,
            max_k: 64,
            note_j: 1,
        },
        &mut scbor_real,
    )
    .unwrap();
    let base_action = derive_oidc_login_action_digest(&aud, &ch_real.nonce, &cb);
    let real_vp = issue_channel_bound_vp(
        &holder_sk,
        &ch_real.nonce,
        &aud,
        cb,
        del_vc,
        batch_vc,
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&base_action, &aud, &ch_real.nonce, &cb),
            batch_id,
            note_index: 1,
            merkle_proof: vec![],
            nullifier: eta_real,
            spend_proof: scbor_real,
        },
    )
    .unwrap();

    let tok_real: TokenExchangeResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/token",
                Some("envoy"),
                Some("application/x-www-form-urlencoded"),
                &[],
                encode_form_urlencoded(&[
                    ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                    ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
                    ("subject_token", &b64url_encode(&real_vp)),
                    ("audience", &aud),
                    ("nonce", &ch_real.nonce),
                    ("channel_binding", &hex::encode(cb)),
                ])
                .into_bytes(),
            ),
            NOW_MS + 10,
        )
        .body,
    )
    .unwrap();

    let tok_shadow: TokenExchangeResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/token",
                Some("envoy"),
                Some("application/x-www-form-urlencoded"),
                &[],
                encode_form_urlencoded(&[
                    ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                    ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
                    ("subject_token", &b64url_encode(&shadow_vp)),
                    ("audience", &aud),
                    ("nonce", "nonce-envoy-other"),
                    ("channel_binding", &hex::encode(cb)),
                ])
                .into_bytes(),
            ),
            NOW_MS + 11,
        )
        .body,
    )
    .unwrap();

    // 1. Valid Real (+1) token via Envoy GET /v1/envoy/ext-authz/api/orders -> 200 + identity headers.
    let auth_real = format!("Bearer {}", tok_real.access_token);
    let ok_get = srv.handle_http_request(
        &make_req(
            "GET",
            "/v1/envoy/ext-authz/api/orders",
            Some("envoy"),
            None,
            &[
                ("authorization", &auth_real),
                ("x-tornnote-rp-auth", RP_SECRET),
            ],
            vec![],
        ),
        NOW_MS + 12,
    );
    assert_eq!(ok_get.status, 200);
    assert!(ok_get.headers.contains_key("X-TornNote-Sub"));
    assert_eq!(
        ok_get.headers.get("X-TornNote-Aud").map(String::as_str),
        Some("https://api.envoy.example")
    );
    assert!(ok_get.headers.contains_key("X-TornNote-Scope"));
    assert_eq!(ok_get.headers.get("X-TornNote-Epoch").map(String::as_str), Some("1"));

    // 2. Shadow (-1) token via GET /v1/envoy/ext-authz/api/orders -> 401 Unauthorized, zero claim headers!
    let auth_shadow = format!("Bearer {}", tok_shadow.access_token);
    let deny_shadow = srv.handle_http_request(
        &make_req(
            "GET",
            "/v1/envoy/ext-authz/api/orders",
            Some("envoy"),
            None,
            &[
                ("authorization", &auth_shadow),
                ("x-tornnote-rp-auth", RP_SECRET),
            ],
            vec![],
        ),
        NOW_MS + 13,
    );
    assert_eq!(deny_shadow.status, 401);
    assert!(!deny_shadow.headers.contains_key("X-TornNote-Sub"));

    // 3. Unauthenticated caller without x-tornnote-rp-auth or missing bearer -> 401 Unauthorized.
    let deny_no_rp = srv.handle_http_request(
        &make_req(
            "GET",
            "/v1/envoy/ext-authz/api/orders",
            Some("envoy"),
            None,
            &[("authorization", &auth_real)],
            vec![],
        ),
        NOW_MS + 14,
    );
    assert_eq!(deny_no_rp.status, 401);
    let deny_no_auth = srv.handle_http_request(
        &make_req(
            "POST",
            "/v1/envoy/ext-authz",
            Some("envoy"),
            None,
            &[("x-tornnote-rp-auth", RP_SECRET)],
            vec![],
        ),
        NOW_MS + 15,
    );
    assert_eq!(deny_no_auth.status, 401);

    // 4. Live TCP HTTP verification over serve_proxy confirms wire headers emitted.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind envoy");
    let addr = listener.local_addr().expect("local addr");
    let shared = Arc::new(srv);
    let srv_bg = Arc::clone(&shared);
    thread::spawn(move || {
        let _ = serve_proxy_with_clock(listener, srv_bg, Arc::new(|| NOW_MS + 20));
    });
    let mut s_ok = TcpStream::connect(addr).expect("connect envoy ok");
    s_ok.write_all(
        format!(
            "GET /v1/envoy/ext-authz/payments HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: envoy\r\nX-TornNote-RP-Auth: {RP_SECRET}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            tok_real.access_token
        )
        .as_bytes(),
    )
    .unwrap();
    let mut raw_ok = String::new();
    s_ok.read_to_string(&mut raw_ok).unwrap();
    let (head_ok, body_ok) = raw_ok.split_once("\r\n\r\n").unwrap();
    assert!(head_ok.starts_with("HTTP/1.1 200 OK"));
    assert!(head_ok.contains("X-TornNote-Sub:"));
    assert!(head_ok.contains("X-TornNote-Aud: https://api.envoy.example"));
    assert!(head_ok.contains("X-TornNote-Epoch: 1"));
    assert!(body_ok.contains("\"active\":true"));

    let mut s_deny = TcpStream::connect(addr).expect("connect envoy deny");
    s_deny
        .write_all(
            format!(
                "GET /v1/envoy/ext-authz/payments HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: envoy\r\nX-TornNote-RP-Auth: {RP_SECRET}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                tok_shadow.access_token
            )
            .as_bytes(),
        )
        .unwrap();
    let mut raw_deny = String::new();
    s_deny.read_to_string(&mut raw_deny).unwrap();
    let (head_deny, _) = raw_deny.split_once("\r\n\r\n").unwrap();
    assert!(head_deny.starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(!head_deny.contains("X-TornNote-Sub:"));
}

#[test]
fn gap_007_unauthenticated_dneck_cannot_revoke_victim_c0() {
    let victim = build_tenant_fixture("gap007", "https://api.gap007.example", true, [0xA7u8; 32], 7);
    let victim_c0 = victim.c0;
    let victim_aud = victim.aud.clone();
    let victim_cb = victim.cb;
    let victim_holder_sk = victim.holder_sk.clone();
    let victim_del_vc = victim.del_vc.clone();
    let victim_batch_vc = victim.batch_vc.clone();
    let victim_batch_id = victim.batch_id.clone();
    let victim_s0 = victim.s0;

    let srv = TornNoteServer::new(
        PeerDescriptor::new([0x77u8; 32], "http://127.0.0.1"),
        ADMIN_TOKEN,
        "gap007",
    );
    srv.insert_tenant(victim.ctx);

    // Attacker crafts an unauthenticated VP embedding honest victim's C_0 in a rogue-signed BatchManifestVc.
    let attacker_sk = sk_seed(b"gap007-attacker");
    let rogue_batch_vc = issue_batch_manifest_vc(
        &attacker_sk,
        NOW_MS,
        NOW_MS + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: victim_batch_id.clone(),
            batch_seq: 0,
            merkle_root: victim_c0,
            note_count: 64,
            delegation_cert_id: "rogue-cert".to_string(),
            delegate_id: "rogue-del".to_string(),
            holder_pk: Some(attacker_sk.verifying_key().to_bytes()),
        },
        vec![],
    )
    .unwrap();
    let attacker_nonce = "gap007-attacker-nonce";
    let base_action = derive_oidc_login_action_digest(&victim_aud, attacker_nonce, &victim_cb);
    let garbage_vp = issue_channel_bound_vp(
        &attacker_sk,
        attacker_nonce,
        &victim_aud,
        victim_cb,
        victim_del_vc.clone(),
        rogue_batch_vc,
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&base_action, &victim_aud, attacker_nonce, &victim_cb),
            batch_id: victim_batch_id.clone(),
            note_index: 1,
            merkle_proof: vec![],
            nullifier: [0xEEu8; 32],
            spend_proof: vec![0x80],
        },
    )
    .unwrap();

    let tok_resp: TokenExchangeResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/token",
                Some("gap007"),
                Some("application/x-www-form-urlencoded"),
                &[],
                encode_form_urlencoded(&[
                    ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                    ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
                    ("subject_token", &b64url_encode(&garbage_vp)),
                    ("audience", &victim_aud),
                    ("nonce", attacker_nonce),
                    ("channel_binding", &hex::encode(victim_cb)),
                ])
                .into_bytes(),
            ),
            NOW_MS + 10,
        )
        .body,
    )
    .unwrap();

    // Probe /v1/oauth/introspect 6 times (past D_neck = 4).
    let mut cur_tok = tok_resp.access_token;
    for step in 1..=6u64 {
        let intro_http = srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/introspect",
                Some("gap007"),
                Some("application/x-www-form-urlencoded"),
                &[],
                encode_form_urlencoded(&[("token", &cur_tok)]).into_bytes(),
            ),
            NOW_MS + 10 + step,
        );
        assert_eq!(intro_http.status, 200);
        let parsed: IntrospectResponse = serde_json::from_slice(&intro_http.body).unwrap();
        assert!(!parsed.active);
        cur_tok = parsed.next_token.expect("next_token");
    }

    // SIEM telemetry recorded D_neck hits (depths 4, 5, 6), while victim_c0 is NOT in RevocationDeltaFilter.
    let neck_siem_count = srv
        .siem_events()
        .iter()
        .filter(|e| e.event_type == "klein_trap_neck")
        .count();
    assert_eq!(neck_siem_count, 3, "depths 4, 5, 6 must emit SIEM telemetry");
    assert!(
        !srv.with_tenant("gap007", |t| t.adapter.revocation_filter.is_commitment_revoked(&victim_c0)),
        "unauthenticated attacker must NOT revoke honest victim C_0"
    );
    assert!(srv.with_tenant("gap007", |t| t.adapter.revocation_filter.crl_commitments.is_empty()));

    // Honest victim login still succeeds cleanly on sigma = +1!
    let ch: ChallengeResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/auth/challenge",
                Some("gap007"),
                Some("application/json"),
                &[],
                format!("{{\"aud\":\"{}\",\"channel_binding\":\"{}\"}}", victim_aud, hex::encode(victim_cb))
                    .into_bytes(),
            ),
            NOW_MS + 20,
        )
        .body,
    )
    .unwrap();
    let aud_dig = aud_context_digest(&victim_aud);
    let nonce_dig = nonce_context_digest(&ch.nonce);
    let (_, eta) = derive_channel_nullifier_bytes(&victim_s0, 1, 1, 365, 64, &aud_dig, &nonce_dig, &victim_cb);
    let proof = prove_ratchet_spend(
        &RatchetWitness { s0: victim_s0, note_j: 1 },
        &RatchetPublicStatement {
            c0: victim_c0,
            epoch_t: 1,
            t_max: 365,
            max_k: 64,
            note_j: 1,
            aud_digest: aud_dig,
            nonce_digest: nonce_dig,
            channel_binding: victim_cb,
            nullifier: eta,
        },
        OuterHash::Blake3,
    )
    .unwrap();
    let mut scbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof,
            epoch_t: 1,
            t_max: 365,
            max_k: 64,
            note_j: 1,
        },
        &mut scbor,
    )
    .unwrap();
    let h_action = derive_oidc_login_action_digest(&victim_aud, &ch.nonce, &victim_cb);
    let honest_vp = issue_channel_bound_vp(
        &victim_holder_sk,
        &ch.nonce,
        &victim_aud,
        victim_cb,
        victim_del_vc,
        victim_batch_vc,
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&h_action, &victim_aud, &ch.nonce, &victim_cb),
            batch_id: victim_batch_id,
            note_index: 1,
            merkle_proof: vec![],
            nullifier: eta,
            spend_proof: scbor,
        },
    )
    .unwrap();
    let ok_tok: TokenExchangeResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/token",
                Some("gap007"),
                Some("application/x-www-form-urlencoded"),
                &[],
                encode_form_urlencoded(&[
                    ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                    ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
                    ("subject_token", &b64url_encode(&honest_vp)),
                    ("audience", &victim_aud),
                    ("nonce", &ch.nonce),
                    ("channel_binding", &hex::encode(victim_cb)),
                ])
                .into_bytes(),
            ),
            NOW_MS + 25,
        )
        .body,
    )
    .unwrap();
    let ok_intro: IntrospectResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/introspect",
                Some("gap007"),
                Some("application/x-www-form-urlencoded"),
                &[("x-tornnote-rp-auth", RP_SECRET)],
                encode_form_urlencoded(&[("token", &ok_tok.access_token)]).into_bytes(),
            ),
            NOW_MS + 30,
        )
        .body,
    )
    .unwrap();
    assert!(ok_intro.active, "honest victim must still authenticate on sigma = +1");
    assert_eq!(srv.with_tenant("gap007", |t| t.adapter.nullifier_count()), 1);
}

#[test]
fn gap_008_challenge_expires_after_300s_and_server_uses_live_clock() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let fix = build_tenant_fixture("gap008", "https://api.gap008.example", true, [0xA8u8; 32], 8);
    let srv = TornNoteServer::new(
        PeerDescriptor::new([0x88u8; 32], "http://127.0.0.1"),
        ADMIN_TOKEN,
        "gap008",
    );
    let aud = fix.aud.clone();
    let cb = fix.cb;
    let holder_sk = fix.holder_sk.clone();
    let del_vc = fix.del_vc.clone();
    let batch_vc = fix.batch_vc.clone();
    let batch_id = fix.batch_id.clone();
    let c0 = fix.c0;
    let s0 = fix.s0;
    srv.insert_tenant(fix.ctx);

    let clock_ms = Arc::new(AtomicU64::new(NOW_MS));
    let clock_reader = Arc::clone(&clock_ms);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind gap008 clock proxy");
    let addr = listener.local_addr().unwrap();
    let shared = Arc::new(srv);
    let srv_bg = Arc::clone(&shared);
    thread::spawn(move || {
        let _ = serve_proxy_with_clock(
            listener,
            srv_bg,
            Arc::new(move || clock_reader.load(Ordering::SeqCst)),
        );
    });

    // Issue challenge at t0 = NOW_MS over live proxy.
    let chall_req_body = format!("{{\"aud\":\"{aud}\",\"channel_binding\":\"{}\"}}", hex::encode(cb));
    let (st_c, body_c) = raw_tcp_http(
        addr,
        &format!(
            "POST /v1/auth/challenge HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: gap008\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            chall_req_body.len(),
            chall_req_body
        ),
    );
    assert_eq!(st_c, 200);
    let ch: ChallengeResponse = serde_json::from_str(&body_c).unwrap();

    // Mint valid VP bound to ch.nonce, then advance clock past 300s (t0 + 301_000 ms).
    let aud_dig = aud_context_digest(&aud);
    let nonce_dig = nonce_context_digest(&ch.nonce);
    let (_, eta) = derive_channel_nullifier_bytes(&s0, 1, 1, 365, 64, &aud_dig, &nonce_dig, &cb);
    let proof = prove_ratchet_spend(
        &RatchetWitness { s0, note_j: 1 },
        &RatchetPublicStatement {
            c0,
            epoch_t: 1,
            t_max: 365,
            max_k: 64,
            note_j: 1,
            aud_digest: aud_dig,
            nonce_digest: nonce_dig,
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
            epoch_t: 1,
            t_max: 365,
            max_k: 64,
            note_j: 1,
        },
        &mut scbor,
    )
    .unwrap();
    let base_action = derive_oidc_login_action_digest(&aud, &ch.nonce, &cb);
    let vp = issue_channel_bound_vp(
        &holder_sk,
        &ch.nonce,
        &aud,
        cb,
        del_vc,
        batch_vc,
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&base_action, &aud, &ch.nonce, &cb),
            batch_id,
            note_index: 1,
            merkle_proof: vec![],
            nullifier: eta,
            spend_proof: scbor,
        },
    )
    .unwrap();

    clock_ms.store(NOW_MS + 301_000, Ordering::SeqCst);
    let form_body = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &b64url_encode(&vp)),
        ("audience", &aud),
        ("nonce", &ch.nonce),
        ("channel_binding", &hex::encode(cb)),
    ]);
    let (st_tok, body_tok) = raw_tcp_http(
        addr,
        &format!(
            "POST /v1/oauth/token HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: gap008\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            form_body.len(),
            form_body
        ),
    );
    assert_eq!(st_tok, 200, "expired challenge must remain wire-indistinguishable (200 OK)");
    let tok_res: TokenExchangeResponse = serde_json::from_str(&body_tok).unwrap();

    let intro_body = encode_form_urlencoded(&[("token", &tok_res.access_token)]);
    let (st_intro, body_intro) = raw_tcp_http(
        addr,
        &format!(
            "POST /v1/oauth/introspect HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: gap008\r\nX-TornNote-RP-Auth: {RP_SECRET}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            intro_body.len(),
            intro_body
        ),
    );
    assert_eq!(st_intro, 200);
    let intro: IntrospectResponse = serde_json::from_str(&body_intro).unwrap();
    assert!(!intro.active, "expired challenge nonce must route to sigma = -1");
    assert_eq!(shared.with_tenant("gap008", |t| t.adapter.nullifier_count()), 0);

    // Also verify default `serve_proxy` uses live OS wall-clock time that advances across requests.
    let fix_live = build_tenant_fixture("gap008-live", "https://api.gap008.example", true, [0xA9u8; 32], 10);
    let srv_live = TornNoteServer::new(
        PeerDescriptor::new([0x89u8; 32], "http://127.0.0.1"),
        ADMIN_TOKEN,
        "gap008-live",
    );
    srv_live.insert_tenant(fix_live.ctx);
    let live_listener = TcpListener::bind("127.0.0.1:0").expect("bind live serve_proxy");
    let live_addr = live_listener.local_addr().unwrap();
    let live_shared = Arc::new(srv_live);
    let live_bg = Arc::clone(&live_shared);
    thread::spawn(move || {
        let _ = serve_proxy(live_listener, live_bg);
    });

    let decoy_req_1 = "{\"tenant_id\":\"gap008-live\",\"aud\":\"https://api.gap008.example\",\"route_scope\":\"/v1/oauth/token\",\"leaf_idx\":1,\"epoch_t\":1}";
    let decoy_req_2 = "{\"tenant_id\":\"gap008-live\",\"aud\":\"https://api.gap008.example\",\"route_scope\":\"/v1/oauth/token\",\"leaf_idx\":2,\"epoch_t\":1}";
    let (st_d1, _) = raw_tcp_http(
        live_addr,
        &format!(
            "POST /admin/v1/decoy-leaf HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            decoy_req_1.len(),
            decoy_req_1
        ),
    );
    assert_eq!(st_d1, 200);
    thread::sleep(std::time::Duration::from_millis(5));
    let (st_d2, _) = raw_tcp_http(
        live_addr,
        &format!(
            "POST /admin/v1/decoy-leaf HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            decoy_req_2.len(),
            decoy_req_2
        ),
    );
    assert_eq!(st_d2, 200);
    let siem_events = live_shared.siem_events();
    assert_eq!(siem_events.len(), 2);
    assert_ne!(siem_events[0].ts_ms, 1_765_000_000_000);
    assert!(siem_events[1].ts_ms > siem_events[0].ts_ms);
}

#[test]
fn gap_010_wal_recovery_preserves_epoch_buckets_eviction_and_psi() {
    use std::collections::BTreeSet;
    use torn_note_mesh::psi::compute_psi;
    use torn_note_nullifier_registry::shard::RegistryError;
    use torn_note_trust_log::pqc::HybridKeypair;

    let wal_dir = std::env::temp_dir().join("torn-note-gap010-wal-recovery");
    let _ = std::fs::remove_dir_all(&wal_dir);
    let shard_kps: Vec<HybridKeypair> = (0..4u8)
        .map(|i| HybridKeypair::from_seed([0x60 + i; 32]))
        .collect();

    let eta1 = [0x11u8; 32];
    let eta2 = [0x22u8; 32];
    let eta3 = [0x33u8; 32];
    let tx1 = [0xA1u8; 32];
    let tx2 = [0xA2u8; 32];
    let tx3 = [0xA3u8; 32];

    let mut pre_exports = Vec::new();
    let mut pre_psis = Vec::new();
    {
        let mut reg =
            NullifierRegistry::open_with_wal_dir(&wal_dir, "gap010-reg", shard_kps.clone())
                .unwrap();
        let w1 = EpochWindow {
            active_epoch: 2,
            delta: 2,
        };
        reg.commit_in_window(eta1, tx1, "b-ep1", 1, &w1, None).unwrap();
        reg.commit_in_window(eta2, tx2, "b-ep2", 2, &w1, None).unwrap();
        reg.commit_in_window(eta3, tx3, "b-ep3", 3, &w1, None).unwrap();
        assert_eq!(reg.total_retained_nullifiers(), 3);

        for ep in 1..=3u64 {
            let recs = reg.export_epoch_records(ep);
            assert_eq!(recs.len(), 1);
            let etas: BTreeSet<[u8; 32]> = recs.iter().map(|r| r.eta).collect();
            let psi = compute_psi(ep, &etas, &BTreeSet::new(), &BTreeSet::new());
            pre_exports.push(recs);
            pre_psis.push(psi);
        }
    }

    // Reopen registry from disk WAL: epoch_buckets, export_epoch_records, and Psi_t must match byte-for-byte.
    let mut reopened =
        NullifierRegistry::open_with_wal_dir(&wal_dir, "gap010-reg", shard_kps.clone()).unwrap();
    assert_eq!(reopened.total_retained_nullifiers(), 3);
    for (idx, ep) in (1..=3u64).enumerate() {
        let post_recs = reopened.export_epoch_records(ep);
        assert_eq!(post_recs, pre_exports[idx], "epoch {ep} records diverged post-WAL recovery");
        let etas: BTreeSet<[u8; 32]> = post_recs.iter().map(|r| r.eta).collect();
        let post_psi = compute_psi(ep, &etas, &BTreeSet::new(), &BTreeSet::new());
        assert_eq!(post_psi, pre_psis[idx], "Psi_{ep} diverged post-WAL recovery");
    }

    // Replaying any pre-restart spent nullifier with a conflicting tx MUST fail.
    let w_replay = EpochWindow {
        active_epoch: 2,
        delta: 2,
    };
    assert!(matches!(
        reopened.commit_in_window(eta2, [0xFFu8; 32], "b-ep2", 2, &w_replay, None),
        Err(RegistryError::DoubleSpendConflict { .. })
    ));

    // Advance epoch to 4 (delta=1 -> floor=3): MUST evict recovered epoch 1 & 2 buckets from records!
    let evicted = reopened.advance_epoch(4, 1);
    assert_eq!(evicted, 2, "advance_epoch must evict recovered buckets < floor");
    assert_eq!(reopened.total_retained_nullifiers(), 1);
    assert!(reopened.export_epoch_records(1).is_empty());
    assert!(reopened.export_epoch_records(2).is_empty());
    assert_eq!(reopened.export_epoch_records(3).len(), 1);

    // Part B: Verify bootstrap parses TORN_WAL_DIR + TornNoteServer persistence across reboot.
    let srv_wal_dir = std::env::temp_dir().join("torn-note-gap010-server-wal");
    let _ = std::fs::remove_dir_all(&srv_wal_dir);
    let missing_sec_dir = std::env::temp_dir().join("torn-note-gap010-no-secrets");
    let _ = std::fs::remove_dir_all(&missing_sec_dir);
    let boot = load_bootstrap_secrets_from(BootstrapMode::DevEphemeral, &missing_sec_dir, |k| {
        match k {
            "TORN_WAL_DIR" => Some(srv_wal_dir.to_string_lossy().into_owned()),
            "TORN_MESH_PEERS" => Some("127.0.0.1:9001, 127.0.0.1:9002".to_string()),
            "TORN_MESH_HEADLESS_SRV" => Some("_mesh._tcp.torn-note.default.svc.cluster.local".to_string()),
            "TORN_MESH_SECRET" => Some("shared-mesh-secret-gap010".to_string()),
            _ => None,
        }
    })
    .unwrap();
    assert_eq!(boot.wal_dir.as_deref(), Some(srv_wal_dir.as_path()));
    assert_eq!(boot.mesh_peers, vec!["127.0.0.1:9001", "127.0.0.1:9002"]);
    assert_eq!(
        boot.mesh_headless_srv.as_deref(),
        Some("_mesh._tcp.torn-note.default.svc.cluster.local")
    );

    let build_wal_server = |wal_root: &std::path::Path| -> (TornNoteServer, TenantFixture) {
        let mut fix = build_tenant_fixture("wal-tenant", "https://api.wal.example", true, [0xD1u8; 32], 11);
        let reg = NullifierRegistry::open_with_wal_dir(
            wal_root.join("wal-tenant"),
            "wal-tenant-reg",
            shard_kps.clone(),
        )
        .unwrap();
        fix.ctx.adapter.registry = reg;
        let holder_sk = fix.holder_sk.clone();
        let del_vc = fix.del_vc.clone();
        let batch_vc = fix.batch_vc.clone();
        let batch_id = fix.batch_id.clone();
        let c0 = fix.c0;
        let s0 = fix.s0;
        let aud = fix.aud.clone();
        let cb = fix.cb;
        let srv = TornNoteServer::new(
            PeerDescriptor::new([0x11u8; 32], "http://127.0.0.1:0"),
            ADMIN_TOKEN,
            "wal-tenant",
        );
        let ctx_holder = TenantFixture {
            holder_sk,
            del_vc,
            batch_vc,
            batch_id,
            c0,
            s0,
            aud,
            cb,
            ctx: build_tenant_fixture("wal-tenant", "https://api.wal.example", true, [0xD1u8; 32], 11).ctx,
        };
        srv.insert_tenant(fix.ctx);
        (srv, ctx_holder)
    };

    let (srv1, fx) = build_wal_server(&srv_wal_dir);
    let ch1: ChallengeResponse = serde_json::from_slice(
        &srv1
            .handle_http_request(
                &make_req(
                    "POST",
                    "/v1/auth/challenge",
                    Some("wal-tenant"),
                    Some("application/json"),
                    &[],
                    format!("{{\"aud\":\"{}\",\"channel_binding\":\"{}\"}}", fx.aud, hex::encode(fx.cb))
                        .into_bytes(),
                ),
                NOW_MS + 10,
            )
            .body,
    )
    .unwrap();
    let vp1 = mint_vp(&fx, &ch1.nonce, 1);
    let tok1: TokenExchangeResponse = serde_json::from_slice(
        &srv1
            .handle_http_request(
                &make_req(
                    "POST",
                    "/v1/oauth/token",
                    Some("wal-tenant"),
                    Some("application/x-www-form-urlencoded"),
                    &[],
                    encode_form_urlencoded(&[
                        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
                        ("subject_token", &b64url_encode(&vp1)),
                        ("audience", &fx.aud),
                        ("nonce", &ch1.nonce),
                        ("channel_binding", &hex::encode(fx.cb)),
                    ])
                    .into_bytes(),
                ),
                NOW_MS + 15,
            )
            .body,
    )
    .unwrap();
    let intro1: IntrospectResponse = serde_json::from_slice(
        &srv1
            .handle_http_request(
                &make_req(
                    "POST",
                    "/v1/oauth/introspect",
                    Some("wal-tenant"),
                    Some("application/x-www-form-urlencoded"),
                    &[("x-tornnote-rp-auth", RP_SECRET)],
                    encode_form_urlencoded(&[("token", &tok1.access_token)]).into_bytes(),
                ),
                NOW_MS + 20,
            )
            .body,
    )
    .unwrap();
    assert!(intro1.active);
    drop(srv1);

    // Reboot server from the same TORN_WAL_DIR and replay the pre-restart spent VP ->
    // stateless challenge MAC still validates post-restart, so ONLY recovered WAL nullifier catches it (-1).
    let (srv2, _) = build_wal_server(&srv_wal_dir);
    assert_eq!(srv2.with_tenant("wal-tenant", |t| t.adapter.nullifier_count()), 1);
    let tok2: TokenExchangeResponse = serde_json::from_slice(
        &srv2
            .handle_http_request(
                &make_req(
                    "POST",
                    "/v1/oauth/token",
                    Some("wal-tenant"),
                    Some("application/x-www-form-urlencoded"),
                    &[],
                    encode_form_urlencoded(&[
                        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
                        ("subject_token", &b64url_encode(&vp1)),
                        ("audience", &fx.aud),
                        ("nonce", &ch1.nonce),
                        ("channel_binding", &hex::encode(fx.cb)),
                    ])
                    .into_bytes(),
                ),
                NOW_MS + 30,
            )
            .body,
    )
    .unwrap();
    let intro2: IntrospectResponse = serde_json::from_slice(
        &srv2
            .handle_http_request(
                &make_req(
                    "POST",
                    "/v1/oauth/introspect",
                    Some("wal-tenant"),
                    Some("application/x-www-form-urlencoded"),
                    &[("x-tornnote-rp-auth", RP_SECRET)],
                    encode_form_urlencoded(&[("token", &tok2.access_token)]).into_bytes(),
                ),
                NOW_MS + 35,
            )
            .body,
    )
    .unwrap();
    assert!(!intro2.active, "replaying pre-restart spent leaf must twist to sigma = -1");

    let _ = std::fs::remove_dir_all(&wal_dir);
    let _ = std::fs::remove_dir_all(&srv_wal_dir);
}

#[test]
fn gap_015_live_tcp_two_node_hydration_readyz_and_decoy_broadcast() {
    use torn_note_server::{hydrate_server_from_mesh, serve_proxy_with_clock};

    let mesh_key = *blake3::hash(b"gap015-mesh-auth-key").as_bytes();
    let fix_a = build_tenant_fixture("mesh2b", "https://api.mesh2b.example", true, [0xE5u8; 32], 12);
    let fix_b = build_tenant_fixture("mesh2b", "https://api.mesh2b.example", false, [0xE5u8; 32], 12);
    let aud = fix_a.aud.clone();
    let cb = fix_a.cb;
    let holder_sk = fix_a.holder_sk.clone();
    let del_vc = fix_a.del_vc.clone();
    let batch_vc = fix_a.batch_vc.clone();
    let batch_id = fix_a.batch_id.clone();
    let c0 = fix_a.c0;
    let s0 = fix_a.s0;

    let mint_leaf_vp = |nonce: &str, note_j: u32| -> (Vec<u8>, LeafAddress) {
        let aud_dig = aud_context_digest(&aud);
        let nonce_dig = nonce_context_digest(nonce);
        let (_, eta) = derive_channel_nullifier_bytes(&s0, 1, note_j, 365, 64, &aud_dig, &nonce_dig, &cb);
        let proof = prove_ratchet_spend(
            &RatchetWitness { s0, note_j },
            &RatchetPublicStatement {
                c0,
                epoch_t: 1,
                t_max: 365,
                max_k: 64,
                note_j,
                aud_digest: aud_dig,
                nonce_digest: nonce_dig,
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
                epoch_t: 1,
                t_max: 365,
                max_k: 64,
                note_j,
            },
            &mut scbor,
        )
        .unwrap();
        let base_action = derive_oidc_login_action_digest(&aud, nonce, &cb);
        let vp = issue_channel_bound_vp(
            &holder_sk,
            nonce,
            &aud,
            cb,
            del_vc.clone(),
            batch_vc.clone(),
            InnerTornNoteProof {
                tx_digest: derive_channel_bound_tx_digest(&base_action, &aud, nonce, &cb),
                batch_id: batch_id.clone(),
                note_index: note_j as usize,
                merkle_proof: vec![],
                nullifier: eta,
                spend_proof: scbor,
            },
        )
        .unwrap();
        let leaf_addr = LeafAddress::derive(&aud, "/v1/oauth/token", 1, note_j as u64);
        (vp, leaf_addr)
    };

    // 1. Bind Node A on 127.0.0.1:0.
    let listener_a = TcpListener::bind("127.0.0.1:0").expect("bind node A");
    let addr_a = listener_a.local_addr().unwrap();
    let srv_a = TornNoteServer::new(
        PeerDescriptor::new([0xA1u8; 32], format!("http://{addr_a}")),
        ADMIN_TOKEN,
        "mesh2b",
    )
    .with_mesh_auth_key(mesh_key);
    srv_a.insert_tenant(fix_a.ctx);
    let shared_a = Arc::new(srv_a);
    let bg_a = Arc::clone(&shared_a);
    thread::spawn(move || {
        let _ = serve_proxy_with_clock(listener_a, bg_a, Arc::new(|| NOW_MS + 10));
    });

    // Burn valid Plonky3 leaf L_1 (note_j = 1) via POST /v1/oauth/token on Node A.
    let chall_req = format!("{{\"aud\":\"{aud}\",\"channel_binding\":\"{}\"}}", hex::encode(cb));
    let (st_c1, body_c1) = raw_tcp_http(
        addr_a,
        &format!(
            "POST /v1/auth/challenge HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: mesh2b\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            chall_req.len(),
            chall_req
        ),
    );
    assert_eq!(st_c1, 200);
    let ch1: ChallengeResponse = serde_json::from_str(&body_c1).unwrap();
    let (vp_l1, _) = mint_leaf_vp(&ch1.nonce, 1);
    let form_l1 = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &b64url_encode(&vp_l1)),
        ("audience", &aud),
        ("nonce", &ch1.nonce),
        ("channel_binding", &hex::encode(cb)),
    ]);
    let (st_t1, body_t1) = raw_tcp_http(
        addr_a,
        &format!(
            "POST /v1/oauth/token HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: mesh2b\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            form_l1.len(),
            form_l1
        ),
    );
    assert_eq!(st_t1, 200);
    let tok_l1: TokenExchangeResponse = serde_json::from_str(&body_t1).unwrap();
    let intro_l1_body = encode_form_urlencoded(&[("token", &tok_l1.access_token)]);
    let (_, raw_i1) = raw_tcp_http(
        addr_a,
        &format!(
            "POST /v1/oauth/introspect HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: mesh2b\r\nX-TornNote-RP-Auth: {RP_SECRET}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            intro_l1_body.len(),
            intro_l1_body
        ),
    );
    assert!(serde_json::from_str::<IntrospectResponse>(&raw_i1).unwrap().active);

    // Decoy leaf L_2 (note_j = 2) on Node A via POST /admin/v1/decoy-leaf.
    let decoy_l2 = format!(
        "{{\"tenant_id\":\"mesh2b\",\"aud\":\"{aud}\",\"route_scope\":\"/v1/oauth/token\",\"leaf_idx\":2,\"epoch_t\":1}}"
    );
    let (st_d2, _) = raw_tcp_http(
        addr_a,
        &format!(
            "POST /admin/v1/decoy-leaf HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            decoy_l2.len(),
            decoy_l2
        ),
    );
    assert_eq!(st_d2, 200);

    // 2. Boot Node B on 127.0.0.1:0 with mesh_peers = [addr_a] and bootstrap_ready = false.
    let listener_b = TcpListener::bind("127.0.0.1:0").expect("bind node B");
    let addr_b = listener_b.local_addr().unwrap();
    let srv_b = TornNoteServer::new(
        PeerDescriptor::new([0xB2u8; 32], format!("http://{addr_b}")),
        ADMIN_TOKEN,
        "mesh2b",
    )
    .with_mesh_auth_key(mesh_key)
    .with_mesh_peers(vec![addr_a.to_string()]);
    srv_b.insert_tenant(fix_b.ctx);
    let shared_b = Arc::new(srv_b);
    let bg_b = Arc::clone(&shared_b);
    thread::spawn(move || {
        let _ = serve_proxy_with_clock(listener_b, bg_b, Arc::new(|| NOW_MS + 20));
    });

    // Pre-hydration /readyz MUST return 503 Service Unavailable.
    let (st_ready_pre, _) = raw_tcp_http(
        addr_b,
        "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_ready_pre, 503);

    // Unauthenticated POST /mesh/v1/decoy-sync MUST return 401 with 0 state mutation.
    let unauth_decoy = format!(
        "{{\"tenant_id\":\"mesh2b\",\"leaf_addr_hex\":\"{}\",\"epoch_t\":1}}",
        hex::encode([0x77u8; 32])
    );
    let (st_unauth_mesh, _) = raw_tcp_http(
        addr_b,
        &format!(
            "POST /mesh/v1/decoy-sync HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            unauth_decoy.len(),
            unauth_decoy
        ),
    );
    assert_eq!(st_unauth_mesh, 401);
    assert_eq!(
        shared_b.with_tenant("mesh2b", |t| t.adapter.surgical_decoys.total_decoyed_leaves()),
        0
    );

    // 3. Trigger Node B's live 1-RTT TCP hydration against Node A -> /readyz flips to 200 OK & Psi_t converges!
    let hydrated_bytes = hydrate_server_from_mesh(&shared_b, "mesh2b").expect("live mesh hydration");
    assert!(hydrated_bytes > 0);
    let (st_ready_post, _) = raw_tcp_http(
        addr_b,
        "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_ready_post, 200);
    assert_eq!(
        shared_a.with_tenant("mesh2b", |t| t.current_psi()),
        shared_b.with_tenant("mesh2b", |t| t.current_psi())
    );

    // Helper to submit a leaf presentation to Node B and check whether it becomes active=true.
    let submit_leaf_to = |target_addr: std::net::SocketAddr, note_j: u32, leaf_ctx: Option<LeafAddress>| -> bool {
        let (st_c, body_c) = raw_tcp_http(
            target_addr,
            &format!(
                "POST /v1/auth/challenge HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: mesh2b\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                chall_req.len(),
                chall_req
            ),
        );
        assert_eq!(st_c, 200);
        let ch: ChallengeResponse = serde_json::from_str(&body_c).unwrap();
        let (vp, _) = mint_leaf_vp(&ch.nonce, note_j);
        let vp_b64 = b64url_encode(&vp);
        let cb_hex = hex::encode(cb);
        let mut pairs = vec![
            ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE.to_string()),
            ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP.to_string()),
            ("subject_token", vp_b64),
            ("audience", aud.clone()),
            ("nonce", ch.nonce),
            ("channel_binding", cb_hex),
            ("epoch_t", "1".to_string()),
        ];
        if let Some(la) = leaf_ctx {
            pairs.push(("leaf_idx", note_j.to_string()));
            pairs.push(("leaf_addr", hex::encode(la.0)));
        }
        let pair_refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let form = encode_form_urlencoded(&pair_refs);
        let (st_t, body_t) = raw_tcp_http(
            target_addr,
            &format!(
                "POST /v1/oauth/token HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: mesh2b\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                form.len(),
                form
            ),
        );
        assert_eq!(st_t, 200);
        let tok: TokenExchangeResponse = serde_json::from_str(&body_t).unwrap();
        let ib = encode_form_urlencoded(&[("token", &tok.access_token)]);
        let (_, raw_i) = raw_tcp_http(
            target_addr,
            &format!(
                "POST /v1/oauth/introspect HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: mesh2b\r\nX-TornNote-RP-Auth: {RP_SECRET}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                ib.len(),
                ib
            ),
        );
        serde_json::from_str::<IntrospectResponse>(&raw_i).unwrap().active
    };

    // 4. Verify L_1's nullifier is in Node B post-hydration, and presenting L_1 (replayed) or L_2 (decoyed) to B twists to -1!
    let (_, eta_l1) = derive_channel_nullifier_bytes(
        &s0,
        1,
        1,
        365,
        64,
        &aud_context_digest(&aud),
        &nonce_context_digest(&ch1.nonce),
        &cb,
    );
    assert!(
        shared_b.with_tenant("mesh2b", |t| t.adapter.registry.is_nullifier_spent(&eta_l1)),
        "Node B must have L_1 nullifier hydrated from Node A"
    );
    let b_nulls_before = shared_b.with_tenant("mesh2b", |t| t.adapter.nullifier_count());
    // Replay the exact VP spent on Node A (`form_l1`) against Node B -> hydrated nullifier twists to -1!
    let (st_t1_b, body_t1_b) = raw_tcp_http(
        addr_b,
        &format!(
            "POST /v1/oauth/token HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: mesh2b\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            form_l1.len(),
            form_l1
        ),
    );
    assert_eq!(st_t1_b, 200);
    let tok_t1_b: TokenExchangeResponse = serde_json::from_str(&body_t1_b).unwrap();
    let ib1_b = encode_form_urlencoded(&[("token", &tok_t1_b.access_token)]);
    let (_, raw_i1_b) = raw_tcp_http(
        addr_b,
        &format!(
            "POST /v1/oauth/introspect HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: mesh2b\r\nX-TornNote-RP-Auth: {RP_SECRET}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ib1_b.len(),
            ib1_b
        ),
    );
    assert!(
        !serde_json::from_str::<IntrospectResponse>(&raw_i1_b)
            .unwrap()
            .active,
        "L_1 spent on A must twist to -1 on B"
    );
    let l2_addr = LeafAddress::derive(&aud, "/v1/oauth/token", 1, 2);
    assert!(!submit_leaf_to(addr_b, 2, Some(l2_addr)), "L_2 decoyed on A must twist to -1 on B");
    assert_eq!(
        shared_b.with_tenant("mesh2b", |t| t.adapter.nullifier_count()),
        b_nulls_before
    );

    // 5. Configure Node A with mesh_peers = [addr_b] and broadcast decoy L_3 live over TCP!
    shared_a.set_mesh_peers(vec![addr_b.to_string()]);
    let decoy_l3 = format!(
        "{{\"tenant_id\":\"mesh2b\",\"aud\":\"{aud}\",\"route_scope\":\"/v1/oauth/token\",\"leaf_idx\":3,\"epoch_t\":1}}"
    );
    let (st_d3, _) = raw_tcp_http(
        addr_a,
        &format!(
            "POST /admin/v1/decoy-leaf HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            decoy_l3.len(),
            decoy_l3
        ),
    );
    assert_eq!(st_d3, 200);
    let l3_addr = LeafAddress::derive(&aud, "/v1/oauth/token", 1, 3);
    assert!(
        shared_b.with_tenant("mesh2b", |t| t.adapter.is_leaf_decoyed(l3_addr, 1)),
        "Node B must immediately receive live TCP decoy broadcast for L_3"
    );
    assert!(!submit_leaf_to(addr_b, 3, Some(l3_addr)), "L_3 must twist to -1 on Node B");

    // 6. Spend fresh L_4 on Node A -> immediately replicated to Node B via /mesh/v1/nullifier-sync!
    let (st_c4, body_c4) = raw_tcp_http(
        addr_a,
        &format!(
            "POST /v1/auth/challenge HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: mesh2b\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            chall_req.len(),
            chall_req
        ),
    );
    assert_eq!(st_c4, 200);
    let ch4: ChallengeResponse = serde_json::from_str(&body_c4).unwrap();
    let (vp_l4, _) = mint_leaf_vp(&ch4.nonce, 4);
    let form_l4 = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &b64url_encode(&vp_l4)),
        ("audience", &aud),
        ("nonce", &ch4.nonce),
        ("channel_binding", &hex::encode(cb)),
    ]);
    let (st_t4, _) = raw_tcp_http(
        addr_a,
        &format!(
            "POST /v1/oauth/token HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: mesh2b\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            form_l4.len(),
            form_l4
        ),
    );
    assert_eq!(st_t4, 200);
    let (_, eta_l4) = derive_channel_nullifier_bytes(
        &s0,
        1,
        4,
        365,
        64,
        &aud_context_digest(&aud),
        &nonce_context_digest(&ch4.nonce),
        &cb,
    );
    assert!(
        shared_b.with_tenant("mesh2b", |t| t.adapter.registry.is_nullifier_spent(&eta_l4)),
        "L_4 nullifier spent on Node A must be immediately replicated to Node B via /mesh/v1/nullifier-sync"
    );
    assert_eq!(
        shared_b.with_tenant("mesh2b", |t| t.adapter.nullifier_count()),
        b_nulls_before + 1
    );
    // Replaying L_4's VP onto Node B twists cleanly to sigma = -1 with 0 extra nullifiers!
    let (st_t4_replay, body_t4_replay) = raw_tcp_http(
        addr_b,
        &format!(
            "POST /v1/oauth/token HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: mesh2b\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            form_l4.len(),
            form_l4
        ),
    );
    assert_eq!(st_t4_replay, 200);
    let tok_t4_replay: TokenExchangeResponse = serde_json::from_str(&body_t4_replay).unwrap();
    let ib4 = encode_form_urlencoded(&[("token", &tok_t4_replay.access_token)]);
    let (_, raw_i4_replay) = raw_tcp_http(
        addr_b,
        &format!(
            "POST /v1/oauth/introspect HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: mesh2b\r\nX-TornNote-RP-Auth: {RP_SECRET}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ib4.len(),
            ib4
        ),
    );
    assert!(
        !serde_json::from_str::<IntrospectResponse>(&raw_i4_replay)
            .unwrap()
            .active,
        "L_4 spent on A must immediately twist to -1 on Node B"
    );
}

#[test]
fn gap_015_dns_srv_wire_parser_discovers_headless_peers() {
    use std::net::UdpSocket;
    use torn_note_server::discover_mesh_peers;

    let srv_sock = UdpSocket::bind("127.0.0.1:0").expect("bind mock DNS UDP");
    let dns_addr = srv_sock.local_addr().unwrap();

    thread::spawn(move || {
        let mut req = [0u8; 512];
        let (n, peer) = srv_sock.recv_from(&mut req).expect("recv DNS query");
        assert!(n >= 12);
        let tx_id = &req[0..2];
        // Question section ends after QNAME (0x00) + QTYPE(2) + QCLASS(2).
        let mut q_end = 12usize;
        while q_end < n && req[q_end] != 0 {
            q_end += 1 + req[q_end] as usize;
        }
        q_end += 5; // null terminator + QTYPE + QCLASS

        let mut resp = Vec::new();
        resp.extend_from_slice(tx_id);
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response, no error
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
        resp.extend_from_slice(&req[12..q_end]);

        let push_srv_answer = |out: &mut Vec<u8>, priority: u16, weight: u16, port: u16, labels: &[&str]| {
            out.extend_from_slice(&0xC00Cu16.to_be_bytes()); // compressed pointer to question QNAME
            out.extend_from_slice(&33u16.to_be_bytes()); // TYPE=SRV
            out.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
            out.extend_from_slice(&30u32.to_be_bytes()); // TTL=30
            let mut rdata = Vec::new();
            rdata.extend_from_slice(&priority.to_be_bytes());
            rdata.extend_from_slice(&weight.to_be_bytes());
            rdata.extend_from_slice(&port.to_be_bytes());
            for lbl in labels {
                rdata.push(lbl.len() as u8);
                rdata.extend_from_slice(lbl.as_bytes());
            }
            rdata.push(0x00);
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rdata);
        };

        // Out-of-order answers: priority 10 weight 20 first, then priority 5 weight 10.
        push_srv_answer(&mut resp, 10, 20, 8081, &["node-b", "mesh", "local"]);
        push_srv_answer(&mut resp, 5, 10, 8080, &["node-a", "mesh", "local"]);

        let _ = srv_sock.send_to(&resp, peer);
    });

    let peers = discover_mesh_peers(
        &[],
        Some("_mesh._tcp.torn-note.default.svc.cluster.local"),
        Some(dns_addr),
    );
    assert_eq!(
        peers,
        vec![
            "node-a.mesh.local:8080".to_string(),
            "node-b.mesh.local:8081".to_string(),
        ]
    );
}

#[test]
fn gap_012_http_parser_blocks_slowloris_oversized_headers_and_smuggling() {
    use std::time::{Duration, Instant};

    let fix = build_tenant_fixture("gap012", "https://api.gap012.example", true, [0xC1u8; 32], 13);
    let srv = TornNoteServer::new(
        PeerDescriptor::new([0x12u8; 32], "http://127.0.0.1"),
        ADMIN_TOKEN,
        "gap012",
    )
    .with_io_timeout(Duration::from_millis(150));
    srv.insert_tenant(fix.ctx);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind gap012");
    let addr = listener.local_addr().unwrap();
    let shared = Arc::new(srv);
    let srv_bg = Arc::clone(&shared);
    thread::spawn(move || {
        let _ = serve_proxy(listener, srv_bg);
    });

    // 1. Slowloris stall mid-header -> server times out cleanly (408 or closed) within bounded time.
    let t_slow = Instant::now();
    let mut slow_stream = TcpStream::connect(addr).expect("connect slowloris");
    slow_stream
        .write_all(b"POST /v1/auth/challenge HTTP/1.1\r\nHost: localhost\r\nX-Slow: partial")
        .unwrap();
    slow_stream.flush().unwrap();
    let mut slow_resp = String::new();
    let _ = slow_stream.read_to_string(&mut slow_resp);
    assert!(
        t_slow.elapsed() < Duration::from_secs(2),
        "Slowloris stalled past socket timeout"
    );
    if !slow_resp.is_empty() {
        assert!(
            slow_resp.starts_with("HTTP/1.1 408"),
            "expected 408 Request Timeout, got: {slow_resp}"
        );
    }

    // 2. Oversized header (> 16,384 B) -> 431 Request Header Fields Too Large.
    let big_hdr_val = "A".repeat(16_500);
    let (st_big_hdr, _) = raw_tcp_http(
        addr,
        &format!(
            "GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Big: {big_hdr_val}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(st_big_hdr, 431);

    // 3. Too many headers (> 64) -> 431 Request Header Fields Too Large.
    let mut many_hdrs = String::from("GET /healthz HTTP/1.1\r\nHost: localhost\r\n");
    for i in 0..66 {
        many_hdrs.push_str(&format!("X-H-{i}: 1\r\n"));
    }
    many_hdrs.push_str("Connection: close\r\n\r\n");
    let (st_many_hdrs, _) = raw_tcp_http(addr, &many_hdrs);
    assert_eq!(st_many_hdrs, 431);

    // 4. Duplicate Content-Length -> 400 Bad Request.
    let (st_dup_cl, _) = raw_tcp_http(
        addr,
        "POST /v1/auth/challenge HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert_eq!(st_dup_cl, 400);

    // 5. Transfer-Encoding: chunked smuggling -> 400 Bad Request.
    let (st_te, _) = raw_tcp_http(
        addr,
        "POST /v1/auth/challenge HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    );
    assert_eq!(st_te, 400);
}

#[test]
fn gap_013_per_tenant_concurrency_saturation_and_panic_isolation() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use torn_note_server::serve_proxy_with_clock;

    let fix_a = build_tenant_fixture("tenant-a", "https://a.example", true, [0xD1u8; 32], 14);
    let fix_b = build_tenant_fixture("tenant-b", "https://b.example", true, [0xD2u8; 32], 15);
    let srv = TornNoteServer::new(
        PeerDescriptor::new([0x13u8; 32], "http://127.0.0.1"),
        ADMIN_TOKEN,
        "tenant-a",
    )
    .with_max_concurrent_requests(2);
    srv.insert_tenant(fix_a.ctx);
    srv.insert_tenant(fix_b.ctx);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind gap013");
    let addr = listener.local_addr().unwrap();
    let shared = Arc::new(srv);

    // Clock hook supports: (a) deterministic blocking on first 2 saturation requests, and
    // (b) single-shot panic injection to verify catch_unwind isolation.
    let hold_gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let hold_enabled = Arc::new(AtomicBool::new(false));
    let panic_next = Arc::new(AtomicBool::new(false));
    let entered_count = Arc::new(AtomicUsize::new(0));

    let clk_gate = Arc::clone(&hold_gate);
    let clk_hold = Arc::clone(&hold_enabled);
    let clk_panic = Arc::clone(&panic_next);
    let clk_entered = Arc::clone(&entered_count);
    let srv_bg = Arc::clone(&shared);
    thread::spawn(move || {
        let _ = serve_proxy_with_clock(
            listener,
            srv_bg,
            Arc::new(move || {
                if clk_panic.swap(false, Ordering::SeqCst) {
                    panic!("simulated request panic in gap013");
                }
                if clk_hold.load(Ordering::SeqCst) {
                    clk_entered.fetch_add(1, Ordering::SeqCst);
                    let (lk, cv) = &*clk_gate;
                    let mut released = lk.lock().unwrap();
                    while !*released {
                        released = cv.wait(released).unwrap();
                    }
                }
                NOW_MS + 50
            }),
        );
    });

    // 1. Per-tenant isolation + lock-free /healthz & /readyz:
    // Hold tenant-a's compute Mutex while concurrently hitting /healthz, /readyz, and tenant-b!
    let tenant_a_handle = shared.get_tenant("tenant-a").unwrap();
    let _hold_a = tenant_a_handle.lock().unwrap();

    let t_par = Instant::now();
    let (st_h, _) = raw_tcp_http(
        addr,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_h, 200);
    let (st_r_global, _) = raw_tcp_http(
        addr,
        "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_r_global, 200);
    let (st_r_a, _) = raw_tcp_http(
        addr,
        "GET /readyz HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: tenant-a\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_r_a, 200);
    let ch_b = "{\"aud\":\"https://b.example\",\"channel_binding\":\"1111111111111111111111111111111111111111111111111111111111111111\"}";
    let (st_b, _) = raw_tcp_http(
        addr,
        &format!(
            "POST /v1/auth/challenge HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: tenant-b\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ch_b.len(),
            ch_b
        ),
    );
    assert_eq!(st_b, 200);
    assert!(t_par.elapsed() < Duration::from_secs(1));
    drop(_hold_a);

    // 2. Bounded concurrency saturation (max_concurrent = 2): hold 2 requests -> 3rd gets 503 Retry-After: 1.
    hold_enabled.store(true, Ordering::SeqCst);
    let (tx1, rx1) = mpsc::channel();
    let (tx2, rx2) = mpsc::channel();
    let h1 = thread::spawn(move || {
        let res = raw_tcp_http(
            addr,
            "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let _ = tx1.send(res);
    });
    let h2 = thread::spawn(move || {
        let res = raw_tcp_http(
            addr,
            "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let _ = tx2.send(res);
    });
    for _ in 0..100 {
        if entered_count.load(Ordering::SeqCst) >= 2 && shared.in_flight_count() == 2 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(shared.in_flight_count(), 2);

    let mut s3 = TcpStream::connect(addr).expect("connect 3rd saturated");
    s3.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    s3.flush().unwrap();
    let mut raw_3 = String::new();
    s3.read_to_string(&mut raw_3).unwrap();
    let (head_3, _) = raw_3.split_once("\r\n\r\n").unwrap();
    assert!(
        head_3.starts_with("HTTP/1.1 503 Service Unavailable"),
        "expected 503 on saturation, got: {head_3}"
    );
    assert!(head_3.contains("Retry-After: 1"));

    // Release held requests and verify server recovers cleanly.
    hold_enabled.store(false, Ordering::SeqCst);
    {
        let (lk, cv) = &*hold_gate;
        *lk.lock().unwrap() = true;
        cv.notify_all();
    }
    assert_eq!(rx1.recv().unwrap().0, 200);
    assert_eq!(rx2.recv().unwrap().0, 200);
    h1.join().unwrap();
    h2.join().unwrap();
    for _ in 0..50 {
        if shared.in_flight_count() == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let (st_after_sat, _) = raw_tcp_http(
        addr,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_after_sat, 200);

    // 3. Panic containment: panicking handler returns 500 Internal Server Error, and subsequent
    // requests + poisoned-tenant recovery remain healthy!
    panic_next.store(true, Ordering::SeqCst);
    let (st_panic, _) = raw_tcp_http(
        addr,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_panic, 500);

    // Also poison tenant-a's mutex deliberately and verify tenant-a + tenant-b still serve 200 OK.
    let poison_handle = shared.get_tenant("tenant-a").unwrap();
    let _ = thread::spawn(move || {
        let _g = poison_handle.lock().unwrap();
        panic!("deliberate tenant-a mutex poison");
    })
    .join();
    let ch_a = "{\"aud\":\"https://a.example\",\"channel_binding\":\"1111111111111111111111111111111111111111111111111111111111111111\"}";
    let (st_a_after_poison, _) = raw_tcp_http(
        addr,
        &format!(
            "POST /v1/auth/challenge HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: tenant-a\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ch_a.len(),
            ch_a
        ),
    );
    assert_eq!(st_a_after_poison, 200);
}

#[test]
fn gap_014_server_bootstrap_enables_constant_time_padder_by_default() {
    use std::time::{Duration, Instant};
    use torn_note_server::{
        default_padder_from_secrets, load_bootstrap_secrets_with_args_from, ServerBootstrapConfig,
    };

    let missing_dir = std::env::temp_dir().join("torn-note-gap014-no-secrets");
    let _ = std::fs::remove_dir_all(&missing_dir);

    // 1. Default bootstrap enables padder with floor == 6_000 us.
    let default_args = vec!["torn-note-server".to_string(), "--dev-ephemeral".to_string()];
    let cfg_default: ServerBootstrapConfig =
        load_bootstrap_secrets_with_args_from(&default_args, &missing_dir, |_| None).unwrap();
    assert_eq!(cfg_default.padder_floor_us, 6_000);
    assert!(!cfg_default.disable_padder);
    let padder_default = default_padder_from_secrets(&cfg_default);
    assert!(padder_default.enabled);
    assert_eq!(padder_default.target_floor_ns, 6_000_000);

    // 2. TORN_PADDER_FLOOR_US overrides floor; --disable-padder explicitly opts out.
    let cfg_override = load_bootstrap_secrets_with_args_from(
        &default_args,
        &missing_dir,
        |k| match k {
            "TORN_PADDER_FLOOR_US" => Some("10000".to_string()),
            _ => None,
        },
    )
    .unwrap();
    assert_eq!(cfg_override.padder_floor_us, 10_000);
    let padder_10ms = default_padder_from_secrets(&cfg_override);
    assert!(padder_10ms.enabled);
    assert_eq!(padder_10ms.target_floor_ns, 10_000_000);

    let disabled_args = vec![
        "torn-note-server".to_string(),
        "--dev-ephemeral".to_string(),
        "--disable-padder".to_string(),
    ];
    let cfg_disabled =
        load_bootstrap_secrets_with_args_from(&disabled_args, &missing_dir, |_| None).unwrap();
    assert!(cfg_disabled.disable_padder);
    assert!(!default_padder_from_secrets(&cfg_disabled).enabled);

    // 3. Live TornNoteServer with 10_000 us floor pads invalid CBOR shadow probes >= 9 ms.
    let mut fix = build_tenant_fixture("gap014", "https://api.gap014.example", true, [0xE4u8; 32], 16);
    let k_trap = [0xE4u8; 32];
    let reporter_sk = sk_seed(b"gap014-rep");
    let padded_klein = KleinBottleStateMachine::new(k_trap, reporter_sk.clone(), padder_10ms.clone());
    fix.ctx = TenantContext::new(
        "gap014",
        TornNoteAdapter::new(
            padded_klein,
            fix.ctx.adapter.config,
            fix.ctx.adapter.registry,
            fix.ctx.adapter.trust_log,
            fix.ctx.adapter.witnesses,
        ),
        "kid-v1",
        k_trap,
        reporter_sk,
        padder_10ms,
        true,
    );
    let srv = TornNoteServer::new(
        PeerDescriptor::new([0x14u8; 32], "http://127.0.0.1"),
        ADMIN_TOKEN,
        "gap014",
    );
    srv.insert_tenant(fix.ctx);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind gap014");
    let addr = listener.local_addr().unwrap();
    let shared = Arc::new(srv);
    let srv_bg = Arc::clone(&shared);
    thread::spawn(move || {
        let _ = serve_proxy(listener, srv_bg);
    });

    let bad_form = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &b64url_encode(b"invalid-cbor-probe")),
        ("audience", "https://api.gap014.example"),
        ("nonce", "nonexistent-nonce"),
        ("channel_binding", &"11".repeat(32)),
    ]);
    let t0 = Instant::now();
    let (st, _) = raw_tcp_http(
        addr,
        &format!(
            "POST /v1/oauth/token HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: gap014\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            bad_form.len(),
            bad_form
        ),
    );
    let elapsed = t0.elapsed();
    assert_eq!(st, 200);
    assert!(
        elapsed >= Duration::from_millis(9),
        "expected padded shadow latency >= 9ms, got {:?}",
        elapsed
    );
}

#[test]
fn gap_020_psi_rejects_xor_cancellation_collision() {
    use std::collections::BTreeSet;
    use torn_note_mesh::psi::compute_psi;

    let a = [0x11u8; 32];
    let b = [0x22u8; 32];
    let c = [0x33u8; 32];
    // Choose d such that (c ^ d) == (a ^ b), triggering a linear XOR collision under naive XOR.
    let mut d = [0u8; 32];
    for i in 0..32 {
        d[i] = a[i] ^ b[i] ^ c[i];
    }
    assert_eq!(
        a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect::<Vec<u8>>(),
        c.iter().zip(d.iter()).map(|(x, y)| x ^ y).collect::<Vec<u8>>()
    );

    let set_ab: BTreeSet<[u8; 32]> = [a, b].into_iter().collect();
    let set_ba: BTreeSet<[u8; 32]> = [b, a].into_iter().collect();
    let set_cd: BTreeSet<[u8; 32]> = [c, d].into_iter().collect();

    let psi_ab = compute_psi(1, &set_ab, &BTreeSet::new(), &BTreeSet::new());
    let psi_ba = compute_psi(1, &set_ba, &BTreeSet::new(), &BTreeSet::new());
    let psi_cd = compute_psi(1, &set_cd, &BTreeSet::new(), &BTreeSet::new());

    assert_eq!(psi_ab, psi_ba, "sorted Merkle Psi_t must remain order-independent");
    assert_ne!(
        psi_ab, psi_cd,
        "collision-resistant Psi_t MUST distinguish {{A, B}} from XOR-colliding {{C, D}}"
    );
}

#[test]
fn gap_023_metrics_requires_auth_escapes_labels_and_readyz_gates_all_v1_routes() {
    // 1. Unhydrated tenant (bootstrap_ready = false) blocks ALL /v1/* routes with 503
    //    and returns uniform non-enumerating 503 JSON on /readyz.
    let unready_fix =
        build_tenant_fixture("gap023-unready", "https://api.gap023.example", false, [0x23u8; 32], 1);
    let srv = TornNoteServer::new(
        PeerDescriptor::new([0x23u8; 32], "http://127.0.0.1:0"),
        ADMIN_TOKEN,
        "gap023-unready",
    )
    .with_metrics_token("metrics-secret-gap023");
    srv.insert_tenant(unready_fix.ctx);

    for (method, path) in [
        ("POST", "/v1/auth/challenge"),
        ("POST", "/v1/oauth/token"),
        ("POST", "/v1/oauth/introspect"),
        ("GET", "/v1/envoy/ext-authz"),
        ("POST", "/v1/envoy/ext-authz"),
    ] {
        let resp = srv.handle_http_request(
            &make_req(method, path, Some("gap023-unready"), None, &[], vec![]),
            NOW_MS + 10,
        );
        assert_eq!(
            resp.status, 503,
            "unhydrated pod must reject {method} {path} with 503"
        );
    }

    let r1 = srv.handle_http_request(
        &make_req("GET", "/readyz", Some("gap023-unready"), None, &[], vec![]),
        NOW_MS + 11,
    );
    let r_unknown = srv.handle_http_request(
        &make_req("GET", "/readyz", Some("does-not-exist-tenant"), None, &[], vec![]),
        NOW_MS + 12,
    );
    assert_eq!(r1.status, 503);
    assert_eq!(r_unknown.status, 503);
    assert_eq!(
        r1.body, r_unknown.body,
        "/readyz 503 body must not enumerate whether X-Tenant-Id exists"
    );

    // 2. /metrics requires Bearer auth (401 without or with wrong token; 200 with valid token)
    //    and escapes Prometheus labels (\, ", newline) against metric label injection.
    let tricky_id = "evil\"}\nfake_metric{p=\"1\\2";
    let tricky_fix =
        build_tenant_fixture(tricky_id, "https://api.tricky.example", true, [0x24u8; 32], 2);
    srv.insert_tenant(tricky_fix.ctx);

    let unauth_m = srv.handle_http_request(
        &make_req("GET", "/metrics", None, None, &[], vec![]),
        NOW_MS + 20,
    );
    assert_eq!(unauth_m.status, 401);

    let bad_auth_m = srv.handle_http_request(
        &make_req(
            "GET",
            "/metrics",
            None,
            None,
            &[("authorization", "Bearer wrong-metrics-token")],
            vec![],
        ),
        NOW_MS + 21,
    );
    assert_eq!(bad_auth_m.status, 401);

    let ok_m = srv.handle_http_request(
        &make_req(
            "GET",
            "/metrics",
            None,
            None,
            &[("authorization", "Bearer metrics-secret-gap023")],
            vec![],
        ),
        NOW_MS + 22,
    );
    assert_eq!(ok_m.status, 200);
    let txt = String::from_utf8(ok_m.body).unwrap();
    assert!(!txt.contains("\nfake_metric{"));
    assert!(txt.contains("evil\\\"}\\nfake_metric{p=\\\"1\\\\2"));
}
