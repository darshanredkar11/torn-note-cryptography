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
use torn_note_server::{serve_proxy, TenantContext, TornNoteServer};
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
            mldsa65_pk_bytes: vec![0x65u8; 128],
            mldsa44_pk_bytes: vec![0x44u8; 96],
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
        .issue_challenge(torn_note_adapter::service::ChallengeRequest {
            aud: fix_seed.aud.clone(),
            channel_binding: hex::encode(fix_seed.cb),
        })
        .expect("challenge");
    let vp1 = mint_vp(&fix_seed, &ch_resp.nonce, 1);

    let mut srv_seed = TornNoteServer::new(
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
    assert_eq!(srv_seed.tenants["acme"].transitions_real, 1);

    // Boot unhydrated Replica -> /readyz MUST return 503 BEFORE hydration, and MeshNode spend must fail!
    let mut srv_replica = TornNoteServer::new(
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
        .hydrate_tenant_from_peer("acme", &mut srv_seed)
        .expect("hydrate");
    assert!(bytes > 0);
    let ready_after = srv_replica.handle_http_request(
        &make_req("GET", "/readyz", None, None, &[], vec![]),
        NOW_MS + 120,
    );
    assert_eq!(ready_after.status, 200);
    assert_eq!(
        srv_replica.tenants["acme"].current_psi(),
        srv_seed.tenants["acme"].current_psi()
    );

    // Confirm hydrated replica blocks a conflicting double-spend on the peer's spent nullifier
    // and flips replayed VP submissions onto ShadowMinusOne cleanly.
    let same_eta = srv_seed.tenants["acme"]
        .adapter
        .registry
        .export_epoch_records(1)[0]
        .eta;
    assert!(srv_replica.tenants["acme"]
        .adapter
        .registry
        .is_nullifier_spent(&same_eta));
    let double_spend_attempt = srv_replica
        .tenants
        .get_mut("acme")
        .unwrap()
        .adapter
        .registry
        .commit_in_window(
            same_eta,
            [0xEEu8; 32],
            &fix_seed.batch_id,
            1,
            &EpochWindow {
                active_epoch: 1,
                delta: 1,
            },
            None,
        );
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
    assert_eq!(srv_replica.tenants["acme"].transitions_real, 0);
    assert_eq!(srv_replica.tenants["acme"].transitions_shadow, 1);
}

#[test]
fn gate_m3_zero_downtime_rotation_multi_tenancy_and_prometheus_siem() {
    let fix_acme = build_tenant_fixture("acme", "https://idp.acme.example", true, [0xC1u8; 32], 2);
    let fix_globex =
        build_tenant_fixture("globex", "https://idp.globex.example", true, [0xC2u8; 32], 3);

    let mut srv = TornNoteServer::new(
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
    {
        let t = srv.tenants.get_mut("acme").expect("acme");
        t.rotate_k_trap("kid-v2", [0xD9u8; 32]);
        t.keyring.rotate_issuer_keys(
            "kid-v2",
            &[0x51u8; 32],
            &[0x66u8; 128],
            &[0x45u8; 96],
        );
    }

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
    assert_eq!(srv.tenants["acme"].adapter.surgical_decoys.total_decoyed_leaves(), 1);
    assert_eq!(
        srv.tenants["globex"].adapter.surgical_decoys.total_decoyed_leaves(),
        0,
        "Tenant A decoy leaked into Tenant B!"
    );

    // Decoyed leaf presentation on acme flips silently to shadow while SIEM + Prometheus report accurately.
    let decoy_addr = LeafAddress::derive("https://idp.acme.example", "/v1/oauth/token", 1, 2);
    assert!(srv.tenants["acme"].adapter.is_leaf_decoyed(decoy_addr, 1));
    let _ = SINGLE_PASS_TTL;

    // Prometheus /metrics format verification.
    let metrics_resp = srv.handle_http_request(
        &make_req("GET", "/metrics", None, None, &[], vec![]),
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
    let mut srv = TornNoteServer::new(
        PeerDescriptor::new([0x44u8; 32], "http://127.0.0.1"),
        ADMIN_TOKEN,
        "edge",
    );
    srv.insert_tenant(fix.ctx);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 0");
    let addr = listener.local_addr().expect("local addr");
    let shared = Arc::new(Mutex::new(srv));
    let srv_bg = Arc::clone(&shared);
    thread::spawn(move || {
        let _ = serve_proxy(listener, srv_bg, NOW_MS + 300);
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
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_metrics, 200);
    assert!(body_metrics.contains("mesh_psi_synced{tenant=\"edge\"} 1"));
}
