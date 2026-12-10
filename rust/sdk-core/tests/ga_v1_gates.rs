use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use serde::Deserialize;
use torn_note_adapter::codec::b64url_decode;
use torn_note_adapter::http::HttpRequest;
use torn_note_adapter::service::{ChallengeResponse, IntrospectResponse, TokenExchangeResponse, TornNoteAdapter, TornNoteAdapterConfig};
use torn_note_mesh::discovery::PeerDescriptor;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_sdk_core::ffi::{
    torn_note_sdk_advance_epoch, torn_note_sdk_build_rfc8693_token_exchange_body,
    torn_note_sdk_enroll_device, torn_note_sdk_free_buffer, torn_note_sdk_mint_single_pass_vp,
};
use torn_note_sdk_core::{
    advance_epoch, build_rfc8693_token_exchange_body, enroll_device, mint_single_pass_vp,
    DeviceState, HashProfile, GA_GOLDEN_SEED_U64,
};
use torn_note_server::{TenantContext, TornNoteServer};
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, TrustLogEvent};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::{
    issue_batch_manifest_vc, issue_delegation_vc, RevocationView,
};
use torn_note_vc_envelope::klein_manifold::{ConstantTimeTwistPadder, KleinBottleStateMachine};
use torn_note_vc_envelope::models::{
    BatchManifestSubjectClaims, DelegationSubjectClaims, TransparencyLogEvidence,
    EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
};
use torn_note_zk_stark::verify_epoch_checkpoint;

const NOW_MS: u64 = 1_796_000_000_000;
const RP_SECRET: &str = "ga-v1-rp-secret";
const ADMIN_TOKEN: &str = "ga-v1-admin-secret";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn sk(label: &[u8]) -> SigningKey {
    SigningKey::from_bytes(blake3::hash(label).as_bytes())
}

#[derive(Deserialize)]
struct GoldenProfile {
    pqc_profile: String,
    c0_hex: String,
    leaf_addr_hex: String,
    nullifier_hex: String,
    tx_digest_hex: String,
    nonce: String,
    delegation_vc_cose_hex: String,
    batch_manifest_vc_cose_hex: String,
    authorization_vp_cose_hex: String,
    rfc8693_form_body: String,
    access_token_b64u: String,
    next_challenge_b64u: String,
    opaque_token_cbor_bytes: usize,
    next_challenge_cbor_bytes: usize,
}

#[derive(Deserialize)]
struct GoldenDoc {
    contract_version: String,
    seed_hex: String,
    aud: String,
    route_scope: String,
    channel_binding_hex: String,
    blake3: GoldenProfile,
    shake256: GoldenProfile,
}

fn build_server_for_tag(tag: &str, c0: [u8; 32]) -> (TornNoteServer, Vec<u8>, Vec<u8>, String) {
    let origin = format!("torn-note.ga-v1/{tag}");
    let root_sk = sk(b"TORN-GA-V1/root");
    let root_pk = root_sk.verifying_key().to_bytes();
    let log_sk = sk(b"TORN-GA-V1/log");
    let log_pk = log_sk.verifying_key().to_bytes();
    let del_sk = sk(b"TORN-GA-V1/delegate");

    let mut witnesses: Vec<Witness> = (0..4u8)
        .map(|i| {
            let mut w = Witness::new(format!("ga-w{i}"), sk(&[b'G', b'W', i]));
            w.register_log(&origin, log_pk);
            w
        })
        .collect();
    let policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 86_400_000,
    };
    let mut log = TrustLog::new(&origin, log_sk, root_pk, policy.clone()).expect("trust log");

    let batch_id = format!("ga-v1-batch-{tag}");
    let cert_id = format!("ga-v1-cert-{tag}");
    let del_id = format!("ga-v1-del-{tag}");

    let cert = DelegationCert::sign(
        &root_sk,
        &del_id,
        del_sk.verifying_key().to_bytes(),
        16,
        8,
        "oidc:passwordless",
        NOW_MS + 3_600_000,
        1,
    );
    let batch = BatchManifest::sign(&del_sk, &del_id, &batch_id, 0, 16, c0);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let del_entry = log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, NOW_MS)
        .expect("del append");
    let batch_entry = log
        .append_with_witnesses(TrustLogEvent::Batch(batch), &mut wrefs, NOW_MS + 1)
        .expect("batch append");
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
            max_note_count: 16,
            max_batches: 8,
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
            note_count: 16,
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

    let rev_view = RevocationView::from_trust_log(&log, 1).expect("rev");
    let shard_keys: Vec<SigningKey> = (0..4u8).map(|i| sk(&[b'G', b'S', i])).collect();
    let reg = NullifierRegistry::new(format!("ga-reg-{tag}"), shard_keys).expect("reg");
    let k_trap = *blake3::hash(b"TORN-GA-V1/k_trap").as_bytes();
    let rep_sk = sk(b"TORN-GA-V1/reporter");
    let klein = KleinBottleStateMachine::new(
        k_trap,
        rep_sk.clone(),
        ConstantTimeTwistPadder::disabled(),
    );

    let adapter = TornNoteAdapter::new(
        klein,
        TornNoteAdapterConfig {
            trusted_root_pk: root_pk,
            trusted_log_pk: log.log_public_key(),
            trusted_log_origin: origin,
            witness_policy: policy,
            revocation_view: rev_view,
            epoch_window: EpochWindow {
                active_epoch: 1,
                delta: 1,
            },
            rp_introspect_secret: RP_SECRET.to_string(),
            challenge_secret: *blake3::hash(b"TORN-GA-V1/challenge").as_bytes(),
            legacy_ed25519_pk: sk(b"TORN-GA-V1/jwks").verifying_key().to_bytes(),
            mldsa65_pk_bytes: vec![0x65u8; 128],
            mldsa44_pk_bytes: vec![0x44u8; 96],
        },
        reg,
        log,
        witnesses,
    );

    let ctx = TenantContext::new(
        "default",
        adapter,
        "kid-ga-v1",
        k_trap,
        rep_sk,
        ConstantTimeTwistPadder::disabled(),
        true,
    );
    let mut srv = TornNoteServer::new(
        PeerDescriptor::new([0x77u8; 32], "http://torn-note-server:8080"),
        ADMIN_TOKEN,
        "default",
    );
    srv.insert_tenant(ctx);
    (srv, del_vc, batch_vc, batch_id)
}

fn make_req(method: &str, path: &str, hdrs: &[(&str, &str)], body: Vec<u8>) -> HttpRequest {
    let mut headers = BTreeMap::new();
    for (k, v) in hdrs {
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

#[test]
fn gate_g1_v1_wire_contract_golden_parity() {
    let raw = fs::read_to_string(repo_root().join("spec/v1-golden-vectors.json"))
        .expect("read spec/v1-golden-vectors.json");
    let golden: GoldenDoc = serde_json::from_str(&raw).expect("parse golden JSON");
    assert_eq!(golden.contract_version, "1.0.0");
    assert_eq!(golden.seed_hex, format!("0x{:016X}", GA_GOLDEN_SEED_U64));

    let seed = *blake3::hash(&GA_GOLDEN_SEED_U64.to_be_bytes()).as_bytes();
    let cb: [u8; 32] = hex::decode(&golden.channel_binding_hex)
        .unwrap()
        .try_into()
        .unwrap();

    for (profile, gp, tag) in [
        (HashProfile::Blake3, &golden.blake3, "blake3"),
        (HashProfile::Shake256, &golden.shake256, "shake256"),
    ] {
        assert_eq!(gp.opaque_token_cbor_bytes, 203);
        assert_eq!(gp.next_challenge_cbor_bytes, 416);
        assert_eq!(
            b64url_decode(&gp.access_token_b64u).unwrap().len(),
            203
        );
        assert_eq!(
            b64url_decode(&gp.next_challenge_b64u).unwrap().len(),
            416
        );

        let mut state = enroll_device(seed, 365, 16, profile).expect("enroll");
        assert_eq!(hex::encode(state.c0), gp.c0_hex);

        let del_vc = hex::decode(&gp.delegation_vc_cose_hex).unwrap();
        let batch_vc = hex::decode(&gp.batch_manifest_vc_cose_hex).unwrap();
        let batch_id = format!("ga-v1-batch-{tag}");

        let minted = mint_single_pass_vp(
            &mut state,
            &del_vc,
            &batch_vc,
            &batch_id,
            &golden.aud,
            &golden.route_scope,
            &gp.nonce,
            cb,
        )
        .expect("mint");
        assert_eq!(hex::encode(minted.nullifier), gp.nullifier_hex);
        assert_eq!(hex::encode(minted.tx_digest), gp.tx_digest_hex);
        assert_eq!(hex::encode(minted.leaf_context.leaf_addr.0), gp.leaf_addr_hex);
        assert_eq!(minted.pqc_profile, gp.pqc_profile);

        // Verify the stored golden VP and RFC 8693 body directly against a fresh TornNoteServer!
        let (mut srv, _, _, _) = build_server_for_tag(tag, state.c0);
        let ch = srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/auth/challenge",
                &[("content-type", "application/json")],
                format!(
                    "{{\"aud\":\"{}\",\"channel_binding\":\"{}\"}}",
                    golden.aud, golden.channel_binding_hex
                )
                .into_bytes(),
            ),
            NOW_MS + 10,
        );
        let ch_parsed: ChallengeResponse = serde_json::from_slice(&ch.body).unwrap();
        assert_eq!(ch_parsed.nonce, gp.nonce);

        let stored_vp = hex::decode(&gp.authorization_vp_cose_hex).unwrap();
        assert!(stored_vp.len() > 100_000);
        let tok_http = srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/token",
                &[("content-type", "application/x-www-form-urlencoded")],
                gp.rfc8693_form_body.as_bytes().to_vec(),
            ),
            NOW_MS + 20,
        );
        assert_eq!(tok_http.status, 200);
        let tok_resp: TokenExchangeResponse = serde_json::from_slice(&tok_http.body).unwrap();
        assert_eq!(tok_resp.access_token.len(), 271);
        assert_eq!(tok_resp.next_challenge.len(), 555);

        let intro_http = srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/introspect",
                &[
                    ("content-type", "application/json"),
                    ("x-tornnote-rp-auth", RP_SECRET),
                ],
                format!("{{\"token\":\"{}\"}}", tok_resp.access_token).into_bytes(),
            ),
            NOW_MS + 30,
        );
        let intro: IntrospectResponse = serde_json::from_slice(&intro_http.body).unwrap();
        assert!(intro.active, "golden vector {tag} failed server introspection");

        // Advance epoch cleanly and verify O(1) EpochCheckpoint + secret wipe.
        let prev_secret = state.epoch_secret_bytes();
        advance_epoch(&mut state).expect("advance epoch");
        assert_eq!(state.epoch_t, 2);
        assert_ne!(state.epoch_secret_bytes(), prev_secret);
        verify_epoch_checkpoint(&state.checkpoint).expect("verify epoch 2 checkpoint");
    }
}

#[test]
fn gate_g2_full_sdk_to_server_klein_bottle_e2e_and_ffi() {
    let seed = *blake3::hash(&GA_GOLDEN_SEED_U64.to_be_bytes()).as_bytes();
    let mut state = enroll_device(seed, 365, 16, HashProfile::Blake3).expect("enroll");
    let (mut srv, del_vc, batch_vc, batch_id) = build_server_for_tag("e2e", state.c0);
    let aud = "https://e2e.tornnote.example";
    let cb = [0x91u8; 32];

    // Also test the C-ABI FFI enroll + advance_epoch boundary directly!
    unsafe {
        let b_state = torn_note_sdk_enroll_device(seed.as_ptr(), 32, 365, 16, 0);
        assert_eq!(b_state.status, 0);
        let state_slice = core::slice::from_raw_parts(b_state.ptr, b_state.len);
        let parsed_ffi: DeviceState = serde_json::from_slice(state_slice).unwrap();
        assert_eq!(parsed_ffi.c0, state.c0);
        let b_adv = torn_note_sdk_advance_epoch(b_state.ptr, b_state.len);
        assert_eq!(b_adv.status, 0);
        let adv_slice = core::slice::from_raw_parts(b_adv.ptr, b_adv.len);
        let adv_state: DeviceState = serde_json::from_slice(adv_slice).unwrap();
        assert_eq!(adv_state.epoch_t, 2);
        assert_ne!(adv_state.epoch_secret_bytes(), parsed_ffi.epoch_secret_bytes());
        torn_note_sdk_free_buffer(b_adv);
        torn_note_sdk_free_buffer(b_state);
    }

    // 1. Honest SDK -> Server -> Klein Bottle (+1) -> RFC 7662 Introspect (active: true)
    let ch1: ChallengeResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/auth/challenge",
                &[("content-type", "application/json")],
                format!("{{\"aud\":\"{aud}\",\"channel_binding\":\"{}\"}}", hex::encode(cb)).into_bytes(),
            ),
            NOW_MS + 100,
        )
        .body,
    )
    .unwrap();

    let minted = mint_single_pass_vp(
        &mut state,
        &del_vc,
        &batch_vc,
        &batch_id,
        aud,
        "/v1/oauth/token",
        &ch1.nonce,
        cb,
    )
    .expect("mint");
    let form_body = build_rfc8693_token_exchange_body(
        &minted.authorization_vp_cose,
        aud,
        &ch1.nonce,
        cb,
        &minted.pqc_profile,
        Some(&minted.leaf_context),
    );

    // Exercise C-ABI FFI minting + body builder too!
    unsafe {
        let build_req = serde_json::json!({
            "vp_cose_hex": hex::encode(&minted.authorization_vp_cose),
            "aud": aud,
            "nonce": ch1.nonce,
            "channel_binding_hex": hex::encode(cb),
            "pqc_profile": minted.pqc_profile,
            "leaf_context": minted.leaf_context,
        })
        .to_string();
        let ffi_body_buf = torn_note_sdk_build_rfc8693_token_exchange_body(
            build_req.as_ptr(),
            build_req.len(),
        );
        assert_eq!(ffi_body_buf.status, 0);
        let ffi_body = core::slice::from_raw_parts(ffi_body_buf.ptr, ffi_body_buf.len);
        assert_eq!(ffi_body, form_body.as_slice());
        torn_note_sdk_free_buffer(ffi_body_buf);

        let mint_req = serde_json::json!({
            "state": enroll_device(seed, 365, 16, HashProfile::Blake3).unwrap(),
            "delegation_vc_hex": hex::encode(&del_vc),
            "batch_manifest_vc_hex": hex::encode(&batch_vc),
            "batch_id": batch_id,
            "aud": aud,
            "route_scope": "/v1/oauth/token",
            "nonce": ch1.nonce,
            "channel_binding_hex": hex::encode(cb),
        })
        .to_string();
        let ffi_mint_buf = torn_note_sdk_mint_single_pass_vp(mint_req.as_ptr(), mint_req.len());
        assert_eq!(ffi_mint_buf.status, 0);
        torn_note_sdk_free_buffer(ffi_mint_buf);
    }

    let ok_tok_http = srv.handle_http_request(
        &make_req(
            "POST",
            "/v1/oauth/token",
            &[("content-type", "application/x-www-form-urlencoded")],
            form_body.clone(),
        ),
        NOW_MS + 110,
    );
    assert_eq!(ok_tok_http.status, 200);
    let ok_tok: TokenExchangeResponse = serde_json::from_slice(&ok_tok_http.body).unwrap();
    assert!(ok_tok.access_token.len() < 300);

    let intro1: IntrospectResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/introspect",
                &[
                    ("content-type", "application/json"),
                    ("x-tornnote-rp-auth", RP_SECRET),
                ],
                format!("{{\"token\":\"{}\"}}", ok_tok.access_token).into_bytes(),
            ),
            NOW_MS + 115,
        )
        .body,
    )
    .unwrap();
    assert!(intro1.active);
    let nullifiers_after_ok = srv.tenants["default"].adapter.nullifier_count();
    assert_eq!(nullifiers_after_ok, 1);

    // 2. Replay the exact same VP -> silent sigma = -1 twist (200 OK, active: false, 0 registry writes)
    let replay_http = srv.handle_http_request(
        &make_req(
            "POST",
            "/v1/oauth/token",
            &[("content-type", "application/x-www-form-urlencoded")],
            form_body,
        ),
        NOW_MS + 120,
    );
    assert_eq!(replay_http.status, 200);
    let replay_tok: TokenExchangeResponse = serde_json::from_slice(&replay_http.body).unwrap();
    assert_eq!(replay_tok.access_token.len(), ok_tok.access_token.len());

    let intro_replay: IntrospectResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/introspect",
                &[
                    ("content-type", "application/json"),
                    ("x-tornnote-rp-auth", RP_SECRET),
                ],
                format!("{{\"token\":\"{}\"}}", replay_tok.access_token).into_bytes(),
            ),
            NOW_MS + 125,
        )
        .body,
    )
    .unwrap();
    assert!(!intro_replay.active, "replayed token MUST return active: false");
    assert_eq!(srv.tenants["default"].adapter.nullifier_count(), 1);
    assert_eq!(srv.tenants["default"].transitions_real, 1);
    assert_eq!(srv.tenants["default"].transitions_shadow, 1);
}

#[test]
fn gate_g3_deployment_artifact_validation() {
    let root = repo_root();

    // 1. Validate Distroless Dockerfile
    let dockerfile = fs::read_to_string(root.join("deploy/Dockerfile")).expect("Dockerfile");
    assert!(dockerfile.contains("FROM rust:"));
    assert!(dockerfile.contains("cargo build --release --locked --bin torn-note-server"));
    assert!(dockerfile.contains("strip "));
    assert!(dockerfile.contains("FROM gcr.io/distroless/cc-debian12:nonroot"));
    assert!(dockerfile.contains("USER nonroot:nonroot"));

    // 2. Validate Helm Chart & Templates (non-root, Vault/CSI secret mounts, /healthz & /readyz, Headless SRV, ServiceMonitor)
    let chart_dir = root.join("deploy/helm/torn-note-server");
    let chart = fs::read_to_string(chart_dir.join("Chart.yaml")).expect("Chart.yaml");
    assert!(chart.contains("version: 1.0.0"));
    assert!(chart.contains("appVersion: \"1.0.0\""));

    let values = fs::read_to_string(chart_dir.join("values.yaml")).expect("values.yaml");
    assert!(values.contains("runAsNonRoot: true"));
    assert!(values.contains("readOnlyRootFilesystem: true"));
    assert!(values.contains("existingSecretName:"));
    assert!(values.contains("path: /readyz"));
    assert!(values.contains("path: /healthz"));

    let deployment = fs::read_to_string(chart_dir.join("templates/deployment.yaml")).expect("deployment.yaml");
    assert!(deployment.contains("livenessProbe:"));
    assert!(deployment.contains("readinessProbe:"));
    assert!(deployment.contains("secrets-store.csi.k8s.io"));

    let headless = fs::read_to_string(chart_dir.join("templates/service-headless.yaml")).expect("service-headless.yaml");
    assert!(headless.contains("clusterIP: None"));
    assert!(headless.contains("publishNotReadyAddresses:"));

    let service = fs::read_to_string(chart_dir.join("templates/service.yaml")).expect("service.yaml");
    assert!(service.contains("port: {{ .Values.service.port }}"));

    let sm = fs::read_to_string(chart_dir.join("templates/servicemonitor.yaml")).expect("servicemonitor.yaml");
    assert!(sm.contains("kind: ServiceMonitor"));

    // 3. Validate Envoy ext_authz Sidecar & Compose
    let envoy = fs::read_to_string(root.join("deploy/envoy/envoy-ext-authz.yaml")).expect("envoy-ext-authz.yaml");
    assert!(envoy.contains("envoy.filters.http.ext_authz"));
    assert!(envoy.contains("failure_mode_allow: false"));
    assert!(envoy.contains("/v1/oauth/introspect"));
    assert!(envoy.contains("cluster: torn_note_auth"));

    let compose = fs::read_to_string(root.join("deploy/envoy/docker-compose.envoy.yml")).expect("compose");
    assert!(compose.contains("envoyproxy/envoy"));
    assert!(compose.contains("torn-note-server"));
}
