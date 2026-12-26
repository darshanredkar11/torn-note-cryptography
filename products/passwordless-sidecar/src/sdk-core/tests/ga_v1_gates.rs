use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use coset::{CborSerializable, TaggedCborSerializable};
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use torn_note_adapter::codec::b64url_decode;
use torn_note_adapter::http::HttpRequest;
use torn_note_adapter::service::{ChallengeResponse, IntrospectResponse, TokenExchangeResponse, TornNoteAdapter, TornNoteAdapterConfig};
use torn_note_mesh::discovery::PeerDescriptor;
use torn_note_nullifier_registry::epoch::{CheckpointBinding, EpochWindow, HardwareCounterEpochGate};
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_sdk_core::ffi::{
    torn_note_sdk_advance_epoch, torn_note_sdk_build_rfc8693_token_exchange_body,
    torn_note_sdk_derive_fido2_channel_binding, torn_note_sdk_enroll_device,
    torn_note_sdk_free_buffer, torn_note_sdk_mint_single_pass_vp,
};
use torn_note_sdk_core::{
    advance_epoch, advance_epoch_with_hw_gate, attach_hw_epoch_token, build_rfc8693_token_exchange_body_with_hw,
    derive_fido2_channel_binding, enroll_device, enroll_device_with_hw_gate,
    hardware_epoch_signing_key_from_seed, hw_epoch_token_message, mint_single_pass_vp, DeviceState, HashProfile,
    GA_GOLDEN_SEED_U64,
};
use torn_note_server::{TenantContext, TornNoteServer};
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, TrustLogEvent};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::{
    issue_batch_manifest_vc, issue_delegation_vc, RevocationView, SpendProofV2,
};
use torn_note_vc_envelope::klein_manifold::{ConstantTimeTwistPadder, KleinBottleStateMachine};
use torn_note_vc_envelope::models::{
    AuthorizationVpPayload, BatchManifestSubjectClaims, DelegationSubjectClaims,
    TransparencyLogEvidence, EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
};
use torn_note_zk_stark::{
    advance_epoch_checkpoint, bytes32_to_8_kb, commit_epoch_state, init_epoch_checkpoint,
    kb8_to_bytes32, verify_epoch_checkpoint, KoalaBear, OuterHash,
};
use zeroize::Zeroize;

const NOW_MS: u64 = 1_796_000_000_000;
const RP_SECRET: &str = "ga-v1-rp-secret";
const ADMIN_TOKEN: &str = "ga-v1-admin-secret";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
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
    hw_verifying_key_hex: String,
    hw_epoch_token_hex: String,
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

fn build_server_for_tag(
    tag: &str,
    c0: [u8; 32],
    holder_pk: [u8; 32],
    hw_vk: [u8; 32],
    active_epoch: u64,
) -> (TornNoteServer, Vec<u8>, Vec<u8>, String) {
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
            holder_pk: Some(holder_pk),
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
                active_epoch,
                delta: 1,
            },
            rp_introspect_secret: RP_SECRET.to_string(),
            challenge_secret: *blake3::hash(b"TORN-GA-V1/challenge").as_bytes(),
            legacy_ed25519_pk: sk(b"TORN-GA-V1/jwks").verifying_key().to_bytes(),
            mldsa65_pk_bytes: vec![0x65u8; 1952],
            mldsa44_pk_bytes: vec![0x44u8; 1312],
        },
        reg,
        log,
        witnesses,
    )
    .with_hw_epoch_gate(HardwareCounterEpochGate::new(
        ed25519_dalek::VerifyingKey::from_bytes(&hw_vk).expect("valid hw vk"),
        active_epoch,
    ));

    let ctx = TenantContext::new(
        "default",
        adapter,
        "kid-ga-v1",
        k_trap,
        rep_sk,
        ConstantTimeTwistPadder::disabled(),
        true,
    );
    let srv = TornNoteServer::new(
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
        assert_eq!(hex::encode(&minted.hw_epoch_token), gp.hw_epoch_token_hex);
        assert_eq!(minted.pqc_profile, gp.pqc_profile);

        // Verify the stored golden VP and RFC 8693 body directly against a fresh TornNoteServer!
        let hw_vk_bytes: [u8; 32] = hex::decode(&gp.hw_verifying_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let (srv, _, _, _) = build_server_for_tag(
            tag,
            state.c0,
            state.holder_signing_key().verifying_key().to_bytes(),
            hw_vk_bytes,
            1,
        );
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
        verify_epoch_checkpoint(&state.current_checkpoint).expect("verify epoch 2 checkpoint");
    }
}

#[test]
fn gate_g2_full_sdk_to_server_klein_bottle_e2e_and_ffi() {
    let seed = *blake3::hash(&GA_GOLDEN_SEED_U64.to_be_bytes()).as_bytes();
    let hw_vk = hardware_epoch_signing_key_from_seed(&seed)
        .verifying_key()
        .to_bytes();
    let mut state = enroll_device(seed, 365, 16, HashProfile::Blake3).expect("enroll");
    let (srv, del_vc, batch_vc, batch_id) = build_server_for_tag(
        "e2e",
        state.c0,
        state.holder_signing_key().verifying_key().to_bytes(),
        hw_vk,
        1,
    );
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
    let form_body = build_rfc8693_token_exchange_body_with_hw(
        &minted.authorization_vp_cose,
        aud,
        &ch1.nonce,
        cb,
        &minted.pqc_profile,
        Some(&minted.leaf_context),
        Some(&minted.hw_epoch_token),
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
            "hw_epoch_token_hex": hex::encode(&minted.hw_epoch_token),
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
    let nullifiers_after_ok = srv.with_tenant("default", |t| t.adapter.nullifier_count());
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
    srv.with_tenant("default", |t| {
        assert_eq!(t.adapter.nullifier_count(), 1);
        assert_eq!(t.transitions_real, 1);
        assert_eq!(t.transitions_shadow, 1);
    });
}

#[test]
fn gate_g3_deployment_artifact_validation() {
    let root = repo_root();

    let sidecar_src = root.join("products/passwordless-sidecar/src");

    // 1. Validate Distroless Dockerfile
    let dockerfile = fs::read_to_string(sidecar_src.join("deploy/Dockerfile")).expect("Dockerfile");
    assert!(dockerfile.contains("FROM rust:"));
    assert!(dockerfile.contains("cargo build --release --locked --bin torn-note-server"));
    assert!(dockerfile.contains("strip "));
    assert!(dockerfile.contains("FROM gcr.io/distroless/cc-debian12:nonroot"));
    assert!(dockerfile.contains("USER nonroot:nonroot"));

    // 2. Validate Helm Chart & Templates (non-root, Vault/CSI secret mounts, /healthz & /readyz, Headless SRV, ServiceMonitor)
    let chart_dir = sidecar_src.join("deploy/helm/torn-note-server");
    let chart = fs::read_to_string(chart_dir.join("Chart.yaml")).expect("Chart.yaml");
    assert!(chart.contains("version: 1.0.0"));
    assert!(chart.contains("appVersion: \"1.0.0\""));

    let values = fs::read_to_string(chart_dir.join("values.yaml")).expect("values.yaml");
    assert!(values.contains("runAsNonRoot: true"));
    assert!(values.contains("readOnlyRootFilesystem: true"));
    assert!(values.contains("existingSecretName:"));
    assert!(values.contains("path: /readyz"));
    assert!(values.contains("path: /healthz"));
    assert!(values.contains("/var/lib/torn-note/wal"));
    assert!(values.contains("TORN_METRICS_TOKEN"));

    let deployment = fs::read_to_string(chart_dir.join("templates/deployment.yaml")).expect("deployment.yaml");
    assert!(deployment.contains("livenessProbe:"));
    assert!(deployment.contains("readinessProbe:"));
    assert!(deployment.contains("secrets-store.csi.k8s.io"));
    assert!(deployment.contains("TORN_SECRETS_DIR"));
    assert!(deployment.contains("TORN_WAL_DIR"));
    assert!(deployment.contains("TORN_MESH_HEADLESS_SRV"));
    assert!(deployment.contains("TORN_PADDER_FLOOR_US"));
    assert!(deployment.contains("TORN_MAX_CONCURRENT_REQUESTS"));
    assert!(deployment.contains("wal-data"));
    assert!(deployment.contains("mountPath: {{ .Values.persistence.walMountPath }}"));

    let headless = fs::read_to_string(chart_dir.join("templates/service-headless.yaml")).expect("service-headless.yaml");
    assert!(headless.contains("clusterIP: None"));
    assert!(headless.contains("publishNotReadyAddresses:"));

    let service = fs::read_to_string(chart_dir.join("templates/service.yaml")).expect("service.yaml");
    assert!(service.contains("port: {{ .Values.service.port }}"));

    let sm = fs::read_to_string(chart_dir.join("templates/servicemonitor.yaml")).expect("servicemonitor.yaml");
    assert!(sm.contains("kind: ServiceMonitor"));

    // 3. Validate Envoy ext_authz Sidecar & Compose
    let envoy = fs::read_to_string(sidecar_src.join("deploy/envoy/envoy-ext-authz.yaml"))
        .expect("envoy-ext-authz.yaml");
    assert!(envoy.contains("envoy.filters.http.ext_authz"));
    assert!(envoy.contains("failure_mode_allow: false"));
    assert!(envoy.contains("/v1/envoy/ext-authz"));
    assert!(envoy.contains("x-tornnote-sub"));
    assert!(envoy.contains("cluster: torn_note_auth"));

    let compose = fs::read_to_string(sidecar_src.join("deploy/envoy/docker-compose.envoy.yml"))
        .expect("compose");
    assert!(compose.contains("envoyproxy/envoy"));
    assert!(compose.contains("torn-note-server"));
    assert!(compose.contains("--dev-ephemeral"));

    // 4. Validate Multi-Language SDK Safety Hardening (GAP-025 / GAP-026)
    let java_client = fs::read_to_string(
        sidecar_src.join("sdks/java/src/main/java/io/tornnote/sdk/TornNoteClient.java"),
    )
    .expect("TornNoteClient.java");
    assert!(java_client.contains("finally {"));
    assert!(java_client.contains("escapeJsonString("));
    assert!(!java_client.contains("\"{\\\"token\\\":\\\"\" + opaqueBearerToken"));

    let java_filter = fs::read_to_string(
        sidecar_src.join("sdks/java/src/main/java/io/tornnote/sdk/TornNoteAuthFilter.java"),
    )
    .expect("TornNoteAuthFilter.java");
    assert!(java_filter.contains("TENANT_ID_PATTERN"));
    assert!(java_filter.contains("RestClientResponseException"));

    let swift_sdk = fs::read_to_string(sidecar_src.join("sdks/uniffi/swift/TornNoteSdk.swift"))
        .expect("TornNoteSdk.swift");
    assert!(!swift_sdk.contains(".baseAddress!"));
    assert!(swift_sdk.contains("defer { torn_note_sdk_free_buffer(buf) }"));

    let kotlin_sdk = fs::read_to_string(sidecar_src.join("sdks/uniffi/kotlin/TornNoteSdk.kt"))
        .expect("TornNoteSdk.kt");
    assert!(kotlin_sdk.contains("finally {"));
    assert!(kotlin_sdk.contains("lib.torn_note_sdk_free_buffer(this)"));

    let wasm_sdk = fs::read_to_string(sidecar_src.join("sdks/wasm/index.ts")).expect("wasm/index.ts");
    assert!(!wasm_sdk.contains("s0_raw"));
    assert!(wasm_sdk.contains("TornNoteWasmBridge"));
}

#[test]
fn gap_011_sdk_core_erases_s0_and_mints_forward_secret_folded_vp() {
    let mut seed = [0x5Au8; 32];
    let hw_sk = SigningKey::from_bytes(&[0x7Cu8; 32]);
    let hw_vk = hw_sk.verifying_key().to_bytes();

    // Compute what s0 words would look like so we verify they are NEVER persisted in DeviceState JSON.
    let s0_digest = {
        let mut h = blake3::Hasher::new();
        h.update(b"TORN-SDK/root-s0/v1\0");
        h.update(&seed);
        *h.finalize().as_bytes()
    };
    let s0_words: [u32; 8] = core::array::from_fn(|i| {
        let w = u32::from_be_bytes(s0_digest[i * 4..(i + 1) * 4].try_into().unwrap());
        (w & 0x3FFF_FFFF).max(1)
    });

    let mut state = enroll_device_with_hw_gate(
        seed,
        64,
        8,
        HashProfile::Blake3,
        Some(&hw_sk),
        None,
    )
    .expect("enroll");
    seed.zeroize();

    let state_json = serde_json::to_string(&state).expect("serialize DeviceState");
    assert!(
        !state_json.contains("s0_raw"),
        "DeviceState JSON must NEVER serialize s0_raw"
    );
    let s0_words_json = serde_json::to_string(&s0_words).unwrap();
    assert!(
        !state_json.contains(&s0_words_json),
        "DeviceState JSON must NEVER contain derived s0 words"
    );
    assert_eq!(state.epoch_t, 1);
    assert_eq!(state.hw_epoch_token.len(), 136);
    assert_eq!(&state.hw_epoch_token[0..32], &state.c0);

    let s1_secret = state.epoch_secret_bytes();
    let s1_words = state.epoch_secret_raw;

    // Advance epoch 1 -> 2 -> 3 forward-only with TEE-delegated HardwareCounterEpochGate token.
    advance_epoch_with_hw_gate(&mut state, Some(&hw_sk), None).expect("advance 1->2");
    assert_eq!(state.epoch_t, 2);
    let s2_secret = state.epoch_secret_bytes();
    assert_ne!(s2_secret, s1_secret);
    assert_ne!(state.epoch_secret_raw, s1_words);

    // Hardware that keeps its key: advance, sign the message, attach the token.
    let stale = state.hw_epoch_token.clone();
    advance_epoch(&mut state).expect("advance 2->3");
    assert!(attach_hw_epoch_token(&mut state, stale).is_err());
    let sig = hw_sk.sign(&hw_epoch_token_message(&state, 3)).to_bytes();
    let cp = &state.current_checkpoint;
    let binding = CheckpointBinding::new(&cp.state_commit, cp.t_max, cp.max_k);
    let token = HardwareCounterEpochGate::assemble_token(&state.c0, 3, &binding, &sig);
    attach_hw_epoch_token(&mut state, token).expect("attach epoch 3 token");
    assert_eq!(state.epoch_t, 3);
    let s3_secret = state.epoch_secret_bytes();
    assert_ne!(s3_secret, s2_secret);
    assert_ne!(s3_secret, s1_secret);
    verify_epoch_checkpoint(&state.current_checkpoint).expect("epoch 3 checkpoint valid");

    // Advance without HW key wipes stale token and prevents unattested minting.
    let mut unattested = state.clone();
    advance_epoch(&mut unattested).expect("advance without hw");
    assert!(unattested.hw_epoch_token.is_empty());
    let unattested_err = mint_single_pass_vp(
        &mut unattested,
        &[],
        &[],
        "b",
        "https://aud",
        "/v1/oauth/token",
        "n",
        [0u8; 32],
    );
    assert!(unattested_err.is_err());

    // Mint O(1) Plonky3FoldedSpend VP at epoch 3 and verify end-to-end on TornNoteServer!
    let (srv, del_vc, batch_vc, batch_id) = build_server_for_tag(
        "gap011",
        state.c0,
        state.holder_signing_key().verifying_key().to_bytes(),
        hw_vk,
        3,
    );
    let aud = "https://gap011.tornnote.example";
    let auth_data = vec![0x21u8; 37];
    let cdh = [0x33u8; 32];
    let cb = derive_fido2_channel_binding("gap011.tornnote.example", &auth_data, &cdh);
    let fido_ffi_req = serde_json::json!({
        "rp_id": "gap011.tornnote.example",
        "auth_data_hex": hex::encode(&auth_data),
        "client_data_hash_hex": hex::encode(cdh),
    })
    .to_string();
    let fido_buf = unsafe {
        torn_note_sdk_derive_fido2_channel_binding(fido_ffi_req.as_ptr(), fido_ffi_req.len())
    };
    assert_eq!(fido_buf.status, 0);
    let fido_json: serde_json::Value = unsafe {
        serde_json::from_slice(std::slice::from_raw_parts(fido_buf.ptr, fido_buf.len)).unwrap()
    };
    unsafe { torn_note_sdk_free_buffer(fido_buf) };
    assert_eq!(
        fido_json["channel_binding_hex"].as_str().unwrap(),
        hex::encode(cb)
    );

    let ch: ChallengeResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/auth/challenge",
                &[("content-type", "application/json")],
                format!(
                    "{{\"aud\":\"{aud}\",\"channel_binding\":\"{}\"}}",
                    hex::encode(cb)
                )
                .into_bytes(),
            ),
            NOW_MS + 100,
        )
        .body,
    )
    .unwrap();
    assert_eq!(ch.epoch_t, 3);

    let minted = mint_single_pass_vp(
        &mut state,
        &del_vc,
        &batch_vc,
        &batch_id,
        aud,
        "/v1/oauth/token",
        &ch.nonce,
        cb,
    )
    .expect("mint epoch 3 folded VP");
    assert_eq!(minted.epoch_t, 3);
    let decoded_proof: SpendProofV2 =
        ciborium::de::from_reader(minted.spend_proof_cbor.as_slice()).expect("SpendProofV2 CBOR");
    match decoded_proof {
        SpendProofV2::Plonky3FoldedSpend {
            checkpoint,
            note_j,
            ..
        } => {
            assert_eq!(checkpoint.epoch_t, 3);
            assert_eq!(checkpoint.c0, state.c0);
            assert_eq!(note_j, 1);
        }
        other => panic!("expected Plonky3FoldedSpend, got {other:?}"),
    }
    let cose_vp = coset::CoseSign1::from_tagged_slice(&minted.authorization_vp_cose)
        .or_else(|_| coset::CoseSign1::from_slice(&minted.authorization_vp_cose))
        .expect("COSE Sign1");
    let vp_payload: AuthorizationVpPayload =
        ciborium::de::from_reader(cose_vp.payload.as_deref().unwrap()).expect("VP payload");
    assert_eq!(vp_payload.torn_note_authorization.note_index, 1);

    let body = build_rfc8693_token_exchange_body_with_hw(
        &minted.authorization_vp_cose,
        aud,
        &ch.nonce,
        cb,
        &minted.pqc_profile,
        Some(&minted.leaf_context),
        Some(&minted.hw_epoch_token),
    );
    let tok_http = srv.handle_http_request(
        &make_req(
            "POST",
            "/v1/oauth/token",
            &[("content-type", "application/x-www-form-urlencoded")],
            body,
        ),
        NOW_MS + 110,
    );
    assert_eq!(tok_http.status, 200);
    let tok_resp: TokenExchangeResponse = serde_json::from_slice(&tok_http.body).unwrap();
    assert_eq!(tok_resp.access_token.len(), 271);

    let intro: IntrospectResponse = serde_json::from_slice(
        &srv.handle_http_request(
            &make_req(
                "POST",
                "/v1/oauth/introspect",
                &[
                    ("content-type", "application/json"),
                    ("x-tornnote-rp-auth", RP_SECRET),
                ],
                format!("{{\"token\":\"{}\"}}", tok_resp.access_token).into_bytes(),
            ),
            NOW_MS + 120,
        )
        .body,
    )
    .unwrap();
    assert!(intro.active, "Plonky3FoldedSpend VP must activate real session");
    assert_eq!(intro.epoch_t, Some(3));
    assert_eq!(intro.aud.as_deref(), Some(aud));

    let envoy_ok = srv.handle_http_request(
        &make_req(
            "GET",
            "/v1/envoy/ext-authz/orders",
            &[
                ("authorization", &format!("Bearer {}", tok_resp.access_token)),
                ("x-tornnote-rp-auth", RP_SECRET),
            ],
            Vec::new(),
        ),
        NOW_MS + 125,
    );
    assert_eq!(envoy_ok.status, 200);

    srv.with_tenant("default", |t| {
        assert_eq!(t.adapter.nullifier_count(), 1);
        assert_eq!(t.transitions_real, 1);
    });
}

/// Submit one login and report whether it opened a real session.
fn logs_in(
    srv: &TornNoteServer,
    creds: (&[u8], &[u8], &str),
    state: &mut DeviceState,
    token: impl FnOnce(&[u8]) -> Vec<u8>,
) -> bool {
    let (aud, cb) = ("https://bound.tornnote.example", [0x91u8; 32]);
    let post = |path: &str, kind: &str, body: Vec<u8>, at: u64| {
        let headers = [("content-type", kind), ("x-tornnote-rp-auth", RP_SECRET)];
        srv.handle_http_request(&make_req("POST", path, &headers, body), NOW_MS + at).body
    };
    let ask = format!("{{\"aud\":\"{aud}\",\"channel_binding\":\"{}\"}}", hex::encode(cb));
    let ch: ChallengeResponse = serde_json::from_slice(&post(
        "/v1/auth/challenge",
        "application/json",
        ask.into_bytes(),
        100,
    ))
    .unwrap();
    let (del, batch, id) = creds;
    let m = mint_single_pass_vp(state, del, batch, id, aud, "/v1/oauth/token", &ch.nonce, cb)
        .expect("mint");
    let body = build_rfc8693_token_exchange_body_with_hw(
        &m.authorization_vp_cose,
        aud,
        &ch.nonce,
        cb,
        &m.pqc_profile,
        Some(&m.leaf_context),
        Some(&token(&m.hw_epoch_token)),
    );
    let form = "application/x-www-form-urlencoded";
    let tok: TokenExchangeResponse =
        serde_json::from_slice(&post("/v1/oauth/token", form, body, 150)).unwrap();
    let ask = format!("{{\"token\":\"{}\"}}", tok.access_token);
    let intro: IntrospectResponse = serde_json::from_slice(&post(
        "/v1/oauth/introspect",
        "application/json",
        ask.into_bytes(),
        200,
    ))
    .unwrap();
    intro.active
}

/// A folded proof does not show that its secret, expiry or note limit belong to `C_0`. The gate's
/// signature must. The attacker here has the device's signing key and its genuine gate token, but
/// neither the note secret nor the gate's key.
#[test]
fn folded_login_needs_the_enrolled_secret_expiry_and_limit() {
    let seed = *blake3::hash(b"checkpoint binding").as_bytes();
    let gate_key = hardware_epoch_signing_key_from_seed(&seed);
    let device = enroll_device(seed, 365, 8, HashProfile::Blake3).unwrap();
    let genuine = device.hw_epoch_token.clone();
    let server = || {
        build_server_for_tag(
            "bound",
            device.c0,
            device.holder_signing_key().verifying_key().to_bytes(),
            gate_key.verifying_key().to_bytes(),
            1,
        )
    };

    let (srv, del, batch, id) = server();
    assert!(logs_in(&srv, (&del, &batch, &id), &mut device.clone(), |t| t.to_vec()));

    // Rebuild the checkpoint around a chosen secret, expiry and limit, all under the same C_0.
    let forged = |secret: Option<u32>, t_max: u32, max_k: u32| {
        let mut st = device.clone();
        let c0 = bytes32_to_8_kb(&st.c0).unwrap();
        if let Some(n) = secret {
            let mut s = core::array::from_fn(|i| KoalaBear::new(n + i as u32));
            let mut cp = init_epoch_checkpoint(s, t_max, max_k, OuterHash::Blake3).unwrap().1;
            cp.c0 = st.c0;
            cp.state_commit = kb8_to_bytes32(&commit_epoch_state(&s, 0, &c0));
            cp.prev_state_commit = cp.state_commit;
            st.current_checkpoint = advance_epoch_checkpoint(&mut s, &cp).unwrap();
            let raw = kb8_to_bytes32(&s);
            st.epoch_secret_raw = core::array::from_fn(|i| {
                u32::from_be_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap())
            });
        }
        st.current_checkpoint.max_k = max_k;
        st.t_max = t_max;
        st.max_k = max_k;
        verify_epoch_checkpoint(&st.current_checkpoint).expect("the proof itself is valid");
        // Our own SDK refuses a mismatched token, so sign one with the attacker's key.
        let sig = SigningKey::from_bytes(&[9; 32])
            .sign(&hw_epoch_token_message(&st, 1))
            .to_bytes();
        let cp = &st.current_checkpoint;
        let binding = CheckpointBinding::new(&cp.state_commit, cp.t_max, cp.max_k);
        st.hw_epoch_token =
            HardwareCounterEpochGate::assemble_token(&st.c0, 1, &binding, &sig);
        st
    };
    for (what, st) in [
        ("invented secret", forged(Some(5), 365, 8)),
        ("invented secret and later expiry", forged(Some(5), 65_535, 8)),
        ("true secret, higher limit", forged(None, 365, 16)),
    ] {
        let genuine = &genuine;
        // Send the genuine token, then the attacker's, then the genuine one with its digest swapped.
        let sent: [&dyn Fn(&[u8]) -> Vec<u8>; 3] = [
            &|_| genuine.clone(),
            &|own| own.to_vec(),
            &|own| [&genuine[..40], &own[40..72], &genuine[72..]].concat(),
        ];
        for (n, token) in sent.iter().enumerate() {
            let (srv, del, batch, id) = server();
            let ok = logs_in(&srv, (&del, &batch, &id), &mut st.clone(), token);
            assert!(!ok, "{what} logged in with token {n}");
        }
    }

    // The gate's own signature over no checkpoint, or in the former 104-byte form, is refused too.
    let none = HardwareCounterEpochGate::issue_hardware_token(
        &gate_key,
        &device.c0,
        1,
        1,
        &CheckpointBinding::NONE,
    );
    let former = [&genuine[..40], &genuine[72..]].concat();
    for token in [none, former, Vec::new()] {
        let (srv, del, batch, id) = server();
        assert!(!logs_in(&srv, (&del, &batch, &id), &mut device.clone(), |_| token));
    }
}
