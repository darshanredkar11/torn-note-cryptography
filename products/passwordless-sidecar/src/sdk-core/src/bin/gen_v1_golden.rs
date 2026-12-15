use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use torn_note_adapter::codec::b64url_decode;
use torn_note_adapter::http::{handle_http_request, HttpRequest};
use torn_note_adapter::service::{
    ChallengeRequest, TokenExchangeResponse, TornNoteAdapter, TornNoteAdapterConfig,
};
use torn_note_nullifier_registry::epoch::{EpochWindow, HardwareCounterEpochGate};
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_sdk_core::{
    build_rfc8693_token_exchange_body_with_hw, enroll_device,
    hardware_epoch_signing_key_from_seed, mint_single_pass_vp, HashProfile, GA_GOLDEN_SEED_U64,
};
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

const NOW_MS: u64 = 1_796_000_000_000;

fn sk(label: &[u8]) -> SigningKey {
    SigningKey::from_bytes(blake3::hash(label).as_bytes())
}

#[derive(Serialize, Deserialize)]
pub struct GoldenProfileVector {
    pub pqc_profile: String,
    pub c0_hex: String,
    pub hw_verifying_key_hex: String,
    pub hw_epoch_token_hex: String,
    pub epoch_t: u32,
    pub note_j: u32,
    pub leaf_addr_hex: String,
    pub nullifier_hex: String,
    pub tx_digest_hex: String,
    pub nonce: String,
    pub delegation_vc_cose_hex: String,
    pub batch_manifest_vc_cose_hex: String,
    pub spend_proof_cbor_hex: String,
    pub authorization_vp_cose_hex: String,
    pub rfc8693_form_body: String,
    pub access_token_b64u: String,
    pub next_challenge_b64u: String,
    pub opaque_token_cbor_bytes: usize,
    pub next_challenge_cbor_bytes: usize,
}

#[derive(Serialize, Deserialize)]
pub struct V1GoldenDocument {
    pub contract_version: String,
    pub seed_hex: String,
    pub aud: String,
    pub route_scope: String,
    pub channel_binding_hex: String,
    pub batch_id: String,
    pub origin: String,
    pub now_ms: u64,
    pub t_max: u32,
    pub max_k: u32,
    pub blake3: GoldenProfileVector,
    pub shake256: GoldenProfileVector,
}

fn generate_profile(
    profile: HashProfile,
    tag: &str,
    seed: [u8; 32],
    aud: &str,
    route_scope: &str,
    cb: [u8; 32],
) -> GoldenProfileVector {
    let t_max = 365u32;
    let max_k = 16u32;
    let mut state = enroll_device(seed, t_max, max_k, profile).expect("enroll");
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
    let batch = BatchManifest::sign(&del_sk, &del_id, &batch_id, 0, 16, state.c0);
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
            merkle_root: state.c0,
            note_count: 16,
            delegation_cert_id: cert_id,
            delegate_id: del_id,
            holder_pk: Some(state.holder_signing_key().verifying_key().to_bytes()),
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
    let klein = KleinBottleStateMachine::new(
        k_trap,
        sk(b"TORN-GA-V1/reporter"),
        ConstantTimeTwistPadder::disabled(),
    );

    let hw_sk = hardware_epoch_signing_key_from_seed(&seed);
    let hw_vk = hw_sk.verifying_key();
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
            rp_introspect_secret: "ga-v1-rp-secret".to_string(),
            challenge_secret: *blake3::hash(b"TORN-GA-V1/challenge").as_bytes(),
            legacy_ed25519_pk: sk(b"TORN-GA-V1/jwks").verifying_key().to_bytes(),
            mldsa65_pk_bytes: vec![0x65u8; 1952],
            mldsa44_pk_bytes: vec![0x44u8; 1312],
        },
        reg,
        log,
        witnesses,
    )
    .with_hw_epoch_gate(HardwareCounterEpochGate::new(hw_vk, 1));
    let mut adapter = adapter;

    let ch = adapter
        .issue_challenge_at(
            ChallengeRequest {
                aud: aud.to_string(),
                channel_binding: hex::encode(cb),
            },
            NOW_MS + 10,
        )
        .expect("challenge");

    let minted = mint_single_pass_vp(
        &mut state,
        &del_vc,
        &batch_vc,
        &batch_id,
        aud,
        route_scope,
        &ch.nonce,
        cb,
    )
    .expect("mint vp");

    let body = build_rfc8693_token_exchange_body_with_hw(
        &minted.authorization_vp_cose,
        aud,
        &ch.nonce,
        cb,
        &minted.pqc_profile,
        Some(&minted.leaf_context),
        Some(&minted.hw_epoch_token),
    );

    let mut hdrs = BTreeMap::new();
    hdrs.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    let resp = handle_http_request(
        &mut adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: String::new(),
            headers: hdrs,
            body: body.clone(),
        },
        NOW_MS + 100,
    );
    assert_eq!(resp.status, 200);
    let tok_resp: TokenExchangeResponse = serde_json::from_slice(&resp.body).expect("tok resp");
    let tok_cbor_len = b64url_decode(&tok_resp.access_token).expect("b64").len();
    let ch_cbor_len = b64url_decode(&tok_resp.next_challenge).expect("b64").len();

    GoldenProfileVector {
        pqc_profile: minted.pqc_profile,
        c0_hex: hex::encode(state.c0),
        hw_verifying_key_hex: hex::encode(hw_vk.to_bytes()),
        hw_epoch_token_hex: hex::encode(minted.hw_epoch_token),
        epoch_t: minted.epoch_t,
        note_j: minted.note_j,
        leaf_addr_hex: hex::encode(minted.leaf_context.leaf_addr.0),
        nullifier_hex: hex::encode(minted.nullifier),
        tx_digest_hex: hex::encode(minted.tx_digest),
        nonce: ch.nonce,
        delegation_vc_cose_hex: hex::encode(del_vc),
        batch_manifest_vc_cose_hex: hex::encode(batch_vc),
        spend_proof_cbor_hex: hex::encode(minted.spend_proof_cbor),
        authorization_vp_cose_hex: hex::encode(minted.authorization_vp_cose),
        rfc8693_form_body: String::from_utf8(body).expect("utf8"),
        access_token_b64u: tok_resp.access_token,
        next_challenge_b64u: tok_resp.next_challenge,
        opaque_token_cbor_bytes: tok_cbor_len,
        next_challenge_cbor_bytes: ch_cbor_len,
    }
}

fn main() {
    let seed = *blake3::hash(&GA_GOLDEN_SEED_U64.to_be_bytes()).as_bytes();
    let aud = "https://api.tornnote.example";
    let route_scope = "/v1/oauth/token";
    let cb = [0x42u8; 32];

    let blake3 = generate_profile(HashProfile::Blake3, "blake3", seed, aud, route_scope, cb);
    let shake256 = generate_profile(HashProfile::Shake256, "shake256", seed, aud, route_scope, cb);

    let doc = V1GoldenDocument {
        contract_version: "1.0.0".to_string(),
        seed_hex: format!("0x{:016X}", GA_GOLDEN_SEED_U64),
        aud: aud.to_string(),
        route_scope: route_scope.to_string(),
        channel_binding_hex: hex::encode(cb),
        batch_id: "ga-v1-batch".to_string(),
        origin: "torn-note.ga-v1".to_string(),
        now_ms: NOW_MS,
        t_max: 365,
        max_k: 16,
        blake3,
        shake256,
    };

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let out_dir = repo_root.join("spec");
    fs::create_dir_all(&out_dir).expect("mkdir spec");
    let out_path = out_dir.join("v1-golden-vectors.json");
    let json = serde_json::to_string_pretty(&doc).expect("json") + "\n";
    fs::write(&out_path, &json).expect("write golden json");
    println!(
        "Generated {} ({} bytes, BLAKE3 VP={} B, SHAKE256 VP={} B)",
        out_path.display(),
        json.len(),
        doc.blake3.authorization_vp_cose_hex.len() / 2,
        doc.shake256.authorization_vp_cose_hex.len() / 2
    );
}
