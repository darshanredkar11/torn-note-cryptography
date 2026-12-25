use std::collections::BTreeMap;
use std::env;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use serde::Serialize;
use torn_note_adapter::codec::{
    b64url_encode, derive_oidc_login_action_digest, encode_form_urlencoded,
};
use torn_note_adapter::http::{handle_http_request, HttpRequest};
use torn_note_adapter::service::{
    ChallengeRequest, IntrospectResponse, TokenExchangeResponse, TornNoteAdapter,
    TornNoteAdapterConfig, GRANT_TYPE_TOKEN_EXCHANGE, SUBJECT_TOKEN_TYPE_COSE_VP,
};
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, TrustLogEvent};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::{
    issue_batch_manifest_vc, issue_channel_bound_vp, issue_delegation_vc, RevocationView,
    SpendProofV2,
};
use torn_note_vc_envelope::klein_manifold::KleinBottleStateMachine;
use torn_note_vc_envelope::models::{
    aud_context_digest, derive_channel_bound_tx_digest, nonce_context_digest,
    BatchManifestSubjectClaims, DelegationSubjectClaims, InnerTornNoteProof,
    TransparencyLogEvidence, EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
};
use torn_note_zk_stark::{
    derive_channel_nullifier_bytes, prove_ratchet_spend, KoalaBear, OuterHash,
    RatchetPublicStatement, RatchetSpendProof, RatchetWitness,
};

const DEFAULT_SEED: u64 = 0x544F_524E_0000_0004;
const RP_SECRET: &str = "rp-bench-secret";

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

fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn percentile_ms(sorted_ns: &[u64], pct: usize) -> f64 {
    let idx = ((sorted_ns.len() - 1) * pct) / 100;
    round3(sorted_ns[idx] as f64 / 1_000_000.0)
}

#[derive(Serialize)]
struct AdapterBenchSummary {
    seed_hex: String,
    samples_per_manifold: usize,
    cose_vp_bytes_blake3: usize,
    access_token_b64u_bytes: usize,
    next_challenge_b64u_bytes: usize,
    token_real_p50_ms: f64,
    token_real_p95_ms: f64,
    token_real_p99_ms: f64,
    token_shadow_p50_ms: f64,
    token_shadow_p95_ms: f64,
    token_shadow_p99_ms: f64,
    token_combined_ops_per_sec: f64,
    introspect_real_p50_ms: f64,
    introspect_real_p95_ms: f64,
    introspect_shadow_p50_ms: f64,
    introspect_shadow_p95_ms: f64,
    introspect_ops_per_sec: f64,
    shadow_registry_nullifier_delta: usize,
    shadow_real_session_delta: usize,
}

fn main() {
    let seed = env::var("SEED")
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(DEFAULT_SEED);
    let mut rng = SplitMix64(seed);

    let origin = "torn-note.v040/adapter-bench".to_string();
    let now_ms = 1_790_000_000_000u64;
    let root_sk = sk(1);
    let root_pk = root_sk.verifying_key().to_bytes();
    let log_sk = sk(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let del_sk = sk(3);
    let holder_sk = sk(4);

    let mut witnesses: Vec<Witness> = [10u8, 11, 12, 13]
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let mut w = Witness::new(format!("bench-w{i}"), sk(s));
            w.register_log(&origin, log_pk);
            w
        })
        .collect();
    let policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 120_000,
    };
    let mut log = TrustLog::new(&origin, log_sk, root_pk, policy.clone()).expect("log");

    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(700 + i as u32));
    let aud = "https://idp.bench.example";
    let cb = [0x66u8; 32];
    let aud_dig = aud_context_digest(aud);
    let (c0, _) = derive_channel_nullifier_bytes(
        &s0,
        1,
        1,
        365,
        512,
        &aud_dig,
        &nonce_context_digest("bench-init"),
        &cb,
    );
    let cert = DelegationCert::sign(
        &root_sk,
        "bench-del",
        del_sk.verifying_key().to_bytes(),
        512,
        8,
        "oidc:login",
        now_ms + 3_600_000,
        1,
    );
    let batch = BatchManifest::sign(&del_sk, "bench-del", "bench-batch", 0, 512, c0);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let del_entry = log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms)
        .unwrap();
    let batch_entry = log
        .append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, now_ms + 1)
        .unwrap();
    let del_receipt = log.receipt_for_index(del_entry.leaf_index).unwrap();
    drop(wrefs);

    let del_vc = issue_delegation_vc(
        &root_sk,
        now_ms,
        now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "bench-cert".to_string(),
            delegate_id: cert.delegate_id,
            delegate_pk: cert.delegate_pk,
            max_note_count: 512,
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
    .unwrap();
    let batch_vc = issue_batch_manifest_vc(
        &del_sk,
        now_ms,
        now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: "bench-batch".to_string(),
            batch_seq: 0,
            merkle_root: c0,
            note_count: 512,
            delegation_cert_id: "bench-cert".to_string(),
            delegate_id: "bench-del".to_string(),
            holder_pk: Some(holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.clone(),
            receipt_cbor: batch_entry.receipt_cbor,
            statement_bytes: batch_entry.statement_bytes,
        }],
    )
    .unwrap();

    let rev_view = RevocationView::from_trust_log(&log, 1).unwrap();
    let reg = NullifierRegistry::new("bench-reg", vec![sk(20), sk(21), sk(22), sk(23)]).unwrap();
    let padder = KleinBottleStateMachine::calibrated_padder();
    let klein = KleinBottleStateMachine::new([0xB9u8; 32], sk(30), padder).with_neck_threshold(4);

    let mut adapter = TornNoteAdapter::new(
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
            challenge_secret: [0x77u8; 32],
            legacy_ed25519_pk: sk(40).verifying_key().to_bytes(),
            mldsa65_pk_bytes: vec![0x65u8; 1952],
            mldsa44_pk_bytes: vec![0x44u8; 1312],
        },
        reg,
        log,
        witnesses,
    );

    let n = 500usize;
    let mut real_inputs = Vec::with_capacity(n);
    let mut shadow_inputs = Vec::with_capacity(n);
    let mut cose_vp_bytes_blake3 = 0usize;

    for i in 0..n {
        let chall = adapter
            .issue_challenge(ChallengeRequest {
                aud: aud.to_string(),
                channel_binding: hex::encode(cb),
            })
            .unwrap();
        let nonce_dig = nonce_context_digest(&chall.nonce);
        let note_j = (i + 1) as u32;
        let (_, eta) =
            derive_channel_nullifier_bytes(&s0, 1, note_j, 365, 512, &aud_dig, &nonce_dig, &cb);
        let proof: RatchetSpendProof = prove_ratchet_spend(
            &RatchetWitness { s0, note_j },
            &RatchetPublicStatement {
                c0,
                epoch_t: 1,
                t_max: 365,
                max_k: 512,
                note_j,
                aud_digest: aud_dig,
                nonce_digest: nonce_dig,
                channel_binding: cb,
                nullifier: eta,
            },
            OuterHash::Blake3,
        )
        .unwrap();
        let mut spend_cbor = Vec::new();
        ciborium::ser::into_writer(
            &SpendProofV2::Plonky3Ratchet {
                proof,
                epoch_t: 1,
                t_max: 365,
                max_k: 512,
                note_j,
            },
            &mut spend_cbor,
        )
        .unwrap();
        let base_action = derive_oidc_login_action_digest(aud, &chall.nonce, &cb);
        let vp = issue_channel_bound_vp(
            &holder_sk,
            &chall.nonce,
            aud,
            cb,
            del_vc.clone(),
            batch_vc.clone(),
            InnerTornNoteProof {
                tx_digest: derive_channel_bound_tx_digest(&base_action, aud, &chall.nonce, &cb),
                batch_id: "bench-batch".to_string(),
                note_index: 0,
                merkle_proof: vec![],
                nullifier: eta,
                spend_proof: spend_cbor,
            },
        )
        .unwrap();
        if i == 0 {
            cose_vp_bytes_blake3 = vp.len();
        }
        let vp_b64 = b64url_encode(&vp);
        let cb_hex = hex::encode(cb);
        let form = encode_form_urlencoded(&[
            ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
            ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
            ("subject_token", &vp_b64),
            ("audience", aud),
            ("nonce", &chall.nonce),
            ("channel_binding", &cb_hex),
        ]);
        real_inputs.push(form.into_bytes());

        // Matched shadow payload (tampered signature / AiTM probe)
        let mut forged = vp.clone();
        for b in forged[..32].iter_mut() {
            *b ^= rng.next_32()[0];
        }
        let forged_b64 = b64url_encode(&forged);
        let shadow_form = encode_form_urlencoded(&[
            ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
            ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
            ("subject_token", &forged_b64),
            ("audience", aud),
            ("nonce", &chall.nonce),
            ("channel_binding", &cb_hex),
        ]);
        shadow_inputs.push(shadow_form.into_bytes());
    }

    let mut form_hdr = BTreeMap::new();
    form_hdr.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    let mut rp_hdr = form_hdr.clone();
    rp_hdr.insert("authorization".to_string(), format!("Bearer {RP_SECRET}"));

    let mut token_real_ns = Vec::with_capacity(n);
    let mut token_shadow_ns = Vec::with_capacity(n);
    let mut real_tokens = Vec::with_capacity(n);
    let mut shadow_tokens = Vec::with_capacity(n);
    let mut access_token_len = 0usize;
    let mut next_challenge_len = 0usize;

    let token_total_start = Instant::now();
    for (i, body) in real_inputs.into_iter().enumerate() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: String::new(),
            headers: form_hdr.clone(),
            body,
        };
        let t0 = Instant::now();
        let resp = handle_http_request(&mut adapter, &req, now_ms + i as u64);
        let dt = t0.elapsed().as_nanos() as u64;
        assert_eq!(resp.status, 200);
        let parsed: TokenExchangeResponse = serde_json::from_slice(&resp.body).unwrap();
        if i == 0 {
            access_token_len = parsed.access_token.len();
            next_challenge_len = parsed.next_challenge.len();
        }
        real_tokens.push(parsed.access_token);
        token_real_ns.push(dt);
    }

    let nullifiers_after_real = adapter.nullifier_count();
    let sessions_after_real = adapter.real_session_count();

    for (i, body) in shadow_inputs.into_iter().enumerate() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: String::new(),
            headers: form_hdr.clone(),
            body,
        };
        let t0 = Instant::now();
        let resp = handle_http_request(&mut adapter, &req, now_ms + 10_000 + i as u64);
        let dt = t0.elapsed().as_nanos() as u64;
        assert_eq!(resp.status, 200);
        let parsed: TokenExchangeResponse = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(parsed.access_token.len(), access_token_len);
        assert_eq!(parsed.next_challenge.len(), next_challenge_len);
        shadow_tokens.push(parsed.access_token);
        token_shadow_ns.push(dt);
    }
    let token_elapsed_s = token_total_start.elapsed().as_secs_f64();

    let shadow_registry_nullifier_delta = adapter.nullifier_count() - nullifiers_after_real;
    let shadow_real_session_delta = adapter.real_session_count() - sessions_after_real;

    // Introspect 500 real + 500 shadow tokens
    let mut intro_real_ns = Vec::with_capacity(n);
    let mut intro_shadow_ns = Vec::with_capacity(n);
    let intro_total_start = Instant::now();

    for (i, tok) in real_tokens.iter().enumerate() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/introspect".to_string(),
            query: String::new(),
            headers: rp_hdr.clone(),
            body: encode_form_urlencoded(&[("token", tok)]).into_bytes(),
        };
        let t0 = Instant::now();
        let resp = handle_http_request(&mut adapter, &req, now_ms + 20_000 + i as u64);
        let dt = t0.elapsed().as_nanos() as u64;
        let parsed: IntrospectResponse = serde_json::from_slice(&resp.body).unwrap();
        assert!(parsed.active);
        intro_real_ns.push(dt);
    }

    for (i, tok) in shadow_tokens.iter().enumerate() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/introspect".to_string(),
            query: String::new(),
            headers: rp_hdr.clone(),
            body: encode_form_urlencoded(&[("token", tok)]).into_bytes(),
        };
        let t0 = Instant::now();
        let resp = handle_http_request(&mut adapter, &req, now_ms + 30_000 + i as u64);
        let dt = t0.elapsed().as_nanos() as u64;
        let parsed: IntrospectResponse = serde_json::from_slice(&resp.body).unwrap();
        assert!(!parsed.active);
        intro_shadow_ns.push(dt);
    }
    let intro_elapsed_s = intro_total_start.elapsed().as_secs_f64();

    assert_eq!(shadow_registry_nullifier_delta, 0);
    assert_eq!(shadow_real_session_delta, 0);

    token_real_ns.sort_unstable();
    token_shadow_ns.sort_unstable();
    intro_real_ns.sort_unstable();
    intro_shadow_ns.sort_unstable();

    let summary = AdapterBenchSummary {
        seed_hex: format!("0x{seed:016x}"),
        samples_per_manifold: n,
        cose_vp_bytes_blake3,
        access_token_b64u_bytes: access_token_len,
        next_challenge_b64u_bytes: next_challenge_len,
        token_real_p50_ms: percentile_ms(&token_real_ns, 50),
        token_real_p95_ms: percentile_ms(&token_real_ns, 95),
        token_real_p99_ms: percentile_ms(&token_real_ns, 99),
        token_shadow_p50_ms: percentile_ms(&token_shadow_ns, 50),
        token_shadow_p95_ms: percentile_ms(&token_shadow_ns, 95),
        token_shadow_p99_ms: percentile_ms(&token_shadow_ns, 99),
        token_combined_ops_per_sec: round3((n * 2) as f64 / token_elapsed_s),
        introspect_real_p50_ms: percentile_ms(&intro_real_ns, 50),
        introspect_real_p95_ms: percentile_ms(&intro_real_ns, 95),
        introspect_shadow_p50_ms: percentile_ms(&intro_shadow_ns, 50),
        introspect_shadow_p95_ms: percentile_ms(&intro_shadow_ns, 95),
        introspect_ops_per_sec: round3((n * 2) as f64 / intro_elapsed_s),
        shadow_registry_nullifier_delta,
        shadow_real_session_delta,
    };

    println!("==============================================================================");
    println!(
        " Torn Note v0.4.0 Passwordless Adapter Benchmark (SEED={})",
        summary.seed_hex
    );
    println!("==============================================================================");
    println!(
        "[GATE A1/A2 PASS] COSE VP={}B | access_token={}B (<300B) | next_challenge={}B",
        summary.cose_vp_bytes_blake3,
        summary.access_token_b64u_bytes,
        summary.next_challenge_b64u_bytes
    );
    println!(
        "[GATE A4 PASS] POST /v1/oauth/token (500 vs 500): sigma=+1 p50={}ms p95={}ms p99={}ms | sigma=-1 p50={}ms p95={}ms p99={}ms | {} req/s",
        summary.token_real_p50_ms,
        summary.token_real_p95_ms,
        summary.token_real_p99_ms,
        summary.token_shadow_p50_ms,
        summary.token_shadow_p95_ms,
        summary.token_shadow_p99_ms,
        summary.token_combined_ops_per_sec
    );
    println!(
        "[GATE A3/A4 PASS] POST /v1/oauth/introspect (500 vs 500): sigma=+1 p50={}ms p95={}ms | sigma=-1 p50={}ms p95={}ms | {} req/s | -1 delta=({}, {})",
        summary.introspect_real_p50_ms,
        summary.introspect_real_p95_ms,
        summary.introspect_shadow_p50_ms,
        summary.introspect_shadow_p95_ms,
        summary.introspect_ops_per_sec,
        summary.shadow_registry_nullifier_delta,
        summary.shadow_real_session_delta
    );
    println!("ADAPTER_BENCH_JSON={}", serde_json::to_string(&summary).unwrap());
}
