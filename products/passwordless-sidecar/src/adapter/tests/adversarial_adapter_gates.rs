use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use ed25519_dalek::SigningKey;
use torn_note_adapter::codec::{
    b64url_decode, b64url_encode, derive_oidc_login_action_digest, encode_form_urlencoded,
};
use torn_note_adapter::http::{handle_http_request, serve_adapter, HttpRequest, MAX_ADAPTER_BODY_BYTES};
use torn_note_adapter::jwks::{
    build_isolated_jwks, LegacyJwksDocument, PqcJwksDocument, MLDSA44_PUBLIC_KEY_BYTES,
    MLDSA65_PUBLIC_KEY_BYTES, PQ_ALG_XMSS_FORS, XMSS_MT_FORS_PUBLIC_KEY_BYTES,
};
use torn_note_adapter::service::{
    ChallengeRequest, IntrospectResponse, RealSessionClaims, TokenExchangeInput,
    TokenExchangeResponse, TornNoteAdapter, TornNoteAdapterConfig, GRANT_TYPE_TOKEN_EXCHANGE,
    MAX_CACHED_REAL_SESSIONS, SUBJECT_TOKEN_TYPE_COSE_VP,
};
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::surgical_decoy::LeafAddress;
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, TrustLogEvent};
use torn_note_trust_log::pqc::{PqSigningKey, PQ_SCHEME_XMSS_FORS};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_vc_envelope::cose_vcdm::{
    issue_batch_manifest_vc, issue_channel_bound_vp, issue_delegation_vc,
    verify_and_spend_vp_channel_bound, RevocationView, SpendProofV2,
};
use torn_note_vc_envelope::klein_manifold::{ConstantTimeTwistPadder, KleinBottleStateMachine};
use torn_note_vc_envelope::models::{
    aud_context_digest, derive_channel_bound_nullifier, derive_channel_bound_tx_digest,
    hash_core_leaf, nonce_context_digest, BatchManifestSubjectClaims, CoreSpendProof,
    DelegationSubjectClaims, InnerTornNoteProof, TransparencyLogEvidence,
    EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
};
use torn_note_zk_stark::{
    derive_channel_nullifier_bytes, prove_ratchet_spend, KoalaBear, OuterHash,
    RatchetPublicStatement, RatchetSpendProof, RatchetWitness,
};

const SEED: u64 = 0x544F_524E_0000_0004;
const RP_SECRET: &str = "rp-secret-v04-benchmark-only";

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

struct AdapterFixture {
    holder_sk: SigningKey,
    del_vc: Vec<u8>,
    batch_vc: Vec<u8>,
    batch_id: String,
    c0: [u8; 32],
    s0: [KoalaBear; 8],
    aud: &'static str,
    cb: [u8; 32],
    now_ms: u64,
    adapter: TornNoteAdapter,
}

fn setup_adapter_fixture(with_padder: bool) -> AdapterFixture {
    let origin = "torn-note.v040/adapter-log".to_string();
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
            let mut w = Witness::new(format!("adp-w{i}"), sk(s));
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
    let mut log = TrustLog::new(&origin, log_sk, root_pk, policy.clone()).expect("trust log");

    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(400 + i as u32));
    let aud = "https://idp.enterprise.example";
    let cb = [0x44u8; 32];
    let aud_dig = aud_context_digest(aud);
    let (c0, _) = derive_channel_nullifier_bytes(
        &s0,
        1,
        1,
        365,
        128,
        &aud_dig,
        &nonce_context_digest("init"),
        &cb,
    );

    let cert = DelegationCert::sign(
        &root_sk,
        "adp-delegate-1",
        del_sk.verifying_key().to_bytes(),
        128,
        8,
        "oidc:passwordless",
        now_ms + 3_600_000,
        1,
    );
    let batch = BatchManifest::sign(&del_sk, "adp-delegate-1", "adp-batch-1", 0, 128, c0);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let del_entry = log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms)
        .expect("append del");
    let batch_entry = log
        .append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, now_ms + 1)
        .expect("append batch");
    let del_receipt = log.receipt_for_index(del_entry.leaf_index).expect("del receipt");
    drop(wrefs);

    let del_vc = issue_delegation_vc(
        &root_sk,
        now_ms,
        now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "adp-cert-1".to_string(),
            delegate_id: cert.delegate_id,
            delegate_pk: cert.delegate_pk,
            max_note_count: 128,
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
        now_ms,
        now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: "adp-batch-1".to_string(),
            batch_seq: 0,
            merkle_root: c0,
            note_count: 128,
            delegation_cert_id: "adp-cert-1".to_string(),
            delegate_id: "adp-delegate-1".to_string(),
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
    let reg = NullifierRegistry::new("adp-reg", vec![sk(20), sk(21), sk(22), sk(23)]).expect("reg");
    let padder = if with_padder {
        KleinBottleStateMachine::calibrated_padder()
    } else {
        ConstantTimeTwistPadder::disabled()
    };
    let klein = KleinBottleStateMachine::new([0xA7u8; 32], sk(30), padder).with_neck_threshold(4);

    let adapter = TornNoteAdapter::new(
        klein,
        TornNoteAdapterConfig {
            trusted_root_pk: root_pk,
            trusted_log_pk: log_pk,
            trusted_log_origin: origin.clone(),
            witness_policy: policy,
            revocation_view: rev_view,
            epoch_window: EpochWindow {
                active_epoch: 1,
                delta: 1,
            },
            rp_introspect_secret: RP_SECRET.to_string(),
            challenge_secret: [0x55u8; 32],
            legacy_ed25519_pk: sk(40).verifying_key().to_bytes(),
            mldsa65_pk_bytes: vec![0x65u8; 1952],
            mldsa44_pk_bytes: vec![0x44u8; 1312],
        },
        reg,
        log,
        witnesses,
    );

    AdapterFixture {
        holder_sk,
        del_vc,
        batch_vc,
        batch_id: "adp-batch-1".to_string(),
        c0,
        s0,
        aud,
        cb,
        now_ms: now_ms + 50,
        adapter,
    }
}

fn mint_valid_vp(fix: &AdapterFixture, nonce: &str, note_j: u32, hash: OuterHash) -> Vec<u8> {
    let aud_dig = aud_context_digest(fix.aud);
    let nonce_dig = nonce_context_digest(nonce);
    let (_, eta) = derive_channel_nullifier_bytes(
        &fix.s0,
        1,
        note_j,
        365,
        128,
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
            max_k: 128,
            note_j,
            aud_digest: aud_dig,
            nonce_digest: nonce_dig,
            channel_binding: fix.cb,
            nullifier: eta,
        },
        hash,
    )
    .expect("prove ratchet spend");

    let mut spend_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof,
            epoch_t: 1,
            t_max: 365,
            max_k: 128,
            note_j,
        },
        &mut spend_cbor,
    )
    .expect("cbor");

    let base_action = derive_oidc_login_action_digest(fix.aud, nonce, &fix.cb);
    issue_channel_bound_vp(
        &fix.holder_sk,
        nonce,
        fix.aud,
        fix.cb,
        fix.del_vc.clone(),
        fix.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(&base_action, fix.aud, nonce, &fix.cb),
            batch_id: fix.batch_id.clone(),
            note_index: 0,
            merkle_proof: vec![],
            nullifier: eta,
            spend_proof: spend_cbor,
        },
    )
    .expect("issue vp")
}

fn post_form_token_exchange(
    adapter: &mut TornNoteAdapter,
    vp_bytes: &[u8],
    aud: &str,
    nonce: &str,
    cb: &[u8; 32],
    now_ms: u64,
) -> (u16, String, TokenExchangeResponse) {
    let vp_b64 = b64url_encode(vp_bytes);
    let cb_hex = hex::encode(cb);
    let form = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &vp_b64),
        ("audience", aud),
        ("nonce", nonce),
        ("channel_binding", &cb_hex),
    ]);
    let mut headers = std::collections::BTreeMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    let req = HttpRequest {
        method: "POST".to_string(),
        path: "/v1/oauth/token".to_string(),
        query: String::new(),
        headers,
        body: form.into_bytes(),
    };
    let resp = handle_http_request(adapter, &req, now_ms);
    let raw = String::from_utf8(resp.body.clone()).expect("utf8 json");
    let parsed: TokenExchangeResponse = serde_json::from_slice(&resp.body).expect("rfc 8693 json");
    (resp.status, raw, parsed)
}

#[test]
fn gate_a1_rfc8693_wire_indistinguishability_and_zero_rejection_oracle() {
    let mut fix = setup_adapter_fixture(false);
    let mut rng = SplitMix64(SEED);

    let mut real_payloads = Vec::with_capacity(100);
    for i in 0..100usize {
        let chall = fix
            .adapter
            .issue_challenge(ChallengeRequest {
                aud: fix.aud.to_string(),
                channel_binding: hex::encode(fix.cb),
            })
            .expect("challenge");
        let vp = mint_valid_vp(&fix, &chall.nonce, (i + 1) as u32, OuterHash::Blake3);
        let (status, raw, body) = post_form_token_exchange(
            &mut fix.adapter,
            &vp,
            fix.aud,
            &chall.nonce,
            &fix.cb,
            fix.now_ms + i as u64,
        );
        assert_eq!(status, 200, "real VP must return 200 OK");
        real_payloads.push((raw, body, vp, chall.nonce));
    }
    assert_eq!(fix.adapter.nullifier_count(), 100);
    assert_eq!(fix.adapter.real_session_count(), 100);

    // 100 adversarial probes: replays + AiTM wrong aud + random/forged VPs.
    for i in 0..100usize {
        let (status, raw, body) = if i < 34 {
            // Replay valid VP with its original nonce -> must twist to -1 cleanly on 200 OK
            let (_, _, ref old_vp, ref old_nonce) = real_payloads[i];
            post_form_token_exchange(
                &mut fix.adapter,
                old_vp,
                fix.aud,
                old_nonce,
                &fix.cb,
                fix.now_ms + 1000 + i as u64,
            )
        } else if i < 67 {
            // AiTM relay: valid VP generated for target.example presented against wrong aud
            let (_, _, ref old_vp, ref old_nonce) = real_payloads[i];
            post_form_token_exchange(
                &mut fix.adapter,
                old_vp,
                "https://phished-rp.evil.example",
                old_nonce,
                &fix.cb,
                fix.now_ms + 1000 + i as u64,
            )
        } else {
            // Forged/corrupted COSE VP
            let mut junk = vec![0u8; 4096];
            for chunk in junk.chunks_exact_mut(32) {
                chunk.copy_from_slice(&rng.next_32());
            }
            let chall = fix
                .adapter
                .issue_challenge(ChallengeRequest {
                    aud: fix.aud.to_string(),
                    channel_binding: hex::encode(fix.cb),
                })
                .expect("challenge");
            post_form_token_exchange(
                &mut fix.adapter,
                &junk,
                fix.aud,
                &chall.nonce,
                &fix.cb,
                fix.now_ms + 1000 + i as u64,
            )
        };

        assert_eq!(status, 200, "Gate A1 violated: adversary probe returned non-200 oracle");
        let ref_body = &real_payloads[0].1;
        assert_eq!(body.issued_token_type, ref_body.issued_token_type);
        assert_eq!(body.token_type, "Bearer");
        assert_eq!(body.expires_in, 300);
        assert_eq!(
            body.access_token.len(),
            ref_body.access_token.len(),
            "access_token string length diverged between +1 and -1"
        );
        assert_eq!(
            body.next_challenge.len(),
            ref_body.next_challenge.len(),
            "next_challenge string length diverged between +1 and -1"
        );
        assert_eq!(
            raw.len(),
            real_payloads[0].0.len(),
            "wire JSON length diverged between +1 and -1"
        );
    }

    // Zero additional nullifiers or real sessions allocated during all 100 shadow requests.
    assert_eq!(fix.adapter.nullifier_count(), 100);
    assert_eq!(fix.adapter.real_session_count(), 100);
}

#[test]
fn gate_a2_header_budget_post_body_only_and_rfc9964_jwks_isolation() {
    let mut fix = setup_adapter_fixture(false);

    let chall = fix
        .adapter
        .issue_challenge(ChallengeRequest {
            aud: fix.aud.to_string(),
            channel_binding: hex::encode(fix.cb),
        })
        .expect("challenge");
    let blake3_vp = mint_valid_vp(&fix, &chall.nonce, 1, OuterHash::Blake3);
    assert!(
        blake3_vp.len() > 60_000,
        "expected large COSE PQ VP (>60 KB), got {}",
        blake3_vp.len()
    );

    // 1. Reject GET/query ingress of subject_token
    let get_resp = handle_http_request(
        &mut fix.adapter,
        &HttpRequest {
            method: "GET".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: format!("subject_token={}", b64url_encode(&blake3_vp)),
            headers: Default::default(),
            body: Vec::new(),
        },
        fix.now_ms,
    );
    assert_eq!(get_resp.status, 405);

    // 2. Reject POST with subject_token / vp in query parameter
    let mut form_headers = std::collections::BTreeMap::new();
    form_headers.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    let query_post_resp = handle_http_request(
        &mut fix.adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: format!("subject_token={}", b64url_encode(&blake3_vp)),
            headers: form_headers.clone(),
            body: Vec::new(),
        },
        fix.now_ms,
    );
    assert_eq!(query_post_resp.status, 400);

    // 3. Reject Authorization or Cookie header ingress on /v1/oauth/token
    let mut bad_headers = form_headers.clone();
    bad_headers.insert(
        "authorization".to_string(),
        format!("Bearer {}", b64url_encode(&blake3_vp)),
    );
    let auth_hdr_resp = handle_http_request(
        &mut fix.adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: String::new(),
            headers: bad_headers,
            body: b"grant_type=urn:ietf:params:oauth:grant-type:token-exchange".to_vec(),
        },
        fix.now_ms,
    );
    assert_eq!(auth_hdr_resp.status, 400);

    let mut cookie_hdrs = form_headers;
    cookie_hdrs.insert("cookie".to_string(), "vp=dummy".to_string());
    let cookie_resp = handle_http_request(
        &mut fix.adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: String::new(),
            headers: cookie_hdrs,
            body: b"grant_type=urn:ietf:params:oauth:grant-type:token-exchange".to_vec(),
        },
        fix.now_ms,
    );
    assert_eq!(cookie_resp.status, 400);

    // 4. Reject oversized payload (> MAX_ADAPTER_BODY_BYTES)
    let mut cose_headers = std::collections::BTreeMap::new();
    cose_headers.insert("content-type".to_string(), "application/cose".to_string());
    cose_headers.insert("x-tornnote-audience".to_string(), fix.aud.to_string());
    cose_headers.insert("x-tornnote-nonce".to_string(), chall.nonce.clone());
    cose_headers.insert(
        "x-tornnote-channel-binding".to_string(),
        hex::encode(fix.cb),
    );
    let too_big = handle_http_request(
        &mut fix.adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: String::new(),
            headers: cose_headers.clone(),
            body: vec![0u8; MAX_ADAPTER_BODY_BYTES + 1],
        },
        fix.now_ms,
    );
    assert_eq!(too_big.status, 413);

    // 5. Accept Content-Type: application/cose binary POST body and issue < 300B compact access_token
    let ok_cose = handle_http_request(
        &mut fix.adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: String::new(),
            headers: cose_headers,
            body: blake3_vp,
        },
        fix.now_ms + 1,
    );
    assert_eq!(ok_cose.status, 200);
    let parsed: TokenExchangeResponse = serde_json::from_slice(&ok_cose.body).unwrap();
    assert!(
        parsed.access_token.len() < 300,
        "access_token ({} B) exceeds 300B header budget!",
        parsed.access_token.len()
    );

    // 6. RFC 9964 Isolated Key Discovery over actual TCP HTTP/1.1 listener
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let shared = Arc::new(Mutex::new(fix.adapter));
    let srv_shared = Arc::clone(&shared);
    let now_ms = fix.now_ms;
    thread::spawn(move || {
        let _ = serve_adapter(listener, srv_shared, now_ms);
    });

    fn http_get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect");
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        stream.flush().unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        let (head, body) = resp.split_once("\r\n\r\n").unwrap();
        let code: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        (code, body.to_string())
    }

    let (code_legacy, body_legacy) = http_get(addr, "/.well-known/jwks.json");
    assert_eq!(code_legacy, 200);
    let legacy_doc: LegacyJwksDocument = serde_json::from_str(&body_legacy).unwrap();
    assert!(legacy_doc.keys.iter().all(|k| k.kty == "OKP" && k.alg == "EdDSA"));
    assert!(!body_legacy.contains("AKP"), "legacy JWKS leaked RFC 9964 AKP key!");

    let (code_pqc, body_pqc) = http_get(addr, "/.well-known/jwks-pqc.json");
    assert_eq!(code_pqc, 200);
    let pqc_doc: PqcJwksDocument = serde_json::from_str(&body_pqc).unwrap();
    assert!(pqc_doc.keys.iter().all(|k| k.kty == "AKP"));
    assert!(pqc_doc.keys.iter().any(|k| k.alg == "ML-DSA-65"));
    assert!(pqc_doc.keys.iter().any(|k| k.alg == "ML-DSA-44"));
}

#[test]
fn gate_a3_resource_server_isolation_and_neck_revocation() {
    let mut fix = setup_adapter_fixture(false);

    // Real login (+1) -> authenticated RP receives active: true; unauthenticated receives active: false.
    let chall = fix
        .adapter
        .issue_challenge(ChallengeRequest {
            aud: fix.aud.to_string(),
            channel_binding: hex::encode(fix.cb),
        })
        .unwrap();
    let real_vp = mint_valid_vp(&fix, &chall.nonce, 1, OuterHash::Blake3);
    let (status_real, _, body_real) =
        post_form_token_exchange(&mut fix.adapter, &real_vp, fix.aud, &chall.nonce, &fix.cb, fix.now_ms);
    assert_eq!(status_real, 200);

    let mut form_hdr = std::collections::BTreeMap::new();
    form_hdr.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    let mut rp_hdr = form_hdr.clone();
    rp_hdr.insert("authorization".to_string(), format!("Bearer {RP_SECRET}"));

    let rp_real_resp = handle_http_request(
        &mut fix.adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/introspect".to_string(),
            query: String::new(),
            headers: rp_hdr.clone(),
            body: encode_form_urlencoded(&[("token", &body_real.access_token)]).into_bytes(),
        },
        fix.now_ms + 1,
    );
    assert_eq!(rp_real_resp.status, 200);
    let parsed_rp_real: IntrospectResponse = serde_json::from_slice(&rp_real_resp.body).unwrap();
    assert!(parsed_rp_real.active);
    assert_eq!(parsed_rp_real.aud.as_deref(), Some(fix.aud));

    // Unauthenticated caller with +1 token must NOT see active: true
    let unauth_real = handle_http_request(
        &mut fix.adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/introspect".to_string(),
            query: String::new(),
            headers: form_hdr.clone(),
            body: encode_form_urlencoded(&[("token", &body_real.access_token)]).into_bytes(),
        },
        fix.now_ms + 2,
    );
    let parsed_unauth_real: IntrospectResponse = serde_json::from_slice(&unauth_real.body).unwrap();
    assert!(!parsed_unauth_real.active);

    // Shadow login (-1): tamper one byte of real_vp and send against a fresh challenge
    let chall2 = fix
        .adapter
        .issue_challenge(ChallengeRequest {
            aud: fix.aud.to_string(),
            channel_binding: hex::encode(fix.cb),
        })
        .unwrap();
    let mut forged_vp = real_vp.clone();
    let last = forged_vp.len() - 1;
    forged_vp[last] ^= 0x5A;
    let (_, _, body_shadow) = post_form_token_exchange(
        &mut fix.adapter,
        &forged_vp,
        fix.aud,
        &chall2.nonce,
        &fix.cb,
        fix.now_ms + 3,
    );

    let nullifiers_before = fix.adapter.nullifier_count();
    let sessions_before = fix.adapter.real_session_count();

    // Honest RP checking shadow token -> ALWAYS active: false!
    let rp_shadow = handle_http_request(
        &mut fix.adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/introspect".to_string(),
            query: String::new(),
            headers: rp_hdr,
            body: encode_form_urlencoded(&[("token", &body_shadow.access_token)]).into_bytes(),
        },
        fix.now_ms + 4,
    );
    let parsed_rp_shadow: IntrospectResponse = serde_json::from_slice(&rp_shadow.body).unwrap();
    assert!(!parsed_rp_shadow.active, "honest RP MUST NEVER get active:true for shadow token");
    assert!(parsed_rp_shadow.sub.is_none());

    // Bot probing shadow endpoint recursively across depth = 1..4 triggers escalating labyrinth & Neck revocation
    let (_, _, claimed_c0) = fix
        .adapter
        .klein
        .inspect_orientation_internal(&b64url_decode(&body_shadow.access_token).unwrap())
        .unwrap();
    assert!(!fix.adapter.revocation_filter.is_commitment_revoked(&claimed_c0));

    let mut cur_tok = body_shadow.access_token;
    let mut prev_len = 0usize;
    let tree_before = fix.adapter.trust_log.tree_size();
    for step in 1..=4u64 {
        let bot_step = handle_http_request(
            &mut fix.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: form_hdr.clone(),
                body: encode_form_urlencoded(&[("token", &cur_tok)]).into_bytes(),
            },
            fix.now_ms + 10 + step,
        );
        assert_eq!(bot_step.status, 200);
        let parsed: IntrospectResponse = serde_json::from_slice(&bot_step.body).unwrap();
        assert!(!parsed.active);
        let ctx_len = parsed.labyrinth_context.as_ref().expect("labyrinth").len();
        assert!(ctx_len > prev_len, "bot labyrinth must expand monotonically");
        prev_len = ctx_len;
        cur_tok = parsed.next_token.expect("next_token");
    }

    assert!(
        fix.adapter.trust_log.tree_size() > tree_before,
        "D_neck must append KleinTrap telemetry to TrustLog"
    );
    assert!(
        !fix.adapter.revocation_filter.is_commitment_revoked(&claimed_c0),
        "GAP-007: unauthenticated/tampered VP must NOT flag claimed_c0 in RevocationDeltaFilter"
    );

    // Provenance-verified fault (valid DelegationVc + BatchManifestVc + holder sig, forged inner STARK)
    // hitting D_neck MUST flag fix.c0 in RevocationDeltaFilter.
    let chall_prov = fix
        .adapter
        .issue_challenge(ChallengeRequest {
            aud: fix.aud.to_string(),
            channel_binding: hex::encode(fix.cb),
        })
        .unwrap();
    let mut forged_stark = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof: RatchetSpendProof {
                outer_hash: OuterHash::Blake3,
                proof_cbor: vec![0x80],
            },
            epoch_t: 1,
            t_max: 365,
            max_k: 128,
            note_j: 2,
        },
        &mut forged_stark,
    )
    .unwrap();
    let prov_fault_vp = issue_channel_bound_vp(
        &fix.holder_sk,
        &chall_prov.nonce,
        fix.aud,
        fix.cb,
        fix.del_vc.clone(),
        fix.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(
                &derive_oidc_login_action_digest(fix.aud, &chall_prov.nonce, &fix.cb),
                fix.aud,
                &chall_prov.nonce,
                &fix.cb,
            ),
            batch_id: fix.batch_id.clone(),
            note_index: 2,
            merkle_proof: vec![],
            nullifier: [0xC1u8; 32],
            spend_proof: forged_stark,
        },
    )
    .unwrap();
    let (_, _, body_prov_fault) = post_form_token_exchange(
        &mut fix.adapter,
        &prov_fault_vp,
        fix.aud,
        &chall_prov.nonce,
        &fix.cb,
        fix.now_ms + 20,
    );
    let mut cur_prov_tok = body_prov_fault.access_token;
    for step in 1..=4u64 {
        let bot_step = handle_http_request(
            &mut fix.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: form_hdr.clone(),
                body: encode_form_urlencoded(&[("token", &cur_prov_tok)]).into_bytes(),
            },
            fix.now_ms + 20 + step,
        );
        assert_eq!(bot_step.status, 200);
        let parsed: IntrospectResponse = serde_json::from_slice(&bot_step.body).unwrap();
        cur_prov_tok = parsed.next_token.expect("next_token");
    }
    assert!(
        fix.adapter.revocation_filter.is_commitment_revoked(&fix.c0),
        "provenance-verified fault at D_neck must flag c0 in RevocationDeltaFilter"
    );
    assert_eq!(fix.adapter.nullifier_count(), nullifiers_before);
    assert_eq!(fix.adapter.real_session_count(), sessions_before);
}

#[test]
fn gate_r3_adapter_http_post_surgical_leaf_decoy_isolation() {
    use torn_note_nullifier_registry::surgical_decoy::LeafAddress;

    let mut fix = setup_adapter_fixture(false);
    let route = fix.adapter.route_scope.clone();
    let leaf1 = LeafAddress::derive(fix.aud, &route, 1, 1);
    let leaf2 = LeafAddress::derive(fix.aud, &route, 1, 2);

    // Surgically decoy leaf 1 ONLY; sibling leaf 2 remains healthy under identical C_0
    fix.adapter.decoy_leaf(leaf1, 1);

    let c1 = fix
        .adapter
        .issue_challenge(ChallengeRequest {
            aud: fix.aud.to_string(),
            channel_binding: hex::encode(fix.cb),
        })
        .unwrap();
    let vp1 = mint_valid_vp(&fix, &c1.nonce, 1, OuterHash::Blake3);
    let form1 = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &b64url_encode(&vp1)),
        ("audience", fix.aud),
        ("nonce", &c1.nonce),
        ("channel_binding", &hex::encode(fix.cb)),
        ("epoch_t", "1"),
        ("leaf_idx", "1"),
        ("leaf_addr", &hex::encode(leaf1.0)),
    ]);
    let mut hdrs = std::collections::BTreeMap::new();
    hdrs.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    let resp1 = handle_http_request(
        &mut fix.adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: String::new(),
            headers: hdrs.clone(),
            body: form1.into_bytes(),
        },
        fix.now_ms,
    );
    assert_eq!(resp1.status, 200);
    assert_eq!(fix.adapter.nullifier_count(), 0);
    assert_eq!(fix.adapter.real_session_count(), 0);

    let tok1: TokenExchangeResponse = serde_json::from_slice(&resp1.body).unwrap();
    let mut rp_hdr = hdrs.clone();
    rp_hdr.insert("authorization".to_string(), format!("Bearer {RP_SECRET}"));
    let intro1: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut fix.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr.clone(),
                body: encode_form_urlencoded(&[("token", &tok1.access_token)]).into_bytes(),
            },
            fix.now_ms + 1,
        )
        .body,
    )
    .unwrap();
    assert!(!intro1.active, "decoyed leaf must return active=false to RP");

    // Healthy sibling leaf 2 MUST succeed on +1 and return active=true
    let c2 = fix
        .adapter
        .issue_challenge(ChallengeRequest {
            aud: fix.aud.to_string(),
            channel_binding: hex::encode(fix.cb),
        })
        .unwrap();
    let vp2 = mint_valid_vp(&fix, &c2.nonce, 2, OuterHash::Blake3);
    let form2 = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &b64url_encode(&vp2)),
        ("audience", fix.aud),
        ("nonce", &c2.nonce),
        ("channel_binding", &hex::encode(fix.cb)),
        ("epoch_t", "1"),
        ("leaf_idx", "2"),
        ("leaf_addr", &hex::encode(leaf2.0)),
    ]);
    let resp2 = handle_http_request(
        &mut fix.adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: String::new(),
            headers: hdrs,
            body: form2.into_bytes(),
        },
        fix.now_ms + 2,
    );
    assert_eq!(resp2.status, 200);
    assert_eq!(fix.adapter.nullifier_count(), 1);
    assert_eq!(fix.adapter.real_session_count(), 1);
    let tok2: TokenExchangeResponse = serde_json::from_slice(&resp2.body).unwrap();
    let intro2: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut fix.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr,
                body: encode_form_urlencoded(&[("token", &tok2.access_token)]).into_bytes(),
            },
            fix.now_ms + 3,
        )
        .body,
    )
    .unwrap();
    assert!(intro2.active, "healthy sibling under same C_0 must succeed cleanly");
}

#[test]
fn gap_001_rejects_keyless_core_spend_and_unbound_holder() {
    use ed25519_dalek::Signer as _;
    let mut fix = setup_adapter_fixture(false);
    let now_ms = fix.now_ms;
    let origin = fix.adapter.config.trusted_log_origin.clone();
    let root_sk = sk(1);
    let del_sk = sk(3);
    let a_sk = sk(91);
    let b_sk = sk(92);
    let attacker_ephemeral_sk = sk(99);

    let note_id = b"gap001-leaf".to_vec();
    let leaf_root = hash_core_leaf(
        &note_id,
        &a_sk.verifying_key().to_bytes(),
        &b_sk.verifying_key().to_bytes(),
    );
    let batch = BatchManifest::sign(&del_sk, "adp-delegate-1", "gap001-batch", 1, 1, leaf_root);
    let mut wrefs: Vec<&mut Witness> = fix.adapter.witnesses.iter_mut().collect();
    let app_b = fix
        .adapter
        .trust_log
        .append_with_witnesses(TrustLogEvent::Batch(batch), &mut wrefs, now_ms)
        .expect("append gap001 batch");
    drop(wrefs);

    let batch_vc = issue_batch_manifest_vc(
        &del_sk,
        now_ms - 10,
        now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: "gap001-batch".to_string(),
            batch_seq: 1,
            merkle_root: leaf_root,
            note_count: 1,
            delegation_cert_id: "adp-cert-1".to_string(),
            delegate_id: "adp-delegate-1".to_string(),
            holder_pk: Some(fix.holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin,
            receipt_cbor: app_b.receipt_cbor,
            statement_bytes: app_b.statement_bytes,
        }],
    )
    .expect("gap001 batch_vc");

    let c1 = fix
        .adapter
        .issue_challenge(ChallengeRequest {
            aud: fix.aud.to_string(),
            channel_binding: hex::encode(fix.cb),
        })
        .unwrap();
    let base_action = derive_oidc_login_action_digest(fix.aud, &c1.nonce, &fix.cb);
    let bound_tx = derive_channel_bound_tx_digest(&base_action, fix.aud, &c1.nonce, &fix.cb);
    let base_eta = [0x61u8; 32];
    let bound_eta = derive_channel_bound_nullifier(&base_eta, fix.aud, &c1.nonce, &fix.cb);

    // Exact exploit payload from audit: valid Merkle path + CoreSpendProof with None sigs + ephemeral vp.holder.
    let mut keyless_spend = Vec::new();
    ciborium::ser::into_writer(
        &CoreSpendProof {
            note_id: note_id.clone(),
            pub_a_spki: a_sk.verifying_key().to_bytes().to_vec(),
            pub_b_spki: b_sk.verifying_key().to_bytes().to_vec(),
            master_sig: None,
            a_sig: None,
            b_sig: None,
        },
        &mut keyless_spend,
    )
    .unwrap();
    let exploit_vp = issue_channel_bound_vp(
        &attacker_ephemeral_sk,
        &c1.nonce,
        fix.aud,
        fix.cb,
        fix.del_vc.clone(),
        batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: bound_tx,
            batch_id: "gap001-batch".to_string(),
            note_index: 0,
            merkle_proof: vec![],
            nullifier: bound_eta,
            spend_proof: keyless_spend,
        },
    )
    .unwrap();

    // 1. Direct verifier rejects (unbound holder / keyless CoreSpendProof), zero nullifiers committed.
    let mut direct_reg =
        NullifierRegistry::new("gap001-direct", vec![sk(20), sk(21), sk(22), sk(23)]).unwrap();
    assert!(verify_and_spend_vp_channel_bound(
        &exploit_vp,
        &c1.nonce,
        fix.aud,
        &fix.cb,
        &base_action,
        &base_eta,
        None,
        &root_sk.verifying_key().to_bytes(),
        &fix.adapter.config.trusted_log_pk,
        &fix.adapter.config.trusted_log_origin,
        &fix.adapter.config.witness_policy,
        &fix.adapter.config.revocation_view,
        &mut direct_reg,
        now_ms + 5,
    )
    .is_err());
    assert_eq!(direct_reg.total_retained_nullifiers(), 0);

    // 2. Even if attacker uses real (master, a, b) sigs under legitimate holder_sk + ephemeral vp.holder,
    // verify_and_spend_vp_channel_bound rejects unbound vp.holder.
    let mut full_core = Vec::new();
    ciborium::ser::into_writer(
        &CoreSpendProof {
            note_id,
            pub_a_spki: a_sk.verifying_key().to_bytes().to_vec(),
            pub_b_spki: b_sk.verifying_key().to_bytes().to_vec(),
            master_sig: Some(fix.holder_sk.sign(&bound_tx).to_bytes().to_vec()),
            a_sig: Some(a_sk.sign(&bound_tx).to_bytes().to_vec()),
            b_sig: Some(b_sk.sign(&bound_tx).to_bytes().to_vec()),
        },
        &mut full_core,
    )
    .unwrap();
    let unbound_holder_vp = issue_channel_bound_vp(
        &attacker_ephemeral_sk,
        &c1.nonce,
        fix.aud,
        fix.cb,
        fix.del_vc.clone(),
        batch_vc,
        InnerTornNoteProof {
            tx_digest: bound_tx,
            batch_id: "gap001-batch".to_string(),
            note_index: 0,
            merkle_proof: vec![],
            nullifier: bound_eta,
            spend_proof: full_core,
        },
    )
    .unwrap();
    assert!(verify_and_spend_vp_channel_bound(
        &unbound_holder_vp,
        &c1.nonce,
        fix.aud,
        &fix.cb,
        &base_action,
        &base_eta,
        None,
        &root_sk.verifying_key().to_bytes(),
        &fix.adapter.config.trusted_log_pk,
        &fix.adapter.config.trusted_log_origin,
        &fix.adapter.config.witness_policy,
        &fix.adapter.config.revocation_view,
        &mut direct_reg,
        now_ms + 6,
    )
    .is_err());
    assert_eq!(direct_reg.total_retained_nullifiers(), 0);

    // 3. TornNoteAdapter::exchange_token twists both exploits onto Shadow (-1) with 0 nullifiers committed.
    for vp in [exploit_vp, unbound_holder_vp] {
        let tok = fix
            .adapter
            .exchange_token(TokenExchangeInput {
                grant_type: GRANT_TYPE_TOKEN_EXCHANGE.to_string(),
                subject_token_type: SUBJECT_TOKEN_TYPE_COSE_VP.to_string(),
                subject_token_cose: vp,
                audience: fix.aud.to_string(),
                nonce: c1.nonce.clone(),
                channel_binding: fix.cb,
                base_action_digest: Some(base_action),
                epoch_t: Some(1),
                pqc_profile: "blake3".to_string(),
                scope: "openid".to_string(),
                now_ms: now_ms + 10,
                leaf_context: None,
                hw_epoch_token: None,
                pq_proof: None,
            })
            .unwrap();
        let intro = fix
            .adapter
            .introspect_token(torn_note_adapter::service::IntrospectInput {
                token: tok.access_token,
                rp_secret: Some(RP_SECRET.to_string()),
                probe_payload: Vec::new(),
                now_ms: now_ms + 11,
            })
            .unwrap();
        assert!(!intro.active);
        assert_eq!(fix.adapter.nullifier_count(), 0);
        assert_eq!(fix.adapter.real_session_count(), 0);
    }
}

#[test]
fn gap_002_surgical_decoy_cannot_be_bypassed_by_omitting_header() {
    let now_ms = 1_790_000_000_000u64;
    let origin = "torn-note.v040/gap002".to_string();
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
            let mut w = Witness::new(format!("g2-w{i}"), sk(s));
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
    let mut log = TrustLog::new(&origin, log_sk, root_pk, policy.clone()).unwrap();
    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(400 + i as u32));
    let aud = "https://idp.enterprise.example";
    let cb = [0x44u8; 32];
    let aud_dig = aud_context_digest(aud);
    let max_k = 64u32;
    let (c0, _) =
        derive_channel_nullifier_bytes(&s0, 1, 1, 365, max_k, &aud_dig, &nonce_context_digest("init"), &cb);

    let cert = DelegationCert::sign(
        &root_sk,
        "g2-del",
        del_sk.verifying_key().to_bytes(),
        max_k as u64,
        8,
        "oidc:passwordless",
        now_ms + 3_600_000,
        1,
    );
    let batch = BatchManifest::sign(&del_sk, "g2-del", "g2-batch", 0, max_k as u64, c0);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let de = log.append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms).unwrap();
    let be = log.append_with_witnesses(TrustLogEvent::Batch(batch), &mut wrefs, now_ms + 1).unwrap();
    let dr = log.receipt_for_index(de.leaf_index).unwrap();
    drop(wrefs);

    let del_vc = issue_delegation_vc(
        &root_sk,
        now_ms,
        now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "g2-cert".to_string(),
            delegate_id: cert.delegate_id,
            delegate_pk: cert.delegate_pk,
            max_note_count: max_k as u64,
            max_batches: 8,
            scope: cert.asset_scope,
            revocation_epoch: 1,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.clone(),
            receipt_cbor: dr,
            statement_bytes: de.statement_bytes,
        }],
    )
    .unwrap();
    let batch_vc = issue_batch_manifest_vc(
        &del_sk,
        now_ms,
        now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: "g2-batch".to_string(),
            batch_seq: 0,
            merkle_root: c0,
            note_count: max_k as u64,
            delegation_cert_id: "g2-cert".to_string(),
            delegate_id: "g2-del".to_string(),
            holder_pk: Some(holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
            origin: origin.clone(),
            receipt_cbor: be.receipt_cbor,
            statement_bytes: be.statement_bytes,
        }],
    )
    .unwrap();
    let rev_view = RevocationView::from_trust_log(&log, 1).unwrap();
    let reg = NullifierRegistry::new("g2-reg", vec![sk(20), sk(21), sk(22), sk(23)]).unwrap();
    let klein = KleinBottleStateMachine::new([0xA7u8; 32], sk(30), ConstantTimeTwistPadder::disabled());
    let mut adapter = TornNoteAdapter::new(
        klein,
        TornNoteAdapterConfig {
            trusted_root_pk: root_pk,
            trusted_log_pk: log_pk,
            trusted_log_origin: origin,
            witness_policy: policy,
            revocation_view: rev_view,
            epoch_window: EpochWindow { active_epoch: 1, delta: 1 },
            rp_introspect_secret: RP_SECRET.to_string(),
            challenge_secret: [0x55u8; 32],
            legacy_ed25519_pk: sk(40).verifying_key().to_bytes(),
            mldsa65_pk_bytes: vec![0x65u8; MLDSA65_PUBLIC_KEY_BYTES],
            mldsa44_pk_bytes: vec![0x44u8; MLDSA44_PUBLIC_KEY_BYTES],
        },
        reg,
        log,
        witnesses,
    );

    // Server surgically decoys leaf `note_j = 42` for `(aud, "/v1/oauth/token", epoch_t = 1)`.
    let decoyed_addr = LeafAddress::derive(aud, &adapter.route_scope, 1, 42);
    adapter.decoy_leaf(decoyed_addr, 1);

    let c1 = adapter
        .issue_challenge(ChallengeRequest {
            aud: aud.to_string(),
            channel_binding: hex::encode(cb),
        })
        .unwrap();
    let n_dig1 = nonce_context_digest(&c1.nonce);
    let (_, eta42) = derive_channel_nullifier_bytes(&s0, 1, 42, 365, max_k, &aud_dig, &n_dig1, &cb);
    let proof42 = prove_ratchet_spend(
        &RatchetWitness { s0, note_j: 42 },
        &RatchetPublicStatement {
            c0,
            epoch_t: 1,
            t_max: 365,
            max_k,
            note_j: 42,
            aud_digest: aud_dig,
            nonce_digest: n_dig1,
            channel_binding: cb,
            nullifier: eta42,
        },
        OuterHash::Blake3,
    )
    .unwrap();
    let mut scbor42 = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof: proof42,
            epoch_t: 1,
            t_max: 365,
            max_k,
            note_j: 42,
        },
        &mut scbor42,
    )
    .unwrap();
    let vp42 = issue_channel_bound_vp(
        &holder_sk,
        &c1.nonce,
        aud,
        cb,
        del_vc.clone(),
        batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(
                &derive_oidc_login_action_digest(aud, &c1.nonce, &cb),
                aud,
                &c1.nonce,
                &cb,
            ),
            batch_id: "g2-batch".to_string(),
            note_index: 42,
            merkle_proof: vec![],
            nullifier: eta42,
            spend_proof: scbor42,
        },
    )
    .unwrap();

    // Attacker submits `POST /v1/oauth/token` with NO `x-tornnote-leaf-*` headers (`leaf_context = None`).
    let mut hdrs = std::collections::BTreeMap::new();
    hdrs.insert("content-type".to_string(), "application/x-www-form-urlencoded".to_string());
    let form = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &b64url_encode(&vp42)),
        ("audience", aud),
        ("nonce", &c1.nonce),
        ("channel_binding", &hex::encode(cb)),
        ("epoch_t", "1"),
    ]);
    let resp = handle_http_request(
        &mut adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: String::new(),
            headers: hdrs,
            body: form.into_bytes(),
        },
        now_ms + 10,
    );
    assert_eq!(resp.status, 200);
    let tok: TokenExchangeResponse = serde_json::from_slice(&resp.body).unwrap();
    let mut rp_hdr = std::collections::BTreeMap::new();
    rp_hdr.insert("content-type".to_string(), "application/x-www-form-urlencoded".to_string());
    rp_hdr.insert("x-tornnote-rp-auth".to_string(), RP_SECRET.to_string());
    let intro: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr.clone(),
                body: encode_form_urlencoded(&[("token", &tok.access_token)]).into_bytes(),
            },
            now_ms + 11,
        )
        .body,
    )
    .unwrap();
    assert!(!intro.active, "omitted x-tornnote-leaf-* headers must NOT bypass surgical decoy");
    assert_eq!(adapter.nullifier_count(), 0);
    assert_eq!(adapter.real_session_count(), 0);

    // Healthy sibling leaf `note_j = 43` without optional headers succeeds cleanly via server derivation.
    let c2 = adapter
        .issue_challenge(ChallengeRequest {
            aud: aud.to_string(),
            channel_binding: hex::encode(cb),
        })
        .unwrap();
    let n_dig2 = nonce_context_digest(&c2.nonce);
    let (_, eta43) = derive_channel_nullifier_bytes(&s0, 1, 43, 365, max_k, &aud_dig, &n_dig2, &cb);
    let proof43 = prove_ratchet_spend(
        &RatchetWitness { s0, note_j: 43 },
        &RatchetPublicStatement {
            c0,
            epoch_t: 1,
            t_max: 365,
            max_k,
            note_j: 43,
            aud_digest: aud_dig,
            nonce_digest: n_dig2,
            channel_binding: cb,
            nullifier: eta43,
        },
        OuterHash::Blake3,
    )
    .unwrap();
    let mut scbor43 = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof: proof43,
            epoch_t: 1,
            t_max: 365,
            max_k,
            note_j: 43,
        },
        &mut scbor43,
    )
    .unwrap();
    let vp43 = issue_channel_bound_vp(
        &holder_sk,
        &c2.nonce,
        aud,
        cb,
        del_vc,
        batch_vc,
        InnerTornNoteProof {
            tx_digest: derive_channel_bound_tx_digest(
                &derive_oidc_login_action_digest(aud, &c2.nonce, &cb),
                aud,
                &c2.nonce,
                &cb,
            ),
            batch_id: "g2-batch".to_string(),
            note_index: 43,
            merkle_proof: vec![],
            nullifier: eta43,
            spend_proof: scbor43,
        },
    )
    .unwrap();
    let mut hdrs2 = std::collections::BTreeMap::new();
    hdrs2.insert("content-type".to_string(), "application/x-www-form-urlencoded".to_string());
    let form2 = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &b64url_encode(&vp43)),
        ("audience", aud),
        ("nonce", &c2.nonce),
        ("channel_binding", &hex::encode(cb)),
        ("epoch_t", "1"),
    ]);
    let resp2 = handle_http_request(
        &mut adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: String::new(),
            headers: hdrs2,
            body: form2.into_bytes(),
        },
        now_ms + 12,
    );
    let tok2: TokenExchangeResponse = serde_json::from_slice(&resp2.body).unwrap();
    let intro2: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr,
                body: encode_form_urlencoded(&[("token", &tok2.access_token)]).into_bytes(),
            },
            now_ms + 13,
        )
        .body,
    )
    .unwrap();
    assert!(intro2.active);
    assert_eq!(adapter.nullifier_count(), 1);
}

#[test]
fn gap_003_pqc_multi_signature_non_exhaustion_and_jwks_integrity() {
    // 1. 64-byte stateful XMSS-MT-FORS public key NEVER masquerades as ML-DSA-65 / ML-DSA-44.
    let pq_sk = PqSigningKey::from_seed([0x31u8; 32]);
    let pq_pk_64 = pq_sk.public_key().to_bytes64();
    let (legacy, pqc_xmss) = build_isolated_jwks(&[1u8; 32], &pq_pk_64, &pq_pk_64);
    assert!(legacy.keys.iter().all(|k| k.kty == "OKP"));
    assert_eq!(pqc_xmss.keys.len(), 1);
    assert_eq!(pqc_xmss.keys[0].alg, PQ_ALG_XMSS_FORS);
    assert_eq!(pqc_xmss.keys[0].alg, PQ_SCHEME_XMSS_FORS);
    assert_eq!(
        b64url_decode(&pqc_xmss.keys[0].pub_b64u).unwrap().len(),
        XMSS_MT_FORS_PUBLIC_KEY_BYTES
    );

    // 2. Arbitrary bogus key lengths never emit fake ML-DSA JWKs.
    let (_, pqc_bogus) = build_isolated_jwks(&[1u8; 32], &[0xAAu8; 32], &[0xBBu8; 100]);
    assert!(pqc_bogus.keys.is_empty());

    // 3. Genuine FIPS 204 ML-DSA-65 (1952B) & ML-DSA-44 (1312B) sizes emit matching algs cleanly.
    let (_, pqc_mldsa) = build_isolated_jwks(
        &[1u8; 32],
        &vec![0x65u8; MLDSA65_PUBLIC_KEY_BYTES],
        &vec![0x44u8; MLDSA44_PUBLIC_KEY_BYTES],
    );
    assert_eq!(pqc_mldsa.keys.len(), 2);
    assert_eq!(pqc_mldsa.keys[0].alg, "ML-DSA-65");
    assert_eq!(pqc_mldsa.keys[1].alg, "ML-DSA-44");
    assert_eq!(
        b64url_decode(&pqc_mldsa.keys[0].pub_b64u).unwrap().len(),
        MLDSA65_PUBLIC_KEY_BYTES
    );
    assert_eq!(
        b64url_decode(&pqc_mldsa.keys[1].pub_b64u).unwrap().len(),
        MLDSA44_PUBLIC_KEY_BYTES
    );

    // 4. Multi-signature XMSS-MT-FORS signs 50+ distinct messages cleanly with unique leaf_index.
    let pk = pq_sk.public_key();
    for i in 0..50u32 {
        let msg = format!("gap003-checkpoint-{i}");
        let sig = pq_sk.try_sign(msg.as_bytes()).unwrap();
        assert_eq!(sig.leaf_index, i);
        assert_eq!(sig.scheme, PQ_SCHEME_XMSS_FORS);
        pk.verify(msg.as_bytes(), &sig).unwrap();
    }
}

#[test]
fn gap_009_token_expires_after_300s_and_introspects_across_replicas() {
    let mut rep_a = setup_adapter_fixture(false);
    let mut rep_b = setup_adapter_fixture(false);
    let t0 = rep_a.now_ms;

    // 1. Mint 203 B (271 B b64url) token on Replica A at t0.
    let chall = rep_a
        .adapter
        .issue_challenge_at(
            ChallengeRequest {
                aud: rep_a.aud.to_string(),
                channel_binding: hex::encode(rep_a.cb),
            },
            t0,
        )
        .unwrap();
    let vp = mint_valid_vp(&rep_a, &chall.nonce, 1, OuterHash::Blake3);
    let (status, _, tok) = post_form_token_exchange(
        &mut rep_a.adapter,
        &vp,
        rep_a.aud,
        &chall.nonce,
        &rep_a.cb,
        t0,
    );
    assert_eq!(status, 200);
    assert_eq!(tok.access_token.len(), 271);
    assert_eq!(b64url_decode(&tok.access_token).unwrap().len(), 203);
    assert_eq!(rep_a.adapter.real_session_count(), 1);
    assert_eq!(rep_b.adapter.real_session_count(), 0);

    // 2. Introspect on Replica B (empty local real_sessions, shared K_trap KeyRing) at t0 + 60s -> active: true!
    let mut rp_hdr = std::collections::BTreeMap::new();
    rp_hdr.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    rp_hdr.insert("x-tornnote-rp-auth".to_string(), RP_SECRET.to_string());

    let intro_b_valid: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut rep_b.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr.clone(),
                body: encode_form_urlencoded(&[("token", &tok.access_token)]).into_bytes(),
            },
            t0 + 60_000,
        )
        .body,
    )
    .unwrap();
    assert!(intro_b_valid.active, "Replica B must statelessly verify 203 B sealed token");
    assert_eq!(
        intro_b_valid.sub.as_deref(),
        Some(format!("urn:torn-note:c0:{}", hex::encode(rep_a.c0)).as_str())
    );
    assert_eq!(intro_b_valid.aud.as_deref(), Some(rep_a.aud));
    assert_eq!(intro_b_valid.scope.as_deref(), Some("openid profile"));
    assert_eq!(intro_b_valid.pqc_profile.as_deref(), Some("plonky3-blake3"));
    assert_eq!(intro_b_valid.epoch_t, Some(1));

    // 3. Tampered MAC must fail closed on Replica B (active: false).
    let mut raw_tok = b64url_decode(&tok.access_token).unwrap();
    let last_idx = raw_tok.len() - 1;
    raw_tok[last_idx] ^= 0x01;
    let tampered_b64 = b64url_encode(&raw_tok);
    let intro_b_tampered: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut rep_b.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr.clone(),
                body: encode_form_urlencoded(&[("token", &tampered_b64)]).into_bytes(),
            },
            t0 + 60_000,
        )
        .body,
    )
    .unwrap();
    assert!(!intro_b_tampered.active, "tampered MAC must never return active: true");

    // 4. Advance clock to t0 + 301s -> expired on BOTH Replica B (stateless) and Replica A (cached + pruned).
    let intro_b_expired: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut rep_b.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr.clone(),
                body: encode_form_urlencoded(&[("token", &tok.access_token)]).into_bytes(),
            },
            t0 + 301_000,
        )
        .body,
    )
    .unwrap();
    assert!(!intro_b_expired.active, "stateless token must expire after 300s");

    let intro_a_expired: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut rep_a.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr,
                body: encode_form_urlencoded(&[("token", &tok.access_token)]).into_bytes(),
            },
            t0 + 301_000,
        )
        .body,
    )
    .unwrap();
    assert!(!intro_a_expired.active, "cached local session must expire after 300s");
    assert_eq!(rep_a.adapter.real_session_count(), 0, "expired sessions must be pruned");
}

#[test]
fn gap_016_live_trust_log_and_filter_revocation_blocks_exchange_token() {
    use torn_note_trust_log::policy::RevocationEvent;

    // Part A: Post-startup TrustLog RevocationEvent blocks exchange_token immediately.
    let mut fix_a = setup_adapter_fixture(false);
    let root_sk = sk(1);
    let rev_ev = RevocationEvent::sign(&root_sk, &fix_a.batch_id, 1, "post-startup-compromise");
    let mut wrefs: Vec<&mut Witness> = fix_a.adapter.witnesses.iter_mut().collect();
    fix_a
        .adapter
        .trust_log
        .append_with_witnesses(TrustLogEvent::Revoke(rev_ev), &mut wrefs, fix_a.now_ms)
        .expect("append live revocation");
    drop(wrefs);

    let c_a = fix_a
        .adapter
        .issue_challenge_at(
            ChallengeRequest {
                aud: fix_a.aud.to_string(),
                channel_binding: hex::encode(fix_a.cb),
            },
            fix_a.now_ms + 1,
        )
        .unwrap();
    let vp_a = mint_valid_vp(&fix_a, &c_a.nonce, 1, OuterHash::Blake3);
    let (st_a, _, tok_a) = post_form_token_exchange(
        &mut fix_a.adapter,
        &vp_a,
        fix_a.aud,
        &c_a.nonce,
        &fix_a.cb,
        fix_a.now_ms + 2,
    );
    assert_eq!(st_a, 200);
    assert_eq!(fix_a.adapter.nullifier_count(), 0, "revoked batch must write 0 nullifiers");
    assert_eq!(fix_a.adapter.real_session_count(), 0);

    let mut rp_hdr = std::collections::BTreeMap::new();
    rp_hdr.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    rp_hdr.insert("x-tornnote-rp-auth".to_string(), RP_SECRET.to_string());
    let intro_a: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut fix_a.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr.clone(),
                body: encode_form_urlencoded(&[("token", &tok_a.access_token)]).into_bytes(),
            },
            fix_a.now_ms + 3,
        )
        .body,
    )
    .unwrap();
    assert!(!intro_a.active, "live TrustLog revocation must route to sigma = -1");

    // Part B: Post-startup RevocationDeltaFilter C_0 revocation blocks exchange_token immediately.
    let mut fix_b = setup_adapter_fixture(false);
    let c0_b = fix_b.c0;
    fix_b
        .adapter
        .revocation_filter
        .flag_klein_trap(c0_b, "post-startup-filter-revoke");

    let c_b = fix_b
        .adapter
        .issue_challenge_at(
            ChallengeRequest {
                aud: fix_b.aud.to_string(),
                channel_binding: hex::encode(fix_b.cb),
            },
            fix_b.now_ms + 1,
        )
        .unwrap();
    let vp_b = mint_valid_vp(&fix_b, &c_b.nonce, 1, OuterHash::Blake3);
    let (st_b, _, tok_b) = post_form_token_exchange(
        &mut fix_b.adapter,
        &vp_b,
        fix_b.aud,
        &c_b.nonce,
        &fix_b.cb,
        fix_b.now_ms + 2,
    );
    assert_eq!(st_b, 200);
    assert_eq!(fix_b.adapter.nullifier_count(), 0, "RevocationDeltaFilter revocation must write 0 nullifiers");
    assert_eq!(fix_b.adapter.real_session_count(), 0);
    let intro_b: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut fix_b.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr,
                body: encode_form_urlencoded(&[("token", &tok_b.access_token)]).into_bytes(),
            },
            fix_b.now_ms + 3,
        )
        .body,
    )
    .unwrap();
    assert!(!intro_b.active, "live RevocationDeltaFilter C_0 revocation must route to sigma = -1");
}

#[test]
fn gap_018_challenge_flood_cannot_evict_honest_nonce() {
    let mut fix = setup_adapter_fixture(false);
    let honest_ch = fix
        .adapter
        .issue_challenge_at(
            ChallengeRequest {
                aud: fix.aud.to_string(),
                channel_binding: hex::encode(fix.cb),
            },
            fix.now_ms + 10,
        )
        .expect("honest challenge");

    // Flood 20,000 unauthenticated challenge requests (> old 16,384 FIFO capacity).
    for i in 0..20_000u64 {
        let _ = fix
            .adapter
            .issue_challenge_at(
                ChallengeRequest {
                    aud: fix.aud.to_string(),
                    channel_binding: hex::encode([((i & 0xFF) as u8); 32]),
                },
                fix.now_ms + 20 + i,
            )
            .expect("flood challenge");
    }

    // Honest challenge from before the flood still succeeds on sigma = +1.
    let vp = mint_valid_vp(&fix, &honest_ch.nonce, 1, OuterHash::Blake3);
    let (st, _, tok) = post_form_token_exchange(
        &mut fix.adapter,
        &vp,
        fix.aud,
        &honest_ch.nonce,
        &fix.cb,
        fix.now_ms + 50_000,
    );
    assert_eq!(st, 200);
    let mut rp_hdr = std::collections::BTreeMap::new();
    rp_hdr.insert("content-type".to_string(), "application/x-www-form-urlencoded".to_string());
    rp_hdr.insert("x-tornnote-rp-auth".to_string(), RP_SECRET.to_string());
    let intro: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut fix.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr.clone(),
                body: encode_form_urlencoded(&[("token", &tok.access_token)]).into_bytes(),
            },
            fix.now_ms + 50_001,
        )
        .body,
    )
    .unwrap();
    assert!(intro.active, "honest nonce must survive 20k challenge flood");

    // Replaying the same stateless challenge nonce fails cleanly to sigma = -1.
    let (st_replay, _, tok_replay) = post_form_token_exchange(
        &mut fix.adapter,
        &vp,
        fix.aud,
        &honest_ch.nonce,
        &fix.cb,
        fix.now_ms + 50_002,
    );
    assert_eq!(st_replay, 200);
    let intro_replay: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut fix.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr,
                body: encode_form_urlencoded(&[("token", &tok_replay.access_token)]).into_bytes(),
            },
            fix.now_ms + 50_003,
        )
        .body,
    )
    .unwrap();
    assert!(!intro_replay.active, "replayed stateless challenge must twist to -1");
}

#[test]
fn gap_024_malformed_form_channel_binding_returns_400() {
    let mut fix = setup_adapter_fixture(false);
    let bad_form = encode_form_urlencoded(&[
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token_type", SUBJECT_TOKEN_TYPE_COSE_VP),
        ("subject_token", &b64url_encode(b"irrelevant")),
        ("audience", fix.aud),
        ("nonce", "some-nonce"),
        ("channel_binding", "not-valid-hex"),
    ]);
    let mut hdrs = std::collections::BTreeMap::new();
    hdrs.insert("content-type".to_string(), "application/x-www-form-urlencoded".to_string());
    let resp = handle_http_request(
        &mut fix.adapter,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v1/oauth/token".to_string(),
            query: String::new(),
            headers: hdrs,
            body: bad_form.into_bytes(),
        },
        fix.now_ms + 10,
    );
    assert_eq!(
        resp.status, 400,
        "malformed channel_binding must return 400 instead of silently coercing to zero bytes"
    );
}

#[test]
fn gap_032_real_sessions_cache_stays_bounded_under_load() {
    let mut fix = setup_adapter_fixture(false);

    // Mint one real +1 sealed bearer token first so we can verify eviction does not break
    // stateless cross-replica/cache-miss introspection.
    let ch = fix
        .adapter
        .issue_challenge_at(
            ChallengeRequest {
                aud: fix.aud.to_string(),
                channel_binding: hex::encode(fix.cb),
            },
            fix.now_ms + 1,
        )
        .unwrap();
    let vp = mint_valid_vp(&fix, &ch.nonce, 1, OuterHash::Blake3);
    let (st, _, tok) = post_form_token_exchange(
        &mut fix.adapter,
        &vp,
        fix.aud,
        &ch.nonce,
        &fix.cb,
        fix.now_ms + 2,
    );
    assert_eq!(st, 200);
    assert_eq!(fix.adapter.real_session_count(), 1);

    // Saturate real_sessions beyond MAX_CACHED_REAL_SESSIONS and confirm cap is strictly enforced.
    let total_inserts = MAX_CACHED_REAL_SESSIONS + 250;
    for i in 0..total_inserts {
        let mut h = [0u8; 32];
        h[0..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        fix.adapter.cache_real_session_bounded(
            h,
            RealSessionClaims {
                sub: format!("urn:torn-note:c0:user-{i}"),
                aud: fix.aud.to_string(),
                scope: "openid profile".to_string(),
                pqc_profile: "plonky3-blake3".to_string(),
                epoch_t: 1,
                issued_at_ms: fix.now_ms + 10 + i as u64,
                expires_at_ms: fix.now_ms + 300_000 + i as u64,
            },
            fix.now_ms + 20,
        );
        assert!(fix.adapter.real_session_count() <= MAX_CACHED_REAL_SESSIONS);
    }
    assert_eq!(fix.adapter.real_session_count(), MAX_CACHED_REAL_SESSIONS);

    // Original token (even if evicted from local cache) remains introspectable via 203 B sealed claims!
    let mut rp_hdr = std::collections::BTreeMap::new();
    rp_hdr.insert("content-type".to_string(), "application/x-www-form-urlencoded".to_string());
    rp_hdr.insert("x-tornnote-rp-auth".to_string(), RP_SECRET.to_string());
    let intro: IntrospectResponse = serde_json::from_slice(
        &handle_http_request(
            &mut fix.adapter,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v1/oauth/introspect".to_string(),
                query: String::new(),
                headers: rp_hdr,
                body: encode_form_urlencoded(&[("token", &tok.access_token)]).into_bytes(),
            },
            fix.now_ms + 25,
        )
        .body,
    )
    .unwrap();
    assert!(intro.active, "sealed 203 B bearer token must remain introspectable after cache eviction");
    assert_eq!(intro.aud.as_deref(), Some(fix.aud));
}

/// One note is worth one login, however many fresh challenges it is presented under.
#[test]
fn same_note_under_fresh_challenges_is_spent_once() {
    let mut fix = setup_adapter_fixture(false);
    let mut accepted = Vec::new();
    for (i, note_j) in [1u32, 1, 1, 2, 1, 2].into_iter().enumerate() {
        let chall = fix
            .adapter
            .issue_challenge_at(
                ChallengeRequest {
                    aud: fix.aud.to_string(),
                    channel_binding: hex::encode(fix.cb),
                },
                fix.now_ms + i as u64,
            )
            .expect("challenge");
        let vp = mint_valid_vp(&fix, &chall.nonce, note_j, OuterHash::Blake3);
        let sessions_before = fix.adapter.real_session_count();
        let (status, _, _) = post_form_token_exchange(
            &mut fix.adapter,
            &vp,
            fix.aud,
            &chall.nonce,
            &fix.cb,
            fix.now_ms + i as u64,
        );
        assert_eq!(status, 200, "reuse must not create a status-code oracle");
        accepted.push(fix.adapter.real_session_count() > sessions_before);
    }
    assert_eq!(accepted, [true, false, false, true, false, false]);
    assert_eq!(fix.adapter.nullifier_count(), 2);
}
