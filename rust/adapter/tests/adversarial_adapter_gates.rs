use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use ed25519_dalek::SigningKey;
use torn_note_adapter::codec::{
    b64url_decode, b64url_encode, derive_oidc_login_action_digest, encode_form_urlencoded,
};
use torn_note_adapter::http::{handle_http_request, serve_adapter, HttpRequest, MAX_ADAPTER_BODY_BYTES};
use torn_note_adapter::jwks::{LegacyJwksDocument, PqcJwksDocument};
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
use torn_note_vc_envelope::klein_manifold::{ConstantTimeTwistPadder, KleinBottleStateMachine};
use torn_note_vc_envelope::models::{
    aud_context_digest, derive_channel_bound_tx_digest, nonce_context_digest,
    BatchManifestSubjectClaims, DelegationSubjectClaims, InnerTornNoteProof,
    TransparencyLogEvidence, EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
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
        8,
        &aud_dig,
        &nonce_context_digest("init"),
        &cb,
    );

    let cert = DelegationCert::sign(
        &root_sk,
        "adp-delegate-1",
        del_sk.verifying_key().to_bytes(),
        16,
        8,
        "oidc:passwordless",
        now_ms + 3_600_000,
        1,
    );
    let batch = BatchManifest::sign(&del_sk, "adp-delegate-1", "adp-batch-1", 0, 8, c0);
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
        now_ms,
        now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: "adp-batch-1".to_string(),
            batch_seq: 0,
            merkle_root: c0,
            note_count: 8,
            delegation_cert_id: "adp-cert-1".to_string(),
            delegate_id: "adp-delegate-1".to_string(),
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
        ConstantTimeTwistPadder::calibrated()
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
        8,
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
            max_k: 8,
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
            max_k: 8,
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
        let vp = mint_valid_vp(&fix, &chall.nonce, ((i % 8) + 1) as u32, OuterHash::Blake3);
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
        fix.adapter.revocation_filter.is_commitment_revoked(&claimed_c0),
        "D_neck must flag claimed_c0 in RevocationDeltaFilter"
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
