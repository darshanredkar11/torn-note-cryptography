//! Attacks on a server wired as in production, through its public HTTP handler.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use torn_note_adapter::http::{HttpRequest, HttpResponse};
use torn_note_adapter::service::{ChallengeResponse, IntrospectResponse, TokenExchangeResponse};
use torn_note_sdk_core::*;
use torn_note_server::bootstrap::ServerBootstrapSecrets;
use torn_note_server::{launch_server, TornNoteServer};

const AUD: &str = "https://app.example";
const CB: [u8; 32] = [7; 32];
const RP: &str = "rp-secret-rp-secret-rp-secret";
const ADMIN: &str = "admin-token-admin-token-admin";
const NOW: u64 = 1_796_000_000_000;

fn secrets(seed: u8, wal: Option<std::path::PathBuf>) -> ServerBootstrapSecrets {
    ServerBootstrapSecrets {
        admin_token: ADMIN.into(),
        rp_secret: RP.into(),
        k_trap: [seed; 32],
        master_seed: [seed + 1; 32],
        challenge_secret: [seed + 2; 32],
        mesh_auth_key: [seed + 3; 32],
        hw_gate_pk: hardware_epoch_signing_key_from_seed(&[99; 32])
            .verifying_key()
            .to_bytes(),
        wal_dir: wal,
        mesh_peers: vec![],
        mesh_headless_srv: None,
        cluster_size: None,
        enrollment_ttl: Duration::from_secs(86_400),
        padder_floor_us: 0,
        disable_padder: true,
        max_concurrent_requests: 8,
        is_dev_ephemeral: false,
    }
}
fn call(
    s: &TornNoteServer,
    path: &str,
    hd: &[(&str, &str)],
    body: Vec<u8>,
    at: u64,
) -> HttpResponse {
    let headers: BTreeMap<_, _> = hd
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    s.handle_http_request(
        &HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query: "".into(),
            headers,
            body,
        },
        NOW + at,
    )
}
struct Dev {
    st: DeviceState,
    del: Vec<u8>,
    batch: Vec<u8>,
    id: String,
    cert: Vec<u8>,
}
fn enroll(s: &TornNoteServer, seed: u8) -> Dev {
    let st = enroll_device([seed; 32], 365, 16, HashProfile::Blake3).unwrap();
    let gate = hardware_epoch_signing_key_from_seed(&[seed; 32])
        .verifying_key()
        .to_bytes();
    let b = serde_json::json!({"c0_hex": hex::encode(st.c0), "holder_pk_hex": hex::encode(st.holder_signing_key().verifying_key().to_bytes()),
        "holder_pq_pk_hex": hex::encode(st.holder_pq_signing_key().public_key_bytes()), "hw_gate_pk_hex": hex::encode(gate), "max_k": 16});
    let r = call(
        s,
        "/admin/v1/enroll",
        &[("x-tornnote-admin-token", ADMIN)],
        serde_json::to_vec(&b).unwrap(),
        0,
    );
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let h = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
    Dev {
        st,
        del: h("delegation_vc_hex"),
        batch: h("batch_manifest_vc_hex"),
        id: v["batch_id"].as_str().unwrap().into(),
        cert: h("pq_enrollment_cert_hex"),
    }
}
/// Returns the login body and the server's answer.
fn login(s: &TornNoteServer, d: &mut Dev, at: u64) -> (Vec<u8>, String) {
    let ask = serde_json::json!({"aud": AUD, "channel_binding": hex::encode(CB)});
    let ch: ChallengeResponse = serde_json::from_slice(
        &call(
            s,
            "/v1/auth/challenge",
            &[("content-type", "application/json")],
            serde_json::to_vec(&ask).unwrap(),
            at,
        )
        .body,
    )
    .unwrap();
    let m = mint_single_pass_vp(
        &mut d.st,
        &d.del,
        &d.batch,
        &d.id,
        AUD,
        "/v1/oauth/token",
        &ch.nonce,
        CB,
    )
    .unwrap();
    let pq = sign_pq_login_proof(&d.st, &m, &d.cert, AUD, &ch.nonce, &CB).unwrap();
    let mut body = build_rfc8693_token_exchange_body_with_hw(
        &m.authorization_vp_cose,
        AUD,
        &ch.nonce,
        CB,
        &m.pqc_profile,
        Some(&m.leaf_context),
        Some(&m.hw_epoch_token),
    );
    body.extend_from_slice(
        format!("&pq_proof={}", torn_note_adapter::codec::b64url_encode(&pq)).as_bytes(),
    );
    let t = token(s, body.clone(), at + 1);
    (body, t)
}
fn token(s: &TornNoteServer, body: Vec<u8>, at: u64) -> String {
    let r = call(
        s,
        "/v1/oauth/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        body,
        at,
    );
    serde_json::from_slice::<TokenExchangeResponse>(&r.body)
        .unwrap()
        .access_token
}
fn intro(s: &TornNoteServer, t: &str, rp: bool, at: u64) -> IntrospectResponse {
    let mut h = vec![("content-type", "application/json")];
    if rp {
        h.push(("x-tornnote-rp-auth", RP));
    }
    let r = call(
        s,
        "/v1/oauth/introspect",
        &h,
        serde_json::to_vec(&serde_json::json!({"token": t})).unwrap(),
        at,
    );
    serde_json::from_slice(&r.body).unwrap()
}
fn ok(s: &TornNoteServer, d: &mut Dev, at: u64) -> bool {
    let (_, t) = login(s, d, at);
    intro(s, &t, true, at + 2).active
}
fn dir(n: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("audit-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    p
}
fn start(seed: u8, wal: Option<std::path::PathBuf>) -> Arc<TornNoteServer> {
    launch_server(&secrets(seed, wal), "127.0.0.1:1")
}

#[test]
fn a_note_works_once_even_after_a_restart() {
    let w = dir("ctl");
    let s = start(10, Some(w.clone()));
    let mut d = enroll(&s, 1);
    let (body, t) = login(&s, &mut d, 10);
    assert!(intro(&s, &t, true, 12).active);
    assert!(
        !intro(&s, &token(&s, body.clone(), 13), true, 14).active,
        "exact replay"
    );
    d.st.note_cursor = 1;
    assert!(!ok(&s, &mut d, 20), "same note, new nonce");
    drop(s);
    let s = start(10, Some(w));
    d.st.note_cursor = 1;
    assert!(!ok(&s, &mut d, 30), "same note after a restart");
    assert!(ok(&s, &mut d, 40));
}
#[test]
fn a_captured_login_cannot_lock_its_device_out() {
    let s = start(40, None);
    let mut d = enroll(&s, 1);
    let (body, _) = login(&s, &mut d, 10);
    // The attacker holds one old, spent request. No secrets.
    let mut t = token(&s, body, 100);
    for i in 0..6 {
        if let Some(n) = intro(&s, &t, false, 110 + i).next_token {
            t = n;
        }
    }
    assert!(ok(&s, &mut d, 200));
}

#[test]
fn a_strange_authorization_header_is_only_refused() {
    let s = start(50, None);
    for header in ["Beare\u{e9} x", "\u{1f511}\u{1f511}", ""] {
        let h = [("authorization", header), ("x-tornnote-rp-auth", RP)];
        assert_eq!(
            call(&s, "/v1/envoy/ext-authz/a", &h, vec![], 1).status,
            401,
            "{header}"
        );
    }
}
